package stage

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/review"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
)

// TestWalkthrough_FixRecordsToReject exercises the full end-to-end lifecycle of one domain
// (northgate.example) from Fix records -> Monitor -> Quarantine -> Reject -> 3-month .ics review
// -> Rollback -> Regression detection using a FakeClock, fakedns, XML report parsing, sender grouping,
// move-forward gate, record builder, semantic confirmation, and RFC 5545 calendar export.
func TestWalkthrough_FixRecordsToReject(t *testing.T) {
	startUTC := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, startUTC, time.UTC)
	settings := DefaultSettings()

	client, err := env.st.CreateClient(env.ctx, "Northgate Manufacturing", "Sample walkthrough client")
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	dom, err := env.st.CreateDomain(env.ctx, client.ID, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}
	// Start with an empty reverse-name cache (F1 & Smaller Point 6); configure PTR/A in fakedns.
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")
	env.dnsSrv.SetPTR("77.113.0.203.in-addr.arpa", "relay.forwarder.example")
	env.dnsSrv.SetA("relay.forwarder.example", "203.0.113.77")

	// -------------------------------------------------------------------------
	// Phase 1: Initial check -> Fix records (SPF + DKIM healthy, DMARC missing)
	// -------------------------------------------------------------------------
	env.seedHealthyM365DNS(dom.FQDN, "")
	out1 := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res1, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out1, settings)
	if err != nil {
		t.Fatalf("phase 1 apply check: %v", err)
	}
	dom = res1.Domain
	if dom.CurrentStage != StageFixRecords {
		t.Fatalf("expected Fix records when DMARC is missing, got %s", dom.CurrentStage)
	}
	t.Logf("[1/8] %s | Initial check -> stage=%s (SPF=%s DKIM=%s DMARC=%s, M365=%v)",
		env.clk.NowUTC().Format("2006-01-02"), StageLabel(dom.CurrentStage),
		out1.Record.SPFStatus, out1.Record.DKIMStatus, out1.Record.DMARCStatus, out1.M365Detected)

	// -------------------------------------------------------------------------
	// Phase 2: Publish p=none and confirm live DNS -> moves to Monitor
	// -------------------------------------------------------------------------
	initSug := BuildNextRecord(env.ctx, env.resolver, dom, dmarc.Record{}, false, StageMonitor, nil)
	env.dnsSrv.SetTXTString("_dmarc."+dom.FQDN, initSug.Value)
	confMon, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, initSug, settings, ConfirmOptions{})
	if err != nil || !confMon.Confirmed || confMon.Domain.CurrentStage != StageMonitor || confMon.Review == nil {
		t.Fatalf("phase 2 confirm Monitor failed: res=%+v err=%v", confMon, err)
	}
	dom = confMon.Domain
	t.Logf("[2/8] %s | Confirmed live DNS -> stage=%s | record=%q | review due=%s (seq=%d, uid=%s)",
		env.clk.NowUTC().Format("2006-01-02"), StageLabel(dom.CurrentStage), confMon.LiveRaw,
		confMon.Review.DueDate, confMon.Review.ICSSequence, confMon.Review.CalendarUID)

	// -------------------------------------------------------------------------
	// Phase 3: Advance 31 days & import 30 days of parsed XML reports
	//          (M365, Newsletter, Spoofer, + B2 Forwarded copy via M365 selector1)
	// -------------------------------------------------------------------------
	env.clk.Advance(31 * 24 * time.Hour) // Now 2026-04-02
	reportsImported := 0
	var monitorIPs []string
	for dayOffset := 0; dayOffset < 30; dayOffset++ {
		repDay := startUTC.AddDate(0, 0, dayOffset)
		xmlBytes := buildWalkthroughXML(dom.FQDN, "none", fmt.Sprintf("mon-%02d", dayOffset), repDay, dayOffset == 0)
		extracted := report.ExtractBytes(xmlBytes, fmt.Sprintf("mon-%02d.xml", dayOffset))
		if len(extracted.Failures) != 0 || len(extracted.Reports) != 1 {
			t.Fatalf("parse monitor XML day %d: len=%d failures=%+v", dayOffset, len(extracted.Reports), extracted.Failures)
		}
		_, ips, dup, err := sender.IngestReport(env.ctx, env.st, dom, extracted.Reports[0])
		if err != nil || dup {
			t.Fatalf("ingest monitor day %d: dup=%v err=%v", dayOffset, dup, err)
		}
		monitorIPs = append(monitorIPs, ips...)
		reportsImported++
	}
	// Run post-import FCrDNS enrichment & atomic regrouping (F1).
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, monitorIPs)

	// Classify senders: M365 + newsletter.example + invoicing.example = Genuine; 203.0.113.99 spoofer = Not ours.
	// Leave "Forwarded copies" unmarked to prove B2 exemption in the live walk-through!
	senders, err := env.st.ListSenders(env.ctx, dom.ID)
	if err != nil {
		t.Fatalf("list senders: %v", err)
	}
	for _, s := range senders {
		switch {
		case s.IsForwardedGroup:
			// Intentionally left unclassified (B2 exemption).
		case s.IsMatching:
			if _, err := env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine"); err != nil {
				t.Fatalf("mark genuine %s: %v", s.DisplayName, err)
			}
		default:
			if _, err := env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "not_ours"); err != nil {
				t.Fatalf("mark not_ours %s: %v", s.DisplayName, err)
			}
		}
	}

	// Run today's live check so Rule 5 passes.
	outMonToday := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resMonToday, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outMonToday, settings)
	if err != nil {
		t.Fatalf("apply monitor today check: %v", err)
	}
	dom = resMonToday.Domain

	gateQ, err := EvaluateGate(env.ctx, env.st, env.clk, dom, settings)
	if err != nil || !gateQ.CanMoveForward || gateQ.NextStage != StageQuarantine {
		t.Fatalf("phase 3 gate to Quarantine failed: err=%v eval=%+v", err, gateQ)
	}
	t.Logf("[3/8] %s | Imported %d XML reports | Gate Monitor->Quarantine PASSED (days=%d, covered=%d/30, genuineMsgs=%d, senders=%d, B2 forwarded exempt)",
		env.clk.NowUTC().Format("2006-01-02"), reportsImported, gateQ.DaysAtStage, gateQ.CoveredDaysIn30, gateQ.GenuineMessages30d, len(senders))

	// -------------------------------------------------------------------------
	// Phase 4: Suggest & save Quarantine record, test rejection of t=y, then confirm live DNS
	// -------------------------------------------------------------------------
	sugQ, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, *outMonToday.DMARC.Parsed, outMonToday.DMARC.IsSubdomainOrg, StageQuarantine, settings, ConfirmOptions{})
	if err != nil {
		t.Fatalf("phase 4 suggest Quarantine: %v", err)
	}
	if sugQ.Value != "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example" {
		t.Fatalf("unexpected Quarantine record: %s", sugQ.Value)
	}

	// Negative check: publishing with t=y MUST be rejected by ConfirmPublishedRecord!
	env.dnsSrv.SetTXTString("_dmarc."+dom.FQDN, sugQ.Value+"; t=y")
	badConf, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, sugQ, settings, ConfirmOptions{})
	if err != nil || badConf.Confirmed {
		t.Fatalf("t=y must not confirm Quarantine: res=%+v err=%v", badConf, err)
	}

	// Publish valid Quarantine record with leftover ri=86400; pct=100 (accepted with Note!).
	env.dnsSrv.SetTXTString("_dmarc."+dom.FQDN, "v=DMARC1; rua=mailto:quarantine@northgate.example; sp=quarantine; p=quarantine; pct=100; ri=86400")
	confQ, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, sugQ, settings, ConfirmOptions{})
	if err != nil || !confQ.Confirmed || confQ.Domain.CurrentStage != StageQuarantine || len(confQ.Notes) == 0 {
		t.Fatalf("phase 4 confirm Quarantine failed: res=%+v err=%v", confQ, err)
	}
	dom = confQ.Domain
	t.Logf("[4/8] %s | Confirmed live DNS -> stage=%s (rejected t=y first; accepted reordered record with note: %s) | review due=%s (seq=%d)",
		env.clk.NowUTC().Format("2006-01-02"), StageLabel(dom.CurrentStage), confQ.Notes[0], confQ.Review.DueDate, confQ.Review.ICSSequence)

	// -------------------------------------------------------------------------
	// Phase 5: Advance 31 days & import 26 days of clean Quarantine reports
	//          (including genuine subdomain mail.northgate.example that exists in DNS)
	// -------------------------------------------------------------------------
	qStart := env.clk.NowUTC()
	env.clk.Advance(31 * 24 * time.Hour) // Now 2026-05-03
	env.dnsSrv.SetTXTString("mail.northgate.example", "v=spf1 -all")
	for dayOffset := 0; dayOffset < 26; dayOffset++ {
		repDay := qStart.AddDate(0, 0, dayOffset)
		xmlBytes := buildWalkthroughXML(dom.FQDN, "quarantine", fmt.Sprintf("quar-%02d", dayOffset), repDay, false)
		extracted := report.ExtractBytes(xmlBytes, fmt.Sprintf("quar-%02d.xml", dayOffset))
		if len(extracted.Failures) != 0 || len(extracted.Reports) != 1 {
			t.Fatalf("parse quarantine XML day %d: len=%d failures=%+v", dayOffset, len(extracted.Reports), extracted.Failures)
		}
		if _, _, _, err := sender.IngestReport(env.ctx, env.st, dom, extracted.Reports[0]); err != nil {
			t.Fatalf("ingest quarantine day %d: %v", dayOffset, err)
		}
	}

	outQToday := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resQToday, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outQToday, settings)
	if err != nil {
		t.Fatalf("apply quarantine today check: %v", err)
	}
	dom = resQToday.Domain

	gateR, err := EvaluateGate(env.ctx, env.st, env.clk, dom, settings)
	if err != nil || !gateR.CanMoveForward || gateR.NextStage != StageReject {
		t.Fatalf("phase 5 gate to Reject failed: err=%v eval=%+v", err, gateR)
	}
	if len(gateR.QuietSenderNotes) == 0 {
		t.Fatalf("expected B3 quiet sender note for invoicing.example (last seen 2 Mar, >30 days ago), got none")
	}
	t.Logf("[5/8] %s | Gate Quarantine->Reject PASSED (days=%d, covered=%d/30, aligned DKIM verified, B3 note=%q)",
		env.clk.NowUTC().Format("2006-01-02"), gateR.DaysAtStage, gateR.CoveredDaysIn30, gateR.QuietSenderNotes[0])

	// -------------------------------------------------------------------------
	// Phase 6: Suggest & save Reject record (with np=reject after checking genuine subdomain),
	//          confirm live DNS -> Reject + 3-month review + RFC 5545 .ics export
	// -------------------------------------------------------------------------
	sugR, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, *outQToday.DMARC.Parsed, outQToday.DMARC.IsSubdomainOrg, StageReject, settings, ConfirmOptions{})
	if err != nil {
		t.Fatalf("phase 6 suggest Reject: %v", err)
	}
	wantReject := "v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:quarantine@northgate.example"
	if sugR.Value != wantReject {
		t.Fatalf("unexpected Reject record:\ngot:  %s\nwant: %s", sugR.Value, wantReject)
	}

	env.dnsSrv.SetTXTString("_dmarc."+dom.FQDN, sugR.Value)
	confR, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, sugR, settings, ConfirmOptions{})
	if err != nil || !confR.Confirmed || confR.Domain.CurrentStage != StageReject || confR.Review == nil {
		t.Fatalf("phase 6 confirm Reject failed: res=%+v err=%v", confR, err)
	}
	dom = confR.Domain
	if confR.Review.CadenceMonths != 3 || confR.Review.CalendarUID != confMon.Review.CalendarUID || confR.Review.ICSSequence != 2 {
		t.Fatalf("expected 3-month cadence, stable UUID, seq=2; got %+v", confR.Review)
	}

	icsText, err := review.BuildICS(review.ICSOptions{
		DomainFQDN:     dom.FQDN,
		DueDate:        confR.Review.DueDate,
		CalendarUID:    confR.Review.CalendarUID,
		Sequence:       confR.Review.ICSSequence,
		StageLabel:     StageLabel(dom.CurrentStage),
		GeneratedAtUTC: env.clk.NowUTC(),
	})
	if err != nil || !strings.Contains(icsText, "TRIGGER:PT9H") || strings.Contains(icsText, "Northgate Manufacturing") {
		t.Fatalf("invalid ICS export (must have TRIGGER:PT9H and no client name): err=%v", err)
	}
	t.Logf("[6/8] %s | Confirmed live DNS -> stage=%s (target reached!) | record=%q | 3-month review due=%s (seq=%d, TRIGGER:PT9H verified)",
		env.clk.NowUTC().Format("2006-01-02"), StageLabel(dom.CurrentStage), confR.LiveRaw, confR.Review.DueDate, confR.Review.ICSSequence)

	// -------------------------------------------------------------------------
	// Phase 7: Roll back one stage (Reject -> Quarantine)
	// -------------------------------------------------------------------------
	env.clk.Advance(24 * time.Hour)
	outRNow := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	rollbackRec, ok := BuildRollbackRecord(dom, *outRNow.DMARC.Parsed, outRNow.DMARC.IsSubdomainOrg)
	if !ok || rollbackRec.TargetStage != StageQuarantine {
		t.Fatalf("expected Quarantine rollback record, got %+v (%v)", rollbackRec, ok)
	}
	env.dnsSrv.SetTXTString("_dmarc."+dom.FQDN, rollbackRec.Value)
	confRB, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, rollbackRec, settings, ConfirmOptions{
		IsRollback:     true,
		RollbackReason: "Legacy ERP vendor broke DKIM temporarily",
	})
	if err != nil || !confRB.Confirmed || confRB.Domain.CurrentStage != StageQuarantine {
		t.Fatalf("phase 7 rollback failed: res=%+v err=%v", confRB, err)
	}
	dom = confRB.Domain
	t.Logf("[7/8] %s | Confirmed 1-stage rollback -> stage=%s | record=%q | next review=%s (seq=%d)",
		env.clk.NowUTC().Format("2006-01-02"), StageLabel(dom.CurrentStage), confRB.LiveRaw, confRB.Review.DueDate, confRB.Review.ICSSequence)

	// -------------------------------------------------------------------------
	// Phase 8: Regression detection (DMARC accidentally deleted in DNS)
	// -------------------------------------------------------------------------
	env.clk.Advance(24 * time.Hour)
	env.dnsSrv.Delete("_dmarc."+dom.FQDN, 16) // dns.TypeTXT = 16
	outReg := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resReg, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outReg, settings)
	if err != nil || !resReg.RegressionDetected || !resReg.Domain.RegressionFlagged || resReg.Domain.CurrentStage != StageFixRecords {
		t.Fatalf("phase 8 regression detection failed: res=%+v err=%v", resReg, err)
	}
	history, err := env.st.ListStageHistory(env.ctx, dom.ID)
	if err != nil || len(history) < 5 {
		t.Fatalf("expected full stage history (>=5 entries), got %d (err=%v)", len(history), err)
	}
	t.Logf("[8/8] %s | Regression detected -> stage=%s | flagged=%v (%s) | history entries=%d",
		env.clk.NowUTC().Format("2006-01-02"), StageLabel(resReg.Domain.CurrentStage),
		resReg.Domain.RegressionFlagged, resReg.Domain.RegressionSummary, len(history))
}

func buildWalkthroughXML(fqdn, pubP, repID string, day time.Time, includeOneOffInvoicing bool) []byte {
	begin := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).Unix()
	end := begin + 86400

	var extra strings.Builder
	if includeOneOffInvoicing {
		// One-off genuine invoicing sender seen ONLY on day 0 (used to exercise B3 quiet-sender note in Phase 5).
		fmt.Fprintf(&extra, `
  <record>
    <row>
      <source_ip>198.51.100.44</source_ip>
      <count>15</count>
      <policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>%s</header_from><envelope_from>bounce.invoicing.example</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>%s</domain><selector>inv1</selector><result>pass</result></dkim>
      <dkim><domain>invoicing.example</domain><selector>s1</selector><result>pass</result></dkim>
      <spf><domain>bounce.invoicing.example</domain><result>pass</result></spf>
    </auth_results>
  </record>`, fqdn, fqdn)
	}

	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>receiver.example</org_name>
    <email>dmarc-noreply@receiver.example</email>
    <report_id>%s</report_id>
    <date_range><begin>%d</begin><end>%d</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>%s</domain>
    <adkim>r</adkim><aspf>r</aspf>
    <p>%s</p><sp>%s</sp>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip>
      <count>40</count>
      <policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>%s</header_from><envelope_from>%s</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim>
      <spf><domain>%s</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.20</source_ip>
      <count>20</count>
      <policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>mail.%s</header_from><envelope_from>bounce.newsletter.example</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>mail.%s</domain><selector>news1</selector><result>pass</result></dkim>
      <dkim><domain>newsletter.example</domain><selector>s1</selector><result>pass</result></dkim>
      <spf><domain>bounce.newsletter.example</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.77</source_ip>
      <count>4</count>
      <policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>%s</header_from><envelope_from>relay.forwarder.example</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim>
      <spf><domain>relay.forwarder.example</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.99</source_ip>
      <count>5</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>%s</header_from><envelope_from>spam.example</envelope_from></identifiers>
    <auth_results>
      <spf><domain>spam.example</domain><result>fail</result></spf>
    </auth_results>
  </record>%s
</feedback>`, repID, begin, end, fqdn, pubP, pubP, fqdn, fqdn, fqdn, fqdn, fqdn, fqdn, fqdn, fqdn, fqdn, extra.String()))
}
