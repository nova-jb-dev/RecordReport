package stage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

type testEnv struct {
	t        *testing.T
	ctx      context.Context
	clk      *clock.FakeClock
	st       *store.Store
	dnsSrv   *fakedns.Server
	resolver dnsx.Resolver
	key2048  string
}

func newTestEnv(t *testing.T, startUTC time.Time, localLoc *time.Location) *testEnv {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(startUTC, localLoc)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "recordreport.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	t.Cleanup(srv.Close)

	res := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       150 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(_ string, isTCP bool) string {
			if isTCP {
				return srv.TCPAddr()
			}
			return srv.UDPAddr()
		},
	})

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pub key: %v", err)
	}

	return &testEnv{
		t:        t,
		ctx:      ctx,
		clk:      clk,
		st:       st,
		dnsSrv:   srv,
		resolver: res,
		key2048:  base64.StdEncoding.EncodeToString(der),
	}
}

func (e *testEnv) seedHealthyM365DNS(fqdn, dmarcVal string) {
	e.t.Helper()
	for _, z := range []string{fqdn, "outlook.com", "onmicrosoft.com"} {
		e.dnsSrv.SetNS(z, "ns1.dns.example", "ns2.dns.example")
	}
	e.dnsSrv.SetNS("dns.example", "ns1.dns.example", "ns2.dns.example")
	e.dnsSrv.SetA("ns1.dns.example", "192.0.2.53")
	e.dnsSrv.SetA("ns2.dns.example", "192.0.2.54")

	e.dnsSrv.SetMX(fqdn, strings.ReplaceAll(fqdn, ".", "-")+".mail.protection.outlook.com")
	e.dnsSrv.SetTXTString(fqdn, "v=spf1 include:spf.protection.outlook.com -all")
	e.dnsSrv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")

	dash := strings.ReplaceAll(fqdn, ".", "-")
	e.dnsSrv.SetCNAME("selector1._domainkey."+fqdn, "selector1-"+dash+"._domainkey.tenant.onmicrosoft.com")
	e.dnsSrv.SetCNAME("selector2._domainkey."+fqdn, "selector2-"+dash+"._domainkey.tenant.onmicrosoft.com")
	e.dnsSrv.SetTXTString("selector1-"+dash+"._domainkey.tenant.onmicrosoft.com", "v=DKIM1; k=rsa; p="+e.key2048)
	e.dnsSrv.SetTXTString("selector2-"+dash+"._domainkey.tenant.onmicrosoft.com", "v=DKIM1; k=rsa; p="+e.key2048)
	if dmarcVal != "" {
		e.dnsSrv.SetTXTString("_dmarc."+fqdn, dmarcVal)
	} else {
		e.dnsSrv.Delete("_dmarc."+fqdn, dns.TypeTXT)
	}
}

func (e *testEnv) seedM365RDNS(ip string) {
	e.t.Helper()
	_ = e.st.UpsertIPRDNS(e.ctx, store.IPRDNSCache{
		IP:           ip,
		PTRHostname:  "mail-lon.outbound.protection.outlook.com",
		Confirmed:    true,
		OrgDomain:    "outlook.com",
		ProviderName: "Microsoft 365",
	})
}

func makeDailyReport(repID, fqdn, pubP string, day time.Time, rows []report.ParsedRow) report.ParsedReport {
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).Unix()
	end := start + 86400
	return report.ParsedReport{
		OrgName:        "receiver.example",
		OrgEmail:       "postmaster@receiver.example",
		ReportID:       repID,
		PolicyDomain:   fqdn,
		BeginTS:        start,
		EndTS:          end,
		PublishedP:     pubP,
		PublishedSP:    pubP,
		PublishedADKIM: "r",
		PublishedASPF:  "r",
		SchemaFormat:   "rfc9990",
		Rows:           rows,
	}
}

func m365PassRow(fqdn, headerFrom string, count int64) report.ParsedRow {
	if headerFrom == "" {
		headerFrom = fqdn
	}
	return report.ParsedRow{
		SourceIP:     "192.0.2.10",
		Count:        count,
		Disposition:  "pass",
		EvalDKIM:     "pass",
		EvalSPF:      "pass",
		HeaderFrom:   headerFrom,
		EnvelopeFrom: headerFrom,
		AuthDKIM:     []report.AuthDKIM{{Domain: fqdn, Selector: "selector1", Result: "pass"}},
		AuthSPF:      []report.AuthSPF{{Domain: headerFrom, Scope: "mfrom", Result: "pass"}},
	}
}

func TestB3_QuietGenuineSenderFallbackAndVerdictNote(t *testing.T) {
	// Clock: 2026-12-20T12:00Z.
	// 30-day window (no today report): 2026-11-20 .. 2026-12-19.
	// Last 14 report days: 2026-12-06 .. 2026-12-19 (14 consecutive days with daily reports).
	env := newTestEnv(t, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")
	// Empty reverse-name cache at import time (Smaller Point 6).
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")

	dom, err := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}
	// Backdate stage tenure to 35 days ago.
	stageStart := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	if err != nil {
		t.Fatalf("apply check: %v", err)
	}
	dom = res.Domain
	dom.StageSince = &stageStart
	if err := env.st.UpdateDomain(env.ctx, dom); err != nil {
		t.Fatalf("update domain: %v", err)
	}

	// 1. Quiet genuine sender "invoicing.example" last seen on 12 Nov (>30 days ago!).
	oldDay := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	oldInvRow := report.ParsedRow{
		SourceIP:     "198.51.100.20",
		Count:        10,
		Disposition:  "none",
		EvalDKIM:     "pass",
		EvalSPF:      "fail",
		HeaderFrom:   "northgate.example",
		EnvelopeFrom: "bounce.invoicing.example",
		AuthDKIM: []report.AuthDKIM{
			{Domain: "northgate.example", Selector: "inv1", Result: "pass"},
			{Domain: "invoicing.example", Selector: "s1", Result: "pass"},
		},
		AuthSPF: []report.AuthSPF{{Domain: "bounce.invoicing.example", Result: "pass"}},
	}
	if _, _, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport("old-inv", dom.FQDN, "none", oldDay, []report.ParsedRow{oldInvRow})); err != nil {
		t.Fatalf("ingest old invoicing report: %v", err)
	}

	// 2. Monthly sender "payroll.example" seen ONLY on 25 Nov (inside last 30 days, OUTSIDE last 14 report days!)
	//    Initially with 50% DMARC failure (5 pass, 5 fail) -> MUST FAIL Rule 4 via B3 30-day fallback!
	day25Nov := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	payrollPass := report.ParsedRow{
		SourceIP:     "198.51.100.30",
		Count:        5,
		Disposition:  "none",
		EvalDKIM:     "pass",
		EvalSPF:      "fail",
		HeaderFrom:   "northgate.example",
		EnvelopeFrom: "bounce.payroll.example",
		AuthDKIM: []report.AuthDKIM{
			{Domain: "northgate.example", Selector: "pay1", Result: "pass"},
			{Domain: "payroll.example", Selector: "s1", Result: "pass"},
		},
		AuthSPF: []report.AuthSPF{{Domain: "bounce.payroll.example", Result: "pass"}},
	}
	payrollFail := report.ParsedRow{
		SourceIP:     "198.51.100.30",
		Count:        5,
		Disposition:  "none",
		EvalDKIM:     "fail",
		EvalSPF:      "fail",
		HeaderFrom:   "northgate.example",
		EnvelopeFrom: "bounce.payroll.example",
		AuthDKIM: []report.AuthDKIM{
			{Domain: "payroll.example", Selector: "s1", Result: "pass"},
		},
		AuthSPF: []report.AuthSPF{{Domain: "bounce.payroll.example", Result: "pass"}},
	}

	// Import 26 daily reports from 24 Nov to 19 Dec (all M365 passing; 25 Nov includes payroll).
	var importedIPs []string
	for i := 0; i < 26; i++ {
		d := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i)
		rows := []report.ParsedRow{m365PassRow(dom.FQDN, dom.FQDN, 10)}
		if d.Equal(day25Nov) {
			rows = append(rows, payrollPass, payrollFail)
		}
		_, rIPs, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport(fmt.Sprintf("rep-%d", i), dom.FQDN, "none", d, rows))
		if err != nil {
			t.Fatalf("ingest day %d: %v", i, err)
		}
		importedIPs = append(importedIPs, rIPs...)
	}
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, importedIPs)

	// Merge payroll's matching & non-matching identities or mark both genuine?
	// Wait: B1 separates matching vs non-matching! Let's simulate the user merging payroll's failing rows
	// into one "Payroll" sender (or having a failing genuine sender with 0 messages in last 14 days).
	senders, err := env.st.ListSenders(env.ctx, dom.ID)
	if err != nil {
		t.Fatalf("list senders: %v", err)
	}
	var payrollMatchID, payrollNoMatchID int64
	for _, s := range senders {
		if strings.HasPrefix(s.DisplayName, "payroll.example") {
			if s.IsMatching {
				payrollMatchID = s.ID
			} else {
				payrollNoMatchID = s.ID
			}
		}
		if _, err := env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine"); err != nil {
			t.Fatalf("classify %s: %v", s.DisplayName, err)
		}
	}
	if payrollMatchID == 0 || payrollNoMatchID == 0 {
		t.Fatalf("expected both matching and non-matching payroll senders, got %+v", senders)
	}
	// Rename invoicing sender to "Invoicing" so the B3 note reads cleanly.
	for _, s := range senders {
		if strings.HasPrefix(s.DisplayName, "invoicing.example") {
			_ = env.st.UpdateSenderDisplay(env.ctx, s.ID, "Invoicing", s.DetailText, true, "", "")
		}
	}
	// Merge payroll non-matching into payroll matching so Payroll has 50% pass rate on 25 Nov (0 msgs in last 14 days!).
	if err := env.st.MergeSenders(env.ctx, dom.ID, payrollMatchID, []int64{payrollNoMatchID}); err != nil {
		t.Fatalf("merge payroll: %v", err)
	}

	eval, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("evaluate gate: %v", err)
	}

	// Assert B3 part 1: Payroll had 0 emails in last 14 report days, fell back to 30-day window, and BLOCKED Rule 4!
	if eval.Rules[3].Passed {
		t.Fatalf("expected Rule 4 to FAIL via B3 30-day fallback for failing monthly payroll sender, got passed! eval=%+v", eval)
	}
	if len(eval.FailingGenuineSenders) != 1 || eval.FailingGenuineSenders[0].WindowUsed != "last 30 days" {
		t.Fatalf("expected Payroll evaluated over 'last 30 days', got %+v", eval.FailingGenuineSenders)
	}

	// Assert B3 part 2: Invoicing (last seen 12 Nov, >30 days ago) did NOT block and emitted "Invoicing: Not seen since 12 Nov"!
	foundQuietNote := false
	for _, note := range eval.QuietSenderNotes {
		if note == "Invoicing: Not seen since 12 Nov" {
			foundQuietNote = true
		}
	}
	if !foundQuietNote {
		t.Fatalf("expected B3 quiet sender note %q, got %+v", "Invoicing: Not seen since 12 Nov", eval.QuietSenderNotes)
	}

	// Now mark Payroll as not_ours (or fix it) so only M365 + quiet Invoicing remain genuine -> Gate MUST PASS!
	if _, err := env.st.SetSenderDecision(env.ctx, dom.ID, payrollMatchID, "not_ours"); err != nil {
		t.Fatalf("reclassify payroll: %v", err)
	}
	eval2, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("evaluate gate 2: %v", err)
	}
	if !eval2.AllPassed || !eval2.CanMoveForward {
		t.Fatalf("quiet genuine sender (>30d) must NOT block move-forward; got rules=%+v", eval2.Rules)
	}
	if len(eval2.QuietSenderNotes) != 1 || eval2.QuietSenderNotes[0] != "Invoicing: Not seen since 12 Nov" {
		t.Fatalf("expected quiet sender note preserved when gate passes, got %+v", eval2.QuietSenderNotes)
	}
}

func TestB7_InheritedSubdomainHasNoGateRecordOrReview(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("parent.example", "v=DMARC1; p=quarantine; sp=reject; rua=mailto:quarantine@parent.example")
	// Set SPF/DKIM on sub.parent.example, but NO _dmarc.sub.parent.example -> inherits from parent.example!
	env.seedHealthyM365DNS("sub.parent.example", "")
	env.dnsSrv.SetNS("sub.parent.example", "ns1.dns.example", "ns2.dns.example")

	dom, err := env.st.CreateDomain(env.ctx, 0, "sub.parent.example", "sub.parent.example")
	if err != nil {
		t.Fatalf("create subdomain: %v", err)
	}
	// Pre-create an open review to confirm ApplyCheckToDomain closes it when inheritance is detected.
	if _, err := env.st.UpsertOpenReview(env.ctx, dom.ID, "11111111-1111-4111-8111-111111111111@recordreport.local", "2026-07-10", 1, "", ""); err != nil {
		t.Fatalf("seed open review: %v", err)
	}

	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	if !out.DMARC.Inherited || out.DMARC.ManagedByParent != "parent.example" || out.DMARC.EffectivePolicy != "reject" {
		t.Fatalf("expected inherited sp=reject from parent.example, got %+v", out.DMARC)
	}

	applied, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	if err != nil {
		t.Fatalf("apply check: %v", err)
	}
	dom = applied.Domain
	if dom.ManagedByParent != "parent.example" {
		t.Fatalf("expected ManagedByParent=parent.example, got %q", dom.ManagedByParent)
	}
	if applied.Review != nil {
		t.Fatalf("inherited subdomain must NOT create a review, got %+v", applied.Review)
	}
	if _, hasOpen, err := env.st.GetOpenReview(env.ctx, dom.ID); err != nil || hasOpen {
		t.Fatalf("expected pre-existing open review to be closed for inherited subdomain, hasOpen=%v err=%v", hasOpen, err)
	}
	if next, ok := NextStageFor(dom); ok || next != "" {
		t.Fatalf("expected no next stage for inherited subdomain, got %q (%v)", next, ok)
	}
	if _, ok := BuildRollbackRecord(dom, *out.DMARC.Parsed, true); ok {
		t.Fatal("expected no rollback record for inherited subdomain")
	}

	gate, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("evaluate gate: %v", err)
	}
	if gate.Applicable || len(gate.Rules) != 0 || gate.ManagedByParent != "parent.example" {
		t.Fatalf("expected non-applicable gate with 0 rules for inherited subdomain, got %+v", gate)
	}
	if !strings.Contains(gate.NotApplicableReason, "Managed by parent.example") {
		t.Fatalf("expected 'Managed by parent.example' reason, got %q", gate.NotApplicableReason)
	}
}

func TestGate_ExactBoundariesAndSubdomainAndDKIMOnlyReject(t *testing.T) {
	// Test exact boundaries:
	// - Rule 1: 29 days FAIL vs 30 days PASS
	// - Rule 2: 24 covered days FAIL vs 25 covered days PASS
	// - Rule 3: B2 forwarded copy via Genuine M365 does NOT fail Rule 3; unmarked non-exempt sender FAILS Rule 3
	// - Rule 4: 97.9% (979/1000) FAIL vs 98.0% (980/1000) PASS; genuine subdomain rows included; SPF-only genuine blocks Reject
	// - Low volume: 99 genuine msgs warns vs 100 genuine msgs no warning
	env := newTestEnv(t, time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")
	// Configure PTR/A in fakedns (empty cache at import time per F1 & Smaller Point 6).
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")
	env.dnsSrv.SetPTR("77.113.0.203.in-addr.arpa", "relay.forwarder.example")
	env.dnsSrv.SetA("relay.forwarder.example", "203.0.113.77")

	dom, err := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	applied, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	if err != nil {
		t.Fatalf("apply check: %v", err)
	}
	dom = applied.Domain

	// Set stage_since = 29 days ago (2026-04-02T12:00Z).
	d29 := time.Date(2026, 4, 2, 12, 0, 0, 0, time.UTC)
	dom.StageSince = &d29
	_ = env.st.UpdateDomain(env.ctx, dom)

	// Ingest 24 daily reports (2026-04-07 .. 2026-04-30), total 99 genuine messages (23*4 + 7 = 99),
	// PLUS a forwarded copy via M365 selector1 from external IP (B2 exemption test).
	var importedIPs []string
	for i := 0; i < 24; i++ {
		day := time.Date(2026, 4, 7, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i)
		cnt := int64(4)
		if i == 23 {
			cnt = 7
		}
		rows := []report.ParsedRow{m365PassRow(dom.FQDN, dom.FQDN, cnt)}
		if i == 10 {
			rows = append(rows, report.ParsedRow{
				SourceIP:     "203.0.113.77",
				Count:        3,
				Disposition:  "pass",
				EvalDKIM:     "pass",
				EvalSPF:      "fail",
				HeaderFrom:   dom.FQDN,
				EnvelopeFrom: "forwarder.example",
				AuthDKIM:     []report.AuthDKIM{{Domain: dom.FQDN, Selector: "selector1", Result: "pass"}},
				AuthSPF:      []report.AuthSPF{{Domain: "forwarder.example", Result: "pass"}},
			})
		}
		_, ips, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport(fmt.Sprintf("r-%d", i), dom.FQDN, "none", day, rows))
		if err != nil {
			t.Fatalf("ingest %d: %v", i, err)
		}
		importedIPs = append(importedIPs, ips...)
	}
	// Run post-import FCrDNS enrichment & atomic regrouping (F1).
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, importedIPs)

	// Mark ONLY Microsoft 365 genuine; leave the "Forwarded copies" sender UNMARKED (B2 exempt!).
	senders, _ := env.st.ListSenders(env.ctx, dom.ID)
	var m365ID int64
	for _, s := range senders {
		if s.DisplayName == "Microsoft 365" {
			m365ID = s.ID
			_, _ = env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine")
		}
	}
	if m365ID == 0 {
		t.Fatal("expected Microsoft 365 sender")
	}

	eval, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("eval 1: %v", err)
	}
	if eval.Rules[0].Passed || eval.DaysAtStage != 29 {
		t.Errorf("Rule 1 at 29 days should FAIL, got passed=%v days=%d", eval.Rules[0].Passed, eval.DaysAtStage)
	}
	if eval.Rules[1].Passed || eval.CoveredDaysIn30 != 24 {
		t.Errorf("Rule 2 at 24 days should FAIL, got passed=%v covered=%d", eval.Rules[1].Passed, eval.CoveredDaysIn30)
	}
	if !eval.Rules[2].Passed {
		t.Errorf("Rule 3 should PASS (B2 forwarded copy via Genuine M365 exempt!), got unclassified=%+v", eval.UnclassifiedSenders)
	}
	if !eval.LowVolumeWarning || eval.GenuineMessages30d != 99 {
		t.Errorf("expected LowVolumeWarning=true at 99 genuine messages, got warn=%v count=%d", eval.LowVolumeWarning, eval.GenuineMessages30d)
	}

	// Now push stage_since to exactly 30 days ago (2026-04-01T12:00Z) and add the 25th covered day with 1 more message -> 100 total!
	d30 := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	dom.StageSince = &d30
	_ = env.st.UpdateDomain(env.ctx, dom)
	day25 := time.Date(2026, 4, 6, 0, 0, 0, 0, time.UTC)
	if _, _, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport("r-25", dom.FQDN, "none", day25, []report.ParsedRow{m365PassRow(dom.FQDN, dom.FQDN, 1)})); err != nil {
		t.Fatalf("ingest day 25: %v", err)
	}

	eval2, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("eval 2: %v", err)
	}
	if !eval2.AllPassed || eval2.DaysAtStage != 30 || eval2.CoveredDaysIn30 != 25 || eval2.LowVolumeWarning || eval2.GenuineMessages30d != 100 {
		t.Fatalf("expected all 5 rules PASS and no low-volume warning at exact thresholds (30d/25cov/100msgs), got %+v", eval2)
	}

	// Test Rule 4 exact pass rate boundary (97.9% FAIL vs 98.0% PASS) using subdomain traffic on a genuine sender!
	// Move domain to Quarantine first so we can also verify SPF-only genuine sender blocks Reject!
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example")
	outQ := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resQ, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outQ, DefaultSettings())
	dom = resQ.Domain
	dom.StageSince = &d30
	_ = env.st.UpdateDomain(env.ctx, dom)

	// Add a genuine subdomain sender "mailer.example" with 979 passing + 21 failing = 97.9% DMARC pass (subdomain header_from!).
	subDay := time.Date(2026, 4, 29, 0, 0, 0, 0, time.UTC)
	rowPass979 := report.ParsedRow{
		SourceIP:     "198.51.100.55",
		Count:        979,
		Disposition:  "pass",
		EvalDKIM:     "fail", // SPF-only aligned!
		EvalSPF:      "pass",
		HeaderFrom:   "app.northgate.example",
		EnvelopeFrom: "app.northgate.example",
		AuthSPF:      []report.AuthSPF{{Domain: "app.northgate.example", Result: "pass"}},
	}
	rowFail21 := report.ParsedRow{
		SourceIP:     "198.51.100.55",
		Count:        21,
		Disposition:  "quarantine",
		EvalDKIM:     "fail",
		EvalSPF:      "fail",
		HeaderFrom:   "app.northgate.example",
		EnvelopeFrom: "app.northgate.example",
		AuthSPF:      []report.AuthSPF{{Domain: "app.northgate.example", Result: "fail"}},
	}
	if _, _, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport("sub-979", dom.FQDN, "quarantine", subDay, []report.ParsedRow{rowPass979, rowFail21})); err != nil {
		t.Fatalf("ingest sub-979: %v", err)
	}
	senders, _ = env.st.ListSenders(env.ctx, dom.ID)
	var spfOnlyMatch, spfOnlyFail int64
	for _, s := range senders {
		if s.DisplayName == "198.51.100.55" {
			if s.IsMatching {
				spfOnlyMatch = s.ID
			} else {
				spfOnlyFail = s.ID
			}
		}
	}
	_ = env.st.MergeSenders(env.ctx, dom.ID, spfOnlyMatch, []int64{spfOnlyFail})
	_, _ = env.st.SetSenderDecision(env.ctx, dom.ID, spfOnlyMatch, "genuine")

	eval979, _ := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if eval979.Rules[3].Passed || len(eval979.FailingGenuineSenders) == 0 {
		t.Fatalf("expected 97.9%% genuine subdomain sender to FAIL Rule 4, got %+v", eval979)
	}

	// Add 50 more passing SPF-only messages (1029/1050 = 98.0% exact DMARC pass!) -> DMARC passes,
	// BUT aligned DKIM is 0% -> MUST STILL FAIL Rule 4 for Reject (DKIMBlockedSenders)!
	rowPass50 := rowPass979
	rowPass50.Count = 50
	if _, _, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport("sub-50", dom.FQDN, "quarantine", subDay, []report.ParsedRow{rowPass50})); err != nil {
		t.Fatalf("ingest sub-50: %v", err)
	}
	evalDKIMBlock, _ := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if len(evalDKIMBlock.FailingGenuineSenders) != 0 {
		t.Fatalf("at exact 98.0%% (1029/1050), DMARC pass rate should pass; got failing=%+v", evalDKIMBlock.FailingGenuineSenders)
	}
	if evalDKIMBlock.Rules[3].Passed || len(evalDKIMBlock.DKIMBlockedSenders) != 1 {
		t.Fatalf("before Reject, SPF-only genuine sender MUST be blocked by aligned DKIM rule; got %+v", evalDKIMBlock)
	}
}

func TestC7_Rule5UsesUserLocalDate(t *testing.T) {
	// User is in BST (UTC+1).
	// Check runs at 2026-06-15T22:30:00Z (which is 2026-06-15 23:30 local).
	// Clock then moves to 2026-06-15T23:30:00Z (still 2026-06-15 in UTC, but 2026-06-16 00:30 local!).
	// C7: Rule 5 MUST fail because today in the user's local timezone is 2026-06-16!
	bst := time.FixedZone("BST", 3600)
	env := newTestEnv(t, time.Date(2026, 6, 15, 22, 30, 0, 0, time.UTC), bst)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	dom = res.Domain

	// Same local day -> Rule 5 passes.
	r5SameDay := evaluateRule5(env.ctx, env.st, env.clk, dom)
	if !r5SameDay.Passed {
		t.Fatalf("expected Rule 5 PASS on same local date, got %+v", r5SameDay)
	}

	// Advance 1 hour -> 23:30 UTC (still 15 June UTC) = 00:30 BST (16 June local!) -> Rule 5 MUST FAIL.
	env.clk.Advance(time.Hour)
	r5NextLocalDay := evaluateRule5(env.ctx, env.st, env.clk, dom)
	if r5NextLocalDay.Passed {
		t.Fatalf("C7 violation: expected Rule 5 FAIL after local midnight even though UTC date is unchanged: %+v", r5NextLocalDay)
	}
}

func TestBackdating_SevenVsEightDayGapAndTestingPctExcluded(t *testing.T) {
	obs := time.Date(2026, 5, 30, 12, 0, 0, 0, time.UTC)
	mkRep := func(day time.Time, p, testing string, pct *int) store.Report {
		start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).Unix()
		return store.Report{
			BeginTS:          start,
			EndTS:            start + 86400,
			PublishedP:       p,
			PublishedTesting: testing,
			PublishedPct:     pct,
		}
	}

	// Case 1: Exactly 7-day gap (days 22..28 empty = 7 days) between May 29 and May 21 -> bridges gap to May 21!
	reps7 := []store.Report{
		mkRep(time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC), "quarantine", "", nil),
		mkRep(time.Date(2026, 5, 21, 0, 0, 0, 0, time.UTC), "quarantine", "", nil),
	}
	since7, src7 := ComputeStageSince(reps7, StageQuarantine, obs, 7)
	if src7 != "reports" || since7.Format("2006-01-02") != "2026-05-21" {
		t.Fatalf("7-day gap should bridge to 2026-05-21, got %s (%s)", since7.Format("2006-01-02"), src7)
	}

	// Case 2: 8-day gap (days 21..28 empty = 8 days) between May 29 and May 20 -> BREAKS at May 29!
	reps8 := []store.Report{
		mkRep(time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC), "quarantine", "", nil),
		mkRep(time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC), "quarantine", "", nil),
	}
	since8, src8 := ComputeStageSince(reps8, StageQuarantine, obs, 7)
	if src8 != "reports" || since8.Format("2006-01-02") != "2026-05-29" {
		t.Fatalf("8-day gap should break at 2026-05-29, got %s (%s)", since8.Format("2006-01-02"), src8)
	}

	// Case 3 (Section A): testing=y or pct=50 breaks quarantine backdating!
	pct50 := 50
	repsTesting := []store.Report{
		mkRep(time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC), "quarantine", "n", nil),
		mkRep(time.Date(2026, 5, 28, 0, 0, 0, 0, time.UTC), "quarantine", "y", nil), // testing=y breaks!
		mkRep(time.Date(2026, 5, 27, 0, 0, 0, 0, time.UTC), "quarantine", "n", nil),
	}
	sinceT, _ := ComputeStageSince(repsTesting, StageQuarantine, obs, 7)
	if sinceT.Format("2006-01-02") != "2026-05-29" {
		t.Fatalf("testing=y report must break backdating, got %s", sinceT.Format("2006-01-02"))
	}

	repsPct := []store.Report{
		mkRep(time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC), "quarantine", "", nil),
		mkRep(time.Date(2026, 5, 28, 0, 0, 0, 0, time.UTC), "quarantine", "", &pct50), // pct<100 breaks!
		mkRep(time.Date(2026, 5, 27, 0, 0, 0, 0, time.UTC), "quarantine", "", nil),
	}
	sinceP, _ := ComputeStageSince(repsPct, StageQuarantine, obs, 7)
	if sinceP.Format("2006-01-02") != "2026-05-29" {
		t.Fatalf("pct<100 report must break backdating, got %s", sinceP.Format("2006-01-02"))
	}
}

func TestC8_ExternalPolicyAdvanceAndRegressionAndTransientPreservation(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	out1 := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res1, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out1, DefaultSettings())
	if err != nil {
		t.Fatalf("initial check: %v", err)
	}
	dom = res1.Domain
	if dom.CurrentStage != StageMonitor || dom.LastGoodCheckID == nil {
		t.Fatalf("expected Monitor stage with LastGoodCheckID, got %+v", dom)
	}
	goodCheckID := *dom.LastGoodCheckID

	// Transient SERVFAIL -> MUST NOT overwrite LastGoodCheckID or stage!
	env.dnsSrv.Set("_dmarc.northgate.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeServerFailure})
	outErr := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resErr, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outErr, DefaultSettings())
	if err != nil {
		t.Fatalf("apply transient error: %v", err)
	}
	dom = resErr.Domain
	if dom.CurrentStage != StageMonitor || *dom.LastGoodCheckID != goodCheckID {
		t.Fatalf("transient error must preserve LastGoodCheckID (%d) and stage (monitor), got stage=%s good=%v", goodCheckID, dom.CurrentStage, dom.LastGoodCheckID)
	}

	// C8: Someone changed live DNS directly from none -> reject outside the app!
	// Must ACCEPT Reject, log stage_changed_external in history, and schedule a 3-month review.
	env.clk.Advance(2 * 24 * time.Hour)
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:quarantine@northgate.example")
	outExt := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resExt, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outExt, DefaultSettings())
	if err != nil {
		t.Fatalf("apply external jump: %v", err)
	}
	dom = resExt.Domain
	if dom.CurrentStage != StageReject || !resExt.ExternalAdvance || resExt.Review == nil || resExt.Review.CadenceMonths != 3 {
		t.Fatalf("C8: expected external jump none->reject accepted with 3-month review, got %+v", resExt)
	}

	// Regression: someone accidentally downgrades live DNS to p=none -> flags regression and logs history.
	env.clk.Advance(24 * time.Hour)
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")
	outReg := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resReg, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outReg, DefaultSettings())
	if err != nil {
		t.Fatalf("apply regression: %v", err)
	}
	dom = resReg.Domain
	if !resReg.RegressionDetected || !dom.RegressionFlagged || dom.CurrentStage != StageMonitor {
		t.Fatalf("expected regression flagged on drop to Monitor, got %+v", resReg)
	}
}

func TestRecordBuilder_NPChecksSubdomainOmitAndSemanticConfirmation(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; adkim=s; aspf=r; rua=mailto:quarantine@northgate.example!10m; ruf=mailto:forensic@northgate.example!5m; fo=1; pct=100; rf=afrf; ri=86400")
	// Real subdomain exists (NODATA on A, TXT exists -> name exists!).
	env.dnsSrv.SetTXTString("mail.northgate.example", "v=spf1 -all")
	// Non-existent subdomain returns NXDOMAIN (default in fakedns when unset!).
	// Failing subdomain returns SERVFAIL.
	env.dnsSrv.Set("broken.northgate.example", dns.TypeA, fakedns.Response{Rcode: dns.RcodeServerFailure})

	dom := store.Domain{FQDN: "northgate.example", CurrentStage: StageQuarantine, TargetPolicy: StageReject}
	cur, ok := dmarc.ParseRecord("v=DMARC1; p=quarantine; sp=quarantine; adkim=s; aspf=r; rua=mailto:quarantine@northgate.example!10m; ruf=mailto:forensic@northgate.example!5m; fo=1; pct=100; rf=afrf; ri=86400")
	if !ok {
		t.Fatal("parse current failed")
	}

	// 1. Existing genuine subdomain (NODATA on A) -> includes np=reject, strips !10m/!5m, drops pct/rf/ri, keeps adkim/aspf/ruf/fo!
	sug := BuildNextRecord(env.ctx, env.resolver, dom, cur, false, StageReject, []string{"mail.northgate.example"})
	want := "v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:quarantine@northgate.example; adkim=s; aspf=r; ruf=mailto:forensic@northgate.example; fo=1"
	if sug.Value != want {
		t.Fatalf("BuildNextRecord (existing sub):\ngot:  %s\nwant: %s", sug.Value, want)
	}
	if sug.NPOmittedReason != "" {
		t.Fatalf("unexpected NPOmittedReason: %s", sug.NPOmittedReason)
	}

	// 2. Non-existent genuine subdomain (NXDOMAIN) -> omits np=reject with explanation!
	sugNX := BuildNextRecord(env.ctx, env.resolver, dom, cur, false, StageReject, []string{"ghost.northgate.example"})
	if strings.Contains(sugNX.Value, "np=") || !strings.Contains(sugNX.NPOmittedReason, "ghost.northgate.example") {
		t.Fatalf("expected np omitted for NXDOMAIN genuine sub, got val=%q reason=%q", sugNX.Value, sugNX.NPOmittedReason)
	}

	// 3. DNS lookup failure (SERVFAIL) -> omits np=reject with explanation!
	sugErr := BuildNextRecord(env.ctx, env.resolver, dom, cur, false, StageReject, []string{"broken.northgate.example"})
	if strings.Contains(sugErr.Value, "np=") || !strings.Contains(sugErr.NPOmittedReason, "broken.northgate.example") {
		t.Fatalf("expected np omitted on DNS error, got val=%q reason=%q", sugErr.Value, sugErr.NPOmittedReason)
	}

	// 4. Subdomain below Organisational Domain (Section A / RFC 9989 §4.7) -> omits BOTH sp= and np=!
	subDom := store.Domain{FQDN: "shop.northgate.example", CurrentStage: StageQuarantine, TargetPolicy: StageReject}
	sugSub := BuildNextRecord(env.ctx, env.resolver, subDom, cur, true, StageReject, nil)
	if strings.Contains(sugSub.Value, "sp=") || strings.Contains(sugSub.Value, "np=") {
		t.Fatalf("subdomain below org domain must omit sp and np, got: %s", sugSub.Value)
	}

	// 5. Semantic confirmation: reordered tags, mixed case, leftover rf/ri/pct=100 -> ACCEPTED with Note!
	liveReordered, _ := dmarc.ParseRecord("v=DMARC1; RUA=MAILTO:QUARANTINE@NORTHGATE.EXAMPLE; P=REJECT; SP=REJECT; NP=REJECT; ADKIM=S; ASPF=R; FO=1; RUF=mailto:forensic@northgate.example; pct=100; rf=afrf; ri=3600")
	cmpOK := RecordsSemanticallyEqual(liveReordered, sug.Expected)
	if !cmpOK.Match || len(cmpOK.Notes) == 0 {
		t.Fatalf("expected semantic match with historic leftover note, got %+v", cmpOK)
	}

	// 6. Semantic confirmation REJECTS t=y and pct<100!
	liveTesting, _ := dmarc.ParseRecord(sug.Value + "; t=y")
	if cmp := RecordsSemanticallyEqual(liveTesting, sug.Expected); cmp.Match {
		t.Fatalf("t=y MUST be rejected by semantic confirmation: %+v", cmp)
	}
	livePct50, _ := dmarc.ParseRecord(sug.Value + "; pct=50")
	if cmp := RecordsSemanticallyEqual(livePct50, sug.Expected); cmp.Match {
		t.Fatalf("pct<100 MUST be rejected by semantic confirmation: %+v", cmp)
	}

	// 7. App must NEVER allow override jump from Monitor (none) -> Reject on non-parked domain!
	monDom := store.Domain{FQDN: "northgate.example", CurrentStage: StageMonitor, TargetPolicy: StageReject, IsParked: false}
	if err := ValidateMoveRequest(monDom, GateEvaluation{Applicable: true, NextStage: StageQuarantine, AllPassed: true}, StageReject, ConfirmOptions{Override: true, OverrideReason: "rushed"}); err == nil {
		t.Fatal("ValidateMoveRequest must NEVER allow none -> reject jump on non-parked domain")
	}
}

func TestParkedFastPathAndStayOneMonth(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	env.dnsSrv.SetNS("parked.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.SetNS("dns.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.SetA("ns1.dns.example", "192.0.2.53")
	env.dnsSrv.SetA("ns2.dns.example", "192.0.2.54")
	env.dnsSrv.SetTXTString("parked.example", "v=spf1 -all")
	env.dnsSrv.SetTXTString("_dmarc.parked.example", "v=DMARC1; p=none; rua=mailto:quarantine@parked.example")
	env.dnsSrv.SetMX("parked.example", "mail.parked.example")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "parked.example", "parked.example")
	dom.IsParked = true
	_ = env.st.UpdateDomain(env.ctx, dom)

	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN, IsParked: true})
	applied, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	if err != nil {
		t.Fatalf("apply parked check: %v", err)
	}
	dom = applied.Domain

	// Parked domain skips straight from Monitor (p=none) -> Reject without needing 30 days of reports!
	gate, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("eval parked gate: %v", err)
	}
	if !gate.ParkedFastPath || gate.NextStage != StageReject || !gate.CanMoveForward {
		t.Fatalf("expected parked fast-path straight to Reject ready immediately, got %+v", gate)
	}
	sug := BuildNextRecord(env.ctx, env.resolver, dom, *out.DMARC.Parsed, false, StageReject, nil)
	if sug.SPFRecord != "v=spf1 -all" || !strings.Contains(sug.Value, "p=reject; sp=reject; np=reject") {
		t.Fatalf("expected parked SPF + p=reject record, got %+v", sug)
	}

	// Test StayAtStageOneMonth requires reason, logs history, and sets next review 1 month later.
	if _, err := StayAtStageOneMonth(env.ctx, env.st, env.clk, dom, "   ", DefaultSettings()); err == nil {
		t.Fatal("StayAtStageOneMonth must require a non-empty reason")
	}
	rev, err := StayAtStageOneMonth(env.ctx, env.st, env.clk, dom, "Waiting for legacy billing system", DefaultSettings())
	if err != nil {
		t.Fatalf("StayAtStageOneMonth: %v", err)
	}
	if rev.DueDate != "2026-07-01" || rev.ICSSequence != 1 {
		t.Fatalf("expected due 2026-07-01 and seq=1, got %+v", rev)
	}
}

func TestF2_CombinedDKIMRateAndSiblingUnmatchedNotice(t *testing.T) {
	// Quarantine -> Reject: postwing.example passes aligned DKIM on 199/200 (99.5%) across its two rows,
	// AND when only its matching row is marked Genuine, SiblingNotices reports the unmatched email count.
	start := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, start, time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example")
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	dom = res.Domain

	env.clk.Advance(31 * 24 * time.Hour)
	pwPass := report.ParsedRow{
		SourceIP: "203.0.113.40", Count: 199, Disposition: "pass", EvalDKIM: "pass", EvalSPF: "fail", HeaderFrom: "northgate.example",
		AuthDKIM: []report.AuthDKIM{{Domain: "northgate.example", Selector: "pw1", Result: "pass"}, {Domain: "postwing.example", Selector: "s1", Result: "pass"}},
		AuthSPF:  []report.AuthSPF{{Domain: "bounce.postwing.example", Result: "pass"}},
	}
	pwFail := report.ParsedRow{
		SourceIP: "203.0.113.40", Count: 1, Disposition: "quarantine", EvalDKIM: "fail", EvalSPF: "fail", HeaderFrom: "northgate.example",
		AuthDKIM: []report.AuthDKIM{{Domain: "northgate.example", Selector: "pw1", Result: "fail"}},
		AuthSPF:  []report.AuthSPF{{Domain: "bounce.postwing.example", Result: "pass"}},
	}
	var ips []string
	for i := 0; i < 31; i++ {
		_, rIPs, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport(fmt.Sprintf("q-%d", i), dom.FQDN, "quarantine", start.AddDate(0, 0, i), []report.ParsedRow{m365PassRow(dom.FQDN, "", 20), pwPass, pwFail}))
		if err != nil {
			t.Fatal(err)
		}
		ips = append(ips, rIPs...)
	}
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, ips)

	// Mark only the matching rows Genuine first -> verify SiblingNotices reports 30 unmatched emails from postwing.example!
	senders, _ := env.st.ListSenders(env.ctx, dom.ID)
	var pwNoMatchID int64
	for _, s := range senders {
		if s.IsMatching {
			_, _ = env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine")
		} else {
			pwNoMatchID = s.ID
		}
	}
	outToday := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resToday, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outToday, DefaultSettings())
	dom = resToday.Domain

	gateUnmarked, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if len(gateUnmarked.SiblingNotices) != 1 || gateUnmarked.SiblingNotices[0].UnmatchedMessages != 30 {
		t.Fatalf("expected SiblingNotice with 30 unmatched emails for postwing.example, got %+v", gateUnmarked.SiblingNotices)
	}

	// Now mark the non-matching postwing row Genuine too -> combined aligned DKIM is 99.5% >= 98% -> Reject gate PASSES!
	_, _ = env.st.SetSenderDecision(env.ctx, dom.ID, pwNoMatchID, "genuine")
	gateBoth, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if !gateBoth.CanMoveForward || gateBoth.NextStage != StageReject {
		t.Fatalf("expected combined 99.5%% aligned DKIM to PASS Reject gate, got %+v", gateBoth)
	}
	if len(gateBoth.SiblingNotices) != 0 {
		t.Fatalf("expected 0 SiblingNotices once both rows are Genuine, got %+v", gateBoth.SiblingNotices)
	}
}

func TestF4_RegressionAlsoPreventsBackdatingPastWeakenedRecord(t *testing.T) {
	start := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, start, time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example")
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	dom = res.Domain

	env.clk.Advance(31 * 24 * time.Hour)
	var ips []string
	for i := 0; i < 31; i++ {
		_, rIPs, _, _ := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport(fmt.Sprintf("reg-%d", i), dom.FQDN, "quarantine", start.AddDate(0, 0, i), []report.ParsedRow{m365PassRow(dom.FQDN, "", 20)}))
		ips = append(ips, rIPs...)
	}
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, ips)
	senders, _ := env.st.ListSenders(env.ctx, dom.ID)
	for _, s := range senders {
		_, _ = env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine")
	}

	// Someone weakens live DNS from Quarantine -> Monitor -> regression detected!
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	outWeak := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resWeak, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outWeak, DefaultSettings())
	dom = resWeak.Domain
	if !resWeak.RegressionDetected {
		t.Fatal("expected regression detected when weakened to Monitor")
	}

	// Someone puts Quarantine back an hour later -> old reports from BEFORE the regression must NOT backdate the 30 days!
	env.clk.Advance(time.Hour)
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example")
	outRestore := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resRestore, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outRestore, DefaultSettings())
	dom = resRestore.Domain

	gate, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if gate.DaysAtStage != 0 || gate.CanMoveForward {
		t.Fatalf("after a weakened record regression, old reports must not backdate stage tenure: days=%d ready=%v", gate.DaysAtStage, gate.CanMoveForward)
	}
}

func TestF6_FailedLookupsBlockRule5AndMXStillUpdating(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@primary.example")
	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")

	// Case 1: _report._dmarc lookup returns SERVFAIL -> says "Couldn't check", not "being dropped", and FAILS Rule 5!
	env.dnsSrv.SetNS("primary.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.SetMX("primary.example", "primary-example.mail.protection.outlook.com")
	env.dnsSrv.Set("northgate.example._report._dmarc.primary.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeServerFailure})

	out1 := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res1, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out1, DefaultSettings())
	r5RUA := evaluateRule5(env.ctx, env.st, env.clk, res1.Domain)
	if r5RUA.Passed {
		t.Fatalf("F6: failed _report._dmarc lookup must NOT pass Rule 5: %+v", r5RUA)
	}

	// Case 2: SPF include returns SERVFAIL -> names include, says count is incomplete, and FAILS Rule 5!
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	env.dnsSrv.SetNS("busy.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.Set("_spf.busy.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeServerFailure})
	env.dnsSrv.SetTXTString("northgate.example", "v=spf1 include:spf.protection.outlook.com include:_spf.busy.example -all")

	out2 := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	if !out2.SPF.IncompleteCount {
		t.Fatalf("expected SPF.IncompleteCount=true on failed include lookup, got %+v", out2.SPF)
	}
	res2, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, res1.Domain, out2, DefaultSettings())
	r5SPF := evaluateRule5(env.ctx, env.st, env.clk, res2.Domain)
	if r5SPF.Passed {
		t.Fatalf("F6: incomplete SPF include lookup must NOT pass Rule 5: %+v", r5SPF)
	}

	// Case 3: Receiving RUA domain MX returns still_updating (2 NS disagree) -> says "Couldn't check", NOT "has no MX", and FAILS Rule 5!
	nsA, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer nsA.Close()
	nsB, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer nsB.Close()
	nsA.SetNS("recv.example", "ns1.recv.example", "ns2.recv.example")
	nsA.SetA("ns1.recv.example", "192.0.2.81")
	nsA.SetA("ns2.recv.example", "192.0.2.82")
	nsA.SetMX("recv.example", "mx1.recv.example")
	nsB.SetMX("recv.example", "mx2.recv.example") // Disagreement -> OutcomeStillUpdating!
	nsA.SetNS("northgate.example", "ns1.recv.example", "ns2.recv.example")
	nsA.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@recv.example")
	nsB.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@recv.example")

	disagreeRes := dnsx.New(dnsx.Config{
		CloudflareDoHURL: nsA.DoHURL(),
		GoogleDoHURL:     nsA.DoHURL(),
		UDPTimeout:       150 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(ip string, isTCP bool) string {
			if ip == "192.0.2.82" {
				if isTCP {
					return nsB.TCPAddr()
				}
				return nsB.UDPAddr()
			}
			if isTCP {
				return nsA.TCPAddr()
			}
			return nsA.UDPAddr()
		},
	})
	dmarcRes := dmarc.Check(env.ctx, disagreeRes, "northgate.example", dmarc.Options{})
	if len(dmarcRes.RUAChecks) != 1 || dmarcRes.RUAChecks[0].Status != "err" ||
		strings.Contains(dmarcRes.RUAChecks[0].Reason, "no MX") ||
		!strings.Contains(dmarcRes.RUAChecks[0].Reason, "Couldn't check") {
		t.Fatalf("F6: still_updating MX must say Couldn't check (not no MX), got %+v", dmarcRes.RUAChecks)
	}
}

func TestSettingsFirstUsualMailboxUsedInHintsAndSuggestedRecord(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "") // Missing DMARC record

	if err := env.st.SetSetting(env.ctx, "usual_mailboxes", "dmarc-agg,security"); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadSettings(env.ctx, env.st)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultReportMailbox() != "dmarc-agg" {
		t.Fatalf("expected DefaultReportMailbox=dmarc-agg, got %q", cfg.DefaultReportMailbox())
	}

	// 1. DMARC check hint uses first usual mailbox from Settings (not hardcoded quarantine@).
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{
		FQDN:           "northgate.example",
		UsualMailboxes: cfg.UsualMailboxes,
	})
	foundHint := false
	for _, f := range out.Findings {
		if strings.Contains(f.ActionHint, "mailto:dmarc-agg@northgate.example") {
			foundHint = true
		}
		if strings.Contains(f.ActionHint, "quarantine@") {
			t.Fatalf("hint must not hardcode quarantine@ when Settings sets dmarc-agg: %+v", f)
		}
	}
	if !foundHint {
		t.Fatalf("expected missing DMARC hint to use dmarc-agg@northgate.example, got %+v", out.Findings)
	}

	// 2. SuggestNextRecord uses first usual mailbox from Settings when no existing rua is set.
	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	sug, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, dmarc.Record{}, false, StageMonitor, cfg, ConfirmOptions{})
	if err != nil {
		t.Fatalf("SuggestNextRecord: %v", err)
	}
	if !strings.Contains(sug.Value, "rua=mailto:dmarc-agg@northgate.example") {
		t.Fatalf("expected suggested record to use dmarc-agg@northgate.example, got %q", sug.Value)
	}
}

func TestOverride_BlankReasonRefusedAndValidReasonSavedInHistory(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	dom = res.Domain

	// Only 0 days at Monitor and 0 reports -> gate fails Rules 1 & 2, low-volume warning set.
	// 1. Blank override reason MUST be refused by SuggestNextRecord.
	if _, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, *out.DMARC.Parsed, false, StageQuarantine, DefaultSettings(), ConfirmOptions{
		Override:       true,
		OverrideReason: "   ",
		LowVolumeAck:   true,
	}); err == nil {
		t.Fatal("expected SuggestNextRecord to refuse an override with a blank reason")
	}

	// 2. Direct ConfirmPublishedRecord with a blank override reason MUST also be refused.
	rawSug := BuildNextRecord(env.ctx, env.resolver, dom, *out.DMARC.Parsed, false, StageQuarantine, nil)
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", rawSug.Value)
	badConf, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, rawSug, DefaultSettings(), ConfirmOptions{
		Override:       true,
		OverrideReason: "",
		LowVolumeAck:   true,
	})
	if err == nil || badConf.Confirmed {
		t.Fatalf("expected ConfirmPublishedRecord to refuse blank override reason, got conf=%+v err=%v", badConf, err)
	}

	// Restore p=none briefly to run SuggestNextRecord with a valid reason, then publish and confirm on a later day!
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	wantReason := "Client requested early quarantine after active spoofing campaign"
	sug, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, *out.DMARC.Parsed, false, StageQuarantine, DefaultSettings(), ConfirmOptions{
		Override:       true,
		OverrideReason: wantReason,
		LowVolumeAck:   true,
	})
	if err != nil {
		t.Fatalf("SuggestNextRecord with valid override reason failed: %v", err)
	}

	env.dnsSrv.SetTXTString("_dmarc.northgate.example", sug.Value)
	env.clk.Advance(24 * time.Hour)
	conf, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, sug, DefaultSettings(), ConfirmOptions{})
	if err != nil || !conf.Confirmed || conf.Domain.CurrentStage != StageQuarantine {
		t.Fatalf("expected override confirmation to succeed, got conf=%+v err=%v", conf, err)
	}

	history, err := env.st.ListStageHistory(env.ctx, dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundReason := false
	for _, h := range history {
		if h.EventType == "override_confirmed" && h.Reason == wantReason && h.FromStage == StageMonitor && h.ToStage == StageQuarantine {
			foundReason = true
			break
		}
	}
	if !foundReason {
		t.Fatalf("expected override reason %q saved in stage_history, got %+v", wantReason, history)
	}
}

func TestUnconfirmedReportDestinationStopsMove(t *testing.T) {
	start := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, start, time.UTC)
	// Authorised third-party RUA destination that has NOT been confirmed by the user yet -> status "review".
	env.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:audit@thirdparty.example")
	env.dnsSrv.SetNS("thirdparty.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.SetMX("thirdparty.example", "mx.thirdparty.example")
	env.dnsSrv.SetTXTString("northgate.example._report._dmarc.thirdparty.example", "v=DMARC1")
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")

	dom, _ := env.st.CreateDomain(env.ctx, 0, "northgate.example", "northgate.example")
	outInit := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resInit, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outInit, DefaultSettings())
	dom = resInit.Domain

	env.clk.Advance(31 * 24 * time.Hour)
	var ips []string
	for i := 0; i < 31; i++ {
		_, rIPs, _, err := sender.IngestReport(env.ctx, env.st, dom, makeDailyReport(fmt.Sprintf("u-%d", i), dom.FQDN, "none", start.AddDate(0, 0, i), []report.ParsedRow{m365PassRow(dom.FQDN, "", 20)}))
		if err != nil {
			t.Fatal(err)
		}
		ips = append(ips, rIPs...)
	}
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, ips)
	senders, _ := env.st.ListSenders(env.ctx, dom.ID)
	for _, s := range senders {
		_, _ = env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine")
	}

	// Recheck today WITHOUT confirming audit@thirdparty.example -> Rule 5 MUST STOP the move!
	outUnconf := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	resUnconf, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outUnconf, DefaultSettings())
	dom = resUnconf.Domain

	gateBlocked, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if gateBlocked.CanMoveForward || gateBlocked.Rules[4].Passed {
		t.Fatalf("unconfirmed report destination must stop move (fail Rule 5), got %+v", gateBlocked)
	}

	// Once the user confirms audit@thirdparty.example and rechecks -> Rule 5 PASSES and domain can move!
	outConf := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{
		DomainID: dom.ID,
		FQDN:     dom.FQDN,
		ConfirmedDestinations: []dmarc.ConfirmedDest{{
			SourceOrgDomain:  "northgate.example",
			ReceivingAddress: "audit@thirdparty.example",
			ReceivingDomain:  "thirdparty.example",
			Kind:             "accepted_other",
		}},
	})
	resConf, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, outConf, DefaultSettings())
	dom = resConf.Domain

	gateOK, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if !gateOK.CanMoveForward || !gateOK.Rules[4].Passed {
		t.Fatalf("after confirming report destination, expected move-forward gate to pass, got %+v", gateOK)
	}
}

func TestH1_FixRecordsPolicyPreservationAndOverrides(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC), time.UTC)

	// 1. No DMARC record: override cannot bypass Fix records -> Monitor restriction.
	domNoDMARC, _ := env.st.CreateDomain(env.ctx, 0, "nodmarc.example", "nodmarc.example")
	env.seedHealthyM365DNS("nodmarc.example", "")
	domNoDMARC = reviewRecheck(t, env, domNoDMARC)
	for _, target := range []string{StageQuarantine, StageReject} {
		if _, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, domNoDMARC, dmarc.Record{}, false, target, DefaultSettings(), ConfirmOptions{
			Override:       true,
			OverrideReason: "trying to skip",
		}); err == nil {
			t.Fatalf("override must not bypass Fix records to %s", target)
		}
	}

	// 2. Fix records due to broken SPF, but live DMARC already has p=quarantine: keep quarantine, refuse none/reject.
	domQuar, _ := env.st.CreateDomain(env.ctx, 0, "quar-spf-broken.example", "quar-spf-broken.example")
	env.seedHealthyM365DNS("quar-spf-broken.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@quar-spf-broken.example")
	env.dnsSrv.SetTXTString("quar-spf-broken.example", "v=spf1 +all")
	outQ := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: domQuar.ID, FQDN: domQuar.FQDN})
	resQ, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, domQuar, outQ, DefaultSettings())
	domQuar = resQ.Domain
	if domQuar.CurrentStage != StageFixRecords {
		t.Fatalf("want Fix records, got %s", domQuar.CurrentStage)
	}
	for _, badTarget := range []string{StageMonitor, StageReject} {
		if _, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, domQuar, *outQ.DMARC.Parsed, false, badTarget, DefaultSettings(), ConfirmOptions{Override: true, OverrideReason: "override"}); err == nil {
			t.Fatalf("live p=quarantine must not suggest %s", badTarget)
		}
	}
	sugKeepQ, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, domQuar, *outQ.DMARC.Parsed, false, StageQuarantine, DefaultSettings(), ConfirmOptions{})
	if err != nil || sugKeepQ.TargetPolicy != "quarantine" {
		t.Fatalf("live p=quarantine should allow keeping quarantine, got sug=%+v err=%v", sugKeepQ, err)
	}

	// 3. Fix records due to broken SPF, live DMARC already has p=reject: keep reject, refuse none/quarantine.
	domRej, _ := env.st.CreateDomain(env.ctx, 0, "rej-spf-broken.example", "rej-spf-broken.example")
	env.seedHealthyM365DNS("rej-spf-broken.example", "v=DMARC1; p=reject; sp=reject; rua=mailto:quarantine@rej-spf-broken.example")
	env.dnsSrv.SetTXTString("rej-spf-broken.example", "v=spf1 +all")
	outR := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: domRej.ID, FQDN: domRej.FQDN})
	resR, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, domRej, outR, DefaultSettings())
	domRej = resR.Domain
	for _, badTarget := range []string{StageMonitor, StageQuarantine} {
		if _, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, domRej, *outR.DMARC.Parsed, false, badTarget, DefaultSettings(), ConfirmOptions{Override: true, OverrideReason: "override"}); err == nil {
			t.Fatalf("live p=reject must not suggest %s", badTarget)
		}
	}
	sugKeepR, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, domRej, *outR.DMARC.Parsed, false, StageReject, DefaultSettings(), ConfirmOptions{})
	if err != nil || sugKeepR.TargetPolicy != "reject" {
		t.Fatalf("live p=reject should allow keeping reject, got sug=%+v err=%v", sugKeepR, err)
	}

	// 4. Parked domain in Fix records keeps direct route to reject.
	domParked, _ := env.st.CreateDomain(env.ctx, 0, "parked-fix.example", "parked-fix.example")
	domParked.IsParked = true
	_ = env.st.UpdateDomain(env.ctx, domParked)
	env.seedHealthyM365DNS("parked-fix.example", "")
	outP := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: domParked.ID, FQDN: domParked.FQDN, IsParked: true})
	resP, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, domParked, outP, DefaultSettings())
	domParked = resP.Domain
	sugParked, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, domParked, dmarc.Record{}, false, StageReject, DefaultSettings(), ConfirmOptions{})
	if err != nil || sugParked.TargetPolicy != "reject" {
		t.Fatalf("parked domain in Fix records must allow direct reject, got sug=%+v err=%v", sugParked, err)
	}
}

func TestJ1_SuggestionNeedsRebuildCoversTagsAndMatchingLive(t *testing.T) {
	dom := store.Domain{FQDN: "northgate.example"}
	expected, ok := dmarc.ParseRecord("v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=r; aspf=r; fo=1")
	if !ok {
		t.Fatal("parse expected")
	}

	// Already published live record == saved -> must NOT rebuild.
	if SuggestionNeedsRebuild(dom, expected, expected, "quarantine") {
		t.Fatal("expected SuggestionNeedsRebuild=false when live equals saved")
	}

	// Live record before publishing (only p/sp differ) -> must NOT rebuild.
	liveSame, _ := dmarc.ParseRecord("v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=r; aspf=r; fo=1")
	if SuggestionNeedsRebuild(dom, liveSame, expected, "quarantine") {
		t.Fatal("expected SuggestionNeedsRebuild=false when carried-over parts match")
	}

	// Each carried-over tag triggers rebuild when changed.
	for name, raw := range map[string]string{
		"rua":   "v=DMARC1; p=none; sp=none; rua=mailto:other@northgate.example; ruf=mailto:forensic@northgate.example; adkim=r; aspf=r; fo=1",
		"ruf":   "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:alt@northgate.example; adkim=r; aspf=r; fo=1",
		"adkim": "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=s; aspf=r; fo=1",
		"aspf":  "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=r; aspf=s; fo=1",
		"fo":    "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=r; aspf=r; fo=0",
		"t":     "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=r; aspf=r; fo=1; t=y",
	} {
		live, pok := dmarc.ParseRecord(raw)
		if !pok {
			t.Fatalf("parse %s", name)
		}
		if !SuggestionNeedsRebuild(dom, live, expected, "quarantine") {
			t.Errorf("%s: expected SuggestionNeedsRebuild=true", name)
		}
	}
}

func TestSmaller4_Rule4WaitingWhenNoGenuineSenderMarked(t *testing.T) {
	e := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	e.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	dom, err := e.st.CreateDomain(e.ctx, 0, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	out := check.CheckOne(e.ctx, e.resolver, e.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	applied, err := ApplyCheckToDomain(e.ctx, e.st, e.clk, dom, out, DefaultSettings())
	if err != nil {
		t.Fatalf("ApplyCheckToDomain: %v", err)
	}
	dom = applied.Domain

	// Without marking any sender Genuine, Rule 4 must be Waiting (not Passed).
	gate, err := EvaluateGate(e.ctx, e.st, e.clk, dom, DefaultSettings())
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if len(gate.Rules) < 4 {
		t.Fatalf("expected 5 rules, got %d", len(gate.Rules))
	}
	r4 := gate.Rules[3]
	if r4.Passed || !r4.Waiting {
		t.Fatalf("expected Rule 4 Waiting=true, Passed=false when no genuine sender is marked, got %+v", r4)
	}
}

func TestSmallerPoint4_FixRecordsToQuarantineWithoutDMARCChangeHistory(t *testing.T) {
	e := newTestEnv(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	e.seedHealthyM365DNS("northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example")
	dom, err := e.st.CreateDomain(e.ctx, 0, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	// Break SPF so initial check places domain at fix_records even though DMARC is already p=quarantine.
	e.dnsSrv.SetTXTString("northgate.example", "some-unrelated-txt")
	out1 := check.CheckOne(e.ctx, e.resolver, e.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res1, err := ApplyCheckToDomain(e.ctx, e.st, e.clk, dom, out1, DefaultSettings())
	if err != nil {
		t.Fatalf("ApplyCheckToDomain 1: %v", err)
	}
	if res1.Domain.CurrentStage != StageFixRecords {
		t.Fatalf("stage=%s want fix_records", res1.Domain.CurrentStage)
	}

	// Fix SPF while DMARC stays p=quarantine -> "Checks now pass. Domain placed at Quarantine."
	e.dnsSrv.SetTXTString("northgate.example", "v=spf1 include:spf.protection.outlook.com -all")
	out2 := check.CheckOne(e.ctx, e.resolver, e.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res2, err := ApplyCheckToDomain(e.ctx, e.st, e.clk, res1.Domain, out2, DefaultSettings())
	if err != nil {
		t.Fatalf("ApplyCheckToDomain 2: %v", err)
	}
	if res2.Domain.CurrentStage != StageQuarantine {
		t.Fatalf("stage=%s want quarantine", res2.Domain.CurrentStage)
	}
	hist, err := e.st.ListStageHistory(e.ctx, dom.ID)
	if err != nil || len(hist) == 0 {
		t.Fatalf("ListStageHistory: err=%v len=%d", err, len(hist))
	}
	if want := "Checks now pass. Domain placed at Quarantine."; hist[0].Summary != want {
		t.Fatalf("summary=%q want %q", hist[0].Summary, want)
	}
}

func TestM7_Rule5ReviewSummaryActionableWording(t *testing.T) {
	chk := store.CheckRecord{
		OverallStatus: "pass_with_notes",
		SPFStatus:     "ok",
		DKIMStatus:    "ok",
		DMARCStatus:   "ok",
		CheckedAt:     time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
		RUAChecksJSON: `[{"address":"quarantine@shared.example","status":"review"}]`,
	}
	rule := evaluateRule5DNSAndAuth(store.Domain{FQDN: "northgate.example"}, chk, GateRule{Number: 5})
	if rule.Passed {
		t.Fatalf("expected Rule 5 fail when review needed")
	}
	if want := "Confirm that reports should go to quarantine@shared.example."; rule.Summary != want {
		t.Fatalf("Rule 5 summary=%q want %q", rule.Summary, want)
	}
}
