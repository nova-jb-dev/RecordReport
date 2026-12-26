package sender

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

// TestB1_ThreeAlignedSendersStaySeparate proves B1:
// Microsoft 365, a newsletter service, and an invoicing service, ALL passing matching DKIM
// as northgate.example, produce three distinct sender rows; and unmatched M365 traffic
// never joins the client's own M365 row.
func TestB1_ThreeAlignedSendersStaySeparate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := store.Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	dom, err := st.CreateDomain(ctx, 0, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}

	// Start with an EMPTY reverse-name cache (Smaller Point 6 & F1); configure confirmed FCrDNS in fakedns.
	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	defer srv.Close()
	srv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	srv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
	srv.SetPTR("99.2.0.192.in-addr.arpa", "mail-uk2.outbound.protection.outlook.com")
	srv.SetA("mail-uk2.outbound.protection.outlook.com", "192.0.2.99")
	dnsClient := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       150 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
	})

	rep := report.ParsedReport{
		OrgName:      "receiver.example",
		ReportID:     "b1-test",
		PolicyDomain: "northgate.example",
		BeginTS:      1766534400,
		EndTS:        1766620799,
		PublishedP:   "none",
		SchemaFormat: "rfc9990",
		Rows: []report.ParsedRow{
			// 1. Microsoft 365 (aligned DKIM + SPF as northgate.example; identified by post-import confirmed M365 rDNS).
			{
				SourceIP: "192.0.2.10", Count: 500, Disposition: "none",
				EvalDKIM: "pass", EvalSPF: "pass", HeaderFrom: "northgate.example",
				AuthDKIM: []report.AuthDKIM{{Domain: "northgate.example", Selector: "selector1", Result: "pass"}},
				AuthSPF:  []report.AuthSPF{{Domain: "northgate.example", Result: "pass"}},
			},
			// 2. Newsletter service (aligned DKIM as northgate.example + double-signed as postwing.example).
			{
				SourceIP: "203.0.113.40", Count: 200, Disposition: "none",
				EvalDKIM: "pass", EvalSPF: "fail", HeaderFrom: "northgate.example",
				AuthDKIM: []report.AuthDKIM{
					{Domain: "northgate.example", Selector: "pw1", Result: "pass"},
					{Domain: "postwing.example", Selector: "s1", Result: "pass"},
				},
				AuthSPF: []report.AuthSPF{{Domain: "bounce.postwing.example", Result: "pass"}},
			},
			// 3. Invoicing service (aligned DKIM as northgate.example + SPF mfrom mail.ledgerly.example).
			{
				SourceIP: "203.0.113.77", Count: 75, Disposition: "none",
				EvalDKIM: "pass", EvalSPF: "fail", HeaderFrom: "northgate.example",
				AuthDKIM: []report.AuthDKIM{{Domain: "northgate.example", Selector: "led1", Result: "pass"}},
				AuthSPF:  []report.AuthSPF{{Domain: "mail.ledgerly.example", Result: "pass"}},
			},
		},
	}

	_, ips1, dup, err := IngestReport(ctx, st, dom, rep)
	if err != nil || dup {
		t.Fatalf("IngestReport: err=%v dup=%v", err, dup)
	}
	EnrichReverseDNS(ctx, st, dnsClient, ips1)

	senders, err := st.ListSenders(ctx, dom.ID)
	if err != nil {
		t.Fatalf("ListSenders: %v", err)
	}
	if len(senders) != 3 {
		t.Fatalf("B1 failed: expected 3 distinct senders (M365, postwing, ledgerly), got %d: %+v", len(senders), senders)
	}

	names := map[string]bool{}
	for _, s := range senders {
		names[s.DisplayName] = true
	}
	for _, want := range []string{"Microsoft 365", "postwing.example", "ledgerly.example"} {
		if !names[want] {
			t.Errorf("missing expected sender %q in %+v", want, senders)
		}
	}

	// Now ingest an unmatched Microsoft 365 spoofing attempt (same M365 provider, failing DMARC) -> MUST be a 4th row!
	spoofRep := report.ParsedReport{
		OrgName:      "receiver.example",
		ReportID:     "b1-spoof",
		PolicyDomain: "northgate.example",
		BeginTS:      1766534400,
		EndTS:        1766620799,
		PublishedP:   "none",
		SchemaFormat: "rfc9990",
		Rows: []report.ParsedRow{{
			SourceIP: "192.0.2.99", Count: 12, Disposition: "none",
			EvalDKIM: "fail", EvalSPF: "fail", HeaderFrom: "northgate.example",
			AuthSPF: []report.AuthSPF{{Domain: "northgate.example", Result: "fail"}},
		}},
	}
	_, ips2, _, err := IngestReport(ctx, st, dom, spoofRep)
	if err != nil {
		t.Fatalf("IngestReport spoof: %v", err)
	}
	EnrichReverseDNS(ctx, st, dnsClient, ips2)
	sendersAfter, _ := st.ListSenders(ctx, dom.ID)
	if len(sendersAfter) != 4 {
		t.Fatalf("unmatched M365 traffic must not join client's M365 row: expected 4 senders, got %d: %+v", len(sendersAfter), sendersAfter)
	}
}

// TestB2_ForwardedLabelAndExemption verifies B2:
// - Normal newsletter/invoicing service (DKIM pass + SPF fail) is NOT labelled Forwarded.
// - Report forwarding/mailing_list reason IS labelled Forwarded.
// - Matching DKIM using a known sender's selector (e.g. selector1) from outside that sender's network IS labelled Forwarded.
// - Missing DKIM selector is never guessed as Forwarded.
// - Forwarded row whose signature belongs to an already-Genuine sender links to it (ForwardedViaSenderID).
func TestB2_ForwardedLabelAndExemption(t *testing.T) {
	m365Known := []KnownSenderRef{{
		SenderID:       10,
		DisplayName:    "Microsoft 365",
		IsMicrosoft365: true,
		IsMatching:     true,
		IsGenuine:      true,
		Selectors:      map[string]bool{"selector1": true, "selector2": true},
		Networks:       map[string]bool{"192.0.2.0/24": true},
	}}

	// 1. Newsletter service passing aligned DKIM (s=pw1) and failing SPF -> NOT forwarded!
	newsletter := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "203.0.113.40", Count: 100, EvalDKIM: "pass", EvalSPF: "fail",
		HeaderFrom: "northgate.example",
		AuthDKIM:   []report.AuthDKIM{{Domain: "northgate.example", Selector: "pw1", Result: "pass"}},
		AuthSPF:    []report.AuthSPF{{Domain: "bounce.postwing.example", Result: "pass"}},
	}, nil, m365Known)
	if newsletter.IsForwarded {
		t.Fatalf("B2 failed: newsletter service with DKIM pass + SPF fail must NOT be labelled Forwarded")
	}
	if newsletter.SPFStatus != "mismatch" || newsletter.DKIMStatus != "matches" {
		t.Fatalf("unexpected 4-way status: spf=%s dkim=%s", newsletter.SPFStatus, newsletter.DKIMStatus)
	}

	// 2. Missing DKIM selector + SPF fail -> do NOT guess Forwarded!
	noSelector := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "198.51.100.55", Count: 10, EvalDKIM: "pass", EvalSPF: "fail",
		HeaderFrom: "northgate.example",
		AuthDKIM:   []report.AuthDKIM{{Domain: "northgate.example", Selector: "", Result: "pass"}},
		AuthSPF:    []report.AuthSPF{{Domain: "northgate.example", Result: "fail"}},
	}, nil, m365Known)
	if noSelector.IsForwarded {
		t.Fatalf("B2 failed: row with no DKIM selector must never be guessed as Forwarded")
	}

	// 3. Matching DKIM with selector1 arriving from outside M365's network (with completed reverse DNS)
	// -> Forwarded AND linked to Genuine M365 sender 10!
	fwdRDNS := &store.IPRDNSCache{IP: "198.51.100.77", PTRHostname: "relay.forwarder.example", Confirmed: true}
	fwdBySelector := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "198.51.100.77", Count: 25, EvalDKIM: "pass", EvalSPF: "fail",
		HeaderFrom: "northgate.example",
		AuthDKIM:   []report.AuthDKIM{{Domain: "northgate.example", Selector: "selector1", Result: "pass"}},
		AuthSPF:    []report.AuthSPF{{Domain: "northgate.example", Result: "fail"}},
	}, fwdRDNS, m365Known)
	if !fwdBySelector.IsForwarded || fwdBySelector.ForwardedViaSenderID == nil || *fwdBySelector.ForwardedViaSenderID != 10 {
		t.Fatalf("B2 failed: expected Forwarded linked to M365 sender 10, got %+v", fwdBySelector)
	}

	// 3b (F1): Before reverse DNS is known (rdns == nil), selector rule MUST NOT fire.
	unknownRDNS := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "198.51.100.77", Count: 25, EvalDKIM: "pass", EvalSPF: "fail",
		HeaderFrom: "northgate.example",
		AuthDKIM:   []report.AuthDKIM{{Domain: "northgate.example", Selector: "selector1", Result: "pass"}},
		AuthSPF:    []report.AuthSPF{{Domain: "northgate.example", Result: "fail"}},
	}, nil, m365Known)
	if unknownRDNS.IsForwarded {
		t.Fatalf("F1 failed: selector rule must not label a row Forwarded while reverse DNS is unknown")
	}

	// 3c (F1): Row passing matching SPF must NEVER be labelled Forwarded.
	spfPasses := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "198.51.100.77", Count: 25, EvalDKIM: "pass", EvalSPF: "pass",
		HeaderFrom:      "northgate.example",
		OverrideReasons: []report.OverrideReason{{Type: "forwarded"}},
		AuthDKIM:        []report.AuthDKIM{{Domain: "northgate.example", Selector: "selector1", Result: "pass"}},
		AuthSPF:         []report.AuthSPF{{Domain: "northgate.example", Result: "pass"}},
	}, fwdRDNS, m365Known)
	if spfPasses.IsForwarded {
		t.Fatalf("F1 failed: row with passing matching SPF must never be labelled Forwarded")
	}

	// 4. Report explicit override reason (mailing_list) -> Forwarded!
	fwdByReason := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "198.51.100.88", Count: 5, EvalDKIM: "fail", EvalSPF: "fail",
		HeaderFrom:      "northgate.example",
		OverrideReasons: []report.OverrideReason{{Type: "mailing_list"}},
	}, nil, m365Known)
	if !fwdByReason.IsForwarded {
		t.Fatalf("B2 failed: expected mailing_list override reason to label Forwarded")
	}

	// 5. Inconsistent report check: policy_evaluated=fail while auth_results has aligned pass.
	inconsistent := EvaluateRow("northgate.example", "r", "r", report.ParsedRow{
		SourceIP: "198.51.100.99", Count: 3, EvalDKIM: "fail", EvalSPF: "fail",
		HeaderFrom: "northgate.example",
		AuthDKIM:   []report.AuthDKIM{{Domain: "northgate.example", Selector: "s1", Result: "pass"}},
	}, nil, nil)
	if inconsistent.DKIMStatus != "inconsistent" {
		t.Fatalf("expected DKIMStatus=inconsistent, got %s", inconsistent.DKIMStatus)
	}
}

func TestC6_PostImportReverseDNSCacheAnd1000Cap(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := store.Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	defer srv.Close()

	// Confirmed FCrDNS for 192.0.2.10 -> mail-lo1.outbound.protection.outlook.com -> 192.0.2.10.
	srv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	srv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")

	// Unconfirmed PTR (forged PTR pointing to M365 whose forward A does NOT include 198.51.100.5).
	srv.SetPTR("5.100.51.198.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")

	client := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       150 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
	})

	stats := EnrichReverseDNS(ctx, st, client, []string{"192.0.2.10", "198.51.100.5"})
	if stats.LookedUp != 2 || stats.Confirmed != 1 {
		t.Fatalf("expected 2 lookups with 1 confirmed FCrDNS, got %+v", stats)
	}

	c1, ok, _ := st.GetIPRDNS(ctx, "192.0.2.10")
	if !ok || !c1.Confirmed || c1.ProviderName != "Microsoft 365" {
		t.Fatalf("expected confirmed Microsoft 365 FCrDNS cache, got %+v", c1)
	}
	c2, ok, _ := st.GetIPRDNS(ctx, "198.51.100.5")
	if !ok || c2.Confirmed {
		t.Fatalf("forged PTR must NOT be marked confirmed, got %+v", c2)
	}

	// Second pass hits cache (0 new lookups).
	stats2 := EnrichReverseDNS(ctx, st, client, []string{"192.0.2.10", "198.51.100.5"})
	if stats2.LookedUp != 0 || stats2.SkippedCached != 2 {
		t.Fatalf("expected cached hits on second pass, got %+v", stats2)
	}

	// Verify 1,000 new-IP cap per upload (using IPv6 2001:db8::/32 test range) and PendingIPs/FailedIPs tracking (F1).
	many := make([]string, limits.MaxNewRDNSPerUpload+5)
	for i := range many {
		many[i] = fmt.Sprintf("2001:db8::%x", i+1)
	}
	capStats := EnrichReverseDNS(ctx, st, client, many)
	if capStats.LookedUp != limits.MaxNewRDNSPerUpload || capStats.Capped != 5 || len(capStats.CappedIPs) != 5 || len(capStats.PendingIPs) != 5 {
		t.Fatalf("expected cap at %d lookups and 5 capped/pending IPs, got %+v", limits.MaxNewRDNSPerUpload, capStats)
	}

	// F1: Failed reverse lookup (SERVFAIL) must NOT be cached as final answer, and must succeed on retry!
	srv.Set("44.100.51.198.in-addr.arpa", dns.TypePTR, fakedns.Response{Rcode: dns.RcodeServerFailure})
	failStats := EnrichReverseDNS(ctx, st, client, []string{"198.51.100.44"})
	if failStats.Failed != 1 || len(failStats.FailedIPs) != 1 || failStats.FailedIPs[0] != "198.51.100.44" {
		t.Fatalf("expected failed lookup tracked in FailedIPs, got %+v", failStats)
	}
	if _, cached, _ := st.GetIPRDNS(ctx, "198.51.100.44"); cached {
		t.Fatal("failed reverse lookup must NOT be cached as a final answer")
	}
	// Retry once DNS recovers -> succeeds and caches!
	srv.SetPTR("44.100.51.198.in-addr.arpa", "mail.supplier.example")
	srv.SetA("mail.supplier.example", "198.51.100.44")
	retryStats := EnrichReverseDNS(ctx, st, client, failStats.PendingIPs)
	if retryStats.Confirmed != 1 || retryStats.Failed != 0 {
		t.Fatalf("expected retry to confirm PTR, got %+v", retryStats)
	}
}

func TestF1_RegroupPreservesCustomNamesDecisionsAndDeletesEmpty(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := store.Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	defer srv.Close()

	srv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	srv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
	client := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       150 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
	})

	dom, _ := st.CreateDomain(ctx, 0, "northgate.example", "northgate.example")
	rep := report.ParsedReport{
		OrgName: "receiver.example", ReportID: "preserve-1", PolicyDomain: "northgate.example",
		BeginTS: 1766534400, EndTS: 1766620799, PublishedP: "none", SchemaFormat: "rfc9990",
		Rows: []report.ParsedRow{{
			SourceIP: "192.0.2.10", Count: 50, Disposition: "pass", EvalDKIM: "pass", EvalSPF: "pass",
			HeaderFrom: "northgate.example",
			AuthDKIM:   []report.AuthDKIM{{Domain: "northgate.example", Selector: "selector1", Result: "pass"}},
			AuthSPF:    []report.AuthSPF{{Domain: "northgate.example", Result: "pass"}},
		}},
	}
	// Empty rDNS cache at import time!
	_, ips, _, err := IngestReport(ctx, st, dom, rep)
	if err != nil {
		t.Fatalf("IngestReport: %v", err)
	}
	before, _ := st.ListSenders(ctx, dom.ID)
	if len(before) != 1 || before[0].IsForwardedGroup {
		t.Fatalf("expected 1 ordinary non-forwarded sender before rDNS, got %+v", before)
	}
	// User renames and classifies the sender BEFORE reverse DNS completes.
	_ = st.UpdateSenderDisplay(ctx, before[0].ID, "HQ Corporate Mail", before[0].DetailText, true, "", "")
	_, _ = st.SetSenderDecision(ctx, dom.ID, before[0].ID, "genuine")

	EnrichReverseDNS(ctx, st, client, ips)

	after, _ := st.ListSenders(ctx, dom.ID)
	if len(after) != 1 {
		t.Fatalf("expected 1 sender after regrouping (no stale empty senders), got %+v", after)
	}
	if after[0].DisplayName != "HQ Corporate Mail" || !after[0].IsCustomName {
		t.Fatalf("user custom name must be preserved after regrouping, got %+v", after[0])
	}
	decs, _ := st.ListSenderDecisions(ctx, dom.ID)
	if decs[after[0].ID].Classification != "genuine" {
		t.Fatalf("user Genuine decision must be preserved after regrouping, got %+v", decs)
	}
}

func TestMergeAndSplitSenders(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := store.Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	dom, _ := st.CreateDomain(ctx, 0, "northgate.example", "northgate.example")
	s1, _, _, _ := st.GetOrCreateSenderIdentity(ctx, dom.ID, "dkim:a.example|match", "a.example", "192.0.2.1", true, false)
	s2, si2, _, _ := st.GetOrCreateSenderIdentity(ctx, dom.ID, "dkim:b.example|match", "b.example", "192.0.2.2", true, false)

	if err := st.MergeSenders(ctx, dom.ID, s1.ID, []int64{s2.ID}); err != nil {
		t.Fatalf("MergeSenders: %v", err)
	}
	afterMerge, _ := st.ListSenders(ctx, dom.ID)
	if len(afterMerge) != 1 {
		t.Fatalf("expected 1 sender after merge, got %d", len(afterMerge))
	}

	created, err := st.SplitSender(ctx, dom.ID, s1.ID, []int64{si2.ID})
	if err != nil || len(created) != 1 {
		t.Fatalf("SplitSender: created=%v err=%v", created, err)
	}
	afterSplit, _ := st.ListSenders(ctx, dom.ID)
	if len(afterSplit) != 2 {
		t.Fatalf("expected 2 senders after split, got %d", len(afterSplit))
	}
}

func TestH3_SelectorOwnerRulesAndValidLinks(t *testing.T) {
	// 1. selector1/selector2 may only be owned by a real Microsoft 365 sender, never by a generic sender
	//    and never by a sender whose own network includes the row being judged.
	known := []KnownSenderRef{
		{
			SenderID:       10,
			DisplayName:    "selector1 (198.51.100.0/24)",
			IsMicrosoft365: false,
			IsMatching:     true,
			Selectors:      map[string]bool{"selector1": true},
			Networks:       map[string]bool{"198.51.100.0/24": true},
		},
		{
			SenderID:       20,
			DisplayName:    "Custom Mailer",
			IsMicrosoft365: false,
			IsMatching:     true,
			Selectors:      map[string]bool{"custom1": true},
			Networks:       map[string]bool{"203.0.113.0/24": true},
		},
		{
			SenderID:       30,
			DisplayName:    "Microsoft 365",
			IsMicrosoft365: true,
			IsMatching:     true,
			Selectors:      map[string]bool{"selector1": true},
			Networks:       map[string]bool{"192.0.2.0/24": true},
		},
	}

	if got := findSelectorOwner("selector1", "198.51.100.0/24", known); got != 30 {
		t.Fatalf("selector1 owner = %d, want 30 (Microsoft 365)", got)
	}
	if got := findSelectorOwner("selector1", "192.0.2.0/24", known); got != 0 {
		t.Fatalf("selector1 from M365 own network returned owner %d, want 0", got)
	}
	if got := findSelectorOwner("custom1", "203.0.113.0/24", known); got != 0 {
		t.Fatalf("custom1 from sender's own network returned owner %d, want 0", got)
	}
	if got := findSelectorOwner("custom1", "198.51.100.0/24", known); got != 20 {
		t.Fatalf("custom1 from outside network returned owner %d, want 20", got)
	}
}
