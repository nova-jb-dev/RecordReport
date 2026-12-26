package stage

// Tests from the checkpoint review. Every one of these failed on commit "feat(stage): implement
// stage progression, move-forward gate, record builder, and reviews". Function names or signatures
// may change to suit the fix, but the expected results must not be weakened.

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

const reviewDomain = "northgate.example"

func reviewSetup(t *testing.T, policy string) (*testEnv, store.Domain, time.Time) {
	t.Helper()
	start := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, start, time.UTC)
	dom, err := env.st.CreateDomain(env.ctx, 0, reviewDomain, reviewDomain)
	if err != nil {
		t.Fatal(err)
	}
	env.seedM365RDNS("192.0.2.10")
	env.seedHealthyM365DNS(reviewDomain, reviewRecord(policy))
	return env, reviewRecheck(t, env, dom), start
}

func reviewRecord(p string) string {
	return fmt.Sprintf("v=DMARC1; p=%s; sp=%s; rua=mailto:quarantine@%s", p, p, reviewDomain)
}

func reviewRecheck(t *testing.T, env *testEnv, dom store.Domain) store.Domain {
	t.Helper()
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, err := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	return res.Domain
}

// reviewImport stores 31 daily reports and marks every sender Genuine.
func reviewImport(t *testing.T, env *testEnv, dom store.Domain, start time.Time, policy string, rows ...report.ParsedRow) {
	t.Helper()
	for i := 0; i < 31; i++ {
		rep := makeDailyReport(fmt.Sprintf("r%d", i), dom.FQDN, policy, start.AddDate(0, 0, i), rows)
		if _, _, _, err := sender.IngestReport(env.ctx, env.st, dom, rep); err != nil {
			t.Fatal(err)
		}
	}
	senders, _ := env.st.ListSenders(env.ctx, dom.ID)
	for _, s := range senders {
		if _, err := env.st.SetSenderDecision(env.ctx, dom.ID, s.ID, "genuine"); err != nil {
			t.Fatal(err)
		}
	}
}

// F1: a first upload, with no reverse names cached.
func TestF1_FirstImportNamesMicrosoft365(t *testing.T) {
	now := time.Date(2026, 4, 2, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, now, time.UTC)
	dom, _ := env.st.CreateDomain(env.ctx, 0, reviewDomain, reviewDomain)
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
	rep := makeDailyReport("first", reviewDomain, "none", now.AddDate(0, 0, -1), []report.ParsedRow{m365PassRow(reviewDomain, "", 500)})
	_, ips, _, err := sender.IngestReport(env.ctx, env.st, dom, rep)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := env.st.ListSenders(env.ctx, dom.ID)
	for _, s := range before {
		if s.IsForwardedGroup {
			t.Errorf("before the name lookup: direct mail labelled %q", s.DisplayName)
		}
	}
	sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, ips)
	after, _ := env.st.ListSenders(env.ctx, dom.ID)
	if len(after) != 1 || after[0].DisplayName != "Microsoft 365" || after[0].IsForwardedGroup {
		t.Errorf("after the name lookup: want one sender named Microsoft 365, got %+v", after)
	}
}

// F2: a genuine service passing 99.5% must meet the 98% rule. One passing 97% must not.
func TestF2_PassRateCountsMatchingAndNotMatchingTogether(t *testing.T) {
	row := func(n int64, pass bool) report.ParsedRow {
		r := report.ParsedRow{
			SourceIP: "203.0.113.40", Count: n, Disposition: "none", EvalDKIM: "pass", EvalSPF: "fail", HeaderFrom: reviewDomain,
			AuthDKIM: []report.AuthDKIM{{Domain: reviewDomain, Selector: "pw1", Result: "pass"}},
			AuthSPF:  []report.AuthSPF{{Domain: "bounce.postwing.example", Result: "pass"}},
		}
		if !pass {
			r.EvalDKIM, r.AuthDKIM[0].Result = "fail", "fail"
		}
		return r
	}
	for _, tc := range []struct {
		pass, fail int64
		want       bool
	}{{199, 1, true}, {97, 3, false}} {
		env, dom, start := reviewSetup(t, "none")
		env.clk.Advance(31 * 24 * time.Hour)
		reviewImport(t, env, dom, start, "none", m365PassRow(reviewDomain, "", 50), row(tc.pass, true), row(tc.fail, false))
		dom = reviewRecheck(t, env, dom)
		gate, err := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
		if err != nil || gate.CanMoveForward != tc.want {
			t.Errorf("%d pass, %d fail: ready=%v want %v err=%v", tc.pass, tc.fail, gate.CanMoveForward, tc.want, err)
		}
	}
}

// F3: suggested and published today, confirmed tomorrow.
func TestF3_ConfirmWorksOnALaterDay(t *testing.T) {
	env, dom, start := reviewSetup(t, "none")
	env.clk.Advance(31 * 24 * time.Hour)
	reviewImport(t, env, dom, start, "none", m365PassRow(reviewDomain, "", 50))
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	sug, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, res.Domain, *out.DMARC.Parsed, false, StageQuarantine, DefaultSettings(), ConfirmOptions{})
	if err != nil {
		t.Fatalf("SuggestNextRecord: %v", err)
	}
	env.dnsSrv.SetTXTString("_dmarc."+reviewDomain, sug.Value)
	env.clk.Advance(24 * time.Hour)
	conf, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, res.Domain, check.DomainInput{}, sug, DefaultSettings(), ConfirmOptions{})
	if !conf.Confirmed {
		t.Errorf("the right record is live but was refused: status=%s err=%v", conf.Status, err)
	}
}

// F4: after a rollback, the 30 days start again.
func TestF4_RollbackRestartsTheClock(t *testing.T) {
	env, dom, start := reviewSetup(t, "quarantine")
	env.clk.Advance(31 * 24 * time.Hour)
	reviewImport(t, env, dom, start, "quarantine", m365PassRow(reviewDomain, "", 50))
	env.dnsSrv.SetTXTString("_dmarc."+reviewDomain, reviewRecord("reject"))
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{DomainID: dom.ID, FQDN: dom.FQDN})
	res, _ := ApplyCheckToDomain(env.ctx, env.st, env.clk, dom, out, DefaultSettings())
	env.clk.Advance(2 * time.Hour)
	back, ok := BuildRollbackRecord(res.Domain, *out.DMARC.Parsed, false)
	if !ok {
		t.Fatal("no rollback record")
	}
	env.dnsSrv.SetTXTString("_dmarc."+reviewDomain, back.Value)
	conf, err := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, res.Domain, check.DomainInput{}, back, DefaultSettings(), ConfirmOptions{IsRollback: true, RollbackReason: "invoices were rejected"})
	if err != nil || !conf.Confirmed {
		t.Fatalf("rollback: %+v %v", conf, err)
	}
	dom = reviewRecheck(t, env, conf.Domain)
	gate, _ := EvaluateGate(env.ctx, env.st, env.clk, dom, DefaultSettings())
	if gate.CanMoveForward || gate.DaysAtStage != 0 {
		t.Errorf("straight after a rollback: days=%d ready=%v", gate.DaysAtStage, gate.CanMoveForward)
	}
}

// F5: port 53 is silently dropped. Uses the real timeouts.
func TestF5_BlockedPort53IsRememberedForTheRun(t *testing.T) {
	env, _, _ := reviewSetup(t, "none")
	sink, err := net.ListenPacket("udp", "127.0.0.1:0") // accepts packets, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	resolver := dnsx.New(dnsx.Config{
		CloudflareDoHURL: env.dnsSrv.DoHURL(), GoogleDoHURL: env.dnsSrv.DoHURL(), Retries: 1,
		DirectAddrMapper: func(string, bool) string { return sink.LocalAddr().String() },
	})
	began := time.Now()
	check.CheckOne(env.ctx, resolver, env.clk, check.DomainInput{FQDN: reviewDomain})
	first := time.Since(began)
	began = time.Now()
	check.CheckOne(env.ctx, resolver, env.clk, check.DomainInput{FQDN: reviewDomain})
	second := time.Since(began)
	if first > 25*time.Second || second > 2*time.Second {
		t.Errorf("first check took %s and second %s; want under 25s and under 2s", first.Round(time.Second), second.Round(time.Second))
	}
}

func reviewFindings(env *testEnv) (check.Outcome, string) {
	out := check.CheckOne(env.ctx, env.resolver, env.clk, check.DomainInput{FQDN: reviewDomain})
	var all []string
	for _, f := range out.Findings {
		all = append(all, f.Message)
	}
	return out, strings.Join(all, "\n")
}

// F6: a failed lookup must not be reported as a real answer.
func TestF6_FailedLookupsAreNotAnswers(t *testing.T) {
	env, _, _ := reviewSetup(t, "none")
	broken := fakedns.Response{Rcode: dns.RcodeServerFailure}

	env.dnsSrv.SetNS("primary.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.SetMX("primary.example", "primary-example.mail.protection.outlook.com")
	env.dnsSrv.SetTXTString("_dmarc."+reviewDomain, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@primary.example")
	env.dnsSrv.Set(reviewDomain+"._report._dmarc.primary.example", dns.TypeTXT, broken)
	if _, msgs := reviewFindings(env); strings.Contains(msgs, "being dropped") {
		t.Error("authorisation lookup failed, but the app says reports are being dropped")
	}

	env.dnsSrv.SetTXTString("_dmarc."+reviewDomain, reviewRecord("none"))
	env.dnsSrv.SetNS("busy.example", "ns1.dns.example", "ns2.dns.example")
	env.dnsSrv.Set("_spf.busy.example", dns.TypeTXT, broken)
	env.dnsSrv.SetTXTString(reviewDomain, "v=spf1 include:spf.protection.outlook.com include:_spf.busy.example -all")
	if _, msgs := reviewFindings(env); !strings.Contains(msgs, "_spf.busy.example") {
		t.Error("an SPF include could not be looked up, but nothing says so")
	}
}

// F7: an include with no SPF record behind it is a permanent error (RFC 7208 section 5.2).
func TestF7_DeadSPFIncludeIsReported(t *testing.T) {
	env, _, _ := reviewSetup(t, "none")
	env.dnsSrv.SetTXTString(reviewDomain, "v=spf1 include:spf.protection.outlook.com include:_spf.closed-supplier.example -all")
	out, msgs := reviewFindings(env)
	if out.SPF.Status == "ok" || !strings.Contains(msgs, "_spf.closed-supplier.example") {
		t.Errorf("dead include not reported: spf=%s", out.SPF.Status)
	}
}

// F8: organisational domains under suffixes such as sch.uk and nhs.uk.
func TestF8_OrganisationalDomains(t *testing.T) {
	for in, want := range map[string]string{
		"mail.example.co.uk":         "example.co.uk",
		"mail.example.bucks.sch.uk":  "example.bucks.sch.uk",
		"mail.example.nhs.uk":        "example.nhs.uk",
		"mail.example.com.tr":        "example.com.tr",
		"tenant-one.onmicrosoft.com": "tenant-one.onmicrosoft.com",
		"bounce.newsletter.example":  "newsletter.example",
	} {
		if got := sender.OrgBaseDomain(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	row := report.ParsedRow{
		SourceIP: "192.0.2.10", Count: 5, EvalDKIM: "fail", EvalSPF: "pass", HeaderFrom: reviewDomain,
		AuthDKIM: []report.AuthDKIM{{Domain: "northgate.onmicrosoft.com", Selector: "selector1-northgate-onmicrosoft-com", Result: "pass"}},
		AuthSPF:  []report.AuthSPF{{Domain: reviewDomain, Result: "pass"}},
	}
	if c := sender.EvaluateRow(reviewDomain, "r", "r", row, nil, nil); !strings.HasPrefix(c.DefaultName, "Microsoft 365") {
		t.Errorf("Microsoft 365 with DKIM not yet on is named %q", c.DefaultName)
	}
}
