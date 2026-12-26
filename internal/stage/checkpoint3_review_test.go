package stage

// Test from the third checkpoint review. It failed on commit fb4860e.
// Uses the helpers in checkpoint_review_test.go. Do not weaken the expected results.

import (
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
)

// H3: after the name lookups, forwarded copies must always link to the sender whose signature
// they carry. Go visits maps in random order, so the scenario is repeated.
func TestH3_ForwardedCopiesAlwaysLinkToTheirSender(t *testing.T) {
	now := time.Date(2026, 4, 2, 10, 0, 0, 0, time.UTC)
	wrong := map[string]int{}
	const runs = 60
	for i := 0; i < runs; i++ {
		env := newTestEnv(t, now, time.UTC)
		dom, err := env.st.CreateDomain(env.ctx, 0, reviewDomain, reviewDomain)
		if err != nil {
			t.Fatal(err)
		}
		env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
		env.dnsSrv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
		forwarded := report.ParsedRow{
			SourceIP: "198.51.100.5", Count: 9, EvalDKIM: "pass", EvalSPF: "fail", HeaderFrom: reviewDomain,
			AuthDKIM: []report.AuthDKIM{{Domain: reviewDomain, Selector: "selector1", Result: "pass"}},
			AuthSPF:  []report.AuthSPF{{Domain: reviewDomain, Result: "fail"}},
		}
		rep := makeDailyReport("a", reviewDomain, "none", now.AddDate(0, 0, -2), []report.ParsedRow{m365PassRow(reviewDomain, "", 500), forwarded})
		_, ips, _, err := sender.IngestReport(env.ctx, env.st, dom, rep)
		if err != nil {
			t.Fatal(err)
		}
		sender.EnrichReverseDNS(env.ctx, env.st, env.resolver, ips)

		names := map[int64]string{}
		senders, _ := env.st.ListSenders(env.ctx, dom.ID)
		for _, s := range senders {
			names[s.ID] = s.DisplayName
		}
		rows, _ := env.st.ListReportRows(env.ctx, dom.ID)
		for _, r := range rows {
			if r.SourceIP != "198.51.100.5" {
				continue
			}
			switch {
			case !r.IsForwarded:
				wrong["not labelled forwarded"]++
			case r.ForwardedViaSenderID == nil:
				wrong["no link"]++
			case names[*r.ForwardedViaSenderID] != "Microsoft 365":
				wrong["linked to "+names[*r.ForwardedViaSenderID]]++
			}
		}
	}
	if len(wrong) > 0 {
		t.Errorf("out of %d runs: %v", runs, wrong)
	}
}
