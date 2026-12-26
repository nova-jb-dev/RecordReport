package stage

// Tests from the second checkpoint review. Both failed on commit fb4860e.
// Uses the helpers in checkpoint_review_test.go. Do not weaken the expected results.

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

// H1: a domain with no DMARC record starts at p=none. It can't go straight to quarantine or reject.
func TestH1_FixRecordsCannotSkipMonitoring(t *testing.T) {
	env := newTestEnv(t, time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC), time.UTC)
	dom, err := env.st.CreateDomain(env.ctx, 0, reviewDomain, reviewDomain)
	if err != nil {
		t.Fatal(err)
	}
	env.seedHealthyM365DNS(reviewDomain, "")
	dom = reviewRecheck(t, env, dom)
	if dom.CurrentStage != StageFixRecords {
		t.Fatalf("setup: want Fix records, got %s", dom.CurrentStage)
	}
	for _, target := range []string{StageQuarantine, StageReject} {
		if sug, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, dmarc.Record{}, false, target, DefaultSettings(), ConfirmOptions{}); err == nil {
			t.Errorf("suggested %q for a domain that has never been monitored", sug.Value)
		}
		// The confirm step must refuse it too, even with a record built another way.
		sug := BuildNextRecord(env.ctx, env.resolver, dom, dmarc.Record{}, false, target, nil)
		env.dnsSrv.SetTXTString("_dmarc."+reviewDomain, sug.Value)
		if conf, _ := ConfirmPublishedRecord(env.ctx, env.st, env.resolver, env.clk, dom, check.DomainInput{}, sug, DefaultSettings(), ConfirmOptions{}); conf.Confirmed {
			t.Errorf("confirmed a jump from Fix records to %s", target)
		}
	}
	if _, _, err := SuggestNextRecord(env.ctx, env.st, env.resolver, env.clk, dom, dmarc.Record{}, false, StageMonitor, DefaultSettings(), ConfirmOptions{}); err != nil {
		t.Errorf("p=none should be allowed: %v", err)
	}
}

// H2: one domain with dead nameservers must not switch every other domain to cached answers.
func TestH2_OneDeadDomainDoesNotBlockPort53(t *testing.T) {
	env, _, _ := reviewSetup(t, "none")
	env.dnsSrv.SetNS("dead.example", "ns1.dns.example", "ns2.dns.example")
	for _, q := range []uint16{dns.TypeMX, dns.TypeTXT} {
		env.dnsSrv.Set("dead.example", q, fakedns.Response{DropPacket: true})
	}
	inputs := []check.DomainInput{{FQDN: "dead.example"}, {FQDN: reviewDomain}, {FQDN: reviewDomain}}
	for i, out := range check.RunBulk(env.ctx, env.resolver, env.clk, inputs, 1, nil) {
		if inputs[i].FQDN == reviewDomain && (out.DNSRoute != dnsx.RouteDirect || out.CachedWarning) {
			t.Errorf("healthy domain used %s (cached=%v) because of an unrelated dead domain", out.DNSRoute, out.CachedWarning)
		}
	}
}
