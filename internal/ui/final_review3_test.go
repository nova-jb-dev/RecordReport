package ui

// Final review, third round (M1 to M4). Put this file in internal/ui.
// It uses helpers from final_review_test.go. All names and addresses are reserved for documentation.

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// M1: Microsoft doesn't always build the CNAME target from the domain with its dots replaced.
// The middle part can drop hyphens and add a short code, so match the shape, not the domain name.
func TestFinal3_M1_MicrosoftCNAMEWithShortCode(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "north-gate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	for _, sel := range []string{"selector1", "selector2"} {
		e.dnsSrv.Delete(sel+"._domainkey."+dom, dns.TypeCNAME)
		target := sel + "-northgate-example02i._domainkey.northgateit.onmicrosoft.com"
		e.dnsSrv.SetCNAME(sel+"._domainkey."+dom, target)
		if sel == "selector1" {
			e.dnsSrv.SetTXTString(target, "v=DKIM1; k=rsa; p="+e.key2048)
		}
	}
	e.dnsSrv.SetNS("northgateit.onmicrosoft.com", "ns1.dns.example")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	d := e.mustDomain(t, sum.Results[0].DomainID)
	if d.DKIMStatus == "fail" {
		t.Fatalf("setup: DKIM=%q", d.DKIMStatus)
	}
	for _, f := range d.Findings {
		if f.Protocol == "dkim" && strings.Contains(f.ActionHint, "Publish both") {
			t.Errorf("both Microsoft CNAME records exist, but the app says: %s", f.ActionHint)
		}
	}
}

// M2: "every sender is marked" must not pass when no sender has been seen.
func TestFinal3_M2_NoReportsIsNotEverySenderMarked(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.rep.GetDomainReports(sum.Results[0].DomainID)
	if err != nil {
		t.Fatal(err)
	}
	if rule := r.Gate.Rules[2]; rule.Passed {
		t.Errorf("no reports yet, but rule 3 passes: %q", rule.Summary)
	}
}

// M3: reports help to fix DKIM and SPF, so a missing report address is offered at Fix records too.
func TestFinal3_M3_ReportAddressOfferedWhileFixingRecords(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none")
	for _, sel := range []string{"selector1", "selector2"} {
		e.dnsSrv.Delete(sel+"._domainkey."+dom, dns.TypeCNAME)
	}
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	d := e.mustDomain(t, sum.Results[0].DomainID)
	if d.CurrentStage != "fix_records" || d.DKIMStatus != "fail" {
		t.Fatalf("setup: stage=%q DKIM=%q", d.CurrentStage, d.DKIMStatus)
	}
	if !d.NeedsReportAddress || d.SavedSuggestion == nil {
		t.Fatalf("no report address offered: needs=%v suggestion=%v", d.NeedsReportAddress, d.SavedSuggestion)
	}
	if v := d.SavedSuggestion.Value; !strings.Contains(v, "p=none") || !strings.Contains(v, "rua=mailto:quarantine@"+dom) {
		t.Errorf("want p=none kept and the usual mailbox added, got %q", v)
	}
}

// M4: removing a client must be able to keep its domains, with their reports and history.
func TestFinal3_M4_RemoveClientKeepsDomains(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	c, err := e.dash.CreateClient("Northgate Motors", "Allow two days for DNS changes.", "")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: c.ID, RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	history := len(e.mustDomain(t, id).History)
	if err := e.dash.DeleteClientKeepDomains(c.ID); err != nil {
		t.Fatal(err)
	}
	d, err := e.dom.GetDomain(id)
	if err != nil {
		t.Fatalf("the domain was deleted with its client: %v", err)
	}
	if d.ClientID == c.ID || len(d.History) < history {
		t.Errorf("client=%d (was %d), history=%d (was %d)", d.ClientID, c.ID, len(d.History), history)
	}
	db, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range db.Clients {
		if k.ID == c.ID {
			t.Error("the client is still listed")
		}
	}
}
