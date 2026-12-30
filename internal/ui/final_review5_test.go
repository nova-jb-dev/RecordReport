package ui

// Final review, fourth round (P1 and P2). Put this file in internal/ui.
// It uses helpers from final_review_test.go. All names and addresses are reserved for documentation.

import (
	"testing"
	"time"
)

// P1: the Dashboard must use the same rule for unmarked senders as the move-forward checks.
// Forwarded copies of a genuine sender don't need marking, so they must not hide a ready domain.
func TestFinal5_P1_ForwardedCopiesDoNotHideReadyDomain(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	e.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	e.dnsSrv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	e.clk.Advance(31 * 24 * time.Hour)
	forwarded := `<record><row><source_ip>198.51.100.77</source_ip><count>3</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>northgate.example</header_from></identifiers><auth_results><dkim><domain>northgate.example</domain><selector>selector1</selector><result>pass</result></dkim><spf><domain>forwarder.example</domain><result>pass</result></spf></auth_results></record>`
	if _, err := e.rep.ImportReportFiles(id, writeFinalReports(t, e, dom, "none", 30, forwarded)); err != nil {
		t.Fatal(err)
	}
	// Name lookups run in the background, then the rows are grouped again.
	var r DomainReportsDTO
	grouped := func() bool {
		if r, err = e.rep.GetDomainReports(id); err != nil {
			t.Fatal(err)
		}
		for _, x := range r.Senders {
			if x.IsForwardedGroup {
				return true
			}
		}
		return false
	}
	for deadline := time.Now().Add(5 * time.Second); !grouped(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("setup: no Forwarded copies group")
		}
	}
	for _, x := range r.Senders {
		if !x.IsForwardedGroup {
			if _, err := e.rep.ClassifySender(id, x.ID, "genuine"); err != nil {
				t.Fatal(err)
			}
		}
	}
	d, err := e.dom.CheckDomainNow(id)
	if err != nil || !d.Gate.CanMoveForward {
		t.Fatalf("setup: canMove=%v err=%v", d.Gate.CanMoveForward, err)
	}
	db, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	x := db.Domains[0]
	if x.HasUnmarkedSender || !x.ReadyToMove {
		t.Errorf("all five checks pass, but the Dashboard has unmarked=%v ready=%v", x.HasUnmarkedSender, x.ReadyToMove)
	}
	if x.NextAction != "Publish quarantine record" {
		t.Errorf("next step is %q, want the quarantine record", x.NextAction)
	}
}

// P2: checking a domain again without choosing a client must not offer to take it off its client.
func TestFinal5_P2_RecheckDoesNotOfferUnassigned(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	c, err := e.dash.CreateClient("Northgate Motors", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: c.ID, RawInput: dom}); err != nil {
		t.Fatal(err)
	}
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Results[0].AlreadyInOtherClient {
		t.Error("a plain recheck offers to move the domain to Unassigned")
	}
}
