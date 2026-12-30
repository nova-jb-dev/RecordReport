package ui

import (
	"testing"
	"time"
)

func TestP1_ReadyOverdueDomainPublishesNextRecordAndShowsOverdue(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "quarantine.example"
	e.seedM365(dom, "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@"+dom)
	e.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	e.dnsSrv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	e.clk.Advance(31 * 24 * time.Hour)
	if _, err := e.rep.ImportReportFiles(id, writeFinalReports(t, e, dom, "quarantine", 30, "")); err != nil {
		t.Fatal(err)
	}
	var r DomainReportsDTO
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r, err = e.rep.GetDomainReports(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Senders) > 0 && !r.RDNSInProgress && r.Senders[0].IsMicrosoft365 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for rDNS grouping: rdns=%v senders=%+v", r.RDNSInProgress, r.Senders)
		}
	}
	for _, x := range r.Senders {
		if _, err := e.rep.ClassifySender(id, x.ID, "genuine"); err != nil {
			t.Fatal(err)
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
	if db.OverdueCount != 1 {
		t.Errorf("OverdueCount = %d, want 1", db.OverdueCount)
	}
	x := db.Domains[0]
	if !x.ReadyToMove {
		t.Fatalf("ReadyToMove = false, want true")
	}
	if x.ReviewStatus != "overdue" {
		t.Errorf("ReviewStatus = %q, want overdue", x.ReviewStatus)
	}
	if x.NextAction != "Publish reject record" || x.NextRoute != "domain" {
		t.Errorf("NextAction/NextRoute = %q / %q, want Publish reject record / domain", x.NextAction, x.NextRoute)
	}
}

func TestP1_NonExemptUnmarkedSenderStillShowsUnmarked(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "unmarked.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	e.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lo1.outbound.protection.outlook.com")
	e.dnsSrv.SetA("mail-lo1.outbound.protection.outlook.com", "192.0.2.10")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	e.clk.Advance(31 * 24 * time.Hour)
	extra := `<record><row><source_ip>198.51.100.88</source_ip><count>4</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>unmarked.example</header_from></identifiers><auth_results></auth_results></record>`
	if _, err := e.rep.ImportReportFiles(id, writeFinalReports(t, e, dom, "none", 30, extra)); err != nil {
		t.Fatal(err)
	}

	db, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	x := db.Domains[0]
	if !x.HasUnmarkedSender || x.ReadyToMove {
		t.Errorf("unmarked=%v ready=%v, want unmarked=true ready=false", x.HasUnmarkedSender, x.ReadyToMove)
	}
}

func TestP2_RecheckWithExplicitUnassignedOrRealClient(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	c1, err := e.dash.CreateClient("Northgate Motors", "", "")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := e.dash.CreateClient("Harbour Dental", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: c1.ID, RawInput: dom}); err != nil {
		t.Fatal(err)
	}
	dash, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	var unassignedID int64
	for _, cl := range dash.Clients {
		if cl.IsSystem {
			unassignedID = cl.ID
			break
		}
	}
	if unassignedID <= 0 {
		t.Fatal("missing Unassigned system client")
	}

	sumUnassigned, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: unassignedID, RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	if sumUnassigned.Results[0].AlreadyInOtherClient {
		t.Error("passing explicit Unassigned clientID should not offer Move it here")
	}

	sumOther, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: c2.ID, RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	if !sumOther.Results[0].AlreadyInOtherClient {
		t.Error("passing another real clientID should still set AlreadyInOtherClient=true")
	}
}

func TestP3_UnknownDomainCheckedOnAddAndUncheckedShowsCheckDNS(t *testing.T) {
	e := newUITestEnv(t)

	// Unchecked domain (created directly without checking DNS yet) must say "Not checked yet" and next step "Check DNS".
	unassigned, err := e.st.UnassignedClient(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateDomain(e.ctx, unassigned.ID, "unchecked.example", "unchecked.example"); err != nil {
		t.Fatal(err)
	}
	dash, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	if len(dash.Domains) != 1 {
		t.Fatalf("expected 1 domain on dashboard, got %d", len(dash.Domains))
	}
	uDom := dash.Domains[0]
	if uDom.StageLabel != "Not checked yet" {
		t.Errorf("unchecked StageLabel = %q, want Not checked yet", uDom.StageLabel)
	}
	if uDom.NextAction != "Check DNS" || uDom.NextRoute != "domain" {
		t.Errorf("unchecked NextAction/NextRoute = %q / %q, want Check DNS / domain", uDom.NextAction, uDom.NextRoute)
	}
	est, err := e.dash.GetEstate()
	if err != nil {
		t.Fatal(err)
	}
	if est.Groups[0].Domains[0].StageLabel != "Not checked yet" {
		t.Errorf("estate unchecked StageLabel = %q, want Not checked yet", est.Groups[0].Domains[0].StageLabel)
	}
	cl, err := e.dash.GetClient(unassigned.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cl.Domains[0].StageLabel != "Not checked yet" {
		t.Errorf("client unchecked StageLabel = %q, want Not checked yet", cl.Domains[0].StageLabel)
	}

	// Adding an unknown domain from an upload must check DNS immediately and emit check:progress.
	e.seedM365("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	e.seedM365("added-one.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@added-one.example")
	e.seedM365("added-two.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@added-two.example")
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"}); err != nil {
		t.Fatal(err)
	}
	existing, err := e.st.GetDomainByFQDN(e.ctx, "northgate.example")
	if err != nil {
		t.Fatal(err)
	}
	files := append(
		writeFinalReports(t, e, "added-one.example", "none", 2, ""),
		writeFinalReports(t, e, "added-two.example", "none", 2, "")...,
	)
	if _, err := e.rep.ImportReportFiles(existing.ID, files); err != nil {
		t.Fatal(err)
	}

	beforeEvents := len(e.host.events)
	addedIDs, err := e.rep.AddUnknownReportDomains([]string{"added-one.example", "added-two.example"}, unassigned.ID)
	if err != nil || len(addedIDs) != 2 {
		t.Fatalf("AddUnknownReportDomains ids=%v err=%v", addedIDs, err)
	}
	progressEvents := 0
	for _, ev := range e.host.events[beforeEvents:] {
		if ev.name == "check:progress" {
			progressEvents++
		}
	}
	if progressEvents == 0 {
		t.Error("expected check:progress events when adding unknown domains")
	}
	for _, id := range addedIDs {
		d, derr := e.dom.GetDomain(id)
		if derr != nil {
			t.Fatal(derr)
		}
		if d.OverallStatus == "not_checked" || d.CurrentStage != "monitor" {
			t.Errorf("domain %s after AddUnknownReportDomains: status=%q stage=%q", d.FQDN, d.OverallStatus, d.CurrentStage)
		}
	}
}

func TestSmallerPoints_SummaryUpdatesOnAddAndUnassignedNote(t *testing.T) {
	e := newUITestEnv(t)
	unassigned, err := e.st.UnassignedClient(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if unassigned.Notes != "" {
		t.Errorf("Unassigned notes = %q, want empty string", unassigned.Notes)
	}

	e.seedM365("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	e.seedM365("new-vans.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@new-vans.example")
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"}); err != nil {
		t.Fatal(err)
	}
	existing, err := e.st.GetDomainByFQDN(e.ctx, "northgate.example")
	if err != nil {
		t.Fatal(err)
	}
	files := writeFinalReports(t, e, "new-vans.example", "none", 3, "")
	imp, err := e.rep.ImportReportFiles(existing.ID, files)
	if err != nil {
		t.Fatal(err)
	}
	if imp.NewReports != 0 || len(imp.UnknownDomains) != 1 {
		t.Fatalf("unexpected initial import summary: %+v", imp)
	}

	if _, err := e.rep.ResolveUnknownReportDomain("new-vans.example", unassigned.ID, "add"); err != nil {
		t.Fatal(err)
	}
	state, err := e.rep.GetUploadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Summaries) != 1 {
		t.Fatalf("expected 1 upload summary, got %d", len(state.Summaries))
	}
	sum := state.Summaries[0]
	if sum.NewReports != 3 {
		t.Errorf("summary NewReports = %d, want 3", sum.NewReports)
	}
	if len(sum.UnknownDomains) != 0 {
		t.Errorf("summary UnknownDomains = %+v, want empty", sum.UnknownDomains)
	}
	if len(sum.FiledByDomain) != 1 || sum.FiledByDomain[0].DomainFQDN != "new-vans.example" || sum.FiledByDomain[0].NewCount != 3 {
		t.Errorf("summary FiledByDomain = %+v, want new-vans.example with 3 new", sum.FiledByDomain)
	}
}

func TestR2_SPFNamedNonMatchingHintOnlyWhenSPFNeverPassed(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	domID := sum.Results[0].DomainID

	badSPFRecord := `<record><row><source_ip>198.51.100.41</source_ip><count>2</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>northgate.example</header_from><envelope_from>bounces.mailer.example</envelope_from></identifiers><auth_results><spf><domain>mailer.example</domain><result>fail</result></spf></auth_results></record>`
	okSPFRecord := `<record><row><source_ip>203.0.113.52</source_ip><count>4</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>northgate.example</header_from><envelope_from>bounces.esp.example</envelope_from></identifiers><auth_results><spf><domain>esp.example</domain><result>pass</result></spf></auth_results></record>`

	files := writeFinalReports(t, e, dom, "none", 1, badSPFRecord+okSPFRecord)
	if _, err := e.rep.ImportReportFiles(domID, files); err != nil {
		t.Fatal(err)
	}

	dr, err := e.rep.GetDomainReports(domID)
	if err != nil {
		t.Fatal(err)
	}
	var failHint, passHint string
	var foundFail, foundPass bool
	for _, s := range dr.Senders {
		switch s.DisplayName {
		case "mailer.example (not matching)":
			foundFail = true
			failHint = s.NonMatchingHint
		case "esp.example (not matching)":
			foundPass = true
			passHint = s.NonMatchingHint
		}
	}
	if !foundFail || !foundPass {
		t.Fatalf("missing expected senders: foundFail=%v foundPass=%v senders=%+v", foundFail, foundPass, dr.Senders)
	}
	want := "These emails used a mailer.example return address, but SPF failed. They may be forwarded or fake. Check the IP address before marking them."
	if failHint != want {
		t.Errorf("failed-SPF sender hint = %q, want %q", failHint, want)
	}
	if passHint != "" {
		t.Errorf("passed-SPF sender hint = %q, want empty", passHint)
	}
}
