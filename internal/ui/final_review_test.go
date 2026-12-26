package ui

// Final review regression tests (J1 and J3 to J6). Put this file in internal/ui.
// All names are reserved .example names and all addresses are documentation ranges.

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func finalReport(dom, policy string, day time.Time, extra string) string {
	b := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).Unix()
	return fmt.Sprintf(`<?xml version="1.0"?><feedback>
<report_metadata><org_name>receiver.example</org_name><report_id>%s-%s-%d</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>
<policy_published><domain>%s</domain><p>%s</p><sp>%s</sp></policy_published>
<record><row><source_ip>192.0.2.10</source_ip><count>160</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>%s</header_from></identifiers><auth_results><dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim><spf><domain>%s</domain><result>pass</result></spf></auth_results></record>%s</feedback>`,
		dom, policy, b, b, b+86399, dom, policy, policy, dom, dom, dom, extra)
}

func writeFinalReports(t *testing.T, e *uiTestEnv, dom, policy string, days int, extra string) []string {
	t.Helper()
	dir := t.TempDir()
	var out []string
	for i := 1; i <= days; i++ {
		p := filepath.Join(dir, fmt.Sprintf("%s-%s-%03d.xml", dom, policy, i))
		if err := os.WriteFile(p, []byte(finalReport(dom, policy, e.clk.NowUTC().AddDate(0, 0, -i), extra)), 0o600); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// readyDomain returns a domain at Monitor whose five rules all pass and whose next record is saved.
func readyDomain(t *testing.T) (*uiTestEnv, int64) {
	t.Helper()
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	e.clk.Advance(31 * 24 * time.Hour)
	if _, err := e.rep.ImportReportFiles(id, writeFinalReports(t, e, dom, "none", 30, "")); err != nil {
		t.Fatal(err)
	}
	reps, err := e.rep.GetDomainReports(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range reps.Senders {
		if _, err := e.rep.ClassifySender(id, s.ID, "genuine"); err != nil {
			t.Fatal(err)
		}
	}
	d, err := e.dom.CheckDomainNow(id)
	if err != nil || !d.Gate.CanMoveForward || d.SavedSuggestion == nil {
		t.Fatalf("setup: canMove=%v suggestion=%v err=%v", d.Gate.CanMoveForward, d.SavedSuggestion, err)
	}
	return e, id
}

// J1a: a new unmarked sender must stop the app telling the user to publish the tighter record.
func TestFinal_J1a_NewUnmarkedSenderWithdrawsSuggestion(t *testing.T) {
	e, id := readyDomain(t)
	saved := e.mustDomain(t, id).SavedSuggestion.Value
	extra := `<record><row><source_ip>203.0.113.77</source_ip><count>400</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>northgate.example</header_from></identifiers><auth_results><spf><domain>payroll.example</domain><result>pass</result></spf></auth_results></record>`
	// policy "quarantine" only makes the report ids different, so these are new reports.
	if _, err := e.rep.ImportReportFiles(id, writeFinalReports(t, e, "northgate.example", "quarantine", 5, extra)); err != nil {
		t.Fatal(err)
	}
	d := e.mustDomain(t, id)
	if d.Gate.CanMoveForward {
		t.Fatal("setup: the new sender should make the checks fail")
	}
	if d.SavedSuggestion != nil {
		t.Errorf("checks now fail, but the Domain screen still says to publish %q", d.SavedSuggestion.Value)
	}
	// If the record was already published, confirming it must still work (F3).
	e.dnsSrv.SetTXTString("_dmarc.northgate.example", saved)
	c, err := e.dom.ConfirmPublishedRecord(ConfirmPublishedRequest{DomainID: id, TargetStage: stage.StageQuarantine, ExpectedValue: saved})
	if err != nil || !c.Confirmed {
		t.Errorf("an already published record must still confirm: %+v err=%v", c, err)
	}
}

// J1b: if the live record's report address changes, the suggestion must be rebuilt from the live record.
func TestFinal_J1b_SuggestionFollowsLiveRecord(t *testing.T) {
	e, id := readyDomain(t)
	e.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:dmarcreports@northgate.example")
	d, err := e.dom.CheckDomainNow(id)
	if err != nil || d.SavedSuggestion == nil {
		t.Fatalf("no suggestion: %v", err)
	}
	rua := d.SavedSuggestion.Expected.RUA
	if len(rua) != 1 || rua[0].Address != "dmarcreports@northgate.example" {
		t.Errorf("suggestion still uses the old report address: %q", d.SavedSuggestion.Value)
	}
}

// J1c: a day passing with nothing else changed must not withdraw the suggestion (F3).
func TestFinal_J1c_SuggestionSurvivesOvernight(t *testing.T) {
	e, id := readyDomain(t)
	e.clk.Advance(24 * time.Hour)
	if e.mustDomain(t, id).SavedSuggestion == nil {
		t.Error("the suggestion disappeared overnight with nothing changed")
	}
}

// J3: a second upload must not throw away the first.
func TestFinal_J3_SecondUploadKeepsFirst(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	first, second := writeFinalReports(t, e, dom, "none", 200, ""), writeFinalReports(t, e, dom, "quarantine", 5, "")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); e.rep.HandleDroppedFiles(id, first) }()
	time.Sleep(40 * time.Millisecond)
	go func() { defer wg.Done(); e.rep.HandleDroppedFiles(id, second) }()
	wg.Wait()
	reps, err := e.rep.GetDomainReports(id)
	if err != nil {
		t.Fatal(err)
	}
	if reps.ReportCount != 205 {
		t.Errorf("filed %d of 205 reports; the second upload cancelled the first", reps.ReportCount)
	}
}

// J4: Check screen results must not outlive the domain or the database they came from.
func TestFinal_J4a_DeletedDomainStaysDeleted(t *testing.T) {
	e := newUITestEnv(t)
	e.seedM365("fernhill.example", "")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "fernhill.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.dom.DeleteDomain(sum.Results[0].DomainID); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.chk.GetLatestCheckSummary(); len(s.Results) != 0 {
		t.Errorf("Check screen still lists the deleted domain %s", s.Results[0].FQDN)
	}
	_, _ = e.chk.RecheckFailed()
	if ds, _ := e.dom.ListDomains(); len(ds) != 0 {
		t.Errorf("Recheck brought back the deleted domain %s", ds[0].FQDN)
	}
}

func TestFinal_J4b_RestoreClearsOldResults(t *testing.T) {
	e := newUITestEnv(t)
	bk := filepath.Join(t.TempDir(), "empty.db")
	if err := e.st.Backup(e.ctx, bk); err != nil {
		t.Fatal(err)
	}
	e.seedM365("fernhill.example", "")
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "fernhill.example"}); err != nil {
		t.Fatal(err)
	}
	e.host.openFile = bk
	if ok, err := e.set.RestoreDatabase(); err != nil || !ok {
		t.Fatalf("restore: %v %v", ok, err)
	}
	if s, _ := e.chk.GetLatestCheckSummary(); len(s.Results) != 0 {
		t.Errorf("Check screen shows %d domain(s) from before the restore", len(s.Results))
	}
}

// J5: Cancel must leave domains that were not finished as they were.
func TestFinal_J5_CancelDoesNotSaveUnfinishedChecks(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id, before := sum.Results[0].DomainID, sum.Results[0].OverallStatus
	cancelled := 0
	for try := 0; try < 60; try++ {
		done := make(chan struct{})
		go func() {
			for {
				select {
				case <-done:
					return
				default:
					e.chk.CancelCheck()
				}
			}
		}()
		sum, err = e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
		close(done)
		if err != nil {
			t.Fatal(err)
		}
		if !sum.Cancelled {
			continue
		}
		cancelled++
		if d := e.mustDomain(t, id); d.OverallStatus != before {
			t.Fatalf("Cancel changed %s from %q to %q (%s)", dom, before, d.OverallStatus, d.ErrorDetail)
		}
	}
	if cancelled == 0 {
		t.Fatal("no run was cancelled, so nothing was tested")
	}
}

func (e *uiTestEnv) mustDomain(t *testing.T, id int64) DomainDetailDTO {
	t.Helper()
	d, err := e.dom.GetDomain(id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// J6: work that finishes after the database closes must get an error, not crash the program.
func TestFinal_J6_ClosedStoreReturnsError(t *testing.T) {
	e := newUITestEnv(t)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("using the store after Close crashed: %v", r)
		}
	}()
	if _, err := e.st.ListDomains(e.ctx); err == nil {
		t.Error("ListDomains after Close should return an error")
	}
	if err := e.st.UpsertIPRDNS(e.ctx, store.IPRDNSCache{IP: "192.0.2.10"}); err == nil {
		t.Error("UpsertIPRDNS after Close should return an error")
	}
}
