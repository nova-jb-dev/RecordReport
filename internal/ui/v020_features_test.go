package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func TestV020_MissingRUABadgesStageRuleAndParked(t *testing.T) {
	e := newUITestEnv(t)

	// 1. Healthy p=none WITH rua -> Monitor + sky-blue "mon"
	e.seedM365("alpha.example.com", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@alpha.example.com")
	// 2. p=none WITHOUT rua -> Fix records + burnt-orange "norua"
	e.seedM365("beta.example.com", "v=DMARC1; p=none;")
	// 3. p=quarantine WITHOUT rua -> Quarantine + burnt-orange "norua"
	e.seedM365("gamma.example.org", "v=DMARC1; p=quarantine;")
	// 4. p=none WITH rua AND pct=50 -> Monitor + amber "warn"
	e.seedM365("delta.example.net", "v=DMARC1; p=none; rua=mailto:quarantine@delta.example.net; pct=50")
	// 5. Parked domain at p=reject WITHOUT rua -> Reject + still burnt-orange "norua"
	e.dnsSrv.SetTXTString("parked.example.org", "v=spf1 -all")
	e.dnsSrv.SetTXTString("_dmarc.parked.example.org", "v=DMARC1; p=reject;")

	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{
		RawInput: "alpha.example.com\nbeta.example.com\ngamma.example.org\ndelta.example.net\nparked.example.org",
	})
	if err != nil {
		t.Fatalf("StartBulkCheck: %v", err)
	}
	byFQDN := map[string]int64{}
	for _, r := range sum.Results {
		byFQDN[r.FQDN] = r.DomainID
	}

	// Mark parked.example.org as parked and recheck.
	parkedID := byFQDN["parked.example.org"]
	parkedDet := e.mustDomain(t, parkedID)
	if _, err := e.dom.UpdateDomainSettings(UpdateDomainSettingsRequest{
		DomainID:     parkedID,
		ClientID:     parkedDet.ClientID,
		TargetPolicy: "reject",
		IsParked:     true,
	}); err != nil {
		t.Fatalf("mark parked: %v", err)
	}
	if _, err := e.dom.CheckDomainNow(parkedID); err != nil {
		t.Fatalf("recheck parked: %v", err)
	}

	est, err := e.dash.GetEstate()
	if err != nil {
		t.Fatalf("GetEstate: %v", err)
	}
	if est.MissingRUACount != 3 {
		t.Errorf("MissingRUACount = %d, want 3 (beta, gamma, parked)", est.MissingRUACount)
	}

	items := map[string]EstateDomainItem{}
	for _, g := range est.Groups {
		for _, d := range g.Domains {
			items[d.FQDN] = d
		}
	}

	if d := items["alpha.example.com"]; d.DMARCStatus != "mon" || d.MissingRUA || d.CurrentStage != "monitor" {
		t.Errorf("alpha: got dmarc=%q missingRua=%v stage=%q", d.DMARCStatus, d.MissingRUA, d.CurrentStage)
	}
	if d := items["beta.example.com"]; d.DMARCStatus != "norua" || !d.MissingRUA || d.CurrentStage != "fix_records" {
		t.Errorf("beta: got dmarc=%q missingRua=%v stage=%q", d.DMARCStatus, d.MissingRUA, d.CurrentStage)
	}
	if d := items["gamma.example.org"]; d.DMARCStatus != "norua" || !d.MissingRUA || d.CurrentStage != "quarantine" {
		t.Errorf("gamma: got dmarc=%q missingRua=%v stage=%q", d.DMARCStatus, d.MissingRUA, d.CurrentStage)
	}
	if d := items["delta.example.net"]; d.DMARCStatus != "warn" || d.MissingRUA || d.CurrentStage != "monitor" {
		t.Errorf("delta: got dmarc=%q missingRua=%v stage=%q", d.DMARCStatus, d.MissingRUA, d.CurrentStage)
	}
	if d := items["parked.example.org"]; d.DMARCStatus != "norua" || !d.MissingRUA || d.CurrentStage != "reject" {
		t.Errorf("parked: got dmarc=%q missingRua=%v stage=%q", d.DMARCStatus, d.MissingRUA, d.CurrentStage)
	}
}

func TestV020_FormatDNSRequestAndEstateClientExports(t *testing.T) {
	e := newUITestEnv(t)
	cl, err := e.dash.CreateClient("Northwind Holdings", "VIP client", "Cloudflare")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	e.seedM365("beta.example.com", "v=DMARC1; p=none;")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: cl.ID, RawInput: "beta.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	domID := sum.Results[0].DomainID

	// Ticket-ready DNS copy
	reqText, err := e.dom.FormatDNSRequest(domID, "TXT", "_dmarc.beta.example.com", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@beta.example.com")
	if err != nil {
		t.Fatalf("FormatDNSRequest: %v", err)
	}
	want := "Record Type: TXT\nHost: _dmarc.beta.example.com (or _dmarc if your provider auto fills)\nPoints to address: v=DMARC1; p=none; sp=none; rua=mailto:quarantine@beta.example.com"
	if reqText != want {
		t.Errorf("FormatDNSRequest:\n got:\n%s\nwant:\n%s", reqText, want)
	}

	// Estate CSV export (filtered)
	csvOut := filepath.Join(t.TempDir(), "estate.csv")
	e.host.saveFile = csvOut
	saved, err := e.dash.ExportEstateCSV(EstateExportRequest{UseFilters: true, Stage: "fix_records", MissingRUA: true})
	if err != nil || saved != csvOut {
		t.Fatalf("ExportEstateCSV: saved=%q err=%v", saved, err)
	}
	// #nosec G304 -- reading temp CSV written by test.
	rawCSV, err := os.ReadFile(csvOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCSV), "beta.example.com") || !strings.Contains(string(rawCSV), "No RUA") {
		t.Errorf("unexpected estate csv:\n%s", string(rawCSV))
	}

	// Estate PDF export (filtered)
	pdfOut := filepath.Join(t.TempDir(), "estate.pdf")
	e.host.saveFile = pdfOut
	savedPDF, err := e.dash.ExportEstatePDF(EstateExportRequest{UseFilters: true, Stage: "fix_records"})
	if err != nil || savedPDF != pdfOut {
		t.Fatalf("ExportEstatePDF: saved=%q err=%v", savedPDF, err)
	}
	// #nosec G304 -- reading temp PDF written by test.
	rawPDF, err := os.ReadFile(pdfOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(rawPDF), "%PDF-1.4") || !strings.Contains(string(rawPDF), "Filters active: Stage: Fix records") {
		t.Errorf("unexpected estate pdf content")
	}

	// Per-client summary text & CSV
	summaryTxt, err := e.dash.GetClientSummaryText(cl.ID)
	if err != nil {
		t.Fatalf("GetClientSummaryText: %v", err)
	}
	if !strings.Contains(summaryTxt, "Client: Northwind Holdings") || !strings.Contains(summaryTxt, "DNS Host: Cloudflare") {
		t.Errorf("unexpected client summary:\n%s", summaryTxt)
	}
	clientCSV := filepath.Join(t.TempDir(), "client.csv")
	e.host.saveFile = clientCSV
	if savedC, err := e.dash.ExportClientSummaryCSV(cl.ID); err != nil || savedC != clientCSV {
		t.Fatalf("ExportClientSummaryCSV: saved=%q err=%v", savedC, err)
	}
}

func TestV020_ReportDateWindowsAndHousekeeping(t *testing.T) {
	e := newUITestEnv(t)
	e.seedM365("example.com", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@example.com")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	domID := sum.Results[0].DomainID
	st := e.backend.st

	snd, si, _, err := st.GetOrCreateSenderIdentity(e.ctx, domID, "provider:m365|match:1", "Microsoft 365", "example.com", true, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetSenderDecision(e.ctx, domID, snd.ID, "genuine"); err != nil {
		t.Fatal(err)
	}

	nowUTC := e.clk.NowUTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	insertAt := func(id string, daysAgo int, msgs int64) {
		d := today.AddDate(0, 0, -daysAgo)
		_, rerr := st.InsertReportWithRows(e.ctx, store.Report{
			DomainID:     domID,
			OrgName:      "reporter.example",
			ReportID:     id,
			PolicyDomain: "example.com",
			BeginTS:      d.Unix(),
			EndTS:        d.Add(24 * time.Hour).Unix(),
			PublishedP:   "none",
			SchemaFormat: "rfc7489",
		}, []store.ReportRow{{
			DomainID:         domID,
			SenderIdentityID: si.ID,
			UTCDay:           d.Format("2006-01-02"),
			SourceIP:         "198.51.100.10",
			MsgCount:         msgs,
			Disposition:      "none",
			EvalDKIM:         "pass",
			EvalSPF:          "pass",
			DKIMStatus:       "matches",
			SPFStatus:        "matches",
			DMARCPass:        true,
			HeaderFrom:       "example.com",
		}})
		if rerr != nil {
			t.Fatalf("insert report %s: %v", id, rerr)
		}
	}

	insertAt("r10", 10, 50)
	insertAt("r45", 45, 75)
	insertAt("r120", 120, 200)

	rep30, err := e.rep.GetDomainReportsWindow(domID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if rep30.ViewWindowDays != 30 || rep30.Senders[0].Emails30d != 50 {
		t.Errorf("30d window: got win=%d msgs=%d", rep30.ViewWindowDays, rep30.Senders[0].Emails30d)
	}

	rep60, err := e.rep.GetDomainReportsWindow(domID, 60)
	if err != nil {
		t.Fatal(err)
	}
	if rep60.ViewWindowDays != 60 || rep60.Senders[0].Emails30d != 125 {
		t.Errorf("60d window: got win=%d msgs=%d", rep60.ViewWindowDays, rep60.Senders[0].Emails30d)
	}

	repAll, err := e.rep.GetDomainReportsWindow(domID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if repAll.ViewWindowDays != 0 || repAll.Senders[0].EmailsTotal != 325 || repAll.CoveredDaysCount != 3 {
		t.Errorf("all-time window: got win=%d total=%d covered=%d", repAll.ViewWindowDays, repAll.Senders[0].EmailsTotal, repAll.CoveredDaysCount)
	}

	// Preview & prune reports older than 90 days.
	prev, err := e.set.PreviewPruneOldReports(90)
	if err != nil {
		t.Fatalf("PreviewPruneOldReports: %v", err)
	}
	if prev.ReportsToDelete != 1 || prev.RowsToDelete != 1 || prev.RemainingReports != 2 {
		t.Fatalf("unexpected prune preview: %+v", prev)
	}

	res, err := e.set.PruneOldReports(90)
	if err != nil {
		t.Fatalf("PruneOldReports: %v", err)
	}
	if res.DeletedReports != 1 || res.DeletedRows != 1 || res.RemainingReports != 2 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
	if res.BackupPath == "" {
		t.Errorf("expected automatic safety backup path")
	} else if _, serr := os.Stat(res.BackupPath); serr != nil {
		t.Errorf("expected safety backup file to exist at %s: %v", res.BackupPath, serr)
	}

	// Verify sender classification and stage history are preserved.
	decs, err := st.ListSenderDecisions(e.ctx, domID)
	if err != nil || decs[snd.ID].Classification != "genuine" {
		t.Errorf("expected sender decision preserved after prune, got %+v err=%v", decs, err)
	}
	hist, err := st.ListStageHistory(e.ctx, domID)
	if err != nil || len(hist) == 0 {
		t.Errorf("expected stage history preserved after prune, got len=%d err=%v", len(hist), err)
	}
}
