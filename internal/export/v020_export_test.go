package export

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func TestFormatDNSRequest(t *testing.T) {
	t.Run("DMARC TXT", func(t *testing.T) {
		got := FormatDNSRequest("txt", "_dmarc.example.com.", "example.com", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@example.com")
		want := "Record Type: TXT\nHost: _dmarc.example.com (or _dmarc if your provider auto fills)\nPoints to address: v=DMARC1; p=none; sp=none; rua=mailto:quarantine@example.com"
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("Apex SPF TXT", func(t *testing.T) {
		got := FormatDNSRequest("TXT", "example.com", "example.com", "v=spf1 include:spf.protection.outlook.com -all")
		want := "Record Type: TXT\nHost: example.com (or @ if your provider auto fills)\nPoints to address: v=spf1 include:spf.protection.outlook.com -all"
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("DKIM CNAME", func(t *testing.T) {
		got := FormatDNSRequest("cname", "selector1._domainkey.example.org", "example.org", "selector1-example-org._domainkey.contoso.onmicrosoft.com")
		want := "Record Type: CNAME\nHost: selector1._domainkey.example.org (or selector1._domainkey if your provider auto fills)\nPoints to address: selector1-example-org._domainkey.contoso.onmicrosoft.com"
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})
}

func TestEstateExportCSVAndPDFAndClientSummary(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC), time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	c1, err := st.CreateClientWithDNSHost(ctx, "=FormulaClient", "Cloudflare", "Primary client")
	if err != nil {
		t.Fatalf("create c1: %v", err)
	}
	c2, err := st.CreateClientWithDNSHost(ctx, "Northwind Holdings", "GoDaddy", "")
	if err != nil {
		t.Fatalf("create c2: %v", err)
	}

	saveCheck := func(dom store.Domain, dmarcStatus, parsedJSON string, findings []store.CheckFinding) {
		chk, cerr := st.SaveCheck(ctx, store.CheckRecord{
			DomainID:        dom.ID,
			CheckedAt:       clk.NowUTC(),
			OverallStatus:   "pass_with_notes",
			SPFStatus:       "ok",
			DKIMStatus:      "ok",
			DMARCStatus:     dmarcStatus,
			DNSRoute:        "direct",
			DMARCParsedJSON: parsedJSON,
			Findings:        findings,
		})
		if cerr != nil {
			t.Fatalf("save check %s: %v", dom.FQDN, cerr)
		}
		dom.LastGoodCheckID = &chk.ID
		dom.LastAttemptCheckID = &chk.ID
		if uerr := st.UpdateDomain(ctx, dom); uerr != nil {
			t.Fatalf("update dom %s: %v", dom.FQDN, uerr)
		}
	}

	dMon, err := st.CreateDomain(ctx, c1.ID, "alpha.example.com", "alpha.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dMon.CurrentStage = stage.StageMonitor
	saveCheck(dMon, "warn", `{"version":"DMARC1","p":"none","hasP":true,"rua":[{"cleanUri":"mailto:dmarc@alpha.example.com","valid":true}]}`,
		[]store.CheckFinding{{Protocol: "dmarc", Level: "warn", Code: "dmarc_p_none", Message: "p=none"}})

	dNoRua, err := st.CreateDomain(ctx, c2.ID, "beta.example.com", "beta.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dNoRua.CurrentStage = stage.StageFixRecords
	saveCheck(dNoRua, "warn", `{"version":"DMARC1","p":"none","hasP":true}`,
		[]store.CheckFinding{{Protocol: "dmarc", Level: "warn", Code: "dmarc_p_none"}, {Protocol: "rua", Level: "warn", Code: "dmarc_no_rua"}})

	// Full estate export
	full, err := BuildEstateExport(ctx, st, clk, EstateExportFilter{})
	if err != nil {
		t.Fatalf("BuildEstateExport full: %v", err)
	}
	if full.TotalDomains != 2 || full.MissingRUACount != 1 || full.FilterSummary != "Full estate" {
		t.Fatalf("unexpected full summary: %+v", full)
	}

	var csvBuf bytes.Buffer
	if err := ExportEstateCSV(full, &csvBuf); err != nil {
		t.Fatalf("ExportEstateCSV: %v", err)
	}
	recs, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 csv rows, got %d", len(recs))
	}
	// Formula injection sanitisation on client name
	if recs[1][0] != "'=FormulaClient" {
		t.Errorf("expected formula sanitisation, got %q", recs[1][0])
	}
	if recs[1][6] != "Monitor" {
		t.Errorf("expected alpha DMARC label Monitor, got %q", recs[1][6])
	}
	if recs[2][6] != "No RUA" || recs[2][3] != "Fix records · No RUA" {
		t.Errorf("expected beta No RUA + Fix records · No RUA, got stage=%q dmarc=%q", recs[2][3], recs[2][6])
	}

	// Filtered export (Fix records + Missing RUA)
	filtered, err := BuildEstateExport(ctx, st, clk, EstateExportFilter{
		Stage:      stage.StageFixRecords,
		MissingRUA: true,
	})
	if err != nil {
		t.Fatalf("BuildEstateExport filtered: %v", err)
	}
	if filtered.TotalDomains != 1 || filtered.Rows[0].DomainFQDN != "beta.example.com" {
		t.Fatalf("unexpected filtered rows: %+v", filtered.Rows)
	}
	if !strings.Contains(filtered.FilterSummary, "Fix records") || !strings.Contains(filtered.FilterSummary, "Missing RUA") {
		t.Errorf("unexpected filter summary: %q", filtered.FilterSummary)
	}

	var pdfBuf bytes.Buffer
	if err := ExportEstatePDF(filtered, &pdfBuf); err != nil {
		t.Fatalf("ExportEstatePDF: %v", err)
	}
	pdfStr := pdfBuf.String()
	if !strings.HasPrefix(pdfStr, "%PDF-1.4") || !strings.Contains(pdfStr, "%%EOF") || !strings.Contains(pdfStr, "xref") {
		t.Fatalf("invalid PDF structure")
	}
	if !strings.Contains(pdfStr, "beta.example.com") || !strings.Contains(pdfStr, "No RUA") || !strings.Contains(pdfStr, "Fix records") {
		t.Errorf("expected domain and filter content in PDF")
	}

	// Multi-page PDF check (40 rows)
	multi := filtered
	multi.Rows = make([]EstateExportRow, 0, 40)
	for i := 0; i < 40; i++ {
		r := filtered.Rows[0]
		r.DomainFQDN = fmt.Sprintf("dom-%02d.example.org", i)
		multi.Rows = append(multi.Rows, r)
	}
	multi.TotalDomains = 40
	var multiBuf bytes.Buffer
	if err := ExportEstatePDF(multi, &multiBuf); err != nil {
		t.Fatalf("ExportEstatePDF multi-page: %v", err)
	}
	if !strings.Contains(multiBuf.String(), "Page 2 of 2") {
		t.Errorf("expected 2-page PDF for 40 rows")
	}

	// Per-client summary text & CSV
	csum, err := BuildClientSummary(ctx, st, clk, c2.ID)
	if err != nil {
		t.Fatalf("BuildClientSummary: %v", err)
	}
	txt := FormatClientSummaryText(csum)
	if !strings.Contains(txt, "Client: Northwind Holdings") ||
		!strings.Contains(txt, "DNS Host: GoDaddy") ||
		!strings.Contains(txt, "beta.example.com") ||
		!strings.Contains(txt, "DMARC: No RUA") {
		t.Errorf("unexpected client summary text:\n%s", txt)
	}
	var ccsv bytes.Buffer
	if err := ExportClientSummaryCSV(csum, &ccsv); err != nil {
		t.Fatalf("ExportClientSummaryCSV: %v", err)
	}
	if !strings.Contains(ccsv.String(), "beta.example.com") || !strings.Contains(ccsv.String(), "No RUA") {
		t.Errorf("unexpected client summary CSV:\n%s", ccsv.String())
	}
}

func TestSupplierReportWindowFilteringAndAllTime(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC), time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cl, err := st.CreateClient(ctx, "Northwind Holdings", "")
	if err != nil {
		t.Fatal(err)
	}
	dom, err := st.CreateDomain(ctx, cl.ID, "example.com", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	dom.CurrentStage = stage.StageMonitor
	_ = st.UpdateDomain(ctx, dom)

	_, si, _, err := st.GetOrCreateSenderIdentity(ctx, dom.ID, "provider:m365|match:1", "Microsoft 365", "example.com", true, false)
	if err != nil {
		t.Fatal(err)
	}

	addDay := func(id string, d time.Time, count int64) {
		_, rerr := st.InsertReportWithRows(ctx, store.Report{
			DomainID:     dom.ID,
			OrgName:      "reporter.example",
			ReportID:     id,
			PolicyDomain: dom.FQDN,
			BeginTS:      d.Unix(),
			EndTS:        d.Add(24 * time.Hour).Unix(),
			PublishedP:   "none",
			SchemaFormat: "rfc7489",
		}, []store.ReportRow{{
			DomainID:         dom.ID,
			SenderIdentityID: si.ID,
			UTCDay:           d.Format("2006-01-02"),
			SourceIP:         "192.0.2.10",
			MsgCount:         count,
			Disposition:      "none",
			EvalDKIM:         "pass",
			EvalSPF:          "pass",
			DKIMStatus:       "matches",
			SPFStatus:        "matches",
			DMARCPass:        true,
			HeaderFrom:       dom.FQDN,
		}})
		if rerr != nil {
			t.Fatalf("insert report %s: %v", id, rerr)
		}
	}

	addDay("recent", time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC), 100)
	addDay("mid", time.Date(2026, 5, 15, 0, 0, 0, 0, time.UTC), 200)
	addDay("old", time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC), 400)

	r30, err := BuildSupplierReport(ctx, st, clk, dom, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(r30.SummaryRows) != 1 || r30.SummaryRows[0].Emails != 100 {
		t.Errorf("30d expected 100 emails, got %+v", r30.SummaryRows)
	}

	r60, err := BuildSupplierReport(ctx, st, clk, dom, 60)
	if err != nil {
		t.Fatal(err)
	}
	if len(r60.SummaryRows) != 1 || r60.SummaryRows[0].Emails != 300 {
		t.Errorf("60d expected 300 emails, got %+v", r60.SummaryRows)
	}

	rAll, err := BuildSupplierReport(ctx, st, clk, dom, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rAll.SummaryRows) != 1 || rAll.SummaryRows[0].Emails != 700 || rAll.CoveredDaysCount != 3 {
		t.Errorf("all-time expected 700 emails & 3 covered days, got %+v (covered=%d)", rAll.SummaryRows, rAll.CoveredDaysCount)
	}
	txtAll := FormatSupplierReportText(rAll, false)
	if !strings.Contains(txtAll, "Days covered: 3 days") {
		t.Errorf("expected all-time coverage line, got:\n%s", txtAll)
	}
}
