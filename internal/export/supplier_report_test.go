package export

import (
	"bytes"
	"context"
	"encoding/csv"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func TestSupplierReportCSVAndTextSummary(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 6, 30, 14, 0, 0, 0, time.UTC), time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	cl, err := st.CreateClient(ctx, "Northgate Motors", "")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	dom, err := st.CreateDomain(ctx, cl.ID, "example.com", "example.com")
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	dom.CurrentStage = "monitor"
	if err := st.UpdateDomain(ctx, dom); err != nil {
		t.Fatalf("UpdateDomain: %v", err)
	}

	// Sender 1: genuine sender with 2 distinct IPs (one passing, one failing on one day).
	snd1, id1, _, err := st.GetOrCreateSenderIdentity(ctx, dom.ID, "provider:m365|match", "Microsoft 365", "Microsoft 365", true, false)
	if err != nil {
		t.Fatalf("GetOrCreateSenderIdentity snd1: %v", err)
	}
	if _, err := st.SetSenderDecision(ctx, dom.ID, snd1.ID, "genuine"); err != nil {
		t.Fatalf("SetSenderDecision: %v", err)
	}

	// Sender 2: hostile formula name to prove CSV formula sanitisation.
	_, id2, _, err := st.GetOrCreateSenderIdentity(ctx, dom.ID, "ip:203.0.113.55|nomatch", "=HYPERLINK(\"http://evil.example\")", "203.0.113.55", false, false)
	if err != nil {
		t.Fatalf("GetOrCreateSenderIdentity snd2: %v", err)
	}

	// Insert two days of reports covering 28 and 29 June 2026.
	day1Begin := time.Date(2026, 6, 28, 0, 0, 0, 0, time.UTC).Unix()
	day1End := time.Date(2026, 6, 29, 0, 0, 0, 0, time.UTC).Unix()
	if _, err := st.InsertReportWithRows(ctx, store.Report{
		DomainID:     dom.ID,
		OrgName:      "receiver.example",
		OrgEmail:     "postmaster@receiver.example",
		ReportID:     "rep-1",
		PolicyDomain: "example.com",
		BeginTS:      day1Begin,
		EndTS:        day1End,
		PublishedP:   "none",
		SchemaFormat: "rfc7489",
	}, []store.ReportRow{
		{
			DomainID:         dom.ID,
			SenderIdentityID: id1.ID,
			UTCDay:           "2026-06-28",
			SourceIP:         "198.51.100.10",
			PTRHostname:      "mail-01.outbound.protection.outlook.com",
			MsgCount:         100,
			SPFStatus:        "matches",
			DKIMStatus:       "matches",
			DMARCPass:        true,
		},
	}); err != nil {
		t.Fatalf("InsertReportWithRows rep1: %v", err)
	}

	day2Begin := time.Date(2026, 6, 29, 0, 0, 0, 0, time.UTC).Unix()
	day2End := time.Date(2026, 6, 30, 0, 0, 0, 0, time.UTC).Unix()
	if _, err := st.InsertReportWithRows(ctx, store.Report{
		DomainID:     dom.ID,
		OrgName:      "receiver.example",
		OrgEmail:     "postmaster@receiver.example",
		ReportID:     "rep-2",
		PolicyDomain: "example.com",
		BeginTS:      day2Begin,
		EndTS:        day2End,
		PublishedP:   "none",
		SchemaFormat: "rfc7489",
	}, []store.ReportRow{
		{
			DomainID:         dom.ID,
			SenderIdentityID: id1.ID,
			UTCDay:           "2026-06-29",
			SourceIP:         "198.51.100.10",
			PTRHostname:      "mail-01.outbound.protection.outlook.com",
			MsgCount:         50,
			SPFStatus:        "matches",
			DKIMStatus:       "matches",
			DMARCPass:        true,
		},
		{
			DomainID:         dom.ID,
			SenderIdentityID: id1.ID,
			UTCDay:           "2026-06-29",
			SourceIP:         "198.51.100.11",
			PTRHostname:      "mail-02.outbound.protection.outlook.com",
			MsgCount:         20,
			SPFStatus:        "mismatch",
			DKIMStatus:       "fails",
			DMARCPass:        false,
		},
		{
			DomainID:         dom.ID,
			SenderIdentityID: id2.ID,
			UTCDay:           "2026-06-29",
			SourceIP:         "203.0.113.55",
			PTRHostname:      "+evil.example",
			MsgCount:         5,
			SPFStatus:        "fails",
			DKIMStatus:       "fails",
			DMARCPass:        false,
		},
	}); err != nil {
		t.Fatalf("InsertReportWithRows rep2: %v", err)
	}

	data, err := BuildSupplierReport(ctx, st, clk, dom, 30)
	if err != nil {
		t.Fatalf("BuildSupplierReport: %v", err)
	}
	if data.CoveredDaysCount != 2 || data.WindowDays != 30 {
		t.Fatalf("coverage = %d/%d, want 2/30", data.CoveredDaysCount, data.WindowDays)
	}
	if len(data.Rows) != 3 {
		t.Fatalf("expected 3 sender+IP rows, got %d: %+v", len(data.Rows), data.Rows)
	}
	if data.Rows[0].SourceIP != "198.51.100.10" || data.Rows[0].Emails != 150 || data.Rows[0].DMARCStatus != "Pass" {
		t.Fatalf("unexpected row 0: %+v", data.Rows[0])
	}
	if data.Rows[1].SourceIP != "198.51.100.11" || data.Rows[1].SPFStatus != "Doesn't match" || data.Rows[1].DMARCStatus != "Fail" {
		t.Fatalf("unexpected row 1: %+v", data.Rows[1])
	}

	if len(data.SummaryRows) != 2 {
		t.Fatalf("expected 2 grouped Standard rows, got %d: %+v", len(data.SummaryRows), data.SummaryRows)
	}
	if data.SummaryRows[0].SenderName != "Microsoft 365" || data.SummaryRows[0].Emails != 170 || data.SummaryRows[0].DMARCStatus != "Fail (150/170 passed)" {
		t.Fatalf("unexpected Standard row 0: %+v", data.SummaryRows[0])
	}

	var stdBuf bytes.Buffer
	if err := WriteSupplierReportCSV(data, false, &stdBuf); err != nil {
		t.Fatalf("WriteSupplierReportCSV standard: %v", err)
	}
	stdCSV := stdBuf.String()
	for _, want := range []string{"Standard (grouped by sender)", "Sender,Detail,Whose,Forwarded,Emails,SPF,DKIM,DMARC,Last Seen", "Microsoft 365,Microsoft 365,Genuine,No,170"} {
		if !strings.Contains(stdCSV, want) {
			t.Errorf("Standard CSV missing %q:\n%s", want, stdCSV)
		}
	}

	var buf bytes.Buffer
	if err := WriteSupplierReportCSV(data, true, &buf); err != nil {
		t.Fatalf("WriteSupplierReportCSV detailed: %v", err)
	}
	cr := csv.NewReader(&buf)
	cr.FieldsPerRecord = -1
	records, err := cr.ReadAll()
	if err != nil {
		t.Fatalf("parse supplier csv: %v", err)
	}
	foundHostile := false
	for _, rec := range records {
		if len(rec) >= 5 && rec[3] == "203.0.113.55" {
			foundHostile = true
			if !strings.HasPrefix(rec[0], "'=") {
				t.Fatalf("hostile sender cell not sanitised: %q", rec[0])
			}
			if !strings.HasPrefix(rec[4], "'+") {
				t.Fatalf("hostile reverse DNS cell not sanitised: %q", rec[4])
			}
		}
	}
	if !foundHostile {
		t.Fatalf("hostile sender row missing from CSV output: %+v", records)
	}

	stdText := FormatSupplierReportText(data, false)
	if !strings.Contains(stdText, "- Microsoft 365 [Genuine] | Emails: 170") {
		t.Errorf("Standard text summary missing grouped Microsoft 365 row:\n%s", stdText)
	}

	text := FormatSupplierReportText(data, true)
	for _, want := range []string{
		"DMARC Report Summary - example.com",
		"Days covered: 2 of 30 days",
		"Microsoft 365 [Genuine]",
		"198.51.100.10 (mail-01.outbound.protection.outlook.com) | Emails: 150 | SPF: Matches | DKIM: Matches | DMARC: Pass",
		"198.51.100.11 (mail-02.outbound.protection.outlook.com) | Emails: 20 | SPF: Doesn't match | DKIM: Fails | DMARC: Fail",
		"203.0.113.55",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("plain-text summary missing %q:\n%s", want, text)
		}
	}
}
