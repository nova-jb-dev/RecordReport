package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func TestStage3_ExportDomainReportCSVAndTextSummary(t *testing.T) {
	env := newUITestEnv(t)

	cl, err := env.dash.CreateClient("Northgate Motors", "", "Cloudflare")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	dom, err := env.st.CreateDomain(env.ctx, cl.ID, "example.com", "example.com")
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	snd, ident, _, err := env.st.GetOrCreateSenderIdentity(env.ctx, dom.ID, "provider:m365|match", "Microsoft 365", "Microsoft 365", true, false)
	if err != nil {
		t.Fatalf("GetOrCreateSenderIdentity: %v", err)
	}
	if _, err := env.st.SetSenderDecision(env.ctx, dom.ID, snd.ID, "genuine"); err != nil {
		t.Fatalf("SetSenderDecision: %v", err)
	}
	dayBegin := time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC).Unix()
	dayEnd := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	if _, err := env.st.InsertReportWithRows(env.ctx, store.Report{
		DomainID:     dom.ID,
		OrgName:      "receiver.example",
		OrgEmail:     "postmaster@receiver.example",
		ReportID:     "stage3-rep-1",
		PolicyDomain: "example.com",
		BeginTS:      dayBegin,
		EndTS:        dayEnd,
		PublishedP:   "none",
		SchemaFormat: "rfc7489",
	}, []store.ReportRow{{
		DomainID:         dom.ID,
		SenderIdentityID: ident.ID,
		UTCDay:           "2026-05-31",
		SourceIP:         "198.51.100.25",
		PTRHostname:      "mail.outbound.protection.outlook.com",
		MsgCount:         42,
		SPFStatus:        "matches",
		DKIMStatus:       "matches",
		DMARCPass:        true,
	}}); err != nil {
		t.Fatalf("InsertReportWithRows: %v", err)
	}

	dest := filepath.Join(t.TempDir(), "supplier-report-detailed.csv")
	env.host.saveFile = dest
	saved, err := env.rep.ExportDomainReportCSV(dom.ID, true)
	if err != nil {
		t.Fatalf("ExportDomainReportCSV detailed: %v", err)
	}
	if saved != dest {
		t.Fatalf("saved = %q, want %q", saved, dest)
	}
	// #nosec G304 -- reading temp CSV written by test.
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read exported csv: %v", err)
	}
	csvStr := string(raw)
	for _, want := range []string{"Domain,example.com", "Detailed (by source IP)", "1 of 30 days", "Microsoft 365", "198.51.100.25", "42", "Matches", "Pass"} {
		if !strings.Contains(csvStr, want) {
			t.Errorf("exported detailed CSV missing %q:\n%s", want, csvStr)
		}
	}

	stdDest := filepath.Join(t.TempDir(), "supplier-report-standard.csv")
	env.host.saveFile = stdDest
	if _, err := env.rep.ExportDomainReportCSV(dom.ID, false); err != nil {
		t.Fatalf("ExportDomainReportCSV standard: %v", err)
	}
	// #nosec G304 -- reading temp CSV written by test.
	stdRaw, err := os.ReadFile(stdDest)
	if err != nil {
		t.Fatalf("read standard csv: %v", err)
	}
	if !strings.Contains(string(stdRaw), "Standard (grouped by sender)") || !strings.Contains(string(stdRaw), "Microsoft 365,Microsoft 365,Genuine,No,42") {
		t.Errorf("unexpected standard CSV:\n%s", string(stdRaw))
	}

	text, err := env.rep.GetDomainReportTextSummary(dom.ID, true)
	if err != nil {
		t.Fatalf("GetDomainReportTextSummary detailed: %v", err)
	}
	for _, want := range []string{"DMARC Report Summary - example.com", "Days covered: 1 of 30 days", "198.51.100.25", "Emails: 42"} {
		if !strings.Contains(text, want) {
			t.Errorf("detailed text summary missing %q:\n%s", want, text)
		}
	}

	stdText, err := env.rep.GetDomainReportTextSummary(dom.ID, false)
	if err != nil {
		t.Fatalf("GetDomainReportTextSummary standard: %v", err)
	}
	if !strings.Contains(stdText, "- Microsoft 365 [Genuine] | Emails: 42") {
		t.Errorf("standard text summary unexpected:\n%s", stdText)
	}
}
