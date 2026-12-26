package export

import (
	"bytes"
	"context"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func TestSanitiseCell_FormulaInjectionPayloads(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"northgate.example", "northgate.example"},
		{"=CMD|'/C calc'!A0", "'=CMD|'/C calc'!A0"},
		{"+1+1", "'+1+1"},
		{"-2+3", "'-2+3"},
		{"@SUM(1,1)", "'@SUM(1,1)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=2+2", "'\r=2+2"},
		{"  =HYPERLINK(\"http://evil.example\")", "'  =HYPERLINK(\"http://evil.example\")"},
		{"  +cmd", "'  +cmd"},
	}
	for _, tc := range cases {
		if got := SanitiseCell(tc.in); got != tc.want {
			t.Errorf("SanitiseCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExportDomainsCSV_ProtectsHostileFieldsAndWritesFile(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 6, 15, 11, 30, 0, 0, time.UTC), time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	client, err := st.CreateClient(ctx, "=CMD|'/C calc'!A0", "hostile client name")
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	dom, err := st.CreateDomain(ctx, client.ID, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}
	dom.TargetPolicy = "quarantine"
	dom.TargetReason = "@SUM(1,1) mailing lists"
	dom.RegressionFlagged = true
	dom.RegressionSummary = "+1+1 regression"
	if err := st.UpdateDomain(ctx, dom); err != nil {
		t.Fatalf("update domain: %v", err)
	}

	chk, err := st.SaveCheck(ctx, store.CheckRecord{
		DomainID:      dom.ID,
		CheckedAt:     clk.NowUTC(),
		OverallStatus: "pass",
		SPFStatus:     "ok",
		DKIMStatus:    "ok",
		DMARCStatus:   "ok",
		DNSRoute:      "direct",
		M365Detected:  true,
	})
	if err != nil {
		t.Fatalf("save check: %v", err)
	}
	dom.LastGoodCheckID = &chk.ID
	dom.LastAttemptCheckID = &chk.ID
	if err := st.UpdateDomain(ctx, dom); err != nil {
		t.Fatalf("update check pointers: %v", err)
	}

	var buf bytes.Buffer
	if err := ExportDomainsCSV(ctx, st, clk, &buf); err != nil {
		t.Fatalf("ExportDomainsCSV: %v", err)
	}

	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse exported csv: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 csv rows (header + 1 domain), got %d", len(records))
	}
	row := records[1]
	if row[0] != "'=CMD|'/C calc'!A0" {
		t.Errorf("client cell not sanitised: %q", row[0])
	}
	if row[1] != "northgate.example" {
		t.Errorf("domain cell = %q", row[1])
	}
	if row[5] != "'@SUM(1,1) mailing lists" {
		t.Errorf("target reason cell not sanitised: %q", row[5])
	}
	if row[16] != "'+1+1 regression" {
		t.Errorf("regression summary cell not sanitised: %q", row[16])
	}

	outFile := filepath.Join(dir, "export.csv")
	if err := ExportDomainsCSVToFile(ctx, st, clk, outFile); err != nil {
		t.Fatalf("ExportDomainsCSVToFile: %v", err)
	}
	// #nosec G304 -- test temporary file path.
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read exported file: %v", err)
	}
	if !strings.Contains(string(raw), "northgate.example") {
		t.Fatalf("exported file missing domain:\n%s", string(raw))
	}
}
