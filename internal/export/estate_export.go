package export

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// EstateExportFilter mirrors the active filters on the Estate screen.
type EstateExportFilter struct {
	ClientID   int64
	Stage      string
	Query      string
	MissingRUA bool
}

// HasActiveFilters reports whether any filter narrows the estate export.
func (f EstateExportFilter) HasActiveFilters() bool {
	return f.ClientID > 0 || strings.TrimSpace(f.Stage) != "" || strings.TrimSpace(f.Query) != "" || f.MissingRUA
}

// EstateExportRow represents one domain row in an Estate CSV or PDF export.
type EstateExportRow struct {
	ClientID      int64
	ClientName    string
	ClientSystem  bool
	DNSHost       string
	DomainFQDN    string
	Stage         string
	StageLabel    string
	SPFStatus     string
	DKIMStatus    string
	DMARCStatus   string
	SPFLabel      string
	DKIMLabel     string
	DMARCLabel    string
	MissingRUA    bool
	NextReviewDue string
	LastChecked   string
	HasCheck      bool
}

// EstateExportData holds filtered or full estate export data and metadata.
type EstateExportData struct {
	ExportedDate    string
	FilterSummary   string
	TotalClients    int
	TotalDomains    int
	FixCount        int
	MissingRUACount int
	Rows            []EstateExportRow
}

// BuildEstateExport collects clients, domains, and granular SPF/DKIM/DMARC statuses matching filter.
func BuildEstateExport(ctx context.Context, st *store.Store, clk clock.Clock, filter EstateExportFilter) (EstateExportData, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	clients, err := st.ListClients(ctx)
	if err != nil {
		return EstateExportData{}, fmt.Errorf("list clients: %w", err)
	}
	clientMap := make(map[int64]store.Client, len(clients))
	for _, c := range clients {
		clientMap[c.ID] = c
	}

	estateRows, err := st.ListEstateDomainRows(ctx)
	if err != nil {
		return EstateExportData{}, fmt.Errorf("list estate rows: %w", err)
	}
	findingsMap, _ := st.ListLatestCheckFindingsMap(ctx)

	term := strings.ToLower(strings.TrimSpace(filter.Query))
	stageFilter := strings.TrimSpace(filter.Stage)
	nowLocal := clk.NowLocal()

	var rows []EstateExportRow
	seenClients := make(map[int64]bool)
	fixCount := 0
	missingRUACount := 0

	for _, r := range estateRows {
		dom := r.Domain
		cl := clientMap[dom.ClientID]

		if filter.ClientID > 0 && dom.ClientID != filter.ClientID {
			continue
		}
		if stageFilter != "" && dom.CurrentStage != stageFilter {
			continue
		}

		chk := r.Check
		if r.HasCheck {
			chk.Findings = findingsMap[chk.ID]
		}
		dmarcDisp, missingRUA := stage.DisplayDMARCStatus(chk, r.HasCheck)
		if filter.MissingRUA && !missingRUA {
			continue
		}

		if term != "" {
			clientMatch := strings.Contains(strings.ToLower(cl.Name), term) ||
				strings.Contains(strings.ToLower(cl.DNSHost), term) ||
				strings.Contains(strings.ToLower(cl.Notes), term)
			if !clientMatch && !strings.Contains(strings.ToLower(dom.FQDN), term) {
				continue
			}
		}

		spfSt := "off"
		dkimSt := "off"
		lastChecked := ""
		if r.HasCheck {
			spfSt = chk.SPFStatus
			dkimSt = chk.DKIMStatus
			lastChecked = chk.CheckedAt.In(nowLocal.Location()).Format("2006-01-02 15:04")
		}

		stageLabel := "Not checked yet"
		if r.HasCheck {
			stageLabel = stage.StageLabel(dom.CurrentStage)
			if missingRUA {
				stageLabel += " · No RUA"
			}
		}

		dueDisplay := ""
		if dom.ManagedByParent == "" && r.OpenReviewDue != "" {
			if t, perr := time.Parse("2006-01-02", r.OpenReviewDue); perr == nil {
				dueDisplay = t.Format("2 Jan 2006")
			} else {
				dueDisplay = r.OpenReviewDue
			}
		}

		seenClients[dom.ClientID] = true
		if dom.CurrentStage == stage.StageFixRecords {
			fixCount++
		}
		if missingRUA {
			missingRUACount++
		}

		rows = append(rows, EstateExportRow{
			ClientID:      dom.ClientID,
			ClientName:    cl.Name,
			ClientSystem:  cl.IsSystem,
			DNSHost:       cl.DNSHost,
			DomainFQDN:    dom.FQDN,
			Stage:         dom.CurrentStage,
			StageLabel:    stageLabel,
			SPFStatus:     spfSt,
			DKIMStatus:    dkimSt,
			DMARCStatus:   dmarcDisp,
			SPFLabel:      stage.ProtoStatusLabel(spfSt, false, r.HasCheck),
			DKIMLabel:     stage.ProtoStatusLabel(dkimSt, true, r.HasCheck),
			DMARCLabel:    stage.ProtoStatusLabel(dmarcDisp, false, r.HasCheck),
			MissingRUA:    missingRUA,
			NextReviewDue: dueDisplay,
			LastChecked:   lastChecked,
			HasCheck:      r.HasCheck,
		})
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].ClientSystem != rows[j].ClientSystem {
			return rows[i].ClientSystem
		}
		li, lj := strings.ToLower(rows[i].ClientName), strings.ToLower(rows[j].ClientName)
		if li != lj {
			return li < lj
		}
		return rows[i].DomainFQDN < rows[j].DomainFQDN
	})

	return EstateExportData{
		ExportedDate:    nowLocal.Format("2 Jan 2006"),
		FilterSummary:   buildEstateFilterSummary(filter, clientMap),
		TotalClients:    len(seenClients),
		TotalDomains:    len(rows),
		FixCount:        fixCount,
		MissingRUACount: missingRUACount,
		Rows:            rows,
	}, nil
}

func buildEstateFilterSummary(filter EstateExportFilter, clients map[int64]store.Client) string {
	var parts []string
	if filter.ClientID > 0 {
		name := fmt.Sprintf("Client #%d", filter.ClientID)
		if c, ok := clients[filter.ClientID]; ok && c.Name != "" {
			name = c.Name
		}
		parts = append(parts, "Client: "+name)
	}
	if st := strings.TrimSpace(filter.Stage); st != "" {
		parts = append(parts, "Stage: "+stage.StageLabel(st))
	}
	if filter.MissingRUA {
		parts = append(parts, "Missing RUA")
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		parts = append(parts, fmt.Sprintf("Search: %q", q))
	}
	if len(parts) == 0 {
		return "Full estate"
	}
	return "Filters active: " + strings.Join(parts, " · ")
}

// ExportEstateCSV writes the estate export as formula-safe UTF-8 CSV to w.
func ExportEstateCSV(data EstateExportData, w io.Writer) error {
	cw := csv.NewWriter(w)
	headers := []string{
		"Client",
		"DNS Host",
		"Domain",
		"Stage",
		"SPF",
		"DKIM",
		"DMARC",
		"Next Review",
		"Last Checked",
	}
	if err := cw.Write(headers); err != nil {
		return fmt.Errorf("write estate csv header: %w", err)
	}
	for _, r := range data.Rows {
		line := []string{
			r.ClientName,
			r.DNSHost,
			r.DomainFQDN,
			r.StageLabel,
			r.SPFLabel,
			r.DKIMLabel,
			r.DMARCLabel,
			r.NextReviewDue,
			r.LastChecked,
		}
		for i := range line {
			line[i] = SanitiseCell(line[i])
		}
		if err := cw.Write(line); err != nil {
			return fmt.Errorf("write estate csv row for %s: %w", r.DomainFQDN, err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("flush estate csv: %w", err)
	}
	return nil
}

// ExportEstateCSVToFile writes the filtered or full estate CSV export atomically to destPath.
func ExportEstateCSVToFile(ctx context.Context, st *store.Store, clk clock.Clock, filter EstateExportFilter, destPath string) error {
	data, err := BuildEstateExport(ctx, st, clk, filter)
	if err != nil {
		return err
	}
	return writeFileAtomic(destPath, func(w io.Writer) error {
		return ExportEstateCSV(data, w)
	})
}

// ExportEstatePDF writes a landscape A4 PDF summary of the estate export to w.
func ExportEstatePDF(data EstateExportData, w io.Writer) error {
	cols := []pdfColumn{
		{header: "Client", width: 132, align: "L"},
		{header: "DNS Host", width: 92, align: "L"},
		{header: "Domain", width: 162, align: "L"},
		{header: "Stage", width: 118, align: "L"},
		{header: "SPF", width: 64, align: "C"},
		{header: "DKIM", width: 66, align: "C"},
		{header: "DMARC", width: 70, align: "C"},
		{header: "Next Review", width: 74, align: "L"},
	}

	subtitle := fmt.Sprintf("Exported %s  |  %s", data.ExportedDate, data.FilterSummary)
	meta := fmt.Sprintf("Clients: %d    Domains: %d    Fix records: %d    Missing RUA: %d",
		data.TotalClients, data.TotalDomains, data.FixCount, data.MissingRUACount)

	rep := newLandscapePDFReport("RecordReport - Estate Status", subtitle, meta, cols)
	for _, r := range data.Rows {
		stageFg := pdfStageColor(r)
		rep.addRow([]pdfCell{
			{text: r.ClientName, bold: true},
			{text: r.DNSHost},
			{text: r.DomainFQDN},
			{text: r.StageLabel, fg: stageFg, bold: r.MissingRUA || r.Stage == stage.StageFixRecords},
			pdfStatusCell(r.SPFStatus, r.SPFLabel, r.HasCheck),
			pdfStatusCell(r.DKIMStatus, r.DKIMLabel, r.HasCheck),
			pdfStatusCell(r.DMARCStatus, r.DMARCLabel, r.HasCheck),
			{text: r.NextReviewDue},
		})
	}
	return rep.writeTo(w)
}

// ExportEstatePDFToFile writes the filtered or full estate PDF export atomically to destPath.
func ExportEstatePDFToFile(ctx context.Context, st *store.Store, clk clock.Clock, filter EstateExportFilter, destPath string) error {
	data, err := BuildEstateExport(ctx, st, clk, filter)
	if err != nil {
		return err
	}
	return writeFileAtomic(destPath, func(w io.Writer) error {
		return ExportEstatePDF(data, w)
	})
}

func pdfStageColor(r EstateExportRow) *pdfRGB {
	if r.MissingRUA {
		c := pdfRGB{0.71, 0.25, 0.00}
		return &c
	}
	if r.Stage == stage.StageFixRecords {
		c := pdfRGB{0.70, 0.13, 0.25}
		return &c
	}
	return nil
}

func pdfStatusCell(st, label string, hasCheck bool) pdfCell {
	if !hasCheck {
		fg := pdfRGB{0.40, 0.43, 0.52}
		return pdfCell{text: label, fg: &fg}
	}
	switch st {
	case "ok":
		fg := pdfRGB{0.04, 0.48, 0.36}
		bg := pdfRGB{0.86, 0.96, 0.93}
		return pdfCell{text: label, fg: &fg, bg: &bg, bold: true}
	case "mon":
		fg := pdfRGB{0.01, 0.41, 0.63}
		bg := pdfRGB{0.88, 0.95, 0.996}
		return pdfCell{text: label, fg: &fg, bg: &bg, bold: true}
	case "norua":
		fg := pdfRGB{0.71, 0.25, 0.00}
		bg := pdfRGB{1.00, 0.91, 0.85}
		return pdfCell{text: label, fg: &fg, bg: &bg, bold: true}
	case "warn":
		fg := pdfRGB{0.54, 0.33, 0.00}
		bg := pdfRGB{0.99, 0.93, 0.81}
		return pdfCell{text: label, fg: &fg, bg: &bg, bold: true}
	case "rev":
		fg := pdfRGB{0.29, 0.27, 0.84}
		bg := pdfRGB{0.89, 0.89, 0.98}
		return pdfCell{text: label, fg: &fg, bg: &bg, bold: true}
	case "fail":
		fg := pdfRGB{0.70, 0.13, 0.25}
		bg := pdfRGB{0.99, 0.89, 0.91}
		return pdfCell{text: label, fg: &fg, bg: &bg, bold: true}
	default:
		fg := pdfRGB{0.40, 0.43, 0.52}
		bg := pdfRGB{0.94, 0.95, 0.97}
		return pdfCell{text: label, fg: &fg, bg: &bg}
	}
}

func writeFileAtomic(destPath string, writeFn func(w io.Writer) error) error {
	cleanPath := filepath.Clean(destPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create export dir: %w", err)
	}
	tmpPath := cleanPath + ".tmp"
	// #nosec G304 -- destination path chosen by user via OS Save dialog.
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create temp export file: %w", err)
	}
	if err := writeFn(f); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp export file: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		if rmErr := os.Remove(cleanPath); rmErr == nil {
			if err2 := os.Rename(tmpPath, cleanPath); err2 == nil {
				return nil
			}
		}
		_ = os.Remove(tmpPath)
		return fmt.Errorf("move export file into place: %w", err)
	}
	return nil
}
