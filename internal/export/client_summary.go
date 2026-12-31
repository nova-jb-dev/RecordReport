package export

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// ClientSummaryRow holds one domain's status for a single client export.
type ClientSummaryRow struct {
	FQDN          string
	Stage         string
	StageLabel    string
	SPFLabel      string
	DKIMLabel     string
	DMARCLabel    string
	MissingRUA    bool
	NextReviewDue string
	NextAction    string
}

// ClientSummaryData holds a single client's estate status summary for plain-text copy or CSV export.
type ClientSummaryData struct {
	ClientID        int64
	ClientName      string
	DNSHost         string
	ExportedDate    string
	DomainCount     int
	FixCount        int
	MissingRUACount int
	Rows            []ClientSummaryRow
}

// BuildClientSummary builds the status summary for clientID.
func BuildClientSummary(ctx context.Context, st *store.Store, clk clock.Clock, clientID int64) (ClientSummaryData, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	client, err := st.GetClient(ctx, clientID)
	if err != nil {
		return ClientSummaryData{}, err
	}
	estateRows, err := st.ListEstateDomainRows(ctx)
	if err != nil {
		return ClientSummaryData{}, fmt.Errorf("list client domains: %w", err)
	}
	findingsMap, _ := st.ListLatestCheckFindingsMap(ctx)
	nowLocal := clk.NowLocal()

	var rows []ClientSummaryRow
	fixCount := 0
	missingRUACount := 0

	for _, r := range estateRows {
		if r.Domain.ClientID != clientID {
			continue
		}
		dom := r.Domain
		chk := r.Check
		if r.HasCheck {
			chk.Findings = findingsMap[chk.ID]
		}
		dmarcDisp, missingRUA := stage.DisplayDMARCStatus(chk, r.HasCheck)
		spfSt := "off"
		dkimSt := "off"
		if r.HasCheck {
			spfSt = chk.SPFStatus
			dkimSt = chk.DKIMStatus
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

		action := deriveClientSummaryAction(dom, chk, r.HasCheck, missingRUA)
		if dom.CurrentStage == stage.StageFixRecords {
			fixCount++
		}
		if missingRUA {
			missingRUACount++
		}

		rows = append(rows, ClientSummaryRow{
			FQDN:          dom.FQDN,
			Stage:         dom.CurrentStage,
			StageLabel:    stageLabel,
			SPFLabel:      stage.ProtoStatusLabel(spfSt, false, r.HasCheck),
			DKIMLabel:     stage.ProtoStatusLabel(dkimSt, true, r.HasCheck),
			DMARCLabel:    stage.ProtoStatusLabel(dmarcDisp, false, r.HasCheck),
			MissingRUA:    missingRUA,
			NextReviewDue: dueDisplay,
			NextAction:    action,
		})
	}

	sort.SliceStable(rows, func(i, j int) bool {
		return rows[i].FQDN < rows[j].FQDN
	})

	return ClientSummaryData{
		ClientID:        client.ID,
		ClientName:      client.Name,
		DNSHost:         client.DNSHost,
		ExportedDate:    nowLocal.Format("2 Jan 2006"),
		DomainCount:     len(rows),
		FixCount:        fixCount,
		MissingRUACount: missingRUACount,
		Rows:            rows,
	}, nil
}

func deriveClientSummaryAction(dom store.Domain, chk store.CheckRecord, hasCheck, missingRUA bool) string {
	if dom.RegressionFlagged {
		return "Fix dropped record"
	}
	if dom.ManagedByParent != "" {
		return "Managed by " + dom.ManagedByParent
	}
	if !hasCheck {
		return "Check DNS"
	}
	var fails []string
	for _, f := range chk.Findings {
		if f.Level == "fail" {
			proto := strings.ToUpper(f.Protocol)
			if !containsString(fails, proto) {
				fails = append(fails, proto)
			}
		}
	}
	if len(fails) > 0 {
		msg := "Fix " + strings.Join(fails, ", ")
		if missingRUA && !dom.IsParked {
			msg += "; add RUA"
		}
		return msg
	}
	if missingRUA && !dom.IsParked {
		return "Add DMARC report address (rua)"
	}
	for _, f := range chk.Findings {
		if f.Level == "review" && f.Protocol == "rua" {
			return "Confirm report destination"
		}
		if f.Level == "warn" && f.Protocol == "rua" && !missingRUA {
			return "Authorise external RUA"
		}
	}
	if dom.CurrentStage == stage.StageReject || dom.CurrentStage == dom.TargetPolicy {
		return "At target"
	}
	return "Continue monitoring"
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

// FormatClientSummaryText returns a clean plain-text summary suitable for emails and tickets.
func FormatClientSummaryText(data ClientSummaryData) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Client: %s\n", data.ClientName)
	if strings.TrimSpace(data.DNSHost) != "" {
		fmt.Fprintf(&b, "DNS Host: %s\n", data.DNSHost)
	}
	fmt.Fprintf(&b, "Date: %s\n", data.ExportedDate)
	fmt.Fprintf(&b, "Domains: %d (%d to fix, %d missing RUA)\n", data.DomainCount, data.FixCount, data.MissingRUACount)

	if len(data.Rows) == 0 {
		b.WriteString("\nNo domains assigned to this client.\n")
		return b.String()
	}

	b.WriteString("\n")
	for _, r := range data.Rows {
		fmt.Fprintf(&b, "- %s | Stage: %s | SPF: %s, DKIM: %s, DMARC: %s",
			r.FQDN, r.StageLabel, r.SPFLabel, r.DKIMLabel, r.DMARCLabel)
		if r.NextReviewDue != "" {
			fmt.Fprintf(&b, " | Next review: %s", r.NextReviewDue)
		}
		if r.NextAction != "" {
			fmt.Fprintf(&b, " | Next: %s", r.NextAction)
		}
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// ExportClientSummaryCSV writes a single client's status summary as formula-safe UTF-8 CSV.
func ExportClientSummaryCSV(data ClientSummaryData, w io.Writer) error {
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
		"Next Action",
	}
	if err := cw.Write(headers); err != nil {
		return fmt.Errorf("write client csv header: %w", err)
	}
	for _, r := range data.Rows {
		line := []string{
			data.ClientName,
			data.DNSHost,
			r.FQDN,
			r.StageLabel,
			r.SPFLabel,
			r.DKIMLabel,
			r.DMARCLabel,
			r.NextReviewDue,
			r.NextAction,
		}
		for i := range line {
			line[i] = SanitiseCell(line[i])
		}
		if err := cw.Write(line); err != nil {
			return fmt.Errorf("write client csv row for %s: %w", r.FQDN, err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("flush client csv: %w", err)
	}
	return nil
}

// ExportClientSummaryCSVToFile writes a single client's CSV summary atomically to destPath.
func ExportClientSummaryCSVToFile(ctx context.Context, st *store.Store, clk clock.Clock, clientID int64, destPath string) error {
	data, err := BuildClientSummary(ctx, st, clk, clientID)
	if err != nil {
		return err
	}
	return writeFileAtomic(destPath, func(w io.Writer) error {
		return ExportClientSummaryCSV(data, w)
	})
}
