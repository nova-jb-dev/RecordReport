// Package export writes formula-safe UTF-8 CSV exports of RecordReport domain status.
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
	"github.com/nova-jb-dev/RecordReport/internal/domain"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// SanitiseCell neutralises spreadsheet formula injection by prefixing cells that begin with
// '=', '+', '-', '@', '\t', or '\r' (or leading whitespace followed by '=', '+', '-', '@') with a single quote.
func SanitiseCell(s string) string {
	if s == "" {
		return ""
	}
	if strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + s
	}
	return s
}

// ExportDomainsCSV writes all domains and their latest check/review summary as formula-safe CSV to w.
func ExportDomainsCSV(ctx context.Context, st *store.Store, clk clock.Clock, w io.Writer) error {
	if clk == nil {
		clk = clock.RealClock{}
	}
	clients, err := st.ListClients(ctx)
	if err != nil {
		return fmt.Errorf("list clients: %w", err)
	}
	clientNames := make(map[int64]string, len(clients))
	for _, c := range clients {
		clientNames[c.ID] = c.Name
	}

	domains, err := st.ListDomains(ctx)
	if err != nil {
		return fmt.Errorf("list domains: %w", err)
	}
	sort.Slice(domains, func(i, j int) bool {
		ci, cj := clientNames[domains[i].ClientID], clientNames[domains[j].ClientID]
		if !strings.EqualFold(ci, cj) {
			return strings.ToLower(ci) < strings.ToLower(cj)
		}
		return domains[i].FQDN < domains[j].FQDN
	})

	cw := csv.NewWriter(w)
	headers := []string{
		"Client",
		"Domain",
		"Stage",
		"Stage Since",
		"Target Policy",
		"Target Reason",
		"Parked",
		"Microsoft 365",
		"Managed By Parent",
		"Last Checked",
		"Overall Status",
		"SPF Status",
		"DKIM Status",
		"DMARC Status",
		"Next Review Due",
		"Regression Flagged",
		"Regression Summary",
	}
	if err := cw.Write(headers); err != nil {
		return fmt.Errorf("write csv header: %w", err)
	}

	for _, dom := range domains {
		var chk store.CheckRecord
		hasChk := false
		if dom.LastGoodCheckID != nil {
			if c, cerr := st.GetCheck(ctx, *dom.LastGoodCheckID); cerr == nil {
				chk = c
				hasChk = true
			}
		} else if dom.LastAttemptCheckID != nil {
			if c, cerr := st.GetCheck(ctx, *dom.LastAttemptCheckID); cerr == nil {
				chk = c
				hasChk = true
			}
		}

		stageSince := ""
		if dom.StageSince != nil && !dom.StageSince.IsZero() {
			stageSince = dom.StageSince.In(clk.NowLocal().Location()).Format("2006-01-02")
		}

		m365Val := "No"
		if dom.M365Override != nil {
			if *dom.M365Override {
				m365Val = "Yes"
			}
		} else if hasChk && chk.M365Detected {
			m365Val = "Yes"
		}

		parkedVal := "No"
		if dom.IsParked {
			parkedVal = "Yes"
		}

		lastChecked := ""
		overall := "Not checked"
		spfSt, dkimSt, dmarcSt := "", "", ""
		if hasChk {
			lastChecked = chk.CheckedAt.In(clk.NowLocal().Location()).Format(time.RFC3339)
			overall = chk.OverallStatus
			spfSt = chk.SPFStatus
			dkimSt = chk.DKIMStatus
			dmarcSt = chk.DMARCStatus
		}

		dueDate := ""
		if rev, ok, rerr := st.GetOpenReview(ctx, dom.ID); rerr == nil && ok {
			dueDate = rev.DueDate
		}

		regFlag := "No"
		if dom.RegressionFlagged {
			regFlag = "Yes"
		}

		row := []string{
			clientNames[dom.ClientID],
			dom.FQDN,
			stage.StageLabel(dom.CurrentStage),
			stageSince,
			dom.TargetPolicy,
			dom.TargetReason,
			parkedVal,
			m365Val,
			dom.ManagedByParent,
			lastChecked,
			overall,
			spfSt,
			dkimSt,
			dmarcSt,
			dueDate,
			regFlag,
			dom.RegressionSummary,
		}
		for i, cell := range row {
			row[i] = SanitiseCell(cell)
		}
		if err := cw.Write(row); err != nil {
			return fmt.Errorf("write csv row for %s: %w", dom.FQDN, err)
		}
	}

	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("flush csv: %w", err)
	}
	return nil
}

// ExportDomainsCSVToFile writes the CSV export atomically to destPath.
func ExportDomainsCSVToFile(ctx context.Context, st *store.Store, clk clock.Clock, destPath string) error {
	cleanPath := filepath.Clean(destPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create export dir: %w", err)
	}
	tmpPath := cleanPath + ".tmp"
	// #nosec G304 -- destination path chosen by user via OS Save dialog.
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create temp csv file: %w", err)
	}
	if err := ExportDomainsCSV(ctx, st, clk, f); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp csv file: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		if rmErr := os.Remove(cleanPath); rmErr == nil {
			if err2 := os.Rename(tmpPath, cleanPath); err2 == nil {
				return nil
			}
		}
		_ = os.Remove(tmpPath)
		return fmt.Errorf("move csv file into place: %w", err)
	}
	return nil
}

// WriteDomainImportTemplateToFile writes the CSV domain/client import template atomically to destPath.
func WriteDomainImportTemplateToFile(destPath string) error {
	cleanPath := filepath.Clean(destPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create template dir: %w", err)
	}
	tmpPath := cleanPath + ".tmp"
	// #nosec G304 -- destination path chosen by user via OS Save dialog.
	if err := os.WriteFile(tmpPath, []byte(domain.TemplateCSV()), 0o600); err != nil {
		return fmt.Errorf("write template file: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		if rmErr := os.Remove(cleanPath); rmErr == nil {
			if err2 := os.Rename(tmpPath, cleanPath); err2 == nil {
				return nil
			}
		}
		_ = os.Remove(tmpPath)
		return fmt.Errorf("move template file into place: %w", err)
	}
	return nil
}
