package export

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// SupplierSenderSummaryRow represents one grouped sender row (matching the Reports screen table).
type SupplierSenderSummaryRow struct {
	SenderID         int64
	SenderName       string
	Detail           string
	Whose            string
	Forwarded        bool
	Emails           int64
	DMARCPassedCount int64
	SPFStatus        string
	DKIMStatus       string
	DMARCStatus      string
	LastSeenDay      string
}

// SupplierSenderIPRow represents one sender + source IP aggregation for a detailed supplier export.
type SupplierSenderIPRow struct {
	SenderID         int64
	SenderName       string
	Whose            string
	Forwarded        bool
	SourceIP         string
	ReverseDNS       string
	Emails           int64
	DMARCPassedCount int64
	SPFStatus        string
	DKIMStatus       string
	DMARCStatus      string
	LastSeenDay      string
	senderTotal      int64
}

// SupplierReportData holds the domain metadata, coverage summary, grouped sender rows (Standard),
// and per-sender/IP rows (Detailed).
type SupplierReportData struct {
	DomainFQDN       string
	StageLabel       string
	WindowDays       int
	CoveredDaysCount int
	MissingSummary   string
	WindowStartLabel string
	WindowEndLabel   string
	ExportedDate     string
	SummaryRows      []SupplierSenderSummaryRow
	Rows             []SupplierSenderIPRow
}

// BuildSupplierReport gathers days covered and per-sender/source-IP auth statuses for a domain.
// Pass winDays > 0 (e.g. 30, 60, 90) for a rolling window, or winDays == 0 for all stored reports.
func BuildSupplierReport(ctx context.Context, st *store.Store, clk clock.Clock, dom store.Domain, winDays int) (SupplierReportData, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if winDays < 0 {
		winDays = 30
	}

	reports, err := st.ListReports(ctx, dom.ID)
	if err != nil {
		return SupplierReportData{}, fmt.Errorf("list reports: %w", err)
	}
	rows, err := st.ListReportRows(ctx, dom.ID)
	if err != nil {
		return SupplierReportData{}, fmt.Errorf("list report rows: %w", err)
	}
	senders, err := st.ListSenders(ctx, dom.ID)
	if err != nil {
		return SupplierReportData{}, fmt.Errorf("list senders: %w", err)
	}
	idents, err := st.ListSenderIdentities(ctx, dom.ID)
	if err != nil {
		return SupplierReportData{}, fmt.Errorf("list sender identities: %w", err)
	}
	decisions, err := st.ListSenderDecisions(ctx, dom.ID)
	if err != nil {
		return SupplierReportData{}, fmt.Errorf("list sender decisions: %w", err)
	}

	coveredAll := make(map[string]bool)
	for _, rep := range reports {
		for _, day := range report.CoveredUTCDays(rep.BeginTS, rep.EndTS) {
			coveredAll[day] = true
		}
	}

	nowUTC := clk.NowUTC()
	todayUTC := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	todayKey := todayUTC.Format("2006-01-02")
	hasTodayData := coveredAll[todayKey]
	if !hasTodayData {
		for _, r := range rows {
			if r.UTCDay == todayKey {
				hasTodayData = true
				break
			}
		}
	}
	windowEnd := todayUTC.AddDate(0, 0, -1)
	if hasTodayData {
		windowEnd = todayUTC
	}

	coveredCount := 0
	var missingDates []time.Time
	var windowSet map[string]bool
	windowStartLabel := ""
	windowEndLabel := windowEnd.Format("2 Jan 2006")
	missingSummary := ""

	if winDays == 0 {
		coveredCount = len(coveredAll)
		earliestKey := ""
		latestKey := ""
		for day := range coveredAll {
			if earliestKey == "" || day < earliestKey {
				earliestKey = day
			}
			if latestKey == "" || day > latestKey {
				latestKey = day
			}
		}
		for _, r := range rows {
			if r.UTCDay != "" {
				if earliestKey == "" || r.UTCDay < earliestKey {
					earliestKey = r.UTCDay
				}
				if latestKey == "" || r.UTCDay > latestKey {
					latestKey = r.UTCDay
				}
			}
		}
		if earliestKey != "" {
			if t, err := time.Parse("2006-01-02", earliestKey); err == nil {
				windowStartLabel = t.Format("2 Jan 2006")
			} else {
				windowStartLabel = earliestKey
			}
		}
		if latestKey != "" {
			if t, err := time.Parse("2006-01-02", latestKey); err == nil {
				windowEndLabel = t.Format("2 Jan 2006")
			} else {
				windowEndLabel = latestKey
			}
		}
		if coveredCount == 0 {
			missingSummary = "No reports uploaded yet"
		} else {
			dayWord := "days"
			if coveredCount == 1 {
				dayWord = "day"
			}
			missingSummary = fmt.Sprintf("All stored history (%d covered %s)", coveredCount, dayWord)
		}
	} else {
		windowSet = make(map[string]bool, winDays)
		for i := winDays - 1; i >= 0; i-- {
			d := windowEnd.AddDate(0, 0, -i)
			key := d.Format("2006-01-02")
			windowSet[key] = true
			if coveredAll[key] {
				coveredCount++
			} else {
				missingDates = append(missingDates, d)
			}
		}
		windowStartLabel = windowEnd.AddDate(0, 0, -(winDays - 1)).Format("2 Jan 2006")
		missingSummary = formatMissingSummary(missingDates, winDays)
	}

	senderByID := make(map[int64]store.Sender, len(senders))
	for _, snd := range senders {
		senderByID[snd.ID] = snd
	}
	identToSender := make(map[int64]int64, len(idents))
	for _, si := range idents {
		identToSender[si.ID] = si.SenderID
	}

	type groupKey struct {
		senderID int64
		ip       string
	}
	type ipAgg struct {
		senderID    int64
		ip          string
		ptr         string
		emails      int64
		dmarcPassed int64
		spf         string
		dkim        string
		lastDay     string
		allExempt   bool
		hasRows     bool
	}
	byKey := make(map[groupKey]*ipAgg)
	bySender := make(map[int64]*ipAgg, len(senders))
	senderTotals := make(map[int64]int64, len(senders))

	for _, r := range rows {
		if windowSet != nil && !windowSet[r.UTCDay] {
			continue
		}
		sid, ok := identToSender[r.SenderIdentityID]
		if !ok {
			continue
		}
		senderTotals[sid] += r.MsgCount

		sag := bySender[sid]
		if sag == nil {
			sag = &ipAgg{
				senderID:  sid,
				spf:       r.SPFStatus,
				dkim:      r.DKIMStatus,
				allExempt: true,
			}
			bySender[sid] = sag
		}
		sag.hasRows = true
		sag.emails += r.MsgCount
		if r.DMARCPass {
			sag.dmarcPassed += r.MsgCount
		}
		sag.spf = worseAuthStatus(sag.spf, r.SPFStatus)
		sag.dkim = worseAuthStatus(sag.dkim, r.DKIMStatus)
		if r.UTCDay > sag.lastDay {
			sag.lastDay = r.UTCDay
		}
		if !r.IsForwarded || r.ForwardedViaSenderID == nil {
			sag.allExempt = false
		} else if dec, ok := decisions[*r.ForwardedViaSenderID]; !ok || dec.Classification != "genuine" {
			sag.allExempt = false
		}

		ip := strings.TrimSpace(r.SourceIP)
		k := groupKey{senderID: sid, ip: ip}
		ag := byKey[k]
		if ag == nil {
			ag = &ipAgg{
				senderID:  sid,
				ip:        ip,
				spf:       r.SPFStatus,
				dkim:      r.DKIMStatus,
				allExempt: true,
			}
			byKey[k] = ag
		}
		ag.hasRows = true
		ag.emails += r.MsgCount
		if r.DMARCPass {
			ag.dmarcPassed += r.MsgCount
		}
		if ag.ptr == "" && strings.TrimSpace(r.PTRHostname) != "" {
			ag.ptr = strings.TrimSpace(r.PTRHostname)
		}
		ag.spf = worseAuthStatus(ag.spf, r.SPFStatus)
		ag.dkim = worseAuthStatus(ag.dkim, r.DKIMStatus)
		if r.UTCDay > ag.lastDay {
			ag.lastDay = r.UTCDay
		}
		if !r.IsForwarded || r.ForwardedViaSenderID == nil {
			ag.allExempt = false
		} else if dec, ok := decisions[*r.ForwardedViaSenderID]; !ok || dec.Classification != "genuine" {
			ag.allExempt = false
		}
	}

	summaryRows := make([]SupplierSenderSummaryRow, 0, len(bySender))
	for _, sag := range bySender {
		snd := senderByID[sag.senderID]
		whose := "Unmarked"
		if dec, ok := decisions[sag.senderID]; ok {
			switch dec.Classification {
			case "genuine":
				whose = "Genuine"
			case "not_ours":
				whose = "Not ours"
			}
		} else if sag.hasRows && sag.allExempt {
			whose = "Forwarded via Genuine"
		}
		dmarcStr := "Fail"
		switch {
		case sag.dmarcPassed == sag.emails && sag.emails > 0:
			dmarcStr = "Pass"
		case sag.dmarcPassed > 0 && sag.dmarcPassed < sag.emails:
			dmarcStr = fmt.Sprintf("Fail (%d/%d passed)", sag.dmarcPassed, sag.emails)
		}
		summaryRows = append(summaryRows, SupplierSenderSummaryRow{
			SenderID:         sag.senderID,
			SenderName:       snd.DisplayName,
			Detail:           snd.DetailText,
			Whose:            whose,
			Forwarded:        snd.IsForwardedGroup,
			Emails:           sag.emails,
			DMARCPassedCount: sag.dmarcPassed,
			SPFStatus:        authStatusLabel(sag.spf),
			DKIMStatus:       authStatusLabel(sag.dkim),
			DMARCStatus:      dmarcStr,
			LastSeenDay:      sag.lastDay,
		})
	}
	sort.SliceStable(summaryRows, func(i, j int) bool {
		a, b := summaryRows[i], summaryRows[j]
		if a.Forwarded != b.Forwarded {
			return !a.Forwarded
		}
		if a.Emails != b.Emails {
			return a.Emails > b.Emails
		}
		return strings.ToLower(a.SenderName) < strings.ToLower(b.SenderName)
	})

	outRows := make([]SupplierSenderIPRow, 0, len(byKey))
	for _, ag := range byKey {
		snd := senderByID[ag.senderID]
		whose := "Unmarked"
		if dec, ok := decisions[ag.senderID]; ok {
			switch dec.Classification {
			case "genuine":
				whose = "Genuine"
			case "not_ours":
				whose = "Not ours"
			}
		} else if ag.hasRows && ag.allExempt {
			whose = "Forwarded via Genuine"
		}

		dmarcStr := "Fail"
		switch {
		case ag.dmarcPassed == ag.emails && ag.emails > 0:
			dmarcStr = "Pass"
		case ag.dmarcPassed > 0 && ag.dmarcPassed < ag.emails:
			dmarcStr = fmt.Sprintf("Fail (%d/%d passed)", ag.dmarcPassed, ag.emails)
		}

		outRows = append(outRows, SupplierSenderIPRow{
			SenderID:         ag.senderID,
			SenderName:       snd.DisplayName,
			Whose:            whose,
			Forwarded:        snd.IsForwardedGroup,
			SourceIP:         ag.ip,
			ReverseDNS:       ag.ptr,
			Emails:           ag.emails,
			DMARCPassedCount: ag.dmarcPassed,
			SPFStatus:        authStatusLabel(ag.spf),
			DKIMStatus:       authStatusLabel(ag.dkim),
			DMARCStatus:      dmarcStr,
			LastSeenDay:      ag.lastDay,
			senderTotal:      senderTotals[ag.senderID],
		})
	}

	sort.SliceStable(outRows, func(i, j int) bool {
		a, b := outRows[i], outRows[j]
		if a.Forwarded != b.Forwarded {
			return !a.Forwarded
		}
		if a.senderTotal != b.senderTotal {
			return a.senderTotal > b.senderTotal
		}
		if a.SenderName != b.SenderName {
			return strings.ToLower(a.SenderName) < strings.ToLower(b.SenderName)
		}
		if a.Emails != b.Emails {
			return a.Emails > b.Emails
		}
		return a.SourceIP < b.SourceIP
	})

	return SupplierReportData{
		DomainFQDN:       dom.FQDN,
		StageLabel:       stage.StageLabel(dom.CurrentStage),
		WindowDays:       winDays,
		CoveredDaysCount: coveredCount,
		MissingSummary:   missingSummary,
		WindowStartLabel: windowStartLabel,
		WindowEndLabel:   windowEndLabel,
		ExportedDate:     clk.NowLocal().Format("2006-01-02"),
		SummaryRows:      summaryRows,
		Rows:             outRows,
	}, nil
}

// WriteSupplierReportCSV writes a formula-safe UTF-8 CSV summary of a domain's DMARC reports.
// When detailed is false (Standard), it writes one grouped row per sender matching the app's table.
// When detailed is true (Detailed), it writes one row per sender + source IP with Reverse DNS.
func WriteSupplierReportCSV(data SupplierReportData, detailed bool, w io.Writer) error {
	cw := csv.NewWriter(w)
	modeLabel := "Standard (grouped by sender)"
	if detailed {
		modeLabel = "Detailed (by source IP)"
	}
	windowRange := "All time"
	if data.WindowStartLabel != "" && data.WindowEndLabel != "" {
		windowRange = fmt.Sprintf("%s to %s", data.WindowStartLabel, data.WindowEndLabel)
	}
	daysCoveredText := fmt.Sprintf("%d of %d days", data.CoveredDaysCount, data.WindowDays)
	if data.WindowDays == 0 {
		daysCoveredText = fmt.Sprintf("%d days (all time)", data.CoveredDaysCount)
	}
	metaRows := [][]string{
		{"Domain", data.DomainFQDN},
		{"Current Stage", data.StageLabel},
		{"Export View", modeLabel},
		{"Report Window", windowRange},
		{"Days Covered", daysCoveredText},
		{"Coverage Notes", data.MissingSummary},
		{"Exported", data.ExportedDate},
		{},
	}
	for _, r := range metaRows {
		safe := make([]string, len(r))
		for i, cell := range r {
			safe[i] = SanitiseCell(cell)
		}
		if err := cw.Write(safe); err != nil {
			return fmt.Errorf("write supplier csv meta: %w", err)
		}
	}

	if !detailed {
		headers := []string{
			"Sender",
			"Detail",
			"Whose",
			"Forwarded",
			"Emails",
			"SPF",
			"DKIM",
			"DMARC",
			"Last Seen",
		}
		if err := cw.Write(headers); err != nil {
			return fmt.Errorf("write supplier csv header: %w", err)
		}
		for _, row := range data.SummaryRows {
			fwd := "No"
			if row.Forwarded {
				fwd = "Yes"
			}
			cells := []string{
				row.SenderName,
				row.Detail,
				row.Whose,
				fwd,
				strconv.FormatInt(row.Emails, 10),
				row.SPFStatus,
				row.DKIMStatus,
				row.DMARCStatus,
				row.LastSeenDay,
			}
			for i, cell := range cells {
				cells[i] = SanitiseCell(cell)
			}
			if err := cw.Write(cells); err != nil {
				return fmt.Errorf("write supplier csv row: %w", err)
			}
		}
	} else {
		headers := []string{
			"Sender",
			"Whose",
			"Forwarded",
			"Source IP",
			"Reverse DNS",
			"Emails",
			"SPF",
			"DKIM",
			"DMARC",
			"Last Seen",
		}
		if err := cw.Write(headers); err != nil {
			return fmt.Errorf("write supplier csv header: %w", err)
		}
		for _, row := range data.Rows {
			fwd := "No"
			if row.Forwarded {
				fwd = "Yes"
			}
			cells := []string{
				row.SenderName,
				row.Whose,
				fwd,
				row.SourceIP,
				row.ReverseDNS,
				strconv.FormatInt(row.Emails, 10),
				row.SPFStatus,
				row.DKIMStatus,
				row.DMARCStatus,
				row.LastSeenDay,
			}
			for i, cell := range cells {
				cells[i] = SanitiseCell(cell)
			}
			if err := cw.Write(cells); err != nil {
				return fmt.Errorf("write supplier csv row: %w", err)
			}
		}
	}

	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("flush supplier csv: %w", err)
	}
	return nil
}

// ExportDomainReportCSVToFile writes the supplier report CSV atomically to destPath.
func ExportDomainReportCSVToFile(ctx context.Context, st *store.Store, clk clock.Clock, dom store.Domain, winDays int, detailed bool, destPath string) error {
	data, err := BuildSupplierReport(ctx, st, clk, dom, winDays)
	if err != nil {
		return err
	}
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
	if err := WriteSupplierReportCSV(data, detailed, f); err != nil {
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

// FormatSupplierReportText formats a clean plain-text supplier summary suitable for email or support tickets.
// When detailed is false (Standard), it outputs one concise line per sender matching the app's table.
// When detailed is true (Detailed), it breaks each sender down by source IP and reverse DNS.
func FormatSupplierReportText(data SupplierReportData, detailed bool) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "DMARC Report Summary - %s\n", data.DomainFQDN)
	_, _ = fmt.Fprintf(&b, "Current stage: %s\n", data.StageLabel)
	if data.WindowDays == 0 {
		rangePart := "all time"
		if data.WindowStartLabel != "" && data.WindowEndLabel != "" {
			rangePart = fmt.Sprintf("%s to %s", data.WindowStartLabel, data.WindowEndLabel)
		}
		_, _ = fmt.Fprintf(&b, "Days covered: %d days (%s - %s)\n",
			data.CoveredDaysCount, rangePart, data.MissingSummary)
	} else {
		_, _ = fmt.Fprintf(&b, "Days covered: %d of %d days (%s to %s - %s)\n",
			data.CoveredDaysCount, data.WindowDays, data.WindowStartLabel, data.WindowEndLabel, data.MissingSummary)
	}
	_, _ = fmt.Fprintf(&b, "Exported: %s\n", data.ExportedDate)

	if len(data.SummaryRows) == 0 {
		b.WriteString("\nNo report rows stored for this domain yet.\n")
		return b.String()
	}

	if !detailed {
		b.WriteString("\nSenders:\n")
		for _, row := range data.SummaryRows {
			fwdLabel := ""
			if row.Forwarded {
				fwdLabel = ", Forwarded"
			}
			detailPart := ""
			if row.Detail != "" && !strings.EqualFold(row.Detail, row.SenderName) {
				detailPart = fmt.Sprintf(" (%s)", row.Detail)
			}
			_, _ = fmt.Fprintf(&b, "- %s%s [%s%s] | Emails: %d | SPF: %s | DKIM: %s | DMARC: %s | Last seen: %s\n",
				row.SenderName, detailPart, row.Whose, fwdLabel, row.Emails, row.SPFStatus, row.DKIMStatus, row.DMARCStatus, row.LastSeenDay)
		}
		return b.String()
	}

	b.WriteString("\nSenders and source IPs:\n")
	lastSenderKey := ""
	for _, row := range data.Rows {
		senderKey := fmt.Sprintf("%d|%s", row.SenderID, row.SenderName)
		if senderKey != lastSenderKey {
			lastSenderKey = senderKey
			fwdLabel := ""
			if row.Forwarded {
				fwdLabel = ", Forwarded"
			}
			_, _ = fmt.Fprintf(&b, "- %s [%s%s]\n", row.SenderName, row.Whose, fwdLabel)
		}
		ipPart := row.SourceIP
		if ipPart == "" {
			ipPart = "(unknown IP)"
		}
		if row.ReverseDNS != "" {
			ipPart = fmt.Sprintf("%s (%s)", ipPart, row.ReverseDNS)
		}
		_, _ = fmt.Fprintf(&b, "  IP: %s | Emails: %d | SPF: %s | DKIM: %s | DMARC: %s | Last seen: %s\n",
			ipPart, row.Emails, row.SPFStatus, row.DKIMStatus, row.DMARCStatus, row.LastSeenDay)
	}
	return b.String()
}

func worseAuthStatus(cur, next string) string {
	rank := func(v string) int {
		switch v {
		case "matches":
			return 0
		case "mismatch":
			return 1
		case "inconsistent":
			return 2
		default:
			return 3
		}
	}
	if cur == "" || rank(next) > rank(cur) {
		return next
	}
	return cur
}

func authStatusLabel(st string) string {
	switch st {
	case "matches":
		return "Matches"
	case "mismatch":
		return "Doesn't match"
	case "inconsistent":
		return "Inconsistent"
	default:
		return "Fails"
	}
}

func formatMissingSummary(missing []time.Time, winDays int) string {
	if len(missing) == 0 {
		return fmt.Sprintf("All %d days covered", winDays)
	}
	if len(missing) == winDays {
		return "No reports yet"
	}
	if len(missing) <= 2 {
		parts := make([]string, len(missing))
		for i, d := range missing {
			parts[i] = d.Format("2 Jan")
		}
		return strings.Join(parts, " and ") + " missing"
	}
	return fmt.Sprintf("%d days missing", len(missing))
}
