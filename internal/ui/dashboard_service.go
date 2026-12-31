package ui

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/export"
	"github.com/nova-jb-dev/RecordReport/internal/review"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// DashboardService exposes Dashboard queries and Client CRUD to the frontend.
type DashboardService struct {
	b *Backend
}

// NewDashboardService creates a DashboardService backed by b.
func NewDashboardService(b *Backend) *DashboardService {
	return &DashboardService{b: b}
}

// GetDashboard returns clients, prioritised domains, stage counts, and overdue review badge counts.
func (s *DashboardService) GetDashboard() (DashboardData, error) {
	ctx := s.b.ctx
	clients, err := s.b.st.ListClients(ctx)
	if err != nil {
		return DashboardData{}, fmt.Errorf("list clients: %w", err)
	}
	rows, err := s.b.st.ListEstateDomainRows(ctx)
	if err != nil {
		return DashboardData{}, fmt.Errorf("list domains: %w", err)
	}
	findingsMap, _ := s.b.st.ListLatestCheckFindingsMap(ctx)
	cfg := s.b.loadStageSettings(ctx)
	cutoffDay := s.b.clk.NowUTC().AddDate(0, 0, -cfg.ReportWindowDays).Format("2006-01-02")
	unmarkedMap, _ := s.b.st.ListDomainsWithUnmarkedSendersSince(ctx, cutoffDay)
	reportsMap, _ := s.b.st.ListDomainsWithReports(ctx)

	domainCountByClient := make(map[int64]int, len(clients))
	for _, r := range rows {
		domainCountByClient[r.Domain.ClientID]++
	}

	clientDTOs := make([]ClientDTO, 0, len(clients))
	for _, c := range clients {
		clientDTOs = append(clientDTOs, ClientDTO{
			ID:          c.ID,
			Name:        c.Name,
			DNSHost:     c.DNSHost,
			Notes:       c.Notes,
			IsSystem:    c.IsSystem,
			DomainCount: domainCountByClient[c.ID],
		})
	}

	nowLocal := s.b.clk.NowLocal()
	nowUTC := s.b.clk.NowUTC()
	var counts StageCountsDTO
	var overdueCount, dueSoonCount, fixCount int
	items := make([]DashboardDomainItem, 0, len(rows))
	needsDoing := make([]DashboardDomainItem, 0, len(rows))

	for _, row := range rows {
		dom := row.Domain
		chk := row.Check
		hasChk := row.HasCheck
		if hasChk {
			chk.Findings = findingsMap[chk.ID]
		}

		counts.Total++
		switch dom.CurrentStage {
		case stage.StageFixRecords:
			counts.FixRecords++
			fixCount++
		case stage.StageMonitor:
			counts.Monitor++
		case stage.StageQuarantine:
			counts.Quarantine++
		case stage.StageReject:
			counts.Reject++
		}

		hasUnmarked := unmarkedMap[dom.ID]
		readyToMove := false
		if !dom.IsParked && dom.ManagedByParent == "" &&
			(dom.CurrentStage == stage.StageMonitor || dom.CurrentStage == stage.StageQuarantine) &&
			dom.CurrentStage != dom.TargetPolicy && hasChk && chk.OverallStatus != "fail" &&
			!dom.RegressionFlagged && reportsMap[dom.ID] &&
			dom.StageSince != nil && nowUTC.Sub(*dom.StageSince) >= time.Duration(cfg.StageDays)*24*time.Hour {
			if g, gerr := stage.EvaluateGate(ctx, s.b.st, s.b.clk, dom, cfg); gerr == nil {
				readyToMove = g.CanMoveForward
				if hasUnmarked && len(g.Rules) >= 3 && g.Rules[2].Number == 3 {
					hasUnmarked = !g.Rules[2].Waiting && len(g.UnclassifiedSenders) > 0
				}
			}
		} else if hasUnmarked {
			hasUnmarked = stage.HasUnmarkedSendersInWindow(ctx, s.b.st, s.b.clk, dom.ID, cfg)
		}

		item := DashboardDomainItem{
			ID:                dom.ID,
			ClientID:          dom.ClientID,
			ClientName:        row.ClientName,
			FQDN:              dom.FQDN,
			DisplayName:       dom.DisplayName,
			TargetPolicy:      dom.TargetPolicy,
			IsParked:          dom.IsParked,
			ManagedByParent:   dom.ManagedByParent,
			CurrentStage:      dom.CurrentStage,
			StageLabel:        uncheckedOrStageLabel(dom.CurrentStage, hasChk),
			RegressionFlagged: dom.RegressionFlagged,
			RegressionSummary: dom.RegressionSummary,
			OverallStatus:     "not_checked",
			SPFStatus:         "off",
			DKIMStatus:        "off",
			DMARCStatus:       "off",
			HasUnmarkedSender: hasUnmarked,
			ReadyToMove:       readyToMove,
		}
		if dom.StageSince != nil && !dom.StageSince.IsZero() {
			item.StageSince = dom.StageSince.In(nowLocal.Location()).Format("2 Jan 2006")
		}
		if hasChk {
			item.OverallStatus = chk.OverallStatus
			item.SPFStatus = chk.SPFStatus
			item.DKIMStatus = chk.DKIMStatus
			item.DMARCStatus, item.MissingRUA = stage.DisplayDMARCStatus(chk, true)
			item.LastCheckedAt = chk.CheckedAt.In(nowLocal.Location()).Format(time.RFC3339)
		}

		if dom.ManagedByParent == "" && row.OpenReviewDue != "" {
			item.NextReviewDue = formatDisplayDate(row.OpenReviewDue)
			stLabel, days := review.DueStatus(row.OpenReviewDue, nowLocal)
			item.ReviewStatus = stLabel
			item.DaysUntilDue = days
			switch stLabel {
			case "overdue":
				overdueCount++
			case "due_today", "due_soon":
				dueSoonCount++
			}
		}

		item.NextAction, item.NextRoute = deriveDashboardNextAction(item, chk, hasChk)
		if readyToMove && item.NextAction != "Add a report address" &&
			item.NextAction != "Confirm where reports go" &&
			item.NextAction != "Authorise its reports" {
			nextStage, _ := stage.NextStageFor(dom)
			switch nextStage {
			case stage.StageQuarantine:
				item.NextAction = "Publish quarantine record"
			case stage.StageReject:
				item.NextAction = "Publish reject record"
			default:
				item.NextAction = "Ready to move on"
			}
			item.NextRoute = "domain"
		}

		needs := item.ReviewStatus == "overdue" ||
			((item.ReviewStatus == "due_today" || item.ReviewStatus == "due_soon") && item.DaysUntilDue <= 7) ||
			item.RegressionFlagged ||
			!hasChk ||
			item.CurrentStage == stage.StageFixRecords ||
			item.OverallStatus == "fail" ||
			hasUnmarked ||
			item.NextAction == "Add a report address" ||
			item.NextAction == "Confirm where reports go" ||
			item.NextAction == "Authorise its reports" ||
			readyToMove
		item.NeedsDoing = needs
		if needs && hasUnmarked && item.NextAction == "Open domain" {
			item.NextAction = "Review new sender"
			item.NextRoute = "reports"
		}

		items = append(items, item)
		if needs {
			needsDoing = append(needsDoing, item)
		}
	}

	sort.SliceStable(items, func(i, j int) bool {
		pi, pj := domainPriorityRank(items[i]), domainPriorityRank(items[j])
		if pi != pj {
			return pi < pj
		}
		if items[i].ReviewStatus == "overdue" && items[j].ReviewStatus == "overdue" && items[i].DaysUntilDue != items[j].DaysUntilDue {
			return items[i].DaysUntilDue < items[j].DaysUntilDue
		}
		if items[i].ClientName != items[j].ClientName {
			return strings.ToLower(items[i].ClientName) < strings.ToLower(items[j].ClientName)
		}
		return items[i].FQDN < items[j].FQDN
	})

	sort.SliceStable(needsDoing, func(i, j int) bool {
		pi, pj := attentionPriorityRank(needsDoing[i]), attentionPriorityRank(needsDoing[j])
		if pi != pj {
			return pi < pj
		}
		if needsDoing[i].ReviewStatus == "overdue" && needsDoing[j].ReviewStatus == "overdue" && needsDoing[i].DaysUntilDue != needsDoing[j].DaysUntilDue {
			return needsDoing[i].DaysUntilDue < needsDoing[j].DaysUntilDue
		}
		if needsDoing[i].ClientName != needsDoing[j].ClientName {
			return strings.ToLower(needsDoing[i].ClientName) < strings.ToLower(needsDoing[j].ClientName)
		}
		return needsDoing[i].FQDN < needsDoing[j].FQDN
	})

	return DashboardData{
		Clients:         clientDTOs,
		Domains:         items,
		NeedsDoing:      needsDoing,
		StageCounts:     counts,
		OverdueCount:    overdueCount,
		DueSoonCount:    dueSoonCount,
		FixCount:        fixCount,
		NeedsDoingCount: len(needsDoing),
		IdleCount:       len(items) - len(needsDoing),
		EmptyFirstRun:   len(items) == 0,
	}, nil
}

func attentionPriorityRank(item DashboardDomainItem) int {
	switch {
	case item.ReviewStatus == "overdue":
		return 0
	case item.RegressionFlagged:
		return 1
	case item.CurrentStage == stage.StageFixRecords || item.OverallStatus == "fail":
		return 2
	default:
		return 3
	}
}

// GetEstate returns all clients (Unassigned first when non-empty, then A-Z) and their domain summaries in batch SQL.
func (s *DashboardService) GetEstate() (EstateData, error) {
	ctx := s.b.ctx
	clients, err := s.b.st.ListClients(ctx)
	if err != nil {
		return EstateData{}, fmt.Errorf("list clients: %w", err)
	}
	rows, err := s.b.st.ListEstateDomainRows(ctx)
	if err != nil {
		return EstateData{}, fmt.Errorf("list domains: %w", err)
	}
	findingsMap, _ := s.b.st.ListLatestCheckFindingsMap(ctx)

	nowLocal := s.b.clk.NowLocal()
	var counts StageCountsDTO
	var fixCount, overdueCount, missingRUACount int

	domsByClient := make(map[int64][]EstateDomainItem, len(clients))
	fixByClient := make(map[int64]int, len(clients))
	for _, r := range rows {
		dom := r.Domain
		counts.Total++
		switch dom.CurrentStage {
		case stage.StageFixRecords:
			counts.FixRecords++
			fixCount++
			fixByClient[dom.ClientID]++
		case stage.StageMonitor:
			counts.Monitor++
		case stage.StageQuarantine:
			counts.Quarantine++
		case stage.StageReject:
			counts.Reject++
		}

		item := EstateDomainItem{
			ID:                dom.ID,
			ClientID:          dom.ClientID,
			ClientName:        r.ClientName,
			FQDN:              dom.FQDN,
			IsParked:          dom.IsParked,
			ManagedByParent:   dom.ManagedByParent,
			CurrentStage:      dom.CurrentStage,
			StageLabel:        uncheckedOrStageLabel(dom.CurrentStage, r.HasCheck),
			RegressionFlagged: dom.RegressionFlagged,
			OverallStatus:     "not_checked",
			SPFStatus:         "off",
			DKIMStatus:        "off",
			DMARCStatus:       "off",
		}
		if r.HasCheck {
			chk := r.Check
			chk.Findings = findingsMap[chk.ID]
			item.OverallStatus = chk.OverallStatus
			item.SPFStatus = chk.SPFStatus
			item.DKIMStatus = chk.DKIMStatus
			item.DMARCStatus, item.MissingRUA = stage.DisplayDMARCStatus(chk, true)
			if item.MissingRUA {
				missingRUACount++
			}
			item.LastCheckedAt = chk.CheckedAt.In(nowLocal.Location()).Format(time.RFC3339)
		}
		if dom.ManagedByParent == "" && r.OpenReviewDue != "" {
			item.NextReviewDue = formatDisplayDate(r.OpenReviewDue)
			stLabel, days := review.DueStatus(r.OpenReviewDue, nowLocal)
			item.ReviewStatus = stLabel
			item.DaysUntilDue = days
			if stLabel == "overdue" {
				overdueCount++
			}
		}
		domsByClient[dom.ClientID] = append(domsByClient[dom.ClientID], item)
	}

	var unassigned *EstateClientGroup
	var customGroups []EstateClientGroup
	clientDTOs := make([]ClientDTO, 0, len(clients))
	customClientsCount := 0

	for _, c := range clients {
		list := domsByClient[c.ID]
		clientDTOs = append(clientDTOs, ClientDTO{
			ID:          c.ID,
			Name:        c.Name,
			DNSHost:     c.DNSHost,
			Notes:       c.Notes,
			IsSystem:    c.IsSystem,
			DomainCount: len(list),
		})
		grp := EstateClientGroup{
			ID:          c.ID,
			Name:        c.Name,
			DNSHost:     c.DNSHost,
			Notes:       c.Notes,
			IsSystem:    c.IsSystem,
			DomainCount: len(list),
			FixCount:    fixByClient[c.ID],
			Domains:     list,
		}
		if c.IsSystem {
			if len(list) > 0 {
				unassigned = &grp
			}
		} else {
			customClientsCount++
			customGroups = append(customGroups, grp)
		}
	}

	sort.SliceStable(customGroups, func(i, j int) bool {
		li, lj := strings.ToLower(customGroups[i].Name), strings.ToLower(customGroups[j].Name)
		if li != lj {
			return li < lj
		}
		return customGroups[i].Name < customGroups[j].Name
	})

	groups := make([]EstateClientGroup, 0, len(customGroups)+1)
	if unassigned != nil {
		groups = append(groups, *unassigned)
	}
	groups = append(groups, customGroups...)

	return EstateData{
		Clients:         clientDTOs,
		Groups:          groups,
		StageCounts:     counts,
		TotalClients:    customClientsCount,
		TotalDomains:    counts.Total,
		FixCount:        fixCount,
		OverdueCount:    overdueCount,
		MissingRUACount: missingRUACount,
	}, nil
}

// GetClient returns full details, multiline notes, and failing-first domain rows for clientID.
func (s *DashboardService) GetClient(clientID int64) (ClientDetailDTO, error) {
	if clientID <= 0 {
		return ClientDetailDTO{}, errors.New("invalid client id")
	}
	ctx := s.b.ctx
	c, err := s.b.st.GetClient(ctx, clientID)
	if err != nil {
		return ClientDetailDTO{}, err
	}
	rows, err := s.b.st.ListEstateDomainRows(ctx)
	if err != nil {
		return ClientDetailDTO{}, fmt.Errorf("list domains: %w", err)
	}
	findingsMap, _ := s.b.st.ListLatestCheckFindingsMap(ctx)
	nowLocal := s.b.clk.NowLocal()

	var latestChk time.Time
	fixCount := 0
	domRows := make([]ClientDomainRowDTO, 0)
	for _, r := range rows {
		if r.Domain.ClientID != clientID {
			continue
		}
		dom := r.Domain
		if dom.CurrentStage == stage.StageFixRecords {
			fixCount++
		}
		row := ClientDomainRowDTO{
			DomainID:          dom.ID,
			FQDN:              dom.FQDN,
			IsParked:          dom.IsParked,
			ManagedByParent:   dom.ManagedByParent,
			CurrentStage:      dom.CurrentStage,
			StageLabel:        uncheckedOrStageLabel(dom.CurrentStage, r.HasCheck),
			OverallStatus:     "not_checked",
			SPFStatus:         "off",
			DKIMStatus:        "off",
			DMARCStatus:       "off",
			RegressionFlagged: dom.RegressionFlagged,
		}
		if r.HasCheck {
			chk := r.Check
			chk.Findings = findingsMap[chk.ID]
			row.OverallStatus = chk.OverallStatus
			row.SPFStatus = chk.SPFStatus
			row.DKIMStatus = chk.DKIMStatus
			row.DMARCStatus, row.MissingRUA = stage.DisplayDMARCStatus(chk, true)
			row.CheckedAt = chk.CheckedAt.In(nowLocal.Location()).Format(time.RFC3339)
			row.Findings = chk.Findings
			if chk.CheckedAt.After(latestChk) {
				latestChk = chk.CheckedAt
			}
		}
		if dom.ManagedByParent == "" && r.OpenReviewDue != "" {
			row.NextReviewDue = formatDisplayDate(r.OpenReviewDue)
			row.ReviewStatus, _ = review.DueStatus(r.OpenReviewDue, nowLocal)
		}
		domRows = append(domRows, row)
	}

	sort.SliceStable(domRows, func(i, j int) bool {
		ri, rj := checkStatusRank(domRows[i].OverallStatus), checkStatusRank(domRows[j].OverallStatus)
		if domRows[i].OverallStatus == "not_checked" {
			ri = 5
		}
		if domRows[j].OverallStatus == "not_checked" {
			rj = 5
		}
		if ri != rj {
			return ri < rj
		}
		return domRows[i].FQDN < domRows[j].FQDN
	})

	lastCheckedAt := ""
	if !latestChk.IsZero() {
		lastCheckedAt = latestChk.In(nowLocal.Location()).Format(time.RFC3339)
	}

	return ClientDetailDTO{
		ID:            c.ID,
		Name:          c.Name,
		DNSHost:       c.DNSHost,
		Notes:         c.Notes,
		IsSystem:      c.IsSystem,
		DomainCount:   len(domRows),
		FixCount:      fixCount,
		LastCheckedAt: lastCheckedAt,
		Domains:       domRows,
	}, nil
}

func domainPriorityRank(item DashboardDomainItem) int {
	switch {
	case item.RegressionFlagged:
		return 0
	case item.ReviewStatus == "overdue":
		return 1
	case item.ReviewStatus == "due_today":
		return 2
	case item.ReviewStatus == "due_soon":
		return 3
	case item.CurrentStage == stage.StageFixRecords:
		return 4
	default:
		return 5
	}
}

func deriveDashboardNextAction(item DashboardDomainItem, chk store.CheckRecord, hasChk bool) (string, string) {
	if item.RegressionFlagged {
		return "Fix dropped record", "domain"
	}
	if item.ManagedByParent != "" {
		return "Managed by " + item.ManagedByParent, "domain"
	}
	if !hasChk {
		return "Check DNS", "domain"
	}
	if item.CurrentStage == stage.StageFixRecords {
		if hasChk {
			for _, f := range chk.Findings {
				if f.Level == "fail" {
					switch f.Protocol {
					case "spf":
						return "Fix SPF record", "domain"
					case "dkim":
						return "Publish DKIM", "domain"
					case "dmarc":
						return "Publish DMARC", "domain"
					}
				}
			}
			if !item.IsParked && item.ManagedByParent == "" && stage.CheckNeedsReportAddress(chk) {
				return "Add a report address", "domain"
			}
		}
		return "Fix failing records", "domain"
	}
	if (item.CurrentStage == stage.StageMonitor || item.CurrentStage == stage.StageQuarantine || item.CurrentStage == stage.StageReject) &&
		!item.IsParked && item.ManagedByParent == "" && hasChk && stage.CheckNeedsReportAddress(chk) {
		return "Add a report address", "domain"
	}
	if hasChk {
		for _, f := range chk.Findings {
			if f.Level == "review" && f.Protocol == "rua" {
				return "Confirm where reports go", "domain"
			}
			if f.Level == "warn" && f.Protocol == "rua" && !stage.CheckNeedsReportAddress(chk) {
				return "Authorise its reports", "domain"
			}
		}
	}
	switch item.ReviewStatus {
	case "overdue":
		return "Review overdue", "reports"
	case "due_today":
		return "Review due today", "reports"
	case "due_soon":
		return "Review in " + formatDayCount(item.DaysUntilDue), "reports"
	}
	if item.NextReviewDue != "" {
		if t, err := time.Parse("2006-01-02", item.NextReviewDue); err == nil {
			return "Review on " + t.Format("Mon 2 Jan"), "domain"
		}
	}
	return "Open domain", "domain"
}

func formatDayCount(days int) string {
	if days == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}

func uncheckedOrStageLabel(currentStage string, hasCheck bool) string {
	if !hasCheck {
		return "Not checked yet"
	}
	return stage.StageLabel(currentStage)
}

// CreateClient adds a new named client group with optional notes and DNS host.
func (s *DashboardService) CreateClient(name, notes, dnsHost string) (ClientDTO, error) {
	cleanName := sanitiseSingleLine(name, 120)
	if cleanName == "" {
		return ClientDTO{}, errors.New("client name is required")
	}
	if strings.EqualFold(cleanName, "Unassigned") {
		return ClientDTO{}, store.ErrSystemClient
	}
	cleanDNSHost := sanitiseSingleLine(dnsHost, 120)
	cleanNotes := sanitiseMultiLine(notes, 500)
	c, err := s.b.st.CreateClientWithDNSHost(s.b.ctx, cleanName, cleanDNSHost, cleanNotes)
	if err != nil {
		return ClientDTO{}, err
	}
	return ClientDTO{
		ID:       c.ID,
		Name:     c.Name,
		DNSHost:  c.DNSHost,
		Notes:    c.Notes,
		IsSystem: c.IsSystem,
	}, nil
}

// UpdateClient renames or updates notes and DNS host for a non-system client.
func (s *DashboardService) UpdateClient(id int64, name, notes, dnsHost string) (ClientDTO, error) {
	if id <= 0 {
		return ClientDTO{}, errors.New("invalid client id")
	}
	cleanName := sanitiseSingleLine(name, 120)
	if cleanName == "" {
		return ClientDTO{}, errors.New("client name is required")
	}
	cleanDNSHost := sanitiseSingleLine(dnsHost, 120)
	cleanNotes := sanitiseMultiLine(notes, 500)
	c, err := s.b.st.UpdateClientWithDNSHost(s.b.ctx, id, cleanName, cleanDNSHost, cleanNotes)
	if err != nil {
		return ClientDTO{}, err
	}
	return ClientDTO{
		ID:       c.ID,
		Name:     c.Name,
		DNSHost:  c.DNSHost,
		Notes:    c.Notes,
		IsSystem: c.IsSystem,
	}, nil
}

// DeleteClient removes a client and its associated domains/reports (rejecting "Unassigned").
func (s *DashboardService) DeleteClient(id int64) error {
	if id <= 0 {
		return errors.New("invalid client id")
	}
	if err := s.b.st.DeleteClient(s.b.ctx, id); err != nil {
		return err
	}
	s.b.pruneDeletedDomainsFromLatestCheck(s.b.ctx)
	return nil
}

// DeleteClientKeepDomains moves a client's domains (with reports, senders, reviews, and history)
// to Unassigned and removes the client (rejecting "Unassigned").
func (s *DashboardService) DeleteClientKeepDomains(id int64) error {
	if id <= 0 {
		return errors.New("invalid client id")
	}
	return s.b.st.DeleteClientKeepDomains(s.b.ctx, id)
}

func sanitiseEstateExportFilter(req EstateExportRequest) (export.EstateExportFilter, error) {
	if !req.UseFilters {
		return export.EstateExportFilter{}, nil
	}
	stageVal := strings.TrimSpace(req.Stage)
	switch stageVal {
	case "", stage.StageFixRecords, stage.StageMonitor, stage.StageQuarantine, stage.StageReject:
	default:
		return export.EstateExportFilter{}, errors.New("invalid stage filter")
	}
	clientID := req.ClientID
	if clientID < 0 {
		return export.EstateExportFilter{}, errors.New("invalid client filter")
	}
	return export.EstateExportFilter{
		ClientID:   clientID,
		Stage:      stageVal,
		Query:      sanitiseSingleLine(req.Query, 120),
		MissingRUA: req.MissingRUA,
	}, nil
}

// ExportEstateCSV opens a native OS Save dialog and exports the filtered or full Estate as formula-safe CSV.
func (s *DashboardService) ExportEstateCSV(req EstateExportRequest) (string, error) {
	filter, err := sanitiseEstateExportFilter(req)
	if err != nil {
		return "", err
	}
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	suffix := "full"
	if filter.HasActiveFilters() {
		suffix = "filtered"
	}
	defaultName := fmt.Sprintf("recordreport-estate-%s-%s.csv", suffix, s.b.clk.NowLocal().Format("2006-01-02"))
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Export Estate to CSV",
		DefaultName: defaultName,
		Filters: []FileFilter{
			{DisplayName: "CSV file (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := export.ExportEstateCSVToFile(s.b.ctx, s.b.st, s.b.clk, filter, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// ExportEstatePDF opens a native OS Save dialog and exports the filtered or full Estate as a PDF report.
func (s *DashboardService) ExportEstatePDF(req EstateExportRequest) (string, error) {
	filter, err := sanitiseEstateExportFilter(req)
	if err != nil {
		return "", err
	}
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	suffix := "full"
	if filter.HasActiveFilters() {
		suffix = "filtered"
	}
	defaultName := fmt.Sprintf("recordreport-estate-%s-%s.pdf", suffix, s.b.clk.NowLocal().Format("2006-01-02"))
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Export Estate to PDF",
		DefaultName: defaultName,
		Filters: []FileFilter{
			{DisplayName: "PDF document (*.pdf)", Pattern: "*.pdf"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := export.ExportEstatePDFToFile(s.b.ctx, s.b.st, s.b.clk, filter, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// GetClientSummaryText returns a plain-text status summary for one client suitable for emails or tickets.
func (s *DashboardService) GetClientSummaryText(clientID int64) (string, error) {
	if clientID <= 0 {
		return "", errors.New("invalid client id")
	}
	data, err := export.BuildClientSummary(s.b.ctx, s.b.st, s.b.clk, clientID)
	if err != nil {
		return "", err
	}
	return export.FormatClientSummaryText(data), nil
}

// ExportClientSummaryCSV opens a native OS Save dialog and writes a formula-safe CSV summary for one client.
func (s *DashboardService) ExportClientSummaryCSV(clientID int64) (string, error) {
	if clientID <= 0 {
		return "", errors.New("invalid client id")
	}
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	cl, err := s.b.st.GetClient(s.b.ctx, clientID)
	if err != nil {
		return "", err
	}
	safeName := sanitiseFilenameSlug(cl.Name)
	defaultName := fmt.Sprintf("recordreport-client-%s-%s.csv", safeName, s.b.clk.NowLocal().Format("2006-01-02"))
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Export client summary to CSV",
		DefaultName: defaultName,
		Filters: []FileFilter{
			{DisplayName: "CSV file (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := export.ExportClientSummaryCSVToFile(s.b.ctx, s.b.st, s.b.clk, clientID, dest); err != nil {
		return "", err
	}
	return dest, nil
}

func sanitiseFilenameSlug(raw string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "client"
	}
	return out
}
