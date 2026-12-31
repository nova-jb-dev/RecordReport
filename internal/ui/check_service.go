package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/domain"
	"github.com/nova-jb-dev/RecordReport/internal/export"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// CheckService exposes domain input cleaning, file import, and bulk DNS checking to the frontend.
type CheckService struct {
	b *Backend
}

// NewCheckService creates a CheckService backed by b.
func NewCheckService(b *Backend) *CheckService {
	return &CheckService{b: b}
}

// ParseDomainInput cleans and validates a raw list of domains, URLs, emails, or CSV lines.
func (s *CheckService) ParseDomainInput(raw string) ParseDomainPreview {
	res := domain.ParseInput(raw)
	accepted := make([]string, 0, len(res.Domains))
	for _, d := range res.Domains {
		accepted = append(accepted, d.FQDN)
	}
	return ParseDomainPreview{
		Accepted:  accepted,
		Rejected:  res.Rejected,
		Truncated: res.Truncated,
	}
}

// OpenDomainListFile opens a native OS file dialog for a .txt or .csv domain list and parses it safely.
func (s *CheckService) OpenDomainListFile() (ParseDomainPreview, error) {
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return ParseDomainPreview{}, err
	}
	path, err := h.OpenFile(FileDialogOpts{
		Title: "Choose a domain list (.txt or .csv)",
		Filters: []FileFilter{
			{DisplayName: "Domain lists (*.txt, *.csv)", Pattern: "*.txt;*.csv"},
		},
	})
	if err != nil || strings.TrimSpace(path) == "" {
		return ParseDomainPreview{}, err
	}
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return ParseDomainPreview{}, fmt.Errorf("read domain list: %w", err)
	}
	if info.IsDir() {
		return ParseDomainPreview{}, errors.New("selected path is a folder, not a file")
	}
	if info.Size() > limits.MaxDomainInputFileBytes {
		return ParseDomainPreview{}, fmt.Errorf("domain list file exceeds %d MiB limit", limits.MaxDomainInputFileBytes>>20)
	}
	// #nosec G304 -- user-selected domain list file bounded by MaxDomainInputFileBytes.
	f, err := os.Open(cleanPath)
	if err != nil {
		return ParseDomainPreview{}, fmt.Errorf("open domain list: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limits.MaxDomainInputFileBytes+1))
	if err != nil {
		return ParseDomainPreview{}, fmt.Errorf("read domain list: %w", err)
	}
	if int64(len(raw)) > limits.MaxDomainInputFileBytes {
		return ParseDomainPreview{}, fmt.Errorf("domain list file exceeds %d MiB limit", limits.MaxDomainInputFileBytes>>20)
	}
	return s.ParseDomainInput(string(raw)), nil
}

// SaveDomainImportTemplate opens a native OS Save dialog and writes a ready-to-fill CSV template
// containing domain, client, dns_host, and notes columns.
func (s *CheckService) SaveDomainImportTemplate() (string, error) {
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Save domain import template",
		DefaultName: "recordreport-domains-template.csv",
		Filters: []FileFilter{
			{DisplayName: "CSV file (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := export.WriteDomainImportTemplateToFile(dest); err != nil {
		return "", err
	}
	return dest, nil
}

// OpenDomainImportFile opens a native OS file dialog for a .csv or .txt domain file,
// parses structured client/dns_host/notes columns (or plain domain lists), and previews
// which clients will be created or matched against the local database.
func (s *CheckService) OpenDomainImportFile() (DomainImportPreviewDTO, error) {
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return DomainImportPreviewDTO{}, err
	}
	path, err := h.OpenFile(FileDialogOpts{
		Title: "Import domains (.csv or .txt)",
		Filters: []FileFilter{
			{DisplayName: "Domain lists (*.csv, *.txt)", Pattern: "*.csv;*.txt"},
		},
	})
	if err != nil || strings.TrimSpace(path) == "" {
		return DomainImportPreviewDTO{}, err
	}
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return DomainImportPreviewDTO{}, fmt.Errorf("read import file: %w", err)
	}
	if info.IsDir() {
		return DomainImportPreviewDTO{}, errors.New("selected path is a folder, not a file")
	}
	if info.Size() > limits.MaxDomainInputFileBytes {
		return DomainImportPreviewDTO{}, fmt.Errorf("import file exceeds %d MiB limit", limits.MaxDomainInputFileBytes>>20)
	}
	// #nosec G304 -- user-selected import file bounded by MaxDomainInputFileBytes.
	f, err := os.Open(cleanPath)
	if err != nil {
		return DomainImportPreviewDTO{}, fmt.Errorf("open import file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limits.MaxDomainInputFileBytes+1))
	if err != nil {
		return DomainImportPreviewDTO{}, fmt.Errorf("read import file: %w", err)
	}
	if int64(len(raw)) > limits.MaxDomainInputFileBytes {
		return DomainImportPreviewDTO{}, fmt.Errorf("import file exceeds %d MiB limit", limits.MaxDomainInputFileBytes>>20)
	}
	return s.previewImportFile(filepath.Base(cleanPath), string(raw))
}

func (s *CheckService) previewImportFile(fileName, raw string) (DomainImportPreviewDTO, error) {
	parsed := domain.ParseImportFile(raw)
	ctx := s.b.ctx

	existingClientsList, err := s.b.st.ListClients(ctx)
	if err != nil {
		return DomainImportPreviewDTO{}, fmt.Errorf("load clients: %w", err)
	}
	clientByLower := make(map[string]store.Client, len(existingClientsList))
	clientByID := make(map[int64]store.Client, len(existingClientsList))
	for _, c := range existingClientsList {
		clientByLower[strings.ToLower(c.Name)] = c
		clientByID[c.ID] = c
	}

	existingDoms, err := s.b.st.ListDomains(ctx)
	if err != nil {
		return DomainImportPreviewDTO{}, fmt.Errorf("load domains: %w", err)
	}
	domClientByFQDN := make(map[string]store.Client, len(existingDoms))
	for _, d := range existingDoms {
		if c, ok := clientByID[d.ClientID]; ok {
			domClientByFQDN[strings.ToLower(d.FQDN)] = c
		}
	}

	preview := DomainImportPreviewDTO{
		FileName:        sanitiseSingleLine(fileName, 200),
		Structured:      parsed.Structured,
		Rows:            make([]DomainImportRowDTO, 0, len(parsed.Rows)),
		NewClients:      make([]ImportClientPreviewDTO, 0),
		ExistingClients: make([]ImportClientPreviewDTO, 0),
		DuplicatesCount: parsed.DuplicatesCount,
		Rejected:        parsed.Rejected,
		Truncated:       parsed.Truncated,
	}

	for _, r := range parsed.Rows {
		cleanClient := sanitiseSingleLine(r.ClientName, 120)
		if strings.EqualFold(cleanClient, "Unassigned") {
			cleanClient = ""
		}
		cleanHost := sanitiseSingleLine(r.DNSHost, 120)
		cleanNotes := sanitiseMultiLine(r.Notes, 500)
		if cleanClient == "" {
			preview.UnassignedCount++
		}
		rowDTO := DomainImportRowDTO{
			FQDN:       r.FQDN,
			ClientName: cleanClient,
			DNSHost:    cleanHost,
			Notes:      cleanNotes,
		}
		if curClient, exists := domClientByFQDN[strings.ToLower(r.FQDN)]; exists && cleanClient != "" && !strings.EqualFold(curClient.Name, cleanClient) {
			rowDTO.AlreadyInClientName = curClient.Name
		}
		preview.Rows = append(preview.Rows, rowDTO)
	}

	for _, spec := range parsed.Clients {
		cleanName := sanitiseSingleLine(spec.Name, 120)
		if cleanName == "" || strings.EqualFold(cleanName, "Unassigned") {
			continue
		}
		cleanHost := sanitiseSingleLine(spec.DNSHost, 120)
		cleanNotes := sanitiseMultiLine(spec.Notes, 500)
		if existing, ok := clientByLower[strings.ToLower(cleanName)]; ok && !existing.IsSystem {
			preview.ExistingClients = append(preview.ExistingClients, ImportClientPreviewDTO{
				ID:              existing.ID,
				Name:            existing.Name,
				DNSHost:         cleanHost,
				Notes:           cleanNotes,
				DomainCount:     spec.DomainCount,
				IsNew:           false,
				WillFillDNSHost: existing.DNSHost == "" && cleanHost != "",
				WillFillNotes:   existing.Notes == "" && cleanNotes != "",
			})
		} else if !ok {
			preview.NewClients = append(preview.NewClients, ImportClientPreviewDTO{
				Name:        cleanName,
				DNSHost:     cleanHost,
				Notes:       cleanNotes,
				DomainCount: spec.DomainCount,
				IsNew:       true,
			})
		}
	}

	return preview, nil
}

// ImportDomainsFromFile re-validates imported rows, creates any missing clients (with DNS host and notes),
// assigns new domains to their target clients, and runs authoritative DNS checks.
func (s *CheckService) ImportDomainsFromFile(req ImportDomainsFileRequest) (CheckSummaryDTO, error) {
	ctx := s.b.ctx
	if len(req.Rows) == 0 {
		return CheckSummaryDTO{}, errors.New("choose a file with at least one valid domain to import")
	}

	// Resolve fallback client for rows with a blank client column.
	fallbackID := req.FallbackClientID
	fallbackFlagOther := false
	if fallbackID <= 0 {
		unassigned, err := s.b.st.UnassignedClient(ctx)
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("load Unassigned client: %w", err)
		}
		fallbackID = unassigned.ID
	} else {
		c, err := s.b.st.GetClient(ctx, fallbackID)
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("load fallback client: %w", err)
		}
		fallbackFlagOther = !c.IsSystem
	}

	// Collect sanitised unique domains and first-seen client metadata.
	type clientMeta struct {
		name    string
		dnsHost string
		notes   string
	}
	clientMetaByLower := make(map[string]*clientMeta)
	type cleanItem struct {
		fqdn       string
		clientKey  string
		clientName string
	}
	items := make([]cleanItem, 0, len(req.Rows))
	seenFQDN := make(map[string]struct{}, len(req.Rows))

	for _, r := range req.Rows {
		if len(items) >= limits.MaxDomainsPerBatch {
			break
		}
		entry, reason := domain.CleanOne(r.FQDN)
		if reason != "" {
			continue
		}
		if _, dup := seenFQDN[entry.FQDN]; dup {
			continue
		}
		seenFQDN[entry.FQDN] = struct{}{}

		cName := sanitiseSingleLine(r.ClientName, 120)
		if strings.EqualFold(cName, "Unassigned") {
			cName = ""
		}
		cHost := sanitiseSingleLine(r.DNSHost, 120)
		cNotes := sanitiseMultiLine(r.Notes, 500)
		cKey := strings.ToLower(cName)
		if cKey != "" {
			meta := clientMetaByLower[cKey]
			if meta == nil {
				meta = &clientMeta{name: cName}
				clientMetaByLower[cKey] = meta
			}
			if meta.dnsHost == "" && cHost != "" {
				meta.dnsHost = cHost
			}
			if meta.notes == "" && cNotes != "" {
				meta.notes = cNotes
			}
		}
		items = append(items, cleanItem{
			fqdn:       entry.FQDN,
			clientKey:  cKey,
			clientName: cName,
		})
	}
	if len(items) == 0 {
		return CheckSummaryDTO{}, errors.New("no valid domains found in the selected file")
	}

	// Create missing clients (with DNS host and notes) and fill blank metadata on existing clients.
	resolvedClientID := make(map[string]int64, len(clientMetaByLower))
	for key, meta := range clientMetaByLower {
		existing, err := s.b.st.GetClientByName(ctx, meta.name)
		if errors.Is(err, store.ErrNotFound) {
			created, cerr := s.b.st.CreateClientWithDNSHost(ctx, meta.name, meta.dnsHost, meta.notes)
			if cerr != nil {
				return CheckSummaryDTO{}, fmt.Errorf("create client %q: %w", meta.name, cerr)
			}
			resolvedClientID[key] = created.ID
			continue
		}
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("lookup client %q: %w", meta.name, err)
		}
		resolvedClientID[key] = existing.ID
		if !existing.IsSystem {
			newHost := existing.DNSHost
			newNotes := existing.Notes
			changed := false
			if newHost == "" && meta.dnsHost != "" {
				newHost = meta.dnsHost
				changed = true
			}
			if newNotes == "" && meta.notes != "" {
				newNotes = meta.notes
				changed = true
			}
			if changed {
				if _, uerr := s.b.st.UpdateClientWithDNSHost(ctx, existing.ID, existing.Name, newHost, newNotes); uerr != nil {
					return CheckSummaryDTO{}, fmt.Errorf("update client %q: %w", existing.Name, uerr)
				}
			}
		}
	}

	targets := make([]domainBatchTarget, 0, len(items))
	for _, it := range items {
		cid := fallbackID
		flagOther := fallbackFlagOther
		if it.clientKey != "" {
			cid = resolvedClientID[it.clientKey]
			flagOther = true
		}
		targets = append(targets, domainBatchTarget{
			fqdn:            it.fqdn,
			targetClientID:  cid,
			flagOtherClient: flagOther,
		})
	}
	return s.runDomainTargets(targets)
}

// StartBulkCheck validates input, ensures domain rows exist under the chosen client (default Unassigned),
// runs bulk authoritative DNS checks with live progress events, and saves outcomes.
func (s *CheckService) StartBulkCheck(req StartBulkCheckRequest) (CheckSummaryDTO, error) {
	cleaned := domain.ParseInput(req.RawInput)
	if len(cleaned.Domains) == 0 {
		return CheckSummaryDTO{}, errors.New("enter at least one valid domain name to check")
	}

	clientID := req.ClientID
	flagOtherClient := false
	if clientID <= 0 {
		unassigned, err := s.b.st.UnassignedClient(s.b.ctx)
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("load Unassigned client: %w", err)
		}
		clientID = unassigned.ID
	} else {
		c, err := s.b.st.GetClient(s.b.ctx, clientID)
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("load client: %w", err)
		}
		flagOtherClient = !c.IsSystem
	}

	fqdns := make([]string, 0, len(cleaned.Domains))
	for _, d := range cleaned.Domains {
		fqdns = append(fqdns, d.FQDN)
	}
	return s.runDomainBatch(clientID, flagOtherClient, fqdns)
}

// RecheckFailed resets port-53 run memory and rechecks all failing, un-checked, or errored domains
// from the latest check run (or across the database if no run was recorded in this session).
func (s *CheckService) RecheckFailed() (CheckSummaryDTO, error) {
	s.b.checkMu.Lock()
	last := s.b.latestCheck
	hasLast := s.b.hasLastCheck
	s.b.checkMu.Unlock()

	var fqdns []string
	seen := make(map[string]struct{})
	if hasLast && len(last.Results) > 0 {
		for _, r := range last.Results {
			if r.DomainID > 0 {
				if _, gerr := s.b.st.GetDomain(s.b.ctx, r.DomainID); gerr != nil {
					continue
				}
			}
			if r.OverallStatus == "fail" || r.OverallStatus == "couldnt_check" || r.OverallStatus == "still_updating" {
				if _, dup := seen[r.FQDN]; !dup {
					seen[r.FQDN] = struct{}{}
					fqdns = append(fqdns, r.FQDN)
				}
			}
		}
	} else {
		dash, err := NewDashboardService(s.b).GetDashboard()
		if err != nil {
			return CheckSummaryDTO{}, err
		}
		for _, d := range dash.Domains {
			if d.CurrentStage == stage.StageFixRecords || d.OverallStatus == "fail" || d.OverallStatus == "couldnt_check" || d.OverallStatus == "still_updating" || d.OverallStatus == "not_checked" {
				if _, dup := seen[d.FQDN]; !dup {
					seen[d.FQDN] = struct{}{}
					fqdns = append(fqdns, d.FQDN)
				}
			}
		}
	}

	if len(fqdns) == 0 {
		return CheckSummaryDTO{}, errors.New("there are no failing or uncheckable domains to recheck")
	}
	return s.runDomainBatch(0, false, fqdns)
}

// CheckClientDomains rechecks every domain belonging to clientID.
func (s *CheckService) CheckClientDomains(clientID int64) (CheckSummaryDTO, error) {
	if clientID <= 0 {
		return CheckSummaryDTO{}, errors.New("invalid client id")
	}
	if _, err := s.b.st.GetClient(s.b.ctx, clientID); err != nil {
		return CheckSummaryDTO{}, err
	}
	doms, err := s.b.st.ListDomainsByClient(s.b.ctx, clientID)
	if err != nil {
		return CheckSummaryDTO{}, err
	}
	if len(doms) == 0 {
		return CheckSummaryDTO{}, errors.New("this client has no domains to check")
	}
	fqdns := make([]string, 0, len(doms))
	for _, d := range doms {
		fqdns = append(fqdns, d.FQDN)
	}
	return s.runDomainBatch(clientID, false, fqdns)
}

// MoveDomainsToClient moves the listed domains to clientID.
func (s *CheckService) MoveDomainsToClient(clientID int64, domainIDs []int64) error {
	if clientID <= 0 {
		return errors.New("invalid client id")
	}
	if len(domainIDs) == 0 {
		return errors.New("no domains selected to move")
	}
	if err := s.b.st.MoveDomainsToClient(s.b.ctx, clientID, domainIDs); err != nil {
		return err
	}
	return nil
}

type domainBatchTarget struct {
	fqdn            string
	targetClientID  int64
	flagOtherClient bool
}

func (s *CheckService) runDomainBatch(defaultClientID int64, flagExistingOtherClient bool, fqdns []string) (CheckSummaryDTO, error) {
	if defaultClientID <= 0 {
		unassigned, err := s.b.st.UnassignedClient(s.b.ctx)
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("load Unassigned client: %w", err)
		}
		defaultClientID = unassigned.ID
	}
	targets := make([]domainBatchTarget, 0, len(fqdns))
	for _, fqdn := range fqdns {
		targets = append(targets, domainBatchTarget{
			fqdn:            fqdn,
			targetClientID:  defaultClientID,
			flagOtherClient: flagExistingOtherClient,
		})
	}
	return s.runDomainTargets(targets)
}

func (s *CheckService) runDomainTargets(targets []domainBatchTarget) (CheckSummaryDTO, error) {
	if s.b.IsUpdateInstalling() {
		return CheckSummaryDTO{}, errors.New("an update is starting; wait for RecordReport to restart")
	}
	ctx := s.b.ctx

	clients, _ := s.b.st.ListClients(ctx)
	clientNames := make(map[int64]string, len(clients))
	for _, c := range clients {
		clientNames[c.ID] = c.Name
	}

	cfg := s.b.loadStageSettings(ctx)
	confirmed := s.b.loadConfirmedDestinations(ctx)
	concurrency := s.b.loadConcurrency(ctx)

	domains := make([]store.Domain, 0, len(targets))
	alreadyOther := make([]bool, 0, len(targets))
	targetClientIDs := make([]int64, 0, len(targets))
	inputs := make([]check.DomainInput, 0, len(targets))
	for _, tgt := range targets {
		dom, err := s.b.st.GetDomainByFQDN(ctx, tgt.fqdn)
		otherClient := false
		if errors.Is(err, store.ErrNotFound) {
			dom, err = s.b.st.CreateDomain(ctx, tgt.targetClientID, tgt.fqdn, tgt.fqdn)
		} else if err == nil && tgt.flagOtherClient && dom.ClientID != tgt.targetClientID {
			otherClient = true
		}
		if err != nil {
			return CheckSummaryDTO{}, fmt.Errorf("prepare domain %s: %w", tgt.fqdn, err)
		}
		domains = append(domains, dom)
		alreadyOther = append(alreadyOther, otherClient)
		targetClientIDs = append(targetClientIDs, tgt.targetClientID)
		inputs = append(inputs, s.b.buildDomainInput(ctx, dom, cfg, confirmed))
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.b.checkMu.Lock()
	if s.b.checkCancel != nil {
		s.b.checkCancel()
	}
	s.b.checkCancel = cancel
	s.b.checkMu.Unlock()

	defer func() {
		cancel()
		s.b.checkMu.Lock()
		s.b.checkCancel = nil
		s.b.checkMu.Unlock()
	}()

	// RunBulk resets port-53 run state at start of every run (F5 & Note 2).
	outcomes := check.RunBulk(runCtx, s.b.resolver, s.b.clk, inputs, concurrency, func(p check.Progress) {
		s.b.emit("check:progress", CheckProgressEvent{
			Completed:     p.Completed,
			Total:         p.Total,
			CurrentDomain: p.CurrentDomain,
			Route:         string(p.Route),
		})
	})

	nowLocal := s.b.clk.NowLocal()
	summary := CheckSummaryDTO{
		CheckedAt: nowLocal.Format(time.RFC3339),
		Total:     len(domains),
		DNSRoute:  string(dnsx.RouteDirect),
		Cancelled: runCtx.Err() != nil,
		Results:   make([]CheckDomainResultDTO, 0, len(domains)),
	}

	for i, out := range outcomes {
		if out.FQDN == "" {
			continue
		}
		out.ErrorDetail = sanitiseUIErrorText(out.ErrorDetail)
		out.Record.ErrorDetail = sanitiseUIErrorText(out.Record.ErrorDetail)
		applied, err := stage.ApplyCheckToDomain(ctx, s.b.st, s.b.clk, domains[i], out, cfg)
		if err != nil {
			s.b.logger.Error("apply bulk check failed", "domain", domains[i].FQDN, "err", err)
			continue
		}
		dom := applied.Domain

		switch out.OverallStatus {
		case "pass":
			summary.PassCount++
		case "pass_with_notes":
			summary.NotesCount++
		case "fail":
			summary.FailCount++
		case "couldnt_check":
			summary.ErrorCount++
		case "still_updating":
			summary.UpdatingCount++
		}
		if out.CachedWarning {
			summary.CachedWarning = true
			if out.DNSRoute != "" {
				summary.DNSRoute = string(out.DNSRoute)
			}
		}

		dispDMARC, missingRUA := stage.DisplayDMARCStatus(out.Record, true)
		resItem := CheckDomainResultDTO{
			DomainID:             dom.ID,
			FQDN:                 dom.FQDN,
			ClientID:             dom.ClientID,
			ClientName:           clientNames[dom.ClientID],
			AlreadyInOtherClient: alreadyOther[i],
			OverallStatus:        out.OverallStatus,
			SPFStatus:            out.Record.SPFStatus,
			DKIMStatus:           out.Record.DKIMStatus,
			DMARCStatus:          dispDMARC,
			MissingRUA:           missingRUA,
			CurrentStage:         dom.CurrentStage,
			StageLabel:           stage.StageLabel(dom.CurrentStage),
			DNSRoute:             string(out.DNSRoute),
			CachedWarning:        out.CachedWarning,
			ErrorDetail:          out.ErrorDetail,
			CheckedAt:            out.Record.CheckedAt.In(nowLocal.Location()).Format(time.RFC3339),
			Findings:             out.Findings,
		}
		if alreadyOther[i] {
			resItem.TargetClientID = targetClientIDs[i]
			resItem.TargetClientName = clientNames[targetClientIDs[i]]
		}
		summary.Results = append(summary.Results, resItem)
	}

	sort.SliceStable(summary.Results, func(i, j int) bool {
		ri, rj := checkStatusRank(summary.Results[i].OverallStatus), checkStatusRank(summary.Results[j].OverallStatus)
		if ri != rj {
			return ri < rj
		}
		return summary.Results[i].FQDN < summary.Results[j].FQDN
	})

	s.b.checkMu.Lock()
	s.b.latestCheck = summary
	s.b.hasLastCheck = true
	s.b.checkMu.Unlock()

	s.b.emit("check:done", summary)
	return summary, nil
}

func checkStatusRank(st string) int {
	switch st {
	case "fail":
		return 0
	case "couldnt_check":
		return 1
	case "still_updating":
		return 2
	case "pass_with_notes":
		return 3
	default:
		return 4
	}
}

// CancelCheck stops an in-progress bulk DNS check.
func (s *CheckService) CancelCheck() bool {
	s.b.checkMu.Lock()
	defer s.b.checkMu.Unlock()
	if s.b.checkCancel != nil {
		s.b.checkCancel()
		return true
	}
	return false
}

// GetLatestCheckSummary returns the latest bulk check summary, or builds one from saved checks in SQLite.
func (s *CheckService) GetLatestCheckSummary() (CheckSummaryDTO, error) {
	s.b.checkMu.Lock()
	if s.b.hasLastCheck {
		out := s.b.latestCheck
		s.b.checkMu.Unlock()
		return out, nil
	}
	s.b.checkMu.Unlock()

	ctx := s.b.ctx
	domains, err := s.b.st.ListDomains(ctx)
	if err != nil {
		return CheckSummaryDTO{}, err
	}
	clients, _ := s.b.st.ListClients(ctx)
	clientNames := make(map[int64]string, len(clients))
	for _, c := range clients {
		clientNames[c.ID] = c.Name
	}

	nowLocal := s.b.clk.NowLocal()
	summary := CheckSummaryDTO{
		DNSRoute: string(s.b.resolver.ActiveRoute()),
		Results:  make([]CheckDomainResultDTO, 0),
	}
	for _, dom := range domains {
		checkID := dom.LastAttemptCheckID
		if checkID == nil {
			checkID = dom.LastGoodCheckID
		}
		if checkID == nil {
			continue
		}
		chk, err := s.b.st.GetCheck(ctx, *checkID)
		if err != nil {
			continue
		}
		summary.Total++
		switch chk.OverallStatus {
		case "pass":
			summary.PassCount++
		case "pass_with_notes":
			summary.NotesCount++
		case "fail":
			summary.FailCount++
		case "couldnt_check":
			summary.ErrorCount++
		case "still_updating":
			summary.UpdatingCount++
		}
		if chk.DNSCachedWarning {
			summary.CachedWarning = true
		}
		ts := chk.CheckedAt.In(nowLocal.Location()).Format(time.RFC3339)
		if summary.CheckedAt == "" || ts > summary.CheckedAt {
			summary.CheckedAt = ts
		}
		summary.Results = append(summary.Results, CheckDomainResultDTO{
			DomainID:      dom.ID,
			FQDN:          dom.FQDN,
			ClientID:      dom.ClientID,
			ClientName:    clientNames[dom.ClientID],
			OverallStatus: chk.OverallStatus,
			SPFStatus:     chk.SPFStatus,
			DKIMStatus:    chk.DKIMStatus,
			DMARCStatus:   chk.DMARCStatus,
			CurrentStage:  dom.CurrentStage,
			StageLabel:    stage.StageLabel(dom.CurrentStage),
			DNSRoute:      chk.DNSRoute,
			CachedWarning: chk.DNSCachedWarning,
			ErrorDetail:   chk.ErrorDetail,
			CheckedAt:     ts,
			Findings:      chk.Findings,
		})
	}
	sort.SliceStable(summary.Results, func(i, j int) bool {
		ri, rj := checkStatusRank(summary.Results[i].OverallStatus), checkStatusRank(summary.Results[j].OverallStatus)
		if ri != rj {
			return ri < rj
		}
		return summary.Results[i].FQDN < summary.Results[j].FQDN
	})
	return summary, nil
}
