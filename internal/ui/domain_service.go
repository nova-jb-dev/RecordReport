package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/dkim"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/domain"
	"github.com/nova-jb-dev/RecordReport/internal/export"
	"github.com/nova-jb-dev/RecordReport/internal/review"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/spf"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

var validSelectorRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$`)

// DomainService exposes single-domain inspection, DNS checks, record suggestions,
// confirmations, overrides, rollbacks, custom selectors, .ics exports, and domain deletion.
type DomainService struct {
	b *Backend
}

// NewDomainService creates a DomainService backed by b.
func NewDomainService(b *Backend) *DomainService {
	return &DomainService{b: b}
}

// ListDomains returns all stored domains for switcher dropdowns.
func (s *DomainService) ListDomains() ([]DashboardDomainItem, error) {
	dash, err := NewDashboardService(s.b).GetDashboard()
	if err != nil {
		return nil, err
	}
	return dash.Domains, nil
}

// FormatDNSRequest builds a ticket-ready plain-text DNS change request (Record Type, Host with
// provider auto-fill hint, and Points to address) for copying on the Domain screen.
func (s *DomainService) FormatDNSRequest(domainID int64, recordType, host, value string) (string, error) {
	if domainID <= 0 {
		return "", errors.New("invalid domain id")
	}
	dom, err := s.b.st.GetDomain(s.b.ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", errors.New("that domain has been removed")
		}
		return "", err
	}
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	if rt == "" {
		rt = "TXT"
	}
	if rt != "TXT" && rt != "CNAME" {
		return "", errors.New("record type must be TXT or CNAME")
	}
	cleanHost := sanitiseSingleLine(host, 255)
	cleanValue := sanitiseSingleLine(value, 2048)
	if cleanHost == "" || cleanValue == "" {
		return "", errors.New("host and record value are required")
	}
	return export.FormatDNSRequest(rt, cleanHost, dom.FQDN, cleanValue), nil
}

// GetDomain returns the complete Domain screen state for domainID.
func (s *DomainService) GetDomain(domainID int64) (DomainDetailDTO, error) {
	if domainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DomainDetailDTO{}, errors.New("that domain has been removed")
		}
		return DomainDetailDTO{}, err
	}
	s.b.SetActiveReportDomain(dom.ID)

	clients, _ := s.b.st.ListClients(ctx)
	clientName := ""
	for _, c := range clients {
		if c.ID == dom.ClientID {
			clientName = c.Name
			break
		}
	}

	nowLocal := s.b.clk.NowLocal()
	cfg := s.b.loadStageSettings(ctx)

	dto := DomainDetailDTO{
		ID:                dom.ID,
		ClientID:          dom.ClientID,
		ClientName:        clientName,
		FQDN:              dom.FQDN,
		DisplayName:       dom.DisplayName,
		TargetPolicy:      dom.TargetPolicy,
		TargetReason:      dom.TargetReason,
		IsParked:          dom.IsParked,
		M365Override:      dom.M365Override,
		CurrentStage:      dom.CurrentStage,
		StageLabel:        stage.StageLabel(dom.CurrentStage),
		StageSinceSource:  dom.StageSinceSource,
		ManagedByParent:   dom.ManagedByParent,
		RegressionFlagged: dom.RegressionFlagged,
		RegressionSummary: dom.RegressionSummary,
		OverallStatus:     "not_checked",
		SPFStatus:         "off",
		DKIMStatus:        "off",
		DMARCStatus:       "off",
		SPFPolicyNote:     spf.DetailNoteForDomain(dom.M365Override != nil && *dom.M365Override),
		DKIMDisclaimer:    dkim.PublishNotSigningNote,
	}
	if dom.M365Override != nil {
		dto.M365Effective = *dom.M365Override
	}
	if dom.StageSince != nil && !dom.StageSince.IsZero() {
		dto.StageSince = dom.StageSince.In(nowLocal.Location()).Format("2 Jan 2006")
	}
	if dom.ManagedByParent != "" {
		if parentDom, perr := s.b.st.GetDomainByFQDN(ctx, dom.ManagedByParent); perr == nil {
			dto.ParentDomainID = parentDom.ID
		}
	}

	if sels, serr := s.b.st.ListSelectors(ctx, dom.ID); serr == nil {
		dto.CustomSelectors = sels
	}

	// Load latest attempt / good check.
	var chk store.CheckRecord
	var hasChk bool
	if dom.LastAttemptCheckID != nil {
		if c, cerr := s.b.st.GetCheck(ctx, *dom.LastAttemptCheckID); cerr == nil {
			chk = c
			hasChk = true
		}
	}
	// If latest attempt was transient, show LastGoodCheck details when available while keeping error notice.
	var goodChk store.CheckRecord
	var hasGood bool
	if dom.LastGoodCheckID != nil {
		if c, cerr := s.b.st.GetCheck(ctx, *dom.LastGoodCheckID); cerr == nil {
			goodChk = c
			hasGood = true
		}
	}
	displayChk := chk
	if hasChk && (chk.OverallStatus == "couldnt_check" || chk.OverallStatus == "still_updating") && hasGood {
		displayChk = goodChk
		dto.OverallStatus = chk.OverallStatus
		dto.ErrorDetail = chk.ErrorDetail
	} else if hasChk {
		dto.OverallStatus = chk.OverallStatus
		dto.ErrorDetail = chk.ErrorDetail
	} else if !hasGood {
		dto.StageLabel = "Not checked yet"
	}

	var parsedDMARC dmarc.Record
	var hasParsedDMARC bool
	isSubdomainOrg := false

	if hasChk || hasGood {
		dto.SPFStatus = displayChk.SPFStatus
		dto.DKIMStatus = displayChk.DKIMStatus
		dto.DMARCStatus, dto.MissingRUA = stage.DisplayDMARCStatus(displayChk, true)
		dto.DNSRoute = displayChk.DNSRoute
		dto.CachedWarning = displayChk.DNSCachedWarning
		dto.LastCheckedAt = displayChk.CheckedAt.In(nowLocal.Location()).Format(time.RFC3339)
		dto.M365Detected = displayChk.M365Detected
		dto.M365Effective = displayChk.M365Detected
		if dom.M365Override != nil {
			dto.M365Effective = *dom.M365Override
		}
		dto.SPFPolicyNote = spf.DetailNoteForDomain(dto.M365Effective)
		dto.SPFLookupCount = displayChk.SPFLookupCount
		dto.SPFVoidCount = displayChk.SPFVoidCount
		dto.DMARCPolicyDomain = displayChk.DMARCPolicyDomain
		dto.DMARCInherited = displayChk.DMARCInherited
		dto.Findings = displayChk.Findings

		var mxs []dnsx.MXRecord
		_ = json.Unmarshal([]byte(displayChk.MXRecordsJSON), &mxs)
		for _, m := range mxs {
			dto.MXHosts = append(dto.MXHosts, m.Host)
		}

		_ = json.Unmarshal([]byte(displayChk.SPFRecordsJSON), &dto.SPFRecords)
		if displayChk.SPFTreeJSON != "" && displayChk.SPFTreeJSON != "null" {
			var tree spf.TreeNode
			if json.Unmarshal([]byte(displayChk.SPFTreeJSON), &tree) == nil && tree.Domain != "" {
				dto.SPFTree = &tree
			}
		}
		dto.SuggestedSPF = displayChk.SuggestedSPF
		if dto.SuggestedSPF == "v=spf1 include:spf.protection.outlook.com -all" && !dom.IsParked && dto.M365Effective && len(dto.SPFRecords) == 0 {
			dto.SuggestedSPFNote = "Add any other services that send email for this domain before publishing."
		}

		var dkimRes []dkim.SelectorResult
		_ = json.Unmarshal([]byte(displayChk.DKIMResultsJSON), &dkimRes)
		customSource := make(map[string]string)
		for _, cs := range dto.CustomSelectors {
			customSource[strings.ToLower(cs.Selector)] = cs.Source
		}
		for _, dr := range dkimRes {
			src := customSource[strings.ToLower(dr.Selector)]
			if src == "" {
				src = "default"
			}
			dto.DKIMSelectors = append(dto.DKIMSelectors, DomainSelectorDTO{
				Selector:  dr.Selector,
				Source:    src,
				Found:     dr.Found,
				ValidKey:  dr.ValidKey,
				KeyBits:   dr.KeyBits,
				CNAMEs:    dr.CNAMEChain,
				M365Match: dr.MicrosoftCNAME,
				Error:     dr.Error,
			})
		}

		_ = json.Unmarshal([]byte(displayChk.DMARCRecordsJSON), &dto.DMARCRecords)
		if displayChk.DMARCParsedJSON != "" && displayChk.DMARCParsedJSON != "null" {
			var p dmarc.Record
			if json.Unmarshal([]byte(displayChk.DMARCParsedJSON), &p) == nil && p.Version != "" {
				parsedDMARC = p
				hasParsedDMARC = true
				dto.DMARCParsed = &p
			}
		}
		_ = json.Unmarshal([]byte(displayChk.RUAChecksJSON), &dto.RUAChecks)
		if displayChk.DMARCPolicyDomain != "" {
			// Check whether policy domain is a subdomain of its organisational domain.
			org := sender.OrgBaseDomain(displayChk.DMARCPolicyDomain)
			isSubdomainOrg = org != "" && !strings.EqualFold(org, displayChk.DMARCPolicyDomain)
			dto.IsSubdomainOrg = isSubdomainOrg
		}
	}

	gate, gerr := stage.EvaluateGate(ctx, s.b.st, s.b.clk, dom, cfg)
	if gerr == nil {
		dto.Gate = gate
	}

	// Note 1 & J1: Always use SuggestNextRecord, withdraw non-overridden suggestions when checks fail,
	// and rebuild saved suggestions when carried-over live record parts change.
	if dom.ManagedByParent == "" {
		if dom.CurrentStage == stage.StageFixRecords {
			offerDMARC := dto.DMARCStatus == "fail" || !hasParsedDMARC
			if !offerDMARC && dom.IsParked {
				parkedTarget := stage.BuildNextRecordWithMailbox(ctx, s.b.resolver, dom, parsedDMARC, isSubdomainOrg, stage.StageReject, nil, cfg.DefaultReportMailbox())
				if !stage.RecordsSemanticallyEqual(parsedDMARC, parkedTarget.Expected).Match {
					offerDMARC = true
				}
			}
			if offerDMARC {
				fixTarget := fixTargetFor(dom, parsedDMARC, hasParsedDMARC)
				dto.FixTargetStage = fixTarget
				if saved, _, ok := s.loadSavedSuggestionRow(dom, fixTarget, parsedDMARC, hasParsedDMARC); ok {
					rebuildErr := false
					if hasParsedDMARC && stage.SuggestionNeedsRebuild(dom, parsedDMARC, saved.Expected, cfg.DefaultReportMailbox()) {
						if rebuilt, _, rerr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, fixTarget, cfg, stage.ConfirmOptions{}); rerr == nil {
							saved = &rebuilt
						} else {
							rebuildErr = true
						}
					}
					if rebuildErr {
						dto.WithdrawnSuggestion = saved
						dto.WithdrawnNeedsRecheck = true
					} else {
						dto.SavedSuggestion = saved
					}
				} else if sug, _, serr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, fixTarget, cfg, stage.ConfirmOptions{}); serr == nil {
					dto.SavedSuggestion = &sug
				}
			} else if stage.DomainNeedsReportAddress(dom, displayChk, hasChk || hasGood) {
				dto.NeedsReportAddress = true
				fixTarget := fixTargetFor(dom, parsedDMARC, hasParsedDMARC)
				dto.FixTargetStage = fixTarget
				if saved, _, ok := s.loadSavedSuggestionRow(dom, fixTarget, parsedDMARC, hasParsedDMARC); ok {
					if hasParsedDMARC && stage.SuggestionNeedsRebuild(dom, parsedDMARC, saved.Expected, cfg.DefaultReportMailbox()) {
						if rebuilt, _, rerr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, fixTarget, cfg, stage.ConfirmOptions{}); rerr == nil {
							saved = &rebuilt
						}
					}
					dto.SavedSuggestion = saved
				} else if sug, _, serr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, fixTarget, cfg, stage.ConfirmOptions{}); serr == nil {
					dto.SavedSuggestion = &sug
				}
			}
		} else if stage.DomainNeedsReportAddress(dom, displayChk, hasChk || hasGood) {
			dto.NeedsReportAddress = true
			if saved, _, ok := s.loadSavedSuggestionRow(dom, dom.CurrentStage, parsedDMARC, hasParsedDMARC); ok {
				if hasParsedDMARC && stage.SuggestionNeedsRebuild(dom, parsedDMARC, saved.Expected, cfg.DefaultReportMailbox()) {
					if rebuilt, _, rerr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, dom.CurrentStage, cfg, stage.ConfirmOptions{}); rerr == nil {
						saved = &rebuilt
					}
				}
				dto.SavedSuggestion = saved
			} else if sug, _, serr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, dom.CurrentStage, cfg, stage.ConfirmOptions{}); serr == nil {
				dto.SavedSuggestion = &sug
			}
		} else if gate.Applicable && gate.NextStage != "" {
			if saved, row, ok := s.loadSavedSuggestionRow(dom, gate.NextStage, parsedDMARC, hasParsedDMARC); ok {
				eligible := stage.EvaluateSavedSuggestionEligibility(ctx, s.b.st, dom, gate, row.OverrideUsed, row.LowVolumeAck)
				needsRebuild := hasParsedDMARC && stage.SuggestionNeedsRebuild(dom, parsedDMARC, saved.Expected, cfg.DefaultReportMailbox())
				rebuildErr := false
				if (eligible || row.OverrideUsed) && needsRebuild {
					opts := stage.ConfirmOptions{
						Override:       row.OverrideUsed,
						OverrideReason: row.OverrideReason,
						LowVolumeAck:   row.LowVolumeAck,
					}
					if rebuilt, _, rerr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, gate.NextStage, cfg, opts); rerr == nil {
						saved = &rebuilt
					} else {
						rebuildErr = true
					}
				}
				if eligible && !rebuildErr {
					dto.SavedSuggestion = saved
				} else {
					// Preserve the saved row in SQLite so F3 confirmation still works, while withdrawing it as active step.
					dto.WithdrawnSuggestion = saved
					dto.WithdrawnNeedsRecheck = rebuildErr || needsRebuild
				}
			} else if gate.CanMoveForward && (!gate.LowVolumeWarning || dom.IsParked) {
				if sug, _, serr := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, parsedDMARC, isSubdomainOrg, gate.NextStage, cfg, stage.ConfirmOptions{}); serr == nil {
					dto.SavedSuggestion = &sug
				}
			}
		}

		// Rollback target availability (Quarantine -> Monitor, Reject -> Quarantine).
		switch dom.CurrentStage {
		case stage.StageReject:
			dto.CanRollback = true
			dto.RollbackStage = stage.StageQuarantine
		case stage.StageQuarantine:
			dto.CanRollback = true
			dto.RollbackStage = stage.StageMonitor
		}
		if rbSaved, ok, err := s.b.st.GetPendingSuggestion(ctx, dom.ID); err == nil && ok && rbSaved.IsRollback && rbSaved.FromStage == dom.CurrentStage {
			if parsed, pok := dmarc.ParseRecord(rbSaved.RecordValue); pok {
				dto.RollbackRecord = &stage.SuggestedRecord{
					Host:         rbSaved.Host,
					Value:        rbSaved.RecordValue,
					TargetStage:  rbSaved.TargetStage,
					TargetPolicy: stage.PolicyForStage(rbSaved.TargetStage),
					Expected:     parsed,
				}
			}
		}
	}

	if dom.ManagedByParent == "" {
		if rev, ok, rerr := s.b.st.GetOpenReview(ctx, dom.ID); rerr == nil && ok {
			stLabel, days := review.DueStatus(rev.DueDate, nowLocal)
			dto.OpenReview = &ReviewDTO{
				ID:            rev.ID,
				DueDate:       formatDisplayDate(rev.DueDate),
				CadenceMonths: rev.CadenceMonths,
				ICSSequence:   rev.ICSSequence,
				StatusLabel:   reviewStatusPhrase(stLabel, days),
				ReviewStatus:  stLabel,
				DaysUntilDue:  days,
			}
		}
	}

	if hist, herr := s.b.st.ListStageHistory(ctx, dom.ID); herr == nil {
		for _, h := range hist {
			dto.History = append(dto.History, DomainStageHistoryDTO{
				ID:             h.ID,
				OccurredAt:     h.OccurredAt.In(nowLocal.Location()).Format("2 Jan 2006"),
				EventType:      h.EventType,
				FromStage:      h.FromStage,
				ToStage:        h.ToStage,
				Summary:        h.Summary,
				Reason:         h.Reason,
				RecordSnapshot: h.RecordSnapshot,
			})
		}
	}

	s.b.syncDomainInLatestCheck(dto)
	return dto, nil
}

func (s *DomainService) loadSavedSuggestionRow(dom store.Domain, targetStage string, current dmarc.Record, hasCurrent bool) (*stage.SuggestedRecord, store.PendingSuggestion, bool) {
	saved, ok, err := s.b.st.GetPendingSuggestion(s.b.ctx, dom.ID)
	if err != nil || !ok || saved.IsRollback {
		return nil, store.PendingSuggestion{}, false
	}
	if saved.FromStage != dom.CurrentStage || saved.TargetStage != targetStage {
		return nil, store.PendingSuggestion{}, false
	}
	parsed, pok := dmarc.ParseRecord(saved.RecordValue)
	if !pok {
		return nil, store.PendingSuggestion{}, false
	}
	sug := &stage.SuggestedRecord{
		Host:         saved.Host,
		Value:        saved.RecordValue,
		TargetStage:  saved.TargetStage,
		TargetPolicy: stage.PolicyForStage(saved.TargetStage),
		Parts:        stage.ComputePartsAgainstLive(saved.RecordValue, current, hasCurrent),
		Expected:     parsed,
	}
	if dom.IsParked {
		sug.SPFRecord = "v=spf1 -all"
	}
	return sug, saved, true
}

func fixTargetFor(dom store.Domain, current dmarc.Record, hasParsed bool) string {
	if dom.IsParked {
		return stage.StageReject
	}
	if hasParsed && current.Version == "DMARC1" && current.HasP {
		switch current.P {
		case "quarantine":
			return stage.StageQuarantine
		case "reject":
			return stage.StageReject
		}
	}
	return stage.StageMonitor
}

func reviewStatusPhrase(status string, days int) string {
	switch status {
	case "overdue":
		return fmt.Sprintf("Overdue by %s", formatDayCount(-days))
	case "due_today":
		return "Due today"
	case "due_soon":
		return fmt.Sprintf("Due in %s", formatDayCount(days))
	default:
		return fmt.Sprintf("Due in %s", formatDayCount(days))
	}
}

// CheckDomainNow resets port-53 memory (Note 2) and runs a fresh live DNS check for domainID.
func (s *DomainService) CheckDomainNow(domainID int64) (DomainDetailDTO, error) {
	if domainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DomainDetailDTO{}, errors.New("that domain has been removed")
		}
		return DomainDetailDTO{}, err
	}
	// Note 2: Always reset port-53 run memory on single-domain checks too.
	s.b.resolver.ResetRunState()

	cfg := s.b.loadStageSettings(ctx)
	confirmed := s.b.loadConfirmedDestinations(ctx)
	out := check.CheckOne(ctx, s.b.resolver, s.b.clk, s.b.buildDomainInput(ctx, dom, cfg, confirmed))
	if _, err := stage.ApplyCheckToDomain(ctx, s.b.st, s.b.clk, dom, out, cfg); err != nil {
		return DomainDetailDTO{}, err
	}
	return s.GetDomain(domainID)
}

// AddParentDomain creates or opens a parent domain (B7 inherited subdomain action), checks it live, and returns it.
func (s *DomainService) AddParentDomain(clientID int64, parentFQDN string) (DomainDetailDTO, error) {
	cleaned := domain.ParseInput(parentFQDN)
	if len(cleaned.Domains) != 1 {
		return DomainDetailDTO{}, errors.New("invalid parent domain name")
	}
	fqdn := cleaned.Domains[0].FQDN
	ctx := s.b.ctx

	dom, err := s.b.st.GetDomainByFQDN(ctx, fqdn)
	if errors.Is(err, store.ErrNotFound) {
		if clientID <= 0 {
			unassigned, uerr := s.b.st.UnassignedClient(ctx)
			if uerr != nil {
				return DomainDetailDTO{}, uerr
			}
			clientID = unassigned.ID
		}
		dom, err = s.b.st.CreateDomain(ctx, clientID, fqdn, fqdn)
	}
	if err != nil {
		return DomainDetailDTO{}, err
	}
	return s.CheckDomainNow(dom.ID)
}

// SuggestNextStage generates and saves the next DMARC record using stage.SuggestNextRecord (Note 1).
func (s *DomainService) SuggestNextStage(req SuggestStageRequest) (SuggestStageResponse, error) {
	if req.DomainID <= 0 {
		return SuggestStageResponse{}, errors.New("invalid domain id")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, req.DomainID)
	if err != nil {
		return SuggestStageResponse{}, err
	}

	var current dmarc.Record
	var isSubdomainOrg bool
	if dom.LastGoodCheckID != nil {
		if chk, cerr := s.b.st.GetCheck(ctx, *dom.LastGoodCheckID); cerr == nil {
			_ = json.Unmarshal([]byte(chk.DMARCParsedJSON), &current)
			if chk.DMARCPolicyDomain != "" {
				org := sender.OrgBaseDomain(chk.DMARCPolicyDomain)
				isSubdomainOrg = org != "" && !strings.EqualFold(org, chk.DMARCPolicyDomain)
			}
		}
	}

	overrideReason := sanitiseSingleLine(req.OverrideReason, 500)
	if req.Override && overrideReason == "" {
		return SuggestStageResponse{}, errors.New("an override reason is required")
	}

	cfg := s.b.loadStageSettings(ctx)
	target := strings.TrimSpace(req.TargetStage)
	if target == "" {
		if dom.CurrentStage == stage.StageFixRecords {
			target = fixTargetFor(dom, current, current.Version != "")
		} else if next, ok := stage.NextStageFor(dom); ok {
			target = next
		}
	}

	sug, gate, err := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, current, isSubdomainOrg, target, cfg, stage.ConfirmOptions{
		Override:       req.Override,
		OverrideReason: overrideReason,
		LowVolumeAck:   req.LowVolumeAck,
	})
	if err != nil {
		return SuggestStageResponse{}, err
	}
	return SuggestStageResponse{Suggestion: sug, Gate: gate}, nil
}

// ConfirmPublishedRecord verifies live DNS against the saved suggestion ("I've published it, check DNS").
func (s *DomainService) ConfirmPublishedRecord(req ConfirmPublishedRequest) (ConfirmResultDTO, error) {
	if req.DomainID <= 0 {
		return ConfirmResultDTO{}, errors.New("invalid domain id")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, req.DomainID)
	if err != nil {
		return ConfirmResultDTO{}, err
	}

	// Note 2: Always reset port-53 memory before confirming live DNS.
	s.b.resolver.ResetRunState()

	cfg := s.b.loadStageSettings(ctx)
	confirmed := s.b.loadConfirmedDestinations(ctx)
	checkIn := s.b.buildDomainInput(ctx, dom, cfg, confirmed)

	expected := stage.SuggestedRecord{
		Host:         "_dmarc." + dom.FQDN,
		Value:        strings.TrimSpace(req.ExpectedValue),
		TargetStage:  strings.TrimSpace(req.TargetStage),
		TargetPolicy: stage.PolicyForStage(strings.TrimSpace(req.TargetStage)),
	}
	if parsed, ok := dmarc.ParseRecord(expected.Value); ok {
		expected.Expected = parsed
	}

	res, err := stage.ConfirmPublishedRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, checkIn, expected, cfg, stage.ConfirmOptions{
		Override:       req.Override,
		OverrideReason: sanitiseSingleLine(req.OverrideReason, 500),
		LowVolumeAck:   req.LowVolumeAck,
	})
	if err != nil && !res.Confirmed && res.Status == "" {
		return ConfirmResultDTO{}, err
	}

	detail, derr := s.GetDomain(dom.ID)
	dto := ConfirmResultDTO{
		Confirmed:   res.Confirmed,
		Status:      res.Status,
		LiveRaw:     res.LiveRaw,
		ExpectedRaw: res.ExpectedRaw,
		Notes:       res.Notes,
		Differences: res.Differences,
		ErrorDetail: res.ErrorDetail,
	}
	if derr == nil {
		dto.Domain = &detail
	}
	return dto, err
}

// PrepareRollbackRecord generates and saves the 1-stage rollback record via stage.SuggestNextRecord (Note 1).
func (s *DomainService) PrepareRollbackRecord(domainID int64, reason string) (stage.SuggestedRecord, error) {
	if domainID <= 0 {
		return stage.SuggestedRecord{}, errors.New("invalid domain id")
	}
	cleanReason, err := validateReason(reason, "step back one stage")
	if err != nil {
		return stage.SuggestedRecord{}, err
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		return stage.SuggestedRecord{}, err
	}
	var targetStage string
	switch dom.CurrentStage {
	case stage.StageReject:
		targetStage = stage.StageQuarantine
	case stage.StageQuarantine:
		targetStage = stage.StageMonitor
	default:
		return stage.SuggestedRecord{}, errors.New("can only step back from Quarantine or Reject")
	}

	var current dmarc.Record
	var isSubdomainOrg bool
	if dom.LastGoodCheckID != nil {
		if chk, cerr := s.b.st.GetCheck(ctx, *dom.LastGoodCheckID); cerr == nil {
			_ = json.Unmarshal([]byte(chk.DMARCParsedJSON), &current)
			if chk.DMARCPolicyDomain != "" {
				org := sender.OrgBaseDomain(chk.DMARCPolicyDomain)
				isSubdomainOrg = org != "" && !strings.EqualFold(org, chk.DMARCPolicyDomain)
			}
		}
	}
	cfg := s.b.loadStageSettings(ctx)
	sug, _, err := stage.SuggestNextRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, current, isSubdomainOrg, targetStage, cfg, stage.ConfirmOptions{
		IsRollback:     true,
		RollbackReason: cleanReason,
	})
	return sug, err
}

// ConfirmRollbackRecord verifies the live DNS rollback record and logs the rollback in history.
func (s *DomainService) ConfirmRollbackRecord(domainID int64, reason string) (ConfirmResultDTO, error) {
	if domainID <= 0 {
		return ConfirmResultDTO{}, errors.New("invalid domain id")
	}
	cleanReason, err := validateReason(reason, "step back one stage")
	if err != nil {
		return ConfirmResultDTO{}, err
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		return ConfirmResultDTO{}, err
	}

	sug, err := s.PrepareRollbackRecord(domainID, cleanReason)
	if err != nil {
		return ConfirmResultDTO{}, err
	}

	s.b.resolver.ResetRunState()
	cfg := s.b.loadStageSettings(ctx)
	confirmed := s.b.loadConfirmedDestinations(ctx)
	checkIn := s.b.buildDomainInput(ctx, dom, cfg, confirmed)

	res, err := stage.ConfirmPublishedRecord(ctx, s.b.st, s.b.resolver, s.b.clk, dom, checkIn, sug, cfg, stage.ConfirmOptions{
		IsRollback:     true,
		RollbackReason: cleanReason,
	})
	detail, derr := s.GetDomain(dom.ID)
	dto := ConfirmResultDTO{
		Confirmed:   res.Confirmed,
		Status:      res.Status,
		LiveRaw:     res.LiveRaw,
		ExpectedRaw: res.ExpectedRaw,
		Notes:       res.Notes,
		Differences: res.Differences,
		ErrorDetail: res.ErrorDetail,
	}
	if derr == nil {
		dto.Domain = &detail
	}
	return dto, err
}

// StayAtStageOneMonth completes the open review with a required reason and sets a review 1 month later.
func (s *DomainService) StayAtStageOneMonth(domainID int64, reason string) (DomainDetailDTO, error) {
	if domainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	cleanReason, err := validateReason(reason, "stay at the current stage")
	if err != nil {
		return DomainDetailDTO{}, err
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DomainDetailDTO{}, errors.New("that domain has been removed")
		}
		return DomainDetailDTO{}, err
	}
	cfg := s.b.loadStageSettings(ctx)
	if _, err := stage.StayAtStageOneMonth(ctx, s.b.st, s.b.clk, dom, cleanReason, cfg); err != nil {
		return DomainDetailDTO{}, err
	}
	return s.GetDomain(domainID)
}

// ConfirmReportDestination records a confirmed shared-client or accepted third-party RUA destination and rechecks.
func (s *DomainService) ConfirmReportDestination(domainID int64, receivingAddress, kind string) (DomainDetailDTO, error) {
	if domainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	if kind != "shared_client" && kind != "accepted_other" {
		return DomainDetailDTO{}, errors.New("destination kind must be shared_client or accepted_other")
	}
	addr := strings.ToLower(strings.TrimSpace(receivingAddress))
	_, host, ok := strings.Cut(addr, "@")
	if !ok || host == "" {
		return DomainDetailDTO{}, errors.New("invalid receiving email address")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DomainDetailDTO{}, errors.New("that domain has been removed")
		}
		return DomainDetailDTO{}, err
	}

	sourceOrg := dmarc.FindOrgDomain(ctx, s.b.resolver, dom.FQDN)
	if sourceOrg == "" {
		sourceOrg = sender.OrgBaseDomain(dom.FQDN)
	}
	if sourceOrg == "" {
		sourceOrg = dom.FQDN
	}

	if _, err := s.b.st.SaveConfirmedDestination(ctx, store.ConfirmedDestination{
		SourceOrgDomain:  sourceOrg,
		ReceivingAddress: addr,
		ReceivingDomain:  host,
		Kind:             kind,
	}); err != nil {
		return DomainDetailDTO{}, err
	}
	return s.CheckDomainNow(domainID)
}

// UpdateDomainSettings updates target policy/reason, parked status, M365 override, and client assignment.
func (s *DomainService) UpdateDomainSettings(req UpdateDomainSettingsRequest) (DomainDetailDTO, error) {
	if req.DomainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	if req.TargetPolicy != "quarantine" && req.TargetPolicy != "reject" {
		return DomainDetailDTO{}, errors.New("target policy must be quarantine or reject")
	}
	reason := sanitiseSingleLine(req.TargetReason, 500)
	if req.TargetPolicy == "quarantine" && reason == "" {
		return DomainDetailDTO{}, errors.New("a reason is required when setting target policy to Quarantine")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, req.DomainID)
	if err != nil {
		return DomainDetailDTO{}, err
	}

	needsRecheck := dom.IsParked != req.IsParked || !boolPtrEqual(dom.M365Override, req.M365Override)

	if req.SyncCustomSelectors {
		cleanDesired := make([]string, 0, len(req.CustomSelectors))
		desiredSet := make(map[string]struct{}, len(req.CustomSelectors))
		for _, rawSel := range req.CustomSelectors {
			sel := strings.ToLower(strings.TrimSpace(rawSel))
			sel = strings.TrimSuffix(sel, "._domainkey")
			if sel == "" || sel == "selector1" || sel == "selector2" {
				return DomainDetailDTO{}, errors.New("enter a valid custom DKIM selector name (selector1 and selector2 are always checked)")
			}
			if !validSelectorRe.MatchString(sel) {
				return DomainDetailDTO{}, errors.New("enter a valid DKIM selector name (letters, numbers, hyphens, dots, or underscores)")
			}
			if _, dup := desiredSet[sel]; !dup {
				desiredSet[sel] = struct{}{}
				cleanDesired = append(cleanDesired, sel)
			}
		}

		existingSels, lerr := s.b.st.ListSelectors(ctx, dom.ID)
		if lerr != nil {
			return DomainDetailDTO{}, lerr
		}
		existingSet := make(map[string]struct{}, len(existingSels))
		for _, es := range existingSels {
			existingSet[strings.ToLower(es.Selector)] = struct{}{}
		}
		for _, es := range existingSels {
			if _, keep := desiredSet[strings.ToLower(es.Selector)]; !keep {
				if rerr := s.b.st.RemoveSelector(ctx, dom.ID, es.Selector); rerr != nil {
					return DomainDetailDTO{}, rerr
				}
				needsRecheck = true
			}
		}
		for _, sel := range cleanDesired {
			if _, exists := existingSet[sel]; !exists {
				if aerr := s.b.st.AddSelector(ctx, dom.ID, sel, "manual"); aerr != nil {
					return DomainDetailDTO{}, aerr
				}
				needsRecheck = true
			}
		}
	}

	if req.ClientID > 0 {
		dom.ClientID = req.ClientID
	}
	dom.TargetPolicy = req.TargetPolicy
	dom.TargetReason = reason
	dom.IsParked = req.IsParked
	dom.M365Override = req.M365Override

	if err := s.b.st.UpdateDomain(ctx, dom); err != nil {
		return DomainDetailDTO{}, err
	}
	if needsRecheck {
		return s.CheckDomainNow(dom.ID)
	}
	return s.GetDomain(dom.ID)
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// AddCustomSelector adds a manual DKIM selector and rechecks live DNS.
func (s *DomainService) AddCustomSelector(domainID int64, selector string) (DomainDetailDTO, error) {
	if domainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	sel := strings.ToLower(strings.TrimSpace(selector))
	sel = strings.TrimSuffix(sel, "._domainkey")
	if !validSelectorRe.MatchString(sel) {
		return DomainDetailDTO{}, errors.New("enter a valid DKIM selector name (letters, numbers, hyphens, dots, or underscores)")
	}
	if err := s.b.st.AddSelector(s.b.ctx, domainID, sel, "manual"); err != nil {
		return DomainDetailDTO{}, err
	}
	return s.CheckDomainNow(domainID)
}

// RemoveCustomSelector removes a custom DKIM selector and rechecks live DNS.
func (s *DomainService) RemoveCustomSelector(domainID int64, selector string) (DomainDetailDTO, error) {
	if domainID <= 0 {
		return DomainDetailDTO{}, errors.New("invalid domain id")
	}
	sel := strings.ToLower(strings.TrimSpace(selector))
	if sel == "" || sel == "selector1" || sel == "selector2" {
		return DomainDetailDTO{}, errors.New("built-in Microsoft selectors cannot be removed")
	}
	if err := s.b.st.RemoveSelector(s.b.ctx, domainID, sel); err != nil {
		return DomainDetailDTO{}, err
	}
	return s.CheckDomainNow(domainID)
}

// DeleteDomain permanently deletes a domain and its checks, reports, senders, reviews, and history.
func (s *DomainService) DeleteDomain(domainID int64) error {
	if domainID <= 0 {
		return errors.New("invalid domain id")
	}
	if err := s.b.st.DeleteDomain(s.b.ctx, domainID); err != nil {
		return err
	}
	s.b.removeDomainFromLatestCheck(domainID)
	return nil
}

// ExportReviewICS exports the domain's open review as an RFC 5545 .ics file via an OS Save dialog.
func (s *DomainService) ExportReviewICS(domainID int64) (string, error) {
	if domainID <= 0 {
		return "", errors.New("invalid domain id")
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		return "", err
	}
	if dom.ManagedByParent != "" {
		return "", fmt.Errorf("domain is managed by %s; export reviews on the parent domain", dom.ManagedByParent)
	}
	rev, ok, err := s.b.st.GetOpenReview(ctx, domainID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("no open review is scheduled for this domain yet")
	}

	icsText, err := review.BuildICS(review.ICSOptions{
		DomainFQDN:     dom.FQDN,
		DueDate:        rev.DueDate,
		CalendarUID:    rev.CalendarUID,
		Sequence:       rev.ICSSequence,
		StageLabel:     stage.StageLabel(dom.CurrentStage),
		GeneratedAtUTC: s.b.clk.NowUTC(),
	})
	if err != nil {
		return "", err
	}

	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Save review reminder for Outlook",
		DefaultName: dom.FQDN + "-dmarc-review.ics",
		Filters: []FileFilter{
			{DisplayName: "Calendar files (*.ics)", Pattern: "*.ics"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := writeICSFile(dest, icsText); err != nil {
		return "", err
	}
	return dest, nil
}
