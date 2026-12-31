package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/domain"
	"github.com/nova-jb-dev/RecordReport/internal/export"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

const outlookEmptyDropMessage = "Outlook didn't pass over any files. Save the emails to a folder first, then drop them here."

// ReportService exposes manual report upload, drag-drop handling, unknown policy domain resolution,
// background reverse-DNS enrichment, and sender classification/rename/merge/split to the Reports screen.
type ReportService struct {
	b *Backend
}

// NewReportService creates a ReportService backed by b.
func NewReportService(b *Backend) *ReportService {
	return &ReportService{b: b}
}

func normaliseViewWindowDays(windowDays int) (int, error) {
	switch windowDays {
	case 0, 30, 60, 90:
		return windowDays, nil
	default:
		return 0, errors.New("report window must be 30, 60, 90 days, or all time (0)")
	}
}

// GetDomainReports returns 30-day UTC coverage, sender rows, move-forward gate, and reverse-DNS status.
func (s *ReportService) GetDomainReports(domainID int64) (DomainReportsDTO, error) {
	return s.GetDomainReportsWindow(domainID, 30)
}

// GetDomainReportsWindow returns coverage, sender rows (scoped to windowDays: 30, 60, 90, or 0 for all time),
// the standard move-forward gate, and reverse-DNS status.
func (s *ReportService) GetDomainReportsWindow(domainID int64, windowDays int) (DomainReportsDTO, error) {
	if domainID <= 0 {
		return DomainReportsDTO{}, errors.New("invalid domain id")
	}
	viewDays, err := normaliseViewWindowDays(windowDays)
	if err != nil {
		return DomainReportsDTO{}, err
	}
	ctx := s.b.ctx
	dom, err := s.b.st.GetDomain(ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DomainReportsDTO{}, errors.New("that domain has been removed")
		}
		return DomainReportsDTO{}, err
	}
	s.b.SetActiveReportDomain(dom.ID)

	cfg := s.b.loadStageSettings(ctx)
	reports, err := s.b.st.ListReports(ctx, dom.ID)
	if err != nil {
		return DomainReportsDTO{}, err
	}
	rows, err := s.b.st.ListReportRows(ctx, dom.ID)
	if err != nil {
		return DomainReportsDTO{}, err
	}
	senders, err := s.b.st.ListSenders(ctx, dom.ID)
	if err != nil {
		return DomainReportsDTO{}, err
	}
	idents, err := s.b.st.ListSenderIdentities(ctx, dom.ID)
	if err != nil {
		return DomainReportsDTO{}, err
	}
	decisions, err := s.b.st.ListSenderDecisions(ctx, dom.ID)
	if err != nil {
		return DomainReportsDTO{}, err
	}

	// Build 30-day UTC coverage window using B6 (>=12h per UTC day).
	coveredAll := make(map[string]bool)
	for _, rep := range reports {
		for _, day := range report.CoveredUTCDays(rep.BeginTS, rep.EndTS) {
			coveredAll[day] = true
		}
	}
	nowUTC := s.b.clk.NowUTC()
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
	winDays := viewDays
	if viewDays == 30 && cfg.ReportWindowDays > 0 {
		winDays = cfg.ReportWindowDays
	}
	var windowSet map[string]bool
	var days []DayCoverageDTO
	coveredCount := 0
	var missingDates []time.Time
	windowStartLabel := ""
	windowEndLabel := windowEnd.Format("2 Jan")
	missingSummary := ""

	if viewDays == 0 {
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
		if earliestKey != "" && latestKey != "" {
			if startT, err1 := time.Parse("2006-01-02", earliestKey); err1 == nil {
				if endT, err2 := time.Parse("2006-01-02", latestKey); err2 == nil && !endT.Before(startT) {
					windowStartLabel = startT.Format("2 Jan 2006")
					windowEndLabel = endT.Format("2 Jan 2006")
					span := int(endT.Sub(startT)/(24*time.Hour)) + 1
					if span > 90 {
						// Cap visual bar strip to the latest 90 days while keeping all-time sender totals & counts.
						startT = endT.AddDate(0, 0, -89)
						span = 90
					}
					days = make([]DayCoverageDTO, 0, span)
					for i := 0; i < span; i++ {
						d := startT.AddDate(0, 0, i)
						key := d.Format("2006-01-02")
						days = append(days, DayCoverageDTO{
							Date:    key,
							Label:   d.Format("2 Jan"),
							Covered: coveredAll[key],
						})
					}
				}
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
		days = make([]DayCoverageDTO, 0, winDays)
		for i := winDays - 1; i >= 0; i-- {
			d := windowEnd.AddDate(0, 0, -i)
			key := d.Format("2006-01-02")
			windowSet[key] = true
			cov := coveredAll[key]
			if cov {
				coveredCount++
			} else {
				missingDates = append(missingDates, d)
			}
			days = append(days, DayCoverageDTO{
				Date:    key,
				Label:   d.Format("2 Jan"),
				Covered: cov,
			})
		}
		windowStartLabel = windowEnd.AddDate(0, 0, -(winDays - 1)).Format("2 Jan")
		missingSummary = formatMissingDaysSummary(missingDates, winDays)
	}

	gate, _ := stage.EvaluateGate(ctx, s.b.st, s.b.clk, dom, cfg)
	siblingByUnmatched := make(map[int64]stage.SiblingUnmatchedNotice, len(gate.SiblingNotices))
	for _, sn := range gate.SiblingNotices {
		siblingByUnmatched[sn.UnmatchedSenderID] = sn
	}

	identToSender := make(map[int64]int64, len(idents))
	identsBySender := make(map[int64][]SenderIdentityDTO)
	m365BySender := make(map[int64]bool)
	spfDomBySender := make(map[int64]string)
	for _, si := range idents {
		identToSender[si.ID] = si.SenderID
		identsBySender[si.SenderID] = append(identsBySender[si.SenderID], SenderIdentityDTO{
			ID:            si.ID,
			IdentityKey:   si.IdentityKey,
			DefaultName:   si.DefaultName,
			DefaultDetail: si.DefaultDetail,
		})
		if strings.HasPrefix(si.IdentityKey, "provider:m365|") || strings.HasPrefix(si.IdentityKey, "provider:m365:") {
			m365BySender[si.SenderID] = true
		}
		if spfDom := spfDomainFromIdentityKey(si.IdentityKey); spfDom != "" && spfDomBySender[si.SenderID] == "" {
			spfDomBySender[si.SenderID] = spfDom
		}
	}

	type senderAgg struct {
		total         int64
		total30d      int64
		lastDay       string
		spf           string
		dkim          string
		dmarcPass     bool
		anyFail       bool
		allExempt     bool
		hasRows30d    bool
		passedSPFOrgs map[string]bool
	}
	aggBySender := make(map[int64]*senderAgg, len(senders))
	for _, r := range rows {
		sid, ok := identToSender[r.SenderIdentityID]
		if !ok {
			continue
		}
		inView := windowSet == nil || windowSet[r.UTCDay]
		ag := aggBySender[sid]
		if ag == nil {
			ag = &senderAgg{spf: r.SPFStatus, dkim: r.DKIMStatus, dmarcPass: r.DMARCPass, allExempt: true}
			aggBySender[sid] = ag
		}
		ag.total += r.MsgCount
		if inView {
			if !ag.hasRows30d {
				ag.spf = r.SPFStatus
				ag.dkim = r.DKIMStatus
				ag.dmarcPass = r.DMARCPass
				ag.anyFail = false
			}
			ag.total30d += r.MsgCount
			ag.hasRows30d = true
			if !r.IsForwarded || r.ForwardedViaSenderID == nil {
				ag.allExempt = false
			} else if dec, ok := decisions[*r.ForwardedViaSenderID]; !ok || dec.Classification != "genuine" {
				ag.allExempt = false
			}
			ag.spf = worseAuthStatus(ag.spf, r.SPFStatus)
			ag.dkim = worseAuthStatus(ag.dkim, r.DKIMStatus)
			if !r.DMARCPass {
				ag.anyFail = true
				ag.dmarcPass = false
			}
		} else if !ag.hasRows30d {
			ag.spf = worseAuthStatus(ag.spf, r.SPFStatus)
			ag.dkim = worseAuthStatus(ag.dkim, r.DKIMStatus)
			if !r.DMARCPass {
				ag.anyFail = true
				ag.dmarcPass = false
			}
		}
		if r.UTCDay > ag.lastDay {
			ag.lastDay = r.UTCDay
		}
		if wantSPF := spfDomBySender[sid]; wantSPF != "" && r.AuthSPFJSON != "" && r.AuthSPFJSON != "null" {
			var authSPF []report.AuthSPF
			if json.Unmarshal([]byte(r.AuthSPFJSON), &authSPF) == nil {
				for _, a := range authSPF {
					if strings.EqualFold(strings.TrimSpace(a.Result), "pass") {
						if ag.passedSPFOrgs == nil {
							ag.passedSPFOrgs = make(map[string]bool)
						}
						if org := strings.ToLower(sender.OrgBaseDomain(a.Domain)); org != "" {
							ag.passedSPFOrgs[org] = true
						}
					}
				}
			}
		}
	}

	senderDTOs := make([]SenderDTO, 0, len(senders))
	for _, snd := range senders {
		ag := aggBySender[snd.ID]
		if ag == nil {
			ag = &senderAgg{spf: "fails", dkim: "fails"}
		}
		cls := ""
		if dec, ok := decisions[snd.ID]; ok {
			cls = dec.Classification
		}
		isM365 := m365BySender[snd.ID] || strings.HasPrefix(snd.DisplayName, "Microsoft 365")
		dto := SenderDTO{
			ID:               snd.ID,
			DisplayName:      snd.DisplayName,
			DetailText:       snd.DetailText,
			IsCustomName:     snd.IsCustomName,
			IsMatching:       snd.IsMatching,
			IsForwardedGroup: snd.IsForwardedGroup,
			IsMicrosoft365:   isM365,
			Classification:   cls,
			SuggestedClass:   snd.SuggestedClass,
			SuggestionReason: snd.SuggestionReason,
			EmailsTotal:      ag.total,
			Emails30d:        ag.total30d,
			SPFStatus:        ag.spf,
			DKIMStatus:       ag.dkim,
			DMARCPass:        ag.dmarcPass,
			LastSeenDay:      formatDisplayDate(ag.lastDay),
			ExemptForwarded:  ag.hasRows30d && ag.allExempt,
			Identities:       identsBySender[snd.ID],
		}
		if sn, ok := siblingByUnmatched[snd.ID]; ok {
			dto.SiblingUnmatchedCount = sn.UnmatchedMessages
			dto.SiblingUnmatchedNote = sn.Message
		}
		// Note 4: Always explain when non-matching Microsoft 365 traffic may be from another M365 customer.
		// R2: When a non-matching sender is named from an SPF domain that never passed SPF, warn before marking.
		if !snd.IsMatching && !snd.IsForwardedGroup {
			if isM365 {
				dto.NonMatchingHint = "These may be from another Microsoft 365 customer."
			} else if spfDom := spfDomBySender[snd.ID]; spfDom != "" && !ag.passedSPFOrgs[spfDom] {
				dto.NonMatchingHint = fmt.Sprintf("These emails used a %s return address, but SPF failed. They may be forwarded or fake. Check the IP address before marking them.", spfDom)
			}
		}
		senderDTOs = append(senderDTOs, dto)
	}

	sort.SliceStable(senderDTOs, func(i, j int) bool {
		if senderDTOs[i].IsForwardedGroup != senderDTOs[j].IsForwardedGroup {
			return !senderDTOs[i].IsForwardedGroup
		}
		if senderDTOs[i].Emails30d != senderDTOs[j].Emails30d {
			return senderDTOs[i].Emails30d > senderDTOs[j].Emails30d
		}
		if senderDTOs[i].EmailsTotal != senderDTOs[j].EmailsTotal {
			return senderDTOs[i].EmailsTotal > senderDTOs[j].EmailsTotal
		}
		return senderDTOs[i].DisplayName < senderDTOs[j].DisplayName
	})

	s.b.rdnsMu.Lock()
	rdnsRunning := s.b.rdnsRunning
	pendingIPs := append([]string(nil), s.b.pendingIPs...)
	s.b.rdnsMu.Unlock()

	needsReportAddress := false
	if checkID := dom.LastGoodCheckID; checkID != nil {
		if chk, cerr := s.b.st.GetCheck(ctx, *checkID); cerr == nil {
			needsReportAddress = stage.DomainNeedsReportAddress(dom, chk, true)
		}
	} else if checkID := dom.LastAttemptCheckID; checkID != nil {
		if chk, cerr := s.b.st.GetCheck(ctx, *checkID); cerr == nil {
			needsReportAddress = stage.DomainNeedsReportAddress(dom, chk, true)
		}
	}

	return DomainReportsDTO{
		DomainID:              dom.ID,
		PendingUnknownDomains: s.listPendingUnknown(),

		DomainFQDN:         dom.FQDN,
		CurrentStage:       dom.CurrentStage,
		StageLabel:         stage.StageLabel(dom.CurrentStage),
		ManagedByParent:    dom.ManagedByParent,
		NeedsReportAddress: needsReportAddress,
		ReportCount:        len(reports),
		WindowDays:         winDays,
		ViewWindowDays:     viewDays,
		CoveredDaysCount:   coveredCount,
		MissingSummary:     missingSummary,
		WindowStartLabel:   windowStartLabel,
		WindowEndLabel:     windowEndLabel,
		Days:               days,
		Senders:            senderDTOs,
		Gate:               gate,
		RDNSInProgress:     rdnsRunning,
		PendingIPs:         pendingIPs,
	}, nil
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

func formatMissingDaysSummary(missing []time.Time, winDays int) string {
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

func spfDomainFromIdentityKey(key string) string {
	if !strings.HasPrefix(key, "spf:") {
		return ""
	}
	rest := strings.TrimPrefix(key, "spf:")
	if idx := strings.IndexByte(rest, '|'); idx >= 0 {
		rest = rest[:idx]
	}
	return strings.ToLower(strings.TrimSpace(rest))
}

// PickAndImportReports opens a multi-file OS dialog and streams selected DMARC report files.
func (s *ReportService) PickAndImportReports(activeDomainID int64) (ImportSummaryDTO, error) {
	if s.b.IsUpdateInstalling() {
		return ImportSummaryDTO{}, errors.New("an update is starting; wait for RecordReport to restart")
	}
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return ImportSummaryDTO{}, err
	}
	paths, err := h.OpenFiles(FileDialogOpts{
		Title: "Select DMARC report files (.xml, .gz, .zip, .eml, .msg)",
		Filters: []FileFilter{
			{DisplayName: "DMARC reports (*.xml, *.gz, *.zip, *.eml, *.msg)", Pattern: "*.xml;*.gz;*.zip;*.eml;*.msg"},
		},
	})
	if err != nil || len(paths) == 0 {
		return ImportSummaryDTO{}, err
	}
	return s.ImportReportFiles(activeDomainID, paths)
}

// HandleDroppedFiles processes native OS WindowFilesDropped paths (B9).
func (s *ReportService) HandleDroppedFiles(activeDomainID int64, paths []string) {
	if s.b.IsUpdateInstalling() {
		return
	}
	if !s.b.enterBG() {
		return
	}
	defer s.b.leaveBG()
	var usable []string
	for _, p := range paths {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || clean == "." {
			continue
		}
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			usable = append(usable, clean)
		}
	}
	if len(usable) == 0 {
		// B9: Never fail silently when Outlook passes zero real file paths.
		s.b.emit("reports:drop-error", outlookEmptyDropMessage)
		return
	}
	summary, err := s.ImportReportFiles(activeDomainID, usable)
	if err != nil {
		s.b.emit("reports:drop-error", err.Error())
		return
	}
	s.b.emit("reports:drop-done", summary)
}

// ImportReportFiles streams files one at a time (B8), stores reports immediately, and starts
// reverse-DNS lookups asynchronously in the background (Note 3).
func (s *ReportService) ImportReportFiles(activeDomainID int64, filePaths []string) (ImportSummaryDTO, error) {
	if len(filePaths) == 0 {
		return ImportSummaryDTO{}, errors.New("no report files selected")
	}

	ctx := s.b.ctx
	impCtx, cancel := context.WithCancel(ctx)

	s.b.importMu.Lock()
	s.b.nextUploadID++
	uploadID := s.b.nextUploadID
	entry := &uploadQueueEntry{id: uploadID, cancel: cancel}
	s.b.importQueue = append(s.b.importQueue, entry)
	s.b.uploadProgress = &ImportProgressEvent{
		UploadID:   uploadID,
		TotalFiles: len(filePaths),
	}
	s.b.importMu.Unlock()

	defer func() {
		cancel()
		s.b.importMu.Lock()
		filtered := s.b.importQueue[:0]
		for _, q := range s.b.importQueue {
			if q.id != uploadID {
				filtered = append(filtered, q)
			}
		}
		s.b.importQueue = filtered
		if len(s.b.importQueue) == 0 || (s.b.uploadProgress != nil && s.b.uploadProgress.UploadID == uploadID) {
			s.b.uploadProgress = nil
		}
		s.b.importMu.Unlock()
	}()

	// J3: Serialise uploads FIFO so concurrent drops/picks complete cleanly instead of cancelling earlier ones.
	s.b.importWorkerMu.Lock()
	defer s.b.importWorkerMu.Unlock()

	summary := ImportSummaryDTO{UploadID: uploadID}
	if impCtx.Err() != nil {
		summary.Cancelled = true
		summary.UnreadFiles = len(filePaths)
		return summary, nil
	}

	cfg := s.b.loadStageSettings(ctx)
	filedMap := make(map[int64]*FiledReportSummaryDTO)
	unknownCount := make(map[string]int)
	ipSet := make(map[string]struct{})
	touchedDomains := make(map[int64]store.Domain)

	procErr := report.ProcessFiles(impCtx, filePaths, func(outcome report.ExtractOutcome) error {
		summary.FilesRead++
		for _, skip := range outcome.Skipped {
			summary.SkippedCount++
			summary.Skipped = append(summary.Skipped, ImportFailureDTO{
				FileName: skip.FileName,
				Reason:   skip.Reason,
			})
		}
		for _, fail := range outcome.Failures {
			summary.FailedCount++
			summary.Failures = append(summary.Failures, ImportFailureDTO{
				FileName: fail.FileName,
				Reason:   fail.Reason,
			})
		}
		for _, rep := range outcome.Reports {
			policyDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rep.PolicyDomain), "."))
			dom, err := s.b.st.GetDomainByFQDN(ctx, policyDom)
			if errors.Is(err, store.ErrNotFound) {
				s.b.importMu.Lock()
				s.b.pendingUnknown[policyDom] = append(s.b.pendingUnknown[policyDom], rep)
				if s.b.pendingUnknownUploads == nil {
					s.b.pendingUnknownUploads = make(map[string][]int64)
				}
				s.b.pendingUnknownUploads[policyDom] = append(s.b.pendingUnknownUploads[policyDom], uploadID)
				s.b.importMu.Unlock()
				unknownCount[policyDom]++
				continue
			}
			if err != nil {
				summary.FailedCount++
				summary.Failures = append(summary.Failures, ImportFailureDTO{
					FileName: outcome.FileName,
					Reason:   err.Error(),
				})
				continue
			}

			_, ips, dup, ierr := sender.IngestReport(ctx, s.b.st, dom, rep)
			if ierr != nil {
				summary.FailedCount++
				summary.Failures = append(summary.Failures, ImportFailureDTO{
					FileName: outcome.FileName,
					Reason:   ierr.Error(),
				})
				continue
			}

			fs := filedMap[dom.ID]
			if fs == nil {
				fs = &FiledReportSummaryDTO{DomainID: dom.ID, DomainFQDN: dom.FQDN}
				filedMap[dom.ID] = fs
			}
			if dup {
				summary.Duplicates++
				fs.DupCount++
			} else {
				summary.NewReports++
				fs.NewCount++
				touchedDomains[dom.ID] = dom
				for _, ip := range ips {
					ipSet[ip] = struct{}{}
				}
			}
		}
		return nil
	}, func(p report.BatchProgress) {
		ev := ImportProgressEvent{
			UploadID:       uploadID,
			ProcessedFiles: p.ProcessedFiles,
			TotalFiles:     p.TotalFiles,
			CurrentFile:    p.CurrentFile,
		}
		s.b.importMu.Lock()
		s.b.uploadProgress = &ev
		s.b.importMu.Unlock()
		s.b.emit("reports:progress", ev)
	})

	if errors.Is(procErr, context.Canceled) || impCtx.Err() != nil {
		summary.Cancelled = true
		if len(filePaths) > summary.FilesRead {
			summary.UnreadFiles = len(filePaths) - summary.FilesRead
		}
	} else if procErr != nil {
		return summary, procErr
	}

	for _, dom := range touchedDomains {
		_, _ = stage.RefreshStageSinceFromReports(ctx, s.b.st, dom, cfg)
	}

	for _, fs := range filedMap {
		summary.FiledByDomain = append(summary.FiledByDomain, *fs)
	}
	sort.Slice(summary.FiledByDomain, func(i, j int) bool {
		return summary.FiledByDomain[i].DomainFQDN < summary.FiledByDomain[j].DomainFQDN
	})
	for pd, cnt := range unknownCount {
		summary.UnknownDomains = append(summary.UnknownDomains, UnknownReportDomainDTO{
			PolicyDomain: pd,
			ReportCount:  cnt,
		})
	}
	sort.Slice(summary.UnknownDomains, func(i, j int) bool {
		return summary.UnknownDomains[i].PolicyDomain < summary.UnknownDomains[j].PolicyDomain
	})

	uniqueIPs := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		uniqueIPs = append(uniqueIPs, ip)
	}
	sort.Strings(uniqueIPs)

	if len(uniqueIPs) > 0 {
		summary.RDNSInProgress = true
		summary.PendingRDNSCount = len(uniqueIPs)
		s.b.startBackgroundRDNS(uniqueIPs)
	}

	if summary.FilesRead > 0 || summary.FailedCount > 0 || summary.SkippedCount > 0 || summary.Cancelled {
		s.b.importMu.Lock()
		s.b.uploadSummaries = append(s.b.uploadSummaries, summary)
		s.b.importMu.Unlock()
	}

	_ = activeDomainID
	return summary, nil
}

func (b *Backend) rebuildPendingIPsLocked() {
	b.pendingIPs = b.pendingIPs[:0]
	for ip := range b.rdnsPendingMap {
		b.pendingIPs = append(b.pendingIPs, ip)
	}
	sort.Strings(b.pendingIPs)
}

func (b *Backend) beginRDNSBatch(ips []string) {
	b.rdnsMu.Lock()
	defer b.rdnsMu.Unlock()
	if b.rdnsBatchCounts == nil {
		b.rdnsBatchCounts = make(map[string]int)
	}
	if b.rdnsPendingMap == nil {
		b.rdnsPendingMap = make(map[string]bool)
	}
	b.rdnsActiveRuns++
	b.rdnsRunning = true
	for _, ip := range ips {
		b.rdnsBatchCounts[ip]++
		b.rdnsPendingMap[ip] = true
	}
	b.rebuildPendingIPsLocked()
}

func (b *Backend) finishRDNSBatch(ips []string, stats sender.RDNSStats) (sender.RDNSStats, bool) {
	stillFailed := make(map[string]bool, len(stats.PendingIPs))
	for _, ip := range stats.PendingIPs {
		stillFailed[ip] = true
	}

	b.rdnsMu.Lock()
	defer b.rdnsMu.Unlock()

	for _, ip := range ips {
		if b.rdnsBatchCounts[ip] > 1 {
			b.rdnsBatchCounts[ip]--
		} else {
			delete(b.rdnsBatchCounts, ip)
		}
		if stillFailed[ip] {
			b.rdnsPendingMap[ip] = true
		} else if b.rdnsBatchCounts[ip] == 0 {
			delete(b.rdnsPendingMap, ip)
		}
	}
	for _, ip := range stats.PendingIPs {
		b.rdnsPendingMap[ip] = true
	}

	b.rdnsStatsAccum.LookedUp += stats.LookedUp
	b.rdnsStatsAccum.SkippedCached += stats.SkippedCached
	b.rdnsStatsAccum.Capped += stats.Capped
	b.rdnsStatsAccum.Confirmed += stats.Confirmed
	b.rdnsStatsAccum.Failed += stats.Failed
	b.rdnsStatsAccum.RegroupedRows += stats.RegroupedRows
	b.rdnsStatsAccum.RemovedSenders += stats.RemovedSenders

	b.rebuildPendingIPsLocked()
	if b.rdnsActiveRuns > 0 {
		b.rdnsActiveRuns--
	}
	if b.rdnsActiveRuns > 0 {
		b.rdnsRunning = true
		return sender.RDNSStats{}, false
	}

	b.rdnsRunning = false
	combined := b.rdnsStatsAccum
	combined.PendingIPs = append([]string(nil), b.pendingIPs...)
	combined.FailedIPs = append([]string(nil), b.pendingIPs...)
	b.rdnsStatsAccum = sender.RDNSStats{}
	return combined, true
}

func (b *Backend) startBackgroundRDNS(ips []string) {
	if !b.enterBG() {
		return
	}
	b.beginRDNSBatch(ips)
	go func() {
		defer b.leaveBG()
		stats := sender.EnrichReverseDNS(b.ctx, b.st, b.resolver, ips)
		if combined, done := b.finishRDNSBatch(ips, stats); done {
			b.emit("reports:rdns", combined)
		}
	}()
}

// RetryReverseDNS retries pending or failed reverse-DNS lookups for the given IPs (Note 3 & Smaller Point 6).
func (s *ReportService) RetryReverseDNS(ips []string) (sender.RDNSStats, error) {
	var clean []string
	seen := make(map[string]struct{})
	source := ips
	if len(source) == 0 {
		s.b.rdnsMu.Lock()
		source = append([]string(nil), s.b.pendingIPs...)
		s.b.rdnsMu.Unlock()
	}
	for _, raw := range source {
		ipStr := strings.TrimSpace(raw)
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			canon := addr.Unmap().String()
			if _, dup := seen[canon]; !dup {
				seen[canon] = struct{}{}
				clean = append(clean, canon)
			}
		}
	}
	if len(clean) == 0 {
		return sender.RDNSStats{}, nil
	}

	s.b.beginRDNSBatch(clean)
	stats := sender.EnrichReverseDNS(s.b.ctx, s.b.st, s.b.resolver, clean)
	if combined, done := s.b.finishRDNSBatch(clean, stats); done {
		s.b.emit("reports:rdns", combined)
		return combined, nil
	}
	return stats, nil
}

// CancelImport stops an active multi-file upload while keeping already-stored reports committed (B8).
func (s *ReportService) CancelImport() bool {
	s.b.importMu.Lock()
	defer s.b.importMu.Unlock()
	if len(s.b.importQueue) == 0 {
		return false
	}
	for _, q := range s.b.importQueue {
		if q.cancel != nil {
			q.cancel()
		}
	}
	return true
}

func (s *ReportService) listPendingUnknown() []UnknownReportDomainDTO {
	s.b.importMu.Lock()
	defer s.b.importMu.Unlock()
	if len(s.b.pendingUnknown) == 0 {
		return nil
	}
	out := make([]UnknownReportDomainDTO, 0, len(s.b.pendingUnknown))
	for pd, reps := range s.b.pendingUnknown {
		if len(reps) > 0 {
			out = append(out, UnknownReportDomainDTO{
				PolicyDomain: pd,
				ReportCount:  len(reps),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PolicyDomain < out[j].PolicyDomain
	})
	return out
}

// GetPendingUnknownDomains returns all staged reports for unknown policy domains waiting for user action (J10).
func (s *ReportService) GetPendingUnknownDomains() ([]UnknownReportDomainDTO, error) {
	return s.listPendingUnknown(), nil
}

// GetUploadState returns active upload progress and finished upload summaries waiting until dismissed (K4).
func (s *ReportService) GetUploadState() (UploadStateDTO, error) {
	s.b.importMu.Lock()
	defer s.b.importMu.Unlock()

	var state UploadStateDTO
	state.InProgress = len(s.b.importQueue) > 0
	if state.InProgress && s.b.uploadProgress != nil {
		cp := *s.b.uploadProgress
		state.Progress = &cp
	}
	if len(s.b.uploadSummaries) > 0 {
		state.Summaries = make([]ImportSummaryDTO, len(s.b.uploadSummaries))
		copy(state.Summaries, s.b.uploadSummaries)
	}
	return state, nil
}

// DismissUploadSummary removes a finished upload summary from the session list (K4).
func (s *ReportService) DismissUploadSummary(uploadID int64) error {
	s.b.importMu.Lock()
	defer s.b.importMu.Unlock()
	if uploadID <= 0 {
		s.b.uploadSummaries = nil
		return nil
	}
	filtered := s.b.uploadSummaries[:0]
	for _, sum := range s.b.uploadSummaries {
		if sum.UploadID != uploadID {
			filtered = append(filtered, sum)
		}
	}
	s.b.uploadSummaries = filtered
	return nil
}

// ResolveUnknownReportDomain adds or ignores staged reports for an unknown policy domain,
// checking DNS immediately with progress events when action is "add".
func (s *ReportService) ResolveUnknownReportDomain(policyDomain string, clientID int64, action string) (int64, error) {
	pd := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(policyDomain), "."))
	if pd == "" {
		return 0, errors.New("policy domain is required")
	}
	if action != "add" && action != "ignore" {
		return 0, errors.New("action must be add or ignore")
	}
	if action == "ignore" {
		s.popUnknownReportDomain(pd)
		return 0, nil
	}
	dom, err := s.resolveAndIngestUnknown(pd, clientID)
	if err != nil {
		return 0, err
	}
	_, _ = NewCheckService(s.b).runDomainBatch(dom.ClientID, false, []string{dom.FQDN})
	return dom.ID, nil
}

// AddUnknownReportDomains adds all given unknown policy domains under clientID, ingests their
// staged reports, and runs a single batch DNS check with progress events.
func (s *ReportService) AddUnknownReportDomains(policyDomains []string, clientID int64) ([]int64, error) {
	if len(policyDomains) == 0 {
		return nil, errors.New("no policy domains specified")
	}
	addedIDs := make([]int64, 0, len(policyDomains))
	fqdns := make([]string, 0, len(policyDomains))
	seen := make(map[string]struct{}, len(policyDomains))
	for _, raw := range policyDomains {
		pd := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if pd == "" {
			continue
		}
		if _, dup := seen[pd]; dup {
			continue
		}
		seen[pd] = struct{}{}
		dom, err := s.resolveAndIngestUnknown(pd, clientID)
		if err != nil {
			return addedIDs, err
		}
		addedIDs = append(addedIDs, dom.ID)
		fqdns = append(fqdns, dom.FQDN)
	}
	if len(fqdns) > 0 {
		_, _ = NewCheckService(s.b).runDomainBatch(clientID, false, fqdns)
	}
	return addedIDs, nil
}

func (s *ReportService) popUnknownReportDomain(pd string) ([]report.ParsedReport, []int64) {
	s.b.importMu.Lock()
	defer s.b.importMu.Unlock()
	staged := s.b.pendingUnknown[pd]
	delete(s.b.pendingUnknown, pd)
	uploadIDs := s.b.pendingUnknownUploads[pd]
	delete(s.b.pendingUnknownUploads, pd)
	for i := range s.b.uploadSummaries {
		unks := s.b.uploadSummaries[i].UnknownDomains
		if len(unks) == 0 {
			continue
		}
		kept := unks[:0]
		for _, u := range unks {
			if u.PolicyDomain != pd {
				kept = append(kept, u)
			}
		}
		s.b.uploadSummaries[i].UnknownDomains = kept
	}
	return staged, uploadIDs
}

func (s *ReportService) resolveAndIngestUnknown(pd string, clientID int64) (store.Domain, error) {
	cleaned := domain.ParseInput(pd)
	if len(cleaned.Domains) != 1 {
		return store.Domain{}, fmt.Errorf("invalid domain name %q", pd)
	}
	staged, uploadIDs := s.popUnknownReportDomain(pd)
	fqdn := cleaned.Domains[0].FQDN
	ctx := s.b.ctx

	dom, err := s.b.st.GetDomainByFQDN(ctx, fqdn)
	if errors.Is(err, store.ErrNotFound) {
		if clientID <= 0 {
			unassigned, uerr := s.b.st.UnassignedClient(ctx)
			if uerr != nil {
				return store.Domain{}, uerr
			}
			clientID = unassigned.ID
		}
		dom, err = s.b.st.CreateDomain(ctx, clientID, fqdn, fqdn)
	}
	if err != nil {
		return store.Domain{}, err
	}

	type countPair struct{ newCnt, dupCnt int }
	byUpload := make(map[int64]*countPair)
	var fallbackNew, fallbackDup int

	ipSet := make(map[string]struct{})
	for i, rep := range staged {
		_, ips, dup, ierr := sender.IngestReport(ctx, s.b.st, dom, rep)
		if ierr != nil {
			return dom, ierr
		}
		var uid int64
		if i < len(uploadIDs) {
			uid = uploadIDs[i]
		}
		if uid > 0 {
			cp := byUpload[uid]
			if cp == nil {
				cp = &countPair{}
				byUpload[uid] = cp
			}
			if dup {
				cp.dupCnt++
			} else {
				cp.newCnt++
			}
		} else {
			if dup {
				fallbackDup++
			} else {
				fallbackNew++
			}
		}
		if !dup {
			for _, ip := range ips {
				ipSet[ip] = struct{}{}
			}
		}
	}
	if len(staged) > 0 {
		s.b.importMu.Lock()
		for i := range s.b.uploadSummaries {
			sum := &s.b.uploadSummaries[i]
			newCnt, dupCnt := 0, 0
			if cp := byUpload[sum.UploadID]; cp != nil {
				newCnt, dupCnt = cp.newCnt, cp.dupCnt
			} else if i == len(s.b.uploadSummaries)-1 && (fallbackNew > 0 || fallbackDup > 0) {
				newCnt, dupCnt = fallbackNew, fallbackDup
			}
			if newCnt == 0 && dupCnt == 0 {
				continue
			}
			sum.NewReports += newCnt
			sum.Duplicates += dupCnt
			updated := false
			for j := range sum.FiledByDomain {
				if sum.FiledByDomain[j].DomainID == dom.ID {
					sum.FiledByDomain[j].NewCount += newCnt
					sum.FiledByDomain[j].DupCount += dupCnt
					updated = true
					break
				}
			}
			if !updated {
				sum.FiledByDomain = append(sum.FiledByDomain, FiledReportSummaryDTO{
					DomainID:   dom.ID,
					DomainFQDN: dom.FQDN,
					NewCount:   newCnt,
					DupCount:   dupCnt,
				})
				sort.Slice(sum.FiledByDomain, func(a, b int) bool {
					return sum.FiledByDomain[a].DomainFQDN < sum.FiledByDomain[b].DomainFQDN
				})
			}
		}
		s.b.importMu.Unlock()
		_, _ = stage.RefreshStageSinceFromReports(ctx, s.b.st, dom, s.b.loadStageSettings(ctx))
	}
	if len(ipSet) > 0 {
		ips := make([]string, 0, len(ipSet))
		for ip := range ipSet {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		s.b.startBackgroundRDNS(ips)
	}
	return dom, nil
}

// ClassifySender sets a sender's Genuine or Not ours decision and returns updated domain reports.
func (s *ReportService) ClassifySender(domainID, senderID int64, classification string) (DomainReportsDTO, error) {
	if domainID <= 0 || senderID <= 0 {
		return DomainReportsDTO{}, errors.New("invalid domain or sender id")
	}
	if classification != "genuine" && classification != "not_ours" {
		return DomainReportsDTO{}, errors.New("classification must be genuine or not_ours")
	}
	if _, err := s.b.st.SetSenderDecision(s.b.ctx, domainID, senderID, classification); err != nil {
		return DomainReportsDTO{}, err
	}
	return s.GetDomainReports(domainID)
}

// RenameSender updates a sender's custom display name and returns updated domain reports.
func (s *ReportService) RenameSender(domainID, senderID int64, newName string) (DomainReportsDTO, error) {
	if domainID <= 0 || senderID <= 0 {
		return DomainReportsDTO{}, errors.New("invalid domain or sender id")
	}
	cleanName := sanitiseSingleLine(newName, 200)
	if cleanName == "" {
		return DomainReportsDTO{}, errors.New("sender name is required")
	}
	senders, err := s.b.st.ListSenders(s.b.ctx, domainID)
	if err != nil {
		return DomainReportsDTO{}, err
	}
	var cur *store.Sender
	for i := range senders {
		if senders[i].ID == senderID {
			cur = &senders[i]
			break
		}
	}
	if cur == nil {
		return DomainReportsDTO{}, errors.New("that sender no longer exists")
	}
	if err := s.b.st.UpdateSenderDisplay(s.b.ctx, senderID, cleanName, cur.DetailText, true, cur.SuggestedClass, cur.SuggestionReason); err != nil {
		return DomainReportsDTO{}, err
	}
	return s.GetDomainReports(domainID)
}

// MergeSenders merges sourceIDs into targetSenderID and returns updated domain reports.
func (s *ReportService) MergeSenders(domainID, targetSenderID int64, sourceIDs []int64) (DomainReportsDTO, error) {
	if domainID <= 0 || targetSenderID <= 0 || len(sourceIDs) == 0 {
		return DomainReportsDTO{}, errors.New("choose a target sender and at least one sender to merge")
	}
	if err := s.b.st.MergeSenders(s.b.ctx, domainID, targetSenderID, sourceIDs); err != nil {
		return DomainReportsDTO{}, err
	}
	return s.GetDomainReports(domainID)
}

// SplitSender splits selected identities out into new sender rows and returns updated domain reports.
func (s *ReportService) SplitSender(domainID, senderID int64, identityIDs []int64) (DomainReportsDTO, error) {
	if domainID <= 0 || senderID <= 0 || len(identityIDs) == 0 {
		return DomainReportsDTO{}, errors.New("choose at least one sender identity to split")
	}
	if _, err := s.b.st.SplitSender(s.b.ctx, domainID, senderID, identityIDs); err != nil {
		return DomainReportsDTO{}, err
	}
	return s.GetDomainReports(domainID)
}

// ExportDomainReportCSV opens a native OS Save dialog and writes a formula-safe supplier CSV for the default 30-day window.
func (s *ReportService) ExportDomainReportCSV(domainID int64, detailed bool) (string, error) {
	return s.ExportDomainReportCSVWindow(domainID, detailed, 30)
}

// ExportDomainReportCSVWindow opens a native OS Save dialog and writes a formula-safe supplier CSV
// scoped to windowDays (30, 60, 90, or 0 for all time).
func (s *ReportService) ExportDomainReportCSVWindow(domainID int64, detailed bool, windowDays int) (string, error) {
	if domainID <= 0 {
		return "", errors.New("invalid domain id")
	}
	viewDays, err := normaliseViewWindowDays(windowDays)
	if err != nil {
		return "", err
	}
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	dom, err := s.b.st.GetDomain(s.b.ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", errors.New("that domain has been removed")
		}
		return "", err
	}
	winDays := viewDays
	if viewDays == 30 {
		if cfg := s.b.loadStageSettings(s.b.ctx); cfg.ReportWindowDays > 0 {
			winDays = cfg.ReportWindowDays
		}
	}
	safeDom := strings.ReplaceAll(dom.FQDN, ".", "-")
	suffix := "standard"
	if detailed {
		suffix = "detailed"
	}
	defaultName := fmt.Sprintf("dmarc-report-%s-%s-%s.csv", safeDom, suffix, s.b.clk.NowLocal().Format("2006-01-02"))
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Export DMARC report for supplier",
		DefaultName: defaultName,
		Filters: []FileFilter{
			{DisplayName: "CSV file (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := export.ExportDomainReportCSVToFile(s.b.ctx, s.b.st, s.b.clk, dom, winDays, detailed, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// GetDomainReportTextSummary returns a plain-text supplier summary for the default 30-day window.
func (s *ReportService) GetDomainReportTextSummary(domainID int64, detailed bool) (string, error) {
	return s.GetDomainReportTextSummaryWindow(domainID, detailed, 30)
}

// GetDomainReportTextSummaryWindow returns a plain-text supplier summary scoped to windowDays (30, 60, 90, or 0 for all time).
func (s *ReportService) GetDomainReportTextSummaryWindow(domainID int64, detailed bool, windowDays int) (string, error) {
	if domainID <= 0 {
		return "", errors.New("invalid domain id")
	}
	viewDays, err := normaliseViewWindowDays(windowDays)
	if err != nil {
		return "", err
	}
	dom, err := s.b.st.GetDomain(s.b.ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", errors.New("that domain has been removed")
		}
		return "", err
	}
	winDays := viewDays
	if viewDays == 30 {
		if cfg := s.b.loadStageSettings(s.b.ctx); cfg.ReportWindowDays > 0 {
			winDays = cfg.ReportWindowDays
		}
	}
	data, err := export.BuildSupplierReport(s.b.ctx, s.b.st, s.b.clk, dom, winDays)
	if err != nil {
		return "", err
	}
	return export.FormatSupplierReportText(data, detailed), nil
}
