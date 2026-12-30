// Package ui exposes RecordReport's thin service layer to the Wails v3 frontend.
// All input is re-validated in Go and OS file dialogues are executed natively on the host.
package ui

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/apppaths"
	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/update"
)

// FileFilter describes an OS dialog extension filter.
type FileFilter struct {
	DisplayName string
	Pattern     string
}

// FileDialogOpts configures native OS Open/Save file dialogues via Host.
type FileDialogOpts struct {
	Title       string
	DefaultName string
	Filters     []FileFilter
}

// Host abstracts the desktop shell (Wails v3 dialogues and events) so ui services are fully testable offline.
type Host interface {
	EmitEvent(name string, data any)
	OpenFile(opts FileDialogOpts) (string, error)
	OpenFiles(opts FileDialogOpts) ([]string, error)
	SaveFile(opts FileDialogOpts) (string, error)
}

// WindowCloser is an optional capability implemented by Host implementations that manage a desktop window.
type WindowCloser interface {
	CloseWindow()
}

// URLOpener is an optional capability implemented by Host implementations that can open HTTPS links in the browser.
type URLOpener interface {
	OpenURL(rawURL string) error
}

// TaskbarOverlay is an optional capability implemented by Windows hosts to show a red dot on the taskbar button.
type TaskbarOverlay interface {
	SetTaskbarUpdateDot(show bool)
}

// Backend holds shared dependencies and active-task coordination across the five UI services.
type Backend struct {
	ctx        context.Context
	cancel     context.CancelFunc
	shutdownMu sync.Mutex
	shutDown   bool
	bgWG       sync.WaitGroup
	st         *store.Store
	resolver   dnsx.Resolver
	clk        clock.Clock
	logger     *slog.Logger
	paths      apppaths.Paths

	hostMu sync.RWMutex
	host   Host

	dirtyMu           sync.Mutex
	hasUnsavedChanges bool

	noticesMu   sync.RWMutex
	noticesText string

	checkMu      sync.Mutex
	checkCancel  context.CancelFunc
	latestCheck  CheckSummaryDTO
	hasLastCheck bool

	importWorkerMu        sync.Mutex
	importMu              sync.Mutex
	nextUploadID          int64
	importQueue           []*uploadQueueEntry
	uploadProgress        *ImportProgressEvent
	uploadSummaries       []ImportSummaryDTO
	pendingUnknown        map[string][]report.ParsedReport
	pendingUnknownUploads map[string][]int64

	rdnsMu          sync.Mutex
	rdnsRunning     bool
	rdnsActiveRuns  int
	rdnsBatchCounts map[string]int
	rdnsPendingMap  map[string]bool
	rdnsStatsAccum  sender.RDNSStats
	pendingIPs      []string

	activeDomainMu sync.RWMutex
	activeDomainID int64

	updMu   sync.RWMutex
	updater *update.Manager
}

// NewBackend creates a Backend wired to the SQLite store, DNS resolver, clock, logger, and app paths.
func NewBackend(
	ctx context.Context,
	st *store.Store,
	resolver dnsx.Resolver,
	clk clock.Clock,
	logger *slog.Logger,
	paths apppaths.Paths,
) *Backend {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = clock.RealClock{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	bctx, bcancel := context.WithCancel(ctx)
	return &Backend{
		ctx:                   bctx,
		cancel:                bcancel,
		st:                    st,
		resolver:              resolver,
		clk:                   clk,
		logger:                logger,
		paths:                 paths,
		pendingUnknown:        make(map[string][]report.ParsedReport),
		pendingUnknownUploads: make(map[string][]int64),
		rdnsBatchCounts:       make(map[string]int),
		rdnsPendingMap:        make(map[string]bool),
	}
}

// SetHost attaches the Wails desktop shell host once the app/window is created.
func (b *Backend) SetHost(h Host) {
	b.hostMu.Lock()
	b.host = h
	b.hostMu.Unlock()
	b.syncTaskbarUpdateDot()
}

// ConfigureUpdater initialises the signed self-update manager using compile-time embedded public keys.
func (b *Backend) ConfigureUpdater(embeddedKeys string) error {
	downloadDir := ""
	if b.paths.RootDir != "" {
		downloadDir = b.paths.RootDir + "/update"
	}
	mgr, err := update.NewManager(b.ctx, update.Config{
		Store:        b.st,
		Clock:        b.clk,
		DownloadDir:  downloadDir,
		EmbeddedKeys: embeddedKeys,
		OnStateChange: func(st update.State) {
			b.emit("app:update-state", st)
			if tb, ok := b.getHost().(TaskbarOverlay); ok {
				tb.SetTaskbarUpdateDot(st.HasWaitingUpdate)
			}
		},
	})
	if err != nil {
		return err
	}
	b.SetUpdater(mgr)
	return nil
}

// SetUpdater attaches an update.Manager (used by production startup and offline unit tests).
func (b *Backend) SetUpdater(mgr *update.Manager) {
	b.updMu.Lock()
	b.updater = mgr
	b.updMu.Unlock()
	b.syncTaskbarUpdateDot()
}

func (b *Backend) getUpdater() *update.Manager {
	b.updMu.RLock()
	defer b.updMu.RUnlock()
	return b.updater
}

// SyncTaskbarUpdateDot pushes the current waiting-update red-dot state to the Windows taskbar button.
func (b *Backend) SyncTaskbarUpdateDot() {
	b.syncTaskbarUpdateDot()
}

func (b *Backend) syncTaskbarUpdateDot() {
	mgr := b.getUpdater()
	if mgr == nil {
		return
	}
	if tb, ok := b.getHost().(TaskbarOverlay); ok {
		tb.SetTaskbarUpdateDot(mgr.State().HasWaitingUpdate)
	}
}

// StartUpdateScheduler starts the quiet background daily update check (short startup delay + hourly 24h check).
func (b *Backend) StartUpdateScheduler() {
	mgr := b.getUpdater()
	if mgr == nil {
		return
	}
	if !b.enterBG() {
		return
	}
	go func() {
		defer b.leaveBG()
		initial := time.NewTimer(10 * time.Second)
		defer initial.Stop()
		select {
		case <-b.ctx.Done():
			return
		case <-initial.C:
			mgr.CheckIfDue(b.ctx)
		}
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-b.ctx.Done():
				return
			case <-ticker.C:
				mgr.CheckIfDue(b.ctx)
			}
		}
	}()
}

// IsUpdateInstalling reports whether a verified installer launch has started and new work must be refused.
func (b *Backend) IsUpdateInstalling() bool {
	mgr := b.getUpdater()
	return mgr != nil && mgr.IsInstalling()
}

// BusyReasonForUpdate returns a plain-English reason if closing for an update would lose work, or "" if safe.
func (b *Backend) BusyReasonForUpdate() string {
	if b.HasUnsavedChanges() {
		return "Save or discard your unsaved changes before updating."
	}
	b.checkMu.Lock()
	checkBusy := b.checkCancel != nil
	b.checkMu.Unlock()
	if checkBusy {
		return "Wait for the current DNS check to finish (or cancel it) before updating."
	}
	b.importMu.Lock()
	importBusy := len(b.importQueue) > 0 || b.uploadProgress != nil
	unknownCount := len(b.pendingUnknown)
	b.importMu.Unlock()
	if importBusy {
		return "Wait for the current DMARC report upload to finish (or cancel it) before updating."
	}
	if unknownCount > 0 {
		return "Finish adding or ignoring the unknown domains on the Reports screen before updating."
	}
	return ""
}

func (b *Backend) getHost() Host {
	b.hostMu.RLock()
	defer b.hostMu.RUnlock()
	return b.host
}

func (b *Backend) emit(name string, data any) {
	if h := b.getHost(); h != nil {
		h.EmitEvent(name, data)
	}
}

// SetHasUnsavedChanges records whether the frontend currently has unsaved form or modal changes (N6).
func (b *Backend) SetHasUnsavedChanges(dirty bool) {
	b.dirtyMu.Lock()
	b.hasUnsavedChanges = dirty
	b.dirtyMu.Unlock()
}

// HasUnsavedChanges reports whether any frontend modal or Settings screen has unsaved edits.
func (b *Backend) HasUnsavedChanges() bool {
	b.dirtyMu.Lock()
	defer b.dirtyMu.Unlock()
	return b.hasUnsavedChanges
}

// SetActiveReportDomain remembers which domain the Reports screen is currently viewing (for drag-and-drop).
func (b *Backend) SetActiveReportDomain(domainID int64) {
	b.activeDomainMu.Lock()
	defer b.activeDomainMu.Unlock()
	b.activeDomainID = domainID
}

// ActiveReportDomain returns the currently selected Reports domain ID (or 0 if none).
func (b *Backend) ActiveReportDomain() int64 {
	b.activeDomainMu.RLock()
	defer b.activeDomainMu.RUnlock()
	return b.activeDomainID
}

func (b *Backend) loadStageSettings(ctx context.Context) stage.Settings {
	cfg, err := stage.LoadSettings(ctx, b.st)
	if err != nil {
		return stage.DefaultSettings()
	}
	return cfg
}

func (b *Backend) loadConcurrency(ctx context.Context) int {
	raw, err := b.st.ListSettings(ctx)
	if err != nil {
		return limits.DefaultDNSConcurrency
	}
	if s, ok := raw["dns_concurrency"]; ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n >= limits.MinDNSConcurrency && n <= limits.MaxDNSConcurrency {
			return n
		}
	}
	return limits.DefaultDNSConcurrency
}

func (b *Backend) loadConfirmedDestinations(ctx context.Context) []dmarc.ConfirmedDest {
	list, err := b.st.ListConfirmedDestinations(ctx)
	if err != nil {
		return nil
	}
	out := make([]dmarc.ConfirmedDest, 0, len(list))
	for _, d := range list {
		out = append(out, dmarc.ConfirmedDest{
			SourceOrgDomain:  d.SourceOrgDomain,
			ReceivingAddress: d.ReceivingAddress,
			ReceivingDomain:  d.ReceivingDomain,
			Kind:             d.Kind,
		})
	}
	return out
}

func (b *Backend) buildDomainInput(ctx context.Context, dom store.Domain, cfg stage.Settings, confirmed []dmarc.ConfirmedDest) check.DomainInput {
	sels, _ := b.st.ListSelectors(ctx, dom.ID)
	extra := make([]string, 0, len(sels))
	for _, s := range sels {
		extra = append(extra, s.Selector)
	}
	return check.DomainInput{
		DomainID:              dom.ID,
		FQDN:                  dom.FQDN,
		IsParked:              dom.IsParked,
		M365Override:          dom.M365Override,
		ExtraSelectors:        extra,
		UsualMailboxes:        cfg.UsualMailboxes,
		ConfirmedDestinations: confirmed,
	}
}

func requireHost(h Host) error {
	if h == nil {
		return errors.New("desktop file dialogue is not available")
	}
	return nil
}

func sanitiseSingleLine(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if maxLen > 0 {
		runes := []rune(s)
		if len(runes) > maxLen {
			s = string(runes[:maxLen])
		}
	}
	return s
}

func sanitiseMultiLine(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	clean := strings.TrimSpace(b.String())
	if maxLen > 0 {
		runes := []rune(clean)
		if len(runes) > maxLen {
			clean = strings.TrimSpace(string(runes[:maxLen]))
		}
	}
	return clean
}

func validateReason(reason string, action string) (string, error) {
	clean := sanitiseSingleLine(reason, 500)
	if clean == "" {
		return "", fmt.Errorf("a written reason is required to %s", action)
	}
	return clean, nil
}

type uploadQueueEntry struct {
	id     int64
	cancel context.CancelFunc
}

func recomputeLatestCheckSummaryLocked(s *CheckSummaryDTO) {
	s.Total = len(s.Results)
	s.PassCount = 0
	s.NotesCount = 0
	s.FailCount = 0
	s.ErrorCount = 0
	s.UpdatingCount = 0
	s.CachedWarning = false
	for _, r := range s.Results {
		switch r.OverallStatus {
		case "pass":
			s.PassCount++
		case "pass_with_notes":
			s.NotesCount++
		case "fail":
			s.FailCount++
		case "couldnt_check":
			s.ErrorCount++
		case "still_updating":
			s.UpdatingCount++
		}
		if r.CachedWarning {
			s.CachedWarning = true
		}
	}
}

func (b *Backend) removeDomainFromLatestCheck(domainID int64) {
	b.checkMu.Lock()
	defer b.checkMu.Unlock()
	if !b.hasLastCheck {
		return
	}
	kept := b.latestCheck.Results[:0]
	for _, r := range b.latestCheck.Results {
		if r.DomainID != domainID {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		b.latestCheck = CheckSummaryDTO{}
		b.hasLastCheck = false
		return
	}
	b.latestCheck.Results = kept
	recomputeLatestCheckSummaryLocked(&b.latestCheck)
}

func (b *Backend) pruneDeletedDomainsFromLatestCheck(ctx context.Context) {
	domains, err := b.st.ListDomains(ctx)
	if err != nil {
		return
	}
	alive := make(map[int64]bool, len(domains))
	for _, d := range domains {
		alive[d.ID] = true
	}
	b.checkMu.Lock()
	defer b.checkMu.Unlock()
	if !b.hasLastCheck {
		return
	}
	kept := b.latestCheck.Results[:0]
	for _, r := range b.latestCheck.Results {
		if alive[r.DomainID] {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		b.latestCheck = CheckSummaryDTO{}
		b.hasLastCheck = false
		return
	}
	b.latestCheck.Results = kept
	recomputeLatestCheckSummaryLocked(&b.latestCheck)
}

func (b *Backend) syncDomainInLatestCheck(dto DomainDetailDTO) {
	b.checkMu.Lock()
	defer b.checkMu.Unlock()
	if !b.hasLastCheck {
		return
	}
	updated := false
	for i := range b.latestCheck.Results {
		if b.latestCheck.Results[i].DomainID != dto.ID {
			continue
		}
		b.latestCheck.Results[i] = CheckDomainResultDTO{
			DomainID:      dto.ID,
			FQDN:          dto.FQDN,
			ClientName:    dto.ClientName,
			OverallStatus: dto.OverallStatus,
			SPFStatus:     dto.SPFStatus,
			DKIMStatus:    dto.DKIMStatus,
			DMARCStatus:   dto.DMARCStatus,
			CurrentStage:  dto.CurrentStage,
			StageLabel:    dto.StageLabel,
			DNSRoute:      dto.DNSRoute,
			CachedWarning: dto.CachedWarning,
			ErrorDetail:   dto.ErrorDetail,
			CheckedAt:     dto.LastCheckedAt,
			Findings:      dto.Findings,
		}
		updated = true
	}
	if !updated {
		return
	}
	sort.SliceStable(b.latestCheck.Results, func(i, j int) bool {
		ri, rj := checkStatusRank(b.latestCheck.Results[i].OverallStatus), checkStatusRank(b.latestCheck.Results[j].OverallStatus)
		if ri != rj {
			return ri < rj
		}
		return b.latestCheck.Results[i].FQDN < b.latestCheck.Results[j].FQDN
	})
	recomputeLatestCheckSummaryLocked(&b.latestCheck)
}

func (b *Backend) clearSessionStateAfterRestore() {
	b.checkMu.Lock()
	b.latestCheck = CheckSummaryDTO{}
	b.hasLastCheck = false
	b.checkMu.Unlock()

	b.importMu.Lock()
	b.pendingUnknown = make(map[string][]report.ParsedReport)
	b.pendingUnknownUploads = make(map[string][]int64)
	b.uploadProgress = nil
	b.uploadSummaries = nil
	b.importMu.Unlock()

	b.rdnsMu.Lock()
	b.pendingIPs = nil
	b.rdnsRunning = false
	b.rdnsActiveRuns = 0
	b.rdnsBatchCounts = make(map[string]int)
	b.rdnsPendingMap = make(map[string]bool)
	b.rdnsStatsAccum = sender.RDNSStats{}
	b.rdnsMu.Unlock()

	b.SetActiveReportDomain(0)
}

func (b *Backend) enterBG() bool {
	b.shutdownMu.Lock()
	defer b.shutdownMu.Unlock()
	if b.shutDown {
		return false
	}
	b.bgWG.Add(1)
	return true
}

func (b *Backend) leaveBG() {
	b.bgWG.Done()
}

// Shutdown cancels background work and waits briefly for active goroutines before the store closes (J6).
func (b *Backend) Shutdown(timeout time.Duration) {
	b.shutdownMu.Lock()
	if b.shutDown {
		b.shutdownMu.Unlock()
		return
	}
	b.shutDown = true
	b.shutdownMu.Unlock()

	if b.cancel != nil {
		b.cancel()
	}

	b.checkMu.Lock()
	if b.checkCancel != nil {
		b.checkCancel()
	}
	b.checkMu.Unlock()

	b.importMu.Lock()
	for _, q := range b.importQueue {
		if q.cancel != nil {
			q.cancel()
		}
	}
	b.importMu.Unlock()

	done := make(chan struct{})
	go func() {
		b.bgWG.Wait()
		close(done)
	}()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	select {
	case <-done:
	case <-time.After(timeout):
	}
	CleanupWindowsTaskbarIcon()
}

// SetThirdPartyNotices stores embedded full third-party notice texts for Settings -> Licences.
func (b *Backend) SetThirdPartyNotices(text string) {
	b.noticesMu.Lock()
	defer b.noticesMu.Unlock()
	b.noticesText = text
}

// ThirdPartyNotices returns any embedded third-party notices text.
func (b *Backend) ThirdPartyNotices() string {
	b.noticesMu.RLock()
	defer b.noticesMu.RUnlock()
	return b.noticesText
}
