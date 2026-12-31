package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/appinfo"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/export"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/update"
)

// SettingsService exposes application thresholds, DNS diagnostics, confirmed RUA destinations,
// backup/restore, and CSV export to the Settings screen.
type SettingsService struct {
	b *Backend
}

// NewSettingsService creates a SettingsService backed by b.
func NewSettingsService(b *Backend) *SettingsService {
	return &SettingsService{b: b}
}

// GetSettings returns all configurable settings, active DNS route, confirmed destinations, and app identity.
func (s *SettingsService) GetSettings() (SettingsDTO, error) {
	ctx := s.b.ctx
	cfg := s.b.loadStageSettings(ctx)
	dests, err := s.b.st.ListConfirmedDestinations(ctx)
	if err != nil {
		return SettingsDTO{}, fmt.Errorf("list confirmed destinations: %w", err)
	}
	return SettingsDTO{
		Appearance:            s.loadAppearance(),
		StageDays:             cfg.StageDays,
		ReportDaysNeeded:      cfg.ReportDaysNeeded,
		ReportWindowDays:      cfg.ReportWindowDays,
		PassRatePct:           cfg.PassRatePct,
		LowVolumeMin:          cfg.LowVolumeMin,
		ReviewMonthsChange:    cfg.ReviewMonthsChange,
		ReviewMonthsTarget:    cfg.ReviewMonthsTarget,
		UsualMailboxes:        cfg.UsualMailboxes,
		DNSConcurrency:        s.b.loadConcurrency(ctx),
		ActiveDNSRoute:        string(s.b.resolver.ActiveRoute()),
		ConfirmedDestinations: dests,
		DBPath:                s.b.st.DBPath(),
		AppName:               appinfo.Name,
		AppVersion:            appinfo.Version,
		Publisher:             appinfo.Publisher,
		AppFooter:             appinfo.SettingsFooter(),
	}, nil
}

// SaveSettings validates and persists all editable application settings.
func (s *SettingsService) SaveSettings(req SettingsUpdateDTO) (SettingsDTO, error) {
	if req.StageDays < 1 || req.StageDays > 365 {
		return SettingsDTO{}, errors.New("days at each stage must be between 1 and 365")
	}
	if req.ReportDaysNeeded < 1 || req.ReportDaysNeeded > 30 {
		return SettingsDTO{}, errors.New("days of reports needed must be between 1 and 30")
	}
	if req.PassRatePct < 50 || req.PassRatePct > 100 {
		return SettingsDTO{}, errors.New("pass rate for genuine senders must be between 50% and 100%")
	}
	if req.LowVolumeMin < 0 || req.LowVolumeMin > 1000000 {
		return SettingsDTO{}, errors.New("low-volume threshold must be between 0 and 1,000,000")
	}
	if req.ReviewMonthsChange < 1 || req.ReviewMonthsChange > 12 {
		return SettingsDTO{}, errors.New("review cadence after a change must be between 1 and 12 months")
	}
	if req.ReviewMonthsTarget < 1 || req.ReviewMonthsTarget > 12 {
		return SettingsDTO{}, errors.New("review cadence at target must be between 1 and 12 months")
	}
	if req.DNSConcurrency < limits.MinDNSConcurrency || req.DNSConcurrency > limits.MaxDNSConcurrency {
		return SettingsDTO{}, fmt.Errorf("lookups at once must be between %d and %d", limits.MinDNSConcurrency, limits.MaxDNSConcurrency)
	}

	var cleanMailboxes []string
	seen := make(map[string]struct{})
	for _, raw := range req.UsualMailboxes {
		for _, part := range strings.Split(raw, ",") {
			mb := strings.ToLower(strings.TrimSpace(part))
			if mb == "" {
				continue
			}
			if _, dup := seen[mb]; !dup {
				seen[mb] = struct{}{}
				cleanMailboxes = append(cleanMailboxes, mb)
			}
		}
	}
	if len(cleanMailboxes) == 0 {
		return SettingsDTO{}, errors.New("enter at least one usual report mailbox")
	}

	ctx := s.b.ctx
	pairs := map[string]string{
		"stage_days":           fmt.Sprintf("%d", req.StageDays),
		"report_days_needed":   fmt.Sprintf("%d", req.ReportDaysNeeded),
		"pass_rate_pct":        fmt.Sprintf("%.2f", req.PassRatePct),
		"low_volume_min":       fmt.Sprintf("%d", req.LowVolumeMin),
		"review_months_change": fmt.Sprintf("%d", req.ReviewMonthsChange),
		"review_months_target": fmt.Sprintf("%d", req.ReviewMonthsTarget),
		"dns_concurrency":      fmt.Sprintf("%d", req.DNSConcurrency),
		"usual_mailboxes":      strings.Join(cleanMailboxes, ","),
	}
	for k, v := range pairs {
		if err := s.b.st.SetSetting(ctx, k, v); err != nil {
			return SettingsDTO{}, fmt.Errorf("save setting %s: %w", k, err)
		}
	}
	return s.GetSettings()
}

func normalizeAppearance(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "light":
		return "light", true
	case "dark":
		return "dark", true
	case "system", "":
		return "system", true
	default:
		return "", false
	}
}

func (s *SettingsService) loadAppearance() string {
	val, ok, err := s.b.st.GetSetting(s.b.ctx, "appearance")
	if err != nil || !ok {
		return "system"
	}
	if mode, valid := normalizeAppearance(val); valid {
		return mode
	}
	return "system"
}

// SetAppearance persists "light", "dark", or "system" immediately without overwriting other draft settings (N8).
func (s *SettingsService) SetAppearance(mode string) (SettingsDTO, error) {
	clean, ok := normalizeAppearance(mode)
	if !ok {
		return SettingsDTO{}, errors.New("appearance must be light, dark, or system")
	}
	if err := s.b.st.SetSetting(s.b.ctx, "appearance", clean); err != nil {
		return SettingsDTO{}, fmt.Errorf("save appearance: %w", err)
	}
	return s.GetSettings()
}

// RestoreDefaultSettings resets all configurable thresholds and usual mailboxes to defaults.
func (s *SettingsService) RestoreDefaultSettings() (SettingsDTO, error) {
	def := stage.DefaultSettings()
	return s.SaveSettings(SettingsUpdateDTO{
		StageDays:          def.StageDays,
		ReportDaysNeeded:   def.ReportDaysNeeded,
		PassRatePct:        def.PassRatePct,
		LowVolumeMin:       def.LowVolumeMin,
		ReviewMonthsChange: def.ReviewMonthsChange,
		ReviewMonthsTarget: def.ReviewMonthsTarget,
		UsualMailboxes:     def.UsualMailboxes,
		DNSConcurrency:     limits.DefaultDNSConcurrency,
	})
}

// TestDNSRoute probes direct port 53 vs DNS-over-HTTPS and returns which route is working now.
func (s *SettingsService) TestDNSRoute() (DNSRouteTestDTO, error) {
	route, err := s.b.resolver.TestRoute(s.b.ctx)
	out := DNSRouteTestDTO{
		OK:            err == nil,
		Route:         string(route),
		RouteLabel:    routeLabel(route),
		CachedWarning: route != dnsx.RouteDirect,
	}
	if err != nil {
		out.Detail = err.Error()
	} else if route == dnsx.RouteDirect {
		out.Detail = "Direct port-53 queries to authoritative nameservers are working."
	} else {
		out.Detail = "Port 53 appears blocked on this network; using " + out.RouteLabel + " (answers may be cached)."
	}
	return out, nil
}

func routeLabel(r dnsx.Route) string {
	switch r {
	case dnsx.RouteDirect:
		return "Direct authoritative DNS (port 53)"
	case dnsx.RouteDoHCloudflare:
		return "Cloudflare DNS-over-HTTPS (cached)"
	case dnsx.RouteDoHGoogle:
		return "Google DNS-over-HTTPS (cached)"
	default:
		return string(r)
	}
}

// RemoveConfirmedDestination deletes a confirmed shared-client or accepted third-party RUA destination.
func (s *SettingsService) RemoveConfirmedDestination(id int64) (SettingsDTO, error) {
	if id <= 0 {
		return SettingsDTO{}, errors.New("invalid destination id")
	}
	if err := s.b.st.DeleteConfirmedDestination(s.b.ctx, id); err != nil {
		return SettingsDTO{}, err
	}
	return s.GetSettings()
}

// RestoreConfirmedDestination re-inserts a previously removed confirmed RUA destination (N9 Undo).
func (s *SettingsService) RestoreConfirmedDestination(dest store.ConfirmedDestination) (SettingsDTO, error) {
	src := strings.ToLower(strings.TrimSpace(dest.SourceOrgDomain))
	addr := strings.ToLower(strings.TrimSpace(dest.ReceivingAddress))
	recDom := strings.ToLower(strings.TrimSpace(dest.ReceivingDomain))
	if src == "" || addr == "" || recDom == "" {
		return SettingsDTO{}, errors.New("destination details are required to restore")
	}
	if dest.Kind != "shared_client" && dest.Kind != "accepted_other" {
		return SettingsDTO{}, errors.New("invalid destination kind")
	}
	if _, err := s.b.st.SaveConfirmedDestination(s.b.ctx, store.ConfirmedDestination{
		SourceOrgDomain:  src,
		ReceivingAddress: addr,
		ReceivingDomain:  recDom,
		Kind:             dest.Kind,
		ConfirmedAt:      dest.ConfirmedAt,
	}); err != nil {
		return SettingsDTO{}, err
	}
	return s.GetSettings()
}

// BackupDatabase opens an OS Save dialog and writes a consistent VACUUM INTO backup file.
func (s *SettingsService) BackupDatabase() (string, error) {
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	defaultName := fmt.Sprintf("recordreport-backup-%s.db", s.b.clk.NowLocal().Format("2006-01-02"))
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Back up RecordReport database",
		DefaultName: defaultName,
		Filters: []FileFilter{
			{DisplayName: "RecordReport backup (*.db)", Pattern: "*.db"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := s.b.st.Backup(s.b.ctx, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// RestoreDatabase opens an OS Open dialog, validates the backup file, and swaps it atomically (C9).
func (s *SettingsService) RestoreDatabase() (bool, error) {
	if s.b.IsUpdateInstalling() {
		return false, errors.New("an update is starting; wait for RecordReport to restart")
	}
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return false, err
	}
	src, err := h.OpenFile(FileDialogOpts{
		Title: "Restore RecordReport database backup",
		Filters: []FileFilter{
			{DisplayName: "RecordReport backup (*.db)", Pattern: "*.db"},
		},
	})
	if err != nil || strings.TrimSpace(src) == "" {
		return false, err
	}
	if _, err := store.ValidateBackupFile(s.b.ctx, src); err != nil {
		return false, err
	}
	if err := s.b.st.Restore(s.b.ctx, src); err != nil {
		return false, err
	}
	s.b.clearSessionStateAfterRestore()
	return true, nil
}

// ExportCSV opens an OS Save dialog and writes a formula-safe UTF-8 CSV summary of all domains.
func (s *SettingsService) ExportCSV() (string, error) {
	h := s.b.getHost()
	if err := requireHost(h); err != nil {
		return "", err
	}
	defaultName := fmt.Sprintf("recordreport-export-%s.csv", s.b.clk.NowLocal().Format("2006-01-02"))
	dest, err := h.SaveFile(FileDialogOpts{
		Title:       "Export domains to CSV",
		DefaultName: defaultName,
		Filters: []FileFilter{
			{DisplayName: "CSV file (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || strings.TrimSpace(dest) == "" {
		return "", err
	}
	if err := export.ExportDomainsCSVToFile(s.b.ctx, s.b.st, s.b.clk, dest); err != nil {
		return "", err
	}
	return dest, nil
}

func validatePruneKeepDays(keepDays int) error {
	if keepDays < limits.MinReportRetentionDays || keepDays > limits.MaxReportRetentionDays {
		return fmt.Errorf("keep days must be between %d and %d", limits.MinReportRetentionDays, limits.MaxReportRetentionDays)
	}
	return nil
}

func (s *SettingsService) pruneCutoff(keepDays int) (time.Time, int64) {
	nowUTC := s.b.clk.NowUTC()
	todayUTC := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	cutoff := todayUTC.AddDate(0, 0, -keepDays)
	return cutoff, cutoff.Unix()
}

// PreviewPruneOldReports counts raw reports and rows older than keepDays without modifying the database.
func (s *SettingsService) PreviewPruneOldReports(keepDays int) (PruneReportsPreviewDTO, error) {
	if err := validatePruneKeepDays(keepDays); err != nil {
		return PruneReportsPreviewDTO{}, err
	}
	cutoff, cutoffUnix := s.pruneCutoff(keepDays)
	stats, err := s.b.st.CountPrunableReports(s.b.ctx, cutoffUnix)
	if err != nil {
		return PruneReportsPreviewDTO{}, fmt.Errorf("count old reports: %w", err)
	}
	return PruneReportsPreviewDTO{
		KeepDays:         keepDays,
		CutoffDate:       cutoff.Format("2 Jan 2006"),
		ReportsToDelete:  stats.ReportsCount,
		RowsToDelete:     stats.RowsCount,
		RemainingReports: stats.RemainingReports,
	}, nil
}

// PruneOldReports creates an automatic pre-prune safety backup and deletes raw reports/rows older than keepDays,
// while preserving stage history, sender names/decisions, reviews, and confirmed report destinations.
func (s *SettingsService) PruneOldReports(keepDays int) (PruneReportsResultDTO, error) {
	if err := validatePruneKeepDays(keepDays); err != nil {
		return PruneReportsResultDTO{}, err
	}
	cutoff, cutoffUnix := s.pruneCutoff(keepDays)
	preview, err := s.b.st.CountPrunableReports(s.b.ctx, cutoffUnix)
	if err != nil {
		return PruneReportsResultDTO{}, fmt.Errorf("count old reports: %w", err)
	}
	if preview.ReportsCount == 0 {
		return PruneReportsResultDTO{
			KeepDays:         keepDays,
			CutoffDate:       cutoff.Format("2 Jan 2006"),
			RemainingReports: preview.RemainingReports,
		}, nil
	}

	backupDir := filepath.Join(filepath.Dir(s.b.st.DBPath()), "backups")
	backupPath := filepath.Join(backupDir, fmt.Sprintf("pre-prune-%s.db", s.b.clk.NowUTC().Format("20060102-150405")))
	if err := s.b.st.Backup(s.b.ctx, backupPath); err != nil {
		return PruneReportsResultDTO{}, fmt.Errorf("create safety backup before pruning: %w", err)
	}

	stats, err := s.b.st.PruneReportsBefore(s.b.ctx, cutoffUnix)
	if err != nil {
		return PruneReportsResultDTO{}, fmt.Errorf("prune old reports: %w", err)
	}
	return PruneReportsResultDTO{
		KeepDays:         keepDays,
		CutoffDate:       cutoff.Format("2 Jan 2006"),
		DeletedReports:   stats.ReportsCount,
		DeletedRows:      stats.RowsCount,
		RemainingReports: stats.RemainingReports,
		BackupPath:       backupPath,
	}, nil
}

// GetThirdPartyNotices returns the full licence texts, copyrights, and notices for RecordReport (J8).
func (s *SettingsService) GetThirdPartyNotices() (string, error) {
	if exe, err := os.Executable(); err == nil {
		// #nosec G304 -- fixed sibling notices filename next to RecordReport executable.
		if raw, rerr := os.ReadFile(filepath.Join(filepath.Dir(exe), "THIRD_PARTY_NOTICES.md")); rerr == nil && len(raw) > 0 {
			return string(raw), nil
		}
	}
	if txt := s.b.ThirdPartyNotices(); txt != "" {
		return txt, nil
	}
	for _, rel := range []string{"THIRD_PARTY_NOTICES.md", "../../THIRD_PARTY_NOTICES.md"} {
		// #nosec G304 -- repository notices fallback during local development/tests.
		if raw, err := os.ReadFile(rel); err == nil && len(raw) > 0 {
			return string(raw), nil
		}
	}
	return "", errors.New("third-party licence notices are unavailable")
}

// SetHasUnsavedChanges updates whether the frontend currently has unsaved edits for the window close guard.
func (s *SettingsService) SetHasUnsavedChanges(dirty bool) {
	s.b.SetHasUnsavedChanges(dirty)
}

// ConfirmCloseApp clears unsaved state after user confirmation and closes the main window.
func (s *SettingsService) ConfirmCloseApp() {
	s.b.SetHasUnsavedChanges(false)
	if wc, ok := s.b.getHost().(WindowCloser); ok {
		wc.CloseWindow()
	}
}

// GetUpdateState returns the current signed update status, version, last check info, and waiting update details.
func (s *SettingsService) GetUpdateState() update.State {
	mgr := s.b.getUpdater()
	if mgr == nil {
		return update.State{
			CurrentVersion: appinfo.Version,
			CheckDaily:     true,
			Status:         "idle",
			ReleasePageURL: update.PublicRepoURL + "/releases",
		}
	}
	return mgr.State()
}

// SetCheckUpdatesDaily enables or disables the daily background update check.
func (s *SettingsService) SetCheckUpdatesDaily(enabled bool) (update.State, error) {
	mgr := s.b.getUpdater()
	if mgr == nil {
		return s.GetUpdateState(), errors.New("update checks are unavailable")
	}
	return mgr.SetCheckDaily(s.b.ctx, enabled)
}

// CheckForUpdatesNow manually checks GitHub Releases for a signed update and reports plain-English errors.
func (s *SettingsService) CheckForUpdatesNow() (update.State, error) {
	mgr := s.b.getUpdater()
	if mgr == nil {
		return s.GetUpdateState(), errors.New("update checks are unavailable")
	}
	return mgr.CheckNow(s.b.ctx, true)
}

// DismissUpdateBanner hides the top update banner for this session while keeping the taskbar dot and Settings access.
func (s *SettingsService) DismissUpdateBanner() update.State {
	mgr := s.b.getUpdater()
	if mgr == nil {
		return s.GetUpdateState()
	}
	return mgr.DismissBanner()
}

// DownloadUpdate begins downloading and SHA-256 verifying the signed Windows installer in the background.
func (s *SettingsService) DownloadUpdate() (update.State, error) {
	mgr := s.b.getUpdater()
	if mgr == nil {
		return s.GetUpdateState(), errors.New("update checks are unavailable")
	}
	st := mgr.State()
	if !st.CanSelfUpdate {
		return st, errors.New("this copy can't update itself; get the new version from the download page")
	}
	if !st.HasWaitingUpdate {
		return st, errors.New("there is no newer version to download")
	}
	if st.Status == "downloading" || st.Status == "ready" || st.Status == "installing" {
		return st, nil
	}
	if !s.b.enterBG() {
		return st, errors.New("application is shutting down")
	}
	go func() {
		defer s.b.leaveBG()
		_, _ = mgr.StartDownload(s.b.ctx)
	}()
	st.Status = "downloading"
	st.DownloadPercent = 0
	st.Error = ""
	st.BannerDismissed = false
	return st, nil
}

// InstallUpdate refuses if any work is busy/unsaved, re-verifies SHA-256, starts the silent installer, and closes the app.
func (s *SettingsService) InstallUpdate() error {
	mgr := s.b.getUpdater()
	if mgr == nil {
		return errors.New("update checks are unavailable")
	}
	return mgr.LaunchInstall(s.b.BusyReasonForUpdate, func() {
		s.b.SetHasUnsavedChanges(false)
		if wc, ok := s.b.getHost().(WindowCloser); ok {
			wc.CloseWindow()
		}
	})
}

// OpenUpdateReleasePage opens the validated GitHub release page ("What's new" / download page) in the default browser.
func (s *SettingsService) OpenUpdateReleasePage() error {
	mgr := s.b.getUpdater()
	target := update.PublicRepoURL + "/releases"
	if mgr != nil {
		target = mgr.ReleasePageURL()
	}
	if !strings.HasPrefix(target, "https://") && !strings.HasPrefix(target, "http://127.0.0.1") && !strings.HasPrefix(target, "http://localhost") {
		return errors.New("invalid release page URL")
	}
	opener, ok := s.b.getHost().(URLOpener)
	if !ok || opener == nil {
		return errors.New("browser launcher is unavailable")
	}
	return opener.OpenURL(target)
}
