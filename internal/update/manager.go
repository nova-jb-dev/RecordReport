package update

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/appinfo"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

const (
	settingCheckDaily     = "update_check_daily"
	settingCheckedAt      = "update_checked_at"
	settingCachedManifest = "update_cached_manifest"
)

// State represents the UI-facing snapshot of the signed update lifecycle.
type State struct {
	CurrentVersion   string `json:"currentVersion"`
	AvailableVersion string `json:"availableVersion,omitempty"`
	ReleasePageURL   string `json:"releasePageUrl,omitempty"`
	CanSelfUpdate    bool   `json:"canSelfUpdate"`
	CheckDaily       bool   `json:"checkDaily"`
	Status           string `json:"status"` // "idle", "checking", "available", "downloading", "ready", "installing"
	DownloadPercent  int    `json:"downloadPercent"`
	BannerDismissed  bool   `json:"bannerDismissed"`
	HasWaitingUpdate bool   `json:"hasWaitingUpdate"`
	LastCheckedAt    string `json:"lastCheckedAt,omitempty"`
	LastResult       string `json:"lastResult,omitempty"`
	Error            string `json:"error,omitempty"`
}

// Config configures a Manager (all fields default safely for production).
type Config struct {
	Store           *store.Store
	Clock           clock.Clock
	DownloadDir     string
	EmbeddedKeys    string
	CurrentVersion  string
	RepoURL         string
	AllowHTTP       bool
	HTTPClient      *http.Client
	IsInstalled     func() bool
	InstallDir      func() (string, error)
	LaunchInstaller func(installerPath, installDir string) error
	OnStateChange   func(State)
}

// Manager coordinates daily signed update checks, caching, verification, download, and launch.
type Manager struct {
	st              *store.Store
	clk             clock.Clock
	downloadDir     string
	keys            []*ecdsa.PublicKey
	currentVersion  string
	repoURL         string
	allowHTTP       bool
	httpClient      *http.Client
	isInstalled     func() bool
	installDir      func() (string, error)
	launchInstaller func(installerPath, installDir string) error
	onStateChange   func(State)

	mu              sync.Mutex
	checkDaily      bool
	checkedAt       time.Time
	lastResult      string
	lastError       string
	status          string // "idle", "checking", "available", "downloading", "ready", "installing"
	downloadPercent int
	bannerDismissed bool
	available       *ReleaseManifest
	readyManifest   *ReleaseManifest
	readyPath       string
	installing      bool
}

// NewManager constructs a signed update Manager, clears stale downloads, and re-verifies any cached manifest.
func NewManager(ctx context.Context, cfg Config) (*Manager, error) {
	if cfg.Clock == nil {
		cfg.Clock = clock.RealClock{}
	}
	keysText := cfg.EmbeddedKeys
	if override := configuredKeysOverride(); override != "" {
		keysText = override
	}
	keys, err := ParsePublicKeys(keysText)
	if err != nil {
		return nil, err
	}
	curVer := strings.TrimSpace(cfg.CurrentVersion)
	if curVer == "" {
		curVer = appinfo.Version
	}
	if override := configuredVersionOverride(); override != "" {
		curVer = override
	}
	repoURL := strings.TrimRight(strings.TrimSpace(cfg.RepoURL), "/")
	if repoURL == "" {
		repoURL = strings.TrimRight(configuredRepoURL(), "/")
	}
	allowHTTP := cfg.AllowHTTP || allowInsecureHTTPBuild()
	if !allowHTTP && !strings.HasPrefix(strings.ToLower(repoURL), "https://") {
		return nil, errors.New("update repository URL must use HTTPS")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: limits.UpdateDownloadTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if !allowHTTP && !strings.EqualFold(req.URL.Scheme, "https") {
					return errors.New("update redirect must use HTTPS")
				}
				if allowHTTP && !strings.EqualFold(req.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "http") {
					return errors.New("invalid update redirect scheme")
				}
				req.Header.Set("User-Agent", UserAgent)
				return nil
			},
		}
	}
	isInst := cfg.IsInstalled
	if isInst == nil {
		isInst = defaultIsInstalledCopy
	}
	instDir := cfg.InstallDir
	if instDir == nil {
		instDir = defaultInstallDir
	}
	launcher := cfg.LaunchInstaller
	if launcher == nil {
		launcher = defaultLaunchInstaller
	}

	m := &Manager{
		st:              cfg.Store,
		clk:             cfg.Clock,
		downloadDir:     cfg.DownloadDir,
		keys:            keys,
		currentVersion:  curVer,
		repoURL:         repoURL,
		allowHTTP:       allowHTTP,
		httpClient:      httpClient,
		isInstalled:     isInst,
		installDir:      instDir,
		launchInstaller: launcher,
		onStateChange:   cfg.OnStateChange,
		checkDaily:      true,
		status:          "idle",
	}

	// Clear any leftover downloads from previous sessions on startup.
	m.CleanOldDownloads()
	// Load settings and re-verify cached signed manifest on startup without touching the network.
	m.loadPersistedState(ctx)
	return m, nil
}

func (m *Manager) loadPersistedState(ctx context.Context) {
	if m.st == nil {
		return
	}
	if v, ok, err := m.st.GetSetting(ctx, settingCheckDaily); err == nil && ok {
		m.checkDaily = !strings.EqualFold(strings.TrimSpace(v), "false")
	}
	if v, ok, err := m.st.GetSetting(ctx, settingCheckedAt); err == nil && ok && v != "" {
		if t, perr := time.Parse(time.RFC3339, v); perr == nil {
			m.checkedAt = t.UTC()
		}
	}
	if raw, ok, err := m.st.GetSetting(ctx, settingCachedManifest); err == nil && ok && strings.TrimSpace(raw) != "" {
		// Always re-verify the signature on every startup before trusting the cached manifest.
		if man, verr := VerifyReleaseManifest([]byte(raw), m.keys, ProductName); verr == nil {
			if IsNewerVersion(man.Version, m.currentVersion) {
				m.available = &man
				m.status = "available"
				m.lastResult = fmt.Sprintf("Version %s is available.", man.Version)
			} else {
				// Running version has caught up; clear stale cached manifest.
				_ = m.st.SetSetting(ctx, settingCachedManifest, "")
				m.lastResult = "You're up to date."
			}
		} else {
			_ = m.st.SetSetting(ctx, settingCachedManifest, "")
		}
	}
}

// CleanOldDownloads removes any previously downloaded installer files.
func (m *Manager) CleanOldDownloads() {
	if strings.TrimSpace(m.downloadDir) == "" {
		return
	}
	_ = os.RemoveAll(m.downloadDir)
}

// State returns the current UI-facing update state snapshot.
func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stateLocked()
}

func (m *Manager) stateLocked() State {
	st := State{
		CurrentVersion:  m.currentVersion,
		CanSelfUpdate:   m.isInstalled(),
		CheckDaily:      m.checkDaily,
		Status:          m.status,
		DownloadPercent: m.downloadPercent,
		BannerDismissed: m.bannerDismissed,
		LastResult:      m.lastResult,
		Error:           m.lastError,
	}
	if !m.checkedAt.IsZero() {
		st.LastCheckedAt = m.checkedAt.In(m.clk.NowLocal().Location()).Format(time.RFC3339)
	}
	if m.available != nil && IsNewerVersion(m.available.Version, m.currentVersion) {
		st.AvailableVersion = m.available.Version
		st.ReleasePageURL = m.releaseTagURL(m.available.Version)
		st.HasWaitingUpdate = true
	} else {
		st.ReleasePageURL = m.repoURL + "/releases"
	}
	return st
}

func (m *Manager) notify(st State) {
	if m.onStateChange != nil {
		m.onStateChange(st)
	}
}

func (m *Manager) releaseTagURL(version string) string {
	return fmt.Sprintf("%s/releases/tag/v%s", m.repoURL, version)
}

// IsInstalling reports whether an installer launch has started and new app work must be blocked.
func (m *Manager) IsInstalling() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.installing
}

// SetCheckDaily updates whether background daily checks are enabled.
func (m *Manager) SetCheckDaily(ctx context.Context, enabled bool) (State, error) {
	if m.st != nil {
		val := "true"
		if !enabled {
			val = "false"
		}
		if err := m.st.SetSetting(ctx, settingCheckDaily, val); err != nil {
			return m.State(), err
		}
	}
	m.mu.Lock()
	m.checkDaily = enabled
	st := m.stateLocked()
	m.mu.Unlock()
	m.notify(st)
	return st, nil
}

// DismissBanner puts off the top banner for the current session without clearing the waiting update
// (so the taskbar red dot remains visible and the user can return to it in Settings).
func (m *Manager) DismissBanner() State {
	m.mu.Lock()
	m.bannerDismissed = true
	st := m.stateLocked()
	m.mu.Unlock()
	m.notify(st)
	return st
}

// CheckIfDue runs a quiet background check only when daily checks are enabled and at least 24 hours
// have elapsed since the last check.
func (m *Manager) CheckIfDue(ctx context.Context) {
	m.mu.Lock()
	enabled := m.checkDaily
	last := m.checkedAt
	busy := m.status == "checking" || m.status == "downloading" || m.status == "ready" || m.installing
	m.mu.Unlock()
	if !enabled || busy {
		return
	}
	if !last.IsZero() && m.clk.NowUTC().Sub(last) < limits.UpdateCheckInterval {
		return
	}
	_, _ = m.CheckNow(ctx, false)
}

// CheckNow fetches release-signed.json from GitHub, verifies its ECDSA signature before parsing,
// and updates state. Background checks (manual=false) fail silently; manual checks report plain-English reasons.
func (m *Manager) CheckNow(ctx context.Context, manual bool) (State, error) {
	m.mu.Lock()
	if m.status == "downloading" || m.status == "installing" {
		st := m.stateLocked()
		m.mu.Unlock()
		return st, nil
	}
	prevStatus := m.status
	m.status = "checking"
	if manual {
		m.lastError = ""
	}
	checkingState := m.stateLocked()
	m.mu.Unlock()
	m.notify(checkingState)

	manifestURL := fmt.Sprintf("%s/releases/latest/download/%s", m.repoURL, ReleaseManifestFilename)
	rawBytes, fetchErr := m.fetchManifestBytes(ctx, manifestURL)
	nowUTC := m.clk.NowUTC()

	if fetchErr != nil {
		m.mu.Lock()
		if m.readyManifest != nil {
			m.status = "ready"
		} else if m.available != nil {
			m.status = "available"
		} else {
			m.status = prevStatus
			if m.status == "checking" {
				m.status = "idle"
			}
		}
		if manual {
			m.checkedAt = nowUTC
			m.lastError = fetchErr.Error()
			m.lastResult = fetchErr.Error()
		}
		st := m.stateLocked()
		m.mu.Unlock()
		if manual && m.st != nil {
			_ = m.st.SetSetting(ctx, settingCheckedAt, nowUTC.Format(time.RFC3339))
		}
		m.notify(st)
		if manual {
			return st, fetchErr
		}
		return st, nil
	}

	manifest, verifyErr := VerifyReleaseManifest(rawBytes, m.keys, ProductName)
	if verifyErr != nil {
		msg := "The update details aren't signed by RecordReport, so they were ignored."
		if errors.Is(verifyErr, ErrManifestTooLarge) {
			msg = "The update details file was too large, so it was ignored."
		}
		m.mu.Lock()
		m.checkedAt = nowUTC
		if m.readyManifest != nil {
			m.status = "ready"
		} else if m.available != nil {
			m.status = "available"
		} else {
			m.status = "idle"
		}
		if manual {
			m.lastError = msg
			m.lastResult = msg
		}
		st := m.stateLocked()
		m.mu.Unlock()
		if m.st != nil {
			_ = m.st.SetSetting(ctx, settingCheckedAt, nowUTC.Format(time.RFC3339))
		}
		m.notify(st)
		if manual {
			return st, errors.New(msg)
		}
		return st, nil
	}

	// Signature verified and payload valid!
	if m.st != nil {
		_ = m.st.SetSetting(ctx, settingCheckedAt, nowUTC.Format(time.RFC3339))
	}

	m.mu.Lock()
	m.checkedAt = nowUTC
	m.lastError = ""
	if IsNewerVersion(manifest.Version, m.currentVersion) {
		prevVer := ""
		if m.available != nil {
			prevVer = m.available.Version
		}
		manCopy := manifest
		m.available = &manCopy
		if prevVer != manifest.Version {
			// A newer version arrived or first seen -> un-dismiss banner and clear any stale ready download.
			m.bannerDismissed = false
			if m.readyManifest != nil && m.readyManifest.Version != manifest.Version {
				m.readyManifest = nil
				m.readyPath = ""
				m.CleanOldDownloads()
			}
		}
		if m.readyManifest != nil && m.readyManifest.Version == manifest.Version {
			m.status = "ready"
		} else {
			m.status = "available"
		}
		m.lastResult = fmt.Sprintf("Version %s is available.", manifest.Version)
		if m.st != nil {
			_ = m.st.SetSetting(ctx, settingCachedManifest, string(rawBytes))
		}
	} else {
		m.available = nil
		m.readyManifest = nil
		m.readyPath = ""
		m.bannerDismissed = false
		m.status = "idle"
		m.lastResult = "You're up to date."
		if m.st != nil {
			_ = m.st.SetSetting(ctx, settingCachedManifest, "")
		}
	}
	st := m.stateLocked()
	m.mu.Unlock()
	m.notify(st)
	return st, nil
}

func (m *Manager) fetchManifestBytes(ctx context.Context, targetURL string) ([]byte, error) {
	if err := m.validateScheme(targetURL); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, limits.UpdateCheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, errors.New("couldn't reach GitHub; check your internet connection")
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, errors.New("couldn't reach GitHub; check your internet connection")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("no release has been published yet")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered with error %d; try again later", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limits.MaxUpdateManifestBytes+1))
	if err != nil {
		return nil, errors.New("couldn't read update details from GitHub")
	}
	if len(raw) > limits.MaxUpdateManifestBytes {
		return nil, ErrManifestTooLarge
	}
	return raw, nil
}

// StartDownload downloads the signed Windows installer into the user-private update folder,
// reports progress, verifies SHA-256, and moves state to "ready" (Click 1 of 2).
func (m *Manager) StartDownload(ctx context.Context) (State, error) {
	m.mu.Lock()
	if !m.isInstalled() {
		st := m.stateLocked()
		m.mu.Unlock()
		return st, errors.New("this copy can't update itself; get the new version from the download page")
	}
	if m.available == nil || !IsNewerVersion(m.available.Version, m.currentVersion) {
		st := m.stateLocked()
		m.mu.Unlock()
		return st, errors.New("there is no newer version to download")
	}
	if m.status == "downloading" || m.status == "installing" {
		st := m.stateLocked()
		m.mu.Unlock()
		return st, nil
	}
	manifest := *m.available
	m.status = "downloading"
	m.downloadPercent = 0
	m.lastError = ""
	m.bannerDismissed = false
	m.readyManifest = nil
	m.readyPath = ""
	startState := m.stateLocked()
	m.mu.Unlock()
	m.notify(startState)

	if err := m.downloadAndVerify(ctx, manifest); err != nil {
		m.CleanOldDownloads()
		m.mu.Lock()
		m.status = "available"
		m.downloadPercent = 0
		m.readyManifest = nil
		m.readyPath = ""
		m.lastError = err.Error()
		st := m.stateLocked()
		m.mu.Unlock()
		m.notify(st)
		return st, err
	}

	destPath := filepath.Join(m.downloadDir, manifest.Windows.Name)
	m.mu.Lock()
	manCopy := manifest
	m.readyManifest = &manCopy
	m.readyPath = destPath
	m.status = "ready"
	m.downloadPercent = 100
	m.lastError = ""
	st := m.stateLocked()
	m.mu.Unlock()
	m.notify(st)
	return st, nil
}

func (m *Manager) downloadAndVerify(ctx context.Context, manifest ReleaseManifest) error {
	if !isSafePlainFilename(manifest.Windows.Name) {
		return errors.New("the update couldn't be verified, so it was not downloaded")
	}
	downloadURL := fmt.Sprintf("%s/releases/download/v%s/%s", m.repoURL, manifest.Version, manifest.Windows.Name)
	if err := m.validateScheme(downloadURL); err != nil {
		return err
	}

	m.CleanOldDownloads()
	if err := os.MkdirAll(m.downloadDir, 0o700); err != nil {
		return fmt.Errorf("create update folder: %w", err)
	}

	dlCtx, cancel := context.WithTimeout(ctx, limits.UpdateDownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return errors.New("couldn't start the update download")
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return errors.New("the download failed; check your internet connection and try again")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("couldn't download the update (HTTP %d)", resp.StatusCode)
	}
	if resp.ContentLength > limits.MaxUpdateInstallerBytes {
		return errors.New("the update file is larger than expected, so it was refused")
	}

	destPath := filepath.Join(m.downloadDir, manifest.Windows.Name)
	// #nosec G304 -- destPath is inside user-private downloadDir with validated plain filename.
	outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create update file: %w", err)
	}

	buf := make([]byte, 64*1024)
	var written int64
	lastPct := -1
	limited := io.LimitReader(resp.Body, limits.MaxUpdateInstallerBytes+1)
	for {
		n, rerr := limited.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > limits.MaxUpdateInstallerBytes {
				_ = outFile.Close()
				return errors.New("the update file is larger than expected, so it was deleted")
			}
			if _, werr := outFile.Write(buf[:n]); werr != nil {
				_ = outFile.Close()
				return fmt.Errorf("write update file: %w", werr)
			}
			if resp.ContentLength > 0 {
				pct := int(written * 100 / resp.ContentLength)
				if pct > 99 {
					pct = 99
				}
				if pct != lastPct {
					lastPct = pct
					m.mu.Lock()
					m.downloadPercent = pct
					st := m.stateLocked()
					m.mu.Unlock()
					m.notify(st)
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = outFile.Close()
			return errors.New("the download stopped before it finished; try again")
		}
	}
	if err := outFile.Close(); err != nil {
		return fmt.Errorf("close update file: %w", err)
	}
	if resp.ContentLength > 0 && written != resp.ContentLength {
		return errors.New("the download stopped before it finished; try again")
	}

	// First SHA-256 check right after download finishes.
	gotHash, err := FileSHA256(destPath)
	if err != nil || !strings.EqualFold(gotHash, manifest.Windows.SHA256) {
		return errors.New("the update couldn't be verified, so the download was deleted")
	}
	return nil
}

// LaunchInstall checks the busy/unsaved guard, locks out new work, re-verifies SHA-256 immediately
// before launching the installer, starts the NSIS silent update, and invokes onBeforeExit (Click 2 of 2).
func (m *Manager) LaunchInstall(busyReason func() string, onBeforeExit func()) error {
	m.mu.Lock()
	if !m.isInstalled() {
		m.mu.Unlock()
		return errors.New("this copy can't update itself; get the new version from the download page")
	}
	if m.status != "ready" || m.readyManifest == nil || m.readyPath == "" {
		m.mu.Unlock()
		return errors.New("no verified update is downloaded yet")
	}
	if m.installing {
		m.mu.Unlock()
		return nil
	}
	if busyReason != nil {
		if reason := strings.TrimSpace(busyReason()); reason != "" {
			m.lastError = reason
			st := m.stateLocked()
			m.mu.Unlock()
			m.notify(st)
			return errors.New(reason)
		}
	}
	manifest := *m.readyManifest
	installerPath := m.readyPath
	m.installing = true
	m.lastError = ""
	m.mu.Unlock()

	// Second SHA-256 check immediately before running the installer.
	gotHash, err := FileSHA256(installerPath)
	if err != nil || !strings.EqualFold(gotHash, manifest.Windows.SHA256) {
		m.CleanOldDownloads()
		msg := "the update couldn't be verified, so it was deleted; download it again"
		m.mu.Lock()
		m.installing = false
		m.status = "available"
		m.downloadPercent = 0
		m.readyManifest = nil
		m.readyPath = ""
		m.lastError = msg
		st := m.stateLocked()
		m.mu.Unlock()
		m.notify(st)
		return errors.New(msg)
	}

	installDir, err := m.installDir()
	if err != nil {
		m.mu.Lock()
		m.installing = false
		m.lastError = err.Error()
		st := m.stateLocked()
		m.mu.Unlock()
		m.notify(st)
		return err
	}

	if err := m.launchInstaller(installerPath, installDir); err != nil {
		m.mu.Lock()
		m.installing = false
		m.lastError = err.Error()
		st := m.stateLocked()
		m.mu.Unlock()
		m.notify(st)
		return err
	}

	m.mu.Lock()
	m.status = "installing"
	st := m.stateLocked()
	m.mu.Unlock()
	m.notify(st)

	if onBeforeExit != nil {
		onBeforeExit()
	}
	return nil
}

// ReleasePageURL returns the validated GitHub release page URL for the waiting update (or /releases).
func (m *Manager) ReleasePageURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.available != nil && IsNewerVersion(m.available.Version, m.currentVersion) {
		return m.releaseTagURL(m.available.Version)
	}
	return m.repoURL + "/releases"
}

func (m *Manager) validateScheme(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("invalid update URL")
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	if m.allowHTTP && strings.EqualFold(u.Scheme, "http") {
		return nil
	}
	return errors.New("update URL must use HTTPS")
}
