package ui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/update"
)

type updateTestHost struct {
	*fakeHost
	mu          sync.Mutex
	dotHistory  []bool
	openedURLs  []string
	closedCount int
}

func (h *updateTestHost) SetTaskbarUpdateDot(show bool) {
	h.mu.Lock()
	h.dotHistory = append(h.dotHistory, show)
	h.mu.Unlock()
}

func (h *updateTestHost) OpenURL(rawURL string) error {
	h.mu.Lock()
	h.openedURLs = append(h.openedURLs, rawURL)
	h.mu.Unlock()
	return nil
}

func (h *updateTestHost) CloseWindow() {
	h.mu.Lock()
	h.closedCount++
	h.mu.Unlock()
}

func (h *updateTestHost) lastDot() (bool, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.dotHistory) == 0 {
		return false, false
	}
	return h.dotHistory[len(h.dotHistory)-1], true
}

func TestStage4_TaskbarDotBusyGuardAndSignedInstallFlow(t *testing.T) {
	env := newUITestEnv(t)
	uhost := &updateTestHost{fakeHost: env.host}
	env.backend.SetHost(uhost)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(spki)

	installerBytes := []byte("verified RecordReport-Setup.exe bytes for UI stage4 test")
	h := sha256.Sum256(installerBytes)
	hashHex := hex.EncodeToString(h[:])

	signedPayloadBytes, _ := json.Marshal(map[string]any{
		"product": "RecordReport",
		"version": "0.2.0",
		"files": map[string]any{
			"windows": map[string]string{
				"name":   "RecordReport-Setup.exe",
				"sha256": hashHex,
			},
		},
	})
	digest := sha256.Sum256(signedPayloadBytes)
	rSig, sSig, _ := ecdsa.Sign(rand.Reader, priv, digest[:])
	rawSig := make([]byte, 64)
	rSig.FillBytes(rawSig[:32])
	sSig.FillBytes(rawSig[32:])
	manifestJSON, _ := json.Marshal(update.SignedEnvelope{
		Signed:    string(signedPayloadBytes),
		Signature: base64.StdEncoding.EncodeToString(rawSig),
	})

	serveNewer := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest/download/release-signed.json":
			if serveNewer {
				_, _ = w.Write(manifestJSON)
				return
			}
			// Serve same version 0.1.1 so update clears.
			samePayload, _ := json.Marshal(map[string]any{
				"product": "RecordReport",
				"version": "0.1.1",
				"files": map[string]any{
					"windows": map[string]string{"name": "RecordReport-Setup.exe", "sha256": hashHex},
				},
			})
			d2 := sha256.Sum256(samePayload)
			r2, s2, _ := ecdsa.Sign(rand.Reader, priv, d2[:])
			raw2 := make([]byte, 64)
			r2.FillBytes(raw2[:32])
			s2.FillBytes(raw2[32:])
			mj2, _ := json.Marshal(update.SignedEnvelope{Signed: string(samePayload), Signature: base64.StdEncoding.EncodeToString(raw2)})
			_, _ = w.Write(mj2)
		case "/releases/download/v0.2.0/RecordReport-Setup.exe":
			_, _ = w.Write(installerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var launched bool
	mgr, err := update.NewManager(env.ctx, update.Config{
		Store:           env.st,
		Clock:           env.clk,
		DownloadDir:     filepath.Join(t.TempDir(), "update"),
		EmbeddedKeys:    pubB64,
		CurrentVersion:  "0.1.1",
		RepoURL:         srv.URL,
		AllowHTTP:       true,
		IsInstalled:     func() bool { return true },
		InstallDir:      func() (string, error) { return t.TempDir(), nil },
		LaunchInstaller: func(_, _ string) error { launched = true; return nil },
		OnStateChange: func(st update.State) {
			env.backend.emit("app:update-state", st)
			uhost.SetTaskbarUpdateDot(st.HasWaitingUpdate)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	env.backend.SetUpdater(mgr)

	// 1. CheckNow finds 0.2.0 -> taskbar red dot turns ON.
	st, err := env.set.CheckForUpdatesNow()
	if err != nil || !st.HasWaitingUpdate || st.AvailableVersion != "0.2.0" {
		t.Fatalf("CheckForUpdatesNow: st=%+v err=%v", st, err)
	}
	if dot, ok := uhost.lastDot(); !ok || !dot {
		t.Fatal("expected taskbar red dot ON when update is waiting")
	}

	// 2. Dismissing banner keeps taskbar red dot ON and OpenUpdateReleasePage opens tag URL.
	st = env.set.DismissUpdateBanner()
	if !st.BannerDismissed || !st.HasWaitingUpdate {
		t.Fatalf("DismissUpdateBanner: %+v", st)
	}
	if dot, _ := uhost.lastDot(); !dot {
		t.Fatal("taskbar red dot must remain ON after putting off banner")
	}
	if err := env.set.OpenUpdateReleasePage(); err != nil {
		t.Fatalf("OpenUpdateReleasePage: %v", err)
	}
	if len(uhost.openedURLs) != 1 || !strings.HasSuffix(uhost.openedURLs[0], "/releases/tag/v0.2.0") {
		t.Fatalf("openedURLs = %+v", uhost.openedURLs)
	}

	// 3. DownloadUpdate runs in background and reaches "ready".
	if _, err := env.set.DownloadUpdate(); err != nil {
		t.Fatalf("DownloadUpdate: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if env.set.GetUpdateState().Status == "ready" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if env.set.GetUpdateState().Status != "ready" {
		t.Fatalf("expected status=ready, got %+v", env.set.GetUpdateState())
	}

	// 4. Busy/unsaved guards refuse InstallUpdate with clear reasons.
	env.backend.SetHasUnsavedChanges(true)
	if err := env.set.InstallUpdate(); err == nil || !strings.Contains(err.Error(), "unsaved") {
		t.Fatalf("expected unsaved refusal, got %v", err)
	}
	env.backend.SetHasUnsavedChanges(false)

	env.backend.importMu.Lock()
	env.backend.pendingUnknown["orphan.example"] = []report.ParsedReport{{PolicyDomain: "orphan.example"}}
	env.backend.importMu.Unlock()
	if err := env.set.InstallUpdate(); err == nil || !strings.Contains(err.Error(), "unknown domains") {
		t.Fatalf("expected pending unknown domains refusal, got %v", err)
	}
	env.backend.importMu.Lock()
	delete(env.backend.pendingUnknown, "orphan.example")
	env.backend.importMu.Unlock()

	// 5. Once clear, InstallUpdate launches installer, closes window cleanly, and locks out new checks/imports.
	if err := env.set.InstallUpdate(); err != nil {
		t.Fatalf("InstallUpdate: %v", err)
	}
	if !launched || uhost.closedCount != 1 || !env.backend.IsUpdateInstalling() {
		t.Fatalf("expected launched=true closed=1 installing=true; got %v %d %v", launched, uhost.closedCount, env.backend.IsUpdateInstalling())
	}
	if _, err := env.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "example.com"}); err == nil {
		t.Fatal("expected bulk check to be locked out while update is starting")
	}

	// 6. Verify taskbar red dot turns OFF when up to date.
	serveNewer = false
	mgr2, _ := update.NewManager(env.ctx, update.Config{
		Store:          env.st,
		Clock:          env.clk,
		DownloadDir:    filepath.Join(t.TempDir(), "update2"),
		EmbeddedKeys:   pubB64,
		CurrentVersion: "0.1.1",
		RepoURL:        srv.URL,
		AllowHTTP:      true,
		IsInstalled:    func() bool { return true },
		OnStateChange: func(st update.State) {
			uhost.SetTaskbarUpdateDot(st.HasWaitingUpdate)
		},
	})
	env.backend.SetUpdater(mgr2)
	if _, err := env.set.CheckForUpdatesNow(); err != nil {
		t.Fatalf("CheckForUpdatesNow up-to-date: %v", err)
	}
	if dot, _ := uhost.lastDot(); dot {
		t.Fatal("expected taskbar red dot OFF when up to date")
	}
}
