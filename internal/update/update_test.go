package update

import (
	"context"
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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// Exact real test vector from Step 5 (throwaway key — never placed in update-keys.txt).
const (
	step5ExamplePubKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1PwZ7ZCvlO7L0XlNXZAJX1JMyE+RLGxiH3kF7U5yG0Hx5xZJWk5I52G012JMgP20ln723TnQQEhEA79OkgoZtg=="
	step5ExampleJSON   = `{
  "signed": "{\"product\":\"ExampleApp\",\"version\":\"1.2.0\",\"files\":{\"windows\":{\"name\":\"ExampleApp-Setup.exe\",\"sha256\":\"9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c\"}}}",
  "signature": "n+v0OZChB/JEHShRyBB4qaO86NU/iN7GRiitHezlTifV0cHrrEqlFh5XMvPjI2gd2cQ+e/IxBTm73fMCCY2VKA=="
}`
)

func generateTestKeyPair(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return priv, base64.StdEncoding.EncodeToString(spki)
}

func signManifestForTest(t *testing.T, priv *ecdsa.PrivateKey, signedText string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(signedText))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])
	env := SignedEnvelope{
		Signed:    signedText,
		Signature: base64.StdEncoding.EncodeToString(rawSig),
	}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return out
}

func makeSignedPayload(product, version, fileName, hashHex string) string {
	b, _ := json.Marshal(map[string]any{
		"product": product,
		"version": version,
		"files": map[string]any{
			"windows": map[string]string{
				"name":   fileName,
				"sha256": hashHex,
			},
		},
	})
	return string(b)
}

func TestStep5_RealExampleVectorAndRefusals(t *testing.T) {
	keys, err := ParsePublicKeys(step5ExamplePubKey)
	if err != nil {
		t.Fatalf("ParsePublicKeys example: %v", err)
	}

	// 1. Real ExampleApp test vector must pass.
	man, err := VerifyReleaseManifest([]byte(step5ExampleJSON), keys, "ExampleApp")
	if err != nil {
		t.Fatalf("Step 5 real example vector failed: %v", err)
	}
	if man.Product != "ExampleApp" || man.Version != "1.2.0" || man.Windows.Name != "ExampleApp-Setup.exe" ||
		man.Windows.SHA256 != "9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c" {
		t.Fatalf("unexpected verified manifest: %+v", man)
	}

	// 2. One character of signed changed -> refused.
	tamperedSigned := strings.Replace(step5ExampleJSON, "1.2.0", "1.2.1", 1)
	if _, err := VerifyReleaseManifest([]byte(tamperedSigned), keys, "ExampleApp"); err == nil {
		t.Fatal("expected refusal when one character of signed is changed")
	}

	// 3. One byte of signature changed -> refused.
	var env SignedEnvelope
	_ = json.Unmarshal([]byte(step5ExampleJSON), &env)
	sigBytes, _ := base64.StdEncoding.DecodeString(env.Signature)
	sigBytes[0] ^= 0x01
	env.Signature = base64.StdEncoding.EncodeToString(sigBytes)
	tamperedSigJSON, _ := json.Marshal(env)
	if _, err := VerifyReleaseManifest(tamperedSigJSON, keys, "ExampleApp"); err == nil {
		t.Fatal("expected refusal when one byte of signature is changed")
	}

	// 4. Different public key -> refused.
	_, otherPub := generateTestKeyPair(t)
	otherKeys, _ := ParsePublicKeys(otherPub)
	if _, err := VerifyReleaseManifest([]byte(step5ExampleJSON), otherKeys, "ExampleApp"); err == nil {
		t.Fatal("expected refusal with different public key")
	}

	// 5. Another app's name in product -> refused.
	if _, err := VerifyReleaseManifest([]byte(step5ExampleJSON), keys, "RecordReport"); err == nil {
		t.Fatal("expected refusal for wrong product name")
	}

	// 6. Nonsense instead of JSON -> refused.
	if _, err := VerifyReleaseManifest([]byte("not json at all!!!"), keys, "ExampleApp"); err == nil {
		t.Fatal("expected refusal for non-JSON")
	}

	// 7. Folder in name -> refused (even when validly signed!).
	mainPriv, mainPub := generateTestKeyPair(t)
	sparePriv, sparePub := generateTestKeyPair(t)
	bothKeys, err := ParsePublicKeys("# Main\n" + mainPub + "\n# Spare\n" + sparePub + "\n")
	if err != nil {
		t.Fatalf("ParsePublicKeys pair: %v", err)
	}
	goodHash := strings.Repeat("a", 64)
	for _, badName := range []string{"../RecordReport-Setup.exe", "sub/RecordReport-Setup.exe", `sub\RecordReport-Setup.exe`, "C:RecordReport-Setup.exe"} {
		badSigned := makeSignedPayload("RecordReport", "1.2.0", badName, goodHash)
		badJSON := signManifestForTest(t, mainPriv, badSigned)
		if _, err := VerifyReleaseManifest(badJSON, bothKeys, "RecordReport"); err == nil {
			t.Fatalf("expected refusal for folder/path in filename %q", badName)
		}
	}

	// 8. Spare key is accepted!
	spareSigned := makeSignedPayload("RecordReport", "1.2.0", "RecordReport-Setup.exe", goodHash)
	spareJSON := signManifestForTest(t, sparePriv, spareSigned)
	if _, err := VerifyReleaseManifest(spareJSON, bothKeys, "RecordReport"); err != nil {
		t.Fatalf("expected spare key to be accepted, got: %v", err)
	}

	// 9. Numeric semver comparisons (1.10.0 > 1.9.0, equal/older rejected).
	if !IsNewerVersion("1.10.0", "1.9.0") {
		t.Fatal("expected 1.10.0 > 1.9.0")
	}
	if IsNewerVersion("1.2.0", "1.2.0") {
		t.Fatal("equal version must not be considered newer")
	}
	if IsNewerVersion("1.1.9", "1.2.0") {
		t.Fatal("older version must not be considered newer")
	}
}

func TestEmbeddedRootUpdateKeysAreValidAndDoNotContainExampleKey(t *testing.T) {
	// #nosec G304 -- fixed repository root public key file tested offline.
	raw, err := os.ReadFile(filepath.Join("..", "..", "update-keys.txt"))
	if err != nil {
		t.Fatalf("read root update-keys.txt: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, step5ExamplePubKey) {
		t.Fatal("ExampleApp test key must never be placed in update-keys.txt")
	}
	keys, err := ParsePublicKeys(text)
	if err != nil {
		t.Fatalf("ParsePublicKeys(update-keys.txt): %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 public keys (main + spare) in update-keys.txt, got %d", len(keys))
	}
	if keys[0].Equal(keys[1]) {
		t.Fatal("main and spare public keys must be different")
	}
}

func TestManager_FullLifecycleVerificationErrorsAndGuards(t *testing.T) {
	ctx := context.Background()
	mainPriv, mainPub := generateTestKeyPair(t)
	_, sparePub := generateTestKeyPair(t)
	keysText := mainPub + "\n" + sparePub + "\n"

	installerBytes := []byte("pretend signed NSIS installer payload for RecordReport 0.2.0")
	hashArr := sha256.Sum256(installerBytes)
	installerHash := hex.EncodeToString(hashArr[:])

	var manifestBody []byte
	var manifestStatus int
	var installerBody []byte
	var installerStatus int
	var seenUserAgents []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUserAgents = append(seenUserAgents, r.Header.Get("User-Agent"))
		switch r.URL.Path {
		case "/releases/latest/download/release-signed.json":
			w.WriteHeader(manifestStatus)
			_, _ = w.Write(manifestBody)
		case "/releases/download/v0.2.0/RecordReport-Setup.exe":
			w.WriteHeader(installerStatus)
			_, _ = w.Write(installerBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	clk := clock.NewFake(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	root := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(root, "rr.db"), filepath.Join(root, "backups"), clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	dlDir := filepath.Join(root, "update")
	// Seed a stale leftover file to verify startup cleanup removes it.
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(dlDir, "old-leftover.exe")
	if err := os.WriteFile(staleFile, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	installedCopy := true
	var launchedPath, launchedDir string
	mgr, err := NewManager(ctx, Config{
		Store:           st,
		Clock:           clk,
		DownloadDir:     dlDir,
		EmbeddedKeys:    keysText,
		CurrentVersion:  "0.1.1",
		RepoURL:         srv.URL,
		AllowHTTP:       true,
		IsInstalled:     func() bool { return installedCopy },
		InstallDir:      func() (string, error) { return `C:\Users\Test User\AppData\Local\Programs\RecordReport`, nil },
		LaunchInstaller: func(p, d string) error { launchedPath, launchedDir = p, d; return nil },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatal("expected startup CleanOldDownloads to remove stale file")
	}

	// 1. 404 (no release yet): background stays silent; manual reports plain reason.
	manifestStatus = http.StatusNotFound
	if stBG, err := mgr.CheckNow(ctx, false); err != nil || stBG.Error != "" {
		t.Fatalf("background 404 should stay silent: st=%+v err=%v", stBG, err)
	}
	if stMan, err := mgr.CheckNow(ctx, true); err == nil || !strings.Contains(strings.ToLower(stMan.Error), "no release") {
		t.Fatalf("manual 404 should report no release yet: st=%+v err=%v", stMan, err)
	}

	// 2. HTTP 500 error: manual reports error.
	manifestStatus = http.StatusInternalServerError
	if stMan, err := mgr.CheckNow(ctx, true); err == nil || !strings.Contains(stMan.Error, "500") {
		t.Fatalf("manual 500 should report error: st=%+v err=%v", stMan, err)
	}

	// 3. Valid signed manifest for 0.2.0.
	manifestStatus = http.StatusOK
	manifestBody = signManifestForTest(t, mainPriv, makeSignedPayload("RecordReport", "0.2.0", "RecordReport-Setup.exe", installerHash))
	stAvail, err := mgr.CheckNow(ctx, true)
	if err != nil || !stAvail.HasWaitingUpdate || stAvail.AvailableVersion != "0.2.0" || stAvail.Status != "available" {
		t.Fatalf("expected available 0.2.0 update: st=%+v err=%v", stAvail, err)
	}
	for _, ua := range seenUserAgents {
		if ua != "RecordReport" {
			t.Fatalf("User-Agent = %q, want strictly %q", ua, "RecordReport")
		}
	}

	// 4. Dismissing banner keeps HasWaitingUpdate=true (taskbar red dot stays, Settings can reach it).
	stDismissed := mgr.DismissBanner()
	if !stDismissed.BannerDismissed || !stDismissed.HasWaitingUpdate {
		t.Fatalf("dismissed banner must keep waiting update: %+v", stDismissed)
	}

	// 5. Re-opening app re-verifies cached manifest offline without hitting GitHub again!
	manifestStatus = http.StatusInternalServerError
	mgrRestart, err := NewManager(ctx, Config{
		Store:          st,
		Clock:          clk,
		DownloadDir:    dlDir,
		EmbeddedKeys:   keysText,
		CurrentVersion: "0.1.1",
		RepoURL:        srv.URL,
		AllowHTTP:      true,
		IsInstalled:    func() bool { return true },
	})
	if err != nil {
		t.Fatalf("restart NewManager: %v", err)
	}
	if !mgrRestart.State().HasWaitingUpdate || mgrRestart.State().AvailableVersion != "0.2.0" {
		t.Fatalf("cached signed manifest should still show after restart: %+v", mgrRestart.State())
	}

	// 6. Daily check skips before 24h and when turned off.
	callsBefore := len(seenUserAgents)
	mgr.CheckIfDue(ctx)
	if len(seenUserAgents) != callsBefore {
		t.Fatal("daily check ran before 24h elapsed")
	}
	clk.Advance(25 * time.Hour)
	if _, err := mgr.SetCheckDaily(ctx, false); err != nil {
		t.Fatalf("SetCheckDaily(false): %v", err)
	}
	mgr.CheckIfDue(ctx)
	if len(seenUserAgents) != callsBefore {
		t.Fatal("daily check ran while disabled")
	}
	if _, err := mgr.SetCheckDaily(ctx, true); err != nil {
		t.Fatalf("SetCheckDaily(true): %v", err)
	}

	// 7. Portable copy cannot self-install.
	installedCopy = false
	if _, err := mgr.StartDownload(ctx); err == nil {
		t.Fatal("portable copy must not download installer in-app")
	}
	installedCopy = true

	// 8. Installer SHA-256 mismatch on download -> refused & deleted!
	installerStatus = http.StatusOK
	installerBody = []byte("tampered installer bytes")
	if _, err := mgr.StartDownload(ctx); err == nil {
		t.Fatal("expected refusal when downloaded installer SHA-256 mismatches")
	}
	if _, statErr := os.Stat(filepath.Join(dlDir, "RecordReport-Setup.exe")); !os.IsNotExist(statErr) {
		t.Fatal("mismatched installer must be deleted immediately")
	}

	// 9. Valid download succeeds -> status "ready".
	installerBody = installerBytes
	stReady, err := mgr.StartDownload(ctx)
	if err != nil || stReady.Status != "ready" || stReady.DownloadPercent != 100 {
		t.Fatalf("expected ready state after valid download: st=%+v err=%v", stReady, err)
	}

	// 10. Busy/unsaved guard refuses Update and restart.
	if err := mgr.LaunchInstall(func() string { return "Finish DNS check first." }, nil); err == nil || !strings.Contains(err.Error(), "DNS check") {
		t.Fatalf("expected busy refusal, got %v", err)
	}

	// 11. Tampering with downloaded file AFTER download is caught by 2nd SHA-256 check!
	dlPath := filepath.Join(dlDir, "RecordReport-Setup.exe")
	if err := os.WriteFile(dlPath, []byte("swapped on disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.LaunchInstall(nil, nil); err == nil {
		t.Fatal("expected 2nd SHA-256 check to refuse post-download tampering")
	}
	if _, statErr := os.Stat(dlPath); !os.IsNotExist(statErr) {
		t.Fatal("post-download tampered file must be deleted")
	}

	// 12. Re-download valid installer and launch cleanly!
	if _, err := mgr.StartDownload(ctx); err != nil {
		t.Fatalf("re-download: %v", err)
	}
	exitCalled := false
	if err := mgr.LaunchInstall(func() string { return "" }, func() { exitCalled = true }); err != nil {
		t.Fatalf("LaunchInstall: %v", err)
	}
	if !exitCalled || !mgr.IsInstalling() || launchedPath != dlPath || !strings.Contains(launchedDir, "Test User") {
		t.Fatalf("unexpected launch outcome: exit=%v installing=%v path=%q dir=%q", exitCalled, mgr.IsInstalling(), launchedPath, launchedDir)
	}
}
