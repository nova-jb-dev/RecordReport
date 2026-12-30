package update

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/limits"
)

var (
	// ErrManifestTooLarge indicates release-signed.json exceeded the 64 KiB cap.
	ErrManifestTooLarge = errors.New("the update details file is too large")
	// ErrUntrustedSignature indicates the ECDSA P-256 signature did not verify against any embedded key.
	ErrUntrustedSignature = errors.New("the update details aren't signed by RecordReport, so they were ignored")
	// ErrInvalidManifest indicates the signed payload failed structural or field validation.
	ErrInvalidManifest = errors.New("the update details couldn't be read")
)

var (
	semverRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)
	sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// SignedEnvelope is the outer JSON structure of release-signed.json.
type SignedEnvelope struct {
	Signed    string `json:"signed"`
	Signature string `json:"signature"`
}

// ReleaseFile describes one platform installer inside the signed payload.
type ReleaseFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// ReleaseManifest holds the verified contents of release-signed.json.
type ReleaseManifest struct {
	Product string
	Version string
	Windows ReleaseFile
}

// ParsePublicKeys parses one-per-line base64 SPKI ECDSA P-256 public keys (ignoring blank lines and '#' comments).
func ParsePublicKeys(text string) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
		pubAny, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("parse SPKI public key: %w", err)
		}
		pub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return nil, errors.New("update public key must be ECDSA P-256")
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("no trusted update public keys configured")
	}
	return keys, nil
}

// VerifyReleaseManifest verifies the IEEE P1363 ECDSA P-256 SHA-256 signature against the exact
// UTF-8 bytes of "signed" BEFORE parsing the inner JSON, then validates product, version, filename, and SHA-256.
func VerifyReleaseManifest(rawJSON []byte, keys []*ecdsa.PublicKey, expectedProduct string) (ReleaseManifest, error) {
	if len(rawJSON) == 0 {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	if len(rawJSON) > limits.MaxUpdateManifestBytes {
		return ReleaseManifest{}, ErrManifestTooLarge
	}
	if len(keys) == 0 {
		return ReleaseManifest{}, ErrUntrustedSignature
	}

	var env SignedEnvelope
	if err := json.Unmarshal(rawJSON, &env); err != nil {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	if env.Signed == "" || env.Signature == "" {
		return ReleaseManifest{}, ErrUntrustedSignature
	}

	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Signature))
	if err != nil || len(sigBytes) != 64 {
		return ReleaseManifest{}, ErrUntrustedSignature
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(env.Signed))

	verified := false
	for _, pub := range keys {
		if pub != nil && ecdsa.Verify(pub, digest[:], r, s) {
			verified = true
			break
		}
	}
	if !verified {
		return ReleaseManifest{}, ErrUntrustedSignature
	}

	// Signature verified — now parse and strictly validate inner JSON payload.
	var payload struct {
		Product string                 `json:"product"`
		Version string                 `json:"version"`
		Files   map[string]ReleaseFile `json:"files"`
	}
	if err := json.Unmarshal([]byte(env.Signed), &payload); err != nil {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	if payload.Product != expectedProduct {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	if _, _, _, ok := parseThreePartVersion(payload.Version); !ok {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	winFile, ok := payload.Files["windows"]
	if !ok {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	if !isSafePlainFilename(winFile.Name) {
		return ReleaseManifest{}, ErrInvalidManifest
	}
	if !sha256Re.MatchString(winFile.SHA256) {
		return ReleaseManifest{}, ErrInvalidManifest
	}

	return ReleaseManifest{
		Product: payload.Product,
		Version: payload.Version,
		Windows: ReleaseFile{
			Name:   winFile.Name,
			SHA256: strings.ToLower(winFile.SHA256),
		},
	}, nil
}

func isSafePlainFilename(name string) bool {
	if name == "" || len(name) > 200 {
		return false
	}
	if strings.ContainsAny(name, `/\:`+"\x00\r\n\t") {
		return false
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	return filepath.Base(name) == name
}

func parseThreePartVersion(v string) (int, int, int, bool) {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(v))
	if len(m) != 4 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

// CompareSemVer compares two three-part version strings numerically (-1 if a < b, 0 if equal, 1 if a > b).
func CompareSemVer(a, b string) (int, error) {
	aMaj, aMin, aPat, okA := parseThreePartVersion(a)
	bMaj, bMin, bPat, okB := parseThreePartVersion(b)
	if !okA || !okB {
		return 0, errors.New("version must have three numeric parts")
	}
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1, nil
		}
		return 1, nil
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1, nil
		}
		return 1, nil
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1, nil
		}
		return 1, nil
	}
	return 0, nil
}

// IsNewerVersion returns true strictly when candidate and current are valid 3-part versions and candidate > current.
func IsNewerVersion(candidate, current string) bool {
	cmp, err := CompareSemVer(candidate, current)
	return err == nil && cmp > 0
}

// FileSHA256 computes the lowercase hex SHA-256 digest of path without loading it all into RAM.
func FileSHA256(path string) (string, error) {
	// #nosec G304 -- path is strictly inside the user's private update download directory.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
