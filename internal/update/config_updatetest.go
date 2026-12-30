//go:build updatetest

// Package update verifies and applies ECDSA-signed RecordReport updates from GitHub Releases.
package update

// PublicRepoURL is the default public repository URL; in -tags updatetest builds only,
// testRepoURL, testKeysOverride, and testVersionOverride may be set via -ldflags for
// isolated localhost 0.0.1 -> 0.0.2 self-update testing.
const PublicRepoURL = "https://github.com/nova-jb-dev/RecordReport"

// ProductName is the exact product identifier verified inside release-signed.json.
const ProductName = "RecordReport"

// ReleaseManifestFilename is the exact signed release metadata filename on GitHub Releases.
const ReleaseManifestFilename = "release-signed.json"

// UserAgent is sent verbatim on update HTTP requests (app name only; no version, OS, or PC info).
const UserAgent = "RecordReport"

var (
	testRepoURL         = PublicRepoURL
	testKeysOverride    = ""
	testVersionOverride = ""
)

func configuredRepoURL() string {
	if testRepoURL != "" {
		return testRepoURL
	}
	return PublicRepoURL
}

func configuredKeysOverride() string    { return testKeysOverride }
func configuredVersionOverride() string { return testVersionOverride }
func allowInsecureHTTPBuild() bool      { return true }
