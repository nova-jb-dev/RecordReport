//go:build !updatetest

// Package update verifies and applies ECDSA-signed RecordReport updates from GitHub Releases.
package update

// PublicRepoURL is the single authoritative public GitHub repository URL compiled into release builds.
const PublicRepoURL = "https://github.com/nova-jb-dev/RecordReport"

// ProductName is the exact product identifier verified inside release-signed.json.
const ProductName = "RecordReport"

// ReleaseManifestFilename is the exact signed release metadata filename on GitHub Releases.
const ReleaseManifestFilename = "release-signed.json"

// UserAgent is sent verbatim on update HTTP requests (app name only; no version, OS, or PC info).
const UserAgent = "RecordReport"

func configuredRepoURL() string         { return PublicRepoURL }
func configuredKeysOverride() string    { return "" }
func configuredVersionOverride() string { return "" }
func allowInsecureHTTPBuild() bool      { return false }
