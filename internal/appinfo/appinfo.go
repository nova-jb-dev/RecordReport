// Package appinfo centralises RecordReport's application identity and single-source version.
package appinfo

import (
	_ "embed"
	"strings"
)

const (
	// Name is the product name shown in the UI, Windows Installed apps, and executable properties.
	Name = "RecordReport"
	// Publisher is the publisher / company name shown in Settings, Windows Installed apps, and .exe properties.
	Publisher = "Brackley Dev"
	// Copyright is the legal copyright holder in LICENSE and executable metadata.
	Copyright = "Copyright (c) 2026 Jake Brackley"
	// Description is the short product description for Wails and executable properties.
	Description = "SPF, DKIM and DMARC checker and policy tracker"
)

//go:embed VERSION
var rawVersion string

// Version is the semantic three-part application version (e.g. "0.1.0"), read from VERSION.
var Version = strings.TrimSpace(rawVersion)

// FourPartVersion returns the four-part Windows version string (e.g. "0.1.0.0").
func FourPartVersion() string {
	parts := strings.Split(Version, ".")
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	return strings.Join(parts[:4], ".")
}

// SettingsFooter returns the exact identity line shown at the bottom of the Settings screen.
func SettingsFooter() string {
	return Name + " " + Version + ", " + Publisher
}
