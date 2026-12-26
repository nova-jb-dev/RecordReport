package appinfo_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/appinfo"
	"github.com/nova-jb-dev/RecordReport/internal/review"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func readRepoFile(t *testing.T, root string, parts ...string) []byte {
	t.Helper()
	p := filepath.Join(append([]string{root}, parts...)...)
	// #nosec G304 -- reading fixed repository metadata files in tests.
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return raw
}

func TestVersionAndIdentityConsistentAcrossAllArtifacts(t *testing.T) {
	root := repoRoot(t)

	// 1. Single-source VERSION file matches embedded appinfo.Version.
	rawVerBytes := readRepoFile(t, root, "internal", "appinfo", "VERSION")
	fileVer := strings.TrimSpace(string(rawVerBytes))
	if fileVer != appinfo.Version || appinfo.Version == "" || strings.HasPrefix(appinfo.Version, "v") {
		t.Fatalf("VERSION=%q appinfo.Version=%q (must be 3-part semver without leading v)", fileVer, appinfo.Version)
	}
	if len(strings.Split(appinfo.Version, ".")) != 3 {
		t.Fatalf("Version %q must have 3 parts", appinfo.Version)
	}
	fourPart := appinfo.FourPartVersion()
	if fourPart != appinfo.Version+".0" {
		t.Fatalf("FourPartVersion() = %q, want %q", fourPart, appinfo.Version+".0")
	}
	if got := appinfo.SettingsFooter(); got != "RecordReport "+appinfo.Version+", Brackley Dev" {
		t.Fatalf("SettingsFooter() = %q", got)
	}

	// 2. build/windows/info.json matches .exe properties.
	infoRaw := readRepoFile(t, root, "build", "windows", "info.json")
	var infoDoc struct {
		Fixed struct {
			FileVersion    string `json:"file_version"`
			ProductVersion string `json:"product_version"`
		} `json:"fixed"`
		Info map[string]struct {
			FileVersion    string `json:"FileVersion"`
			ProductVersion string `json:"ProductVersion"`
			CompanyName    string `json:"CompanyName"`
			ProductName    string `json:"ProductName"`
			LegalCopyright string `json:"LegalCopyright"`
		} `json:"info"`
	}
	if err := json.Unmarshal(infoRaw, &infoDoc); err != nil {
		t.Fatalf("parse info.json: %v", err)
	}
	if infoDoc.Fixed.FileVersion != fourPart || infoDoc.Fixed.ProductVersion != fourPart {
		t.Fatalf("info.json fixed versions (%s, %s) != %s", infoDoc.Fixed.FileVersion, infoDoc.Fixed.ProductVersion, fourPart)
	}
	en := infoDoc.Info["0409"]
	if en.ProductName != appinfo.Name || en.CompanyName != appinfo.Publisher || en.ProductVersion != appinfo.Version || en.FileVersion != appinfo.Version || en.LegalCopyright != appinfo.Copyright {
		t.Fatalf("info.json 0409 mismatch: %+v", en)
	}

	// 3. build/windows/wails.exe.manifest uses 4-part version.
	manifestRaw := readRepoFile(t, root, "build", "windows", "wails.exe.manifest")
	if !strings.Contains(string(manifestRaw), `version="`+fourPart+`"`) {
		t.Fatalf("wails.exe.manifest missing version=%q", fourPart)
	}

	// 4. build/config.yml matches Name, Publisher, Copyright, Version.
	cfgRaw := readRepoFile(t, root, "build", "config.yml")
	cfgText := string(cfgRaw)
	for _, want := range []string{
		`companyName: "` + appinfo.Publisher + `"`,
		`productName: "` + appinfo.Name + `"`,
		`copyright: "` + appinfo.Copyright + `"`,
		`version: "` + appinfo.Version + `"`,
	} {
		if !strings.Contains(cfgText, want) {
			t.Fatalf("build/config.yml missing %s", want)
		}
	}

	// 5. NSIS scripts match identity, version, user scope, no autostart, and setup exe name.
	nsiRaw := readRepoFile(t, root, "build", "windows", "nsis", "project.nsi")
	nsiText := string(nsiRaw)
	for _, want := range []string{
		`!define INFO_COMPANYNAME    "` + appinfo.Publisher + `"`,
		`!define INFO_PRODUCTNAME    "` + appinfo.Name + `"`,
		`!define INFO_PRODUCTVERSION "` + appinfo.Version + `"`,
		`!define WAILS_INSTALL_SCOPE     "user"`,
		`OutFile "..\..\..\bin\${INFO_PROJECTNAME}-${INFO_PRODUCTVERSION}-setup.exe"`,
		`$LOCALAPPDATA\RecordReport`,
	} {
		if !strings.Contains(nsiText, want) {
			t.Fatalf("project.nsi missing %q", want)
		}
	}
	nshRaw := readRepoFile(t, root, "build", "windows", "nsis", "wails_tools.nsh")
	if !strings.Contains(string(nshRaw), `!define INFO_PRODUCTVERSION "`+appinfo.Version+`"`) {
		t.Fatalf("wails_tools.nsh missing INFO_PRODUCTVERSION %q", appinfo.Version)
	}

	// 6. Calendar (.ics) files embed the same version in PRODID.
	ics, err := review.BuildICS(review.ICSOptions{
		DomainFQDN:     "example.com",
		DueDate:        "2026-06-15",
		CalendarUID:    "00000000-0000-4000-8000-000000000000@recordreport.local",
		Sequence:       0,
		StageLabel:     "Monitor",
		GeneratedAtUTC: time.Date(2026, 5, 15, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("BuildICS: %v", err)
	}
	if !strings.Contains(ics, "PRODID:-//Brackley Dev//RecordReport "+appinfo.Version+"//DMARC Review//EN") {
		t.Fatalf("BuildICS PRODID does not include %s %s:\n%s", appinfo.Publisher, appinfo.Version, ics)
	}

	// 7. frontend/package.json matches Version.
	pkgRaw := readRepoFile(t, root, "frontend", "package.json")
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(pkgRaw, &pkg); err != nil {
		t.Fatalf("parse frontend/package.json: %v", err)
	}
	if pkg.Version != appinfo.Version {
		t.Fatalf("frontend/package.json version = %q, want %q", pkg.Version, appinfo.Version)
	}

	// 8. CHANGELOG.md has an entry for Version, and LICENSE preserves Jake Brackley copyright.
	changelogRaw := readRepoFile(t, root, "CHANGELOG.md")
	if !strings.Contains(string(changelogRaw), "## ["+appinfo.Version+"]") {
		t.Fatalf("CHANGELOG.md missing entry for ## [%s]", appinfo.Version)
	}
	licenseRaw := readRepoFile(t, root, "LICENSE")
	if !strings.Contains(string(licenseRaw), appinfo.Copyright) {
		t.Fatalf("LICENSE missing %q", appinfo.Copyright)
	}
}

func TestNSISInstallerSafety(t *testing.T) {
	raw := string(readRepoFile(t, repoRoot(t), "build", "windows", "nsis", "project.nsi"))
	if strings.Contains(raw, "MUI_PAGE_DIRECTORY") {
		t.Fatal("project.nsi must not show a folder selection page (J7)")
	}
	if strings.Contains(raw, "InstallDirRegKey") {
		t.Fatal("project.nsi must always install to %LOCALAPPDATA%\\Programs\\RecordReport (J7)")
	}
	if strings.Contains(raw, "RMDir /r") {
		t.Fatal("project.nsi must never use RMDir /r (J7)")
	}
	if !strings.Contains(raw, `RMDir "$INSTDIR"`) {
		t.Fatal("project.nsi must remove $INSTDIR without /r (J7)")
	}
	if !strings.Contains(raw, `FileOpen $1 "$INSTDIR\${PRODUCT_EXECUTABLE}" a`) {
		t.Fatal("project.nsi must check if RecordReport is running before updating (J7)")
	}
	if !strings.Contains(raw, "THIRD_PARTY_NOTICES.md") {
		t.Fatal("project.nsi must install and remove THIRD_PARTY_NOTICES.md next to the program (J8)")
	}
}

func TestThirdPartyNoticesIncludeFullTexts(t *testing.T) {
	raw := string(readRepoFile(t, repoRoot(t), "THIRD_PARTY_NOTICES.md"))
	for _, want := range []string{
		"Copyright (c) 2026 Jake Brackley",
		"MIT License",
		"Apache License",
		"Version 2.0, January 2004",
		"Redistribution and use in source and binary forms",
		"SIL OPEN FONT LICENSE Version 1.1",
		"SQLite Is Public Domain",
		"Additional IP Rights Grant (Patents)",
		"github.com/wailsapp/wails/v3",
		"github.com/miekg/dns",
		"github.com/richardlehane/mscfb",
		"modernc.org/sqlite",
		"svelte",
		"@fontsource-variable/plus-jakarta-sans",
		"@fontsource-variable/jetbrains-mono",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("THIRD_PARTY_NOTICES.md missing required full licence text / entry: %q", want)
		}
	}
}
