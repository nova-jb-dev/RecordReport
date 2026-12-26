package apppaths

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveUsesUserDataDir(t *testing.T) {
	p, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if filepath.Base(p.RootDir) != "RecordReport" {
		t.Fatalf("expected RootDir basename RecordReport, got %q", p.RootDir)
	}
	if !strings.HasSuffix(p.DBPath, filepath.Join("RecordReport", "recordreport.db")) {
		t.Fatalf("unexpected DBPath: %q", p.DBPath)
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(strings.ToLower(p.RootDir), "appdata") && !strings.Contains(strings.ToLower(p.RootDir), "local") {
			t.Logf("note: non-standard LOCALAPPDATA in env: %q", p.RootDir)
		}
	}
}

func TestEnsureDirs(t *testing.T) {
	root := filepath.Join(t.TempDir(), "RecordReport")
	p := FromRoot(root)
	if err := p.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs() error = %v", err)
	}
}
