// Package apppaths resolves OS-appropriate local app data paths for RecordReport.
package apppaths

import (
	"fmt"
	"os"
	"path/filepath"
)

const appDirName = "RecordReport"

// Paths holds resolved local storage directories and database path.
type Paths struct {
	RootDir   string
	DBPath    string
	BackupDir string
	LogDir    string
}

// Resolve returns the per-user RecordReport paths without creating directories.
func Resolve() (Paths, error) {
	base, err := userDataBaseDir()
	if err != nil {
		return Paths{}, err
	}
	return FromRoot(filepath.Join(base, appDirName)), nil
}

// FromRoot derives standard subpaths under an explicit root directory (useful in tests).
func FromRoot(root string) Paths {
	return Paths{
		RootDir:   root,
		DBPath:    filepath.Join(root, "recordreport.db"),
		BackupDir: filepath.Join(root, "backups"),
		LogDir:    filepath.Join(root, "logs"),
	}
}

// EnsureDirs creates RootDir, BackupDir, and LogDir with restrictive user permissions.
func (p Paths) EnsureDirs() error {
	for _, dir := range []string{p.RootDir, p.BackupDir, p.LogDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create app directory %q: %w", dir, err)
		}
	}
	return nil
}
