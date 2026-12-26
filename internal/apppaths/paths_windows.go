//go:build windows

package apppaths

import (
	"errors"
	"os"
	"path/filepath"
)

func userDataBaseDir() (string, error) {
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return local, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("could not determine LOCALAPPDATA or user home directory")
	}
	return filepath.Join(home, "AppData", "Local"), nil
}
