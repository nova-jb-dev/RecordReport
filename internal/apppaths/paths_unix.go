//go:build !windows

package apppaths

import (
	"errors"
	"os"
	"path/filepath"
)

func userDataBaseDir() (string, error) {
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return xdg, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("could not determine XDG_DATA_HOME or user home directory")
	}
	return filepath.Join(home, ".local", "share"), nil
}
