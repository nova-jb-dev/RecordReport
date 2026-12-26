package ui

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

func writeICSFile(destPath, content string) error {
	cleanPath := filepath.Clean(destPath)
	// #nosec G304 -- destination chosen by user via OS Save dialog.
	return os.WriteFile(cleanPath, []byte(content), 0o600)
}

func sanitiseUIErrorText(msg string) string {
	low := strings.ToLower(strings.TrimSpace(msg))
	if low == "" {
		return ""
	}
	switch {
	case strings.Contains(low, "context canceled"):
		return "Check was cancelled."
	case strings.Contains(low, "context deadline exceeded"), strings.Contains(low, "i/o timeout"):
		return "DNS lookup timed out."
	case strings.Contains(low, "database is closed"):
		return "Database has closed."
	default:
		return msg
	}
}

func formatDisplayDate(iso string) string {
	trimmed := strings.TrimSpace(iso)
	if trimmed == "" {
		return ""
	}
	t, err := time.Parse("2006-01-02", trimmed)
	if err != nil {
		return trimmed
	}
	return t.Format("2 Jan 2006")
}
