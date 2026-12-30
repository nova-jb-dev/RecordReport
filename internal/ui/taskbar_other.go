//go:build !windows

package ui

// SetWindowsTaskbarUpdateDot is a no-op on non-Windows platforms.
func SetWindowsTaskbarUpdateDot(_ uintptr, _ bool) {}

// CleanupWindowsTaskbarIcon is a no-op on non-Windows platforms.
func CleanupWindowsTaskbarIcon() {}
