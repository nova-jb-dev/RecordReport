//go:build windows

package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func defaultIsInstalledCopy() bool {
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return false
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil && resolved != "" {
		exePath = resolved
	}
	dir := filepath.Dir(exePath)
	info, err := os.Stat(filepath.Join(dir, "uninstall.exe"))
	return err == nil && !info.IsDir()
}

func defaultInstallDir() (string, error) {
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exePath); rerr == nil && resolved != "" {
		exePath = resolved
	}
	return filepath.Dir(exePath), nil
}

func defaultLaunchInstaller(installerPath, installDir string) error {
	// NSIS requires /D= to be the final unquoted parameter (even when installDir contains spaces).
	cmdLine := fmt.Sprintf(`"%s" /S /UPDATE /D=%s`, installerPath, installDir)
	// #nosec G204 -- installerPath is SHA-256 verified against the ECDSA-signed manifest immediately prior to launch.
	cmd := exec.Command(installerPath)
	cmd.Dir = filepath.Dir(installerPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       cmdLine,
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start installer: %w", err)
	}
	return nil
}
