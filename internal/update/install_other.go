//go:build !windows

package update

import "errors"

func defaultIsInstalledCopy() bool {
	return false
}

func defaultInstallDir() (string, error) {
	return "", errors.New("in-app installation is only supported for installed Windows copies")
}

func defaultLaunchInstaller(_, _ string) error {
	return errors.New("in-app installation is only supported for installed Windows copies")
}
