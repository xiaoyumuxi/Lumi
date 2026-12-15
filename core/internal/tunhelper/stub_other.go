//go:build !darwin

package tunhelper

import (
	"errors"

	"nexa-core/internal/model"
)

func Run(_ []string) error {
	return errors.New("tun helper daemon is only supported on macOS")
}

func GetStatus(_ string) Status {
	return Status{}
}

func Install(_ string) (bool, error) {
	return false, errors.New("tun helper installation is only supported on macOS")
}

func Uninstall() (bool, error) {
	return false, errors.New("tun helper uninstallation is only supported on macOS")
}

func StartWorker(_ []byte, _ model.TailscaleConfig, _ string) (int, error) {
	return 0, errors.New("tun helper is only supported on macOS")
}

func StopWorker(_ int) error {
	return nil
}
