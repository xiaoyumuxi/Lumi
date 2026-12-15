//go:build !darwin && !windows

package supervisor

import (
	"fmt"

	"nexa-core/internal/model"
)

func needsElevationForTun() bool {
	return false
}

func spawnElevatedWorker(selfExe, configPath, ipcAddr, crashLogPath string) (int, bool, error) {
	return 0, false, fmt.Errorf("elevation is not supported on this platform")
}

func stopElevatedWorker(_ int) {}

func tunServiceStatus(_ string) model.TunServiceStatus {
	return model.TunServiceStatus{}
}

func installTunService(_ string) (bool, error) {
	return false, fmt.Errorf("tun helper service is not supported on this platform")
}

func uninstallTunService() (bool, error) {
	return false, fmt.Errorf("tun helper service is not supported on this platform")
}
