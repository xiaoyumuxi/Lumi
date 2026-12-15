//go:build !darwin && !windows

package supervisor

import "fmt"

func needsElevationForTun() bool {
	return false
}

func spawnElevatedWorker(selfExe, configPath, ipcAddr, crashLogPath string) (int, bool, error) {
	return 0, false, fmt.Errorf("elevation is not supported on this platform")
}
