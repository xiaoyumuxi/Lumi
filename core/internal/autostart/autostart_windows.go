//go:build windows

package autostart

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const runKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
const valueName = "Lumi"

func resolveLauncher(selfExe string) string {
	dir := filepath.Dir(selfExe)
	candidate := filepath.Join(dir, "Lumi.exe")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	return selfExe
}

// Set enables or disables launch-at-login for Lumi via HKCU Run registry key.
func Set(enabled bool, selfExe string) error {
	if !enabled {
		out, err := exec.Command("reg", "delete", runKey, "/v", valueName, "/f").CombinedOutput()
		if err != nil && !strings.Contains(strings.ToLower(string(out)), "unable to find") {
			return fmt.Errorf("disable autostart: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	exe := resolveLauncher(selfExe)
	out, err := exec.Command("reg", "add", runKey, "/v", valueName, "/t", "REG_SZ", "/d", `"`+exe+`"`, "/f").CombinedOutput()
	if err != nil {
		return fmt.Errorf("enable autostart: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IsEnabled checks whether the HKCU Run entry exists.
func IsEnabled() bool {
	return exec.Command("reg", "query", runKey, "/v", valueName).Run() == nil
}
