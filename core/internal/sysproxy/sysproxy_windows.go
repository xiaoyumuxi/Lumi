//go:build windows

package sysproxy

import (
	"fmt"
	"os/exec"
)

const internetSettingsKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// Enable configures the Windows per-user system HTTP proxy via the Registry.
func Enable(host string, port int) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	override := "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;100.64.*;<local>"
	cmds := [][]string{
		{"add", internetSettingsKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"},
		{"add", internetSettingsKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", addr, "/f"},
		{"add", internetSettingsKey, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", override, "/f"},
	}
	for _, args := range cmds {
		if out, err := exec.Command("reg", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("windows sysproxy enable failed: %v (%s)", err, string(out))
		}
	}
	return nil
}

// Clear disables the Windows per-user system proxy.
func Clear() error {
	if out, err := exec.Command("reg", "add", internetSettingsKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").CombinedOutput(); err != nil {
		return fmt.Errorf("windows sysproxy clear failed: %v (%s)", err, string(out))
	}
	return nil
}
