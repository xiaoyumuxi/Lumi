//go:build windows

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"
)

const internetSettingsKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
const defaultWindowsOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;100.64.*;<local>"

// Enable configures the Windows per-user system HTTP proxy via the Registry.
func Enable(host string, port int) error {
	return EnableWithBypass(host, port, nil)
}

// EnableWithBypass configures the Windows per-user system HTTP proxy and bypass list.
func EnableWithBypass(host string, port int, bypass []string) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	override := defaultWindowsOverride
	if len(bypass) > 0 {
		items := append([]string{}, bypass...)
		hasLocal := false
		for _, b := range items {
			if strings.EqualFold(b, "<local>") {
				hasLocal = true
				break
			}
		}
		if !hasLocal {
			items = append(items, "<local>")
		}
		override = strings.Join(items, ";")
	}
	_ = exec.Command("reg", "delete", internetSettingsKey, "/v", "AutoConfigURL", "/f").Run()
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

// EnablePAC configures the Windows AutoConfigURL PAC setting and disables manual proxy.
func EnablePAC(pacURL string) error {
	cmds := [][]string{
		{"add", internetSettingsKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"},
		{"add", internetSettingsKey, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", pacURL, "/f"},
	}
	for _, args := range cmds {
		if out, err := exec.Command("reg", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("windows sysproxy PAC enable failed: %v (%s)", err, string(out))
		}
	}
	return nil
}

// Matches checks whether Windows Internet Settings still match Lumi's expected proxy.
func Matches(host string, port int, mode, pacURL string) bool {
	if mode == "pac" {
		out, err := exec.Command("reg", "query", internetSettingsKey, "/v", "AutoConfigURL").Output()
		return err == nil && strings.Contains(string(out), pacURL)
	}
	out1, err1 := exec.Command("reg", "query", internetSettingsKey, "/v", "ProxyEnable").Output()
	out2, err2 := exec.Command("reg", "query", internetSettingsKey, "/v", "ProxyServer").Output()
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.Contains(string(out1), "0x1") && strings.Contains(string(out2), fmt.Sprintf("%s:%d", host, port))
}

// Clear disables the Windows per-user system proxy and removes AutoConfigURL.
func Clear() error {
	_ = exec.Command("reg", "delete", internetSettingsKey, "/v", "AutoConfigURL", "/f").Run()
	if out, err := exec.Command("reg", "add", internetSettingsKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").CombinedOutput(); err != nil {
		return fmt.Errorf("windows sysproxy clear failed: %v (%s)", err, string(out))
	}
	return nil
}
