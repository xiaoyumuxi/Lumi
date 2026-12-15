//go:build darwin

package autostart

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const label = "io.github.xiaoyumuxi.lumi.autostart"

func plistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist"), nil
}

func resolveLauncher(selfExe string) string {
	if real, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = real
	}
	// Inside Lumi.app/Contents/MacOS/nexa-core -> launch Lumi.app/Contents/MacOS/Lumi
	dir := filepath.Dir(selfExe)
	candidate := filepath.Join(dir, "Lumi")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	return selfExe
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func buildPlist(launcherPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
</dict>
</plist>
`, label, xmlEscape(launcherPath))
}

// Set enables or disables launch-at-login for Lumi via a per-user LaunchAgent.
func Set(enabled bool, selfExe string) error {
	path, err := plistPath()
	if err != nil {
		return err
	}
	if !enabled {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	content := buildPlist(resolveLauncher(selfExe))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// IsEnabled checks whether the per-user LaunchAgent plist exists.
func IsEnabled() bool {
	path, err := plistPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}
