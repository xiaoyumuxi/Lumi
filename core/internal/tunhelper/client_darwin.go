//go:build darwin && !ios

package tunhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"nexa-core/internal/model"
)

func unixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func socketPath(dir string) string {
	return filepath.Join(dir, "helper.sock")
}

// GetStatus inspects whether the macOS LaunchDaemon TUN helper is installed, running,
// and matches selfExe's SHA-256 digest.
func GetStatus(selfExe string) Status {
	if os.Geteuid() == 0 {
		return Status{Supported: false}
	}
	return getStatusInDir(DefaultDir, PlistPath, selfExe)
}

func getStatusInDir(dir, plistPath, selfExe string) Status {
	st := Status{Supported: true}
	if _, err := os.Stat(plistPath); err == nil {
		st.Installed = true
	}
	info, err := queryInfo(socketPath(dir))
	if err != nil || !info.OK {
		return st
	}
	st.Installed = true
	st.Running = true
	if real, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = real
	}
	if sum, err := FileSHA256(selfExe); err == nil && sum != "" && info.SHA256 == sum {
		st.UpToDate = true
	}
	return st
}

func queryInfo(sockPath string) (InfoResponse, error) {
	cli := unixHTTPClient(sockPath, 800*time.Millisecond)
	resp, err := cli.Get("http://unix/v1/info")
	if err != nil {
		return InfoResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return InfoResponse{}, fmt.Errorf("helper info HTTP %d", resp.StatusCode)
	}
	var info InfoResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&info); err != nil {
		return InfoResponse{}, err
	}
	return info, nil
}

// StartWorker requests the running helper daemon to launch a privileged TUN worker
// without prompting for a password.
func StartWorker(configBytes []byte, tsCfg model.TailscaleConfig, ipcAddr string) (int, error) {
	return startWorkerOnSocket(socketPath(DefaultDir), configBytes, tsCfg, ipcAddr)
}

func startWorkerOnSocket(sockPath string, configBytes []byte, tsCfg model.TailscaleConfig, ipcAddr string) (int, error) {
	tsCfg.AuthKey = ""
	payload, err := json.Marshal(StartRequest{
		Config:    string(configBytes),
		Tailscale: tsCfg,
		IPCAddr:   ipcAddr,
	})
	if err != nil {
		return 0, err
	}
	cli := unixHTTPClient(sockPath, 8*time.Second)
	resp, err := cli.Post("http://unix/v1/worker/start", "application/json", bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("连接 TUN 后台服务失败: %w", err)
	}
	defer resp.Body.Close()
	var out StartResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&out); err != nil {
		return 0, fmt.Errorf("解析 TUN 后台服务响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || !out.OK || out.PID <= 0 {
		if out.Error != "" {
			return 0, errors.New(out.Error)
		}
		return 0, fmt.Errorf("TUN 后台服务启动失败 (HTTP %d)", resp.StatusCode)
	}
	return out.PID, nil
}

// StopWorker asks the running helper daemon to terminate its privileged worker cleanly.
func StopWorker(pid int) error {
	return stopWorkerOnSocket(socketPath(DefaultDir), pid)
}

func stopWorkerOnSocket(sockPath string, pid int) error {
	payload, _ := json.Marshal(StopRequest{PID: pid})
	cli := unixHTTPClient(sockPath, 4*time.Second)
	resp, err := cli.Post("http://unix/v1/worker/stop", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// Pass every argument as data to /bin/sh -c, never interpolated into AppleScript or shell syntax.
const adminRunScript = `on run argv
set promptText to item 1 of argv
set shellCode to item 2 of argv
set cmd to "/bin/sh -c " & quoted form of shellCode & " _"
repeat with i from 3 to count of argv
set cmd to cmd & " " & quoted form of (item i of argv)
end repeat
return do shell script cmd with prompt promptText with administrator privileges
end run`

const installShellScript = `set -eu
SRC="$1"
DIR="$2"
PLIST="$3"
LABEL="$4"
META="$5"
PLIST_XML="$6"
mkdir -p "$DIR"
chown root:wheel "$DIR"
chmod 755 "$DIR"
cp -f "$SRC" "$DIR/nexa-core.tmp"
chown root:wheel "$DIR/nexa-core.tmp"
chmod 755 "$DIR/nexa-core.tmp"
xattr -d com.apple.quarantine "$DIR/nexa-core.tmp" 2>/dev/null || true
mv -f "$DIR/nexa-core.tmp" "$DIR/nexa-core"
printf '%s\n' "$META" > "$DIR/helper.json.tmp"
chown root:wheel "$DIR/helper.json.tmp"
chmod 600 "$DIR/helper.json.tmp"
mv -f "$DIR/helper.json.tmp" "$DIR/helper.json"
printf '%s\n' "$PLIST_XML" > "$PLIST.tmp"
chown root:wheel "$PLIST.tmp"
chmod 644 "$PLIST.tmp"
mv -f "$PLIST.tmp" "$PLIST"
/bin/launchctl bootout "system/$LABEL" 2>/dev/null || true
/bin/launchctl enable "system/$LABEL" 2>/dev/null || true
i=0
while ! /bin/launchctl bootstrap system "$PLIST" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 10 ]; then
    /bin/launchctl bootstrap system "$PLIST"
    break
  fi
  sleep 0.2
done
/bin/launchctl kickstart -k "system/$LABEL" 2>/dev/null || true
`

const uninstallShellScript = `set -eu
DIR="$1"
PLIST="$2"
LABEL="$3"
/bin/launchctl bootout "system/$LABEL" 2>/dev/null || true
rm -f "$PLIST"
rm -rf "$DIR"
`

func buildPlistXML(dir, label string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>helper</string>
		<string>--dir</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>`, label, filepath.Join(dir, "nexa-core"), dir, filepath.Join(dir, "helper.log"))
}

// Install installs or updates the macOS LaunchDaemon TUN helper via a single admin prompt.
func Install(selfExe string) (bool, error) {
	if real, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = real
	}
	sum, err := FileSHA256(selfExe)
	if err != nil {
		return false, fmt.Errorf("计算核心校验和失败: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false, fmt.Errorf("获取用户主目录失败: %w", err)
	}
	metaBytes, err := json.Marshal(helperMeta{
		UID:    os.Getuid(),
		Home:   home,
		SHA256: sum,
	})
	if err != nil {
		return false, err
	}
	plistXML := buildPlistXML(DefaultDir, Label)
	prompt := "Lumi 需要管理员授权以安装 TUN 后台服务（仅需一次，之后启停不再重复输入密码）"

	out, err := exec.Command("/usr/bin/osascript", "-e", adminRunScript,
		prompt, installShellScript,
		selfExe, DefaultDir, PlistPath, Label, string(metaBytes), plistXML,
	).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if isAuthCanceled(text) {
			return true, fmt.Errorf("已取消管理员授权，TUN 服务未安装")
		}
		return false, fmt.Errorf("安装 TUN 后台服务失败: %w: %s", err, text)
	}

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		st := GetStatus(selfExe)
		if st.Running && st.UpToDate {
			return false, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false, fmt.Errorf("TUN 后台服务已安装但未就绪，请检查系统登录项权限或重试")
}

// Uninstall removes the macOS LaunchDaemon TUN helper via a single admin prompt.
func Uninstall() (bool, error) {
	_ = StopWorker(0)
	prompt := "Lumi 需要管理员授权以卸载 TUN 后台服务"
	out, err := exec.Command("/usr/bin/osascript", "-e", adminRunScript,
		prompt, uninstallShellScript,
		DefaultDir, PlistPath, Label,
	).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if isAuthCanceled(text) {
			return true, fmt.Errorf("已取消管理员授权，TUN 服务未卸载")
		}
		return false, fmt.Errorf("卸载 TUN 后台服务失败: %w: %s", err, text)
	}
	return false, nil
}

func isAuthCanceled(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(text, "-128") ||
		strings.Contains(lower, "user canceled") ||
		strings.Contains(lower, "user cancelled") ||
		strings.Contains(text, "取消")
}
