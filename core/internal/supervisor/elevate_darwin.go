//go:build darwin

package supervisor

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func needsElevationForTun() bool {
	return os.Geteuid() != 0
}

// Pass arguments as data, not AppleScript source. Only the worker runs as root.
// Do not open user-controlled log paths from the privileged shell.
const workerScript = `on run argv
set cmd to ""
repeat with arg in argv
set cmd to cmd & quoted form of (contents of arg) & " "
end repeat
return do shell script (cmd & "</dev/null >/dev/null 2>&1 & echo $!") with prompt "Nexa 需要管理员授权以启动 TUN 内核" with administrator privileges
end run`

func spawnElevatedWorker(selfExe, configPath, ipcAddr, _ string) (int, bool, error) {
	out, err := exec.Command("/usr/bin/osascript", "-e", workerScript,
		selfExe, "worker", "--config", configPath, "--ipc", ipcAddr).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if strings.Contains(text, "-128") || strings.Contains(strings.ToLower(text), "user canceled") || strings.Contains(text, "取消") {
			return 0, true, fmt.Errorf("已取消管理员授权，TUN 模式未开启")
		}
		return 0, false, fmt.Errorf("TUN 授权失败: %w: %s", err, text)
	}
	pid, err := strconv.Atoi(text)
	if err != nil || pid <= 0 {
		return 0, false, fmt.Errorf("无效的 TUN 内核 PID: %q", text)
	}
	return pid, false, nil
}
