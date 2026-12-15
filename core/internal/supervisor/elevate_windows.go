//go:build windows

package supervisor

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"nexa-core/internal/model"
)

func needsElevationForTun() bool {
	// `net session` succeeds only when running with Administrator privileges on Windows.
	err := exec.Command("net", "session").Run()
	return err != nil
}

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// spawnElevatedWorker triggers the native Windows UAC prompt via PowerShell Start-Process -Verb RunAs.
func spawnElevatedWorker(selfExe, configPath, ipcAddr, crashLogPath string) (int, bool, error) {
	argList := fmt.Sprintf(
		"@('worker', '--config', %s, '--ipc', %s, '--crash-log', %s)",
		psQuote(configPath),
		psQuote(ipcAddr),
		psQuote(crashLogPath),
	)
	ps := fmt.Sprintf(
		"$p = Start-Process -FilePath %s -ArgumentList %s -Verb RunAs -WindowStyle Hidden -PassThru; Write-Output $p.Id",
		psQuote(selfExe),
		argList,
	)
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	out, err := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "canceled") || strings.Contains(lower, "cancelled") || strings.Contains(trimmed, "取消") {
			return 0, true, fmt.Errorf("已取消 UAC 管理员授权，TUN 模式未开启")
		}
		return 0, false, fmt.Errorf("Windows UAC 提权失败: %s", trimmed)
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return 0, false, fmt.Errorf("未获取到提权后的内核进程 PID")
	}
	pid, err := strconv.Atoi(fields[len(fields)-1])
	if err != nil || pid <= 0 {
		return 0, false, fmt.Errorf("解析提权进程 PID 失败: %q", trimmed)
	}
	return pid, false, nil
}

func stopElevatedWorker(_ int) {}

func tunServiceStatus(_ string) model.TunServiceStatus {
	return model.TunServiceStatus{}
}

func installTunService(_ string) (bool, error) {
	return false, fmt.Errorf("当前平台无需单独安装 TUN 后台服务")
}

func uninstallTunService() (bool, error) {
	return false, fmt.Errorf("当前平台不支持卸载 TUN 后台服务")
}
