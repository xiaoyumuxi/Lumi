//go:build darwin

package supervisor

import (
	"fmt"
	"os"
	"path/filepath"

	"nexa-core/internal/model"
	"nexa-core/internal/storage"
	"nexa-core/internal/tunhelper"
)

func needsElevationForTun() bool {
	return os.Geteuid() != 0
}

// spawnElevatedWorker never prompts for a password. It delegates exclusively to
// the installed macOS LaunchDaemon TUN helper over its root-protected Unix socket.
// Password prompts only happen explicitly when installing or uninstalling the TUN service.
func spawnElevatedWorker(selfExe, configPath, ipcAddr, _ string) (int, bool, error) {
	st := tunhelper.GetStatus(selfExe)
	if !st.Running || !st.UpToDate {
		if st.Installed {
			return 0, false, fmt.Errorf("TUN 后台服务未运行或版本已更新，请在「设置 → 代理与 TUN 网络」中点击更新 TUN 服务（仅需一次授权）")
		}
		return 0, false, fmt.Errorf("TUN 后台服务尚未安装，请在「设置 → 代理与 TUN 网络」中安装 TUN 服务（仅需一次授权）")
	}
	cfgBytes, err := os.ReadFile(configPath)
	if err != nil {
		return 0, false, fmt.Errorf("读取编译配置失败: %w", err)
	}
	tsCfg, err := storage.ReadTailscale(filepath.Dir(configPath))
	if err != nil {
		return 0, false, fmt.Errorf("读取 Tailscale 配置失败: %w", err)
	}
	pid, err := tunhelper.StartWorker(cfgBytes, tsCfg, ipcAddr)
	if err != nil {
		return 0, false, err
	}
	return pid, false, nil
}

func stopElevatedWorker(pid int) {
	_ = tunhelper.StopWorker(pid)
}

func tunServiceStatus(selfExe string) model.TunServiceStatus {
	st := tunhelper.GetStatus(selfExe)
	return model.TunServiceStatus{
		Supported: st.Supported,
		Installed: st.Installed,
		Running:   st.Running,
		UpToDate:  st.UpToDate,
	}
}

func installTunService(selfExe string) (bool, error) {
	return tunhelper.Install(selfExe)
}

func uninstallTunService() (bool, error) {
	return tunhelper.Uninstall()
}
