package supervisor

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"nexa-core/internal/model"
)

func vpnWarnings(list string) []string {
	warnings := []string{}
	for _, line := range strings.Split(list, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		if !strings.HasPrefix(line, "(Connected)") {
			continue
		}
		_, rest, ok := strings.Cut(line, `"`)
		name, _, closed := strings.Cut(rest, `"`)
		if ok && closed && name != "" && !strings.EqualFold(name, "Nexa") {
			warnings = append(warnings, "其他 VPN 已连接："+name+"，可能与 TUN 路由冲突")
		}
	}
	return warnings
}

func portWarnings(list string, settings model.Settings, ipc string) []string {
	_, raw, _ := net.SplitHostPort(ipc)
	ipcPort, _ := strconv.Atoi(raw)
	mixed, api := settings.MixedPort, settings.ApiPort
	if mixed <= 0 {
		mixed = 7890
	}
	if api <= 0 {
		api = 9090
	}
	listening := map[int]bool{}
	for _, line := range strings.Split(list, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.HasPrefix(fields[0], "tcp") || fields[5] != "LISTEN" {
			continue
		}
		addr := fields[3]
		i := strings.LastIndexByte(addr, '.')
		if i < 0 {
			continue
		}
		host := addr[:i]
		port, err := strconv.Atoi(addr[i+1:])
		if err == nil && (host == "*" || host == "127.0.0.1" || host == "0.0.0.0" || (settings.AllowLan && port == mixed)) {
			listening[port] = true
		}
	}
	var warnings []string
	seen := map[int]string{}
	for _, p := range []struct {
		name string
		port int
	}{{"Mixed", mixed}, {"API", api}, {"IPC", ipcPort}} {
		if p.port <= 0 {
			continue
		}
		if other := seen[p.port]; other != "" {
			warnings = append(warnings, fmt.Sprintf("%s 与 %s 端口重复：%d", other, p.name, p.port))
		} else if listening[p.port] {
			warnings = append(warnings, fmt.Sprintf("%s 端口 %d 已被占用", p.name, p.port))
		}
		seen[p.port] = p.name
	}
	return warnings
}

// Read the kernel's listener table rather than probing ports with connections.
func systemWarnings(settings model.Settings, ipc string, checkPorts bool) []string {
	if runtime.GOOS != "darwin" {
		return []string{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	vpn, _ := exec.CommandContext(ctx, "/usr/sbin/scutil", "--nc", "list").Output()
	warnings := vpnWarnings(string(vpn))
	if checkPorts {
		out, _ := exec.CommandContext(ctx, "/usr/sbin/netstat", "-an", "-p", "tcp").Output()
		warnings = append(warnings, portWarnings(string(out), settings, ipc)...)
	}
	return warnings
}

type warningCache struct {
	mu         sync.Mutex
	until      time.Time
	settings   model.Settings
	checkPorts bool
	values     []string
	read       func(model.Settings, string, bool) []string
}

func (c *warningCache) get(settings model.Settings, ipc, state string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A starting or running worker may already own all three listeners.
	checkPorts := state == "error" || state == "stopped"
	if time.Now().After(c.until) || !reflect.DeepEqual(c.settings, settings) || c.checkPorts != checkPorts {
		c.values = c.read(settings, ipc, checkPorts)
		c.settings, c.checkPorts = settings, checkPorts
		c.until = time.Now().Add(3 * time.Second)
	}
	return append([]string{}, c.values...)
}
