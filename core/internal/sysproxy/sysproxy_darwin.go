//go:build darwin

package sysproxy

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

func listServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, fmt.Errorf("listallnetworkservices: %w", err)
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

// Enable sets macOS HTTP, HTTPS, and SOCKS5 proxies on active network services.
func Enable(host string, port int) error {
	services, err := listServices()
	if err != nil {
		return err
	}
	if len(services) == 0 {
		return fmt.Errorf("no active network services")
	}
	portStr := strconv.Itoa(port)
	var applied int
	var lastErr error
	for _, svc := range services {
		cmds := [][]string{
			{"-setwebproxy", svc, host, portStr},
			{"-setsecurewebproxy", svc, host, portStr},
			{"-setsocksfirewallproxy", svc, host, portStr},
			{"-setwebproxystate", svc, "on"},
			{"-setsecurewebproxystate", svc, "on"},
			{"-setsocksfirewallproxystate", svc, "on"},
		}
		ok := true
		for _, args := range cmds {
			if out, e := exec.Command("networksetup", args...).CombinedOutput(); e != nil {
				lastErr = fmt.Errorf("networksetup %s: %w (%s)", svc, e, strings.TrimSpace(string(out)))
				ok = false
				break
			}
		}
		if ok {
			applied++
		}
	}
	if applied == 0 && lastErr != nil {
		return lastErr
	}
	return nil
}

// Clear disables macOS HTTP, HTTPS, and SOCKS5 proxies across network services.
func Clear() error {
	services, err := listServices()
	if err != nil {
		return err
	}
	var lastErr error
	for _, svc := range services {
		for _, flag := range []string{"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"} {
			if out, e := exec.Command("networksetup", flag, svc, "off").CombinedOutput(); e != nil {
				lastErr = fmt.Errorf("networksetup %s %s: %w (%s)", flag, svc, e, strings.TrimSpace(string(out)))
			}
		}
	}
	return lastErr
}
