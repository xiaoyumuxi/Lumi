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
	return EnableWithBypass(host, port, nil)
}

// EnableWithBypass sets macOS manual proxies and bypass domains on active network services.
func EnableWithBypass(host string, port int, bypass []string) error {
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
			{"-setautoproxystate", svc, "off"},
			{"-setwebproxy", svc, host, portStr},
			{"-setsecurewebproxy", svc, host, portStr},
			{"-setsocksfirewallproxy", svc, host, portStr},
			{"-setwebproxystate", svc, "on"},
			{"-setsecurewebproxystate", svc, "on"},
			{"-setsocksfirewallproxystate", svc, "on"},
		}
		if len(bypass) > 0 {
			args := append([]string{"-setproxybypassdomains", svc}, bypass...)
			cmds = append(cmds, args)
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

// EnablePAC configures macOS Auto Proxy Configuration (PAC) URL and disables manual proxies.
func EnablePAC(pacURL string) error {
	services, err := listServices()
	if err != nil {
		return err
	}
	if len(services) == 0 {
		return fmt.Errorf("no active network services")
	}
	var applied int
	var lastErr error
	for _, svc := range services {
		cmds := [][]string{
			{"-setwebproxystate", svc, "off"},
			{"-setsecurewebproxystate", svc, "off"},
			{"-setsocksfirewallproxystate", svc, "off"},
			{"-setautoproxyurl", svc, pacURL},
			{"-setautoproxystate", svc, "on"},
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

// Matches checks whether at least one active macOS network service still has
// Lumi's expected proxy configuration enabled (used by System Proxy Guard).
func Matches(host string, port int, mode, pacURL string) bool {
	services, err := listServices()
	if err != nil || len(services) == 0 {
		return true // avoid thrashing if networksetup is unavailable
	}
	portStr := strconv.Itoa(port)
	for _, svc := range services {
		if mode == "pac" {
			out, err := exec.Command("networksetup", "-getautoproxyurl", svc).Output()
			if err != nil {
				continue
			}
			text := string(out)
			if !strings.Contains(text, "Enabled: Yes") || !strings.Contains(text, pacURL) {
				return false
			}
		} else {
			out, err := exec.Command("networksetup", "-getwebproxy", svc).Output()
			if err != nil {
				continue
			}
			text := string(out)
			if !strings.Contains(text, "Enabled: Yes") || !strings.Contains(text, "Server: "+host) || !strings.Contains(text, "Port: "+portStr) {
				return false
			}
		}
	}
	return true
}

// Clear disables macOS HTTP, HTTPS, SOCKS5, and PAC proxies across network services.
func Clear() error {
	services, err := listServices()
	if err != nil {
		return err
	}
	var lastErr error
	for _, svc := range services {
		for _, flag := range []string{"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate", "-setautoproxystate"} {
			if out, e := exec.Command("networksetup", flag, svc, "off").CombinedOutput(); e != nil {
				lastErr = fmt.Errorf("networksetup %s %s: %w (%s)", flag, svc, e, strings.TrimSpace(string(out)))
			}
		}
	}
	return lastErr
}
