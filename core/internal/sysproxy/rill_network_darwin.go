//go:build darwin && !ios

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type rillNetwork func(...string) (string, error)

func runRillNetwork(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/networksetup", args...)
	cmd.WaitDelay = time.Second
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return "", fmt.Errorf("networksetup %s: %w", args[0], err)
	}
	return string(out), nil
}

func rillText(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		!strings.HasPrefix(s, "-") && strings.IndexFunc(s, unicode.IsControl) < 0
}

func rillServiceName(s string) bool {
	return rillText(s) && !strings.HasPrefix(s, "*")
}

func (run rillNetwork) services() ([]string, error) {
	out, err := run("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if lines[0] != "An asterisk (*) denotes that a network service is disabled." {
		return nil, errors.New("unknown network service list")
	}
	var services []string
	seen := make(map[string]bool)
	for _, name := range lines[1:] {
		if strings.HasPrefix(name, "*") {
			continue
		}
		if !rillServiceName(name) || seen[name] {
			return nil, errors.New("invalid or duplicate network service")
		}
		seen[name] = true
		services = append(services, name)
	}
	if len(services) == 0 {
		return nil, errors.New("no active network services")
	}
	return services, nil
}

var (
	rillManual = regexp.MustCompile(`^Enabled: (Yes|No)\nServer: ?([^\n]*)\nPort: ([0-9]+)\nAuthenticated Proxy Enabled: (0|1|Yes|No)\n?$`)
	rillPACOff = regexp.MustCompile(`^URL: ?[^\n]*\nEnabled: No\n?$`)
	rillDomain = regexp.MustCompile(`^[a-zA-Z0-9_.*:/%<>\[\]-]+$`)
)

func (run rillNetwork) conflicts(name string) error {
	for _, flag := range []string{"-getwebproxy", "-getsecurewebproxy", "-getautoproxyurl", "-getproxyautodiscovery"} {
		out, err := run(flag, name)
		if err != nil {
			return err
		}
		var off bool
		switch flag {
		case "-getautoproxyurl":
			off = rillPACOff.MatchString(out)
		case "-getproxyautodiscovery":
			off = strings.TrimSuffix(out, "\n") == "Auto Proxy Discovery: Off"
		default:
			m := rillManual.FindStringSubmatch(out)
			off = m != nil && m[1] == "No" && (m[4] == "0" || m[4] == "No")
		}
		if !off {
			return fmt.Errorf("%s: conflicting or unknown proxy (%s)", name, flag)
		}
	}
	return nil
}

type rillSOCKS struct {
	Enabled bool
	Host    string
	Port    int
}

func (s rillSOCKS) valid() bool {
	// networksetup has no documented operation to remove a stored endpoint.
	// Turning it off alone would leave our address in a previously unset slot.
	return rillText(s.Host) && !strings.EqualFold(s.Host, "Empty") &&
		!strings.ContainsAny(s.Host, " *<>/") && rillDomain.MatchString(s.Host) && s.Port > 0 && s.Port <= 65535
}

func (run rillNetwork) socks(name string) (rillSOCKS, error) {
	out, err := run("-getsocksfirewallproxy", name)
	if err != nil {
		return rillSOCKS{}, err
	}
	m := rillManual.FindStringSubmatch(out)
	if m != nil && (m[4] == "0" || m[4] == "No") {
		port, err := strconv.Atoi(m[3])
		s := rillSOCKS{m[1] == "Yes", m[2], port}
		if err == nil && s.valid() {
			return s, nil
		}
	}
	return rillSOCKS{}, fmt.Errorf("%s: authenticated or unrestorable SOCKS proxy", name)
}

func rillDomainsValid(domains []string) bool {
	for _, domain := range domains {
		if !rillText(domain) || !rillDomain.MatchString(domain) || strings.EqualFold(domain, "Empty") {
			return false
		}
	}
	return true
}

func (run rillNetwork) domains(name string) ([]string, error) {
	out, err := run("-getproxybypassdomains", name)
	if err != nil {
		return nil, err
	}
	out = strings.TrimSuffix(out, "\n")
	if out == "There aren't any bypass domains set on "+name+"." {
		return nil, nil
	}
	items := strings.Split(out, "\n")
	if !rillDomainsValid(items) {
		return nil, fmt.Errorf("%s: unknown proxy bypass configuration", name)
	}
	return items, nil
}

func (run rillNetwork) set(args ...string) error {
	out, err := run(args...)
	if err == nil && strings.TrimSpace(out) != "" {
		return fmt.Errorf("unexpected networksetup response to %s", args[0])
	}
	return err
}

func (run rillNetwork) setSOCKS(name string, s rillSOCKS) error {
	// -setsocksfirewallproxy also enables the proxy.
	return run.set("-setsocksfirewallproxy", name, s.Host, strconv.Itoa(s.Port), "off")
}

func (run rillNetwork) setDomains(name string, domains []string) error {
	if len(domains) == 0 {
		domains = []string{"Empty"}
	}
	return run.set(append([]string{"-setproxybypassdomains", name}, domains...)...)
}
