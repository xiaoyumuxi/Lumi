// Package rilldns serves local DNS queries through a loopback SOCKS5 proxy.
package rilldns

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/miekg/dns"
	"nexa-core/internal/model"
)

type config struct {
	target   string
	doh      string
	strategy string
	hosts    map[string][]netip.Addr
}

func Validate(cfg model.DnsConfig) error {
	_, err := parseConfig(cfg)
	return err
}

func parseConfig(cfg model.DnsConfig) (config, error) {
	c := config{strategy: cfg.Strategy, hosts: make(map[string][]netip.Addr)}
	switch c.strategy {
	case "", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only":
	default:
		return c, fmt.Errorf("invalid DNS strategy %q", c.strategy)
	}
	for i, line := range cfg.Hosts {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if !ok || !validName(name) || err != nil || ip.Zone() != "" {
			return c, fmt.Errorf("invalid DNS hosts entry %d", i+1)
		}
		key := dns.CanonicalName(name)
		c.hosts[key] = append(c.hosts[key], ip.Unmap())
	}

	raw := strings.TrimSpace(cfg.RemoteServer)
	if raw == "" {
		raw = "https://dns.google/dns-query"
	}
	if strings.HasPrefix(raw, "https://") {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
			return c, fmt.Errorf("invalid DNS HTTPS URL")
		}
		host, port := u.Hostname(), u.Port()
		if port == "" {
			port = "443"
		}
		ip, ipErr := netip.ParseAddr(host)
		if !validPort(port, false) || ip.Zone() != "" || (ipErr != nil && !validName(host)) {
			return c, fmt.Errorf("invalid DNS HTTPS endpoint")
		}
		c.doh, c.target = raw, net.JoinHostPort(host, port)
		return c, nil
	}

	address := strings.TrimPrefix(raw, "tcp://")
	ip, err := netip.ParseAddr(address)
	port := "53"
	if err != nil {
		var host string
		host, port, err = net.SplitHostPort(address)
		if err == nil {
			ip, err = netip.ParseAddr(host)
		}
	}
	if err != nil || ip.Zone() != "" || !validPort(port, false) {
		return c, fmt.Errorf("DNS TCP upstream must be an IP with optional port")
	}
	c.target = net.JoinHostPort(ip.String(), port)
	return c, nil
}

func validName(name string) bool {
	if len(name) > 254 || name == "" || name == "." || strings.ContainsAny(name, "\\ \t\r\n") {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.') {
			return false
		}
	}
	_, ok := dns.IsDomainName(name)
	return ok
}

func validPort(port string, allowZero bool) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && (allowZero || n != 0)
}
