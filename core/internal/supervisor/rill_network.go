package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"nexa-core/internal/model"
	"nexa-core/internal/rilldns"
	"nexa-core/internal/rilltun"
	"nexa-core/internal/sysproxy"
)

// Managed under Supervisor.mu. Neither the engine nor its modules need OS privileges.
type rillNetwork struct {
	dns, tun io.Closer
	dnsAddr  string
	proxy    bool
	acquire  func(string, int, string) error
	release  func(string) error
}

func (n *rillNetwork) restore(dir string) error {
	release := n.release
	if release == nil {
		release = sysproxy.ReleaseRill
	}
	if err := release(dir); err != nil {
		return fmt.Errorf("Rill: restoring SOCKS settings: %w", err)
	}
	n.proxy = false
	return nil
}

func (n *rillNetwork) close(dir string) error {
	var err error
	if n.proxy {
		err = n.restore(dir)
	}
	if n.tun != nil {
		err = errors.Join(err, n.tun.Close())
		n.tun = nil
	}
	if n.dns != nil {
		err = errors.Join(err, n.dns.Close())
		n.dns = nil
		n.dnsAddr = ""
	}
	return err
}

func tunDescriptor() (int, error) {
	fd, err := strconv.Atoi(os.Getenv("LUMI_RILL_TUN_FD"))
	if err != nil || fd < 3 || runtime.GOOS != "darwin" {
		return 0, errors.New("Rill TUN requires a platform-provided macOS utun descriptor")
	}
	return fd, nil
}

func dnsListen() (string, error) {
	addr, ok := os.LookupEnv("LUMI_RILL_DNS_LISTEN")
	if !ok {
		addr = "127.0.0.1:1053"
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap.Addr().String() != "127.0.0.1" || ap.Port() < 1024 {
		return "", errors.New("Rill DNS requires 127.0.0.1 and an unprivileged port")
	}
	return ap.String(), nil
}

func bootstrapServer(server string) (string, error) {
	server = strings.TrimPrefix(server, "udp://")
	if ip, err := netip.ParseAddr(server); err == nil {
		return netip.AddrPortFrom(ip, 53).String(), nil
	}
	if addr, err := netip.ParseAddrPort(server); err == nil && addr.Port() > 0 {
		return addr.String(), nil
	}
	return "", errors.New("Rill bootstrap DNS requires a numeric IP or IP:port")
}

func validateNetwork(st model.Settings) error {
	if st.SystemProxy && (runtime.GOOS != "darwin" || st.SystemProxyMode != "manual" || os.Getenv("LUMI_RILL_SYSTEM_PROXY") != "1") {
		return errors.New("Rill system proxy requires manual mode on macOS and LUMI_RILL_SYSTEM_PROXY=1")
	}
	if st.TunMode {
		if _, err := tunDescriptor(); err != nil {
			return err
		}
		if st.TunMtu < 1280 || st.TunMtu > 65535 {
			return errors.New("invalid Rill TUN MTU")
		}
	}
	if st.FakeIP {
		return errors.New("Rill FakeIP is not supported")
	}
	if !st.Dns.Override {
		return nil
	}
	if err := rilldns.Validate(st.Dns); err != nil {
		return err
	}
	addr, err := dnsListen()
	if err != nil {
		return err
	}
	if st.Dns.DirectServer != "" {
		boot, err := bootstrapServer(st.Dns.DirectServer)
		if err != nil {
			return err
		}
		if boot == addr {
			return errors.New("Rill bootstrap DNS loop")
		}
	}
	return nil
}

// Resolve only the upstream node outside the proxy. The node's TLS name is unchanged.
func resolveRillNode(n *rillNode, cfg model.DnsConfig) error {
	if !cfg.Override || cfg.DirectServer == "" || net.ParseIP(n.server) != nil {
		return nil
	}
	addr, err := bootstrapServer(cfg.DirectServer)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	family := "ip"
	if cfg.Strategy == "ipv4_only" {
		family = "ip4"
	} else if cfg.Strategy == "ipv6_only" {
		family = "ip6"
	}
	ips, err := r.LookupNetIP(ctx, family, strings.TrimSuffix(n.server, ".")+".")
	if err != nil || len(ips) == 0 {
		return errors.New("Rill bootstrap DNS failed")
	}
	chosen := ips[0].Unmap()
	for _, candidate := range ips {
		ip := candidate.Unmap()
		if cfg.Strategy == "prefer_ipv4" && ip.Is4() || cfg.Strategy == "prefer_ipv6" && ip.Is6() {
			chosen = ip
			break
		}
	}
	n.server = chosen.String()
	return nil
}

// Start only after a PID-matched worker health check. Never fall back to another driver.
func (n *rillNetwork) start(dir string, st model.Settings) (err error) {
	if err = validateNetwork(st); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, n.close(dir))
		}
	}()
	if st.Dns.Override {
		addr, e := dnsListen()
		if e != nil {
			return e
		}
		dns, e := rilldns.Start(st.Dns, st.MixedPort, addr)
		if e != nil {
			return fmt.Errorf("Rill DNS: %w", e)
		}
		n.dns = dns
		n.dnsAddr = dns.Addr()
	}
	if st.TunMode {
		fd, e := tunDescriptor()
		if e != nil {
			return e
		}
		tun, e := rilltun.Start(fd, st.TunMtu, st.MixedPort, n.dnsAddr)
		if e != nil {
			return fmt.Errorf("Rill TUN: %w", e)
		}
		n.tun = tun
	}
	if st.SystemProxy {
		acquire := n.acquire
		if acquire == nil {
			acquire = sysproxy.AcquireRill
		}
		n.proxy = true
		if err = acquire(dir, st.MixedPort, st.SystemProxyBypass); err != nil {
			return fmt.Errorf("Rill SOCKS: %w", err)
		}
	}
	return nil
}
