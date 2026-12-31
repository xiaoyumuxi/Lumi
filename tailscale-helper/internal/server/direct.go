package server

import (
	"context"
	"math/bits"
	"net/netip"
	"slices"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// Preserve traversal attempts even while the desktop has no window.
func (m *Manager) monitorPaths(watch context.Context, b Backend) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-watch.Done():
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(watch, m.statusTimeout)
			st, err := b.Status(ctx)
			cancel()
			if err == nil && st != nil {
				m.buildStatus(st)
			}
		}
	}
}

// A configured home DERP is not evidence that traffic is relayed. Only an
// actual DISCO result can confirm this. CurAddr clears the warning immediately.
type pathResult struct {
	last    time.Time
	relayed bool
	exit    bool
	failed  uint8 // last three completed DISCO rounds, not packet loss
	ips     []string
}

func confirmedRelay(r *ipnstate.PingResult) bool {
	return r != nil && r.Err == "" && (r.PeerRelay != "" || r.DERPRegionID != 0 || r.DERPRegionCode != "")
}

// A manual ping can use another address of the same dual-stack peer.
func (m *Manager) recordDirectPing(ip netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	address := ip.String()
	for target, path := range m.paths {
		if target != ip && !slices.Contains(path.ips, address) {
			continue
		}
		// Invalidate the older probe's start time before it can publish a result.
		path.last = time.Now()
		path.relayed = false
		path.failed = 0
		m.paths[target] = path
		if m.probeTarget == target && m.cancelProbe != nil {
			m.cancelProbe()
		}
		return
	}
}

// One bounded DISCO round at a time. An exit gets priority; other online
// peers rotate by oldest due time, including peers with no application traffic.
func (m *Manager) preferDirect(status *StatusResponse) string {
	status.ExitWarning = ""
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.stopCh:
		return ""
	default:
	}
	if !status.Running || m.backend == nil {
		m.paths = nil
		if m.cancelProbe != nil {
			m.cancelProbe()
		}
		return ""
	}
	now := time.Now()
	live := make(map[netip.Addr]pathResult)
	var next netip.Addr
	var oldest time.Time
	var selected bool
	warning := ""
	for i := range status.Peers {
		p := &status.Peers[i]
		p.Relayed = false
		if len(p.IPs) == 0 {
			continue
		}
		exit := p.ExitNode
		if status.ExitNode != "" {
			exit = status.ExitNode == p.ID || slices.Contains(p.IPs, status.ExitNode)
		}
		if !p.Online {
			if exit {
				status.ExitWarning = "Tailscale 出口节点离线，请检查出口设备或切换出口"
			}
			continue
		}
		// A cached endpoint isn't a successful exit probe. Check even a
		// direct exit, but don't wake already-direct ordinary peers.
		if !exit && p.CurAddr != "" {
			continue
		}
		ip, err := netip.ParseAddr(p.IPs[0])
		if err != nil {
			continue
		}
		prior := m.paths[ip]
		if prior.exit != exit {
			prior = pathResult{exit: exit}
			if m.probeTarget == ip && m.cancelProbe != nil {
				m.cancelProbe()
			}
		}
		// After a long gap (e.g. resume), scheduling a new round must not
		// make the old failures look recent again.
		if exit && now.Sub(prior.last) >= 90*time.Second {
			prior.failed = 0
		}
		if p.CurAddr != "" {
			prior.relayed = false
		}
		prior.ips = p.IPs
		live[ip] = prior
		p.Relayed = prior.relayed
		if exit && p.Relayed {
			warning = "Tailscale 出口节点 " + ip.String() + " 正在使用中继，延迟可能较高。"
		}
		if exit && bits.OnesCount8(prior.failed) >= 2 {
			status.ExitWarning = "Tailscale 出口链路不稳定，近期多次探测失败"
		}
		interval := 5 * time.Minute
		if exit {
			interval = 20 * time.Second
		} else if p.Active {
			interval = time.Minute
		}
		due := prior.last.Add(interval)
		if !now.Before(due) && (!next.IsValid() || (exit && !selected) || (exit == selected && due.Before(oldest))) {
			next, oldest, selected = ip, due, exit
		}
	}
	m.paths = live
	if _, present := live[m.probeTarget]; !present && m.cancelProbe != nil {
		m.cancelProbe()
	}
	if next.IsValid() && !m.probing && now.Sub(m.lastProbe) >= 5*time.Second {
		m.probing = true
		m.lastProbe = now
		prior := live[next]
		prior.last = now
		live[next] = prior
		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		m.probeTarget, m.cancelProbe = next, cancel
		go m.probePath(ctx, m.backend, next, now)
	}
	return warning
}

func (m *Manager) probePath(ctx context.Context, b Backend, ip netip.Addr, started time.Time) {
	var relayed, failed bool
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.probing = false
		if p, ok := m.paths[ip]; ok && p.last == started && ctx.Err() != context.Canceled {
			p.failed = (p.failed << 1) & 7
			if failed || ctx.Err() == context.DeadlineExceeded {
				p.failed |= 1
			} else {
				p.relayed = relayed
			}
			m.paths[ip] = p
		}
		m.cancelProbe()
		m.cancelProbe = nil
		m.probeTarget = netip.Addr{}
	}()
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-m.stopCh:
				return
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		if ctx.Err() != nil {
			return
		}
		result, err := b.Ping(ctx, ip, tailcfg.PingDisco)
		if err != nil || !confirmedRelay(result) {
			failed = err != nil || result == nil || result.Err != "" || result.Endpoint == ""
			return
		}
	}
	relayed = true
}
