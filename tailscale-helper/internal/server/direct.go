package server

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// Preserve traversal attempts even while the desktop has no window.
func (m *Manager) monitorPaths(watch context.Context, b Backend) {
	ticker := time.NewTicker(30 * time.Second)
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
		m.paths[target] = path
		if m.probeTarget == target && m.cancelProbe != nil {
			m.cancelProbe()
		}
		return
	}
}

// At most one active probe per helper. Probe the selected exit first, then
// rotate through active peers. Never wait for NAT traversal on the data path.
func (m *Manager) preferDirect(status StatusResponse) string {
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
		if len(p.IPs) == 0 || !p.Online || p.CurAddr != "" {
			continue
		}
		exit := p.ExitNode
		if status.ExitNode != "" {
			exit = status.ExitNode == p.ID || slices.Contains(p.IPs, status.ExitNode)
		}
		if !exit && !p.Active {
			continue
		}
		ip, err := netip.ParseAddr(p.IPs[0])
		if err != nil {
			continue
		}
		prior := m.paths[ip]
		prior.ips = p.IPs
		live[ip] = prior
		p.Relayed = prior.relayed
		if exit && p.Relayed {
			warning = "Tailscale 出口节点 " + ip.String() + " 正在使用中继，延迟可能较高。"
		}
		if now.Sub(prior.last) >= time.Minute && (!next.IsValid() || (exit && !selected) || (exit == selected && prior.last.Before(oldest))) {
			next, oldest, selected = ip, prior.last, exit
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
	relayed := false
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.probing = false
		m.cancelProbe()
		m.cancelProbe = nil
		m.probeTarget = netip.Addr{}
		if p, ok := m.paths[ip]; ok && p.last == started {
			p.relayed = relayed
			m.paths[ip] = p
		}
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
			return
		}
	}
	relayed = true
}
