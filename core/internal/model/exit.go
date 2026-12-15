package model

import "strings"

// ResolveExitPeer accepts legacy names only when unambiguous. Persist the IP,
// but use the stable ID for live preference changes.
func (s TailscaleStatus) ResolveExitPeer(target string) (TailscalePeerInfo, bool) {
	var match TailscalePeerInfo
	count := 0
	for _, p := range s.Peers {
		if target == "" || p.Self || (!p.ExitNodeOption && !p.ExitNode) || p.StableID == "" {
			continue
		}
		if p.IP == "" {
			p.IP = p.IPv6
		}
		if p.IP == "" || (s.Self != nil && (p.StableID == s.Self.StableID || p.IP == s.Self.IP || p.IP == s.Self.IPv6)) {
			continue
		}
		if target == p.StableID || target == p.IP || target == p.IPv6 || strings.EqualFold(target, p.Name) || strings.EqualFold(target, p.FQDN) {
			match = p
			count++
		}
	}
	return match, count == 1
}
