//go:build darwin && !ios

package worker

import (
	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"nexa-core/internal/tundns"
)

// An IPv4-only TUN policy need not constrain the physical uplink. With only
// A records sing-box tries control addresses serially, leaving tsnet in
// NoState if IPv4 stalls. Keep the chosen resolver and IPv4 preference, but
// allow the direct endpoint dialer to race IPv6. Never change client DNS.
func prepareTailscaleDNS(opts option.Options) {
	if opts.DNS == nil || opts.DNS.Strategy != option.DomainStrategy(C.DomainStrategyIPv4Only) {
		return
	}
	if servers, err := tundns.Servers(opts.Inbounds); err != nil || len(servers) == 0 {
		return
	}
	for _, ep := range opts.Endpoints {
		ts, ok := ep.Options.(*option.TailscaleEndpointOptions)
		if !ok || ts.Detour != "" || ts.Inet4BindAddress != nil || ts.DomainStrategy != 0 {
			continue
		}
		if ts.ControlURL != "" && ts.ControlURL != "https://controlplane.tailscale.com" {
			continue
		}
		resolver := ts.DomainResolver
		if resolver == nil && opts.Route != nil {
			resolver = opts.Route.DefaultDomainResolver
		}
		if resolver != nil && resolver.Server != "" && resolver.Strategy == 0 {
			bootstrap := *resolver
			bootstrap.Strategy = option.DomainStrategy(C.DomainStrategyPreferIPv4)
			ts.DomainResolver = &bootstrap
		}
	}
}

func startDNS(inbounds []option.Inbound, instance *box.Box) (dnsSession, error) {
	servers, err := tundns.Servers(inbounds)
	if err != nil || len(servers) == 0 {
		return dnsSession{}, err
	}
	stop, failed, err := tundns.Start(servers, instance.Network().InterfaceMonitor())
	return dnsSession{stop: stop, failed: failed}, err
}
