//go:build darwin && !ios

package worker

import (
	"strings"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"nexa-core/internal/tundns"
)

// RFC 6762 local/link-local zone apexes that macOS mDNSResponder probes via
// unicast SOA whenever a synthetic DNS resolver is registered in SCDynamicStore.
var darwinMDNSApexZones = []string{
	"local",
	"254.169.in-addr.arpa",
	"8.e.f.ip6.arpa",
	"9.e.f.ip6.arpa",
	"a.e.f.ip6.arpa",
	"b.e.f.ip6.arpa",
}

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

// prepareLocalDNS prevents a darwin mDNSResponder query loop when TUN DNS
// takeover is active. macOS probes the unicast TUN resolver with `local. IN SOA`
// (and link-local reverse zone SOA); sing-box's darwin local transport leaves
// mdns.IsLocalDomain queries unscoped and sends them back to mDNSResponder,
// causing 5-9s timeouts. Answering the bare zone apexes with NXDOMAIN satisfies
// RFC 6762 immediately while leaving normal `*.local` multicast lookups intact.
func prepareLocalDNS(opts option.Options) {
	if opts.DNS == nil {
		return
	}
	if servers, err := tundns.Servers(opts.Inbounds); err != nil || len(servers) == 0 {
		return
	}
	if hasExplicitLocalRule(opts.DNS.Rules) {
		return
	}
	nxdomain := option.DNSRCode(mDNS.RcodeNameError)
	rule := option.DNSRule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultDNSRule{
			RawDefaultDNSRule: option.RawDefaultDNSRule{
				Inbound: badoption.Listable[string]{"tun-in"},
				Domain:  badoption.Listable[string](append([]string(nil), darwinMDNSApexZones...)),
			},
			DNSRuleAction: option.DNSRuleAction{
				Action: C.RuleActionTypePredefined,
				PredefinedOptions: option.DNSRouteActionPredefined{
					Rcode: &nxdomain,
				},
			},
		},
	}
	opts.DNS.Rules = append([]option.DNSRule{rule}, opts.DNS.Rules...)
}

func hasExplicitLocalRule(rules []option.DNSRule) bool {
	for _, r := range rules {
		if r.Type != C.RuleTypeDefault && r.Type != "" {
			continue
		}
		for _, d := range r.DefaultOptions.Domain {
			if strings.EqualFold(strings.Trim(d, "."), "local") {
				return true
			}
		}
		for _, s := range r.DefaultOptions.DomainSuffix {
			if strings.EqualFold(strings.Trim(s, "."), "local") {
				return true
			}
		}
	}
	return false
}

func startDNS(inbounds []option.Inbound, instance *box.Box) (dnsSession, error) {
	servers, err := tundns.Servers(inbounds)
	if err != nil || len(servers) == 0 {
		return dnsSession{}, err
	}
	stop, failed, err := tundns.Start(servers, instance.Network().InterfaceMonitor())
	return dnsSession{stop: stop, failed: failed}, err
}
