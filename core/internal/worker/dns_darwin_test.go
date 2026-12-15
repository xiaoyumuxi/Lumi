//go:build darwin && !ios

package worker

import (
	"net/netip"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestTailscaleBootstrapDNS(t *testing.T) {
	const ipv4Only = option.DomainStrategy(C.DomainStrategyIPv4Only)
	const preferIPv4 = option.DomainStrategy(C.DomainStrategyPreferIPv4)
	for _, tc := range []struct {
		name string
		want option.DomainStrategy
	}{
		{"endpoint", preferIPv4}, {"inherited", preferIPv4},
		{"explicit", ipv4Only}, {"legacy", 0}, {"detour", 0},
		{"custom control", 0}, {"mixed only", 0}, {"dual stack", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := &option.TailscaleEndpointOptions{}
			ts.DomainResolver = &option.DomainResolveOptions{Server: "bootstrap", DisableCache: true}
			tun := &option.TunInboundOptions{AutoRoute: true, DNSMode: "native", Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}}
			opts := option.Options{
				DNS:       &option.DNSOptions{},
				Route:     &option.RouteOptions{DefaultDomainResolver: &option.DomainResolveOptions{Server: "default"}},
				Endpoints: []option.Endpoint{{Type: C.TypeTailscale, Options: ts}},
				Inbounds:  []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: tun}},
			}
			opts.DNS.Strategy = ipv4Only
			switch tc.name {
			case "inherited":
				ts.DomainResolver = nil
			case "explicit":
				ts.DomainResolver.Strategy = ipv4Only
			case "legacy":
				ts.DomainStrategy = ipv4Only
			case "detour":
				ts.Detour = "proxy"
			case "custom control":
				ts.ControlURL = "https://control.example"
			case "mixed only":
				opts.Inbounds = nil
			case "dual stack":
				opts.DNS.Strategy = option.DomainStrategy(C.DomainStrategyPreferIPv6)
			}
			original := opts.DNS.Strategy
			prepareTailscaleDNS(opts)
			if opts.DNS.Strategy != original || opts.Route.DefaultDomainResolver.Strategy != 0 {
				t.Fatal("changed shared DNS policy")
			}
			r := ts.DomainResolver
			if r == nil || r.Strategy != tc.want {
				t.Fatalf("resolver = %+v, want strategy %v", r, tc.want)
			}
			if tc.name == "inherited" {
				if r.Server != "default" {
					t.Fatal("lost inherited server")
				}
			} else if r.Server != "bootstrap" || !r.DisableCache {
				t.Fatal("lost endpoint resolver options")
			}
		})
	}
}
