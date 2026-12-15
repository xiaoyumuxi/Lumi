//go:build darwin && !ios

package worker

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	mDNS "github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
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

func TestPrepareLocalDNS(t *testing.T) {
	tun := &option.TunInboundOptions{
		AutoRoute: true,
		DNSMode:   "native",
		Address:   []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
	}

	t.Run("prepends NXDOMAIN rule for mDNS apex zones on TUN", func(t *testing.T) {
		opts := option.Options{
			DNS:      &option.DNSOptions{},
			Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: tun}},
		}
		prepareLocalDNS(opts)
		if len(opts.DNS.Rules) != 1 {
			t.Fatalf("expected 1 rule, got %d", len(opts.DNS.Rules))
		}
		r := opts.DNS.Rules[0]
		if !r.IsValid() || r.DefaultOptions.Action != C.RuleActionTypePredefined {
			t.Fatalf("invalid rule: %+v", r)
		}
		if r.DefaultOptions.PredefinedOptions.Rcode.Build() != mDNS.RcodeNameError {
			t.Fatalf("expected NXDOMAIN, got %v", r.DefaultOptions.PredefinedOptions.Rcode)
		}
		if !slices.Equal([]string(r.DefaultOptions.Inbound), []string{"tun-in"}) {
			t.Fatalf("unexpected inbound: %v", r.DefaultOptions.Inbound)
		}
		if !slices.Contains([]string(r.DefaultOptions.Domain), "local") {
			t.Fatalf("missing local domain: %v", r.DefaultOptions.Domain)
		}
		// Ensure round-trip through sing-box extended JSON unmarshaler succeeds.
		ctx := include.Context(context.Background())
		raw, err := sbjson.Marshal(opts.DNS)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sbjson.UnmarshalExtendedContext[option.DNSOptions](ctx, raw); err != nil {
			t.Fatalf("unmarshal generated DNS options: %v\n%s", err, raw)
		}
	})

	t.Run("skips when mixed only", func(t *testing.T) {
		opts := option.Options{DNS: &option.DNSOptions{}}
		prepareLocalDNS(opts)
		if len(opts.DNS.Rules) != 0 {
			t.Fatalf("expected no rules without TUN, got %d", len(opts.DNS.Rules))
		}
	})

	t.Run("preserves explicit user rule for local", func(t *testing.T) {
		opts := option.Options{
			DNS:      &option.DNSOptions{},
			Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: tun}},
		}
		opts.DNS.Rules = []option.DNSRule{{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					DomainSuffix: badoption.Listable[string]{".local"},
				},
			},
		}}
		prepareLocalDNS(opts)
		if len(opts.DNS.Rules) != 1 {
			t.Fatalf("should not prepend when user already has .local rule, got %d", len(opts.DNS.Rules))
		}
	})
}
