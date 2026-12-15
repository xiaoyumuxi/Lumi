//go:build darwin && !ios

package converter

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"

	"nexa-core/internal/model"
	"nexa-core/internal/tundns"
)

func TestMacTUNDNS(t *testing.T) {
	ctx := include.Context(context.Background())
	for _, profile := range []model.Profile{
		{Format: "Clash", RawConfig: "rules: [MATCH,DIRECT]"},
		{Format: "sing-box", RawConfig: `{
			"dns":{"servers":[{"type":"local","tag":"corp"}],"final":"corp",
			"rules":[{"domain_suffix":"corp.test","server":"corp"}]},
			"route":{"rules":[{"protocol":"dns","outbound":"DIRECT"}]}}`},
	} {
		for _, settings := range []model.Settings{{}, {TunMode: true}, {TunMode: true, IPv6: true}} {
			raw, _, err := Compile(profile, settings, model.TailscaleConfig{}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			opts, err := sbjson.UnmarshalExtendedContext[option.Options](ctx, raw)
			if err != nil {
				t.Fatalf("%v\n%s", err, raw)
			}
			got, err := tundns.Servers(opts.Inbounds)
			if err != nil {
				t.Fatal(err)
			}
			if !settings.TunMode {
				if len(got) != 0 || len(opts.Inbounds) != 1 {
					t.Fatal("mixed mode requested DNS takeover")
				}
				continue
			}
			want := []netip.Addr{netip.MustParseAddr("172.19.0.2")}
			if settings.IPv6 {
				want = append(want, netip.MustParseAddr("fdfe:dcba:9876::2"))
			}
			if !slices.Equal(got, want) || opts.Inbounds[1].Options.(*option.TunInboundOptions).DNSMode != "native" {
				t.Fatalf("unexpected TUN DNS: %v", got)
			}
			var cfg struct {
				Route struct{ Rules []map[string]any }
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			rules := cfg.Route.Rules
			if rules[1]["inbound"] != "mixed-in" || rules[1]["action"] != "hijack-dns" {
				t.Fatal(rules)
			}
			if profile.Format == "sing-box" && (opts.DNS.Final != "corp" || len(opts.DNS.Rules) != 1 || rules[len(rules)-1]["protocol"] != "dns") {
				t.Fatalf("lost profile DNS policy: %s", raw)
			}
		}
	}
}
