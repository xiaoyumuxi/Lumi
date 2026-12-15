package converter

import (
	"encoding/json"
	"fmt"
	"testing"

	"nexa-core/internal/model"
)

func TestAutoSelectorFinal(t *testing.T) {
	for _, tc := range []struct{ final, group, want, def string }{
		{"edge", "custom", "节点选择", "edge"},
		{"direct", "custom", "节点选择", "direct"},
		{"custom", "custom", "custom", "custom"},
		{"auto", "custom", "auto", "auto"},
		{"unknown", "custom", "unknown", "edge"},
		{"direct", "节点选择", "direct", "direct"},
	} {
		t.Run(tc.final+"-"+tc.group, func(t *testing.T) {
			profile := model.Profile{Format: "sing-box", RawConfig: fmt.Sprintf(`{
				"endpoints":[{"type":"tailscale","tag":"edge"}],
				"outbounds":[{"type":"direct","tag":"direct"},
				{"type":"selector","tag":%q,"outbounds":["direct"],"default":"direct"},
				{"type":"urltest","tag":"auto","outbounds":["direct"]}],
				"route":{"final":%q,"rules":[{"domain":["example.test"],"outbound":"edge"}]}
			}`, tc.group, tc.final)}
			raw, _, err := Compile(profile, model.Settings{}, model.TailscaleConfig{}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Route struct {
					Final string
					Rules []struct{ Outbound string }
				}
				Outbounds []struct{ Tag, Default string }
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.Route.Final != tc.want || cfg.Route.Rules[len(cfg.Route.Rules)-1].Outbound != "edge" {
				t.Fatalf("unexpected routing: %+v", cfg.Route)
			}
			count := 0
			for _, ob := range cfg.Outbounds {
				if ob.Tag == "节点选择" {
					count++
					if ob.Default != tc.def {
						t.Fatalf("default = %q, want %q", ob.Default, tc.def)
					}
				}
			}
			if count != 1 {
				t.Fatalf("selector count = %d", count)
			}
		})
	}
}
