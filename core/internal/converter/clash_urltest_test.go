package converter

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
)

func TestClashURLTestIntervalStart(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback", "load-balance"} {
		for _, seconds := range []int{0, 1799, 1800, 1801, 3600} {
			t.Run(fmt.Sprintf("%s/%d", kind, seconds), func(t *testing.T) {
				// Naming the group 节点选择 avoids an extra selector. The malformed
				// probe URL fails parsing before any DNS lookup or dial.
				raw := fmt.Sprintf(`proxy-groups:
  - name: 节点选择
    type: %s
    proxies: [DIRECT]
    interval: %d
`, kind, seconds)
				obs, _, _, _, err := ConvertClashToComponents(raw, "http://%zz")
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(map[string]any{"outbounds": obs})
				if err != nil {
					t.Fatal(err)
				}
				ctx := include.Context(context.Background())
				opts, err := sbjson.UnmarshalExtendedContext[option.Options](ctx, data)
				if err != nil {
					t.Fatal(err)
				}
				instance, err := box.New(box.Options{Context: ctx, Options: opts})
				if err != nil {
					t.Fatalf("box.New: %v", err)
				}
				if err := instance.Start(); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer instance.Close()

				want := fmt.Sprintf("%ds", seconds)
				if seconds == 0 {
					want = "5m"
				}
				group := obs[0]
				if group["type"] != "urltest" || group["interval"] != want {
					t.Fatalf("want urltest interval %s, got %v", want, group)
				}
				idle, set := group["idle_timeout"]
				if set != (seconds > 1800) || (set && idle != want) {
					t.Fatalf("unexpected idle_timeout for %s: %v", want, idle)
				}
			})
		}
	}
}
