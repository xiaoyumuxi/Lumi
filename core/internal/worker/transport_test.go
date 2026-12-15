package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"

	"nexa-core/internal/storage"
)

func TestTransportEnvironment(t *testing.T) {
	t.Setenv(policyEnv, "external")
	t.Setenv(derpEnv, "external")
	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assertClear := func() {
		t.Helper()
		for _, key := range []string{policyEnv, derpEnv} {
			if _, ok := os.LookupEnv(key); ok {
				t.Fatalf("%s leaked", key)
			}
		}
	}
	// There is no compiled config, so Run cannot reach a socket or the kernel.
	if err := Run([]string{"--config", store.ActiveConfigPath()}); err == nil {
		t.Fatal("missing compiled config accepted")
	}
	assertClear()
	for _, tc := range []struct {
		policy, url string
		supported   bool
	}{
		{"auto", "", true},
		{"direct-only", "", transportPatched},
		{"auto", "https://relay.example:444", customDERPPatched},
		{"relay-preferred", "https://relay.example", transportPatched && customDERPPatched},
	} {
		cfg := store.Tailscale()
		cfg.TransportPolicy, cfg.CustomDERPURL = tc.policy, tc.url
		cfg.AuthKey = "private"
		if err := store.SaveTailscale(cfg); err != nil {
			t.Fatal(err)
		}
		t.Setenv(policyEnv, "external")
		t.Setenv(derpEnv, "external")
		err := configureTransport(store.ActiveConfigPath())
		if (err == nil) != tc.supported {
			t.Fatalf("%+v: %v", tc, err)
		}
		if err != nil {
			assertClear()
			continue
		}
		want := tc.policy
		if want == "auto" {
			want = ""
		}
		if os.Getenv(policyEnv) != want || os.Getenv(derpEnv) != tc.url {
			t.Fatalf("wrong worker environment: %+v", tc)
		}
		if err := Run([]string{"--config", store.ActiveConfigPath()}); err == nil || !strings.Contains(err.Error(), "read config") {
			t.Fatalf("did not reach compiled config: %v", err)
		}
		assertClear()
	}
}

func TestExitRelayEnvironment(t *testing.T) {
	for _, name := range []string{exitEnv, relayEnv, policyEnv, derpEnv} {
		t.Setenv(name, "inherited")
	}
	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.Tailscale()
	cfg.ExitNode, cfg.PinnedExitID, cfg.ExitRelayID = "100.64.0.4", "n-tokyo", "n-ali"
	if err := store.SaveTailscale(cfg); err != nil {
		t.Fatal(err)
	}
	if CheckTransport(cfg, true) == nil {
		t.Fatal("embedded worker accepted binding")
	}
	if err := configureTransport(store.ActiveConfigPath()); (err == nil) != transportPatched {
		t.Fatalf("capability mismatch: %v", err)
	}
	if transportPatched && (os.Getenv(exitEnv) != cfg.PinnedExitID || os.Getenv(relayEnv) != cfg.ExitRelayID) {
		t.Fatal("binding lost at startup")
	}
	cfg.PinnedExitID, cfg.ExitRelayID = "", ""
	if err := store.SaveTailscale(cfg); err != nil {
		t.Fatal(err)
	}
	if configureTransport(store.ActiveConfigPath()) != nil || os.Getenv(exitEnv) != "" || os.Getenv(relayEnv) != "" {
		t.Fatal("stale binding after reset")
	}
	ep := option.Endpoint{Type: "tailscale", Options: &option.TailscaleEndpointOptions{ExitNode: cfg.ExitNode}}
	if checkExitEndpoint([]option.Endpoint{ep}) != nil || checkExitEndpoint(nil) == nil || checkExitEndpoint([]option.Endpoint{ep, ep}) == nil {
		t.Fatal("wrong Tailscale endpoint scope")
	}
}

func TestTransportReadErrors(t *testing.T) {
	dir := t.TempDir()
	prefs := filepath.Join(dir, "tailscale.json")
	for _, body := range []string{`null`, `{"authKey":"private"`, `{"transportPolicy":"private"}`, `{"customDerpUrl":"https://private@relay"}`, `{}` + strings.Repeat(" ", 1<<20)} {
		if err := os.WriteFile(prefs, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		err := configureTransport(filepath.Join(dir, "active-config.json"))
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("unsafe preference read: %v", err)
		}
	}
}

func TestPingPath(t *testing.T) {
	for _, tc := range []struct {
		result adapter.TailscalePingResult
		path   string
	}{
		{adapter.TailscalePingResult{Endpoint: "host:123"}, "direct"},
		{adapter.TailscalePingResult{Endpoint: "host:123", IsDirect: true, PeerRelay: "relay"}, "peer-relay"},
		{adapter.TailscalePingResult{DERPRegionID: 123}, "derp"},
		{adapter.TailscalePingResult{DERPRegionCode: "abc"}, "derp"},
		{adapter.TailscalePingResult{Error: "failed", IsDirect: true, PeerRelay: "relay", Endpoint: "host:123", DERPRegionID: 1}, "unknown"},
		{adapter.TailscalePingResult{}, "unknown"},
	} {
		r := tc.result
		r.LatencyMs = 1.25
		data, err := json.Marshal(convertPingResult(&r))
		var got map[string]any
		if err != nil || json.Unmarshal(data, &got) != nil || got["path"] != tc.path || got["isDirect"] != (tc.path == "direct") ||
			got["endpoint"] != r.Endpoint || got["peerRelay"] != r.PeerRelay || got["derpRegionId"] != float64(r.DERPRegionID) ||
			got["derpRegionCode"] != r.DERPRegionCode || got["error"] != r.Error || got["latencyMs"] != r.LatencyMs {
			t.Errorf("%+v: %s (%v)", tc, data, err)
		}
	}
}
