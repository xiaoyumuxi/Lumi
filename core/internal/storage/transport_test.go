package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"nexa-core/internal/converter"
)

func TestReadTailscaleRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "preferences")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "tailscale.json")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	if _, err := ReadTailscale(dir); err == nil {
		t.Fatal("followed preferences symlink")
	}
}

func TestTailscaleTransportPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tailscale.json")
	if err := os.WriteFile(path, []byte(`{"hostname":"legacy"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.Tailscale()
	if cfg.Hostname != "legacy" || cfg.TransportPolicy != "auto" || cfg.CustomDERPURL != "" {
		t.Fatal("legacy defaults not preserved")
	}
	cfg.TransportPolicy, cfg.CustomDERPURL = "relay-only", "https://relay.example:8443"
	cfg.ExitNode, cfg.PinnedExitID, cfg.ExitRelayID = "100.64.0.4", "nTokyo", "nAli"
	if err := s.SaveTailscale(cfg); err != nil {
		t.Fatal(err)
	}
	bad := cfg
	bad.TransportPolicy = "invalid"
	if s.SaveTailscale(bad) == nil || s.Tailscale() != cfg {
		t.Fatal("accepted invalid policy")
	}
	reloaded, err := New(dir)
	if err != nil || reloaded.Tailscale() != cfg {
		t.Fatalf("preferences did not survive reload: %v", err)
	}
	for _, p := range s.Profiles() {
		baseline := cfg
		baseline.TransportPolicy, baseline.CustomDERPURL = "auto", ""
		baseline.PinnedExitID, baseline.ExitRelayID = "", ""
		want, _, err := converter.Compile(p, s.Settings(), baseline, dir)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := converter.Compile(p, s.Settings(), cfg, dir)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: transport preferences changed sing-box output: %v", p.Format, err)
		}
	}
}
