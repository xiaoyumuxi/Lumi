package model

import (
	"strings"
	"testing"
)

func TestExitRelayValidation(t *testing.T) {
	cfg := DefaultTailscaleConfig()
	cfg.PinnedExitID, cfg.ExitRelayID = "nTokyo", "nAli"
	if cfg.ValidateTransport() == nil {
		t.Fatal("accepted binding without exit")
	}
	cfg.ExitNode = "100.64.0.4"
	if err := cfg.ValidateTransport(); err != nil {
		t.Fatal(err)
	}
	for _, cfg.ExitRelayID = range []string{"", cfg.PinnedExitID, "nAli ", "100.64.0.5", "https://secret", strings.Repeat("a", 129)} {
		if err := cfg.ValidateTransport(); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("bad relay ID accepted or exposed: %q", cfg.ExitRelayID)
		}
	}
}

func TestTransportValidation(t *testing.T) {
	cfg := DefaultTailscaleConfig()
	if cfg.TransportPolicy != "auto" || cfg.CustomDERPURL != "" {
		t.Fatal("non-default transport")
	}
	for _, cfg.TransportPolicy = range []string{"auto", "direct-preferred", "direct-only", "relay-preferred", "relay-only"} {
		if err := cfg.ValidateTransport(); err != nil {
			t.Errorf("%s: %v", cfg.TransportPolicy, err)
		}
	}
	for _, cfg.TransportPolicy = range []string{"", "direct", "AUTO", "relay-only ", "secret"} {
		if err := cfg.ValidateTransport(); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("bad policy accepted or exposed: %q", cfg.TransportPolicy)
		}
	}
	cfg.TransportPolicy = "auto"
	for _, cfg.CustomDERPURL = range []string{"https://relay.example", "https://relay:65535", "https://192.0.2.1:1", "https://[2001:db8::1]:443"} {
		if err := cfg.ValidateTransport(); err != nil {
			t.Errorf("%s: %v", cfg.CustomDERPURL, err)
		}
	}
	for _, cfg.CustomDERPURL = range []string{
		"relay", "http://relay", "https://", "https://:443", "https://@relay", "https://secret@relay",
		"https://relay.", "https://999.0.0.1",
		"https://relay/", "https://relay/path", "https://relay?", "https://relay?secret", "https://relay#", "https://relay#secret",
		"https://relay:", "https://relay:0", "https://relay:65536", "https://relay:abc", "https://relay:123:456",
		"https://[relay]", "https://[fe80::1%25zone]", "https://rel ay", "https://relay\n", "https://.relay", "https://a..b", "https://-relay",
	} {
		if err := cfg.ValidateTransport(); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("bad URL accepted or exposed: %q", cfg.CustomDERPURL)
		}
	}
}
