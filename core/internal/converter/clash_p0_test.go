package converter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nexa-core/internal/model"
)

func TestClashP0CompatibilityAndDNSOverride(t *testing.T) {
	dataDir := t.TempDir()
	geoDir := filepath.Join(dataDir, "geo")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geoip-cn.srs"), []byte("SRS\x01dummy"), 0o644); err != nil {
		t.Fatal(err)
	}

	clashYAML := `
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
  fallback:
    - https://dns.google/dns-query
sniffer:
  enable: false
proxies:
  - name: HopA
    type: anytls
    server: a.example.com
    port: 443
    password: secret
    sni: a.example.com
    smux:
      enabled: true
      protocol: smux
      max-connections: 4
  - name: HopB
    type: wireguard
    server: b.example.com
    port: 51820
    private-key: priv
    public-key: pub
    ip: 10.0.0.2
    dialer-proxy: HopA
  - name: SSHNode
    type: ssh
    server: c.example.com
    port: 22
    username: root
    password: pw
proxy-groups:
  - name: AutoFallback
    type: fallback
    proxies: [HopA, HopB]
  - name: ChainGroup
    type: relay
    proxies: [HopA, SSHNode]
rule-providers:
  my-srs:
    type: http
    url: https://example.com/custom.srs
    interval: 3600
rules:
  - DOMAIN-REGEX,^ads\..*$,REJECT
  - DST-PORT,443,AutoFallback
  - PROCESS-PATH,/usr/bin/curl,DIRECT
  - RULE-SET,my-srs,ChainGroup
  - GEOIP,CN,DIRECT
  - MATCH,AutoFallback
`
	p := model.Profile{ID: "p1", Name: "test", Format: "Clash", RawConfig: clashYAML}
	settings := model.DefaultSettings()
	raw, _, err := Compile(p, settings, model.TailscaleConfig{}, dataDir)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal compiled json: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		`"type": "anytls"`,
		`"type": "wireguard"`,
		`"type": "ssh"`,
		`"detour": "HopA"`,
		`"multiplex"`,
		`"interrupt_exist_connections": false`,
		`"tag": "ChainGroup"`,
		`"domain_regex"`,
		`"process_path"`,
		`"geoip-cn"`,
		`"my-srs"`,
		`"dns-remote"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("compiled config missing %q:\n%s", want, text)
		}
	}

	// Verify UI DNS override takes precedence over Clash YAML DNS.
	settings.Dns.Override = true
	settings.Dns.DirectServer = "119.29.29.29"
	settings.Dns.RemoteServer = "tls://1.1.1.1"
	settings.Dns.Strategy = "ipv4_only"
	settings.Dns.Hosts = []string{"my.internal=10.1.2.3"}
	settings.Dns.Sniff = true
	raw2, _, err := Compile(p, settings, model.TailscaleConfig{}, dataDir)
	if err != nil {
		t.Fatalf("Compile with DNS override failed: %v", err)
	}
	text2 := string(raw2)
	for _, want := range []string{`"119.29.29.29"`, `"type": "tls"`, `"strategy": "ipv4_only"`, `"dns-hosts"`, `"10.1.2.3"`, `"action": "sniff"`} {
		if !strings.Contains(text2, want) {
			t.Fatalf("DNS override config missing %q:\n%s", want, text2)
		}
	}
}
