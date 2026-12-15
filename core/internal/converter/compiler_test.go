package converter

import (
	"context"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"nexa-core/internal/model"
)

const testClashYAML = `mixed-port: 7890
allow-lan: false
mode: rule
proxies:
  - name: "香港 SS"
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    udp: true
  - name: "日本 VLESS"
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: jp.example.com
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: /ws
  - name: "美国 Hy2"
    type: hysteria2
    server: us.example.com
    port: 443
    password: pass
    up: "50 Mbps"
    down: "200 Mbps"
    sni: us.example.com
  - name: "新加坡 Trojan"
    type: trojan
    server: sg.example.com
    port: 443
    password: pass
    sni: sg.example.com
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - 自动选择
      - 香港 SS
      - 日本 VLESS
      - 美国 Hy2
      - 新加坡 Trojan
      - DIRECT
  - name: "自动选择"
    type: url-test
    proxies:
      - 香港 SS
      - 日本 VLESS
    url: https://www.gstatic.com/generate_204
  - name: "AI 服务"
    type: fallback
    proxies:
      - 美国 Hy2
      - 日本 VLESS
rules:
  - DOMAIN-SUFFIX,chatgpt.com,AI 服务
  - DOMAIN-SUFFIX,openai.com,AI 服务
  - GEOIP,LAN,DIRECT
  - GEOSITE,CN,DIRECT
  - MATCH,节点选择
`

func TestCompileClashWithTailscaleRealSingBox(t *testing.T) {
	dir := t.TempDir()
	profile := model.Profile{
		ID:              "test-clash",
		Name:            "Test Clash",
		Kind:            "local",
		Format:          "Clash",
		InjectTailscale: true,
		RawConfig:       testClashYAML,
	}
	settings := model.DefaultSettings()
	settings.MixedPort = 0 // Avoid port conflicts in unit tests
	settings.ApiPort = 19099
	ts := model.DefaultTailscaleConfig()

	raw, rules, err := Compile(profile, settings, ts, dir)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if !strings.Contains(string(raw), `"type": "tailscale"`) {
		t.Fatalf("expected tailscale endpoint in compiled JSON:\n%s", string(raw))
	}

	ctx := include.Context(service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger())))
	opts, err := sbjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatalf("sing-box UnmarshalExtendedContext failed: %v\nJSON:\n%s", err, string(raw))
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		t.Fatalf("box.New failed: %v", err)
	}
	_ = instance.Close()

	// Verify rule matching against compiled UI rules.
	if res := MatchRule(rules, "100.64.0.42", nil); res == nil || res.TargetGroup != "tailscale" {
		t.Fatalf("expected 100.64.0.42 -> tailscale, got %+v", res)
	}
	if res := MatchRule(rules, "peer.example.ts.net", nil); res == nil || res.TargetGroup != "tailscale" {
		t.Fatalf("expected tailnet magicdns -> tailscale, got %+v", res)
	}
	if res := MatchRule(rules, "chatgpt.com", nil); res == nil || res.TargetGroup != "AI 服务" {
		t.Fatalf("expected chatgpt.com -> AI 服务, got %+v", res)
	}
}

func TestParseShareLinks(t *testing.T) {
	input := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls&sni=vless.example.com&type=ws&path=/ws#VLESS-HK",
		"hysteria2://pass@hy2.example.com:443?sni=hy2.example.com#Hy2-US",
		"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@ss.example.com:8388#SS-JP",
		"trojan://secret@trojan.example.com:443?sni=trojan.example.com#Trojan-SG",
	}, "\n")

	proxies, ok := ParseShareLinksOrBase64(input)
	if !ok || len(proxies) != 4 {
		t.Fatalf("expected 4 parsed proxies, got ok=%v len=%d", ok, len(proxies))
	}
}
