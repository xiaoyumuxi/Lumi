package lumicore

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/metadata"
	"gopkg.in/yaml.v3"

	"nexa-core/internal/converter"
	"nexa-core/internal/model"
	"nexa-core/internal/storage"
)

const (
	mobileMaxBytes = 4 << 20
	mobileSelector = "节点选择"
)

var (
	errMobileFetch = errors.New("cannot download HTTPS subscription")
	errMobileNodes = errors.New("no matching supported proxy")
	errMobileSave  = errors.New("cannot save mobile profile")
)

type mobilePreview struct {
	Names   []string `json:"names"`
	Payload string   `json:"payload"`
}

// PreviewSubscription returns sensitive data. Keep the result in memory only.
func PreviewSubscription(input string) (string, error) {
	if len(input) > mobileMaxBytes {
		return "", errMobileNodes
	}
	payload := input
	trimmed := strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToLower(trimmed), "https:") {
		// A dedicated transport never consults environment proxy settings.
		transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}
		var err error
		payload, err = fetchMobileSubscription(trimmed, transport)
		if err != nil {
			return "", err
		}
	}
	names, _ := mobileNodes(payload)
	if len(names) == 0 {
		return "", errMobileNodes
	}
	data, err := json.Marshal(mobilePreview{names, payload})
	if err != nil {
		return "", errMobileNodes
	}
	return string(data), nil
}

func fetchMobileSubscription(link string, transport http.RoundTripper) (string, error) {
	valid := func(r *http.Request) bool {
		return r.URL.Scheme == "https" && r.URL.Hostname() != "" && r.URL.User == nil
	}
	req, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil || !valid(req) {
		return "", errMobileFetch
	}
	req.Header.Set("User-Agent", "clash-verge/v2.0.3")
	client := http.Client{Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 5 || !valid(next) {
				return errMobileFetch
			}
			next.Header.Del("Referer")
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errMobileFetch
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.ContentLength > mobileMaxBytes {
		return "", errMobileFetch
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, mobileMaxBytes+1))
	if err != nil || len(body) > mobileMaxBytes {
		return "", errMobileFetch
	}
	return string(body), nil
}

type mobileObject = map[string]any

// Count original names before Clash conversion deduplicates and adds groups.
// Never pass subscription rules, providers or file paths to the converter.
func mobileNodes(payload string) ([]string, map[string]mobileObject) {
	if len(payload) > mobileMaxBytes || !utf8.ValidString(payload) {
		return nil, nil
	}
	raw := strings.TrimPrefix(strings.TrimSpace(payload), "\ufeff")
	var cfg struct {
		Outbounds []mobileObject `json:"outbounds"`
		Endpoints []mobileObject `json:"endpoints"`
	}
	counts := make(map[string]int)
	count := func(nodes []mobileObject, key string) {
		for _, node := range nodes {
			name, _ := node[key].(string)
			counts[strings.TrimSpace(name)]++
		}
	}
	if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &cfg) == nil && cfg.Outbounds != nil {
		count(cfg.Outbounds, "tag")
		count(cfg.Endpoints, "tag")
	} else {
		var clash struct {
			Proxies []mobileObject `yaml:"proxies"`
			Groups  []mobileObject `yaml:"proxy-groups"`
		}
		if yaml.Unmarshal([]byte(raw), &clash) != nil || len(clash.Proxies) == 0 {
			clash.Proxies, _ = converter.ParseShareLinksOrBase64(raw)
		}
		count(clash.Proxies, "name")
		count(clash.Groups, "name")
		var proxies []mobileObject
		for _, p := range clash.Proxies {
			name, _ := p["name"].(string)
			if name == "" || counts[strings.TrimSpace(name)] != 1 || p["plugin"] != nil || p["dialer-proxy"] != nil || p["private-key"] != nil || p["certificate"] != nil {
				continue
			}
			switch p["network"] {
			case nil, "tcp", "ws", "grpc", "http", "h2", "httpupgrade":
				proxies = append(proxies, p)
			}
		}
		if len(proxies) == 0 {
			return nil, nil
		}
		clean, err := json.Marshal(mobileObject{"proxies": proxies})
		if err != nil {
			return nil, nil
		}
		cfg.Outbounds, _, _, _, err = converter.ConvertClashToComponents(string(clean), "")
		if err != nil {
			return nil, nil
		}
	}
	ctx := include.Context(context.Background())
	var names []string
	nodes := make(map[string]mobileObject)
	for _, ob := range cfg.Outbounds {
		tag, _ := ob["tag"].(string)
		name := strings.TrimSpace(tag)
		switch strings.ToLower(name) {
		case "", "direct", "reject", "reject-drop", "pass", "global", "block", "dns", mobileSelector:
			continue
		}
		if counts[name] != 1 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			continue
		}
		ob["tag"] = name
		if supportedMobileNode(ctx, ob) {
			names = append(names, name)
			nodes[name] = ob
		}
	}
	return names, nodes
}

func supportedMobileNode(ctx context.Context, ob mobileObject) bool {
	// Only self-contained dial options; exclude detours, resolvers, plugins,
	// certificate files and interface bindings even when accepted by sing-box.
	for key := range ob {
		switch key {
		case "type", "tag", "server", "server_port", "username", "password", "method", "version", "uuid", "security", "alter_id", "flow", "packet_encoding", "network", "tcp_fast_open", "udp_over_tcp", "multiplex", "transport", "tls", "headers", "path", "up_mbps", "down_mbps", "obfs", "congestion_control", "udp_relay_mode", "zero_rtt_handshake", "heartbeat":
		default:
			return false
		}
	}
	tls, _ := ob["tls"].(mobileObject)
	for key := range tls {
		switch key {
		case "enabled", "server_name", "insecure", "alpn", "utls", "reality", "disable_sni", "min_version", "max_version", "cipher_suites", "certificate_public_key_sha256":
		default:
			return false
		}
	}
	server, _ := ob["server"].(string)
	if !metadata.ParseSocksaddrHostPort(server, 0).IsIP() && !metadata.IsDomainName(server) {
		return false
	}
	// The selected proxy also needs TCP for DNS over HTTPS.
	if ob["network"] == "udp" {
		return false
	}
	password, _ := ob["password"].(string)
	uuid, _ := ob["uuid"].(string)
	switch ob["type"] {
	case "http", "socks":
	case "vmess", "vless":
		if strings.TrimSpace(uuid) == "" {
			return false
		}
	case "shadowsocks":
		method, _ := ob["method"].(string)
		if password == "" || method == "" {
			return false
		}
		if _, err := shadowsocks.CreateMethod(ctx, method, shadowsocks.MethodOptions{Password: password}); err != nil {
			return false
		}
	case "trojan", "anytls", "hysteria2", "tuic":
		if password == "" || (ob["type"] == "tuic" && uuid == "") || (ob["type"] != "trojan" && tls["enabled"] != true) {
			return false
		}
	default:
		return false
	}
	data, err := json.Marshal(ob)
	var parsed option.Outbound
	var addr struct {
		Port uint16 `json:"server_port"`
	}
	return err == nil && json.Unmarshal(data, &addr) == nil && addr.Port != 0 && sbjson.UnmarshalContext(ctx, data, &parsed) == nil
}

// SelectSubscription revalidates the in-memory payload without fetching anything.
func SelectSubscription(dataDir, payload, name string) error {
	service.Lock()
	defer service.Unlock()
	if service.core != nil {
		return errors.New("lumicore already running")
	}
	if !filepath.IsAbs(dataDir) {
		return errMobileSave
	}
	_, nodes := mobileNodes(payload)
	selected := nodes[name]
	if selected == nil {
		return errMobileNodes
	}
	// Compile appends DIRECT for its explicit direct-mode rule. Supplying the
	// selector ourselves keeps DIRECT out of global and default forwarding.
	raw, err := json.Marshal(mobileObject{
		"outbounds": []mobileObject{
			{"type": "selector", "tag": mobileSelector, "outbounds": []string{name}, "default": name},
			selected,
		},
		"route": mobileObject{"final": mobileSelector, "default_domain_resolver": "dns-local"},
		"dns": mobileObject{"servers": []mobileObject{
			{"type": "local", "tag": "dns-local"},
			{"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": mobileSelector},
		}, "final": "dns-remote"},
	})
	if err != nil {
		return errMobileNodes
	}
	store, err := storage.New(dataDir)
	if err != nil {
		return errMobileSave
	}
	// With an empty profile list, storage would implicitly activate the first
	// insert even if SaveSettings failed, and refuses to delete the last entry.
	if _, ok := store.ActiveProfile(); !ok {
		return errMobileSave
	}
	profile := model.Profile{
		ID: "mobile-" + rand.Text(), Name: name, Kind: "local", Format: "sing-box",
		Nodes: 1, Updated: time.Now().UnixMilli(), RawConfig: string(raw),
	}
	settings := store.Settings()
	settings.ActiveProfileID, settings.Mode = profile.ID, "global"
	// Don't silently disable an existing user's DNS policy.
	if settings.Dns.Override {
		return errors.New("custom DNS override conflicts with mobile setup")
	}
	mobile := settings
	mobile.TunMode, mobile.TunMtu, mobile.SystemProxy, mobile.AllowLan = true, 1500, false, false
	compiled, _, err := converter.Compile(profile, mobile, store.Tailscale(), dataDir)
	if err != nil {
		return errMobileNodes
	}
	if _, err := sbjson.UnmarshalExtendedContext[option.Options](include.Context(context.Background()), compiled); err != nil {
		return errMobileNodes
	}
	if _, exists := store.Profile(profile.ID); exists || store.UpsertProfile(profile) != nil {
		return errMobileSave
	}
	if store.SaveSettings(settings) != nil {
		_ = store.DeleteProfile(profile.ID)
		return errMobileSave
	}
	return nil
}
