package lumicore

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"nexa-core/internal/converter"
	"nexa-core/internal/model"
	"nexa-core/internal/storage"
	"nexa-core/internal/supervisor"
)

const mobileClash = `proxies:
  - {name: Tokyo, type: ss, server: example.org, port: 443, cipher: aes-256-gcm, password: test-key}
  - {name: Two, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: dup, type: http, server: example.org, port: 443}
  - {name: dup, type: made-up}
  - {name: DIRECT, type: http, server: example.org, port: 443}
  - {name: chained, type: http, server: example.org, port: 443, dialer-proxy: Two}
  - {name: invalid, type: ss, server: example.org, port: 443, cipher: invalid, password: test-key}
proxy-groups:
  - {name: group, type: select, proxies: [Tokyo, DIRECT]}
proxy-providers:
  external: {type: file, path: /external}
rules: [MATCH,DIRECT]
`

const mobileSing = `{
 "outbounds":[
  {"type":"direct","tag":"bypass"},
  {"type":"selector","tag":"group","outbounds":["One"]},
  {"type":"http","tag":"One","server":"example.org","server_port":8080},
  {"type":"socks","tag":"bad","server":"example.org","server_port":65536},
  {"type":"socks","tag":"file","server":"example.org","server_port":80,"tls":{"enabled":true,"certificate_path":"/external"}},
  {"type":"socks","tag":"dup","server":"example.org","server_port":80},
  {"type":"socks","tag":"dup","server":"example.org","server_port":80},
  {"type":"http","tag":"节点选择","server":"example.org","server_port":80},
  {"type":"http","tag":"chain","server":"example.org","server_port":80,"detour":"One"}
 ],
 "dns":{"final":"external"},"route":{"final":"bypass","rule_set":[{"path":"/external"}]},
 "experimental":{"cache_file":{"path":"/external"}},"endpoints":[{"tag":"external"}]
}`

func TestMobilePreview(t *testing.T) {
	link := "trojan://test-key@example.org:443#One"
	for _, tc := range []struct {
		input string
		names []string
	}{
		{mobileClash, []string{"Tokyo", "Two"}},
		{mobileSing, []string{"One"}},
		{link, []string{"One"}},
		{base64.StdEncoding.EncodeToString([]byte(link)), []string{"One"}},
	} {
		out, err := PreviewSubscription(tc.input)
		var p mobilePreview
		if err != nil || json.Unmarshal([]byte(out), &p) != nil || p.Payload != tc.input || !slices.Equal(p.Names, tc.names) {
			t.Errorf("preview: names %v, want %v, error %v", p.Names, tc.names, err)
		}
	}
	for _, input := range []string{"http://example.invalid/private", "file:///private", "proxies: [private", `{"outbounds":[{"type":"direct","tag":"private"}]}`, strings.Repeat("x", mobileMaxBytes+1)} {
		if out, err := PreviewSubscription(input); err != errMobileNodes || out != "" {
			t.Error("invalid input accepted or leaked")
		}
	}
}

func TestMobileSelection(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	user := model.Profile{ID: "mobile-One", Name: "One", RawConfig: "user profile"}
	if err := store.UpsertProfile(user); err != nil {
		t.Fatal(err)
	}
	settings := store.Settings()
	settings.MixedPort, settings.ActiveProfileID = 9876, user.ID
	if err := store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ raw, name, kind string }{
		{mobileClash, "Tokyo", "shadowsocks"}, {mobileSing, "One", "http"}, {mobileSing, "One", "http"},
	} {
		before := store.Profiles()
		if err := SelectSubscription(dir, tc.raw, tc.name); err != nil {
			t.Fatal(err)
		}
		store, err = storage.New(dir)
		if err != nil {
			t.Fatal(err)
		}
		profile, ok := store.ActiveProfile()
		if !ok || profile.Nodes != 1 || profile.InjectTailscale || strings.Contains(profile.RawConfig, "external") || strings.Contains(profile.RawConfig, "DIRECT") || strings.Contains(profile.RawConfig, "Two") {
			t.Fatal("unexpected persisted profile")
		}
		settings.Mode, settings.ActiveProfileID = "global", profile.ID
		if !reflect.DeepEqual(settings, store.Settings()) || len(store.Profiles()) != len(before)+1 || !reflect.DeepEqual(before, store.Profiles()[:len(before)]) {
			t.Fatal("existing settings or profiles modified")
		}
		raw, _, err := converter.Compile(profile, store.Settings(), store.Tailscale(), dir)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Outbounds []mobileObject
			Route     struct {
				Final    string
				Resolver string `json:"default_domain_resolver"`
				Rules    []mobileObject
				Sets     []any `json:"rule_set"`
			}
			DNS struct {
				Servers []mobileObject
				Final   string
				Rules   []any
			}
			Endpoints    []any
			Experimental struct {
				API mobileObject `json:"clash_api"`
			}
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		obs := cfg.Outbounds
		if len(obs) != 3 || obs[0]["tag"] != "节点选择" || obs[0]["type"] != "selector" || obs[0]["default"] != tc.name || !reflect.DeepEqual(obs[0]["outbounds"], []any{tc.name}) || obs[1]["tag"] != tc.name || obs[1]["type"] != tc.kind || obs[2]["type"] != "direct" || len(cfg.Endpoints) != 0 {
			t.Fatal("wrong compiled outbounds")
		}
		global := false
		for _, rule := range cfg.Route.Rules {
			if rule["clash_mode"] == "global" && rule["outbound"] == "节点选择" {
				global = true
			} else if rule["outbound"] != nil && rule["clash_mode"] != "direct" {
				t.Fatal("unexpected forwarding rule")
			}
		}
		if !global || cfg.Experimental.API["default_mode"] != "global" || cfg.Route.Final != "节点选择" || len(cfg.Route.Sets) != 0 || cfg.Route.Resolver != "dns-local" {
			t.Fatal("wrong compiled route")
		}
		dns := cfg.DNS
		if len(dns.Servers) != 2 || dns.Servers[0]["tag"] != "dns-local" || dns.Servers[0]["detour"] != nil || dns.Servers[1]["tag"] != dns.Final || dns.Servers[1]["detour"] != "节点选择" || len(dns.Rules) != 0 {
			t.Fatal("wrong DNS path")
		}
	}
	if service.core != nil || service.server != nil || service.device != nil {
		t.Fatal("service started")
	}
	if _, err := os.Stat(store.ActiveConfigPath()); !os.IsNotExist(err) {
		t.Fatal("runtime config written")
	}
}

func TestMobileRejectSelection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	for _, name := range []string{"", "bypass", "direct", "group", "dup", "bad", "file", "chain", "节点选择", "missing"} {
		if SelectSubscription(dir, mobileSing, name) != errMobileNodes {
			t.Error("accepted", name)
		}
	}
	service.Lock()
	service.core = &supervisor.Supervisor{}
	service.Unlock()
	err := SelectSubscription(dir, mobileSing, "One")
	service.Lock()
	service.core = nil
	service.Unlock()
	if err == nil {
		t.Fatal("accepted while running")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("failed selection touched disk")
	}
}

func TestMobileSaveFailure(t *testing.T) {
	for _, blocked := range []string{"profiles.json.tmp", "settings.json.tmp"} {
		t.Run(blocked, func(t *testing.T) {
			dir := t.TempDir()
			before, err := storage.New(dir)
			if err != nil {
				t.Fatal(err)
			}
			// Block one atomic write without relying on file permissions.
			if err := os.Mkdir(filepath.Join(dir, blocked), 0700); err != nil {
				t.Fatal(err)
			}
			if SelectSubscription(dir, mobileSing, "One") != errMobileSave {
				t.Fatal("expected save failure")
			}
			after, err := storage.New(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before.Settings(), after.Settings()) || !reflect.DeepEqual(before.Profiles(), after.Profiles()) {
				t.Fatal("failed activation changed user data")
			}
		})
	}
}

type mobileTransport func(*http.Request) (*http.Response, error)

func (f mobileTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMobileFetchOffline(t *testing.T) {
	for _, next := range []string{"http://example.invalid/private", "https://example.invalid/ok", "error", "large", "status"} {
		calls := 0
		transport := mobileTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			deadline, ok := req.Context().Deadline()
			if !ok || time.Until(deadline) > 15*time.Second || req.URL.Scheme != "https" || req.Referer() != "" {
				t.Fatal("unsafe request")
			}
			resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(mobileClash)), Request: req}
			switch next {
			case "error":
				return nil, errors.New("private")
			case "large":
				resp.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", mobileMaxBytes+1)))
			case "status":
				resp.StatusCode = 403
			default:
				if calls == 1 {
					resp.StatusCode = 302
					resp.Header.Set("Location", next)
				}
			}
			return resp, nil
		})
		body, err := fetchMobileSubscription("https://example.invalid/private", transport)
		if strings.HasPrefix(next, "https:") {
			if calls != 2 || err != nil || body != mobileClash {
				t.Error("HTTPS redirect failed")
			}
		} else if calls != 1 || err != errMobileFetch || body != "" {
			t.Error("unsafe download or leaked error")
		}
	}
}
