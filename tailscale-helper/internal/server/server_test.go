package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// ---------------------------------------------------------------------------
// Fake backend
// ---------------------------------------------------------------------------

type fakeBackend struct {
	mu sync.Mutex

	status     *ipnstate.Status
	statusFn   func(ctx context.Context) (*ipnstate.Status, error)
	statusErr  error
	loginErr   error
	logoutErr  error
	editErr    error
	pingErr    error
	pingFn     func(ctx context.Context, ip netip.Addr, typ tailcfg.PingType) (*ipnstate.PingResult, error)
	pingResult *ipnstate.PingResult

	prefs *ipn.Prefs

	loginCalls          int
	logoutCalls         int
	lastPingIP          string
	lastPingType        tailcfg.PingType
	lastPingHadDeadline bool
	editCalls           []*ipn.MaskedPrefs

	onLogin  func()
	onLogout func()
	onEdit   func(mp *ipn.MaskedPrefs)
}

func (f *fakeBackend) Status(ctx context.Context) (*ipnstate.Status, error) {
	f.mu.Lock()
	fn := f.statusFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	if f.status == nil {
		return &ipnstate.Status{}, nil
	}
	return f.status, nil
}

func (f *fakeBackend) StartLoginInteractive(context.Context) error {
	f.mu.Lock()
	f.loginCalls++
	err := f.loginErr
	cb := f.onLogin
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if cb != nil {
		cb()
	}
	return nil
}

func (f *fakeBackend) Logout(context.Context) error {
	f.mu.Lock()
	f.logoutCalls++
	err := f.logoutErr
	cb := f.onLogout
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if cb != nil {
		cb()
	}
	return nil
}

func (f *fakeBackend) Ping(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error) {
	f.mu.Lock()
	f.lastPingIP = ip.String()
	f.lastPingType = pingtype
	_, f.lastPingHadDeadline = ctx.Deadline()
	fn := f.pingFn
	res := f.pingResult
	err := f.pingErr
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ip, pingtype)
	}
	if err != nil {
		return nil, err
	}
	if res != nil {
		cp := *res
		return &cp, nil
	}
	return &ipnstate.PingResult{IP: ip.String()}, nil
}

func (f *fakeBackend) EditPrefs(_ context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	f.mu.Lock()
	cp := *mp
	f.editCalls = append(f.editCalls, &cp)
	err := f.editErr
	cb := f.onEdit
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if cb != nil {
		cb(mp)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prefs == nil {
		f.prefs = &ipn.Prefs{}
	}
	f.prefs.ApplyEdits(mp)
	out := *f.prefs
	return &out, nil
}

func (f *fakeBackend) editCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.editCalls)
}

func (f *fakeBackend) lastEdit() *ipn.MaskedPrefs {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.editCalls) == 0 {
		return nil
	}
	return f.editCalls[len(f.editCalls)-1]
}

func (f *fakeBackend) setStatus(st *ipnstate.Status) {
	f.mu.Lock()
	f.status = st
	f.mu.Unlock()
}

// prefixes builds a *views.Slice slice for PeerStatus.PrimaryRoutes.
func prefixes(ss ...string) *views.Slice[netip.Prefix] {
	list := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		list = append(list, netip.MustParsePrefix(s))
	}
	v := views.SliceOf(list)
	return &v
}

func runningStatus() *ipnstate.Status {
	ip := netip.MustParseAddr("100.64.1.2")
	return &ipnstate.Status{
		BackendState: "Running",
		TailscaleIPs: []netip.Addr{ip},
		Self: &ipnstate.PeerStatus{
			HostName:     "lumi",
			DNSName:      "lumi.tailnet.ts.net.",
			TailscaleIPs: []netip.Addr{ip},
		},
		CurrentTailnet: &ipnstate.TailnetStatus{Name: "demo@", MagicDNSSuffix: "tailnet.ts.net"},
	}
}

// ---------------------------------------------------------------------------
// Harness helpers
// ---------------------------------------------------------------------------

func newTestManager(t *testing.T, cfg Config, fake *fakeBackend) (*Manager, string) {
	t.Helper()
	if cfg.StateDir == "" {
		cfg.StateDir = t.TempDir()
	}
	if cfg.ControlAddr == "" {
		cfg.ControlAddr = "127.0.0.1:0"
	}
	m, err := newForTest(cfg, fake)
	if err != nil {
		t.Fatalf("newForTest: %v", err)
	}
	m.loginTimeout = 500 * time.Millisecond
	m.loginPollInterval = 2 * time.Millisecond
	m.pingTimeout = 500 * time.Millisecond
	m.statusTimeout = time.Second
	m.prefsTimeout = time.Second
	if err := m.SetSocksAddr("127.0.0.1:41234"); err != nil {
		t.Fatalf("SetSocksAddr: %v", err)
	}
	if err := m.StartHTTP(); err != nil {
		t.Fatalf("StartHTTP: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m, "http://" + m.ControlAddr()
}

func httpRequest(t *testing.T, method, url, body, token string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if code := resp.StatusCode; code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s %s content-type = %q, want application/json", method, url, ct)
		}
	}
	return resp.StatusCode, b
}

func decodeStatus(t *testing.T, body []byte) StatusResponse {
	t.Helper()
	var st StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode status: %v (body=%s)", err, body)
	}
	return st
}

func decodeMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("decode json: %v (body=%s)", err, body)
	}
	return m
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

func TestConfigValidation(t *testing.T) {
	base := func() Config {
		return Config{StateDir: t.TempDir(), ControlAddr: "127.0.0.1:0", Hostname: "lumi", AcceptRoutes: true}
	}

	// Valid configs.
	m, err := New(base())
	if err != nil {
		t.Fatalf("New(valid): %v", err)
	}
	if m.hostname != "lumi" || !m.acceptRoutes {
		t.Fatalf("normalized state: hostname=%q acceptRoutes=%v", m.hostname, m.acceptRoutes)
	}
	_ = m.Close() // never started: must not panic

	initMgr, err := New(Config{StateDir: t.TempDir(), ControlAddr: "[::1]:0"})
	if err != nil {
		t.Fatalf("New(ipv6 loopback): %v", err)
	}
	if initMgr.hostname != "lumi" {
		t.Fatalf("default hostname = %q, want lumi", initMgr.hostname)
	}
	_ = initMgr.Close()

	for _, u := range []string{
		"https://controlplane.tailscale.com",
		"https://headscale.example.com:8443",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"http://localhost:8080",
	} {
		cfg := base()
		cfg.ControlURL = u
		m, err := New(cfg)
		if err != nil {
			t.Errorf("New(control-url %q): %v", u, err)
			continue
		}
		_ = m.Close()
	}

	bad := []struct {
		name string
		mod  func(*Config)
	}{
		{"empty state dir", func(c *Config) { c.StateDir = "  " }},
		{"empty control addr", func(c *Config) { c.ControlAddr = "" }},
		{"wildcard v4 control", func(c *Config) { c.ControlAddr = "0.0.0.0:7777" }},
		{"wildcard v6 control", func(c *Config) { c.ControlAddr = "[::]:7777" }},
		{"lan control", func(c *Config) { c.ControlAddr = "192.168.1.5:7777" }},
		{"hostname control", func(c *Config) { c.ControlAddr = "localhost:7777" }},
		{"bad hostname space", func(c *Config) { c.Hostname = "bad host" }},
		{"bad hostname dash", func(c *Config) { c.Hostname = "-lumi" }},
		{"bad hostname too long", func(c *Config) { c.Hostname = strings.Repeat("a", 64) }},
		{"ftp control url", func(c *Config) { c.ControlURL = "ftp://127.0.0.1" }},
		{"plain http remote", func(c *Config) { c.ControlURL = "http://control.example.com" }},
		{"https missing host", func(c *Config) { c.ControlURL = "https://" }},
		{"control url userinfo", func(c *Config) { c.ControlURL = "https://user:pass@example.com" }},
		{"non loopback socks", func(c *Config) { c.SocksAddr = "0.0.0.0:1080" }},
		{"non loopback socks v6", func(c *Config) { c.SocksAddr = "[::]:1080" }},
		{"exit node whitespace", func(c *Config) { c.ExitNode = "node id" }},
	}
	for _, tc := range bad {
		cfg := base()
		tc.mod(&cfg)
		if m, err := New(cfg); err == nil {
			_ = m.Close()
			t.Errorf("New(%s) = nil error, want validation error", tc.name)
		}
	}
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

func TestAuthToken(t *testing.T) {
	const token = "s3cret-lumi-token"
	fake := &fakeBackend{status: runningStatus()}
	m, baseURL := newTestManager(t, Config{Token: token}, fake)

	// /health is public and carries no secrets.
	code, body := httpRequest(t, http.MethodGet, baseURL+"/health", "", "")
	if code != http.StatusOK {
		t.Fatalf("GET /health = %d, want 200 (%s)", code, body)
	}
	var health HealthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if !health.OK || !health.Embedded || health.SocksAddr != "127.0.0.1:41234" || health.Version != Version {
		t.Fatalf("health = %+v", health)
	}
	if strings.Contains(string(body), token) {
		t.Fatal("health response leaked the token")
	}

	// Missing / wrong credentials on protected endpoints -> 401.
	protected := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/status", ""},
		{http.MethodPost, "/login", ""},
		{http.MethodPost, "/logout", ""},
		{http.MethodPost, "/ping", `{"ip":"100.64.1.9"}`},
		{http.MethodPost, "/prefs", `{"acceptRoutes":false}`},
		{http.MethodPost, "/stop", ""},
	}
	badHeaders := []string{
		"",
		"Bearer wrong-token",
		"Bearer " + token + "x",
		"Bearer " + token[:len(token)-1],
		"Bearer ",
		"bearer " + token,
		"Basic " + token,
		token,
	}
	for _, ep := range protected {
		for _, auth := range badHeaders {
			req, err := http.NewRequest(ep.method, baseURL+ep.path, strings.NewReader(ep.body))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", ep.method, ep.path, err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s %s with auth %q = %d, want 401", ep.method, ep.path, auth, resp.StatusCode)
			}
			if m := decodeMap(t, b); m["error"] != "unauthorized" {
				t.Errorf("%s %s error body = %v", ep.method, ep.path, m)
			}
		}
	}

	// Unauthorized calls must not reach the backend or stop the server.
	if fake.editCallCount() != 0 {
		t.Fatalf("unauthorized /prefs reached backend: %d edits", fake.editCallCount())
	}
	fake.mu.Lock()
	logouts := fake.logoutCalls
	fake.mu.Unlock()
	if logouts != 0 {
		t.Fatalf("unauthorized /logout reached backend: %d calls", logouts)
	}
	select {
	case <-m.StopChan():
		t.Fatal("unauthorized /stop closed the stop channel")
	default:
	}

	// Correct token works on protected endpoints.
	code, body = httpRequest(t, http.MethodGet, baseURL+"/status", "", token)
	if code != http.StatusOK {
		t.Fatalf("GET /status with token = %d, want 200 (%s)", code, body)
	}
	code, body = httpRequest(t, http.MethodPost, baseURL+"/logout", "", token)
	if code != http.StatusOK {
		t.Fatalf("POST /logout with token = %d, want 200 (%s)", code, body)
	}
	if m := decodeMap(t, body); m["ok"] != true {
		t.Fatalf("logout body = %v", m)
	}
	fake.mu.Lock()
	logouts = fake.logoutCalls
	fake.mu.Unlock()
	if logouts != 1 {
		t.Fatalf("logoutCalls = %d, want 1", logouts)
	}
}

func TestNoTokenConfiguredAllowsAccess(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	_, baseURL := newTestManager(t, Config{}, fake)

	code, body := httpRequest(t, http.MethodGet, baseURL+"/status", "", "")
	if code != http.StatusOK {
		t.Fatalf("GET /status without token configured = %d, want 200 (%s)", code, body)
	}
	st := decodeStatus(t, body)
	if !st.Running || !st.Embedded || !st.Installed {
		t.Fatalf("status = %+v", st)
	}
	code, _ = httpRequest(t, http.MethodPost, baseURL+"/logout", "", "")
	if code != http.StatusOK {
		t.Fatalf("POST /logout without token configured = %d, want 200", code)
	}
}

// ---------------------------------------------------------------------------
// Status mapping
// ---------------------------------------------------------------------------

func TestStatusMappingFull(t *testing.T) {
	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()
	fake := &fakeBackend{status: &ipnstate.Status{
		BackendState: "Running",
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.1.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
		Self: &ipnstate.PeerStatus{
			ID:           tailcfg.StableNodeID("nSelf"),
			HostName:     "lumi-self",
			DNSName:      "lumi-self.tailnet-demo.ts.net.",
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.1.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
		},
		CurrentTailnet: &ipnstate.TailnetStatus{Name: "demo@", MagicDNSSuffix: "tailnet-demo.ts.net"},
		ExitNodeStatus: &ipnstate.ExitNodeStatus{ID: tailcfg.StableNodeID("nExit")},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {
				ID:             tailcfg.StableNodeID("nB"),
				HostName:       "beta",
				DNSName:        "beta.tailnet-demo.ts.net.",
				OS:             "linux",
				TailscaleIPs:   []netip.Addr{netip.MustParseAddr("100.64.1.3")},
				Online:         true,
				Active:         true,
				ExitNode:       false,
				ExitNodeOption: true,
				Relay:          "fra",
				CurAddr:        "203.0.113.5:41641",
				RxBytes:        100,
				TxBytes:        200,
				PrimaryRoutes:  prefixes("0.0.0.0/0", "::/0", "10.10.0.0/16", "192.168.0.0/24", "fd00::/64"),
			},
			k2: {
				ID:             tailcfg.StableNodeID("nA"),
				HostName:       "alpha",
				DNSName:        "alpha.tailnet-demo.ts.net.",
				OS:             "macOS",
				TailscaleIPs:   []netip.Addr{netip.MustParseAddr("100.64.1.4"), netip.MustParseAddr("fd7a:115c:a1e0::4")},
				Online:         false,
				Active:         false,
				ExitNode:       true,
				ExitNodeOption: true,
				Relay:          "tok",
				CurAddr:        "",
				RxBytes:        1,
				TxBytes:        2,
				PrimaryRoutes:  prefixes("192.168.0.0/24", "172.16.0.0/12", "10.10.0.0/16"),
			},
		},
	}}
	_, baseURL := newTestManager(t, Config{
		Hostname:     "fallback-name",
		ControlURL:   "https://headscale.example.com",
		AcceptRoutes: true,
		ExitNode:     "100.64.99.99",
	}, fake)

	code, body := httpRequest(t, http.MethodGet, baseURL+"/status", "", "")
	if code != http.StatusOK {
		t.Fatalf("GET /status = %d (%s)", code, body)
	}
	st := decodeStatus(t, body)

	if !st.Installed || !st.Embedded || !st.Running || st.BackendState != "Running" || !st.LoggedIn {
		t.Errorf("lifecycle fields wrong: %+v", st)
	}
	if st.AuthURL != "" {
		t.Errorf("authUrl = %q, want empty", st.AuthURL)
	}
	if st.Hostname != "lumi-self" {
		t.Errorf("hostname = %q, want lumi-self (from Self)", st.Hostname)
	}
	if st.DNSName != "lumi-self.tailnet-demo.ts.net" {
		t.Errorf("dnsName = %q", st.DNSName)
	}
	if st.Tailnet != "demo@" {
		t.Errorf("tailnet = %q, want demo@", st.Tailnet)
	}
	if st.MagicDNSSuffix != "tailnet-demo.ts.net" {
		t.Errorf("magicDnsSuffix = %q", st.MagicDNSSuffix)
	}
	if want := []string{"100.64.1.2", "fd7a:115c:a1e0::2"}; !equalStrings(st.TailscaleIPs, want) {
		t.Errorf("tailscaleIPs = %v, want %v", st.TailscaleIPs, want)
	}
	if st.SocksAddr != "127.0.0.1:41234" {
		t.Errorf("socksAddr = %q", st.SocksAddr)
	}
	if st.ExitNode != "nExit" {
		t.Errorf("exitNode = %q, want nExit (from ExitNodeStatus)", st.ExitNode)
	}
	if !st.AcceptRoutes {
		t.Error("acceptRoutes = false, want true")
	}
	if st.ControlURL != "https://headscale.example.com" {
		t.Errorf("controlUrl = %q", st.ControlURL)
	}

	// Peers must be deterministic (sorted by name): alpha then beta.
	if len(st.Peers) != 2 {
		t.Fatalf("peers len = %d, want 2", len(st.Peers))
	}
	alpha, beta := st.Peers[0], st.Peers[1]
	if alpha.ID != "nA" || alpha.Name != "alpha" || alpha.DNSName != "alpha.tailnet-demo.ts.net" || alpha.OS != "macOS" {
		t.Errorf("alpha identity fields = %+v", alpha)
	}
	if beta.ID != "nB" || beta.Name != "beta" || beta.DNSName != "beta.tailnet-demo.ts.net" || beta.OS != "linux" {
		t.Errorf("beta identity fields = %+v", beta)
	}
	if !equalStrings(alpha.IPs, []string{"100.64.1.4", "fd7a:115c:a1e0::4"}) {
		t.Errorf("alpha ips = %v", alpha.IPs)
	}
	if !equalStrings(beta.IPs, []string{"100.64.1.3"}) {
		t.Errorf("beta ips = %v", beta.IPs)
	}
	if alpha.Online || alpha.Active || !alpha.ExitNode || !alpha.ExitNodeOption || alpha.Relay != "tok" || alpha.CurAddr != "" || alpha.RxBytes != 1 || alpha.TxBytes != 2 {
		t.Errorf("alpha state fields = %+v", alpha)
	}
	if !beta.Online || !beta.Active || beta.ExitNode || !beta.ExitNodeOption || beta.Relay != "fra" || beta.CurAddr != "203.0.113.5:41641" || beta.RxBytes != 100 || beta.TxBytes != 200 {
		t.Errorf("beta state fields = %+v", beta)
	}
	if want := []string{"10.10.0.0/16", "172.16.0.0/12", "192.168.0.0/24"}; !equalStrings(alpha.Subnets, want) {
		t.Errorf("alpha subnets = %v, want %v", alpha.Subnets, want)
	}
	if want := []string{"10.10.0.0/16", "192.168.0.0/24", "fd00::/64"}; !equalStrings(beta.Subnets, want) {
		t.Errorf("beta subnets = %v, want %v", beta.Subnets, want)
	}
	if want := []string{"10.10.0.0/16", "172.16.0.0/12", "192.168.0.0/24", "fd00::/64"}; !equalStrings(st.AdvertisedSubnets, want) {
		t.Errorf("advertisedSubnets = %v, want %v", st.AdvertisedSubnets, want)
	}
	// Default routes must never leak into the JSON.
	if strings.Contains(string(body), `"0.0.0.0/0"`) || strings.Contains(string(body), `"::/0"`) {
		t.Errorf("status JSON contains default routes: %s", body)
	}
}

func TestStatusNeedsLogin(t *testing.T) {
	fake := &fakeBackend{status: &ipnstate.Status{
		BackendState: "NeedsLogin",
		AuthURL:      "https://login.tailscale.com/a/abc123",
		// Pre-login Self carries the local OS hostname; it must not
		// override the configured node hostname.
		Self: &ipnstate.PeerStatus{HostName: "os-host.local"},
	}}
	_, baseURL := newTestManager(t, Config{Hostname: "my-node", AcceptRoutes: false}, fake)

	code, body := httpRequest(t, http.MethodGet, baseURL+"/status", "", "")
	if code != http.StatusOK {
		t.Fatalf("GET /status = %d (%s)", code, body)
	}
	// Arrays must serialize as [] rather than null.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode raw: %v", err)
	}
	for _, field := range []string{"tailscaleIPs", "advertisedSubnets", "peers"} {
		if string(raw[field]) != "[]" {
			t.Errorf("%s = %s, want []", field, raw[field])
		}
	}
	st := decodeStatus(t, body)
	if st.Running || st.LoggedIn {
		t.Errorf("running=%v loggedIn=%v, want both false", st.Running, st.LoggedIn)
	}
	if st.BackendState != "NeedsLogin" {
		t.Errorf("backendState = %q", st.BackendState)
	}
	if st.AuthURL != "https://login.tailscale.com/a/abc123" {
		t.Errorf("authUrl = %q", st.AuthURL)
	}
	if st.Hostname != "my-node" {
		t.Errorf("hostname = %q, want tracked my-node", st.Hostname)
	}
	if st.AcceptRoutes {
		t.Error("acceptRoutes = true, want false")
	}
	if st.ControlURL != defaultControlURL {
		t.Errorf("controlUrl = %q, want %q", st.ControlURL, defaultControlURL)
	}
	if st.DNSName != "" || st.Tailnet != "" || st.MagicDNSSuffix != "" {
		t.Errorf("identity fields should be empty: %+v", st)
	}
}

func TestStatusBackendError(t *testing.T) {
	fake := &fakeBackend{statusErr: errors.New("localapi unavailable")}
	_, baseURL := newTestManager(t, Config{}, fake)
	code, body := httpRequest(t, http.MethodGet, baseURL+"/status", "", "")
	if code != http.StatusBadGateway {
		t.Fatalf("GET /status = %d, want 502 (%s)", code, body)
	}
	if m := decodeMap(t, body); !strings.Contains(fmt.Sprint(m["error"]), "localapi unavailable") {
		t.Fatalf("error body = %v", m)
	}
}

func TestIsLoggedIn(t *testing.T) {
	ip := netip.MustParseAddr("100.64.1.2")
	cases := []struct {
		name string
		st   *ipnstate.Status
		want bool
	}{
		{"running", &ipnstate.Status{BackendState: "Running"}, true},
		{"starting with ip", &ipnstate.Status{BackendState: "Starting", TailscaleIPs: []netip.Addr{ip}}, true},
		{"starting without ip", &ipnstate.Status{BackendState: "Starting"}, false},
		{"needs login", &ipnstate.Status{BackendState: "NeedsLogin"}, false},
		{"needs machine auth", &ipnstate.Status{BackendState: "NeedsMachineAuth"}, false},
		{"stopped", &ipnstate.Status{BackendState: "Stopped"}, false},
		{"no state", &ipnstate.Status{BackendState: "NoState"}, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		if got := isLoggedIn(tc.st); got != tc.want {
			t.Errorf("isLoggedIn(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAdvertisedSubnetsFiltersDefaultRoutes(t *testing.T) {
	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()
	k3 := key.NewNode().Public()
	fake := &fakeBackend{status: &ipnstate.Status{
		BackendState: "Running",
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			// Exit node + subnet router advertising default routes too.
			k1: {
				ID:            tailcfg.StableNodeID("nExit"),
				HostName:      "exit-node",
				PrimaryRoutes: prefixes("0.0.0.0/0", "::/0", "10.20.0.0/16"),
			},
			// Subnet router with IPv6 subnet and a duplicate of 10.20.0.0/16.
			k2: {
				ID:            tailcfg.StableNodeID("nSubnet"),
				HostName:      "subnet-router",
				PrimaryRoutes: prefixes("10.20.0.0/16", "fd12:3456::/48"),
			},
			// Peer advertising only default routes adds nothing.
			k3: {
				ID:            tailcfg.StableNodeID("nExit2"),
				HostName:      "exit-only",
				PrimaryRoutes: prefixes("0.0.0.0/0", "::/0"),
			},
		},
	}}
	m, err := newForTest(Config{StateDir: t.TempDir(), ControlAddr: "127.0.0.1:0"}, fake)
	if err != nil {
		t.Fatalf("newForTest: %v", err)
	}
	st, err := fake.Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	resp := m.buildStatus(st)
	if want := []string{"10.20.0.0/16", "fd12:3456::/48"}; !equalStrings(resp.AdvertisedSubnets, want) {
		t.Fatalf("advertisedSubnets = %v, want %v", resp.AdvertisedSubnets, want)
	}
	for _, p := range resp.Peers {
		if p.Subnets == nil {
			t.Errorf("peer %s subnets = nil, want empty slice", p.Name)
		}
		for _, s := range p.Subnets {
			if s == "0.0.0.0/0" || s == "::/0" {
				t.Errorf("peer %s subnets includes default route: %v", p.Name, p.Subnets)
			}
		}
		if p.Name == "exit-only" && len(p.Subnets) != 0 {
			t.Errorf("exit-only peer subnets = %v, want none", p.Subnets)
		}
	}

	// Peer with nil PrimaryRoutes must not panic.
	if got := peerSubnets(&ipnstate.PeerStatus{}); len(got) != 0 {
		t.Errorf("nil routes subnets = %v", got)
	}
}

// ---------------------------------------------------------------------------
// /ping
// ---------------------------------------------------------------------------

func TestPing(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	_, baseURL := newTestManager(t, Config{}, fake)

	// Direct connection result.
	fake.mu.Lock()
	fake.pingResult = &ipnstate.PingResult{
		IP:             "100.64.1.9",
		LatencySeconds: 0.012345,
		Endpoint:       "203.0.113.5:41641",
	}
	fake.mu.Unlock()

	code, body := httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"100.64.1.9"}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /ping = %d (%s)", code, body)
	}
	var pr PingResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		t.Fatalf("decode ping: %v", err)
	}
	if !pr.OK || pr.IP != "100.64.1.9" || pr.LatencyMs != 12.345 || !pr.Direct || pr.Endpoint != "203.0.113.5:41641" || pr.DERPRegion != "" {
		t.Fatalf("ping response = %+v", pr)
	}
	fake.mu.Lock()
	gotIP, gotType, hadDeadline := fake.lastPingIP, fake.lastPingType, fake.lastPingHadDeadline
	fake.mu.Unlock()
	if gotIP != "100.64.1.9" || gotType != tailcfg.PingDisco || !hadDeadline {
		t.Fatalf("backend ping call = ip %q type %q deadline %v", gotIP, gotType, hadDeadline)
	}

	// DERP-relayed result uses the region code.
	fake.mu.Lock()
	fake.pingResult = &ipnstate.PingResult{LatencySeconds: 0.25, Endpoint: "", DERPRegionID: 7, DERPRegionCode: "fra"}
	fake.mu.Unlock()
	code, body = httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"100.64.1.9"}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /ping (derp) = %d (%s)", code, body)
	}
	if err := json.Unmarshal(body, &pr); err != nil {
		t.Fatalf("decode ping: %v", err)
	}
	if !pr.OK || pr.Direct || pr.Endpoint != "" || pr.DERPRegion != "fra" || pr.LatencyMs != 250 {
		t.Fatalf("derp ping response = %+v", pr)
	}

	// DERP region ID fallback when no code is present.
	fake.mu.Lock()
	fake.pingResult = &ipnstate.PingResult{LatencySeconds: 0.001, DERPRegionID: 12}
	fake.mu.Unlock()
	code, body = httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"100.64.1.9"}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /ping (derp id) = %d (%s)", code, body)
	}
	pr = decodeMapPing(t, body)
	if pr.DERPRegion != "12" || pr.Direct {
		t.Fatalf("derp-id ping response = %+v", pr)
	}

	// IPv6 target and IPv4-mapped normalization.
	code, body = httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":" fd7a:115c:a1e0::9 "}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /ping (ipv6) = %d (%s)", code, body)
	}
	fake.mu.Lock()
	gotIP = fake.lastPingIP
	fake.mu.Unlock()
	if gotIP != "fd7a:115c:a1e0::9" {
		t.Fatalf("ipv6 ping target = %q", gotIP)
	}

	code, body = httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"::ffff:100.64.1.9"}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /ping (mapped) = %d (%s)", code, body)
	}
	if pr := decodeMapPing(t, body); pr.IP != "100.64.1.9" {
		t.Fatalf("mapped ping ip = %q, want 100.64.1.9", pr.IP)
	}

	// Parameter validation errors -> 400, backend never called.
	fake.mu.Lock()
	fake.lastPingIP = ""
	fake.mu.Unlock()
	badBodies := []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"missing ip", `{}`},
		{"invalid ip", `{"ip":"not-an-ip"}`},
		{"out of range ip", `{"ip":"999.1.1.1"}`},
		{"ip with port", `{"ip":"100.64.1.9:80"}`},
		{"ip with zone", `{"ip":"fe80::1%en0"}`},
		{"wrong type", `{"ip":123}`},
		{"malformed json", `{"ip":`},
		{"trailing garbage", `{"ip":"100.64.1.9"} {"x":1}`},
	}
	for _, tc := range badBodies {
		code, body := httpRequest(t, http.MethodPost, baseURL+"/ping", tc.body, "")
		if code != http.StatusBadRequest {
			t.Errorf("POST /ping (%s) = %d, want 400 (%s)", tc.name, code, body)
		}
		if m := decodeMap(t, body); m["error"] == nil {
			t.Errorf("POST /ping (%s) error body = %v", tc.name, m)
		}
	}
	fake.mu.Lock()
	gotIP = fake.lastPingIP
	fake.mu.Unlock()
	if gotIP != "" {
		t.Fatalf("invalid ping requests reached backend (last ip %q)", gotIP)
	}

	// Backend error.
	fake.mu.Lock()
	fake.pingErr = errors.New("peer offline")
	fake.mu.Unlock()
	code, body = httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"100.64.1.9"}`, "")
	if code != http.StatusBadGateway {
		t.Fatalf("POST /ping (backend error) = %d, want 502 (%s)", code, body)
	}
	if pr := decodeMapPing(t, body); pr.OK || !strings.Contains(pr.Error, "peer offline") {
		t.Fatalf("backend error response = %+v", pr)
	}

	// PingResult.Err surfaced as failure.
	fake.mu.Lock()
	fake.pingErr = nil
	fake.pingResult = &ipnstate.PingResult{IP: "100.64.1.9", Err: "timeout waiting for disco"}
	fake.mu.Unlock()
	code, body = httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"100.64.1.9"}`, "")
	if code != http.StatusBadGateway {
		t.Fatalf("POST /ping (result err) = %d, want 502 (%s)", code, body)
	}
	if pr := decodeMapPing(t, body); pr.OK || !strings.Contains(pr.Error, "disco") {
		t.Fatalf("result error response = %+v", pr)
	}
}

func TestPingTimeout(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	m, baseURL := newTestManager(t, Config{}, fake)
	m.pingTimeout = 40 * time.Millisecond

	fake.mu.Lock()
	fake.pingFn = func(ctx context.Context, ip netip.Addr, typ tailcfg.PingType) (*ipnstate.PingResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	fake.mu.Unlock()

	start := time.Now()
	code, body := httpRequest(t, http.MethodPost, baseURL+"/ping", `{"ip":"100.64.1.9"}`, "")
	elapsed := time.Since(start)
	if code != http.StatusBadGateway {
		t.Fatalf("POST /ping timeout = %d, want 502 (%s)", code, body)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ping timeout took %v, want ~40ms", elapsed)
	}
	fake.mu.Lock()
	hadDeadline := fake.lastPingHadDeadline
	fake.mu.Unlock()
	if !hadDeadline {
		t.Fatal("ping context had no deadline")
	}
}

func decodeMapPing(t *testing.T, body []byte) PingResponse {
	t.Helper()
	var pr PingResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		t.Fatalf("decode ping: %v (body=%s)", err, body)
	}
	return pr
}

// ---------------------------------------------------------------------------
// /login & /logout
// ---------------------------------------------------------------------------

func TestLoginAlreadyRunning(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	_, baseURL := newTestManager(t, Config{}, fake)

	code, body := httpRequest(t, http.MethodPost, baseURL+"/login", "", "")
	if code != http.StatusOK {
		t.Fatalf("POST /login = %d (%s)", code, body)
	}
	st := decodeStatus(t, body)
	if !st.Running || !st.LoggedIn {
		t.Fatalf("login status = %+v", st)
	}
	fake.mu.Lock()
	calls := fake.loginCalls
	fake.mu.Unlock()
	if calls != 0 {
		t.Fatalf("StartLoginInteractive called %d times for a running node, want 0", calls)
	}
}

func TestLoginWaitsForAuthURL(t *testing.T) {
	fake := &fakeBackend{status: &ipnstate.Status{BackendState: "NeedsLogin"}}
	fake.onLogin = func() {
		fake.mu.Lock()
		fake.status.AuthURL = "https://login.tailscale.com/a/xyz"
		fake.mu.Unlock()
	}
	_, baseURL := newTestManager(t, Config{}, fake)

	code, body := httpRequest(t, http.MethodPost, baseURL+"/login", "", "")
	if code != http.StatusOK {
		t.Fatalf("POST /login = %d (%s)", code, body)
	}
	st := decodeStatus(t, body)
	if st.AuthURL != "https://login.tailscale.com/a/xyz" {
		t.Fatalf("authUrl = %q", st.AuthURL)
	}
	if st.Running || st.LoggedIn {
		t.Errorf("running=%v loggedIn=%v before auth completes, want false", st.Running, st.LoggedIn)
	}
	fake.mu.Lock()
	calls := fake.loginCalls
	fake.mu.Unlock()
	if calls != 1 {
		t.Fatalf("loginCalls = %d, want 1", calls)
	}
}

func TestLoginReachesRunning(t *testing.T) {
	fake := &fakeBackend{status: &ipnstate.Status{BackendState: "NeedsLogin"}}
	fake.onLogin = func() {
		fake.setStatus(runningStatus())
	}
	_, baseURL := newTestManager(t, Config{}, fake)

	code, body := httpRequest(t, http.MethodPost, baseURL+"/login", "", "")
	if code != http.StatusOK {
		t.Fatalf("POST /login = %d (%s)", code, body)
	}
	st := decodeStatus(t, body)
	if !st.Running || !st.LoggedIn || st.BackendState != "Running" {
		t.Fatalf("status after login = %+v", st)
	}
	if !equalStrings(st.TailscaleIPs, []string{"100.64.1.2"}) {
		t.Fatalf("tailscaleIPs = %v", st.TailscaleIPs)
	}
}

func TestLoginTimeoutReturnsLatestStatus(t *testing.T) {
	fake := &fakeBackend{status: &ipnstate.Status{BackendState: "NeedsLogin"}}
	m, baseURL := newTestManager(t, Config{}, fake)
	m.loginTimeout = 80 * time.Millisecond

	start := time.Now()
	code, body := httpRequest(t, http.MethodPost, baseURL+"/login", "", "")
	elapsed := time.Since(start)
	if code != http.StatusOK {
		t.Fatalf("POST /login timeout = %d, want 200 (%s)", code, body)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("login wait took %v, want ~80ms", elapsed)
	}
	st := decodeStatus(t, body)
	if st.AuthURL != "" || st.BackendState != "NeedsLogin" {
		t.Fatalf("timeout status = %+v", st)
	}
	fake.mu.Lock()
	calls := fake.loginCalls
	fake.mu.Unlock()
	if calls != 1 {
		t.Fatalf("loginCalls = %d, want 1", calls)
	}
}

func TestLoginErrors(t *testing.T) {
	fake := &fakeBackend{status: &ipnstate.Status{BackendState: "NeedsLogin"}, loginErr: errors.New("control unreachable")}
	_, baseURL := newTestManager(t, Config{}, fake)
	code, body := httpRequest(t, http.MethodPost, baseURL+"/login", "", "")
	if code != http.StatusBadGateway {
		t.Fatalf("POST /login with failing backend = %d, want 502 (%s)", code, body)
	}
	if m := decodeMap(t, body); !strings.Contains(fmt.Sprint(m["error"]), "control unreachable") {
		t.Fatalf("error body = %v", m)
	}

	fake2 := &fakeBackend{statusErr: errors.New("status boom")}
	_, baseURL2 := newTestManager(t, Config{}, fake2)
	code, body = httpRequest(t, http.MethodPost, baseURL2+"/login", "", "")
	if code != http.StatusBadGateway {
		t.Fatalf("POST /login with status error = %d, want 502 (%s)", code, body)
	}
}

func TestLogout(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	_, baseURL := newTestManager(t, Config{}, fake)

	code, body := httpRequest(t, http.MethodPost, baseURL+"/logout", "", "")
	if code != http.StatusOK {
		t.Fatalf("POST /logout = %d (%s)", code, body)
	}
	if m := decodeMap(t, body); m["ok"] != true {
		t.Fatalf("logout body = %v", m)
	}
	fake.mu.Lock()
	calls := fake.logoutCalls
	fake.mu.Unlock()
	if calls != 1 {
		t.Fatalf("logoutCalls = %d, want 1", calls)
	}

	fake.mu.Lock()
	fake.logoutErr = errors.New("logout refused")
	fake.mu.Unlock()
	code, body = httpRequest(t, http.MethodPost, baseURL+"/logout", "", "")
	if code != http.StatusBadGateway {
		t.Fatalf("POST /logout (error) = %d, want 502 (%s)", code, body)
	}
	if m := decodeMap(t, body); !strings.Contains(fmt.Sprint(m["error"]), "logout refused") {
		t.Fatalf("error body = %v", m)
	}
}

// ---------------------------------------------------------------------------
// /prefs
// ---------------------------------------------------------------------------

func TestPrefsUpdateAll(t *testing.T) {
	fake := &fakeBackend{
		status: &ipnstate.Status{BackendState: "NeedsLogin"},
		prefs:  &ipn.Prefs{Hostname: "lumi", RouteAll: true},
	}
	_, baseURL := newTestManager(t, Config{Hostname: "lumi", AcceptRoutes: true}, fake)

	code, body := httpRequest(t, http.MethodPost, baseURL+"/prefs",
		`{"hostname":"newname","exitNode":"100.64.9.9","acceptRoutes":false}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /prefs = %d (%s)", code, body)
	}
	mp := fake.lastEdit()
	if mp == nil {
		t.Fatal("backend EditPrefs was not called")
	}
	if !mp.HostnameSet || mp.Hostname != "newname" {
		t.Errorf("hostname mask = (set %v, %q)", mp.HostnameSet, mp.Hostname)
	}
	if !mp.RouteAllSet || mp.RouteAll {
		t.Errorf("routeAll mask = (set %v, %v), want (true, false)", mp.RouteAllSet, mp.RouteAll)
	}
	if !mp.ExitNodeIPSet || mp.ExitNodeIP.String() != "100.64.9.9" {
		t.Errorf("exitNodeIP mask = (set %v, %v)", mp.ExitNodeIPSet, mp.ExitNodeIP)
	}
	if !mp.ExitNodeIDSet || mp.ExitNodeID != "" {
		t.Errorf("exitNodeID mask = (set %v, %q), want cleared", mp.ExitNodeIDSet, mp.ExitNodeID)
	}

	st := decodeStatus(t, body)
	if st.Hostname != "newname" {
		t.Errorf("status hostname = %q, want newname", st.Hostname)
	}
	if st.ExitNode != "100.64.9.9" {
		t.Errorf("status exitNode = %q, want 100.64.9.9", st.ExitNode)
	}
	if st.AcceptRoutes {
		t.Error("status acceptRoutes = true, want false")
	}
}

func TestPrefsExitNodeByIDAndClear(t *testing.T) {
	fake := &fakeBackend{
		status: &ipnstate.Status{BackendState: "NeedsLogin"},
		prefs:  &ipn.Prefs{Hostname: "lumi", RouteAll: true},
	}
	_, baseURL := newTestManager(t, Config{}, fake)

	// Node ID.
	code, body := httpRequest(t, http.MethodPost, baseURL+"/prefs", `{"exitNode":"nABC123CNTRL"}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /prefs (node id) = %d (%s)", code, body)
	}
	mp := fake.lastEdit()
	if !mp.ExitNodeIDSet || string(mp.ExitNodeID) != "nABC123CNTRL" {
		t.Errorf("exitNodeID mask = (set %v, %q)", mp.ExitNodeIDSet, mp.ExitNodeID)
	}
	if mp.ExitNodeIPSet && mp.ExitNodeIP.IsValid() {
		t.Errorf("exitNodeIP should be cleared, got %v", mp.ExitNodeIP)
	}
	if mp.HostnameSet || mp.RouteAllSet {
		t.Errorf("unrelated masks should stay false: hostname=%v routeAll=%v", mp.HostnameSet, mp.RouteAllSet)
	}
	st := decodeStatus(t, body)
	if st.ExitNode != "nABC123CNTRL" {
		t.Errorf("status exitNode = %q, want nABC123CNTRL", st.ExitNode)
	}

	// Clear with empty string.
	code, body = httpRequest(t, http.MethodPost, baseURL+"/prefs", `{"exitNode":""}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /prefs (clear) = %d (%s)", code, body)
	}
	mp = fake.lastEdit()
	if !mp.ExitNodeIDSet || mp.ExitNodeID != "" || !mp.ExitNodeIPSet || mp.ExitNodeIP.IsValid() {
		t.Errorf("clear mask = ID(set %v %q) IP(set %v %v)", mp.ExitNodeIDSet, mp.ExitNodeID, mp.ExitNodeIPSet, mp.ExitNodeIP)
	}
	st = decodeStatus(t, body)
	if st.ExitNode != "" {
		t.Errorf("status exitNode after clear = %q, want empty", st.ExitNode)
	}

	// Only acceptRoutes.
	code, body = httpRequest(t, http.MethodPost, baseURL+"/prefs", `{"acceptRoutes":true}`, "")
	if code != http.StatusOK {
		t.Fatalf("POST /prefs (routes) = %d (%s)", code, body)
	}
	mp = fake.lastEdit()
	if !mp.RouteAllSet || !mp.RouteAll || mp.HostnameSet || mp.ExitNodeIDSet || mp.ExitNodeIPSet {
		t.Errorf("acceptRoutes mask = %+v", mp)
	}
	if st := decodeStatus(t, body); !st.AcceptRoutes {
		t.Error("status acceptRoutes = false, want true")
	}
}

func TestPrefsValidation(t *testing.T) {
	fake := &fakeBackend{
		status: &ipnstate.Status{BackendState: "NeedsLogin"},
		prefs:  &ipn.Prefs{Hostname: "lumi", RouteAll: true},
	}
	_, baseURL := newTestManager(t, Config{Hostname: "lumi"}, fake)

	bad := []struct {
		name string
		body string
	}{
		{"empty object", `{}`},
		{"empty body", ``},
		{"malformed json", `{"hostname":`},
		{"empty hostname", `{"hostname":""}`},
		{"whitespace hostname", `{"hostname":"   "}`},
		{"hostname with space", `{"hostname":"bad host"}`},
		{"hostname leading dash", `{"hostname":"-bad"}`},
		{"hostname too long", `{"hostname":"` + strings.Repeat("a", 64) + `"}`},
		{"exit node with space", `{"exitNode":"node id"}`},
		{"exit node control char", `{"exitNode":"node\u0001id"}`},
		{"wrong type", `{"acceptRoutes":"yes"}`},
		{"trailing garbage", `{"acceptRoutes":true} extra`},
	}
	for _, tc := range bad {
		code, body := httpRequest(t, http.MethodPost, baseURL+"/prefs", tc.body, "")
		if code != http.StatusBadRequest {
			t.Errorf("POST /prefs (%s) = %d, want 400 (%s)", tc.name, code, body)
		}
		if m := decodeMap(t, body); m["error"] == nil {
			t.Errorf("POST /prefs (%s) error body = %v", tc.name, m)
		}
	}
	if n := fake.editCallCount(); n != 0 {
		t.Fatalf("invalid /prefs requests reached backend: %d edits", n)
	}
}

func TestPrefsBackendErrorKeepsState(t *testing.T) {
	fake := &fakeBackend{
		status:  &ipnstate.Status{BackendState: "NeedsLogin"},
		prefs:   &ipn.Prefs{Hostname: "lumi", RouteAll: true},
		editErr: errors.New("prefs rejected"),
	}
	m, baseURL := newTestManager(t, Config{Hostname: "lumi", AcceptRoutes: true, ExitNode: "100.64.8.8"}, fake)

	code, body := httpRequest(t, http.MethodPost, baseURL+"/prefs",
		`{"hostname":"changed","acceptRoutes":false,"exitNode":"100.64.9.9"}`, "")
	if code != http.StatusBadGateway {
		t.Fatalf("POST /prefs (backend error) = %d, want 502 (%s)", code, body)
	}
	if m2 := decodeMap(t, body); !strings.Contains(fmt.Sprint(m2["error"]), "prefs rejected") {
		t.Fatalf("error body = %v", m2)
	}

	// Tracked state remains what it was before the failed edit.
	m.mu.Lock()
	hostname, exitNode, acceptRoutes := m.hostname, m.exitNode, m.acceptRoutes
	m.mu.Unlock()
	if hostname != "lumi" || exitNode != "100.64.8.8" || !acceptRoutes {
		t.Fatalf("state mutated after failed edit: hostname=%q exitNode=%q acceptRoutes=%v", hostname, exitNode, acceptRoutes)
	}
}

// ---------------------------------------------------------------------------
// /stop, routing, close
// ---------------------------------------------------------------------------

func TestStopEndpoint(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	m, baseURL := newTestManager(t, Config{}, fake)

	select {
	case <-m.StopChan():
		t.Fatal("stop channel closed before /stop")
	default:
	}
	code, body := httpRequest(t, http.MethodPost, baseURL+"/stop", "", "")
	if code != http.StatusOK {
		t.Fatalf("POST /stop = %d (%s)", code, body)
	}
	if mm := decodeMap(t, body); mm["ok"] != true {
		t.Fatalf("stop body = %v", mm)
	}
	select {
	case <-m.StopChan():
	case <-time.After(time.Second):
		t.Fatal("stop channel was not closed by /stop")
	}
}

func TestRoutingAndMethods(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	_, baseURL := newTestManager(t, Config{Token: "tok"}, fake)

	if code, _ := httpRequest(t, http.MethodGet, baseURL+"/nope", "", "tok"); code != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", code)
	}
	if code, _ := httpRequest(t, http.MethodPost, baseURL+"/health", "", "tok"); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /health = %d, want 405", code)
	}
	if code, _ := httpRequest(t, http.MethodGet, baseURL+"/logout", "", "tok"); code != http.StatusMethodNotAllowed {
		t.Errorf("GET /logout = %d, want 405", code)
	}
	if code, _ := httpRequest(t, http.MethodGet, baseURL+"/login", "", "tok"); code != http.StatusMethodNotAllowed {
		t.Errorf("GET /login = %d, want 405", code)
	}
}

func TestCloseShutsDownHTTP(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	m, baseURL := newTestManager(t, Config{}, fake)

	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	select {
	case <-m.StopChan():
	default:
		t.Fatal("Close did not close stop channel")
	}
	client := &http.Client{Timeout: 500 * time.Millisecond}
	if resp, err := client.Get(baseURL + "/health"); err == nil {
		resp.Body.Close()
		t.Fatal("control server still serving after Close")
	}
}

func TestSetSocksAddrValidation(t *testing.T) {
	fake := &fakeBackend{status: runningStatus()}
	m, err := newForTest(Config{StateDir: t.TempDir(), ControlAddr: "127.0.0.1:0"}, fake)
	if err != nil {
		t.Fatalf("newForTest: %v", err)
	}
	if err := m.SetSocksAddr("0.0.0.0:1080"); err == nil {
		t.Fatal("SetSocksAddr(non-loopback) = nil, want error")
	}
	if err := m.SetSocksAddr("127.0.0.1:5555"); err != nil {
		t.Fatalf("SetSocksAddr(loopback): %v", err)
	}
	if got := m.SocksAddr(); got != "127.0.0.1:5555" {
		t.Fatalf("SocksAddr = %q", got)
	}
}

func TestKeyEventFilter(t *testing.T) {
	key := []string{
		"magicsock: home is now 1.2.3.4:41641",
		"control: netmap update",
		"controlclient: state changed",
		"wgengine: something failed",
		"panic: boom",
	}
	for _, msg := range key {
		if !isKeyEvent(msg) {
			t.Errorf("isKeyEvent(%q) = false, want true", msg)
		}
	}
	noise := []string{
		"magicsock: disco: node 1234 sent ping",
		"wgengine: [v1] handshake completed",
		"dns: cache lookup",
	}
	for _, msg := range noise {
		if isKeyEvent(msg) {
			t.Errorf("isKeyEvent(%q) = true, want false", msg)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
