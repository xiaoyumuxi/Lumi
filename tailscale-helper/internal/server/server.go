// Package server manages the embedded userspace Tailscale node (tsnet) and
// exposes a loopback-only, optionally token-authenticated HTTP control API
// consumed by lumi-core / Rill.
//
// The node runs entirely in userspace: tsnet never creates a utun device,
// never touches the system network configuration, and never conflicts with
// other VPN TUN interfaces. Local processes reach the tailnet through the
// companion loopback SOCKS5 proxy wired to Manager.DialContext.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lumi/lumi-tsnet/internal/socks"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// Version identifies this embedded tailscale helper in /health responses.
const Version = "lumi-tsnet/0.1.0"

// defaultControlURL matches tsnet's built-in Tailscale coordination server.
const defaultControlURL = "https://controlplane.tailscale.com"

const (
	stateRunning = "Running"

	defaultHostname         = "lumi"
	defaultLoginTimeout     = 10 * time.Second
	defaultLoginPoll        = 100 * time.Millisecond
	defaultPingTimeout      = 5 * time.Second
	defaultStatusTimeout    = 5 * time.Second
	defaultPrefsTimeout     = 10 * time.Second
	maxRequestBodyBytes     = 1 << 20
	controlShutdownTimeout  = 5 * time.Second
	maxHostnameLen          = 63
	maxExitNodeValueLen     = 128
	tsnetStateDirPerm       = 0o700
	authorizationHeaderName = "Authorization"
	bearerPrefix            = "Bearer "
	debugEnvVar             = "LUMI_TSNET_DEBUG"
)

// Config configures a Manager. All listen addresses must be loopback.
type Config struct {
	// StateDir is the persistent node state directory. Created with 0700.
	StateDir string
	// ControlAddr is the loopback address the control HTTP API listens on.
	ControlAddr string
	// Hostname is the Tailscale node hostname. Defaults to "lumi".
	Hostname string
	// ControlURL optionally overrides the coordination server.
	// Must be https:// (or http:// on a loopback host).
	ControlURL string
	// AcceptRoutes maps to the RouteAll pref (subnet routes from peers).
	AcceptRoutes bool
	// ExitNode optionally selects an exit node by IP or node ID.
	ExitNode string
	// Token is the shared bearer token. Callers should read it from the
	// LUMI_TSNET_TOKEN environment variable, never from CLI flags.
	Token string
	// SocksAddr is the bound address of the companion SOCKS5 proxy, for
	// reporting in /health and /status. May be set later via SetSocksAddr.
	SocksAddr string
}

// Backend is the subset of *local.Client used by the control API. It is an
// interface so handlers can be unit-tested without a live tailnet.
type Backend interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	StartLoginInteractive(ctx context.Context) error
	Logout(ctx context.Context) error
	Ping(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error)
	EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

// HealthResponse is returned by GET /health.
type HealthResponse struct {
	OK        bool   `json:"ok"`
	Embedded  bool   `json:"embedded"`
	SocksAddr string `json:"socksAddr"`
	Version   string `json:"version"`
}

// PeerResponse is one entry of StatusResponse.Peers.
type PeerResponse struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	DNSName        string   `json:"dnsName"`
	OS             string   `json:"os"`
	IPs            []string `json:"ips"`
	Online         bool     `json:"online"`
	Active         bool     `json:"active"`
	ExitNode       bool     `json:"exitNode"`
	ExitNodeOption bool     `json:"exitNodeOption"`
	Relay          string   `json:"relay"`
	Relayed        bool     `json:"relayed"`
	CurAddr        string   `json:"curAddr"`
	RxBytes        int64    `json:"rxBytes"`
	TxBytes        int64    `json:"txBytes"`
	Subnets        []string `json:"subnets"`
}

// StatusResponse is the stable JSON shape returned by /status, /login and
// /prefs.
type StatusResponse struct {
	ExitWarning       string         `json:"exitWarning,omitempty"`
	DirectWarning     string         `json:"directWarning"`
	Installed         bool           `json:"installed"`
	Embedded          bool           `json:"embedded"`
	Running           bool           `json:"running"`
	BackendState      string         `json:"backendState"`
	LoggedIn          bool           `json:"loggedIn"`
	AuthURL           string         `json:"authUrl"`
	Hostname          string         `json:"hostname"`
	DNSName           string         `json:"dnsName"`
	Tailnet           string         `json:"tailnet"`
	MagicDNSSuffix    string         `json:"magicDnsSuffix"`
	TailscaleIPs      []string       `json:"tailscaleIPs"`
	SocksAddr         string         `json:"socksAddr"`
	ExitNode          string         `json:"exitNode"`
	AcceptRoutes      bool           `json:"acceptRoutes"`
	ControlURL        string         `json:"controlUrl"`
	AdvertisedSubnets []string       `json:"advertisedSubnets"`
	Peers             []PeerResponse `json:"peers"`
}

// PingResponse is returned by POST /ping.
type PingResponse struct {
	OK         bool    `json:"ok"`
	IP         string  `json:"ip"`
	LatencyMs  float64 `json:"latencyMs"`
	Direct     bool    `json:"direct"`
	Relayed    bool    `json:"relayed"`
	Endpoint   string  `json:"endpoint"`
	DERPRegion string  `json:"derpRegion"`
	Error      string  `json:"error,omitempty"`
}

type okResponse struct {
	OK bool `json:"ok"`
}

type prefsRequest struct {
	Hostname     *string `json:"hostname"`
	ExitNode     *string `json:"exitNode"`
	AcceptRoutes *bool   `json:"acceptRoutes"`
}

type pingRequest struct {
	IP string `json:"ip"`
}

// Manager owns the tsnet.Server lifecycle, the control HTTP server and the
// reported runtime state.
type Manager struct {
	paths         map[netip.Addr]pathResult
	probing       bool
	probeTarget   netip.Addr
	cancelProbe   context.CancelFunc
	cancelMonitor context.CancelFunc
	lastProbe     time.Time
	cfg           Config
	token         string

	mu           sync.Mutex
	ts           *tsnet.Server
	tsStarted    bool
	backend      Backend
	httpSrv      *http.Server
	httpLn       net.Listener
	hostname     string
	exitNode     string
	acceptRoutes bool
	socksAddr    string

	loginTimeout      time.Duration
	loginPollInterval time.Duration
	pingTimeout       time.Duration
	statusTimeout     time.Duration
	prefsTimeout      time.Duration

	debug  bool
	logf   func(format string, args ...any)
	stderr io.Writer
	logMu  sync.Mutex

	stopCh    chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
}

// New validates cfg and prepares the embedded tsnet.Server (not yet started).
func New(cfg Config) (*Manager, error) {
	m, err := newBase(cfg)
	if err != nil {
		return nil, err
	}
	m.ts = &tsnet.Server{
		Dir:        m.cfg.StateDir,
		Hostname:   m.cfg.Hostname,
		ControlURL: m.cfg.ControlURL,
		Ephemeral:  false,
		Logf:       m.logf,
		UserLogf:   m.userLogf,
	}
	return m, nil
}

// newForTest builds a Manager backed by an injected Backend and no tsnet
// instance. It is used by unit tests to exercise the HTTP control API.
func newForTest(cfg Config, backend Backend) (*Manager, error) {
	if backend == nil {
		return nil, errors.New("server: backend is required")
	}
	m, err := newBase(cfg)
	if err != nil {
		return nil, err
	}
	m.backend = backend
	m.stderr = io.Discard
	return m, nil
}

func newBase(cfg Config) (*Manager, error) {
	cfg, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		cfg:               cfg,
		token:             cfg.Token,
		hostname:          cfg.Hostname,
		exitNode:          cfg.ExitNode,
		acceptRoutes:      cfg.AcceptRoutes,
		socksAddr:         cfg.SocksAddr,
		loginTimeout:      defaultLoginTimeout,
		loginPollInterval: defaultLoginPoll,
		pingTimeout:       defaultPingTimeout,
		statusTimeout:     defaultStatusTimeout,
		prefsTimeout:      defaultPrefsTimeout,
		debug:             os.Getenv(debugEnvVar) == "1",
		stderr:            os.Stderr,
		stopCh:            make(chan struct{}),
	}
	m.logf = m.tsnetLogf
	return m, nil
}

func normalizeConfig(cfg Config) (Config, error) {
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return cfg, errors.New("server: state dir is required")
	}
	cfg.ControlAddr = strings.TrimSpace(cfg.ControlAddr)
	if cfg.ControlAddr == "" {
		return cfg, errors.New("server: control address is required")
	}
	if err := socks.ValidateLoopbackAddr(cfg.ControlAddr); err != nil {
		return cfg, fmt.Errorf("server: control address: %w", err)
	}
	cfg.Hostname = strings.TrimSpace(cfg.Hostname)
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if err := validateHostname(cfg.Hostname); err != nil {
		return cfg, err
	}
	cfg.ControlURL = strings.TrimSpace(cfg.ControlURL)
	if err := validateControlURL(cfg.ControlURL); err != nil {
		return cfg, err
	}
	cfg.ExitNode = strings.TrimSpace(cfg.ExitNode)
	if cfg.ExitNode != "" {
		if err := validateExitNodeValue(cfg.ExitNode); err != nil {
			return cfg, err
		}
	}
	cfg.SocksAddr = strings.TrimSpace(cfg.SocksAddr)
	if cfg.SocksAddr != "" {
		if err := socks.ValidateLoopbackAddr(cfg.SocksAddr); err != nil {
			return cfg, fmt.Errorf("server: socks address: %w", err)
		}
	}
	return cfg, nil
}

func validateHostname(h string) error {
	if len(h) == 0 || len(h) > maxHostnameLen {
		return fmt.Errorf("server: invalid hostname %q: must be 1-%d characters", h, maxHostnameLen)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return fmt.Errorf("server: invalid hostname %q: only letters, digits and '-' are allowed", h)
	}
	if h[0] == '-' || h[len(h)-1] == '-' {
		return fmt.Errorf("server: invalid hostname %q: must not start or end with '-'", h)
	}
	return nil
}

func validateControlURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("server: invalid control URL %q: %v", raw, err)
	}
	if u.Host == "" {
		return fmt.Errorf("server: invalid control URL %q: missing host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("server: invalid control URL %q: credentials in URL are not allowed", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return nil
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("server: invalid control URL %q: plain http is only allowed for loopback hosts", raw)
	default:
		return fmt.Errorf("server: invalid control URL %q: scheme must be https (or http on loopback)", raw)
	}
}

func validateExitNodeValue(v string) error {
	if _, err := netip.ParseAddr(v); err == nil {
		return nil
	}
	if len(v) == 0 || len(v) > maxExitNodeValueLen {
		return fmt.Errorf("server: invalid exit node %q: must be an IP address or node ID", v)
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return fmt.Errorf("server: invalid exit node %q: contains invalid characters", v)
		}
	}
	return nil
}

// StartTS creates the 0700 state directory, starts the tsnet.Server, obtains
// its LocalClient and applies the initial route/exit-node preferences.
func (m *Manager) StartTS(ctx context.Context) error {
	m.mu.Lock()
	if m.ts == nil {
		m.mu.Unlock()
		return errors.New("server: tsnet is not configured")
	}
	if m.tsStarted {
		m.mu.Unlock()
		return errors.New("server: tsnet already started")
	}
	m.tsStarted = true
	ts := m.ts
	m.mu.Unlock()

	if err := os.MkdirAll(m.cfg.StateDir, tsnetStateDirPerm); err != nil {
		return fmt.Errorf("server: create state dir: %w", err)
	}
	// Windows Chmod only toggles the read-only attribute and can fail even
	// on a writable directory. tsnet's state store applies the Windows ACL.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(m.cfg.StateDir, tsnetStateDirPerm); err != nil {
			return fmt.Errorf("server: chmod state dir: %w", err)
		}
	}
	if err := ts.Start(); err != nil {
		_ = ts.Close()
		return fmt.Errorf("server: start tsnet: %w", err)
	}
	lc, err := ts.LocalClient()
	if err != nil {
		_ = ts.Close()
		return fmt.Errorf("server: tsnet local client: %w", err)
	}
	m.mu.Lock()
	m.backend = lc
	m.mu.Unlock()

	mp := &ipn.MaskedPrefs{}
	mp.RouteAll = m.cfg.AcceptRoutes
	mp.RouteAllSet = true
	if m.cfg.ExitNode != "" {
		if err := setExitNodePrefs(mp, m.cfg.ExitNode); err != nil {
			return fmt.Errorf("server: exit node: %w", err)
		}
	}
	// The parent waits 10s for readiness, including tsnet startup. A slow
	// best-effort edit must not use that entire budget on Windows.
	initialTimeout := m.prefsTimeout
	if runtime.GOOS == "windows" {
		initialTimeout = min(initialTimeout, 3*time.Second)
	}
	prefsCtx, cancel := context.WithTimeout(ctx, initialTimeout)
	defer cancel()
	prefs, err := lc.EditPrefs(prefsCtx, mp)
	if err != nil {
		// The backend may reject pref edits before login on some control
		// servers; keep the node up so /login and /status still work.
		m.userLogf("initial prefs not applied: %v", err)
	} else {
		m.applyPrefsSnapshot(prefs, mp)
	}
	m.mu.Lock()
	select {
	case <-m.stopCh:
	default:
		watch, cancelWatch := context.WithCancel(context.Background())
		m.cancelMonitor = cancelWatch
		go m.monitorPaths(watch, lc)
	}
	m.mu.Unlock()
	return nil
}

// DialContext dials through the embedded tailnet. It is passed to the
// loopback SOCKS5 proxy (and matches socks.DialContext).
func (m *Manager) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	m.mu.Lock()
	ts := m.ts
	m.mu.Unlock()
	if ts == nil {
		return nil, errors.New("server: tsnet is not started")
	}
	if network == "udp4" || network == "udp" {
		return dialTailnetUDP(ctx, ts, address)
	}
	if network != "tcp" {
		return nil, errors.New("server: unsupported SOCKS network")
	}
	return ts.Dial(ctx, network, address)
}

// StartHTTP binds the loopback control listener and starts serving the
// control API. SocksAddr should already be set before calling it.
func (m *Manager) StartHTTP() error {
	m.mu.Lock()
	if m.httpSrv != nil {
		m.mu.Unlock()
		return errors.New("server: control server already started")
	}
	m.mu.Unlock()

	ln, err := net.Listen("tcp", m.cfg.ControlAddr)
	if err != nil {
		return fmt.Errorf("server: listen control %s: %w", m.cfg.ControlAddr, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || tcp.IP == nil || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return fmt.Errorf("server: control listener %s is not loopback", ln.Addr())
	}
	srv := &http.Server{
		Handler:           m.authMiddleware(m.routes()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	m.mu.Lock()
	if m.httpSrv != nil {
		m.mu.Unlock()
		_ = ln.Close()
		return errors.New("server: control server already started")
	}
	m.httpLn = ln
	m.httpSrv = srv
	m.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.userLogf("control server stopped: %v", err)
		}
	}()
	return nil
}

// Start is a convenience that runs StartTS followed by StartHTTP.
func (m *Manager) Start(ctx context.Context) error {
	if err := m.StartTS(ctx); err != nil {
		return err
	}
	if err := m.StartHTTP(); err != nil {
		_ = m.Close()
		return err
	}
	return nil
}

// ControlAddr returns the actual bound control API address.
func (m *Manager) ControlAddr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.httpLn != nil {
		return m.httpLn.Addr().String()
	}
	return m.cfg.ControlAddr
}

// SetSocksAddr records the bound SOCKS5 proxy address reported by the API.
func (m *Manager) SetSocksAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr != "" {
		if err := socks.ValidateLoopbackAddr(addr); err != nil {
			return fmt.Errorf("server: socks address: %w", err)
		}
	}
	m.mu.Lock()
	m.socksAddr = addr
	m.mu.Unlock()
	return nil
}

// SocksAddr returns the reported SOCKS5 proxy address.
func (m *Manager) SocksAddr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.socksAddr
}

// StopChan is closed when POST /stop is called or Close begins.
func (m *Manager) StopChan() <-chan struct{} { return m.stopCh }

func (m *Manager) requestStop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.cancelMonitor != nil {
			m.cancelMonitor()
		}
		if m.cancelProbe != nil {
			m.cancelProbe()
		}
		m.paths = nil
	})
}

// Close gracefully shuts down the control HTTP server and the tsnet.Server.
// It is idempotent.
func (m *Manager) Close() error {
	var firstErr error
	m.closeOnce.Do(func() {
		m.requestStop()
		m.mu.Lock()
		srv := m.httpSrv
		ts := m.ts
		started := m.tsStarted
		m.mu.Unlock()

		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), controlShutdownTimeout)
			err := srv.Shutdown(ctx)
			cancel()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				firstErr = err
				_ = srv.Close()
			}
		}
		if ts != nil && started {
			if err := ts.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

// ---------------------------------------------------------------------------
// HTTP routing & auth
// ---------------------------------------------------------------------------

func (m *Manager) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", m.handleHealth)
	mux.HandleFunc("GET /status", m.handleStatus)
	mux.HandleFunc("POST /login", m.handleLogin)
	mux.HandleFunc("POST /logout", m.handleLogout)
	mux.HandleFunc("POST /ping", m.handlePing)
	mux.HandleFunc("POST /prefs", m.handlePrefs)
	mux.HandleFunc("POST /networks", m.handleNetworks)
	mux.HandleFunc("POST /stop", m.handleStop)
	return mux
}

func (m *Manager) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /health carries no sensitive information and stays reachable
		// without credentials; everything else is protected when a token
		// is configured.
		if r.Method == http.MethodGet && r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		if m.token != "" {
			header := r.Header.Get(authorizationHeaderName)
			provided, ok := strings.CutPrefix(header, bearerPrefix)
			if !ok || subtle.ConstantTimeCompare([]byte(provided), []byte(m.token)) != 1 {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (m *Manager) backendOrError(w http.ResponseWriter) (Backend, bool) {
	m.mu.Lock()
	b := m.backend
	m.mu.Unlock()
	if b == nil {
		writeError(w, http.StatusServiceUnavailable, "backend not ready")
		return nil, false
	}
	return b, true
}

func (m *Manager) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{
		OK:        true,
		Embedded:  true,
		SocksAddr: m.SocksAddr(),
		Version:   Version,
	})
}

func (m *Manager) handleStatus(w http.ResponseWriter, r *http.Request) {
	b, ok := m.backendOrError(w)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), m.statusTimeout)
	defer cancel()
	st, err := b.Status(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("status failed: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, m.buildStatus(st))
}

func (m *Manager) handleLogin(w http.ResponseWriter, r *http.Request) {
	b, ok := m.backendOrError(w)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), m.loginTimeout)
	defer cancel()

	st, err := b.Status(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("status failed: %v", err))
		return
	}
	if st.BackendState == stateRunning {
		writeJSON(w, http.StatusOK, m.buildStatus(st))
		return
	}
	if err := b.StartLoginInteractive(ctx); err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("start login failed: %v", err))
		return
	}

	var last *ipnstate.Status
	for {
		if cur, err := b.Status(ctx); err == nil {
			last = cur
			if cur.AuthURL != "" || cur.BackendState == stateRunning {
				writeJSON(w, http.StatusOK, m.buildStatus(cur))
				return
			}
		}
		select {
		case <-ctx.Done():
			if last != nil {
				writeJSON(w, http.StatusOK, m.buildStatus(last))
				return
			}
			writeError(w, http.StatusBadGateway, "login status unavailable before timeout")
			return
		case <-m.stopCh:
			if last != nil {
				writeJSON(w, http.StatusOK, m.buildStatus(last))
				return
			}
			writeError(w, http.StatusServiceUnavailable, "server stopping")
			return
		case <-time.After(m.loginPollInterval):
		}
	}
}

func (m *Manager) handleLogout(w http.ResponseWriter, r *http.Request) {
	b, ok := m.backendOrError(w)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), m.statusTimeout)
	defer cancel()
	if err := b.Logout(ctx); err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("logout failed: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}

func (m *Manager) handlePing(w http.ResponseWriter, r *http.Request) {
	b, ok := m.backendOrError(w)
	if !ok {
		return
	}
	var req pingRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid request body: %v", err))
		return
	}
	raw := strings.TrimSpace(req.IP)
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.IsValid() || ip.Zone() != "" {
		writeError(w, http.StatusBadRequest, "invalid ip: must be a valid IPv4 or IPv6 address")
		return
	}
	ip = ip.Unmap()

	ctx, cancel := context.WithTimeout(r.Context(), m.pingTimeout)
	defer cancel()
	res, err := b.Ping(ctx, ip, tailcfg.PingDisco)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, PingResponse{
			OK:    false,
			IP:    ip.String(),
			Error: fmt.Sprintf("ping failed: %v", err),
		})
		return
	}
	if res == nil {
		writeJSON(w, http.StatusBadGateway, PingResponse{OK: false, IP: ip.String(), Error: "ping failed: empty result"})
		return
	}
	if res.Err != "" {
		writeJSON(w, http.StatusBadGateway, PingResponse{OK: false, IP: ip.String(), Error: res.Err})
		return
	}

	derpRegion := res.DERPRegionCode
	if derpRegion == "" && res.DERPRegionID != 0 {
		derpRegion = strconv.Itoa(int(res.DERPRegionID))
	}
	relayed := confirmedRelay(res)
	direct := res.Endpoint != "" && !relayed
	if direct {
		m.recordDirectPing(ip)
	}
	latencyMs := math.Round(res.LatencySeconds*1000*1000) / 1000
	writeJSON(w, http.StatusOK, PingResponse{
		OK:         true,
		IP:         ip.String(),
		LatencyMs:  latencyMs,
		Direct:     direct,
		Relayed:    relayed,
		Endpoint:   res.Endpoint,
		DERPRegion: derpRegion,
	})
}

func (m *Manager) handlePrefs(w http.ResponseWriter, r *http.Request) {
	b, ok := m.backendOrError(w)
	if !ok {
		return
	}
	var req prefsRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid request body: %v", err))
		return
	}
	if req.Hostname == nil && req.ExitNode == nil && req.AcceptRoutes == nil {
		writeError(w, http.StatusBadRequest, "no updatable fields provided (hostname, exitNode, acceptRoutes)")
		return
	}

	mp := &ipn.MaskedPrefs{}
	if req.Hostname != nil {
		h := strings.TrimSpace(*req.Hostname)
		if err := validateHostname(h); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		mp.Hostname = h
		mp.HostnameSet = true
	}
	if req.AcceptRoutes != nil {
		mp.RouteAll = *req.AcceptRoutes
		mp.RouteAllSet = true
	}
	if req.ExitNode != nil {
		if err := setExitNodePrefs(mp, strings.TrimSpace(*req.ExitNode)); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), m.prefsTimeout)
	defer cancel()
	prefs, err := b.EditPrefs(ctx, mp)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("update prefs failed: %v", err))
		return
	}
	m.applyPrefsSnapshot(prefs, mp)

	st, err := b.Status(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("status failed: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, m.buildStatus(st))
}

func (m *Manager) handleStop(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, okResponse{OK: true})
	m.requestStop()
}

// setExitNodePrefs fills mp with the masked prefs needed to point at v.
// An empty v clears the exit node. IPs go into ExitNodeIP, anything else is
// treated as a stable node ID.
func setExitNodePrefs(mp *ipn.MaskedPrefs, v string) error {
	if v == "" {
		mp.ExitNodeID = ""
		mp.ExitNodeIDSet = true
		mp.ExitNodeIP = netip.Addr{}
		mp.ExitNodeIPSet = true
		return nil
	}
	if ip, err := netip.ParseAddr(v); err == nil {
		if !ip.IsValid() || ip.Zone() != "" {
			return fmt.Errorf("invalid exit node IP %q", v)
		}
		mp.ExitNodeIP = ip.Unmap()
		mp.ExitNodeIPSet = true
		mp.ExitNodeID = ""
		mp.ExitNodeIDSet = true
		return nil
	}
	if err := validateExitNodeValue(v); err != nil {
		return err
	}
	mp.ExitNodeID = tailcfg.StableNodeID(v)
	mp.ExitNodeIDSet = true
	mp.ExitNodeIP = netip.Addr{}
	mp.ExitNodeIPSet = true
	return nil
}

func (m *Manager) applyPrefsSnapshot(prefs *ipn.Prefs, mp *ipn.MaskedPrefs) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mp == nil {
		if prefs == nil {
			return
		}
		if prefs.Hostname != "" {
			m.hostname = prefs.Hostname
		}
		m.acceptRoutes = prefs.RouteAll
		if prefs.ExitNodeIP.IsValid() {
			m.exitNode = prefs.ExitNodeIP.String()
		} else {
			m.exitNode = string(prefs.ExitNodeID)
		}
		return
	}
	// Prefer what we explicitly asked for; fill the rest from the returned
	// prefs snapshot when available.
	if mp.HostnameSet && mp.Hostname != "" {
		m.hostname = mp.Hostname
	} else if !mp.HostnameSet && prefs != nil && prefs.Hostname != "" {
		m.hostname = prefs.Hostname
	}
	if mp.RouteAllSet {
		m.acceptRoutes = mp.RouteAll
	} else if prefs != nil {
		m.acceptRoutes = prefs.RouteAll
	}
	if mp.ExitNodeIDSet || mp.ExitNodeIPSet {
		if mp.ExitNodeIP.IsValid() {
			m.exitNode = mp.ExitNodeIP.String()
		} else {
			m.exitNode = string(mp.ExitNodeID)
		}
	} else if prefs != nil {
		if prefs.ExitNodeIP.IsValid() {
			m.exitNode = prefs.ExitNodeIP.String()
		} else {
			m.exitNode = string(prefs.ExitNodeID)
		}
	}
}

// ---------------------------------------------------------------------------
// Status mapping
// ---------------------------------------------------------------------------

func (m *Manager) buildStatus(st *ipnstate.Status) StatusResponse {
	m.mu.Lock()
	hostname := m.hostname
	socksAddr := m.socksAddr
	exitNode := m.exitNode
	acceptRoutes := m.acceptRoutes
	controlURL := m.cfg.ControlURL
	m.mu.Unlock()

	if controlURL == "" {
		controlURL = defaultControlURL
	}
	if st == nil {
		st = &ipnstate.Status{}
	}

	resp := StatusResponse{
		Installed:         true,
		Embedded:          true,
		Running:           st.BackendState == stateRunning,
		BackendState:      st.BackendState,
		LoggedIn:          isLoggedIn(st),
		AuthURL:           st.AuthURL,
		Hostname:          hostname,
		TailscaleIPs:      []string{},
		SocksAddr:         socksAddr,
		ExitNode:          exitNode,
		AcceptRoutes:      acceptRoutes,
		ControlURL:        controlURL,
		AdvertisedSubnets: []string{},
		Peers:             []PeerResponse{},
	}

	if st.Self != nil {
		// Before login Self.HostName still carries the local OS hostname;
		// report the configured/tracked node hostname until the backend
		// has actually joined the tailnet.
		if st.Self.HostName != "" && (st.BackendState == stateRunning || st.BackendState == "Starting") {
			resp.Hostname = st.Self.HostName
		}
		resp.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	if st.CurrentTailnet != nil {
		resp.Tailnet = st.CurrentTailnet.Name
		resp.MagicDNSSuffix = strings.TrimSuffix(st.CurrentTailnet.MagicDNSSuffix, ".")
	}
	if resp.MagicDNSSuffix == "" {
		resp.MagicDNSSuffix = strings.TrimSuffix(st.MagicDNSSuffix, ".")
	}

	ips := st.TailscaleIPs
	if len(ips) == 0 && st.Self != nil {
		ips = st.Self.TailscaleIPs
	}
	for _, ip := range ips {
		if ip.IsValid() {
			resp.TailscaleIPs = append(resp.TailscaleIPs, ip.String())
		}
	}

	if st.ExitNodeStatus != nil && st.ExitNodeStatus.ID != "" {
		resp.ExitNode = string(st.ExitNodeStatus.ID)
	}

	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		resp.Peers = append(resp.Peers, peerFromStatus(p))
	}
	sort.Slice(resp.Peers, func(i, j int) bool {
		a, b := resp.Peers[i], resp.Peers[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.DNSName < b.DNSName
	})

	subnets := make(map[string]struct{})
	for _, p := range resp.Peers {
		for _, s := range p.Subnets {
			subnets[s] = struct{}{}
		}
	}
	for s := range subnets {
		resp.AdvertisedSubnets = append(resp.AdvertisedSubnets, s)
	}
	sort.Strings(resp.AdvertisedSubnets)
	resp.DirectWarning = m.preferDirect(&resp)

	return resp
}

func isLoggedIn(st *ipnstate.Status) bool {
	if st == nil {
		return false
	}
	switch st.BackendState {
	case stateRunning:
		return true
	case "Starting":
		if len(st.TailscaleIPs) > 0 {
			return true
		}
		return st.Self != nil && len(st.Self.TailscaleIPs) > 0
	default:
		return false
	}
}

func peerFromStatus(p *ipnstate.PeerStatus) PeerResponse {
	ips := make([]string, 0, len(p.TailscaleIPs))
	for _, ip := range p.TailscaleIPs {
		if ip.IsValid() {
			ips = append(ips, ip.String())
		}
	}
	return PeerResponse{
		ID:             string(p.ID),
		Name:           p.HostName,
		DNSName:        strings.TrimSuffix(p.DNSName, "."),
		OS:             p.OS,
		IPs:            ips,
		Online:         p.Online,
		Active:         p.Active,
		ExitNode:       p.ExitNode,
		ExitNodeOption: p.ExitNodeOption,
		Relay:          p.Relay,
		CurAddr:        p.CurAddr,
		RxBytes:        p.RxBytes,
		TxBytes:        p.TxBytes,
		Subnets:        peerSubnets(p),
	}
}

// peerSubnets returns a peer's enabled, control-plane-approved subnet routes
// (PrimaryRoutes). Default routes (0.0.0.0/0, ::/0) are never handed to Rill
// as subnet routes because exit-node traffic is a separate concern.
func peerSubnets(p *ipnstate.PeerStatus) []string {
	out := make([]string, 0)
	if p == nil || p.PrimaryRoutes == nil {
		return out
	}
	n := p.PrimaryRoutes.Len()
	for i := 0; i < n; i++ {
		pf := p.PrimaryRoutes.At(i)
		if !pf.IsValid() || pf.Bits() == 0 || isDefaultRoute(pf) {
			continue
		}
		out = append(out, pf.String())
	}
	sort.Strings(out)
	return dedupeSorted(out)
}

func isDefaultRoute(pf netip.Prefix) bool {
	if !pf.IsValid() || pf.Bits() != 0 {
		return false
	}
	addr := pf.Addr()
	return addr == netip.IPv4Unspecified() || addr == netip.IPv6Unspecified()
}

func dedupeSorted(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// JSON helpers & logging
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("empty request body")
		}
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

var keyEventMarkers = []string{
	"home is now",
	"control: netmap",
	"controlclient:",
	"backend: ",
	"error",
	"failed",
	"fatal",
	"panic",
	"logged out",
	"needs login",
}

// tsnetLogf is the verbose backend logger passed to tsnet.Server.Logf. By
// default it drops debug noise and forwards only key events to stderr;
// LUMI_TSNET_DEBUG=1 turns on full debug logging.
func (m *Manager) tsnetLogf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if !m.debug && !isKeyEvent(msg) {
		return
	}
	prefix := "[tsnet] "
	if m.debug {
		prefix = "[tsnet-debug] "
	}
	m.writeLog(prefix + msg)
}

// userLogf receives user-facing tsnet messages (auth URL, login/status
// transitions) and our own operational notes.
func (m *Manager) userLogf(format string, args ...any) {
	msg := strings.TrimSpace(fmt.Sprintf(format, args...))
	if msg == "" {
		return
	}
	m.writeLog("[lumi-tsnet] " + msg)
}

func (m *Manager) writeLog(line string) {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	if m.stderr == nil {
		return
	}
	_, _ = fmt.Fprintf(m.stderr, "%s\n", line)
}

func isKeyEvent(msg string) bool {
	lower := strings.ToLower(msg)
	for _, marker := range keyEventMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
