package worker

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"nexa-core/internal/model"
)

// Run executes the isolated sing-box worker process.
func Run(args []string) error {
	defer clearTransportEnv()

	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to compiled sing-box config JSON")
	ipcAddr := fs.String("ipc", "127.0.0.1:9092", "loopback IPC listen address")
	crashLogPath := fs.String("crash-log", "", "path to crash output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return fmt.Errorf("--config is required")
	}

	if err := configureTransport(*configPath); err != nil {
		return err
	}

	if *crashLogPath != "" {
		if f, err := os.OpenFile(*crashLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
			_ = debug.SetCrashOutput(f, debug.CrashOptions{})
		}
	}

	raw, err := os.ReadFile(*configPath)
	if err != nil {
		return fmt.Errorf("read config %s: %w", *configPath, err)
	}

	baseCtx := context.Background()
	baseCtx = service.ContextWith(baseCtx, deprecated.NewStderrManager(log.StdLogger()))
	baseCtx = include.Context(baseCtx)
	baseCtx = service.ExtendContext(baseCtx)

	opts, err := sbjson.UnmarshalExtendedContext[option.Options](baseCtx, raw)
	if err != nil {
		return fmt.Errorf("parse sing-box config: %w", err)
	}

	// The pinned identity is process-local. Never apply it to multiple
	// Tailscale instances or a profile without a configured exit.
	if os.Getenv(exitEnv) != "" {
		if err := checkExitEndpoint(opts.Endpoints); err != nil {
			return err
		}
	}

	// Reject IPC conflicts before starting TUN or installing any routes.
	ln, err := net.Listen("tcp", *ipcAddr)
	if err != nil {
		return fmt.Errorf("listen ipc %s: %w", *ipcAddr, err)
	}
	defer ln.Close()

	boxCtx, boxCancel := context.WithCancel(baseCtx)
	defer boxCancel()

	prepareTailscaleDNS(opts)
	prepareLocalDNS(opts)
	instance, err := box.New(box.Options{
		Context: boxCtx,
		Options: opts,
	})
	if err != nil {
		return fmt.Errorf("create sing-box instance: %w", err)
	}
	if err := instance.Start(); err != nil {
		// Box.Start already closes its scope on failure.
		return fmt.Errorf("start sing-box instance: %w", err)
	}
	defer instance.Close()

	mux := controlHandler(boxCtx, instance)
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// Publish only after the stack and routes are ready, before IPC health.
	dns, err := startDNS(opts.Inbounds, instance)
	if err != nil {
		return fmt.Errorf("start TUN DNS: %w", err)
	}
	return serveWorker(ln, mux, sigCh, dns, boxCancel)
}

func checkExitEndpoint(endpoints []option.Endpoint) error {
	var found bool
	for _, ep := range endpoints {
		if ep.Type != C.TypeTailscale {
			continue
		}
		ts, ok := ep.Options.(*option.TailscaleEndpointOptions)
		if found || !ok || ts.ExitNode == "" || ts.AdvertiseExitNode {
			return errors.New("exit relay requires a single Tailscale endpoint with an exit")
		}
		found = true
	}
	if !found {
		return errors.New("exit relay requires a Tailscale endpoint")
	}
	return nil
}

type dnsSession struct {
	stop   func()
	failed <-chan error
}

func serveWorker(ln net.Listener, mux *http.ServeMux, sigCh chan os.Signal, dns dnsSession, cancel context.CancelFunc) error {
	srv := &http.Server{Handler: mux}
	defer func() {
		// Withdraw DNS before cancellation, IPC shutdown and finally Box.Close.
		if dns.stop != nil {
			dns.stop()
		}
		cancel()
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = srv.Shutdown(ctx)
	}()
	mux.HandleFunc("/internal/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		select {
		case sigCh <- syscall.SIGTERM:
		default:
		}
	})

	// macOS elevation backgrounds the worker via a short-lived shell. It can
	// outlive the daemon, including when the startup health deadline expires.
	// The elevated supervisor polls /internal/health every two seconds. Only
	// require that traffic after reparenting; direct children aren't polled.
	var ticks <-chan time.Time
	health := make(chan struct{}, 1)
	if dns.stop != nil {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		ticks = ticker.C
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/internal/health" {
				select {
				case health <- struct{}{}:
				default:
				}
			}
			mux.ServeHTTP(w, r)
		})
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	return waitWorker(sigCh, served, dns.failed, ticks, health, os.Getppid)
}

func waitWorker(signals <-chan os.Signal, served, failed <-chan error, ticks <-chan time.Time, health <-chan struct{}, parentPID func() int) error {
	missed := false
	for {
		select {
		case <-signals:
			return nil
		case cause := <-served:
			return fmt.Errorf("serve worker IPC: %w", cause)
		case cause := <-failed:
			return fmt.Errorf("update TUN DNS: %w", cause)
		case <-ticks:
			select {
			case <-health:
				missed = false
			default:
				orphan := parentPID() == 1
				if orphan && missed {
					return errors.New("TUN worker lost supervisor health polling")
				}
				missed = orphan
			}
		}
	}
}

// controlHandler serves the same live health and endpoint data in both runtimes.
func controlHandler(boxCtx context.Context, instance *box.Box) *http.ServeMux {
	startedAt := time.Now()

	var (
		tsMu     sync.RWMutex
		tsStatus = model.TailscaleStatus{
			BackendState: "Stopped",
			Peers:        []model.TailscalePeerInfo{},
		}
		tsEp adapter.TailscaleEndpoint
	)

	for _, ep := range instance.Endpoint().Endpoints() {
		if cast, ok := ep.(adapter.TailscaleEndpoint); ok {
			tsEp = cast
			break
		}
	}
	if tsEp != nil {
		tsMu.Lock()
		tsStatus.Enabled = true
		tsStatus.BackendState = "Starting"
		tsMu.Unlock()

		go func() {
			_ = tsEp.SubscribeTailscaleStatus(boxCtx, func(st *adapter.TailscaleEndpointStatus) {
				if st == nil {
					return
				}
				converted := convertStatus(st)
				tsMu.Lock()
				tsStatus = converted
				tsMu.Unlock()
			})
		}()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/internal/health", func(w http.ResponseWriter, r *http.Request) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"version":     C.Version,
			"pid":         os.Getpid(),
			"uptimeMs":    time.Since(startedAt).Milliseconds(),
			"memoryBytes": m.Alloc,
			"goroutines":  runtime.NumGoroutine(),
		})
	})

	mux.HandleFunc("/internal/tailscale/status", func(w http.ResponseWriter, r *http.Request) {
		tsMu.RLock()
		snap := tsStatus
		tsMu.RUnlock()
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("/internal/tailscale/exit-node", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if tsEp == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tailscale endpoint is not active"})
			return
		}
		var req struct {
			ExitNode string `json:"exitNode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		target := strings.TrimSpace(req.ExitNode)
		if target != "" {
			tsMu.RLock()
			peer, ok := tsStatus.ResolveExitPeer(target)
			tsMu.RUnlock()
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown or ambiguous Tailscale exit peer"})
				return
			}
			target = peer.StableID
		}
		if err := tsEp.SetTailscaleExitNode(r.Context(), target); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stableId": target})
	})

	mux.HandleFunc("/internal/tailscale/ping", func(w http.ResponseWriter, r *http.Request) {
		fail := func(status int, msg string) {
			writeJSON(w, status, model.TailscalePingResult{Path: "unknown", Error: msg})
		}
		if r.Method != http.MethodPost {
			fail(http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if tsEp == nil {
			fail(http.StatusBadRequest, "tailscale endpoint is not active")
			return
		}
		var req struct {
			Target string `json:"target"`
			IP     string `json:"ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		target := strings.TrimSpace(req.IP)
		if target == "" {
			target = strings.TrimSpace(req.Target)
		}
		tsMu.RLock()
		for _, p := range tsStatus.Peers {
			if strings.EqualFold(p.Name, target) || p.StableID == target {
				if p.IP != "" {
					target = p.IP
				}
				break
			}
		}
		tsMu.RUnlock()

		pingCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		var (
			once sync.Once
			res  *adapter.TailscalePingResult
		)
		err := tsEp.StartTailscalePing(pingCtx, target, func(pr *adapter.TailscalePingResult) {
			once.Do(func() {
				res = pr
				cancel()
			})
		})
		if res != nil {
			writeJSON(w, http.StatusOK, convertPingResult(res))
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			fail(http.StatusBadGateway, err.Error())
			return
		}
		fail(http.StatusGatewayTimeout, "ping timed out")
	})

	mux.HandleFunc("/internal/tailscale/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if tsEp == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tailscale endpoint is not active"})
			return
		}
		if err := tsEp.Logout(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	return mux
}

func convertPingResult(res *adapter.TailscalePingResult) model.TailscalePingResult {
	path := "unknown"
	if res.Error == "" {
		switch {
		case res.PeerRelay != "": // sing-box also sets IsDirect for relay endpoints.
			path = "peer-relay"
		case res.Endpoint != "" || res.IsDirect:
			path = "direct"
		case res.DERPRegionID > 0 || res.DERPRegionCode != "":
			path = "derp"
		}
	}
	return model.TailscalePingResult{
		LatencyMs: res.LatencyMs, IsDirect: path == "direct", Path: path,
		Endpoint: res.Endpoint, PeerRelay: res.PeerRelay, Error: res.Error,
		DERPRegionID: res.DERPRegionID, DERPRegionCode: res.DERPRegionCode,
	}
}

func convertStatus(st *adapter.TailscaleEndpointStatus) model.TailscaleStatus {
	out := model.TailscaleStatus{
		Enabled:        true,
		BackendState:   st.BackendState,
		AuthURL:        st.AuthURL,
		NetworkName:    st.NetworkName,
		MagicDNSSuffix: st.MagicDNSSuffix,
		Peers:          []model.TailscalePeerInfo{},
	}
	if st.Self != nil {
		self := convertPeer(st.Self, true)
		out.Self = &self
		out.Peers = append(out.Peers, self)
	}
	if st.ExitNode != nil {
		ex := convertPeer(st.ExitNode, false)
		out.ExitNode = &ex
	}
	for _, grp := range st.UserGroups {
		if grp == nil {
			continue
		}
		for _, p := range grp.Peers {
			if p == nil {
				continue
			}
			out.Peers = append(out.Peers, convertPeer(p, false))
		}
	}
	return out
}

func convertPeer(p *adapter.TailscalePeer, isSelf bool) model.TailscalePeerInfo {
	var ip4, ip6 string
	for _, ip := range p.TailscaleIPs {
		if strings.Contains(ip, ":") {
			if ip6 == "" {
				ip6 = ip
			}
		} else if ip4 == "" {
			ip4 = ip
		}
	}
	name := p.HostName
	if name == "" && p.DNSName != "" {
		name = strings.Split(p.DNSName, ".")[0]
	}
	return model.TailscalePeerInfo{
		StableID:       p.StableID,
		Name:           name,
		IP:             ip4,
		FQDN:           strings.TrimSuffix(p.DNSName, "."),
		IPv6:           ip6,
		OS:             normalizeOS(p.OS),
		Online:         p.Online || isSelf,
		Self:           isSelf,
		SSH:            len(p.SSHHostKeys) > 0,
		ExitNode:       p.ExitNode,
		ExitNodeOption: p.ExitNodeOption,
		Active:         p.Active,
		RxBytes:        p.RxBytes,
		TxBytes:        p.TxBytes,
		LastSeen:       p.LastSeen * 1000,
	}
}

func normalizeOS(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "mac") || strings.Contains(l, "darwin"):
		return "macOS"
	case strings.Contains(l, "win"):
		return "Windows"
	case strings.Contains(l, "android"):
		return "Android"
	case strings.Contains(l, "ios"):
		return "iOS"
	default:
		return "Linux"
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
