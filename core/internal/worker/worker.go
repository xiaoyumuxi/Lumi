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

	// Reject IPC conflicts before starting TUN or installing any routes.
	ln, err := net.Listen("tcp", *ipcAddr)
	if err != nil {
		return fmt.Errorf("listen ipc %s: %w", *ipcAddr, err)
	}
	defer ln.Close()

	boxCtx, boxCancel := context.WithCancel(baseCtx)
	defer boxCancel()

	instance, err := box.New(box.Options{
		Context: boxCtx,
		Options: opts,
	})
	if err != nil {
		return fmt.Errorf("create sing-box instance: %w", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return fmt.Errorf("start sing-box instance: %w", err)
	}
	defer func() {
		_ = instance.Close()
	}()

	mux := controlHandler(boxCtx, instance)
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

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

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()

	<-sigCh

	boxCancel()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
	return nil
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
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if tsEp == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tailscale endpoint is not active"})
			return
		}
		var req struct {
			Target string `json:"target"`
			IP     string `json:"ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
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
			writeJSON(w, http.StatusOK, map[string]any{
				"latencyMs":      res.LatencyMs,
				"isDirect":       res.IsDirect,
				"endpoint":       res.Endpoint,
				"derpRegionCode": res.DERPRegionCode,
				"error":          res.Error,
			})
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": "ping timed out"})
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
