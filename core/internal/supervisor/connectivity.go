package supervisor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type connectivityTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

var connectivityTargets = []connectivityTarget{
	{"youtube", "YouTube", "https://www.youtube.com/"},
	{"cloudflare", "Cloudflare", "https://speed.cloudflare.com/"},
	{"telegram", "Telegram Web", "https://web.telegram.org/"},
	{"bilibili", "哔哩哔哩", "https://www.bilibili.com/"},
	{"bahamut", "Bahamut", "https://www.gamer.com.tw/"},
	{"chatgpt", "ChatGPT", "https://chatgpt.com/"},
	{"claude", "Claude", "https://claude.ai/"},
	{"disneyplus", "Disney+", "https://www.disneyplus.com/"},
	{"gemini", "Gemini", "https://gemini.google.com/"},
	{"netflix", "Netflix", "https://www.netflix.com/"},
	{"primevideo", "Prime Video", "https://www.primevideo.com/"},
	{"spotify", "Spotify", "https://www.spotify.com/"},
	{"tiktok", "TikTok", "https://www.tiktok.com/"},
	{"youtube-premium", "YouTube Premium", "https://www.youtube.com/premium"},
	{"github", "GitHub", "https://github.com/"},
	{"google", "Google", "https://www.google.com/"},
}

type connectivityResult struct {
	ID                string `json:"id"`
	TransparentStatus string `json:"transparentStatus"`
	ProxyStatus       string `json:"proxyStatus"`
	Status            string `json:"status"`
	HTTPStatus        int    `json:"httpStatus"`
	LatencyMs         int64  `json:"latencyMs"`
	CheckedAt         int64  `json:"checkedAt"`
	Detail            string `json:"detail"`
}

func (s *Supervisor) handleConnectivity(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"targets": connectivityTargets})
	case http.MethodPost:
		input, ok := decodeConnectivity(http.MaxBytesReader(w, r.Body, 1024))
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid connectivity target")
			return
		}
		if input.URL != "" {
			if !allowCustomConnectivity(r) {
				writeErr(w, http.StatusForbidden, "cross-origin connectivity check denied")
				return
			}
			writeJSON(w, http.StatusOK, s.checkConnectivity(r.Context(), input))
			return
		}
		for _, target := range connectivityTargets {
			if input.ID == target.ID {
				writeJSON(w, http.StatusOK, s.checkConnectivity(r.Context(), target))
				return
			}
		}
		writeErr(w, http.StatusBadRequest, "unknown target id")
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

const maxConnectivityChecks = 4

func (s *Supervisor) checkConnectivity(parent context.Context, target connectivityTarget) (result connectivityResult) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	result.ID, result.Status = target.ID, "failed"
	result.ProxyStatus, result.TransparentStatus = "skipped", "skipped"
	defer func() {
		result.CheckedAt = time.Now().UnixMilli()
		if result.ProxyStatus != "skipped" {
			return
		}
		switch ctx.Err() {
		case context.Canceled:
			result.Detail = "check cancelled"
		case context.DeadlineExceeded:
			result.Detail = "check timed out"
		}
	}()

	s.mu.Lock()
	pid, addr, port := s.workerPID, s.ipcAddr, s.mixedPort
	if s.coreState != "running" || s.stopping || pid <= 0 || port <= 0 || port > 65535 {
		s.mu.Unlock()
		result.Detail = "Lumi mixed proxy not running"
		return
	}
	if s.activeChecks >= maxConnectivityChecks {
		s.mu.Unlock()
		result.Detail = "too many concurrent checks"
		return
	}
	mobile := s.mobile != nil
	s.activeChecks++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.activeChecks--
		s.mu.Unlock()
	}()

	health := *s.httpCli
	health.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if ctx.Err() != nil || fetchHealth(ctx, &health, addr, pid) == nil {
		result.Detail = "Lumi worker health unavailable or PID mismatch"
		return
	}

	proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	explicit := connectivityTransport(ctx, proxy.Host)
	explicit.Proxy = http.ProxyURL(proxy)
	var transparent http.RoundTripper
	if mobile || s.store.Settings().TunMode {
		// Leave Proxy nil (including environment proxies) and use the default resolver.
		transparent = connectivityTransport(ctx, "")
	}
	var rt http.RoundTripper = explicit
	if strings.HasPrefix(target.ID, "custom-") {
		rt = customConnectivityTransport{explicit, net.DefaultResolver.LookupNetIP}
		if tr, ok := transparent.(*http.Transport); ok {
			transparent = customConnectivityTransport{tr, net.DefaultResolver.LookupNetIP}
		}
	}
	result = probeConnectivity(ctx, target, rt, transparent)
	return
}

func connectivityTransport(ctx context.Context, proxyAddress string) *http.Transport {
	return &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		// Bound even a stalled CONNECT handshake to this single request.
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if proxyAddress != "" && address != proxyAddress {
				return nil, fmt.Errorf("expected mixed proxy address")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil {
				context.AfterFunc(ctx, func() { conn.Close() })
			}
			return conn, err
		},
	}
}

func probeConnectivity(ctx context.Context, target connectivityTarget, explicit, transparent http.RoundTripper) connectivityResult {
	type outcome struct{ status, detail string }
	var done chan outcome
	if transparent != nil {
		done = make(chan outcome, 1)
		go func() {
			_, status, detail := probeHomepage(ctx, transparent, target)
			done <- outcome{status, detail}
		}()
	}

	// Keep the existing HTTP code and latency tied to the explicit request.
	result := connectivityResult{ID: target.ID, TransparentStatus: "skipped"}
	start := time.Now()
	result.HTTPStatus, result.ProxyStatus, result.Detail = probeHomepage(ctx, explicit, target)
	result.LatencyMs = time.Since(start).Milliseconds()
	result.Status = result.ProxyStatus
	if done == nil {
		if result.HTTPStatus == 0 {
			result.Detail += " via Lumi mixed proxy"
		}
		return result
	}

	other := <-done
	result.TransparentStatus = other.status
	result.Detail = fmt.Sprintf("Lumi mixed proxy: %s; transparent: %s", result.Detail, other.detail)
	switch {
	case result.ProxyStatus == "failed" || other.status == "failed":
		result.Status = "failed"
	case result.ProxyStatus == "restricted" || other.status == "restricted":
		result.Status = "restricted"
	case result.ProxyStatus == "redirect" || other.status == "redirect":
		result.Status = "redirect"
	}
	return result
}

// A single round trip measures the public page only, not account or content access.
func probeHomepage(ctx context.Context, transport http.RoundTripper, target connectivityTarget) (int, string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return 0, "failed", "invalid homepage"
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		switch ctx.Err() {
		case context.Canceled:
			return 0, "failed", "check cancelled"
		case context.DeadlineExceeded:
			return 0, "failed", "check timed out"
		}
		return 0, "failed", "no HTTPS response"
	}
	resp.Body.Close()
	code := resp.StatusCode
	status := "failed"
	switch {
	case code >= 200 && code < 300:
		status = "reachable"
	case code == 301 || code == 302 || code == 303 || code == 307 || code == 308:
		status = "redirect"
	case code == 401 || code == 403 || code == 429 || code == 451:
		status = "restricted"
	}
	return code, status, fmt.Sprintf("Homepage HTTP %d %s", code, http.StatusText(code))
}
