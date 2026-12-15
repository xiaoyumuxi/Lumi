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
	ID         string `json:"id"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"httpStatus"`
	LatencyMs  int64  `json:"latencyMs"`
	CheckedAt  int64  `json:"checkedAt"`
	Detail     string `json:"detail"`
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
	defer func() {
		result.CheckedAt = time.Now().UnixMilli()
		if result.HTTPStatus != 0 {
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
	transport := &http.Transport{
		Proxy:                  http.ProxyURL(proxy),
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		// Bound even a stalled CONNECT handshake to this single request.
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if address != proxy.Host {
				return nil, fmt.Errorf("expected mixed proxy address")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil {
				context.AfterFunc(ctx, func() { conn.Close() })
			}
			return conn, err
		},
	}
	var rt http.RoundTripper = transport
	if strings.HasPrefix(target.ID, "custom-") {
		rt = customConnectivityTransport{transport, net.DefaultResolver.LookupNetIP}
	}
	start := time.Now()
	result.HTTPStatus, result.Status, result.Detail = probeHomepage(ctx, rt, target)
	result.LatencyMs = time.Since(start).Milliseconds()
	return
}

// A single round trip measures the public page only, not account or content access.
func probeHomepage(ctx context.Context, transport http.RoundTripper, target connectivityTarget) (int, string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return 0, "failed", "invalid homepage"
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0, "failed", "no HTTPS response via Lumi mixed proxy"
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
