package supervisor

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func connectivityRequest(ctx context.Context, s *Supervisor, method, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, "/api/v1/connectivity", strings.NewReader(body))
	r.Header.Set("Cookie", "test=private")
	r.Header.Set("Authorization", "test")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestConnectivityAPI(t *testing.T) {
	s := testSupervisor(t)
	w := connectivityRequest(t.Context(), s, "GET", "")
	var list struct{ Targets []connectivityTarget }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
		t.Fatal(w.Body.String())
	}
	seen := map[string]bool{}
	for _, item := range list.Targets {
		u, err := url.Parse(item.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || item.Name == "" || item.ID == "" || seen[item.ID] {
			t.Fatal(item)
		}
		seen[item.ID] = true
	}
	for _, id := range strings.Fields("bilibili bahamut chatgpt claude disneyplus gemini netflix primevideo spotify tiktok youtube-premium github google youtube cloudflare telegram") {
		if !seen[id] {
			t.Errorf("missing %s", id)
		}
	}
	for _, body := range []string{``, `{}`, `{"id":1}`, `{"id":"https://example.org"}`, `{"id":"github","url":"https://example.org"}`, `{"id":"github"}{}`, `{"id":"github"}` + strings.Repeat(" ", 1024)} {
		if w := connectivityRequest(t.Context(), s, "POST", body); w.Code != 400 {
			t.Errorf("accepted %q", body)
		}
	}
	if connectivityRequest(t.Context(), s, "PUT", "").Code != 405 {
		t.Fatal("accepted PUT")
	}
	start := time.Now().UnixMilli()
	w = connectivityRequest(t.Context(), s, "POST", `{"id":"github"}`)
	var result connectivityResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.ID != "github" || result.Status != "failed" || result.HTTPStatus != 0 || result.Detail == "" || result.CheckedAt < start || result.CheckedAt > time.Now().UnixMilli() {
		t.Fatal(w.Body.String())
	}
}

func TestHomepageClassification(t *testing.T) {
	for code, want := range map[int]string{200: "reachable", 204: "reachable", 302: "redirect", 308: "redirect", 304: "failed", 401: "restricted", 403: "restricted", 429: "restricted", 451: "restricted", 404: "failed", 503: "failed"} {
		calls := 0
		target := connectivityTargets[0]
		transport := transportFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != "GET" || r.URL.String() != target.URL || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				t.Fatal("unexpected request")
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://example.org/"}}, Body: http.NoBody}, nil
		})
		got, status, detail := probeHomepage(t.Context(), transport, target)
		if calls != 1 || got != code || status != want || detail == "" {
			t.Errorf("HTTP %d: %s %s (%d calls)", got, status, detail, calls)
		}
	}
}

func TestConnectivityTUN(t *testing.T) {
	s := testSupervisor(t)
	cfg := s.store.Settings()
	cfg.TunMode = true
	if err := s.store.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	s.httpCli.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"pid":12}`))}, nil
	})
	for _, tc := range []struct {
		proxy, direct                           int
		proxyStatus, transparentStatus, overall string
	}{
		{200, 204, "reachable", "reachable", "reachable"},
		{200, 503, "reachable", "failed", "failed"},
		{503, 200, "failed", "reachable", "failed"},
		{503, 503, "failed", "failed", "failed"},
		{200, 403, "reachable", "restricted", "restricted"},
		{302, 200, "redirect", "reachable", "redirect"},
	} {
		t.Run(tc.proxyStatus+"/"+tc.transparentStatus, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			started := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.IsAbs() || r.URL.Path != "/page" {
					t.Errorf("unexpected transparent request: %s", r.URL)
				}
				close(started)
				w.WriteHeader(tc.direct)
			}))
			defer origin.Close()
			target := connectivityTarget{ID: "local", URL: origin.URL + "/page"}
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.String() != target.URL {
					t.Errorf("unexpected proxy target: %s", r.URL)
				}
				select {
				case <-started:
				case <-ctx.Done():
					t.Error("missing concurrent transparent request")
				}
				w.WriteHeader(tc.proxy)
			}))
			defer proxy.Close()
			s.coreState, s.workerPID, s.mixedPort = "running", 12, proxy.Listener.Addr().(*net.TCPAddr).Port
			got := s.checkConnectivity(ctx, target)
			if got.Status != tc.overall || got.HTTPStatus != tc.proxy || got.ProxyStatus != tc.proxyStatus || got.TransparentStatus != tc.transparentStatus {
				t.Fatalf("unexpected result: %+v", got)
			}
		})
	}
}

func TestConnectivityTransparentError(t *testing.T) {
	proxy := transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	direct := transportFunc(func(*http.Request) (*http.Response, error) {
		return nil, io.ErrUnexpectedEOF
	})
	got := probeConnectivity(t.Context(), connectivityTargets[0], proxy, direct)
	if got.Status != "failed" || !strings.Contains(got.Detail, "transparent: no HTTPS response") || strings.Contains(strings.ToLower(got.Detail), "dns") {
		t.Fatal(got)
	}
	data, err := json.Marshal(got)
	if err != nil || !strings.Contains(string(data), `"transparentStatus":"failed"`) || !strings.Contains(string(data), `"proxyStatus":"reachable"`) {
		t.Fatalf("unexpected JSON: %s (%v)", data, err)
	}
}

func TestConnectivityMixedOnly(t *testing.T) {
	s := testSupervisor(t)
	connected := make(chan struct{}, 1)
	release := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "github.com:443" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("unexpected proxy request: %v", r)
		}
		select {
		case connected <- struct{}{}:
		case <-release:
		}
		<-release
	}))
	defer proxy.Close()
	defer close(release)
	s.coreState, s.workerPID, s.mixedPort = "running", 12, proxy.Listener.Addr().(*net.TCPAddr).Port
	s.httpCli.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"pid":12}`))}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, maxConnectivityChecks)
	for range maxConnectivityChecks {
		go func() { done <- connectivityRequest(ctx, s, "POST", `{"id":"github"}`) }()
		select {
		case <-connected:
		case <-time.After(2 * time.Second):
			t.Fatal("missing mixed CONNECT")
		}
	}
	if w := connectivityRequest(ctx, s, "POST", `{"id":"github"}`); !strings.Contains(w.Body.String(), "too many concurrent") {
		t.Fatal(w.Body.String())
	}
	cancel()
	for range maxConnectivityChecks {
		select {
		case w := <-done:
			if !strings.Contains(w.Body.String(), "cancelled") || !strings.Contains(w.Body.String(), `"transparentStatus":"skipped"`) {
				t.Fatal(w.Body.String())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("CONNECT not cancelled")
		}
	}
	if s.activeChecks != 0 {
		t.Fatal("slot leak")
	}
	s.workerPID++
	if w := connectivityRequest(t.Context(), s, "POST", `{"id":"github"}`); !strings.Contains(w.Body.String(), "PID mismatch") {
		t.Fatal(w.Body.String())
	}
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if w := connectivityRequest(expired, s, "POST", `{"id":"github"}`); !strings.Contains(w.Body.String(), "timed out") {
		t.Fatal(w.Body.String())
	}
}
