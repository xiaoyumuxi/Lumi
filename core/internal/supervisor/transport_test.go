package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"nexa-core/internal/worker"
)

func tailscaleRequest(s *Supervisor, method, op, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(method, "/api/v1/tailscale/"+op, strings.NewReader(body)))
	return w
}

func TestTransportStatusAndPatch(t *testing.T) {
	for _, embedded := range []bool{false, true} {
		s := testSupervisor(t)
		policy, derp := worker.TransportCapabilities(false)
		if embedded {
			s = NewEmbedded(s.store, nil)
			policy, derp = false, false
		}
		cfg := s.store.Tailscale()
		cfg.AuthKey = "private"
		if err := s.store.SaveTailscale(cfg); err != nil {
			t.Fatal(err)
		}
		for _, state := range []string{"stopped", "running"} {
			s.coreState = state
			s.httpCli.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
				if state != "running" {
					t.Fatal("stopped supervisor contacted worker")
				}
				body := fmt.Sprintf(`{"backendState":"Running","transportSupported":%t,"customDerpSupported":%t}`, !policy, !derp)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			w := tailscaleRequest(s, "GET", "status", "")
			var got map[string]any
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["exitRelaySupported"] != policy || got["transportSupported"] != policy || got["customDerpSupported"] != derp ||
				!strings.EqualFold(fmt.Sprint(got["backendState"]), state) || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("%s: %s", state, w.Body.String())
			}
		}
		s.coreState = "stopped"
		for _, tc := range []struct {
			patch string
			ok    bool
		}{
			{`{"transportPolicy":"bad"}`, false},
			{`{"customDerpUrl":"https://private@relay"}`, false},
			{`{"transportPolicy":"direct-preferred"}`, policy},
			{`{"customDerpUrl":"https://relay.example"}`, derp},
			{`{"transportPolicy":"auto","customDerpUrl":""}`, true},
		} {
			before := s.store.Tailscale()
			w := tailscaleRequest(s, "PATCH", "config", tc.patch)
			after := s.store.Tailscale()
			if tc.ok && w.Code != 200 || !tc.ok && (w.Code != 400 || before != after) || after.AuthKey != "private" || strings.Contains(w.Body.String(), "private") {
				t.Errorf("%s: %d %s", tc.patch, w.Code, w.Body.String())
			}
		}
		if s.store.Tailscale() != cfg {
			t.Fatal("default reset did not restore preferences")
		}
	}
}

func TestExitRelayPatch(t *testing.T) {
	s := testSupervisor(t)
	cfg := s.store.Tailscale()
	cfg.ExitNode = "100.64.0.4"
	if err := s.store.SaveTailscale(cfg); err != nil {
		t.Fatal(err)
	}
	s.coreState = "running"
	s.httpCli.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			t.Fatal("binding must not use live exit IPC")
		}
		const body = `{"peers":[{"stableId":"tokyo","exitNodeOption":true,"ip":"100.64.0.4"},{"stableId":"ali"},{"stableId":"local","self":true}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	settings := s.store.Settings()
	settings.TunMode = true
	if err := s.store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	s.needsElevation = func() bool { return true }
	s.elevate = func(string, string, string, string) (int, bool, error) {
		return 0, true, errors.New("mock restart")
	}
	for _, patch := range []string{
		`{"pinnedExitId":"tokyo"}`, `{"exitRelayId":"ali"}`,
		`{"pinnedExitId":"tokyo","exitRelayId":"tokyo"}`,
		`{"pinnedExitId":"tokyo","exitRelayId":"local"}`,
		`{"pinnedExitId":"stale","exitRelayId":"ali"}`,
		`{"pinnedExitId":"tokyo","exitRelayId":"unknown"}`,
	} {
		if w := tailscaleRequest(s, "PATCH", "config", patch); w.Code != 400 || s.store.Tailscale() != cfg {
			t.Fatalf("accepted %s: %s", patch, w.Body.String())
		}
	}
	w := tailscaleRequest(s, "PATCH", "config", `{"pinnedExitId":"tokyo","exitRelayId":"ali"}`)
	if supported, _ := worker.TransportCapabilities(false); !supported {
		if w.Code != 400 || s.store.Tailscale() != cfg {
			t.Fatal("unpatched worker accepted binding")
		}
		return
	}
	bound := s.store.Tailscale()
	if w.Code != 500 || !strings.Contains(w.Body.String(), "mock restart") || bound.PinnedExitID != "tokyo" || bound.ExitRelayID != "ali" {
		t.Fatalf("binding not persisted before restart: %s", w.Body.String())
	}
	if w := tailscaleRequest(s, "PATCH", "config", `{"exitNode":"100.64.0.7"}`); w.Code != 400 || s.store.Tailscale() != bound {
		t.Fatal("silent rebind")
	}
	if w := tailscaleRequest(s, "PATCH", "config", `{"pinnedExitId":"","exitRelayId":""}`); w.Code != 200 || s.store.Tailscale() != cfg {
		t.Fatal("explicit reset failed")
	}
}

func TestTransportStartupAndRestart(t *testing.T) {
	for _, policy := range []bool{true, false} {
		s := testSupervisor(t)
		cfg := s.store.Tailscale()
		field := "customDerpUrl"
		cfg.CustomDERPURL = "https://relay.example"
		if policy {
			field = "transportPolicy"
			cfg.TransportPolicy, cfg.CustomDERPURL = "relay-only", ""
		}
		cfg.ExitNode = "100.64.0.1"
		if err := s.store.SaveTailscale(cfg); err != nil {
			t.Fatal(err)
		}
		mobile := NewEmbedded(s.store, nil)
		if err := mobile.StartWorker(); err == nil || !strings.Contains(err.Error(), field) {
			t.Fatalf("mobile accepted %s: %v", field, err)
		}
		// Intercept elevation before any worker can be launched. Resetting a
		// non-default together with exitNode must not take the live IPC shortcut.
		settings := s.store.Settings()
		settings.TunMode = true
		if err := s.store.SaveSettings(settings); err != nil {
			t.Fatal(err)
		}
		s.needsElevation = func() bool { return true }
		calls := 0
		s.elevate = func(string, string, string, string) (int, bool, error) {
			calls++
			return 0, true, errors.New("test restart")
		}
		s.httpCli.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("unexpected live update")
			return nil, io.EOF
		})
		hasPolicy, hasDERP := worker.TransportCapabilities(false)
		if policy && !hasPolicy || !policy && !hasDERP {
			if err := s.StartWorker(); err == nil || !strings.Contains(err.Error(), field) || calls != 0 {
				t.Fatalf("unsupported %s: %v", field, err)
			}
			if _, err := os.Stat(s.store.ActiveConfigPath()); !os.IsNotExist(err) {
				t.Fatal("compiled unsupported preferences")
			}
		}
		s.coreState = "running"
		w := tailscaleRequest(s, "PATCH", "config", `{"exitNode":"","transportPolicy":"auto","customDerpUrl":""}`)
		if calls != 1 || w.Code != 500 || !strings.Contains(w.Body.String(), "test restart") {
			t.Fatalf("restart not attempted: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestPingForwarding(t *testing.T) {
	s := testSupervisor(t)
	const reply = `{"latencyMs":2.1,"path":"peer-relay","peerRelay":"relay","endpoint":"host:123","isDirect":false,"derpRegionId":0,"derpRegionCode":"","error":""}`
	s.httpCli.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	if w := tailscaleRequest(s, "POST", "ping", `{}`); w.Code != 200 || w.Body.String() != reply {
		t.Fatal("ping reply changed")
	}
	s.httpCli.Transport = transportFunc(func(*http.Request) (*http.Response, error) { return nil, io.EOF })
	if w := tailscaleRequest(s, "POST", "ping", `{}`); w.Code != 502 || !strings.Contains(w.Body.String(), `"path":"unknown"`) {
		t.Fatal(w.Body.String())
	}
}

func TestMobileWaitsForVPNDevice(t *testing.T) {
	s := testSupervisor(t)
	mobile := NewEmbedded(s.store, nil)
	if err := mobile.RestartWorker(); err != nil {
		t.Fatalf("restart without VPN should defer to next connect: %v", err)
	}
	if st := mobile.Status().CoreState; st != "stopped" {
		t.Fatalf("core state = %q, want stopped", st)
	}
	if err := mobile.StartWorker(); !errors.Is(err, ErrVPNRequired) {
		t.Fatalf("start without VPN = %v, want ErrVPNRequired", err)
	}
	mobile.AttachDevice(nil)
	if st := mobile.Status().CoreState; st == "running" {
		t.Fatal("detached core still running")
	}
}
