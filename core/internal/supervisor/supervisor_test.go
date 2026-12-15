package supervisor

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nexa-core/internal/model"
	"nexa-core/internal/storage"
)

func testSupervisor(t *testing.T) *Supervisor {
	t.Helper()
	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(store, "127.0.0.1:9092")
	if err != nil {
		t.Fatal(err)
	}
	s.warnings.read = func(model.Settings, string, bool) []string { return nil }
	return s
}

func TestStatusDuringAndAfterAuthorization(t *testing.T) {
	s := testSupervisor(t)
	cfg := s.store.Settings()
	cfg.TunMode = true
	if err := s.store.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	s.needsElevation = func() bool { return true }
	entered, release := make(chan struct{}), make(chan struct{})
	s.elevate = func(string, string, string, string) (int, bool, error) {
		close(entered)
		<-release
		return 0, true, errors.New("cancelled")
	}
	result := make(chan error, 1)
	go func() { result <- s.Bootstrap() }()
	select {
	case <-entered:
	case err := <-result:
		t.Fatalf("no prompt: %v", err)
	case <-time.After(time.Second):
		t.Fatal("startup blocked")
	}
	check := func(state string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
		var status model.DaemonStatus
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &status) != nil || status.CoreState != state || status.Warnings == nil || status.WorkerPID != 0 {
			t.Fatalf("invalid status: %s", w.Body.String())
		}
		if state == "error" && status.LastError != "cancelled" {
			t.Fatal(status.LastError)
		}
	}
	check("restarting")
	if s.StartWorker() == nil || s.RestartWorker() == nil {
		t.Fatal("accepted duplicate start")
	}
	close(release)
	if <-result == nil {
		t.Fatal("missing cancellation")
	}
	check("error")
	if err := s.Bootstrap(); err != nil {
		t.Fatal(err)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHealthIdentity(t *testing.T) {
	s := testSupervisor(t)
	s.workerPID = 45
	s.coreState = "running"
	body := ""
	s.httpCli.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/internal/health" {
			t.Fatalf("unexpected request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	for _, body = range []string{`{"ok":true,"pid":99,"memoryBytes":80}`, `{"ok":false,"pid":45}`, `{"ok":true}`, `not health`} {
		if s.checkWorkerHealth(45) {
			t.Fatal(body)
		}
		s.requestWorkerShutdown(45)
		if st := s.Status(); st.CoreState != "error" || st.WorkerPID != 45 || st.MemoryBytes != 0 {
			t.Fatalf("trusted invalid response: %+v", st)
		}
	}
	body = `{"ok":true,"pid":45}`
	if !s.checkWorkerHealth(45) {
		t.Fatal("valid health rejected")
	}
}

func TestWarnings(t *testing.T) {
	vpn := vpnWarnings(`* (Connected) ABC VPN (com.example) "Work VPN" [VPN]
* (Disconnected) DEF VPN "Old"
* (Connecting) GHI VPN "Pending"
* (Connected) ABC VPN "Nexa"
utun0: flags=UP`)
	if len(vpn) != 1 || !strings.Contains(vpn[0], "Work VPN") {
		t.Fatal(vpn)
	}
	ports := portWarnings(`tcp4 0 0 127.0.0.1.7890 *.* LISTEN
 tcp46 0 0 *.9090 *.* LISTEN
 tcp4 0 0 127.0.0.1.9092 *.* LISTEN
 tcp4 0 0 127.0.0.1.9092 *.* LISTEN`, model.DefaultSettings(), "127.0.0.1:9092")
	if len(ports) != 3 {
		t.Fatal(ports)
	}
	if got := portWarnings("tcp4 0 0 127.0.0.1.7890 *.* ESTABLISHED", model.DefaultSettings(), ""); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestTunServiceInstallOnlyWhenMissing(t *testing.T) {
	s := testSupervisor(t)
	s.needsElevation = func() bool { return true }
	installs := 0
	runningHelper := false
	s.tunService = func(string) model.TunServiceStatus {
		return model.TunServiceStatus{
			Supported: true,
			Installed: runningHelper,
			Running:   runningHelper,
			UpToDate:  runningHelper,
		}
	}
	s.installTun = func(string) (bool, error) {
		installs++
		runningHelper = true
		return false, nil
	}

	patch := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/settings", strings.NewReader(body))
		s.Handler().ServeHTTP(w, req)
		return w
	}

	// First enable: installs TUN helper exactly once.
	if w := patch(`{"tunMode":true}`); w.Code != http.StatusOK {
		t.Fatalf("first enable failed: %d %s", w.Code, w.Body.String())
	}
	if installs != 1 {
		t.Fatalf("expected 1 install on first enable, got %d", installs)
	}

	// Toggle off, then back on: helper is already up-to-date, so 0 additional installs!
	if w := patch(`{"tunMode":false}`); w.Code != http.StatusOK {
		t.Fatalf("disable failed: %d %s", w.Code, w.Body.String())
	}
	if w := patch(`{"tunMode":true}`); w.Code != http.StatusOK {
		t.Fatalf("re-enable failed: %d %s", w.Code, w.Body.String())
	}
	if installs != 1 {
		t.Fatalf("expected no re-install when helper already running, got %d", installs)
	}

	// Other setting changes while TUN is on must never install again.
	if w := patch(`{"tunMtu":1500}`); w.Code != http.StatusOK {
		t.Fatalf("mtu change failed: %d %s", w.Code, w.Body.String())
	}
	if installs != 1 {
		t.Fatalf("unexpected install on non-TUN setting change: %d", installs)
	}
}
