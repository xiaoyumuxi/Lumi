package supervisor

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"nexa-core/internal/worker"
)

func TestMobileVPNSessions(t *testing.T) {
	s := NewEmbedded(testSupervisor(t).store, nil)
	defer s.AttachDevice(nil)
	fail := true
	// Exercise the real embedded router and control server without a host TUN.
	settings := s.store.Settings()
	settings.IPv6 = true
	if err := s.store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	s.mobile.newBox = func(raw []byte, dir string, device *os.File) (*worker.Embedded, error) {
		if bytes.Contains(raw, []byte("fdfe:dcba:9876::1")) || !bytes.Contains(raw, []byte("172.19.0.1/30")) || !s.store.Settings().IPv6 {
			t.Fatal("Android TUN addresses must match VpnService without changing saved settings")
		}
		if fail {
			return nil, errors.New("test reload failed")
		}
		return worker.NewEmbedded([]byte(`{}`), dir, device)
	}
	ended := 0
	start := func(wantFailure bool) *os.File {
		t.Helper()
		device, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		err = s.StartVPN(device, func() { ended++ })
		if (err != nil) != wantFailure {
			t.Fatalf("start: %v", err)
		}
		return device
	}
	checkClosed := func(device *os.File, count int, state string) {
		t.Helper()
		// A second Close reports os.ErrClosed even on Windows, where Stat on NUL returns ERROR_INVALID_HANDLE.
		if err := device.Close(); !errors.Is(err, os.ErrClosed) || ended != count ||
			s.mobile.device != nil || s.mobile.box != nil || s.mobile.server != nil ||
			s.coreState != state || s.startedAt != 0 || s.workerPID != 0 || s.ipcAddr != "" {
			t.Fatalf("after detach: state=%s ended=%d close=%v", s.coreState, ended, err)
		}
	}
	checkClosed(start(true), 1, "error")
	fail = false
	device := start(false)
	duplicate := start(true)
	if err := duplicate.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("duplicate descriptor not closed")
	}
	cfg := s.store.Settings()
	cfg.MixedPort = 18432
	if err := s.store.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.RestartWorker(); err != nil || s.mixedPort != cfg.MixedPort || s.mobile.device != device || ended != 1 {
		t.Fatalf("reload did not preserve session: %v", err)
	}
	fail = true
	if err := s.RestartWorker(); err == nil || s.lastError != "test reload failed" {
		t.Fatalf("lost reload error: %v", err)
	}
	s.AttachDevice(nil)
	checkClosed(device, 2, "error")
	fail = false
	for i := range 4 {
		device = start(false)
		if s.lastError != "" || s.coreState != "running" {
			t.Fatal("retry did not recover")
		}
		if i%2 == 0 {
			_ = s.StopWorker()
		}
		s.AttachDevice(nil)
		s.AttachDevice(nil)
		checkClosed(device, i+3, "stopped")
	}
}
