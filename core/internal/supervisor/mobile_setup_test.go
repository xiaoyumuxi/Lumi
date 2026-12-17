package supervisor

import (
	"net/http/httptest"
	"testing"

	"nexa-core/internal/storage"
)

func TestMobileSeedWaitsForConfiguration(t *testing.T) {
	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, ok := store.ActiveProfile()
	if !ok || !storage.IsStarterProfile(p) {
		t.Fatal("unexpected initial profile")
	}
	p.RawConfig += "\n# edited"
	if storage.IsStarterProfile(p) {
		t.Fatal("edited profile treated as factory template")
	}
	s := NewEmbedded(store, nil)
	defer s.Shutdown()
	for _, start := range []func() error{s.StartWorker, s.RestartWorker} {
		if err := start(); err != nil {
			t.Fatal(err)
		}
		if s.mobile.box != nil || s.mobile.server != nil || s.workerPID != 0 || s.coreState != "stopped" {
			t.Fatal("starter template started forwarding")
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "http://127.0.0.1:9091/api/v1/profiles", nil))
		if rec.Code != 200 {
			t.Fatalf("profile management unavailable: %d", rec.Code)
		}
	}
}
