package supervisor

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"nexa-core/internal/storage"
)

func TestLocalAndWebDAVBackupRestore(t *testing.T) {
	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sup, err := New(store, "127.0.0.1:19092")
	if err != nil {
		t.Fatal(err)
	}
	h := sup.Handler()

	// Modify a setting before export.
	st := store.Settings()
	st.MixedPort = 7899
	st.WebDAV.Password = "super-secret"
	if err := store.SaveSettings(st); err != nil {
		t.Fatal(err)
	}

	// 1. Export local backup and verify secret password is stripped.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/backup/export", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("export failed: %d %s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("super-secret")) {
		t.Fatal("exported backup leaked WebDAV password")
	}
	exported := bytes.Clone(w.Body.Bytes())

	// 2. Mutate port, then import backup and confirm restoration.
	st.MixedPort = 7890
	_ = store.SaveSettings(st)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/backup/import", bytes.NewReader(exported)))
	if w.Code != http.StatusOK {
		t.Fatalf("import failed: %d %s", w.Code, w.Body.String())
	}
	if got := store.Settings().MixedPort; got != 7899 {
		t.Fatalf("expected MixedPort=7899 after import, got %d", got)
	}

	// 3. WebDAV test, upload, and download against fake WebDAV server.
	var mu sync.Mutex
	var stored []byte
	dav := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "alice" || p != "pw123" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case "PROPFIND":
			rw.WriteHeader(http.StatusMultiStatus)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			stored = b
			mu.Unlock()
			rw.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			mu.Lock()
			b := stored
			mu.Unlock()
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write(b)
		default:
			rw.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer dav.Close()

	body, _ := json.Marshal(map[string]string{
		"url": dav.URL, "username": "alice", "password": "pw123", "path": "lumi.json",
	})
	for _, ep := range []string{"/api/v1/backup/webdav/test", "/api/v1/backup/webdav/upload", "/api/v1/backup/webdav/download"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", ep, bytes.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s failed: %d %s", ep, w.Code, w.Body.String())
		}
	}
}
