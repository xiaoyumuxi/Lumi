package supervisor

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const deltaBody = `{"fromVersion":"0.0.1","toVersion":"0.0.2"}`

func deltaRequest(body string) *http.Request {
	r := httptest.NewRequest("POST", "http://127.0.0.1:9091/api/v1/app-update/delta", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	return r
}

func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return filepath.Join(home, "Downloads")
}

func TestAppDeltaGuards(t *testing.T) {
	dir := isolateHome(t)
	h := new(Supervisor).Handler()
	check := func(r *http.Request, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(w.Body.String(), dir) {
			t.Errorf("%s: got %d %s, want %d without CORS or path", r.Method, w.Code, w.Body.String(), want)
		}
	}
	check(deltaRequest(deltaBody), 422) // missing Downloads; never create it
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("unexpected Downloads directory")
	}
	for _, body := range []string{
		``, `null`, `{}`, deltaBody + `{}`, deltaBody + strings.Repeat(" ", 512),
		`{"fromVersion":"0.0.1","toVersion":"0.0.2","url":"https://example.org"}`,
		`{"fromVersion":"0.0.1","toVersion":"0.0.2","path":"/tmp"}`,
		`{"fromVersion":"0.0.1","toVersion":"0.0.2","toVersion":"0.0.3"}`,
		`{"FromVersion":"0.0.1","toVersion":"0.0.2"}`,
		`{"fromVersion":"0.0.1","toVersion":1}`,
	} {
		check(deltaRequest(body), 400)
	}
	for _, invalid := range []string{"0.0.0", "0.0.1", "0.00.2", "v0.0.2", "0.0.2-rc", "0.0.2/../a", "0.0.2?x", "0.0.9007199254740992"} {
		check(deltaRequest(strings.Replace(deltaBody, "0.0.2", invalid, 1)), 400)
	}
	for _, method := range []string{"OPTIONS", "GET", "PUT"} {
		r := deltaRequest(deltaBody)
		r.Method = method
		r.Header.Set("Origin", "https://example.org")
		check(r, 405)
	}
	for _, origin := range []string{"null", "https://example.org", "http://localhost:9000", "http://127.0.0.1:9999"} {
		r := deltaRequest(deltaBody)
		r.Header.Set("Origin", origin)
		check(r, 403)
	}
	r := deltaRequest(deltaBody)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	check(r, 403)
	r = deltaRequest(deltaBody)
	r.Host = "example.org:9091"
	check(r, 403)
	r = deltaRequest(deltaBody)
	r.RemoteAddr = "192.0.2.1:1234"
	check(r, 403)
	r = deltaRequest(deltaBody)
	r.Header.Set("Content-Type", "text/plain")
	check(r, 415)
	r = deltaRequest(deltaBody)
	r.URL.RawQuery = "url=bad"
	check(r, 400)
	h = (&Supervisor{mobile: &mobileWorker{}}).Handler()
	check(deltaRequest(deltaBody), 403)
}

func TestAppDeltaOffline(t *testing.T) {
	var suffix string
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/arm64":
		suffix = "macOS-arm64.dmg"
	case "windows/amd64":
		suffix = "Windows-x64.exe"
	default:
		t.Skip("desktop only")
	}
	dir := isolateHome(t)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	oldName, newName := "Lumi-0.0.1-"+suffix, "Lumi-0.0.2-"+suffix
	old, full := []byte("local content"), bytes.Repeat([]byte("X"), 1024)
	if err := os.WriteFile(filepath.Join(dir, oldName), old, 0600); err != nil {
		t.Fatal(err)
	}
	// BSDIFF40 with an empty diff stream and an extra block of 1024 Xs.
	patch, err := base64.StdEncoding.DecodeString("QlNESUZGNDApAAAAAAAAAA4AAAAAAAAAAAQAAAAAAABCWmg5MUFZJlNZfS8g1AAAAEAARhAgACGMgzTRCV04u5IpwoSD6XkGoEJaaDkXckU4UJAAAAAAQlpoOTFBWSZTWYWq9icAAARCAMAAAEAACCAAMMwFU2piKDxdyRThQkIWq9ic")
	if err != nil {
		t.Fatal(err)
	}
	const download = "https://github.com/xiaoyumuxi/Lumi-release/releases/download/"
	asset := func(tag, name string, data []byte) string {
		return fmt.Sprintf(`{"state":"uploaded","name":%q,"size":%d,"digest":"sha256:%x","browser_download_url":%q}`,
			name, len(data), sha256.Sum256(data), download+tag+"/"+name)
	}
	const api = "https://api.github.com/repos/xiaoyumuxi/Lumi-release/releases/tags/"
	const meta = `{"draft":false,"prerelease":false,"tag_name":%q,"assets":[%s]}`
	patchName := newName + ".from-0.0.1.bsdiff"
	responses := map[string][]byte{
		api + "v0.0.1":                   []byte(fmt.Sprintf(meta, "v0.0.1", asset("v0.0.1", oldName, old))),
		api + "v0.0.2":                   []byte(fmt.Sprintf(meta, "v0.0.2", asset("v0.0.2", newName, full)+","+asset("v0.0.2", patchName, patch))),
		download + "v0.0.2/" + patchName: patch,
	}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = transportFunc(func(r *http.Request) (*http.Response, error) {
		data, ok := responses[r.URL.String()]
		if !ok || r.Method != "GET" || r.Body != nil || r.Header.Get("Cookie") != "" {
			t.Fatalf("unexpected request %s", r.URL)
		}
		delete(responses, r.URL.String())
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	})
	w := httptest.NewRecorder()
	r := deltaRequest(deltaBody)
	r.Header.Set("Cookie", "private=yes")
	new(Supervisor).Handler().ServeHTTP(w, r)
	want := fmt.Sprintf(`{"installer":%q,"downloadedBytes":132,"fullBytes":1024}`, newName)
	if len(responses) != 0 || w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("HTTP %d %s", w.Code, w.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(dir, newName)); err != nil || !bytes.Equal(got, full) {
		t.Fatalf("wrong installer: %v", err)
	}
}
