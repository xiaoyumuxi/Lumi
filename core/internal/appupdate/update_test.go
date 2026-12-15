package appupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Generated offline by gabstv/go-bsdiff v1.0.5 from the buffers below. The
// two control triples include a negative seek, nonzero diff and two inserts.
const fixture = "QlNESUZGNDA5AAAAAAAAADMAAAAAAAAACRAAAAAAAABCWmg5MUFZJlNZNTzFbgAADEFAfsAgAEAAIAAhKaTU9qn6EAMG0N4UGy6LSmeJOF3JFOFCQNTzFbhCWmg5MUFZJlNZysDuqQAAAGABwAAQAAABBAggACEVHtQYG0rYEbwBwu5IpwoSGVgd1SBCWmg5MUFZJlNZZzUUGwAAAAWAAAQmJgYAIAAjHqPw0IBg6tWAYXckU4UJBnNRQbA="

const (
	api    = "https://api.github.com/repos/xiaoyumuxi/Lumi-release/releases/tags/"
	assets = "https://github.com/xiaoyumuxi/Lumi-release/releases/download/"
	cdn    = "https://release-assets.githubusercontent.com/github-production-release-asset/123/abc?sig=test"
)

type scenario struct {
	t                   *testing.T
	home, dir, platform string
	old, full, patch    []byte
	previous, next      release
	calls               []string
	redirect            string
	beforePatch         func()
}

func testAsset(tag, name string, data []byte) asset {
	return asset{Name: name, Size: int64(len(data)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data)),
		State: "uploaded", URL: assets + tag + "/" + name}
}

func setup(t *testing.T, platform string) *scenario {
	t.Helper()
	s := &scenario{t: t, home: t.TempDir(), platform: platform}
	s.dir = filepath.Join(s.home, "Downloads")
	if err := os.Mkdir(s.dir, 0700); err != nil {
		t.Fatal(err)
	}
	s.old = make([]byte, 4096)
	for i := range s.old {
		s.old[i] = byte(i)
	}
	s.full = append(bytes.Clone(s.old[2048:]), "Lumi"...)
	s.full[22] = 4
	s.full = append(append(s.full, s.old[:2048]...), "delta"...)
	var err error
	s.patch, err = base64.StdEncoding.DecodeString(fixture)
	if err != nil {
		t.Fatal(err)
	}
	old := testAsset("v0.0.1", "Lumi-0.0.1-"+platform, s.old)
	full := testAsset("v0.0.2", "Lumi-0.0.2-"+platform, s.full)
	patch := testAsset("v0.0.2", full.Name+".from-0.0.1.bsdiff", s.patch)
	s.previous = release{"v0.0.1", new(bool), new(bool), []asset{old}}
	s.next = release{"v0.0.2", new(bool), new(bool), []asset{full, patch}}
	s.write(old.Name, s.old)
	return s
}

func (s *scenario) write(name string, data []byte) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), data, 0600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *scenario) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" {
		s.t.Fatal("unexpected request payload or credentials")
	}
	if _, ok := r.Context().Deadline(); !ok {
		s.t.Fatal("missing deadline")
	}
	url := r.URL.String()
	s.calls = append(s.calls, url)
	resp := &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: -1, Body: http.NoBody}
	var data []byte
	switch url {
	case api + "v0.0.1":
		data, _ = json.Marshal(s.previous)
	case api + "v0.0.2":
		data, _ = json.Marshal(s.next)
	case assets + "v0.0.2/Lumi-0.0.2-" + s.platform + ".from-0.0.1.bsdiff":
		if s.beforePatch != nil {
			s.beforePatch()
		}
		if s.redirect != "" {
			resp.StatusCode = 302
			resp.Header.Set("Location", s.redirect)
			return resp, nil
		}
		data = s.patch
	case cdn:
		data = s.patch
	default:
		s.t.Fatalf("unexpected request: %s", url)
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}

func (s *scenario) run(ctx context.Context) (Result, error) {
	return prepare(ctx, s.home, s.platform, "0.0.1", "0.0.2", github{s})
}

func (s *scenario) checkFiles(count int) {
	s.t.Helper()
	entries, err := os.ReadDir(s.dir)
	if err != nil || len(entries) != count {
		s.t.Fatalf("unexpected files: %v, %v", entries, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".lumi-") {
			s.t.Fatal("leaked temporary file")
		}
	}
}

func TestPrepare(t *testing.T) {
	for _, platform := range []string{"macOS-arm64.dmg", "Windows-x64.exe"} {
		t.Run(platform, func(t *testing.T) {
			s := setup(t, platform)
			s.redirect = cdn
			result, err := s.run(t.Context())
			if err != nil || result != (Result{"Lumi-0.0.2-" + platform, 188, 4105}) || len(s.calls) != 4 {
				t.Fatalf("result=%+v err=%v requests=%v", result, err, s.calls)
			}
			for name, want := range map[string][]byte{result.Installer: s.full, s.previous.Assets[0].Name: s.old} {
				data, err := os.ReadFile(filepath.Join(s.dir, name))
				if err != nil || !bytes.Equal(data, want) {
					t.Fatalf("wrong file %s: %v", name, err)
				}
			}
			s.checkFiles(2)
		})
	}
}

func TestRejectInvalidAssets(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		alter func(*scenario)
	}{
		{"wrong old tag", 1, func(s *scenario) { s.previous.Tag = "v0.0.3" }},
		{"missing draft", 1, func(s *scenario) { s.previous.Draft = nil }},
		{"wrong old size", 1, func(s *scenario) { s.previous.Assets[0].Size++ }},
		{"wrong old bytes", 1, func(s *scenario) { s.write(s.previous.Assets[0].Name, make([]byte, len(s.old))) }},
		{"old URL", 1, func(s *scenario) { s.previous.Assets[0].URL += "?q" }},
		{"wrong new tag", 2, func(s *scenario) { s.next.Tag = "v0.0.1" }},
		{"prerelease", 2, func(s *scenario) { *s.next.Prerelease = true }},
		{"draft", 2, func(s *scenario) { *s.next.Draft = true }},
		{"wrong platform", 2, func(s *scenario) { s.next.Assets[0].Name = "Lumi-0.0.2-Windows-x64.exe" }},
		{"not uploaded", 2, func(s *scenario) { s.next.Assets[1].State = "new" }},
		{"missing digest", 2, func(s *scenario) { s.next.Assets[1].Digest = "" }},
		{"full URL", 2, func(s *scenario) { s.next.Assets[0].URL = "https://example.org/full" }},
		{"patch URL", 2, func(s *scenario) { s.next.Assets[1].URL += "?q" }},
		{"duplicate", 2, func(s *scenario) { s.next.Assets = append(s.next.Assets, s.next.Assets[1]) }},
		{"oversize", 2, func(s *scenario) { s.next.Assets[0].Size = maxAsset + 1 }},
		{"exactly 90 percent", 2, func(s *scenario) { s.next.Assets[0].Size, s.next.Assets[1].Size = 1000, 900 }},
		{"over 90 percent", 2, func(s *scenario) { s.next.Assets[0].Size, s.next.Assets[1].Size = 1000, 901 }},
		{"fraction below 90 percent", 3, func(s *scenario) { s.next.Assets[0].Size, s.next.Assets[1].Size = 1001, 900 }},
		{"patch size", 3, func(s *scenario) { s.patch = append(s.patch, 0) }},
		{"patch digest", 3, func(s *scenario) { s.next.Assets[1].Digest = s.next.Assets[0].Digest }},
		{"full digest", 3, func(s *scenario) { s.next.Assets[0].Digest = s.next.Assets[1].Digest }},
		{"redirect host", 3, func(s *scenario) { s.redirect = "https://example.org/patch" }},
		{"redirect scheme", 3, func(s *scenario) { s.redirect = strings.Replace(cdn, "https:", "http:", 1) }},
		{"redirect credentials", 3, func(s *scenario) { s.redirect = strings.Replace(cdn, "//", "//user@", 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t, "macOS-arm64.dmg")
			tc.alter(s)
			if _, err := s.run(t.Context()); err == nil || len(s.calls) != tc.calls {
				t.Fatalf("err=%v calls=%v", err, s.calls)
			}
			s.checkFiles(1)
		})
	}
}

func TestNoOverwriteAndBusy(t *testing.T) {
	s := setup(t, "Windows-x64.exe")
	name := s.next.Assets[0].Name
	s.beforePatch = func() {
		if _, err := s.run(t.Context()); !errors.Is(err, ErrBusy) {
			t.Fatalf("concurrent update: %v", err)
		}
		s.write(name, []byte("keep"))
	}
	for range 2 {
		if _, err := s.run(t.Context()); err == nil || len(s.calls) != 3 {
			t.Fatalf("err=%v calls=%v", err, s.calls)
		}
	}
	if data, err := os.ReadFile(filepath.Join(s.dir, name)); err != nil || string(data) != "keep" {
		t.Fatal("destination was replaced")
	}
	s.checkFiles(2)
}

func TestLocalRestrictions(t *testing.T) {
	kinds := []string{"case", "other", "directory", "symlink", "downloads link", "destination link"}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		kinds = append(kinds, "hard link")
	}
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			s := setup(t, "macOS-arm64.dmg")
			old := filepath.Join(s.dir, s.previous.Assets[0].Name)
			link := func(src, dst string) {
				if err := os.Symlink(src, dst); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			var err error
			switch kind {
			case "case":
				err = os.Rename(old, filepath.Join(s.dir, strings.ToLower(filepath.Base(old))))
			case "other":
				err = os.Rename(old, old+".bak")
			case "directory":
				if err = os.Remove(old); err == nil {
					err = os.Mkdir(old, 0700)
				}
			case "hard link":
				err = os.Link(old, filepath.Join(s.home, "outside"))
			case "symlink":
				err = os.Rename(old, old+".bak")
				link(filepath.Base(old)+".bak", old)
			case "downloads link":
				err = os.Rename(s.dir, s.dir+"-other")
				link("Downloads-other", s.dir)
			case "destination link":
				link("missing", filepath.Join(s.dir, s.next.Assets[0].Name))
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.run(t.Context()); err == nil || len(s.calls) != 0 {
				t.Fatalf("err=%v calls=%v", err, s.calls)
			}
		})
	}
}

func TestCanceled(t *testing.T) {
	s := setup(t, "macOS-arm64.dmg")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.beforePatch = cancel
	if _, err := s.run(ctx); err == nil {
		t.Fatal("canceled request published a file")
	}
	s.checkFiles(1)
}
