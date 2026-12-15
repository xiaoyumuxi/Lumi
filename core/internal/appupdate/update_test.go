package appupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nexa-core/internal/updatesig"
)

// Generated offline by gabstv/go-bsdiff v1.0.5 from the buffers in testFixture().
const bsdiffFixture = "QlNESUZGNDA5AAAAAAAAADMAAAAAAAAACRAAAAAAAABCWmg5MUFZJlNZNTzFbgAADEFAfsAgAEAAIAAhKaTU9qn6EAMG0N4UGy6LSmeJOF3JFOFCQNTzFbhCWmg5MUFZJlNZysDuqQAAAGABwAAQAAABBAggACEVHtQYG0rYEbwBwu5IpwoSGVgd1SBCWmg5MUFZJlNZZzUUGwAAAAWAAAQmJgYAIAAjHqPw0IBg6tWAYXckU4UJBnNRQbA="

const (
	testAPI    = "https://api.github.com/repos/xiaoyumuxi/Lumi-release/releases/tags/"
	testAssets = "https://github.com/xiaoyumuxi/Lumi-release/releases/download/"
)

func testFixture(t *testing.T) (oldBuf, newBuf, patchBuf []byte) {
	t.Helper()
	oldBuf = make([]byte, 4096)
	for i := range oldBuf {
		oldBuf[i] = byte(i)
	}
	newBuf = append(bytes.Clone(oldBuf[2048:]), "Lumi"...)
	newBuf[22] = 4
	newBuf = append(append(newBuf, oldBuf[:2048]...), "delta"...)
	var err error
	patchBuf, err = base64.StdEncoding.DecodeString(bsdiffFixture)
	if err != nil {
		t.Fatal(err)
	}
	return oldBuf, newBuf, patchBuf
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func makeZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fakeReleaseServer struct {
	t       *testing.T
	tag     string
	rel     release
	blobs   map[string][]byte
	fetched []string
}

func (f *fakeReleaseServer) addAsset(name string, data []byte) asset {
	a := asset{
		Name:   name,
		State:  "uploaded",
		Size:   int64(len(data)),
		Digest: "sha256:" + shaHex(data),
		URL:    testAssets + f.tag + "/" + name,
	}
	f.rel.Assets = append(f.rel.Assets, a)
	f.blobs[a.URL] = data
	return a
}

func (f *fakeReleaseServer) RoundTrip(r *http.Request) (*http.Response, error) {
	u := r.URL.String()
	f.fetched = append(f.fetched, u)
	resp := &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: -1, Body: http.NoBody}
	if u == testAPI+f.tag {
		data, _ := json.Marshal(f.rel)
		resp.Body = io.NopCloser(bytes.NewReader(data))
		return resp, nil
	}
	if data, ok := f.blobs[u]; ok {
		resp.ContentLength = int64(len(data))
		resp.Body = io.NopCloser(bytes.NewReader(data))
		return resp, nil
	}
	resp.StatusCode = 404
	return resp, nil
}

func setupUpdateScenario(t *testing.T) (
	appDir string,
	srv *fakeReleaseServer,
	verify verifierFunc,
	priv ed25519.PrivateKey,
) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verify = func(env []byte) (*updatesig.Manifest, error) {
		var parsed updatesig.Envelope
		if err := json.Unmarshal(env, &parsed); err != nil {
			return nil, updatesig.ErrInvalid
		}
		raw, err1 := base64.StdEncoding.DecodeString(parsed.Manifest)
		sig, err2 := base64.StdEncoding.DecodeString(parsed.Signature)
		if err1 != nil || err2 != nil || !ed25519.Verify(pub, updatesig.Message(raw), sig) {
			return nil, updatesig.ErrInvalid
		}
		var m updatesig.Manifest
		if err := json.Unmarshal(raw, &m); err != nil || m.Validate() != nil {
			return nil, updatesig.ErrInvalid
		}
		return &m, nil
	}

	parent := t.TempDir()
	appDir = filepath.Join(parent, "Lumi.app")
	oldCore, newCore, patchCore := testFixture(t)
	unchanged := []byte("unchanged-icon-data")
	added := []byte("brand-new-resource")

	// Write currently installed v0.0.3 files.
	for rel, data := range map[string][]byte{
		"Contents/MacOS/nexa-core": oldCore,
		"Contents/Resources/icon":  unchanged,
		"Contents/OldObsolete":     []byte("should-be-removed"),
	} {
		p := filepath.Join(appDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	fullZip := makeZip(t, map[string][]byte{
		"Contents/MacOS/nexa-core":  newCore,
		"Contents/Resources/icon":   unchanged,
		"Contents/Resources/new.js": added,
	})
	deltaZip := makeZip(t, map[string][]byte{
		"Contents/MacOS/nexa-core.bsdiff": patchCore,
		"Contents/Resources/new.js":       added,
		// Contents/Resources/icon intentionally omitted (unchanged!)
	})

	manifest := updatesig.Manifest{
		Schema:   updatesig.Schema,
		App:      updatesig.AppID,
		Version:  "0.0.4",
		Platform: "macOS-arm64",
		Root:     "Lumi.app",
		Files: []updatesig.File{
			{Path: "Contents/MacOS/nexa-core", Mode: 0o755, Size: int64(len(newCore)), SHA256: shaHex(newCore)},
			{Path: "Contents/Resources/icon", Mode: 0o644, Size: int64(len(unchanged)), SHA256: shaHex(unchanged)},
			{Path: "Contents/Resources/new.js", Mode: 0o644, Size: int64(len(added)), SHA256: shaHex(added)},
		},
		Full: updatesig.Package{
			Name:   "Lumi-0.0.4-macOS-arm64.update.zip",
			Size:   int64(len(fullZip)),
			SHA256: shaHex(fullZip),
		},
		Delta: &updatesig.Delta{
			From: "0.0.3",
			Package: updatesig.Package{
				Name:   "Lumi-0.0.4-macOS-arm64.from-0.0.3.update.zip",
				Size:   int64(len(deltaZip)),
				SHA256: shaHex(deltaZip),
			},
			Bases: map[string]string{
				"Contents/MacOS/nexa-core": shaHex(oldCore),
			},
		},
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := updatesig.Sign(rawManifest, priv.Seed())
	if err != nil {
		t.Fatal(err)
	}

	srv = &fakeReleaseServer{
		t:     t,
		tag:   "v0.0.4",
		rel:   release{Tag: "v0.0.4", Draft: new(bool), Prerelease: new(bool)},
		blobs: map[string][]byte{},
	}
	srv.addAsset("Lumi-0.0.4-macOS-arm64.update.json", envelope)
	srv.addAsset(manifest.Full.Name, fullZip)
	srv.addAsset(manifest.Delta.Name, deltaZip)
	return appDir, srv, verify, priv
}

func TestApplyDeltaUpdate(t *testing.T) {
	appDir, srv, verify, _ := setupUpdateScenario(t)
	_, wantCore, _ := testFixture(t)

	res, err := applyUpdate(t.Context(), appDir, "macOS-arm64", "0.0.3", "0.0.4", github{srv}, verify, swapDirectories)
	if err != nil {
		t.Fatalf("delta applyUpdate failed: %v", err)
	}
	if res.Mode != "delta" || !res.Restarting || res.Version != "0.0.4" {
		t.Fatalf("unexpected result: %+v", res)
	}
	gotCore, err := os.ReadFile(filepath.Join(appDir, "Contents/MacOS/nexa-core"))
	if err != nil || !bytes.Equal(gotCore, wantCore) {
		t.Fatalf("patched core mismatch: err=%v", err)
	}
	gotNew, err := os.ReadFile(filepath.Join(appDir, "Contents/Resources/new.js"))
	if err != nil || string(gotNew) != "brand-new-resource" {
		t.Fatalf("new file mismatch: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(appDir, "Contents/OldObsolete")); !os.IsNotExist(err) {
		t.Fatal("obsolete file should have been removed after swap")
	}
	// Ensure full zip was NOT downloaded when delta succeeded.
	for _, u := range srv.fetched {
		if strings.HasSuffix(u, "Lumi-0.0.4-macOS-arm64.update.zip") {
			t.Fatalf("full zip should not have been fetched: %v", srv.fetched)
		}
	}
}

func TestApplyFallsBackToFullWhenInstalledFileModified(t *testing.T) {
	appDir, srv, verify, _ := setupUpdateScenario(t)
	// Tamper with the locally installed unchanged file so delta staging fails
	// and must transparently fall back to full update.zip.
	if err := os.WriteFile(filepath.Join(appDir, "Contents/Resources/icon"), []byte("corrupted"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := applyUpdate(t.Context(), appDir, "macOS-arm64", "0.0.3", "0.0.4", github{srv}, verify, swapDirectories)
	if err != nil {
		t.Fatalf("full fallback failed: %v", err)
	}
	if res.Mode != "full" {
		t.Fatalf("expected fallback to full, got %+v", res)
	}
	gotIcon, err := os.ReadFile(filepath.Join(appDir, "Contents/Resources/icon"))
	if err != nil || string(gotIcon) != "unchanged-icon-data" {
		t.Fatalf("icon not restored by full update: %q %v", gotIcon, err)
	}
}

func TestApplyRejectsInvalidSignatureAndVersions(t *testing.T) {
	appDir, srv, _, _ := setupUpdateScenario(t)
	rejectVerify := func([]byte) (*updatesig.Manifest, error) { return nil, updatesig.ErrInvalid }
	if _, err := applyUpdate(t.Context(), appDir, "macOS-arm64", "0.0.3", "0.0.4", github{srv}, rejectVerify, swapDirectories); err == nil {
		t.Fatal("expected signature failure")
	}
	if _, err := applyUpdate(t.Context(), appDir, "macOS-arm64", "0.0.4", "0.0.4", github{srv}, rejectVerify, swapDirectories); !errors.Is(err, ErrVersion) {
		t.Fatalf("expected ErrVersion for equal versions, got %v", err)
	}
	if _, err := applyUpdate(t.Context(), appDir, "macOS-arm64", "0.0.5", "0.0.4", github{srv}, rejectVerify, swapDirectories); !errors.Is(err, ErrVersion) {
		t.Fatalf("expected ErrVersion for downgrade, got %v", err)
	}
}

func TestDetectAppRoot(t *testing.T) {
	got, err := detectAppRoot("/Applications/Lumi.app/Contents/MacOS/nexa-core", "darwin")
	if err != nil || filepath.ToSlash(got) != "/Applications/Lumi.app" {
		t.Fatalf("darwin app root: got %q, %v", got, err)
	}
	if _, err := detectAppRoot("/Volumes/Lumi/Lumi.app/Contents/MacOS/nexa-core", "darwin"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for DMG volume, got %v", err)
	}
	if _, err := detectAppRoot("/usr/local/bin/nexa-core", "darwin"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for dev binary, got %v", err)
	}
}

func TestPlatformHelper(t *testing.T) {
	if Platform("darwin", "arm64") != "macOS-arm64" || Platform("windows", "amd64") != "Windows-x64" ||
		Platform("darwin", "amd64") != "" || Platform("android", "arm64") != "" {
		t.Fatal("unexpected Platform mapping")
	}
}

var _ = fmt.Sprintf
var _ = context.Background
