package appupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func androidScenario(t *testing.T, installed []byte) (*fakeReleaseServer, string, string, []byte) {
	t.Helper()
	oldBuf, newBuf, patchBuf := testFixture(t)
	if installed == nil {
		installed = oldBuf
	}
	dir := t.TempDir()
	apk := filepath.Join(dir, "base.apk")
	if err := os.WriteFile(apk, installed, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &fakeReleaseServer{t: t, tag: "v0.0.5", blobs: map[string][]byte{},
		rel: release{Tag: "v0.0.5", Draft: new(bool), Prerelease: new(bool)}}
	srv.addAsset("Lumi-0.0.5-Android-arm64.apk", newBuf)
	srv.addAsset("Lumi-0.0.5-Android-arm64.apk.from-0.0.4.bsdiff", patchBuf)
	return srv, apk, filepath.Join(dir, "update", "Lumi.apk"), newBuf
}

func fetchedSuffix(srv *fakeReleaseServer, suffix string) bool {
	for _, u := range srv.fetched {
		if strings.HasSuffix(u, suffix) {
			return true
		}
	}
	return false
}

func TestStageAndroidDelta(t *testing.T) {
	srv, apk, dst, want := androidScenario(t, nil)
	res, err := stageAndroid(context.Background(), github{srv}, apk, dst, "0.0.4", "0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if res.Mode != "delta" || !bytes.Equal(got, want) || fetchedSuffix(srv, ".apk") {
		t.Fatalf("mode=%s match=%v fetched=%v", res.Mode, bytes.Equal(got, want), srv.fetched)
	}
	if _, err := os.Stat(dst + ".part"); !os.IsNotExist(err) {
		t.Fatal("temporary APK left behind")
	}
}

func TestStageAndroidFallsBackToFull(t *testing.T) {
	srv, apk, dst, want := androidScenario(t, []byte("a different, modified installed apk"))
	res, err := stageAndroid(context.Background(), github{srv}, apk, dst, "0.0.4", "0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if res.Mode != "full" || !bytes.Equal(got, want) {
		t.Fatalf("mode=%s match=%v", res.Mode, bytes.Equal(got, want))
	}

	// No patch from an older base: download the full APK directly.
	srv, apk, dst, _ = androidScenario(t, nil)
	res, err = stageAndroid(context.Background(), github{srv}, apk, dst, "0.0.3", "0.0.5")
	if err != nil || res.Mode != "full" || fetchedSuffix(srv, ".bsdiff") {
		t.Fatalf("res=%+v err=%v fetched=%v", res, err, srv.fetched)
	}
}

func TestStageAndroidPatchThreshold(t *testing.T) {
	for _, size := range []int64{89, 90, 99} {
		srv, apk, dst, _ := androidScenario(t, nil)
		srv.rel.Assets = nil
		want := bytes.Repeat([]byte("a"), 100)
		srv.addAsset("Lumi-0.0.5-Android-arm64.apk", want)
		// Invalid patch: even below the threshold this must fall back to full.
		srv.addAsset("Lumi-0.0.5-Android-arm64.apk.from-0.0.4.bsdiff", make([]byte, size))
		res, err := stageAndroid(context.Background(), github{srv}, apk, dst, "0.0.4", "0.0.5")
		got, readErr := os.ReadFile(dst)
		if err != nil || readErr != nil || res.Mode != "full" || !bytes.Equal(got, want) || fetchedSuffix(srv, ".bsdiff") != (size < 90) {
			t.Errorf("patch=%d res=%+v err=%v read=%v fetched=%v", size, res, err, readErr, srv.fetched)
		}
	}
}

func TestStageAndroidRejects(t *testing.T) {
	srv, apk, dst, _ := androidScenario(t, nil)
	for _, v := range [][2]string{{"", "0.0.5"}, {"0.0.5", "0.0.5"}, {"0.0.6", "0.0.5"}, {"0.0.4", "x"}} {
		if _, err := stageAndroid(context.Background(), github{srv}, apk, dst, v[0], v[1]); !errors.Is(err, ErrVersion) {
			t.Fatalf("%v: %v", v, err)
		}
	}
	if _, err := stageAndroid(context.Background(), github{srv}, "base.apk", dst, "0.0.4", "0.0.5"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	// A tampered full APK never reaches the install location.
	srv.blobs[testAssets+"v0.0.5/Lumi-0.0.5-Android-arm64.apk"] = []byte("tampered")
	if _, err := stageAndroid(context.Background(), github{srv}, apk, dst, "0.0.3", "0.0.5"); err == nil {
		t.Fatal("expected digest failure")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("unverified APK staged")
	}
}
