//go:build darwin && !ios

package tunhelper

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"nexa-core/internal/model"
)

func TestValidateIPCAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:9092", "127.0.0.1:1024", "127.0.0.1:65535"} {
		if err := ValidateIPCAddr(ok); err != nil {
			t.Fatalf("expected valid %q, got %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0.0.0.0:9092", "[::1]:9092", "127.0.0.1:80", "127.0.0.1:70000", "localhost:9092"} {
		if err := ValidateIPCAddr(bad); err == nil {
			t.Fatalf("expected invalid %q", bad)
		}
	}
}

func TestValidateConfigPaths(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	escapeLink := filepath.Join(home, "evil-link")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}

	goodCfg := `{"experimental":{"cache_file":{"path":"` + filepath.Join(home, "Library/Application Support/Lumi/cache.db") + `"}},"endpoints":[{"type":"tailscale","state_directory":"` + filepath.Join(home, "Library/Application Support/Lumi/tailscale-state") + `"}]}`
	if err := ValidateConfigPaths([]byte(goodCfg), home); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	badConfigs := []string{
		`{"experimental":{"cache_file":{"path":"/etc/passwd"}}}`,
		`{"experimental":{"cache_file":{"path":"` + filepath.Join(escapeLink, "cache.db") + `"}}}`,
		`{"endpoints":[{"type":"tailscale","state_directory":"/var/root/ts"}]}`,
		`{"log":{"output":"/tmp/escape.log"}}`,
		`{"experimental":{"cache_file":{"path":"relative/cache.db"}}}`,
		`not json`,
	}
	for _, raw := range badConfigs {
		if err := ValidateConfigPaths([]byte(raw), home); err == nil {
			t.Fatalf("expected config to be rejected: %s", raw)
		}
	}
}

func TestHelperUnixSocketLifecycle(t *testing.T) {
	// Keep temp path short for macOS sockaddr_un 104-byte limit.
	dir, err := os.MkdirTemp("/tmp", "lumi-th-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	home := t.TempDir()
	fakeExe := filepath.Join(dir, "nexa-core")
	if err := os.WriteFile(fakeExe, []byte("fake-binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum, err := FileSHA256(fakeExe)
	if err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(dir, "helper.plist")
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}

	sigCh := make(chan os.Signal, 1)
	done := make(chan error, 1)
	spawn := func(cfgPath, ipcAddr string) *exec.Cmd {
		// Verify staged files exist and are private before spawning.
		if _, err := os.Stat(cfgPath); err != nil {
			t.Errorf("missing staged config: %v", err)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(cfgPath), "tailscale.json")); err != nil {
			t.Errorf("missing staged tailscale config: %v", err)
		}
		return exec.Command("/bin/sleep", "30")
	}

	meta := helperMeta{UID: os.Getuid(), Home: home, SHA256: sum}
	go func() {
		done <- serve(dir, fakeExe, meta, false, spawn, sigCh)
	}()

	sock := socketPath(dir)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := getStatusInDir(dir, plist, fakeExe); st.Running && st.UpToDate {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	st := getStatusInDir(dir, plist, fakeExe)
	if !st.Supported || !st.Installed || !st.Running || !st.UpToDate {
		t.Fatalf("unexpected helper status: %+v", st)
	}

	// Changing binary content must mark helper as outdated.
	otherExe := filepath.Join(dir, "nexa-core-v2")
	if err := os.WriteFile(otherExe, []byte("fake-binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if st2 := getStatusInDir(dir, plist, otherExe); !st2.Running || st2.UpToDate {
		t.Fatalf("expected outdated status for changed binary, got %+v", st2)
	}

	cfg := `{"experimental":{"cache_file":{"path":"` + filepath.Join(home, "cache.db") + `"}}}`
	pid1, err := startWorkerOnSocket(sock, []byte(cfg), model.DefaultTailscaleConfig(), "127.0.0.1:19092")
	if err != nil || pid1 <= 0 {
		t.Fatalf("start worker 1 failed: pid=%d err=%v", pid1, err)
	}
	if !processAlive(pid1) {
		t.Fatalf("worker 1 pid %d not alive", pid1)
	}

	// Starting a second worker must cleanly stop the first worker without prompts.
	pid2, err := startWorkerOnSocket(sock, []byte(cfg), model.DefaultTailscaleConfig(), "127.0.0.1:19092")
	if err != nil || pid2 <= 0 || pid2 == pid1 {
		t.Fatalf("start worker 2 failed: pid1=%d pid2=%d err=%v", pid1, pid2, err)
	}
	if processAlive(pid1) {
		t.Fatalf("old worker pid %d still alive after replacement", pid1)
	}

	// Invalid path must be rejected before touching running worker.
	if _, err := startWorkerOnSocket(sock, []byte(`{"log":{"output":"/etc/evil"}}`), model.DefaultTailscaleConfig(), "127.0.0.1:19092"); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("expected path escape error, got %v", err)
	}

	if err := stopWorkerOnSocket(sock, pid2); err != nil {
		t.Fatalf("stop worker 2 failed: %v", err)
	}
	if processAlive(pid2) {
		t.Fatalf("worker 2 pid %d still alive after stop", pid2)
	}

	sigCh <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("helper shutdown error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("helper did not exit on SIGTERM")
	}
}
