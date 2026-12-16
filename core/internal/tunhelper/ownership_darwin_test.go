//go:build darwin && !ios

package tunhelper

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func stateFixture(t *testing.T) (helperMeta, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	uid := os.Geteuid()
	if uid == 0 {
		uid = 501
	}
	base := home
	for _, name := range []string{"", "Library", "Application Support", "Lumi"} {
		base = filepath.Join(base, name)
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(base, uid, -1); err != nil {
				t.Fatal(err)
			}
		}
	}
	return helperMeta{Home: home, UID: uid}, base
}

func TestTailscaleStateHandoff(t *testing.T) {
	meta, base := stateFixture(t)
	if err := restoreTailscaleOwnership(meta); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, name := range []string{"tailscale-state", "tailscale-sfm"} {
		dir := filepath.Join(base, name)
		cache := filepath.Join(dir, "profile-data/74b0/netmap-cache")
		if err := os.MkdirAll(cache, 0o700); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.Join(dir, "tailscaled.state"), filepath.Join(dir, "tailscaled.log1.txt"), filepath.Join(cache, "646e73"))
	}
	for _, p := range paths {
		if err := os.WriteFile(p, []byte("state"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := helperServer{meta: meta, dir: t.TempDir(), spawnFunc: func(_, _ string) *exec.Cmd {
		return exec.Command("/bin/sleep", "30")
	}}
	pid, err := h.startWorker([]byte("{}"), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	h.stopWorker(pid)
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o600 || int(st.Sys().(*syscall.Stat_t).Uid) != meta.UID {
			t.Fatalf("bad handoff for %s: %v %v", p, st, err)
		}
	}
	if err := restoreTailscaleOwnership(meta); err != nil {
		t.Fatal(err)
	}
	// Prove each allowed leaf is actually visited even in non-root CI.
	for _, p := range paths {
		link := filepath.Join(base, "extra-link")
		if err := os.Link(p, link); err != nil {
			t.Fatal(err)
		}
		if restoreTailscaleOwnership(meta) == nil {
			t.Fatalf("missed hard-linked state file %s", p)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTailscaleStateBoundaries(t *testing.T) {
	meta, base := stateFixture(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []helperMeta{{Home: meta.Home}, {Home: meta.Home, UID: meta.UID + 1}, {Home: "../home", UID: meta.UID}} {
		if restoreTailscaleOwnership(bad) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	dir := filepath.Join(base, "tailscale-sfm")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"other", "tailscale-sfm/tailscaled.state.bak", "tailscale-sfm/unknown"} {
		if err := os.Symlink(outside, filepath.Join(base, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := restoreTailscaleOwnership(meta); err != nil {
		t.Fatalf("opened unknown name: %v", err)
	}
	for _, name := range []string{"tailscale-state", "tailscale-sfm/profile-data", "tailscale-sfm/tailscaled.state"} {
		path := filepath.Join(base, name)
		if err := os.Symlink(filepath.Dir(outside), path); err != nil {
			t.Fatal(err)
		}
		if restoreTailscaleOwnership(meta) == nil {
			t.Fatalf("accepted link %s", name)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(outside, filepath.Join(dir, "tailscaled.state")); err != nil {
		t.Fatal(err)
	}
	if restoreTailscaleOwnership(meta) == nil {
		t.Fatal("accepted hard link")
	}
	st, err := os.Stat(outside)
	if err != nil || st.Mode().Perm() != 0o600 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		t.Fatalf("outside changed: %v %v", st, err)
	}
}
