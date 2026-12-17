package supervisor

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"nexa-core/internal/model"
)

const (
	testRillID    = "11111111-2222-4333-8444-555555555555"
	testRillPlain = `proxies: [{name: demo, type: vless, server: 127.0.0.1, port: 443, uuid: ` + testRillID + `, tls: false}]`
	testRillWS    = `proxies:
  - {name: other, type: ss}
  - name: demo
    type: vless
    server: edge.example
    port: 8443
    uuid: ` + testRillID + `
    tls: true
    servername: tls.example
    network: ws
    ws-opts: {path: '/private?token=test', headers: {Host: ws.example}}`
	testRillHY = `{"outbounds":[{"tag":"demo","type":"hysteria2","server":"::1","server_port":443,"password":"synthetic-auth","tls":{"enabled":true,"server_name":"tls.example"}}]}`
)

func TestRillNode(t *testing.T) {
	for _, tc := range []struct{ format, raw, protocol string }{
		{"Clash", testRillPlain, "vless"},
		{"Clash", testRillWS, "vless"},
		{"Clash", `proxies: [{name: demo, type: hysteria2, server: edge.example, port: 443, password: synthetic-auth, skip-cert-verify: false}]`, "hy2"},
		{"sing-box", testRillHY, "hy2"},
		{"sing-box", `{"outbounds":[{"tag":"demo","type":"vless","server":"edge.example","server_port":443,"uuid":"` + testRillID + `","tls":{"enabled":true},"transport":{"type":"ws","path":"/x","headers":{"Host":"edge.example"}}}]}`, "vless"},
	} {
		n, err := parseRillNode(model.Profile{Format: tc.format, RawConfig: tc.raw}, "demo")
		if err != nil || n.protocol != tc.protocol || n.plain != (tc.raw == testRillPlain) {
			t.Errorf("%s %s: %v", tc.format, tc.protocol, err)
		}
	}
}

func TestRillRejectNode(t *testing.T) {
	for i, tc := range [][3]string{
		{testRillWS, "demo", "Demo"}, {testRillWS, "other", "demo"},
		{testRillWS, "tls: true", "tls: true\n    skip-cert-verify: true"},
		{testRillWS, "tls: true", "tls: true\n    flow: vision"},
		{testRillWS, "tls: true", "tls: 'true'"},
		{testRillWS, "ws.example", "--plain"}, {testRillWS, "tls.example", "--ca"},
		{testRillWS, "edge.example", "--server"}, {testRillWS, "Host:", "X: extra, Host:"},
		{testRillWS, "/private", "//bad%zz"}, {testRillWS, "8443", "0"},
		{testRillWS, testRillID, "bad"}, {testRillWS, testRillID, "00000000-0000-0000-0000-000000000000"},
		{testRillWS, "proxies:", "dns: {}\nproxies:"}, {testRillWS, "proxies:", "proxies: []\nproxies:"},
		{testRillPlain, "127.0.0.1", "localhost"}, {testRillPlain, "127.0.0.1", "192.0.2.1"},
		{testRillHY, `"enabled":true`, `"enabled":true,"insecure":true`},
		{testRillHY, `"enabled":true`, `"enabled":false`}, {testRillHY, "443", "65536"},
		{testRillHY, "443", `443,"server_port":443`}, {testRillHY, "443", `443,"server_ports":["443:444"]`},
		{testRillHY, "443", `443,"obfs":{}`}, {testRillHY, "443", `443,"uuid":"` + testRillID + `"`},
		{testRillHY, "synthetic-auth", `synthetic-auth\n`}, {testRillHY, "synthetic-auth", ""},
		{testRillHY, "hysteria2", "direct"},
	} {
		p := model.Profile{Format: "Clash", RawConfig: strings.Replace(tc[0], tc[1], tc[2], 1)}
		if tc[0] == testRillHY {
			p.Format = "sing-box"
		}
		_, err := parseRillNode(p, "demo")
		if err == nil || strings.ContainsAny(err.Error(), "\n") || strings.Contains(err.Error(), "synthetic-auth") || strings.Contains(err.Error(), testRillID) {
			t.Errorf("case %d accepted or leaked input", i)
		}
	}
}

func unsetRillEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
}

func TestRillRequestAndSettings(t *testing.T) {
	unsetRillEnv(t, "LUMI_RILL_BIN")
	unsetRillEnv(t, "LUMI_RILL_NODE")
	unsetRillEnv(t, "LUMI_RILL_MODULE_DIR")
	if rillRequested() {
		t.Fatal("unexpected opt-in")
	}
	for _, key := range []string{"LUMI_RILL_NODE", "LUMI_RILL_BIN", "LUMI_RILL_MODULE_DIR"} {
		t.Setenv(key, "")
		if !rillRequested() {
			t.Fatal("empty setting must fail closed")
		}
		unsetRillEnv(t, key)
	}
	for _, st := range []model.Settings{
		{Mode: "rule"}, {Mode: "global", TunMode: true}, {Mode: "global", SystemProxy: true},
		{Mode: "global", AllowLan: true}, {Mode: "global", Dns: model.DnsConfig{Override: true, RemoteServer: "http://invalid"}},
	} {
		st.MixedPort, st.ApiPort = 7890, 9090
		if validateRillSettings(st) == nil {
			t.Error("unsupported settings accepted")
		}
	}
}

func TestRillFailClosed(t *testing.T) {
	if !validRillName("节点 A") || validRillName("DIRECT") || validRillName("bad\nname") || validRillName("__proto__") {
		t.Fatal("unexpected control API name policy")
	}
	s := testSupervisor(t)
	st := s.store.Settings()
	st.Mode = "global"
	if err := s.store.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertProfile(model.Profile{ID: st.ActiveProfileID, Format: "Clash", RawConfig: testRillPlain}); err != nil {
		t.Fatal(err)
	}
	unsetRillEnv(t, "LUMI_RILL_NODE")
	unsetRillEnv(t, "LUMI_RILL_BIN")
	t.Setenv("LUMI_RILL_MODULE_DIR", t.TempDir())
	s.selfExe = filepath.Join(t.TempDir(), "no-legacy-worker")
	if err := s.StartWorker(); err == nil || !strings.Contains(err.Error(), "Rill") {
		t.Fatal("partial opt-in did not fail closed")
	}
	if _, err := os.Stat(s.store.ActiveConfigPath()); !os.IsNotExist(err) {
		t.Fatal("partial opt-in wrote legacy config")
	}
	st.TunMode = true
	if err := s.store.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	s.needsElevation = func() bool { t.Fatal("unexpected privilege path"); return true }
	if err := s.StartWorker(); err == nil {
		t.Fatal("TUN accepted")
	}
}

func TestRillCommand(t *testing.T) {
	if rillPrivileged() {
		t.Skip("requires unprivileged supervisor")
	}
	s := testSupervisor(t)
	st := model.DefaultSettings()
	st.Mode = "global"
	p := model.Profile{Format: "Clash", RawConfig: testRillWS}
	ts := model.DefaultTailscaleConfig()
	unsetRillEnv(t, "LUMI_RILL_MODULE_DIR")
	t.Setenv("LUMI_RILL_BIN", "relative")
	t.Setenv("LUMI_RILL_NODE", "demo")
	t.Setenv("RILL_HY2_AUTH", "inherited")
	if _, err := s.rillCommand(p, st, ts); err == nil {
		t.Fatal("relative bin accepted")
	}
	t.Setenv("LUMI_RILL_BIN", s.selfExe)
	p.InjectTailscale = true
	if _, err := s.rillCommand(p, st, ts); err == nil {
		t.Fatal("injection accepted")
	}
	p.InjectTailscale = false
	cmd, err := s.rillCommand(p, st, ts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cmd.Args[1:], " ") != "--listen 127.0.0.1:7890 --inbound mixed --lumi-ipc 127.0.0.1:9092 --lumi-api 127.0.0.1:9090 vless --server edge.example:8443 --sni tls.example --ws-host ws.example --ws-path-env" || !slices.Equal(cmd.Env, []string{"RILL_LUMI_NODE=demo", "RILL_VLESS_UUID=" + testRillID, "RILL_WS_PATH=/private?token=test"}) {
		t.Fatal("unexpected VLESS command or environment")
	}
	t.Setenv("LUMI_RILL_MODULE_DIR", t.TempDir())
	cmd, err = s.rillCommand(model.Profile{Format: "sing-box", RawConfig: testRillHY}, st, ts)
	if err != nil || !slices.Contains(cmd.Args, "native-hy2") || !slices.Contains(cmd.Args, "[::1]:443") || !slices.Equal(cmd.Env, []string{"RILL_LUMI_NODE=demo", "RILL_HY2_AUTH=synthetic-auth"}) {
		t.Fatal("unexpected HY2 command or environment")
	}
	s.ipcAddr = "0.0.0.0:9092"
	if _, err := s.rillCommand(p, st, ts); err == nil {
		t.Fatal("nonlocal IPC accepted")
	}
}

func TestRillCrashIsolation(t *testing.T) {
	s := testSupervisor(t)
	t.Setenv("LUMI_RILL_NODE", "demo")
	if err := s.store.SetProxyDirty(true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.store.CrashLogPath(), []byte(testRillID), 0600); err != nil {
		t.Fatal(err)
	}
	// Exhaust the restart budget so the watcher terminates synchronously.
	now := time.Now()
	s.crashTimes = []time.Time{now, now, now, now, now}
	s.cmd = &exec.Cmd{}
	done := make(chan struct{})
	close(done)
	buf := &tailBuffer{}
	buf.Write([]byte(testRillID))
	var waitErr error
	s.watchWorker(s.cmd, buf, done, &waitErr)
	if s.coreState != "error" || strings.Contains(s.lastError, testRillID) || !s.store.IsProxyDirty() {
		t.Fatal("worker crash leaked credentials or changed proxy state")
	}
}

func TestRillLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" || rillPrivileged() {
		t.Skip("uses an unprivileged POSIX test launcher")
	}
	s := testSupervisor(t)
	s.tunService = nil
	st := s.store.Settings()
	st.Mode = "global"
	if err := s.store.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertProfile(model.Profile{ID: st.ActiveProfileID, Format: "Clash", RawConfig: testRillPlain}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetProxyDirty(true); err != nil {
		t.Fatal(err)
	}
	if err := s.store.WriteActiveConfig([]byte("untouched")); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ipcAddr = ln.Addr().String()
	ln.Close()
	bin := filepath.Join(t.TempDir(), "rill")
	// Re-exec only the synthetic child, without relying on PATH or user config.
	script := "#!/bin/sh\nexec '" + strings.ReplaceAll(s.selfExe, "'", "'\\''") + "' -test.run=^TestRillChild$ -- \"$@\"\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	unsetRillEnv(t, "LUMI_RILL_MODULE_DIR")
	t.Setenv("LUMI_RILL_NODE", "demo")
	t.Setenv("LUMI_RILL_BIN", bin)
	if err := s.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer s.StopWorker()
	if s.Status().Engine != "rill" || s.Rules() != nil || s.applySystemProxy(true) == nil || s.applySystemProxy(false) != nil {
		t.Fatal("unexpected Rill state")
	}
	cmd := s.cmd
	if err := s.StopWorker(); err != nil || !cmd.ProcessState.Success() {
		t.Fatal("child did not exit via shutdown IPC")
	}
	if data, err := os.ReadFile(s.store.ActiveConfigPath()); err != nil || string(data) != "untouched" || !s.store.IsProxyDirty() {
		t.Fatal("Rill modified active config or dirty marker")
	}
}

func TestRillChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[2] != "--" || os.Getenv("RILL_VLESS_UUID") != testRillID {
		return
	}
	args := os.Args[3:]
	if len(args) != 12 || args[4] != "--lumi-ipc" || args[11] != "--plain" {
		t.Fatal("invalid loopback CLI")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"ok":true,"pid":%d}`, os.Getpid())
	})
	stop := make(chan struct{}, 1)
	mux.HandleFunc("POST /internal/shutdown", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		stop <- struct{}{}
	})
	srv := &http.Server{Addr: args[5], Handler: mux, ReadHeaderTimeout: time.Second}
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case <-stop:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown timeout")
	}
}
