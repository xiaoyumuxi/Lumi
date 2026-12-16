//go:build darwin && !ios

package tunhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type peerContextKey struct{}

type peerInfo struct {
	uid int
	pid int
}

type tailBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *tailBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const max = 8192
	if b.buf.Len()+len(p) > max {
		keep := b.buf.Bytes()
		if len(keep) > max/2 {
			keep = keep[len(keep)-max/2:]
		}
		var next bytes.Buffer
		next.Write(keep)
		b.buf = next
	}
	return b.buf.Write(p)
}

func (b *tailBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// Run executes the privileged macOS LaunchDaemon TUN helper.
func Run(args []string) error {
	fs := flag.NewFlagSet("helper", flag.ContinueOnError)
	dir := fs.String("dir", DefaultDir, "root-owned helper runtime directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("helper must run as root")
	}
	selfExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve helper executable: %w", err)
	}
	if real, err := filepath.EvalSymlinks(selfExe); err == nil {
		selfExe = real
	}
	meta, err := loadMeta(filepath.Join(*dir, "helper.json"))
	if err != nil {
		return fmt.Errorf("load helper metadata: %w", err)
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	return serve(*dir, selfExe, meta, true, nil, sigCh)
}

func loadMeta(path string) (helperMeta, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return helperMeta{}, err
	}
	var m helperMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return helperMeta{}, err
	}
	if m.UID < 0 || m.Home == "" {
		return helperMeta{}, errors.New("invalid helper metadata")
	}
	return m, nil
}

type helperServer struct {
	dir       string
	selfExe   string
	selfSHA   string
	meta      helperMeta
	spawnFunc func(cfgPath, ipcAddr string) *exec.Cmd

	mu        sync.Mutex
	cmd       *exec.Cmd
	workerPID int
	waitDone  chan struct{}
	watchStop chan struct{}
}

func serve(
	dir, selfExe string,
	meta helperMeta,
	requireRoot bool,
	spawnFunc func(cfgPath, ipcAddr string) *exec.Cmd,
	sigCh <-chan os.Signal,
) error {
	if requireRoot {
		info, err := os.Stat(dir)
		if err != nil {
			return fmt.Errorf("stat helper dir: %w", err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return errors.New("helper directory must be root-owned and not group/world writable")
		}
	}
	selfSHA, err := FileSHA256(selfExe)
	if err != nil {
		return fmt.Errorf("hash helper binary: %w", err)
	}

	sockPath := filepath.Join(dir, "helper.sock")
	_ = os.Remove(sockPath)
	rawLn, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	defer func() {
		_ = rawLn.Close()
		_ = os.Remove(sockPath)
	}()

	if requireRoot {
		if err := os.Chown(sockPath, meta.UID, 0); err != nil {
			return fmt.Errorf("chown helper socket: %w", err)
		}
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		return fmt.Errorf("chmod helper socket: %w", err)
	}

	h := &helperServer{
		dir:       dir,
		selfExe:   selfExe,
		selfSHA:   selfSHA,
		meta:      meta,
		spawnFunc: spawnFunc,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/info", h.handleInfo)
	mux.HandleFunc("/v1/worker/start", h.handleStart)
	mux.HandleFunc("/v1/worker/stop", h.handleStop)

	ln := &peerAuthListener{
		Listener:   rawLn,
		allowedUID: meta.UID,
	}
	srv := &http.Server{
		Handler: mux,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(*peerAuthConn); ok {
				return context.WithValue(ctx, peerContextKey{}, pc.peer)
			}
			return ctx
		},
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("lumi tun helper listening on %s (allowed uid=%d)", sockPath, meta.UID)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		h.stopWorker(0)
		return err
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		h.stopWorker(0)
		return nil
	}
}

type peerAuthListener struct {
	net.Listener
	allowedUID int
}

type peerAuthConn struct {
	net.Conn
	peer peerInfo
}

func (l *peerAuthListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, err := inspectPeer(c)
		if err != nil || (peer.uid != l.allowedUID && peer.uid != 0) {
			_ = c.Close()
			continue
		}
		return &peerAuthConn{Conn: c, peer: peer}, nil
	}
}

func inspectPeer(c net.Conn) (peerInfo, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return peerInfo{}, errors.New("not a unix socket")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return peerInfo{}, err
	}
	var (
		cred    *unix.Xucred
		pid     int
		credErr error
		pidErr  error
	)
	if err := rc.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return peerInfo{}, err
	}
	if credErr != nil || cred == nil {
		return peerInfo{}, fmt.Errorf("peer cred: %w", credErr)
	}
	if pidErr != nil {
		pid = 0
	}
	return peerInfo{uid: int(cred.Uid), pid: pid}, nil
}

func (h *helperServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHelperJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	h.mu.Lock()
	wpid := h.workerPID
	h.mu.Unlock()
	writeHelperJSON(w, http.StatusOK, InfoResponse{
		OK:        true,
		SHA256:    h.selfSHA,
		PID:       os.Getpid(),
		WorkerPID: wpid,
	})
}

func (h *helperServer) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHelperJSON(w, http.StatusMethodNotAllowed, StartResponse{Error: "method not allowed"})
		return
	}
	var req StartRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxConfigBytes+64<<10)).Decode(&req); err != nil {
		writeHelperJSON(w, http.StatusBadRequest, StartResponse{Error: err.Error()})
		return
	}
	if err := ValidateIPCAddr(req.IPCAddr); err != nil {
		writeHelperJSON(w, http.StatusBadRequest, StartResponse{Error: err.Error()})
		return
	}
	if err := ValidateConfigPaths([]byte(req.Config), h.meta.Home); err != nil {
		writeHelperJSON(w, http.StatusBadRequest, StartResponse{Error: err.Error()})
		return
	}
	req.Tailscale.AuthKey = ""
	if err := req.Tailscale.ValidateTransport(); err != nil {
		writeHelperJSON(w, http.StatusBadRequest, StartResponse{Error: err.Error()})
		return
	}

	callerPID := 0
	if peer, ok := r.Context().Value(peerContextKey{}).(peerInfo); ok {
		callerPID = peer.pid
	}

	pid, err := h.startWorker([]byte(req.Config), req.Tailscale, req.IPCAddr, callerPID)
	if err != nil {
		writeHelperJSON(w, http.StatusInternalServerError, StartResponse{Error: err.Error()})
		return
	}
	writeHelperJSON(w, http.StatusOK, StartResponse{OK: true, PID: pid})
}

func (h *helperServer) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHelperJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req StopRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	h.stopWorker(req.PID)
	writeHelperJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *helperServer) startWorker(configBytes []byte, tsCfg any, ipcAddr string, callerPID int) (int, error) {
	h.mu.Lock()
	h.stopWorkerLocked(0)

	cfgPath := filepath.Join(h.dir, "active-config.json")
	if err := atomicWriteFile(cfgPath, configBytes, 0o600); err != nil {
		h.mu.Unlock()
		return 0, fmt.Errorf("stage active config: %w", err)
	}
	tsRaw, err := json.MarshalIndent(tsCfg, "", "  ")
	if err != nil {
		h.mu.Unlock()
		return 0, fmt.Errorf("marshal tailscale config: %w", err)
	}
	tsPath := filepath.Join(h.dir, "tailscale.json")
	if err := atomicWriteFile(tsPath, append(tsRaw, '\n'), 0o600); err != nil {
		h.mu.Unlock()
		return 0, fmt.Errorf("stage tailscale config: %w", err)
	}

	var cmd *exec.Cmd
	if h.spawnFunc != nil {
		cmd = h.spawnFunc(cfgPath, ipcAddr)
	} else {
		cmd = exec.Command(h.selfExe, "worker", "--config", cfgPath, "--ipc", ipcAddr)
		cmd.Dir = h.dir
	}
	stderr := &tailBuf{}
	cmd.Stdout = stderr
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		h.mu.Unlock()
		return 0, fmt.Errorf("spawn TUN worker: %w", err)
	}

	pid := cmd.Process.Pid
	doneCh := make(chan struct{})
	watchStop := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		// Publish completion only after the unprivileged worker can reuse tsnet state.
		if err := restoreTailscaleOwnership(h.meta); err != nil {
			log.Printf("restore TUN state ownership: %v", err)
		}
		close(doneCh)
		h.mu.Lock()
		if h.cmd == cmd {
			h.cmd = nil
			h.workerPID = 0
			h.waitDone = nil
			if h.watchStop != nil {
				close(h.watchStop)
				h.watchStop = nil
			}
		}
		h.mu.Unlock()
	}()

	h.cmd = cmd
	h.workerPID = pid
	h.waitDone = doneCh
	h.watchStop = watchStop
	h.mu.Unlock()

	// Brief check for immediate startup failures so the caller gets stderr details.
	select {
	case <-doneCh:
		detail := stderr.String()
		if detail != "" {
			return 0, fmt.Errorf("TUN 内核启动失败: %s", detail)
		}
		if waitErr != nil {
			return 0, fmt.Errorf("TUN 内核启动失败: %w", waitErr)
		}
		return 0, errors.New("TUN 内核启动后立即退出")
	case <-time.After(150 * time.Millisecond):
	}

	if callerPID > 1 && callerPID != os.Getpid() {
		go h.watchCaller(callerPID, pid, doneCh, watchStop)
	}
	return pid, nil
}

func (h *helperServer) watchCaller(callerPID, workerPID int, doneCh, stopCh <-chan struct{}) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-doneCh:
			return
		case <-stopCh:
			return
		case <-ticker.C:
			if !processAlive(callerPID) {
				log.Printf("lumi daemon pid %d exited; stopping TUN worker pid %d", callerPID, workerPID)
				h.stopWorker(workerPID)
				return
			}
		}
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || !errors.Is(err, syscall.ESRCH)
}

func (h *helperServer) stopWorker(expectedPID int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopWorkerLocked(expectedPID)
}

func (h *helperServer) stopWorkerLocked(expectedPID int) {
	if h.cmd == nil || h.cmd.Process == nil {
		return
	}
	if expectedPID > 0 && h.workerPID != expectedPID {
		return
	}
	proc := h.cmd.Process
	done := h.waitDone
	watchStop := h.watchStop
	h.cmd = nil
	h.workerPID = 0
	h.waitDone = nil
	h.watchStop = nil
	if watchStop != nil {
		close(watchStop)
	}

	_ = proc.Signal(syscall.SIGTERM)
	if done == nil {
		return
	}
	// Serialize replacement and status with the exit handoff. The waiter
	// closes done before acquiring h.mu.
	select {
	case <-done:
	case <-time.After(2500 * time.Millisecond):
		_ = proc.Kill()
		<-done
	}
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeHelperJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
