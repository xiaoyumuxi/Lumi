package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nexa-core/internal/converter"
	"nexa-core/internal/model"
	"nexa-core/internal/storage"
	"nexa-core/internal/sysproxy"
	"nexa-core/internal/worker"
)

type tailBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *tailBuffer) Write(p []byte) (int, error) {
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

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// Supervisor manages the isolated worker process, system proxy safety, and compiled configs.
type Supervisor struct {
	mobile  *mobileWorker
	store   *storage.Store
	ipcAddr string
	selfExe string
	httpCli *http.Client

	elevate        func(string, string, string, string) (int, bool, error)
	stopElevated   func(int)
	needsElevation func() bool
	tunService     func(string) model.TunServiceStatus
	installTun     func(string) (bool, error)
	uninstallTun   func() (bool, error)
	warnings       warningCache
	starting       bool
	mu             sync.Mutex
	cmd            *exec.Cmd
	waitDone       chan struct{}
	elevated       bool
	elevatedStop   chan struct{}
	coreState      string
	workerPID      int
	mixedPort      int // Port compiled for the worker, independent of pending settings.
	activeChecks   int
	startedAt      int64
	restartCount   int
	lastError      string
	crashTimes     []time.Time
	stopping       bool
	rules          []model.RuleInfo
	rillNet        rillNetwork
	rillPatch      sync.Mutex
	proxyGuardStop chan struct{}
	updateExitOnce sync.Once
	updateExitCh   chan struct{}
}

// New creates a Supervisor bound to store and loopback IPC address.
func New(store *storage.Store, ipcAddr string) (*Supervisor, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable path: %w", err)
	}
	return &Supervisor{
		store:          store,
		updateExitCh:   make(chan struct{}),
		elevate:        spawnElevatedWorker,
		stopElevated:   stopElevatedWorker,
		needsElevation: needsElevationForTun,
		tunService:     tunServiceStatus,
		installTun:     installTunService,
		uninstallTun:   uninstallTunService,
		warnings:       warningCache{read: systemWarnings},
		ipcAddr:        ipcAddr,
		selfExe:        exe,
		httpCli:        &http.Client{Timeout: 3 * time.Second},
		coreState:      "stopped",
	}, nil
}

// Bootstrap clears any dirty system proxy from a previous crash and starts the worker.
func (s *Supervisor) Bootstrap() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || s.coreState != "stopped" {
		return nil
	}
	if rillRequested() && !rillPrivileged() && s.mobile == nil && runtime.GOOS == "darwin" {
		if err := s.rillNet.restore(s.store.DataDir()); err != nil {
			s.lastError = err.Error()
			s.coreState = "error"
			return err
		}
	}
	if !rillRequested() && s.store.IsProxyDirty() {
		_ = sysproxy.Clear()
		_ = s.store.SetProxyDirty(false)
	}
	if err := s.startWorkerLocked(); err != nil {
		return err
	}
	if !rillRequested() && s.store.Settings().SystemProxy {
		_ = s.applySystemProxy(true)
	}
	return nil
}

// Shutdown stops the child worker and restores system proxy cleanly.
func (s *Supervisor) Shutdown() {
	_ = s.StopWorker()
}

// StartWorker compiles the active profile and spawns the isolated worker process.
func (s *Supervisor) StartWorker() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starting {
		return fmt.Errorf("worker start in progress")
	}
	if s.coreState == "running" {
		if !s.checkWorkerHealth(s.workerPID) {
			return fmt.Errorf("worker health check failed")
		}
		return nil
	}
	s.stopping = false
	return s.startWorkerLocked()
}

func (s *Supervisor) startWorkerLocked() (err error) {
	s.starting = true
	s.coreState, s.lastError, s.startedAt = "restarting", "", 0
	defer func() {
		s.starting = false
		if s.stopping {
			s.coreState = "stopped"
		} else if err != nil {
			s.coreState, s.lastError = "error", err.Error()
		}
	}()
	if rillRequested() {
		if err := s.rillNet.close(s.store.DataDir()); err != nil {
			return err
		}
	}
	if (s.cmd != nil && s.cmd.Process != nil) || s.elevated || (s.mobile != nil && s.mobile.box != nil) {
		s.stopWorkerLocked()
	}

	profile, ok := s.store.ActiveProfile()
	if !ok {
		return fmt.Errorf("no active profile")
	}
	settings := s.store.Settings()
	tsCfg := s.store.Tailscale()
	var cmd *exec.Cmd
	stderrBuf := &tailBuffer{}
	rill := rillRequested()
	if rill {
		cmd, err = s.rillCommand(profile, settings, tsCfg)
		if err != nil {
			return err
		}
		s.rules, s.mixedPort = nil, settings.MixedPort
	} else {
		if err := worker.CheckTransport(tsCfg, s.mobile != nil); err != nil {
			return err
		}
		if s.mobile != nil && storage.IsStarterProfile(profile) {
			// Android owns the VPN descriptor independently. Keep the local API
			// reachable for imports without forwarding through the Direct-only seed.
			s.coreState, s.workerPID = "stopped", 0
			return nil
		}
		if s.mobile != nil {
			settings.TunMode, settings.TunMtu, settings.SystemProxy, settings.AllowLan = true, 1500, false, false
		}

		compiled, rules, err := converter.Compile(profile, settings, tsCfg, s.store.DataDir())
		if err != nil {
			s.coreState = "error"
			s.lastError = err.Error()
			return err
		}
		if err := s.store.WriteActiveConfig(compiled); err != nil {
			s.coreState = "error"
			s.lastError = err.Error()
			return err
		}
		s.rules = rules
		s.mixedPort = settings.MixedPort
		if s.mixedPort <= 0 {
			s.mixedPort = 7890 // Match converter.buildInboundsSection.
		}
		if s.mobile != nil {
			return s.startMobile(compiled)
		}

		if settings.TunMode && s.needsElevation() {
			return s.startElevatedWorkerLocked()
		}

		cmd = exec.Command(
			s.selfExe,
			"worker",
			"--config", s.store.ActiveConfigPath(),
			"--ipc", s.ipcAddr,
			"--crash-log", s.store.CrashLogPath(),
		)
		cmd.Stdout = stderrBuf
		cmd.Stderr = stderrBuf
	}

	if err := cmd.Start(); err != nil {
		if rill {
			return fmt.Errorf("spawn Rill worker failed")
		}
		s.coreState = "error"
		s.lastError = err.Error()
		return fmt.Errorf("spawn worker: %w", err)
	}

	if rill {
		cmd.Env = nil // Do not retain credentials in Supervisor.
	}
	s.cmd = cmd
	s.workerPID = cmd.Process.Pid
	s.coreState = "restarting"
	s.lastError = ""

	doneCh := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(doneCh)
	}()
	s.waitDone = doneCh

	// Wait briefly until IPC health responds or worker exits early.
	deadline := time.Now().Add(4500 * time.Millisecond)
	started := false
	for time.Now().Before(deadline) {
		select {
		case <-doneCh:
			s.cmd = nil
			s.waitDone = nil
			s.workerPID = 0
			s.coreState = "error"
			if rill {
				return fmt.Errorf("Rill worker exited before health check")
			}
			s.lastError = formatWorkerExit(waitErr, stderrBuf.String(), s.store.ReadCrashTail(), settings.TunMode)
			return fmt.Errorf("%s", s.lastError)
		default:
		}
		s.mu.Unlock()
		healthy := s.checkWorkerHealth(cmd.Process.Pid)
		if !healthy {
			time.Sleep(100 * time.Millisecond)
		}
		s.mu.Lock()
		if s.cmd != cmd {
			return fmt.Errorf("worker stopped during startup")
		}
		if healthy {
			started = true
			break
		}
	}

	if !started {
		_ = cmd.Process.Kill()
		<-doneCh
		s.cmd = nil
		s.waitDone = nil
		s.workerPID = 0
		s.coreState = "error"
		s.lastError = "worker health check timeout: " + stderrBuf.String()
		return fmt.Errorf("%s", s.lastError)
	}

	if rill {
		if err = s.rillNet.start(s.store.DataDir(), settings); err != nil {
			s.stopWorkerLocked()
			return err
		}
	}
	s.coreState = "running"
	s.startedAt = time.Now().UnixMilli()
	s.lastError = ""

	go s.watchWorker(cmd, stderrBuf, doneCh, &waitErr)
	return nil
}

func (s *Supervisor) watchWorker(cmd *exec.Cmd, stderrBuf *tailBuffer, doneCh <-chan struct{}, waitErrPtr *error) {
	<-doneCh
	waitErr := *waitErrPtr

	s.mu.Lock()
	if s.cmd != cmd {
		s.mu.Unlock()
		return
	}
	s.cmd = nil
	s.waitDone = nil
	s.workerPID = 0

	if s.stopping {
		s.coreState = "stopped"
		s.mu.Unlock()
		return
	}

	// Unexpected worker exit: clear macOS system proxy immediately so network is never stranded.
	settings := s.store.Settings()
	errMsg := "Rill worker exited unexpectedly"
	if rillRequested() {
		if e := s.rillNet.close(s.store.DataDir()); e != nil {
			errMsg += ": " + e.Error()
		}
	}
	if !rillRequested() {
		_ = sysproxy.Clear()
		_ = s.store.SetProxyDirty(false)
		errMsg = formatWorkerExit(waitErr, stderrBuf.String(), s.store.ReadCrashTail(), settings.TunMode)
	}
	s.lastError = errMsg

	// Do not crash-loop on TUN permission errors.
	if settings.TunMode && (s.needsElevation() || strings.Contains(errMsg, "TUN")) {
		s.coreState = "error"
		s.mu.Unlock()
		return
	}

	now := time.Now()
	cutoff := now.Add(-60 * time.Second)
	var recent []time.Time
	for _, t := range s.crashTimes {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	s.crashTimes = recent

	if len(recent) > 5 {
		s.coreState = "error"
		s.lastError = "worker crashed too frequently: " + errMsg
		s.mu.Unlock()
		return
	}

	s.restartCount++
	s.coreState = "restarting"
	attempt := len(recent) - 1
	s.mu.Unlock()

	backoff := time.Duration(400<<attempt) * time.Millisecond
	if backoff > 5*time.Second {
		backoff = 5 * time.Second
	}
	time.Sleep(backoff)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		s.coreState = "stopped"
		return
	}
	if s.starting || s.coreState != "restarting" {
		return
	}
	if err := s.startWorkerLocked(); err == nil && !rillRequested() && s.store.Settings().SystemProxy {
		_ = s.applySystemProxy(true)
	}
}

// StopWorker stops the child worker and clears macOS system proxy.
func (s *Supervisor) StopWorker() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopping = true
	s.stopProxyGuardLocked()
	var netErr error
	if rillRequested() {
		netErr = s.rillNet.close(s.store.DataDir())
	}
	s.stopWorkerLocked()
	s.coreState = "stopped"
	if rillRequested() {
		return netErr
	}
	_ = sysproxy.Clear()
	_ = s.store.SetProxyDirty(false)
	return nil
}

func (s *Supervisor) startElevatedWorkerLocked() error {
	s.coreState = "restarting"
	s.lastError = ""
	cfgPath := s.store.ActiveConfigPath()
	crashPath := s.store.CrashLogPath()
	selfExe := s.selfExe
	ipcAddr := s.ipcAddr

	// Release lock while macOS displays the native Touch ID / administrator password dialog.
	s.mu.Unlock()
	pid, _, err := s.elevate(selfExe, cfgPath, ipcAddr, crashPath)
	if err == nil {
		deadline := time.Now().Add(6 * time.Second)
		for !s.checkWorkerHealth(pid) {
			if time.Now().After(deadline) {
				err = fmt.Errorf("TUN 内核启动失败：未收到匹配 PID %d 的健康响应，请检查端口占用", pid)
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	s.mu.Lock()
	if err != nil {
		return err
	}
	if s.stopping {
		s.requestWorkerShutdown(pid)
		return fmt.Errorf("worker stopped during elevation")
	}

	stopCh := make(chan struct{})
	s.elevated = true
	s.elevatedStop = stopCh
	s.workerPID = pid
	s.coreState = "running"
	s.startedAt = time.Now().UnixMilli()
	s.lastError = ""

	go s.watchElevatedWorker(pid, stopCh)
	return nil
}

func (s *Supervisor) watchElevatedWorker(pid int, stopCh <-chan struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	missed := 0
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if s.checkWorkerHealth(pid) {
				missed = 0
				continue
			}
			missed++
			if missed < 2 {
				continue
			}
			s.mu.Lock()
			if !s.elevated || s.workerPID != pid {
				s.mu.Unlock()
				return
			}
			s.elevated = false
			s.elevatedStop = nil
			s.workerPID = 0
			if s.stopping {
				s.coreState = "stopped"
			} else {
				s.coreState = "error"
				s.lastError = "TUN 内核进程意外退出，请重新启动"
				_ = sysproxy.Clear()
				_ = s.store.SetProxyDirty(false)
			}
			s.mu.Unlock()
			return
		}
	}
}

func (s *Supervisor) requestWorkerShutdown(pid int) {
	if !s.checkWorkerHealth(pid) {
		return
	}
	cli := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := cli.Post("http://"+s.ipcAddr+"/internal/shutdown", "application/json", nil)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (s *Supervisor) stopWorkerLocked() {
	if s.mobile != nil {
		s.mobile.close()
		s.workerPID = 0
		return
	}
	if s.cmd == nil || s.cmd.Process == nil {
		if s.elevated {
			pid := s.workerPID
			stopCh := s.elevatedStop
			s.elevated = false
			s.elevatedStop = nil
			s.workerPID = 0
			if stopCh != nil {
				close(stopCh)
			}
			s.requestWorkerShutdown(pid)
			if s.stopElevated != nil {
				s.stopElevated(pid)
			}
			deadline := time.Now().Add(2500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if !s.checkWorkerHealth(pid) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			return
		}
		s.workerPID = 0
		s.waitDone = nil
		return
	}
	proc := s.cmd.Process
	done := s.waitDone
	s.cmd = nil
	s.waitDone = nil
	s.elevated = false
	s.workerPID = 0

	if rillRequested() {
		s.requestWorkerShutdown(proc.Pid)
	} else {
		_ = proc.Signal(syscall.SIGTERM)
	}
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(2500 * time.Millisecond):
		_ = proc.Kill()
		<-done
	}
}

// RestartWorker recompiles and restarts the worker cleanly.
func (s *Supervisor) RestartWorker() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starting {
		return fmt.Errorf("worker start in progress")
	}
	s.stopping = false
	if err := s.startWorkerLocked(); err != nil {
		return err
	}
	if !rillRequested() && s.store.Settings().SystemProxy {
		_ = s.applySystemProxy(true)
	}
	return nil
}

func (s *Supervisor) stopProxyGuardLocked() {
	if s.proxyGuardStop != nil {
		close(s.proxyGuardStop)
		s.proxyGuardStop = nil
	}
}

func (s *Supervisor) startProxyGuardLocked() {
	s.stopProxyGuardLocked()
	if s.mobile != nil {
		return
	}
	st := s.store.Settings()
	if !st.SystemProxy || !st.SystemProxyGuard {
		return
	}
	stopCh := make(chan struct{})
	s.proxyGuardStop = stopCh
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				cur := s.store.Settings()
				if !cur.SystemProxy || !cur.SystemProxyGuard || s.Status().CoreState != "running" {
					continue
				}
				port := cur.MixedPort
				if port <= 0 {
					port = 7890
				}
				mode := cur.SystemProxyMode
				if mode != "pac" {
					mode = "manual"
				}
				pacURL := "http://127.0.0.1:9091/pac"
				if !sysproxy.Matches("127.0.0.1", port, mode, pacURL) {
					_ = s.applySystemProxy(true)
				}
			}
		}
	}()
}

func (s *Supervisor) applySystemProxy(enable bool) error {
	if rillRequested() {
		if enable {
			return fmt.Errorf("Rill network changes require a healthy worker restart")
		}
		return nil
	}
	if !enable {
		s.mu.Lock()
		s.stopProxyGuardLocked()
		s.mu.Unlock()
		if err := sysproxy.Clear(); err != nil {
			return err
		}
		return s.store.SetProxyDirty(false)
	}
	st := s.store.Settings()
	port := st.MixedPort
	if port <= 0 {
		port = 7890
	}
	if err := s.store.SetProxyDirty(true); err != nil {
		return err
	}
	var err error
	if st.SystemProxyMode == "pac" {
		err = sysproxy.EnablePAC("http://127.0.0.1:9091/pac")
	} else {
		bypass := sysproxy.ParseBypass(st.SystemProxyBypass)
		err = sysproxy.EnableWithBypass("127.0.0.1", port, bypass)
	}
	if err == nil {
		s.mu.Lock()
		s.startProxyGuardLocked()
		s.mu.Unlock()
	}
	return err
}

func (s *Supervisor) checkWorkerHealth(pid int) bool {
	return s.fetchWorkerHealth(pid) != nil
}

type workerHealth struct {
	OK          bool   `json:"ok"`
	Version     string `json:"version"`
	PID         int    `json:"pid"`
	UptimeMs    int64  `json:"uptimeMs"`
	MemoryBytes uint64 `json:"memoryBytes"`
	Goroutines  int    `json:"goroutines"`
}

func (s *Supervisor) fetchWorkerHealth(pid int) *workerHealth {
	return fetchHealth(context.Background(), s.httpCli, s.ipcAddr, pid)
}

func fetchHealth(ctx context.Context, client *http.Client, addr string, pid int) *workerHealth {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/internal/health", nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var h workerHealth
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&h); err != nil || !h.OK || pid <= 0 || h.PID != pid {
		return nil
	}
	return &h
}

func (s *Supervisor) fetchWorkerTailscale() model.TailscaleStatus {
	tsCfg := s.store.Tailscale()
	tsCfg.AuthKey = ""
	policy, customDERP := worker.TransportCapabilities(s.mobile != nil)
	fallback := model.TailscaleStatus{
		ExitRelaySupported:  policy,
		TransportSupported:  policy,
		CustomDERPSupported: customDERP,
		Enabled:             tsCfg.Enabled,
		BackendState:        "Stopped",
		Peers:               []model.TailscalePeerInfo{},
		Config:              tsCfg,
	}
	s.mu.Lock()
	running, addr := s.coreState == "running", s.ipcAddr
	s.mu.Unlock()
	if !running {
		return fallback
	}
	resp, err := s.httpCli.Get("http://" + addr + "/internal/tailscale/status")
	if err != nil {
		return fallback
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fallback
	}
	var st model.TailscaleStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return fallback
	}
	st.Config = tsCfg
	st.ExitRelaySupported = policy
	st.TransportSupported, st.CustomDERPSupported = policy, customDERP
	if st.Peers == nil {
		st.Peers = []model.TailscalePeerInfo{}
	}
	return st
}

// Status builds the full daemon status snapshot.
func (s *Supervisor) Status() model.DaemonStatus {
	s.mu.Lock()
	state := s.coreState
	pid := s.workerPID
	startedAt := s.startedAt
	restarts := s.restartCount
	lastErr := s.lastError
	s.mu.Unlock()

	settings := s.store.Settings()
	engine, version := settings.Engine, "1.14.9"
	if rillRequested() {
		engine, version = "rill", "dev"
		settings.Engine = engine
	}
	var mem uint64
	var goroutines int
	tsState := "Stopped"

	if state == "running" {
		if h := s.fetchWorkerHealth(pid); h != nil {
			if h.Version != "" {
				version = h.Version
			}
			mem = h.MemoryBytes
			goroutines = h.Goroutines
			if !rillRequested() {
				ts := s.fetchWorkerTailscale()
				if ts.BackendState != "" {
					tsState = ts.BackendState
				}
			}
		} else {
			state, lastErr = "error", fmt.Sprintf("worker health unavailable or PID mismatch (expected %d)", pid)
		}
	}

	var tunSvc *model.TunServiceStatus
	if s.mobile == nil {
		svc := s.TunServiceStatus()
		if svc.Supported {
			tunSvc = &svc
		}
	}

	return model.DaemonStatus{
		Warnings:        s.warnings.get(settings, s.ipcAddr, state),
		CoreState:       state,
		Engine:          engine,
		Version:         version,
		WorkerPID:       pid,
		StartedAt:       startedAt,
		RestartCount:    restarts,
		LastError:       lastErr,
		MemoryBytes:     mem,
		Goroutines:      goroutines,
		ActiveProfileID: settings.ActiveProfileID,
		Settings:        settings,
		TailscaleState:  tsState,
		TunService:      tunSvc,
	}
}

// TunServiceStatus reports whether the persistent privileged TUN helper is installed and ready.
func (s *Supervisor) TunServiceStatus() model.TunServiceStatus {
	if s.mobile != nil || s.tunService == nil {
		return model.TunServiceStatus{}
	}
	return s.tunService(s.selfExe)
}

// InstallTunService installs or updates the persistent privileged TUN helper (one-time admin prompt).
func (s *Supervisor) InstallTunService() error {
	if s.mobile != nil || s.installTun == nil {
		return fmt.Errorf("当前平台不支持安装 TUN 后台服务")
	}
	_, err := s.installTun(s.selfExe)
	return err
}

// UninstallTunService stops TUN if active and removes the persistent privileged TUN helper.
func (s *Supervisor) UninstallTunService() error {
	if s.mobile != nil || s.uninstallTun == nil {
		return fmt.Errorf("当前平台不支持卸载 TUN 后台服务")
	}
	settings := s.store.Settings()
	wasTun := settings.TunMode
	wasRunning := s.Status().CoreState == "running"
	if wasTun {
		settings.TunMode = false
		if err := s.store.SaveSettings(settings); err != nil {
			return err
		}
		_ = s.StopWorker()
	}
	if _, err := s.uninstallTun(); err != nil {
		if wasTun {
			settings.TunMode = true
			_ = s.store.SaveSettings(settings)
		}
		return err
	}
	if wasTun && wasRunning {
		_ = s.StartWorker()
	}
	return nil
}

// Rules returns compiled rules for the active profile.
func (s *Supervisor) Rules() []model.RuleInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rillRequested() {
		return nil
	}
	if len(s.rules) > 0 {
		out := make([]model.RuleInfo, len(s.rules))
		copy(out, s.rules)
		return out
	}
	if p, ok := s.store.ActiveProfile(); ok {
		_, rules, err := converter.Compile(p, s.store.Settings(), s.store.Tailscale(), s.store.DataDir())
		if err == nil {
			s.rules = rules
			return rules
		}
	}
	return nil
}

// FetchSubscription downloads a remote Clash / sing-box subscription and parses usage headers.
func FetchSubscription(ctx context.Context, subURL string, userAgent string) (raw string, format string, nodes int, used int64, total int64, expire int64, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return "", "", 0, 0, 0, 0, err
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = "clash-verge/v2.0.3"
	}
	req.Header.Set("User-Agent", userAgent)

	cli := &http.Client{Timeout: 15 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return "", "", 0, 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", 0, 0, 0, 0, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return "", "", 0, 0, 0, 0, err
	}
	raw = string(bodyBytes)

	if info := resp.Header.Get("Subscription-Userinfo"); info != "" {
		var up, down int64
		for _, part := range strings.Split(info, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			val, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "upload":
				up = val
			case "download":
				down = val
			case "total":
				total = val
			case "expire":
				if val > 0 {
					expire = val * 1000
				}
			}
		}
		used = up + down
	}

	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		format = "sing-box"
		var parsed map[string]any
		if json.Unmarshal(bodyBytes, &parsed) == nil {
			if obs, ok := parsed["outbounds"].([]any); ok {
				nodes = len(obs)
			}
		}
		if nodes == 0 {
			nodes = 1
		}
		return raw, format, nodes, used, total, expire, nil
	}

	format = "Clash"
	_, _, _, n, convErr := converter.ConvertClashToComponents(raw, "")
	if convErr == nil {
		nodes = n
	} else {
		nodes = 1
	}
	return raw, format, nodes, used, total, expire, nil
}

func formatWorkerExit(waitErr error, stderrTail string, crashTail string, tunMode bool) string {
	combined := strings.TrimSpace(stderrTail)
	if crashTail != "" {
		if combined != "" {
			combined += "\n"
		}
		combined += crashTail
	}
	if tunMode && (strings.Contains(strings.ToLower(combined), "operation not permitted") || strings.Contains(strings.ToLower(combined), "permission denied")) {
		return "TUN 模式需要管理员权限或 Network Extension，请在普通用户模式下关闭 TUN 或以 sudo 运行"
	}
	if combined != "" {
		lines := strings.Split(combined, "\n")
		if len(lines) > 6 {
			lines = lines[len(lines)-6:]
		}
		return strings.Join(lines, " | ")
	}
	if waitErr != nil {
		return waitErr.Error()
	}
	return "worker exited unexpectedly"
}
