package supervisor

import (
	"errors"
	"net"
	"net/http"
	"os"
	"time"

	"nexa-core/internal/storage"
	"nexa-core/internal/worker"
)

// ErrVPNRequired is returned when the embedded router is asked to start
// before Android's VpnService has handed over a TUN descriptor.
var ErrVPNRequired = errors.New("VPN 未连接，请先在 Lumi 中连接 VPN")

type mobileWorker struct {
	device  *os.File
	release func()
	box     *worker.Embedded
	server  *http.Server
	newBox  func([]byte, string, *os.File) (*worker.Embedded, error)
	// Android self-update: the installed APK and where the next one is staged.
	installedAPK, stagedAPK string
}

// NewEmbedded creates the in-process supervisor used on Android. The control
// API can run before a VPN descriptor exists; AttachDevice supplies it later.
func NewEmbedded(store *storage.Store, device *os.File) *Supervisor {
	return &Supervisor{store: store, mobile: &mobileWorker{device: device, newBox: worker.NewEmbedded}, coreState: "stopped",
		httpCli: &http.Client{Timeout: 3 * time.Second}, warnings: warningCache{read: systemWarnings}}
}

// StartVPN takes ownership of device. Publish it and start the router under
// one lock so a concurrent settings reload cannot adopt a half-started VPN.
// ended must only enqueue work, never call back into the supervisor.
func (s *Supervisor) StartVPN(device *os.File, ended func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mobile == nil || s.mobile.device != nil {
		_ = device.Close()
		return errors.New("VPN already attached or unavailable")
	}
	s.mobile.device = device
	s.mobile.release = func() {
		_ = device.Close()
		if ended != nil {
			ended()
		}
	}
	s.stopping = false
	return s.startWorkerLocked()
}

func (m *mobileWorker) detach() {
	m.device = nil
	if release := m.release; release != nil {
		m.release = nil
		release()
	}
}

// AttachDevice swaps the VpnService descriptor used by future worker starts.
// The caller keeps ownership of the file. Detaching (nil) stops the router,
// because packets can no longer reach it.
func (s *Supervisor) AttachDevice(device *os.File) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mobile == nil || s.mobile.device == device {
		return
	}
	if s.mobile.box != nil {
		s.stopping = true
		s.stopWorkerLocked()
		s.coreState = "stopped"
	}
	s.mobile.detach()
	s.mobile.device = device
}

// SetAndroidPackage enables in-app updates on Android.
func (s *Supervisor) SetAndroidPackage(installedAPK, stagedAPK string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mobile != nil {
		s.mobile.installedAPK, s.mobile.stagedAPK = installedAPK, stagedAPK
	}
}

// mobileWaitingForVPN reports whether an embedded worker cannot start yet.
func (s *Supervisor) mobileWaitingForVPN() bool {
	return s.mobile != nil && s.mobile.device == nil
}

func (s *Supervisor) startMobile(raw []byte) error {
	if s.mobile.device == nil {
		return ErrVPNRequired
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	box, err := s.mobile.newBox(raw, s.store.DataDir(), s.mobile.device)
	if err != nil {
		ln.Close()
		return err
	}
	handler, err := box.Start()
	if err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	s.mobile.box, s.mobile.server = box, srv
	s.ipcAddr = ln.Addr().String()
	go srv.Serve(ln)
	s.workerPID, s.startedAt, s.coreState = os.Getpid(), time.Now().UnixMilli(), "running"
	return nil
}

func (m *mobileWorker) close() {
	if m.server != nil {
		m.server.Close()
		m.server = nil
	}
	if m.box != nil {
		m.box.Close()
		m.box = nil
	}
}
