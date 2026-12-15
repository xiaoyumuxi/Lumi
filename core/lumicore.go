// Package lumicore is the gomobile entry point for the Android VPN service.
package lumicore

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"nexa-core/internal/storage"
	"nexa-core/internal/supervisor"
)

var service struct {
	sync.Mutex
	server *http.Server
	core   *supervisor.Supervisor
	device *os.File
}

// Start takes ownership of a detached VpnService descriptor, even on failure.
// Each call must pass a fresh descriptor, not a borrowed ParcelFileDescriptor.fd.
func Start(dataDir string, tunFD int64) error {
	service.Lock()
	defer service.Unlock()
	if tunFD < 3 || tunFD > 1<<31-1 {
		return errors.New("invalid TUN descriptor")
	}
	device := os.NewFile(uintptr(tunFD), "vpn")
	if device == nil {
		return errors.New("invalid TUN descriptor")
	}
	defer func() {
		if service.device != device {
			_ = device.Close()
		}
	}()
	if service.core != nil {
		return errors.New("lumicore already running")
	}
	if !filepath.IsAbs(dataDir) {
		return errors.New("expected an absolute app data directory")
	}
	store, err := storage.New(dataDir)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:9091")
	if err != nil {
		return err
	}
	core := supervisor.NewEmbedded(store, device)
	if err := core.StartWorker(); err != nil {
		_ = listener.Close()
		core.Shutdown()
		return err
	}
	server := &http.Server{Handler: core.Handler(), ReadHeaderTimeout: 10 * time.Second}
	service.server, service.core, service.device = server, core, device
	go server.Serve(listener)
	return nil
}

// Stop closes the control API, the in-process router and the VPN descriptor.
func Stop() {
	service.Lock()
	defer service.Unlock()
	if service.core == nil {
		return
	}
	_ = service.server.Close()
	service.core.Shutdown()
	_ = service.device.Close()
	service.server, service.core, service.device = nil, nil, nil
}
