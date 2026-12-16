// Package lumicore is the gomobile entry point for the Android app.
//
// Serve runs the control API for the whole app process, so the UI can manage
// profiles, nodes and settings before the VPN is connected. Start and Stop
// only attach and detach the VpnService descriptor.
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
	"nexa-core/internal/worker"
)

// UpdateNetworks receives the default-first Android network snapshot.
func UpdateNetworks(snapshot string) error { return worker.UpdateNetworks(snapshot) }

var service struct {
	sync.Mutex
	dataDir string
	server  *http.Server
	core    *supervisor.Supervisor
}

// Serve starts the control API on 127.0.0.1:9091 if it is not running yet.
// installedAPK (ApplicationInfo.sourceDir) enables incremental in-app updates;
// the verified next APK is staged at <dataDir>/update/Lumi.apk.
func Serve(dataDir, installedAPK string) error {
	service.Lock()
	defer service.Unlock()
	if err := serveLocked(dataDir); err != nil {
		return err
	}
	if filepath.IsAbs(installedAPK) {
		service.core.SetAndroidPackage(installedAPK, filepath.Join(dataDir, "update", "Lumi.apk"))
	}
	return nil
}

func serveLocked(dataDir string) error {
	if service.core != nil {
		if dataDir != service.dataDir {
			return errors.New("lumicore already serving another data directory")
		}
		return nil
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
	core := supervisor.NewEmbedded(store, nil)
	server := &http.Server{Handler: core.Handler(), ReadHeaderTimeout: 10 * time.Second}
	service.dataDir, service.server, service.core = dataDir, server, core
	go server.Serve(listener)
	return nil
}

// VPNListener receives the end of a single VPN session, including reload failure.
type VPNListener interface {
	Ended()
}

// Start takes ownership of a detached VpnService descriptor, even on failure.
// Each call must pass a fresh descriptor, not a borrowed ParcelFileDescriptor.fd.
func Start(dataDir string, tunFD int64, listener VPNListener) error {
	service.Lock()
	defer service.Unlock()
	if tunFD < 3 || tunFD > 1<<31-1 {
		return errors.New("invalid TUN descriptor")
	}
	device := os.NewFile(uintptr(tunFD), "vpn")
	if device == nil {
		return errors.New("invalid TUN descriptor")
	}
	if err := serveLocked(dataDir); err != nil {
		_ = device.Close()
		return err
	}
	return service.core.StartVPN(device, func() {
		if listener != nil {
			listener.Ended()
		}
	})
}

// ReportVPNError forwards service setup failures to the process-wide status API.
func ReportVPNError(message string) {
	service.Lock()
	defer service.Unlock()
	if service.core != nil {
		service.core.ReportVPNError(message)
	}
}

// Stop stops the in-process router and closes the VPN descriptor. The control
// API keeps running so the UI stays usable while disconnected.
func Stop() {
	service.Lock()
	defer service.Unlock()
	if service.core != nil {
		service.core.AttachDevice(nil)
	}
}
