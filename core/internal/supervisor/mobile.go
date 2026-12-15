package supervisor

import (
	"net"
	"net/http"
	"os"
	"time"

	"nexa-core/internal/storage"
	"nexa-core/internal/worker"
)

type mobileWorker struct {
	device *os.File
	box    *worker.Embedded
	server *http.Server
}

func NewEmbedded(store *storage.Store, device *os.File) *Supervisor {
	return &Supervisor{store: store, mobile: &mobileWorker{device: device}, coreState: "stopped",
		httpCli: &http.Client{Timeout: 3 * time.Second}, warnings: warningCache{read: systemWarnings}}
}

func (s *Supervisor) startMobile(raw []byte) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	box, err := worker.NewEmbedded(raw, s.store.DataDir(), s.mobile.device)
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
