package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	api = "127.0.0.1:9091"
	ipc = "127.0.0.1:9092"
)

var errAlreadyFocused = errors.New("existing Lumi window focused")

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error // read only after done closes
}

func start(cmd *exec.Cmd) (*child, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &child{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *child) stop(daemon bool) {
	select {
	case <-p.done:
		return
	default:
	}
	terminate(p.cmd.Process, daemon)
	select {
	case <-p.done:
	case <-time.After(15 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

func ready(ctx context.Context) bool {
	// Never route a readiness probe through a configured system proxy.
	client := http.Client{
		Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+api+"/api/v1/status", nil)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var status struct{ CoreState string }
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&status) != nil {
		return false
	}
	// The UI must also be available to correct a broken worker configuration.
	switch status.CoreState {
	case "running", "restarting", "stopped", "error":
		return true
	}
	return false
}

func run(ctx context.Context) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	data := filepath.Join(base, "Lumi")
	if err := os.MkdirAll(data, 0700); err != nil {
		return err
	}
	unlock, err := acquire(data)
	if err != nil {
		if errors.Is(err, errAlreadyFocused) {
			return nil
		}
		return fmt.Errorf("cannot start a second Lumi instance: %w", err)
	}
	defer unlock()
	// Do not adopt or send shutdown requests to a pre-existing service.
	for _, addr := range []string{api, ipc} {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return err
		}
		ln.Close()
	}

	bin := filepath.Dir(exe)
	core := exec.Command(filepath.Join(bin, coreName), "daemon", "--listen", api, "--ipc", ipc, "--data-dir", data)
	core.Dir = data
	configure(core)
	daemon, err := start(core)
	if err != nil {
		return err
	}
	defer cleanupTree(core.Process.Pid)
	defer daemon.stop(true)
	startup, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for !ready(startup) {
		select {
		case <-daemon.done:
			return fmt.Errorf("nexa-core exited during startup: %v", daemon.err)
		case <-startup.Done():
			return startup.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	select {
	case <-daemon.done:
		return errors.New("nexa-core exited before UI launch")
	case <-ctx.Done():
		return nil
	default:
	}
	cmd := exec.Command(filepath.Join(bin, uiName))
	cmd.Dir = filepath.Dir(cmd.Path)
	ui, err := start(cmd)
	if err != nil {
		return err
	}
	defer ui.stop(false)
	select {
	case <-ctx.Done():
		return nil
	case <-daemon.done:
		var exitErr *exec.ExitError
		if errors.As(daemon.err, &exitErr) && exitErr.ExitCode() == 42 {
			return nil
		}
		return fmt.Errorf("nexa-core exited unexpectedly: %v", daemon.err)
	case <-ui.done:
		return ui.err
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil && ctx.Err() == nil {
		report(err)
		os.Exit(1)
	}
}
