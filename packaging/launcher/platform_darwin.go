package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const (
	coreName = "nexa-core"
	uiName   = "Lumi-ui"
)

func acquire(data string) (func(), error) {
	lock, err := os.OpenFile(filepath.Join(data, "launcher.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	return func() { lock.Close() }, nil
}

func configure(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func terminate(p *os.Process, daemon bool) {
	_ = p.Signal(syscall.SIGTERM)
}

func cleanupTree(pid int) {
	// The supervisor normally reaps its worker. Only target our private group
	// if the supervisor crashed or had to be killed.
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

func report(err error) {
	fmt.Fprintln(os.Stderr, err)
}
