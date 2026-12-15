//go:build darwin

package appupdate

import (
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func platformHandoff(appDir, stageDir string) error {
	// On macOS, running binaries can be replaced atomically via directory rename.
	if err := swapDirectories(appDir, stageDir); err != nil {
		return err
	}
	newCore := filepath.Join(appDir, "Contents", "MacOS", "nexa-core")
	ppid := os.Getppid()
	cmd := exec.Command(newCore, "apply-update", "--wait-pid", itoa(ppid), "--app", appDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

// RunApplyHelper waits for the old launcher to exit and opens the updated app.
func RunApplyHelper(args []string) error {
	fs := flag.NewFlagSet("apply-update", flag.ContinueOnError)
	waitPID := fs.Int("wait-pid", 0, "launcher PID to wait for")
	appDir := fs.String("app", "", "updated Lumi.app path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *appDir == "" {
		return errors.New("missing --app")
	}
	if *waitPID > 1 {
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if !pidAlive(*waitPID) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	time.Sleep(250 * time.Millisecond)
	return exec.Command("/usr/bin/open", "-n", *appDir).Start()
}

func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
