//go:build windows

package appupdate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func platformHandoff(appDir, stageDir string) error {
	// On Windows, a directory containing running executables cannot be renamed.
	// Copy the new nexa-core.exe into %TEMP% and break away from the launcher's
	// job object so it survives shutdown, swaps directories, and relaunches Lumi.
	srcCore := filepath.Join(stageDir, "nexa-core.exe")
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	helperPath := filepath.Join(os.TempDir(), "lumi-updater-"+hex.EncodeToString(rnd[:])+".exe")
	if err := copyFileSimple(srcCore, helperPath); err != nil {
		return err
	}
	ppid := os.Getppid()
	cmd := exec.Command(helperPath, "apply-update",
		"--wait-pid", strconv.Itoa(ppid),
		"--target", appDir,
		"--stage", stageDir,
	)
	const flags = windows.CREATE_BREAKAWAY_FROM_JOB | windows.CREATE_NEW_PROCESS_GROUP |
		windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags, HideWindow: true}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(helperPath)
		return err
	}
	return nil
}

func copyFileSimple(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	return closeErr
}

// RunApplyHelper waits for the old launcher to exit, swaps stage into target,
// and launches the updated Lumi.exe.
func RunApplyHelper(args []string) error {
	fs := flag.NewFlagSet("apply-update", flag.ContinueOnError)
	waitPID := fs.Int("wait-pid", 0, "launcher PID to wait for")
	target := fs.String("target", "", "installed Lumi directory")
	stage := fs.String("stage", "", "staged update directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" || *stage == "" {
		return errors.New("missing --target or --stage")
	}
	if *waitPID > 0 {
		waitForProcess(*waitPID, 25*time.Second)
	}
	var swapErr error
	for i := 0; i < 30; i++ {
		if swapErr = swapDirectories(*target, *stage); swapErr == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if swapErr != nil {
		_ = os.RemoveAll(*stage)
		return swapErr
	}
	cmd := exec.Command(filepath.Join(*target, "Lumi.exe"))
	cmd.Dir = *target
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	return cmd.Start()
}

func waitForProcess(pid int, timeout time.Duration) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		time.Sleep(500 * time.Millisecond)
		return
	}
	defer windows.CloseHandle(h)
	_, _ = windows.WaitForSingleObject(h, uint32(timeout.Milliseconds()))
}
