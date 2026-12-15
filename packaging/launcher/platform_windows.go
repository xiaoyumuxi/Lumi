package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	coreName = "nexa-core.exe"
	uiName   = `ui\Lumi.exe`
)

func focusExistingWindow() bool {
	user32 := windows.NewLazySystemDLL("user32.dll")
	findWindow := user32.NewProc("FindWindowW")
	isIconic := user32.NewProc("IsIconic")
	showWindow := user32.NewProc("ShowWindow")
	setForeground := user32.NewProc("SetForegroundWindow")

	title, err := windows.UTF16PtrFromString("Lumi")
	if err != nil {
		return false
	}
	hwnd, _, _ := findWindow.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd == 0 {
		return false
	}
	const (
		swShow    = 5
		swRestore = 9
	)
	if iconic, _, _ := isIconic.Call(hwnd); iconic != 0 {
		showWindow.Call(hwnd, swRestore)
	} else {
		showWindow.Call(hwnd, swShow)
	}
	setForeground.Call(hwnd)
	return true
}

func acquire(_ string) (func(), error) {
	mutex, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(`Local\LumiDesktop-9091`))
	if err != nil {
		if mutex != 0 {
			_ = windows.CloseHandle(mutex)
		}
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) && focusExistingWindow() {
			return nil, errAlreadyFocused
		}
		return nil, err
	}
	// Join before spawning anything, so even an immediately spawned worker is
	// covered. The kernel closes the non-inheritable job handle on our exit.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		return nil, err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		return nil, err
	}
	return func() { windows.CloseHandle(mutex) }, nil
}

func configure(cmd *exec.Cmd) {
	// Give the daemon its own hidden console for graceful Go signal handling.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE, HideWindow: true}
}

func terminate(p *os.Process, daemon bool) {
	if !daemon {
		_ = p.Kill()
		return
	}
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	if ok, _, _ := kernel.NewProc("AttachConsole").Call(uintptr(p.Pid)); ok != 0 {
		// Attaching resets the launcher's handlers. Ignore our own broadcast;
		// the daemon handles Ctrl+C via signal.Notify and runs Shutdown.
		if ok, _, _ := kernel.NewProc("SetConsoleCtrlHandler").Call(0, 1); ok != 0 {
			_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0)
		}
		kernel.NewProc("FreeConsole").Call()
	}
}

func cleanupTree(int) {} // enforced by the job object

func report(err error) {
	windows.MessageBox(0, windows.StringToUTF16Ptr(err.Error()), windows.StringToUTF16Ptr("Lumi"), windows.MB_ICONERROR)
}
