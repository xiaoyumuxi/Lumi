package supervisor

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func rillPrivileged() bool {
	var elevated, size uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), 4, &size)
	return err != nil || size != 4 || elevated != 0
}
