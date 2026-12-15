package appupdate

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const readFlags = syscall.O_NONBLOCK

// APFS is usually case-insensitive. Check the actual name on the open file
// without listing Downloads or opening any other entry.
func exactFile(f *os.File, info os.FileInfo, name string) bool {
	if info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false
	}
	var path [1024]byte // MAXPATHLEN required by F_GETPATH
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETPATH, uintptr(unsafe.Pointer(&path[0])))
	runtime.KeepAlive(f)
	n := bytes.IndexByte(path[:], 0)
	return errno == 0 && n > 0 && filepath.Base(string(path[:n])) == name
}
