package appupdate

import (
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows"
)

const readFlags = 0

// Ask for the normalized name, not the caller's spelling on a case-folding volume.
func exactFile(f *os.File, _ os.FileInfo, name string) bool {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil ||
		info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	path := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &path[0], uint32(len(path)), 0)
	runtime.KeepAlive(f)
	return err == nil && n > 0 && n < uint32(len(path)) && filepath.Base(windows.UTF16ToString(path[:n])) == name
}
