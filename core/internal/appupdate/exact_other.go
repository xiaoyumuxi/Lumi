//go:build !darwin && !windows

package appupdate

import "os"

// Unsupported platforms are rejected by Prepare before any filesystem access.
const readFlags = 0

func exactFile(_ *os.File, info os.FileInfo, name string) bool { return info.Name() == name }
