//go:build !windows

package supervisor

import "os"

func rillPrivileged() bool {
	return os.Geteuid() <= 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid()
}
