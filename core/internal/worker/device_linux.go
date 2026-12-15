//go:build linux

package worker

import (
	"fmt"
	"os"

	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

// Android also sets the linux build tag. sing-tun takes ownership only on
// success, and treats descriptor zero as a request to create a new device.
func openDevice(device *os.File, opts *tun.Options) (tun.Tun, error) {
	fd, err := unix.FcntlInt(device.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, fmt.Errorf("duplicate VPN descriptor: %w", err)
	}
	opts.FileDescriptor = fd
	dev, err := tun.New(*opts)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("adopt VPN descriptor: %w", err)
	}
	return dev, nil
}
