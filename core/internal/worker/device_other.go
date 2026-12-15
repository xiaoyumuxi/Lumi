//go:build !linux

package worker

import (
	"os"

	tun "github.com/sagernet/sing-tun"
)

func openDevice(*os.File, *tun.Options) (tun.Tun, error) {
	return nil, os.ErrInvalid
}
