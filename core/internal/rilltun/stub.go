//go:build !darwin || ios || !with_gvisor

package rilltun

import "errors"

type Service struct{}

// Start never consumes fd. The optional stack requires macOS and with_gvisor.
func Start(fd int, mtu int, mixedPort int, dnsAddr string) (*Service, error) {
	return nil, errors.New("rilltun requires macOS and -tags with_gvisor")
}

func (*Service) Close() error { return nil }
