//go:build !darwin || ios

package worker

import (
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
)

func prepareTailscaleDNS(option.Options) {}

func prepareLocalDNS(option.Options) {}

func startDNS([]option.Inbound, *box.Box) (dnsSession, error) {
	return dnsSession{}, nil
}
