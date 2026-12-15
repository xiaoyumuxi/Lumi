//go:build darwin && !ios

// Package tundns publishes sing-box's virtual TUN resolver to macOS.
package tundns

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
)

// Servers mirrors protocol/tun.Inbound.Start's implicit DNS hijack. An explicit
// dns_address disables that path; never advertise an arbitrary profile server.
func Servers(inbounds []option.Inbound) ([]netip.Addr, error) {
	for _, in := range inbounds {
		if in.Type != C.TypeTun || in.Tag != "tun-in" {
			continue
		}
		opts, ok := in.Options.(*option.TunInboundOptions)
		if !ok || opts == nil {
			return nil, errors.New("missing TUN options")
		}
		if !opts.AutoRoute || opts.DNSMode == tun.DNSModeDisabled {
			return nil, nil
		}
		if len(opts.DNSAddress) != 0 || len(opts.RouteExcludeAddress) != 0 || len(opts.RouteExcludeAddressSet) != 0 {
			return nil, errors.New("expected automatic TUN DNS without route exclusions")
		}
		var device tun.Options
		for _, prefix := range opts.Address {
			if prefix.Addr().Is4() {
				device.Inet4Address = append(device.Inet4Address, prefix)
			} else {
				device.Inet6Address = append(device.Inet6Address, prefix)
			}
		}
		servers, err := device.DNSServerAddress()
		if err != nil {
			return nil, err
		}
		if err := validate(servers); err != nil {
			return nil, err
		}
		return servers, nil
	}
	return nil, nil
}

func validate(servers []netip.Addr) error {
	if len(servers) == 0 {
		return errors.New("empty TUN DNS service")
	}
	for _, ip := range servers {
		if !ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
			return fmt.Errorf("invalid virtual TUN DNS address %s", ip)
		}
	}
	return nil
}

// Start is called after NativeTun.Start registers its interface. Darwin's local
// DNS transport scopes queries to the non-TUN default interface. Without it,
// mDNSResponder could send the upstream query straight back to our resolver.
func Start(servers []netip.Addr, monitor tun.DefaultInterfaceMonitor) (func(), <-chan error, error) {
	if err := validate(servers); err != nil {
		return nil, nil, err
	}
	return watch(monitor, func() (func(), error) { return publish(servers) })
}

func watch(monitor tun.DefaultInterfaceMonitor, install func() (func(), error)) (func(), <-chan error, error) {
	if monitor == nil || len(monitor.MyInterfaces()) == 0 {
		return nil, nil, errors.New("TUN interface not registered")
	}
	var mu sync.Mutex
	var release func()
	var closed bool
	failed := make(chan error, 1)
	update := func() error {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return nil
		}
		iface := monitor.DefaultInterface()
		if iface == nil || iface.Index <= 0 || slices.Contains(monitor.MyInterfaces(), iface.Name) {
			if release != nil {
				release()
				release = nil
			}
			return nil
		}
		if release == nil {
			var err error
			release, err = install()
			return err
		}
		return nil
	}
	callback := monitor.RegisterCallback(func(*control.Interface, int) {
		if err := update(); err != nil {
			select {
			case failed <- err:
			default:
			}
		}
	})
	stop := sync.OnceFunc(func() {
		monitor.UnregisterCallback(callback)
		mu.Lock()
		defer mu.Unlock()
		closed = true // A callback may already have been copied by emit.
		if release != nil {
			release()
		}
	})
	if err := update(); err != nil {
		stop()
		return nil, nil, err
	}
	return stop, failed, nil
}
