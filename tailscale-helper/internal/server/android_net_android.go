//go:build android

package server

import "tailscale.com/net/netmon"

func init() {
	// Android 11+ (API 30+) blocks RTM_GETLINK / RTM_GETADDR netlink calls
	// from non-privileged app UIDs. Provide interfaces via ConnectivityManager
	// snapshots pushed to POST /networks instead of calling net.Interfaces().
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
		return getInjectedInterfaces(), nil
	})
}

func applyAndroidDefaultRoute(ifName, gateway string) {
	netmon.UpdateLastKnownDefaultRouteInterface(ifName)
	netmon.UpdateLastKnownDefaultGateway(gateway)
}
