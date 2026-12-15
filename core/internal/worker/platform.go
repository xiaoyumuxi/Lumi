package worker

import (
	"context"
	"net/netip"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

// vpnPlatform supplies only the VpnService device. The app is excluded by
// Builder, so outbound sockets must not be rebound to the VPN or protected again.
type vpnPlatform struct {
	device *os.File
}

var _ adapter.PlatformInterface = (*vpnPlatform)(nil)

func (*vpnPlatform) Initialize(adapter.NetworkManager) error { return nil }
func (*vpnPlatform) UsePlatformInterface() bool              { return true }
func (p *vpnPlatform) OpenInterface(opts *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	dev, err := openDevice(p.device, opts)
	if err != nil {
		return nil, err
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	opts.Name = name
	return dev, nil
}
func (*vpnPlatform) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }
func (*vpnPlatform) MyInterfaceAddress() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("172.19.0.1")}
}
func (*vpnPlatform) UsePlatformAutoDetectInterfaceControl() bool { return false }
func (*vpnPlatform) AutoDetectInterfaceControl(int) error        { return os.ErrInvalid }
func (*vpnPlatform) UsePlatformDefaultInterfaceMonitor() bool    { return true }

// Skip privileged netlink monitoring entirely. A non-nil monitor without a
// default interface would trigger NetworkPause in sing-box 1.14.
func (*vpnPlatform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return nil
}
func (*vpnPlatform) UsePlatformNetworkInterfaces() bool { return false }
func (*vpnPlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return nil, os.ErrInvalid
}
func (*vpnPlatform) UnderNetworkExtension() bool                     { return false }
func (*vpnPlatform) UnderAppStore() bool                             { return false }
func (*vpnPlatform) NetworkExtensionIncludeAllNetworks() bool        { return false }
func (*vpnPlatform) ClearDNSCache()                                  {}
func (*vpnPlatform) RequestPermissionForWIFIState() error            { return os.ErrPermission }
func (*vpnPlatform) ReadWIFIState(context.Context) adapter.WIFIState { return adapter.WIFIState{} }
func (*vpnPlatform) UsePlatformWIFIMonitor() bool                    { return false }
func (*vpnPlatform) UsePlatformConnectionOwnerFinder() bool          { return false }
func (*vpnPlatform) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrInvalid
}
func (*vpnPlatform) UsePlatformNotification() bool                             { return false }
func (*vpnPlatform) SendNotification(*adapter.Notification) error              { return os.ErrInvalid }
func (*vpnPlatform) CancelNotification(string, int32) error                    { return os.ErrInvalid }
func (*vpnPlatform) UsePlatformNeighborResolver() bool                         { return false }
func (*vpnPlatform) StartNeighborMonitor(adapter.NeighborUpdateListener) error { return os.ErrInvalid }
func (*vpnPlatform) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return os.ErrInvalid }
func (*vpnPlatform) UsePlatformShell() bool                                    { return false }
func (*vpnPlatform) CheckPlatformShell() error                                 { return os.ErrInvalid }
func (*vpnPlatform) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, os.ErrInvalid
}
func (*vpnPlatform) LookupUser(string) (*adapter.PlatformUser, error) { return nil, os.ErrInvalid }
func (*vpnPlatform) LookupSFTPServer() (string, error)                { return "", os.ErrInvalid }
func (*vpnPlatform) ReadSystemSSHHostKey() ([]byte, error)            { return nil, os.ErrInvalid }
func (*vpnPlatform) TailscaleHostname() string                        { return "" }
func (*vpnPlatform) UsePlatformBridge() bool                          { return false }
func (*vpnPlatform) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, os.ErrInvalid
}
