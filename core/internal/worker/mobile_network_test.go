package worker

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"
)

type mobileTestManager struct {
	adapter.NetworkManager
	platform   *vpnPlatform
	interfaces []adapter.NetworkInterface
}

func (m *mobileTestManager) UpdateInterfaces() error {
	var err error
	m.interfaces, err = m.platform.NetworkInterfaces()
	return err
}

func TestMobileNetworkHandover(t *testing.T) {
	const wifi = `[{"name":"wlan0","index":7,"mtu":1500,"type":"wifi","addresses":["192.168.1.12/24","2001:db8::1/64"],"dns":["192.168.1.1"]}]`
	const cellular = `[{"name":"rmnet0","index":9,"mtu":1400,"type":"cellular","addresses":["10.0.0.2/30"],"expensive":true}]`
	update := func(snapshot string) {
		t.Helper()
		if err := UpdateNetworks(snapshot); err != nil {
			t.Fatal(err)
		}
	}
	defer update("[]")
	update(wifi)
	p := new(vpnPlatform)
	manager := &mobileTestManager{platform: p}
	if err := p.Initialize(manager); err != nil {
		t.Fatal(err)
	}
	monitor := p.CreateDefaultInterfaceMonitor(nil)
	if !p.UsePlatformNetworkInterfaces() || !p.UsePlatformDefaultInterfaceMonitor() || monitor == nil {
		t.Fatal("Tailscale would fall back to system interface enumeration")
	}
	if err := monitor.Start(); err != nil {
		t.Fatal(err)
	}
	defer monitor.Close()
	if len(manager.interfaces) != 1 || monitor.DefaultInterface().Index != 7 || manager.interfaces[0].Addresses[0].String() != "192.168.1.12/24" {
		t.Fatal("initial snapshot not installed")
	}
	calls := 0
	element := monitor.RegisterCallback(func(i *control.Interface, _ int) {
		calls++
		if i == nil {
			if len(manager.interfaces) != 0 {
				t.Fatal("stale interfaces after loss")
			}
		} else if i.Index != 9 || manager.interfaces[0].Type != C.InterfaceTypeCellular || !manager.interfaces[0].Expensive {
			t.Fatal("callback ran before handover was installed")
		}
	})
	update(wifi)
	update(cellular)
	if UpdateNetworks(`[{}]`) == nil || monitor.DefaultInterface().Index != 9 {
		t.Fatal("invalid snapshot replaced default")
	}
	update("[]")
	monitor.UnregisterCallback(element)
	update(wifi)
	if calls != 2 {
		t.Fatalf("got %d notifications, want 2", calls)
	}
}
