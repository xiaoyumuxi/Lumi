package worker

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/x/list"
)

// The Android service outlives individual sing-box configuration generations.
// Readers must not take the lifecycle lock: UpdateInterfaces calls back into us.
var mobileInterfaces atomic.Value
var mobileLifecycle struct {
	sync.Mutex
	active *mobileMonitor
}

func init() {
	mobileInterfaces.Store([]adapter.NetworkInterface{})
}

func UpdateNetworks(snapshot string) error {
	var rows []struct {
		Name       string
		Index, MTU int
		Type       string
		Addresses  []netip.Prefix
		DNS        []string
		Expensive  bool
	}
	if err := json.Unmarshal([]byte(snapshot), &rows); err != nil {
		return err
	}
	interfaces := make([]adapter.NetworkInterface, 0, len(rows))
	for _, row := range rows {
		kind, ok := C.StringToInterfaceType[row.Type]
		if !ok || row.Index <= 0 || row.Name == "" || len(row.Addresses) == 0 {
			return errors.New("invalid Android network interface")
		}
		interfaces = append(interfaces, adapter.NetworkInterface{
			Interface: control.Interface{Name: row.Name, Index: row.Index, MTU: row.MTU,
				Flags: net.FlagUp | net.FlagRunning, Addresses: row.Addresses},
			Type: kind, DNSServers: row.DNS, Expensive: row.Expensive,
		})
	}
	mobileLifecycle.Lock()
	defer mobileLifecycle.Unlock()
	previous := mobileInterfaces.Load()
	if reflect.DeepEqual(previous, interfaces) {
		return nil
	}
	mobileInterfaces.Store(interfaces)
	if m := mobileLifecycle.active; m != nil {
		if err := m.manager.UpdateInterfaces(); err != nil {
			mobileInterfaces.Store(previous)
			return err
		}
		m.mu.Lock()
		callbacks := m.callbacks.Array()
		m.mu.Unlock()
		for _, callback := range callbacks {
			callback(m.DefaultInterface(), 0)
		}
	}
	return nil
}

type mobileMonitor struct {
	manager   adapter.NetworkManager
	mu        sync.Mutex
	callbacks list.List[tun.DefaultInterfaceUpdateCallback]
	own       []string
}

func (m *mobileMonitor) Start() error {
	mobileLifecycle.Lock()
	defer mobileLifecycle.Unlock()
	if err := m.manager.UpdateInterfaces(); err != nil {
		return err
	}
	mobileLifecycle.active = m
	return nil
}

func (m *mobileMonitor) Close() error {
	mobileLifecycle.Lock()
	defer mobileLifecycle.Unlock()
	if mobileLifecycle.active == m {
		mobileLifecycle.active = nil
	}
	return nil
}

func (*mobileMonitor) DefaultInterface() *control.Interface {
	interfaces := mobileInterfaces.Load().([]adapter.NetworkInterface)
	if len(interfaces) == 0 {
		return nil
	}
	return &interfaces[0].Interface
}

func (*mobileMonitor) OverrideAndroidVPN() bool { return false }
func (*mobileMonitor) AndroidVPNEnabled() bool  { return false }

func (m *mobileMonitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callbacks.PushBack(cb)
}

func (m *mobileMonitor) UnregisterCallback(e *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks.Remove(e)
}

func (m *mobileMonitor) RegisterMyInterface(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.own = append(m.own, name)
}

func (m *mobileMonitor) MyInterfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.own)
}
