//go:build darwin && !ios

package tundns

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/x/list"
)

func TestVirtualServers(t *testing.T) {
	for _, tc := range []struct {
		prefix, mode string
		auto, custom bool
		want         string
		fail         bool
	}{
		{"10.42.0.5/30", "native", true, false, "10.42.0.6", false},
		{"fd00::1/126", "", true, false, "fd00::2", false},
		{"10.42.0.1/30", "disabled", true, false, "", false},
		{"10.42.0.1/30", "native", false, false, "", false},
		{"10.42.0.1/30", "native", true, true, "", true},
		{"10.42.0.1/32", "native", true, false, "", true},
		{"192.0.2.1/30", "native", true, false, "", true},
	} {
		opts := &option.TunInboundOptions{Address: []netip.Prefix{netip.MustParsePrefix(tc.prefix)}, AutoRoute: tc.auto, DNSMode: tc.mode}
		if tc.custom {
			opts.DNSAddress = []netip.Addr{netip.MustParseAddr("10.42.0.2")}
		}
		got, err := Servers([]option.Inbound{{Type: "tun", Tag: "tun-in", Options: opts}})
		if (err != nil) != tc.fail || (tc.want == "" && len(got) != 0) || (tc.want != "" && (len(got) != 1 || got[0].String() != tc.want)) {
			t.Errorf("%+v: servers=%v err=%v", tc, got, err)
		}
	}
}

func TestTemporaryService(t *testing.T) {
	// Resolve the actual ABI and parse real CF values, but stub both store
	// operations before invoking install. No SystemConfiguration session opens.
	api, err := frameworks()
	if err != nil {
		t.Fatal(err)
	}
	plist := resolverPlist([]netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")})
	if strings.Count(plist, "<key>") != 3 || !strings.Contains(plist, "<key>SupplementalMatchDomains</key><array><string></string></array>") || !strings.Contains(plist, "<key>ServerAddresses</key><array><string>10.0.0.2</string><string>fd00::2</string></array>") || !strings.Contains(plist, "<key>SearchOrder</key><integer>100000</integer>") {
		t.Fatal(plist)
	}
	for _, success := range []uint8{0, 1} {
		sc := *api
		var releases, adds int
		sc.newStore = func(uintptr, uintptr, uintptr, uintptr) uintptr { return 1 }
		sc.lastError = func() int32 { return 1005 }
		sc.add = func(store, key, value uintptr) uint8 {
			if store != 1 || key == 0 || value == 0 {
				t.Fatal("invalid CF arguments")
			}
			adds++
			return success
		}
		sc.release = func(ref uintptr) {
			if ref == 1 {
				releases++
			} else {
				api.release(ref)
			}
		}
		stop, err := sc.install(plist)
		if success == 1 {
			if err != nil || releases != 0 {
				t.Fatalf("premature release: %d, %v", releases, err)
			}
			stop()
			stop()
		} else if err == nil || stop != nil {
			t.Fatal("accepted conflicting service key")
		}
		if adds != 1 || releases != 1 {
			t.Fatalf("adds=%d releases=%d", adds, releases)
		}
	}
}

type fakeMonitor struct {
	tun.DefaultInterfaceMonitor
	iface    *control.Interface
	callback tun.DefaultInterfaceUpdateCallback
}

func (m *fakeMonitor) DefaultInterface() *control.Interface { return m.iface }
func (m *fakeMonitor) MyInterfaces() []string               { return []string{"utun9"} }
func (m *fakeMonitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.callback = cb
	return nil
}
func (m *fakeMonitor) UnregisterCallback(*list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.callback = nil
}

func TestMonitorLifecycle(t *testing.T) {
	m := &fakeMonitor{}
	var events []string
	stop, _, err := watch(m, func() (func(), error) {
		events = append(events, "publish")
		return func() { events = append(events, "release") }, nil
	})
	if err != nil || len(events) != 0 {
		t.Fatalf("published offline: %v %v", events, err)
	}
	cb := m.callback
	for _, name := range []string{"en0", "en1", "utun9", "en0"} {
		m.iface = &control.Interface{Name: name, Index: 7}
		cb(m.iface, 0)
	}
	stop()
	stop()
	cb(m.iface, 0)
	if m.callback != nil || !slices.Equal(events, []string{"publish", "release", "publish", "release"}) {
		t.Fatal(events)
	}
	failure := errors.New("denied")
	install := func() (func(), error) { return nil, failure }
	if _, _, err := watch(m, install); !errors.Is(err, failure) || m.callback != nil {
		t.Fatal("startup failure not unwound")
	}
	m.iface = nil
	stop, failed, err := watch(m, install)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	m.iface = &control.Interface{Name: "en0", Index: 7}
	m.callback(m.iface, 0)
	select {
	case err := <-failed:
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
	default:
		t.Fatal("lost reinstallation error")
	}
}
