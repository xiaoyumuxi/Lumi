package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync"

	"tailscale.com/net/netmon"
)

// NetworkInterfaceInput describes a host network interface reported by the
// Android ConnectivityManager (where Android 11+ SELinux blocks netlink
// interface enumeration from app UIDs).
type NetworkInterfaceInput struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MTU       int      `json:"mtu"`
	Type      string   `json:"type,omitempty"`
	Addresses []string `json:"addresses"`
	DNS       []string `json:"dns,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	Expensive bool     `json:"expensive,omitempty"`
}

var androidNetStore struct {
	mu          sync.RWMutex
	hasSnapshot bool
	ifaces      []netmon.Interface
}

func loopbackInterface() netmon.Interface {
	_, v4, _ := net.ParseCIDR("127.0.0.1/8")
	_, v6, _ := net.ParseCIDR("::1/128")
	return netmon.Interface{
		Interface: &net.Interface{
			Index: 1,
			MTU:   65536,
			Name:  "lo",
			Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
		},
		AltAddrs: []net.Addr{v4, v6},
	}
}

func buildInjectedInterfaces(rows []NetworkInterfaceInput) ([]netmon.Interface, string, string, error) {
	out := make([]netmon.Interface, 0, len(rows)+1)
	var defaultIf string
	var defaultGw string
	hasLoopback := false

	for _, row := range rows {
		name := strings.TrimSpace(row.Name)
		if name == "" || row.Index <= 0 {
			return nil, "", "", fmt.Errorf("invalid interface %q (index=%d)", row.Name, row.Index)
		}
		addrs := make([]net.Addr, 0, len(row.Addresses))
		for _, raw := range row.Addresses {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, "", "", fmt.Errorf("interface %q invalid address %q: %w", name, raw, err)
			}
			ip := pfx.Addr().Unmap()
			var mask net.IPMask
			if ip.Is4() {
				mask = net.CIDRMask(pfx.Bits(), 32)
			} else {
				mask = net.CIDRMask(pfx.Bits(), 128)
			}
			addrs = append(addrs, &net.IPNet{
				IP:   net.IP(ip.AsSlice()),
				Mask: mask,
			})
		}
		if len(addrs) == 0 {
			continue
		}
		mtu := row.MTU
		if mtu <= 0 {
			mtu = 1500
		}
		flags := net.FlagUp | net.FlagRunning | net.FlagBroadcast | net.FlagMulticast
		if name == "lo" {
			hasLoopback = true
			flags = net.FlagUp | net.FlagLoopback | net.FlagRunning
		} else if defaultIf == "" {
			defaultIf = name
			if gw := strings.TrimSpace(row.Gateway); gw != "" {
				if addr, err := netip.ParseAddr(gw); err == nil {
					defaultGw = addr.Unmap().String()
				}
			}
		}
		out = append(out, netmon.Interface{
			Interface: &net.Interface{
				Index: row.Index,
				MTU:   mtu,
				Name:  name,
				Flags: flags,
			},
			AltAddrs: addrs,
		})
	}
	if !hasLoopback {
		out = append(out, loopbackInterface())
	}
	return out, defaultIf, defaultGw, nil
}

func updateInjectedNetworks(rows []NetworkInterfaceInput) (int, error) {
	ifaces, defaultIf, defaultGw, err := buildInjectedInterfaces(rows)
	if err != nil {
		return 0, err
	}
	androidNetStore.mu.Lock()
	androidNetStore.ifaces = ifaces
	androidNetStore.hasSnapshot = true
	androidNetStore.mu.Unlock()
	applyAndroidDefaultRoute(defaultIf, defaultGw)
	return len(ifaces), nil
}

// notifyNetmon wakes tsnet's link monitor after a connectivity snapshot update.
// Android's netmon polling loop only wakes every 10 minutes, and tsnet does not
// expose its monitor, so without this wake-up new interfaces/routes would be
// ignored until the next poll (control login, DERP and WireGuard rebinding stall).
func (m *Manager) notifyNetmon() {
	if m == nil || m.ts == nil {
		return
	}
	field := reflect.ValueOf(m.ts).Elem().FieldByName("netMon")
	if !field.IsValid() || field.Kind() != reflect.Pointer || field.IsNil() {
		return
	}
	(*netmon.Monitor)(field.UnsafePointer()).InjectEvent()
}

func getInjectedInterfaces() []netmon.Interface {
	androidNetStore.mu.RLock()
	defer androidNetStore.mu.RUnlock()
	if !androidNetStore.hasSnapshot {
		return []netmon.Interface{loopbackInterface()}
	}
	res := make([]netmon.Interface, len(androidNetStore.ifaces))
	copy(res, androidNetStore.ifaces)
	return res
}

func parseNetworkRows(raw string) ([]NetworkInterfaceInput, error) {
	trimmed := strings.TrimSpace(raw)
	var rows []NetworkInterfaceInput
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, fmt.Errorf("invalid networks JSON: %v", err)
		}
	} else {
		var envelope struct {
			Interfaces []NetworkInterfaceInput `json:"interfaces"`
		}
		if err := json.Unmarshal([]byte(trimmed), &envelope); err != nil {
			return nil, fmt.Errorf("invalid networks JSON: %v", err)
		}
		rows = envelope.Interfaces
	}
	return rows, nil
}

// SeedNetworks installs the initial Android interface snapshot before tsnet
// starts. netmon reads the interface list synchronously when tsnet creates its
// monitor; a later /networks update cannot retroactively fix that initial state.
func SeedNetworks(raw string) error {
	rows, err := parseNetworkRows(raw)
	if err != nil {
		return err
	}
	_, err = updateInjectedNetworks(rows)
	return err
}

func (m *Manager) handleNetworks(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	rows, err := parseNetworkRows(string(body))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	count, err := updateInjectedNetworks(rows)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m.notifyNetmon()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"count": count,
	})
}
