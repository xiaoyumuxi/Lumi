//go:build darwin && !ios

package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type rillSimulator struct {
	t             *testing.T
	dir           string
	calls, writes int
	socks         map[string]rillSOCKS
	domains       map[string][]string
	before        func([]string) (string, bool)
	afterWrite    func([]string) error
}

func newRillSimulator(t *testing.T) *rillSimulator {
	return &rillSimulator{
		t: t, dir: t.TempDir(),
		socks: map[string]rillSOCKS{
			"Wi-Fi":   {false, "previous.local", 1080},
			"USB LAN": {false, "192.0.2.2", 1081},
		},
		domains: map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8"}},
	}
}

func (m *rillSimulator) path() string { return filepath.Join(m.dir, rillFilename) }

func (m *rillSimulator) run(a ...string) (string, error) {
	m.calls++
	if m.before != nil {
		if out, ok := m.before(a); ok {
			return out, nil
		}
	}
	if a[0] == "-listallnetworkservices" {
		return "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Unused\nUSB LAN\n", nil
	}
	name := a[1]
	s, ok := m.socks[name]
	if !ok {
		m.t.Fatalf("unknown service: %q", name)
	}
	switch a[0] {
	case "-getwebproxy", "-getsecurewebproxy":
		return "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n", nil
	case "-getautoproxyurl":
		return "URL: (null)\nEnabled: No\n", nil
	case "-getproxyautodiscovery":
		return "Auto Proxy Discovery: Off\n", nil
	case "-getsocksfirewallproxy":
		enabled := "No"
		if s.Enabled {
			enabled = "Yes"
		}
		return fmt.Sprintf("Enabled: %s\nServer: %s\nPort: %d\nAuthenticated Proxy Enabled: 0\n", enabled, s.Host, s.Port), nil
	case "-getproxybypassdomains":
		if len(m.domains[name]) == 0 {
			return "There aren't any bypass domains set on " + name + ".\n", nil
		}
		return strings.Join(m.domains[name], "\n") + "\n", nil
	}
	info, err := os.Stat(m.path())
	if err != nil || info.Mode() != 0600 {
		m.t.Fatalf("missing or unsafe recovery file before write: %v, %v", info, err)
	}
	m.writes++
	switch a[0] {
	case "-setsocksfirewallproxy":
		port, err := strconv.Atoi(a[3])
		if err != nil || a[4] != "off" {
			m.t.Fatalf("unexpected SOCKS arguments: %v", a)
		}
		m.socks[name] = rillSOCKS{true, a[2], port}
	case "-setsocksfirewallproxystate":
		if a[2] != "off" {
			m.t.Fatalf("unexpected state: %v", a)
		}
		s.Enabled = false
		m.socks[name] = s
	case "-setproxybypassdomains":
		m.domains[name] = slices.Clone(a[2:])
		if a[2] == "Empty" {
			m.domains[name] = nil
		}
	default:
		m.t.Fatalf("forbidden command: %v", a)
	}
	if m.afterWrite != nil {
		return "", m.afterWrite(a)
	}
	return "", nil
}

func (m *rillSimulator) acquire() error {
	return rillNetwork(m.run).acquire(m.dir, 7890, "localhost; *.test, localhost")
}

func (m *rillSimulator) release() error { return rillNetwork(m.run).release(m.dir) }

func (m *rillSimulator) restored() {
	m.t.Helper()
	want := newRillSimulator(m.t)
	for name, s := range want.socks {
		if m.socks[name] != s || !slices.Equal(m.domains[name], want.domains[name]) {
			m.t.Fatalf("%s not restored: %+v %v", name, m.socks[name], m.domains[name])
		}
	}
	if _, err := os.Stat(m.path()); !errors.Is(err, os.ErrNotExist) {
		m.t.Fatalf("recovery file not removed: %v", err)
	}
}

func TestRillLease(t *testing.T) {
	m := newRillSimulator(t)
	if err := m.release(); err != nil || m.calls != 0 {
		t.Fatalf("release without lease: %v, %d calls", err, m.calls)
	}
	if err := m.acquire(); err != nil {
		t.Fatal(err)
	}
	for name, s := range m.socks {
		if s != (rillSOCKS{true, "127.0.0.1", 7890}) || !slices.Equal(m.domains[name], []string{"localhost", "*.test"}) {
			t.Fatalf("wrong lease: %v %v", s, m.domains[name])
		}
	}
	calls := m.calls
	if err := m.acquire(); err == nil || m.calls != calls {
		t.Fatal("overwrote existing lease")
	}
	if err := m.release(); err != nil {
		t.Fatal(err)
	}
	m.restored()
	calls = m.calls
	if err := m.release(); err != nil || m.calls != calls {
		t.Fatal("second release invoked networksetup")
	}
}

func TestRillPreflight(t *testing.T) {
	manual := "Enabled: No\nServer: proxy\nPort: 1234\nAuthenticated Proxy Enabled: "
	for _, tc := range []struct{ flag, out string }{
		{"-getsocksfirewallproxy", manual + "1"},
		{"-getsocksfirewallproxy", manual + "unknown"},
		{"-getsocksfirewallproxy", strings.Replace(manual, "No", "Yes", 1) + "0"},
		{"-getsocksfirewallproxy", "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0"},
		{"-getproxybypassdomains", "unexpected error"},
		{"-getwebproxy", strings.Replace(manual, "No", "Yes", 1) + "0"},
		{"-getsecurewebproxy", strings.Replace(manual, "No", "Yes", 1) + "0"},
		{"-getautoproxyurl", "URL: http://proxy\nEnabled: Yes"},
		{"-getproxyautodiscovery", "Auto Proxy Discovery: On"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			m := newRillSimulator(t)
			m.before = func(a []string) (string, bool) { return tc.out, a[0] == tc.flag && a[1] == "USB LAN" }
			if err := m.acquire(); err == nil || m.writes != 0 {
				t.Fatalf("unsafe preflight: %v, %d writes", err, m.writes)
			}
			m.restored()
		})
	}
}

func TestRillRollbackAndCrash(t *testing.T) {
	for _, crash := range []bool{false, true} {
		for step := 1; step <= 4; step++ {
			t.Run(fmt.Sprintf("crash=%t/write=%d", crash, step), func(t *testing.T) {
				m := newRillSimulator(t)
				failure := errors.New("write failed after applying")
				m.afterWrite = func([]string) error {
					if m.writes != step {
						return nil
					}
					if crash {
						panic(failure)
					}
					return failure
				}
				if crash {
					func() {
						defer func() {
							if recover() != failure {
								t.Fatal("expected simulated crash")
							}
						}()
						_ = m.acquire()
					}()
					if err := m.release(); err != nil {
						t.Fatal(err)
					}
				} else if err := m.acquire(); !errors.Is(err, failure) {
					t.Fatalf("missing failure: %v", err)
				}
				m.restored()
			})
		}
	}
}

func TestRillRetryInterruptedRestore(t *testing.T) {
	m := newRillSimulator(t)
	if err := m.acquire(); err != nil {
		t.Fatal(err)
	}
	m.afterWrite = func(a []string) error {
		if a[0] == "-setsocksfirewallproxy" && a[1] == "USB LAN" {
			return errors.New("interrupted")
		}
		return nil
	}
	if err := m.release(); err == nil {
		t.Fatal("ignored restore failure")
	}
	m.afterWrite = nil
	if err := m.release(); err != nil {
		t.Fatal(err)
	}
	m.restored()
}

func TestRillExternalChanges(t *testing.T) {
	m := newRillSimulator(t)
	if err := m.acquire(); err != nil {
		t.Fatal(err)
	}
	external := rillSOCKS{true, "other.local", 7890}
	m.socks["Wi-Fi"] = external
	m.domains["USB LAN"] = []string{"changed.local"}
	if err := m.release(); err != nil {
		t.Fatal(err)
	}
	want := newRillSimulator(t)
	if m.socks["Wi-Fi"] != external || !slices.Equal(m.domains["USB LAN"], []string{"changed.local"}) ||
		m.socks["USB LAN"] != want.socks["USB LAN"] || !slices.Equal(m.domains["Wi-Fi"], want.domains["Wi-Fi"]) {
		t.Fatalf("incorrect partial restore: %v %v", m.socks, m.domains)
	}
}

func TestRillDirtyRecord(t *testing.T) {
	m := newRillSimulator(t)
	if err := m.acquire(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(m.path())
	if err != nil {
		t.Fatal(err)
	}
	calls := m.calls
	for _, bad := range []string{"", "{", "{}", string(data) + "{}", strings.Replace(string(data), "7890", "7891", 1)} {
		if err := os.WriteFile(m.path(), []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if m.release() == nil || m.acquire() == nil || m.calls != calls {
			t.Fatal("accepted dirty record or invoked networksetup")
		}
	}
	if err := os.WriteFile(m.path(), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(m.path(), 0644); err != nil {
		t.Fatal(err)
	}
	if m.release() == nil || m.calls != calls {
		t.Fatal("accepted unsafe permissions")
	}
}
