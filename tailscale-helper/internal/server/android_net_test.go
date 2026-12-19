package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildInjectedInterfaces(t *testing.T) {
	ifaces, defIf, defGw, err := buildInjectedInterfaces([]NetworkInterfaceInput{
		{
			Name:      "wlan0",
			Index:     12,
			MTU:       1500,
			Type:      "wifi",
			Addresses: []string{"192.168.1.23/24", "fe80::1/64"},
			Gateway:   "192.168.1.1",
		},
		{
			Name:      "rmnet_data0",
			Index:     15,
			MTU:       1420,
			Type:      "cellular",
			Addresses: []string{"10.10.0.5/30"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if defIf != "wlan0" || defGw != "192.168.1.1" {
		t.Fatalf("got default (%q, %q), want (wlan0, 192.168.1.1)", defIf, defGw)
	}
	if len(ifaces) != 3 { // wlan0 + rmnet_data0 + synthesized lo
		t.Fatalf("got %d interfaces, want 3", len(ifaces))
	}
	addrs, err := ifaces[0].Addrs()
	if err != nil || len(addrs) != 2 {
		t.Fatalf("wlan0 addrs = %v, err = %v", addrs, err)
	}
}

func TestHandleNetworksEndpoint(t *testing.T) {
	m, err := newForTest(Config{
		StateDir:    t.TempDir(),
		ControlAddr: "127.0.0.1:0",
		Token:       "secret-token",
	}, &fakeBackend{})
	if err != nil {
		t.Fatalf("newForTest: %v", err)
	}
	handler := m.authMiddleware(m.routes())

	payload := `[{"name":"wlan0","index":7,"mtu":1500,"addresses":["192.168.50.10/24"],"gateway":"192.168.50.1"}]`
	req := httptest.NewRequest(http.MethodPost, "/networks", bytes.NewBufferString(payload))
	req.Header.Set("Authorization", "Bearer secret-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	got := getInjectedInterfaces()
	if len(got) < 2 || got[0].Name != "wlan0" {
		t.Fatalf("unexpected injected interfaces: %+v", got)
	}

	// Empty array clears non-loopback interfaces safely.
	reqEmpty := httptest.NewRequest(http.MethodPost, "/networks", bytes.NewBufferString("[]"))
	reqEmpty.Header.Set("Authorization", "Bearer secret-token")
	recEmpty := httptest.NewRecorder()
	handler.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("empty status = %d, body = %s", recEmpty.Code, recEmpty.Body.String())
	}
	gotEmpty := getInjectedInterfaces()
	if len(gotEmpty) != 1 || gotEmpty[0].Name != "lo" {
		t.Fatalf("expected only loopback after empty snapshot, got %+v", gotEmpty)
	}
}
