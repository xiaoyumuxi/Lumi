//go:build integration

package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/Lumi/lumi-tsnet/internal/socks"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// Local-only control/DERP and throwaway memory stores. Never use login state or
// an auth key from the machine running the test.
func TestLocalTailnetUDP(t *testing.T) {
	for _, k := range []string{"TS_AUTH_KEY", "TS_AUTHKEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE"} {
		t.Setenv(k, "")
	}
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	control := &testcontrol.Server{DERPMap: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"), DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "example.ts.net", Logf: logger.Discard}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := func(name string) *tsnet.Server {
		s := &tsnet.Server{Dir: t.TempDir(), Store: new(mem.Store), ControlURL: control.HTTPTestServer.URL, Hostname: name, Ephemeral: true, Logf: logger.Discard, UserLogf: logger.Discard}
		t.Cleanup(func() { s.Close() })
		if _, err := s.Up(ctx); err != nil {
			t.Fatal(err)
		}
		// Server.Up can return before the local DERP sees the first frame.
		// Wait for registration before sending the first non-replayed datagram.
		health := s.Sys().HealthTracker.Get()
		magic := s.Sys().MagicSock.Get()
		for {
			if r := magic.GetLastNetcheckReport(ctx); r != nil && r.PreferredDERP != 0 && !health.GetDERPRegionReceivedTime(r.PreferredDERP).IsZero() {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("local DERP not ready")
			case <-time.After(20 * time.Millisecond):
			}
		}
		return s
	}
	client, peer := start("sender"), start("receiver")
	manager := &Manager{ts: client}
	ip, _ := peer.TailscaleIPs()
	echo, err := peer.ListenPacket("udp4", netip.AddrPortFrom(ip, 8081).String())
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	lc, err := client.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	for {
		status, err := lc.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(status.Peer) > 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("peer discovery timed out")
		case <-time.After(50 * time.Millisecond):
		}
	}
	if _, err := lc.Ping(ctx, ip, tailcfg.PingICMP); err != nil {
		t.Fatalf("test peers not ready: %v", err)
	}
	for _, host := range []string{ip.String(), "receiver.example.ts.net"} {
		c, err := manager.DialContext(ctx, "udp4", net.JoinHostPort(host, "8081"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var b [256]byte
		for attempt := 0; attempt < 10; attempt++ {
			if _, err = c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			echo.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
			n, src, err := echo.ReadFrom(b[:])
			if err != nil {
				if e, ok := err.(net.Error); ok && e.Timeout() {
					continue
				}
				t.Fatal(err)
			}
			if string(b[:n]) != "hello" {
				t.Fatal("wrong request")
			}
			if _, err = echo.WriteTo([]byte("pong"), src); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err = c.Read(b[:])
			if err != nil || string(b[:n]) != "pong" {
				t.Fatalf("reply failed: %v", err)
			}
			break
		}
		if string(b[:4]) != "pong" {
			t.Fatal("no peer reply")
		}
		c.Close()
	}
	// The Windows raw-packet test uses this same pair, not a mock dialer.
	if os.Getenv("LUMI_UDP_FIXTURE") != "1" {
		return
	}
	proxy, err := socks.Listen(socks.Config{ListenAddr: "127.0.0.1:0", Dial: manager.DialContext})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if err := echo.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err = echo.WriteTo(buf[:n], src); err != nil {
				return
			}
		}
	}()
	tcp, err := peer.Listen("tcp4", netip.AddrPortFrom(ip, 8081).String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		c, err := tcp.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	fmt.Println("READY", proxy.Addr(), ip)
	_, _ = io.Copy(io.Discard, os.Stdin)
}
