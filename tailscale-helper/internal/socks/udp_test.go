package socks

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func loopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func udpEchoProxy(t *testing.T) *Server {
	echo := loopbackUDP(t)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := echo.WriteTo(buf[:n], addr); err != nil {
				return
			}
		}
	}()
	return startProxy(t, "127.0.0.1:0", func(ctx context.Context, network, address string) (net.Conn, error) {
		if (network != "udp4" && network != "udp") || (address != "lumi.invalid:443" && address != "100.70.1.2:443") {
			return nil, errors.New("unexpected UDP target")
		}
		return (&net.Dialer{}).DialContext(ctx, "udp4", echo.LocalAddr().String())
	})
}

func associate(t *testing.T, srv *Server, udp *net.UDPConn) (net.Conn, *net.UDPAddr) {
	t.Helper()
	client := dialProxy(t, srv.Addr().String())
	handshakeNoAuth(t, client)
	addr := udp.LocalAddr().(*net.UDPAddr)
	if _, err := client.Write(ipv4Request(cmdAssociate, addr.IP, addr.Port)); err != nil {
		t.Fatal(err)
	}
	r := readReply(t, client)
	if r.rep != repSuccess || r.addr != "127.0.0.1" || r.port == 0 {
		t.Fatalf("invalid relay %+v", r)
	}
	return client, &net.UDPAddr{IP: net.ParseIP(r.addr), Port: r.port}
}

func TestUDPAssociateRoundTrip(t *testing.T) {
	for _, req := range [][]byte{domainRequest(0, "lumi.invalid", 443), ipv4Request(0, net.ParseIP("100.70.1.2"), 443)} {
		req[0] = 0
		srv := udpEchoProxy(t)
		udp := loopbackUDP(t)
		control, relay := associate(t, srv, udp)
		_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
		send := func(c *net.UDPConn, packet []byte) {
			if _, err := c.WriteToUDP(packet, relay); err != nil {
				t.Fatal(err)
			}
		}
		send(loopbackUDP(t), append(bytes.Clone(req), "wrong socket"...))
		frag := append(bytes.Clone(req), "fragment"...)
		frag[2] = 1
		send(udp, frag)
		for _, data := range [][]byte{[]byte("ping"), {}, bytes.Repeat([]byte{1}, 1250)} {
			packet := append(bytes.Clone(req), data...)
			send(udp, packet)
			var b [2048]byte
			n, from, err := udp.ReadFromUDP(b[:])
			if err != nil || from.String() != relay.String() || !bytes.Equal(b[:n], packet) {
				t.Fatalf("bad relay reply %v, %v", n, err)
			}
			other := bytes.Clone(req)
			other[len(other)-1]++
			send(udp, append(other, "different port"...))
		}
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
		assertClosed(t, control)
	}
}

func TestUDPControlEOFCancelsDial(t *testing.T) {
	started, done := make(chan struct{}), make(chan struct{})
	srv := startProxy(t, "127.0.0.1:0", func(ctx context.Context, network, address string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		close(done)
		return nil, ctx.Err()
	})
	udp := loopbackUDP(t)
	client, relay := associate(t, srv, udp)
	if _, err := udp.WriteToUDP([]byte{0, 0, 0, 1, 100, 70, 1, 2, 1, 187, 10}, relay); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no dial")
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dial survived control EOF")
	}
}

func TestUDPRejectInvalidSourcesAndFrames(t *testing.T) {
	srv := udpEchoProxy(t)
	for _, req := range [][]byte{ipv4Request(cmdAssociate, net.IPv4zero, 1234), ipv4Request(cmdAssociate, net.ParseIP("127.0.0.1"), 0), ipv4Request(cmdAssociate, net.ParseIP("127.0.0.2"), 1234), domainRequest(cmdAssociate, "localhost", 1234)} {
		client := dialProxy(t, srv.Addr().String())
		handshakeNoAuth(t, client)
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
		if readReply(t, client).rep == repSuccess {
			t.Fatal("invalid source accepted")
		}
	}
	for _, p := range [][]byte{{}, {0, 0, 0, 3, 2, 0, 0}, {0, 0, 0, 1, 1, 1, 1, 1, 0, 0}, {1, 0, 0, 1, 1, 1, 1, 1, 0, 53}, {0, 0, 1, 1, 1, 1, 1, 1, 0, 53}, {0, 0, 0, 3, 1, ' ', 0, 53}, {0, 0, 0, 4, 1, 1, 1, 1, 0, 53}} {
		if _, size := udpTarget(p); size != 0 {
			t.Fatalf("invalid frame accepted: %v", p)
		}
	}
}
