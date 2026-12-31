package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func startEchoServer(t *testing.T, network, addr string) string {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("listen echo %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startProxy(t *testing.T, listenAddr string, dial DialContext) *Server {
	t.Helper()
	if dial == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		dial = d.DialContext
	}
	srv, err := Listen(Config{ListenAddr: listenAddr, Dial: dial, DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("socks.Listen(%q): %v", listenAddr, err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func dialProxy(t *testing.T, sockAddr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", sockAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", sockAddr, err)
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func sendGreeting(t *testing.T, c net.Conn, methods ...byte) [2]byte {
	t.Helper()
	msg := append([]byte{version5, byte(len(methods))}, methods...)
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}
	return resp
}

func handshakeNoAuth(t *testing.T, c net.Conn) {
	t.Helper()
	resp := sendGreeting(t, c, methodNoAu)
	if resp != [2]byte{version5, methodNoAu} {
		t.Fatalf("greeting reply = %v, want [5 0]", resp)
	}
}

func TestSlowConnectHasFreshReplyDeadline(t *testing.T) {
	for _, success := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			client, local := net.Pipe()
			defer client.Close()
			upstream, remote := net.Pipe()
			defer remote.Close()
			defer upstream.Close()
			s := &Server{ctx: context.Background(), handshakeTimeout: defaultHandshakeTimeout,
				dialTimeout: defaultDialTimeout, dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					if !success {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					time.Sleep(12 * time.Second)
					return upstream, nil
				}}
			go func() { defer local.Close(); s.handle(local) }()
			handshakeNoAuth(t, client)
			if _, err := client.Write(domainRequest(cmdConnect, "example.invalid", 443)); err != nil {
				t.Fatal(err)
			}
			if r := readReply(t, client); (r.rep == repSuccess) != success {
				t.Fatalf("unexpected CONNECT reply: %v", r)
			}
		})
	}
}

func ipv4Request(cmd byte, ip net.IP, port int) []byte {
	ip4 := ip.To4()
	req := []byte{version5, cmd, 0x00, atypIPv4}
	req = append(req, ip4...)
	req = append(req, byte(port>>8), byte(port))
	return req
}

func ipv6Request(cmd byte, ip net.IP, port int) []byte {
	ip16 := ip.To16()
	req := []byte{version5, cmd, 0x00, atypIPv6}
	req = append(req, ip16...)
	req = append(req, byte(port>>8), byte(port))
	return req
}

func domainRequest(cmd byte, domain string, port int) []byte {
	req := []byte{version5, cmd, 0x00, atypDomain, byte(len(domain))}
	req = append(req, []byte(domain)...)
	req = append(req, byte(port>>8), byte(port))
	return req
}

type reply struct {
	rep  byte
	atyp byte
	addr string
	port int
}

func readReply(t *testing.T, c net.Conn) reply {
	t.Helper()
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatalf("read reply header: %v", err)
	}
	if h[0] != version5 {
		t.Fatalf("reply version = %d, want 5", h[0])
	}
	if h[2] != 0x00 {
		t.Fatalf("reply reserved = %d, want 0", h[2])
	}
	var ip net.IP
	switch h[3] {
	case atypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatalf("read reply ipv4: %v", err)
		}
		ip = net.IP(b)
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatalf("read reply ipv6: %v", err)
		}
		ip = net.IP(b)
	default:
		t.Fatalf("unexpected reply atyp %d", h[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		t.Fatalf("read reply port: %v", err)
	}
	return reply{rep: h[1], atyp: h[3], addr: ip.String(), port: int(binary.BigEndian.Uint16(pb[:]))}
}

func splitHostPort(t *testing.T, addr string) (net.IP, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		t.Fatalf("parse ip %q", host)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return ip, port
}

func assertClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	n, err := c.Read(b[:])
	if n > 0 {
		t.Fatalf("expected connection to be closed, but read %q", b[:n])
	}
	if err == nil {
		t.Fatal("expected connection to be closed, got nil error")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection was not closed (read timed out)")
	}
}

// ---------------------------------------------------------------------------
// Address validation
// ---------------------------------------------------------------------------

func TestValidateLoopbackAddr(t *testing.T) {
	valid := []string{"127.0.0.1:0", "127.0.0.1:1080", "[::1]:0", "[::1]:1080", "127.10.20.30:65535"}
	for _, addr := range valid {
		if err := ValidateLoopbackAddr(addr); err != nil {
			t.Errorf("ValidateLoopbackAddr(%q) = %v, want nil", addr, err)
		}
	}
	invalid := []string{
		"0.0.0.0:0",
		"0.0.0.0:1080",
		"[::]:1080",
		":1080",
		"192.168.1.10:1080",
		"10.0.0.1:1080",
		"localhost:1080",
		"127.0.0.1",
		"127.0.0.1:notaport",
		"127.0.0.1:70000",
		"[::ffff:127.0.0.1]:1080",
		"[fe80::1]:1080",
		"",
	}
	for _, addr := range invalid {
		if err := ValidateLoopbackAddr(addr); err == nil {
			t.Errorf("ValidateLoopbackAddr(%q) = nil, want error", addr)
		}
	}
}

func TestListenRejectsNonLoopback(t *testing.T) {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("not used")
	}
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", "192.168.1.10:0", "localhost:0"} {
		srv, err := Listen(Config{ListenAddr: addr, Dial: dial})
		if err == nil {
			_ = srv.Close()
			t.Errorf("Listen(%q) succeeded, want loopback error", addr)
		}
	}
	if srv, err := Listen(Config{ListenAddr: "127.0.0.1:0"}); err == nil {
		_ = srv.Close()
		t.Error("Listen without Dial succeeded, want error")
	}
}

// ---------------------------------------------------------------------------
// CONNECT end-to-end
// ---------------------------------------------------------------------------

func TestConnectIPv4EndToEnd(t *testing.T) {
	echoAddr := startEchoServer(t, "tcp4", "127.0.0.1:0")
	echoIP, echoPort := splitHostPort(t, echoAddr)

	srv := startProxy(t, "127.0.0.1:0", nil)
	c := dialProxy(t, srv.Addr().String())

	handshakeNoAuth(t, c)
	if _, err := c.Write(ipv4Request(cmdConnect, echoIP, echoPort)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	r := readReply(t, c)
	if r.rep != repSuccess {
		t.Fatalf("reply code = %d, want 0", r.rep)
	}
	if r.atyp != atypIPv4 {
		t.Fatalf("bound atyp = %d, want 1", r.atyp)
	}

	payload := bytes.Repeat([]byte("lumi-tsnet-echo-"), 4096) // 64 KiB
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload differs from sent payload")
	}

	// Half-close: the proxy must propagate FIN to the echo server, which
	// then closes, and the client should observe EOF.
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatal("client is not *net.TCPConn")
	}
	if err := tcp.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	_ = tcp.SetReadDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	if n, err := tcp.Read(one[:]); n != 0 || err != io.EOF {
		t.Fatalf("after half-close read = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestConnectIPv6EndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	echoAddr := ln.Addr().String()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	echoIP, echoPort := splitHostPort(t, echoAddr)
	srv := startProxy(t, "[::1]:0", nil)
	c := dialProxy(t, srv.Addr().String())

	handshakeNoAuth(t, c)
	if _, err := c.Write(ipv6Request(cmdConnect, echoIP, echoPort)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	r := readReply(t, c)
	if r.rep != repSuccess {
		t.Fatalf("reply code = %d, want 0", r.rep)
	}
	if r.atyp != atypIPv6 {
		t.Fatalf("bound atyp = %d, want 4 (IPv6)", r.atyp)
	}

	msg := []byte("hello over ipv6 tailnet")
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestConnectDomainEndToEnd(t *testing.T) {
	echoAddr := startEchoServer(t, "tcp4", "127.0.0.1:0")

	dialed := make(chan string, 1)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case dialed <- network + " " + address:
		default:
		}
		// Simulate MagicDNS resolution of the requested name to the echo
		// server; the proxy must hand us the untouched host:port string.
		var d net.Dialer
		return d.DialContext(ctx, "tcp", echoAddr)
	}
	srv := startProxy(t, "127.0.0.1:0", dial)
	c := dialProxy(t, srv.Addr().String())

	handshakeNoAuth(t, c)
	const wantAddr = "node-1.tailnet-demo.ts.net:4321"
	if _, err := c.Write(domainRequest(cmdConnect, "node-1.tailnet-demo.ts.net", 4321)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	r := readReply(t, c)
	if r.rep != repSuccess {
		t.Fatalf("reply code = %d, want 0", r.rep)
	}

	select {
	case got := <-dialed:
		if got != "tcp "+wantAddr {
			t.Fatalf("dial target = %q, want %q", got, "tcp "+wantAddr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial was never called")
	}

	msg := []byte("magicdns domain connect")
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

// ---------------------------------------------------------------------------
// Rejections & malformed handshakes
// ---------------------------------------------------------------------------

func TestUnsupportedCommandRejected(t *testing.T) {
	var dialCalls atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("must not dial")
	}
	srv := startProxy(t, "127.0.0.1:0", dial)
	c := dialProxy(t, srv.Addr().String())
	handshakeNoAuth(t, c)

	// BIND (0x02) is not supported; the proxy must answer 0x07 and close.
	if _, err := c.Write(ipv4Request(0x02, net.ParseIP("127.0.0.1"), 80)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	r := readReply(t, c)
	if r.rep != repCmdUnsup {
		t.Fatalf("reply code = %d, want %d", r.rep, repCmdUnsup)
	}
	assertClosed(t, c)
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("dial called %d times, want 0", got)
	}
}

func TestNoAcceptableAuthMethod(t *testing.T) {
	var dialCalls atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("must not dial")
	}
	srv := startProxy(t, "127.0.0.1:0", dial)

	c := dialProxy(t, srv.Addr().String())
	resp := sendGreeting(t, c, 0x02) // username/password only
	if resp != [2]byte{version5, methodNone} {
		t.Fatalf("greeting reply = %v, want [5 255]", resp)
	}
	assertClosed(t, c)

	// No-auth listed after another method must be selected.
	c2 := dialProxy(t, srv.Addr().String())
	resp2 := sendGreeting(t, c2, 0x01, 0x02, methodNoAu)
	if resp2 != [2]byte{version5, methodNoAu} {
		t.Fatalf("greeting reply = %v, want [5 0]", resp2)
	}
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("dial called %d times, want 0", got)
	}
}

func TestMalformedHandshakes(t *testing.T) {
	var dialCalls atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("must not dial")
	}
	srv := startProxy(t, "127.0.0.1:0", dial)

	type step struct {
		name string
		// pre-handshake bytes already exchanged before writing payload
		handshake bool
		write     []byte
		// expected reply code; -1 means "no reply, connection just closes"
		wantRep int
		// halfClose signals the write side to close after sending payload
		halfClose bool
	}
	cases := []step{
		{name: "wrong version", write: []byte{0x04, 0x01, 0x00}, wantRep: -1},
		{name: "zero methods", write: []byte{0x05, 0x00}, wantRep: int(methodNone)},
		{name: "truncated greeting", write: []byte{0x05}, halfClose: true, wantRep: -1},
		{name: "bad reserved byte", handshake: true, write: []byte{0x05, 0x01, 0x01, 0x01, 127, 0, 0, 1, 0, 80}, wantRep: int(repGeneral)},
		{name: "unsupported atyp", handshake: true, write: []byte{0x05, 0x01, 0x00, 0x05, 0x00, 0x00}, wantRep: int(repAddrTyp)},
		{name: "zero length domain", handshake: true, write: []byte{0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50}, wantRep: int(repGeneral)},
		{name: "domain with space", handshake: true, write: append([]byte{0x05, 0x01, 0x00, 0x03, 0x07}, append([]byte("bad host"), 0x00, 0x50)...), wantRep: int(repGeneral)},
		{name: "domain with NUL", handshake: true, write: append([]byte{0x05, 0x01, 0x00, 0x03, 0x03}, append([]byte{'a', 0x00, 'b'}, 0x00, 0x50)...), wantRep: int(repGeneral)},
		{name: "domain with trailing dot", handshake: true, write: append([]byte{0x05, 0x01, 0x00, 0x03, 0x0a}, append([]byte("echo.test."), 0x00, 0x50)...), wantRep: int(repGeneral)},
		{name: "port zero", handshake: true, write: []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00}, wantRep: int(repNotAllow)},
		{name: "truncated request", handshake: true, write: []byte{0x05, 0x01, 0x00, 0x01, 127, 0}, halfClose: true, wantRep: -1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dialProxy(t, srv.Addr().String())
			if tc.handshake {
				handshakeNoAuth(t, c)
			}
			if _, err := c.Write(tc.write); err != nil {
				t.Fatalf("write: %v", err)
			}
			if tc.halfClose {
				if tcp, ok := c.(*net.TCPConn); ok {
					_ = tcp.CloseWrite()
				}
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if tc.wantRep == -1 {
				assertClosed(t, c)
				return
			}
			if byte(tc.wantRep) == methodNone {
				// Method negotiation failure is a 2-byte reply, not a
				// full CONNECT reply.
				var mr [2]byte
				if _, err := io.ReadFull(c, mr[:]); err != nil {
					t.Fatalf("read method reply: %v", err)
				}
				if mr != [2]byte{version5, methodNone} {
					t.Fatalf("method reply = %v, want [5 255]", mr)
				}
				assertClosed(t, c)
				return
			}
			r := readReply(t, c)
			if int(r.rep) != tc.wantRep {
				t.Fatalf("reply code = %d, want %d", r.rep, tc.wantRep)
			}
			assertClosed(t, c)
		})
	}
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("dial called %d times across malformed handshakes, want 0", got)
	}
}

func TestDialFailureReplyCodes(t *testing.T) {
	cases := []struct {
		name    string
		dialErr error
		wantRep byte
	}{
		{name: "connection refused", dialErr: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, wantRep: repConnRef},
		{name: "timeout", dialErr: context.DeadlineExceeded, wantRep: repTTL},
		{name: "network unreachable", dialErr: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}, wantRep: repNetUnr},
		{name: "host unreachable", dialErr: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}, wantRep: repHostUnr},
		{name: "dns not found", dialErr: &net.DNSError{Err: "no such host", Name: "nope.ts.net", IsNotFound: true}, wantRep: repHostUnr},
		{name: "generic", dialErr: errors.New("boom"), wantRep: repGeneral},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				return nil, tc.dialErr
			}
			srv := startProxy(t, "127.0.0.1:0", dial)
			c := dialProxy(t, srv.Addr().String())
			handshakeNoAuth(t, c)
			if _, err := c.Write(ipv4Request(cmdConnect, net.ParseIP("100.64.0.1"), 443)); err != nil {
				t.Fatalf("write request: %v", err)
			}
			r := readReply(t, c)
			if r.rep != tc.wantRep {
				t.Fatalf("reply code = %d, want %d", r.rep, tc.wantRep)
			}
			assertClosed(t, c)
		})
	}
}

func TestDialReceivesContextAndNetwork(t *testing.T) {
	echoAddr := startEchoServer(t, "tcp4", "127.0.0.1:0")
	type call struct {
		network string
		address string
		hasHook bool
	}
	calls := make(chan call, 1)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, hasDeadline := ctx.Deadline()
		calls <- call{network: network, address: address, hasHook: hasDeadline}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", echoAddr)
	}
	srv := startProxy(t, "127.0.0.1:0", dial)
	c := dialProxy(t, srv.Addr().String())
	handshakeNoAuth(t, c)
	if _, err := c.Write(domainRequest(cmdConnect, "exit-node.example", 8080)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	r := readReply(t, c)
	if r.rep != repSuccess {
		t.Fatalf("reply code = %d, want 0", r.rep)
	}
	got := <-calls
	if got.network != "tcp" || got.address != "exit-node.example:8080" || !got.hasHook {
		t.Fatalf("dial call = %+v, want tcp exit-node.example:8080 with deadline", got)
	}
}

func TestCloseTerminatesActiveConnections(t *testing.T) {
	echoAddr := startEchoServer(t, "tcp4", "127.0.0.1:0")
	echoIP, echoPort := splitHostPort(t, echoAddr)

	srv, err := Listen(Config{ListenAddr: "127.0.0.1:0", Dial: (&net.Dialer{}).DialContext})
	if err != nil {
		t.Fatalf("socks.Listen: %v", err)
	}
	sockAddr := srv.Addr().String()

	c := dialProxy(t, sockAddr)
	handshakeNoAuth(t, c)
	if _, err := c.Write(ipv4Request(cmdConnect, echoIP, echoPort)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if r := readReply(t, c); r.rep != repSuccess {
		t.Fatalf("reply code = %d, want 0", r.rep)
	}
	if _, err := c.Write([]byte("still alive")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	buf := make([]byte, len("still alive"))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return within 3s; active connection not torn down")
	}

	// Closing again is a no-op.
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("expected client connection to be closed by proxy Close")
	}

	if c2, err := net.DialTimeout("tcp", sockAddr, 300*time.Millisecond); err == nil {
		_ = c2.Close()
		t.Fatal("proxy still accepts connections after Close")
	}
}

// net.Pipe has no CloseWrite. Give the relay a separate input to simulate
// the client sending FIN without losing its ability to receive a response.
func TestHalfCloseDrainsUntilIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, local := net.Pipe()
		upstream, remote := net.Pipe()
		defer client.Close()
		defer remote.Close()
		input, send := io.Pipe()
		defer input.Close()
		defer send.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			proxy(t.Context(), local, input, upstream)
		}()
		synctest.Wait()
		time.Sleep(5 * halfCloseIdle)
		if err := send.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for i := range 4 {
			time.Sleep(halfCloseIdle * 3 / 4)
			if _, err := remote.Write([]byte{byte(i)}); err != nil {
				t.Fatalf("active response closed early: %v", err)
			}
			var b [1]byte
			if _, err := io.ReadFull(client, b[:]); err != nil || b[0] != byte(i) {
				t.Fatalf("response = %v, %v", b, err)
			}
			synctest.Wait()
		}
		time.Sleep(halfCloseIdle - time.Second)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("closed before idle timeout")
		default:
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("silent upstream retained the relay")
		}
		assertClosed(t, client)
		assertClosed(t, remote)
	})
}

func TestHalfCloseReleasesBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, local := net.Pipe()
		upstream, remote := net.Pipe()
		defer client.Close()
		defer remote.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			proxy(t.Context(), local, strings.NewReader(""), upstream)
		}()
		synctest.Wait()
		if _, err := remote.Write([]byte("unread")); err != nil {
			t.Fatal(err)
		}
		// No client read: net.Pipe holds the response write indefinitely.
		select {
		case <-done:
		case <-time.After(2 * halfCloseIdle):
			t.Fatal("blocked write retained the relay")
		}
		assertClosed(t, client)
		assertClosed(t, remote)
	})
}

func TestCloseInterruptsHalfClosedSilentUpstream(t *testing.T) {
	upstream, remote := net.Pipe()
	defer remote.Close()
	srv := startProxy(t, "127.0.0.1:0", func(context.Context, string, string) (net.Conn, error) {
		return upstream, nil
	})
	c := dialProxy(t, srv.Addr().String())
	handshakeNoAuth(t, c)
	if _, err := c.Write(domainRequest(cmdConnect, "silent.test", 443)); err != nil {
		t.Fatal(err)
	}
	if r := readReply(t, c); r.rep != repSuccess {
		t.Fatalf("CONNECT failed: %d", r.rep)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server shutdown waited for the drain timeout")
	}
	assertClosed(t, remote)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.conns) != 0 {
		t.Fatalf("%d clients remained tracked", len(srv.conns))
	}
}

func TestValidDomain(t *testing.T) {
	valid := []string{"a", "echo.test", "node-1.tailnet.ts.net", "my_host.example", "a.b.c.d"}
	for _, d := range valid {
		if !validDomain([]byte(d)) {
			t.Errorf("validDomain(%q) = false, want true", d)
		}
	}
	invalid := []string{"", ".", ".a", "a.", "a..b", "bad host", "a/b", "a:80", "a\x00b", strings.Repeat("a", 254), "héllo"}
	for _, d := range invalid {
		if validDomain([]byte(d)) {
			t.Errorf("validDomain(%q) = true, want false", d)
		}
	}
}

func ExampleValidateLoopbackAddr() {
	fmt.Println(ValidateLoopbackAddr("127.0.0.1:1080"))
	fmt.Println(ValidateLoopbackAddr("0.0.0.0:1080") != nil)
	// Output:
	// <nil>
	// true
}
