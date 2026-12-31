// Package socks implements a small, dependency-free SOCKS5 proxy that only
// listens on loopback. It is used by lumi-tsnet to expose the embedded
// Tailscale userspace network stack to local processes (e.g. Rill's
// TAILSCALE outbound) without creating any system TUN interface.
//
// RFC 1928: no-authentication greeting, CONNECT, and source-pinned IPv4
// UDP ASSOCIATE (one IPv4 or domain target per Rill flow).
package socks

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	version5     = 0x05
	methodNoAu   = 0x00
	methodNone   = 0xFF
	cmdConnect   = 0x01
	cmdAssociate = 0x03
	atypIPv4     = 0x01
	atypDomain   = 0x03
	atypIPv6     = 0x04
	repSuccess   = 0x00
	repGeneral   = 0x01
	repNotAllow  = 0x02
	repNetUnr    = 0x03
	repHostUnr   = 0x04
	repConnRef   = 0x05
	repTTL       = 0x06
	repCmdUnsup  = 0x07
	repAddrTyp   = 0x08
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultDialTimeout      = 15 * time.Second
	maxDomainLength         = 253
)

// DialContext has the same shape as net.Dialer.DialContext and
// tsnet.Server.Dial, so the proxy can be backed by the embedded
// Tailscale network or by a plain dialer in tests.
type DialContext func(ctx context.Context, network, address string) (net.Conn, error)

// Config configures a proxy Server.
type Config struct {
	// ListenAddr is the loopback host:port to listen on, e.g.
	// "127.0.0.1:0" or "[::1]:0". Port 0 asks the OS for a free port.
	ListenAddr string
	// Dial opens the outbound connection. Required.
	Dial DialContext
	// HandshakeTimeout bounds the SOCKS5 handshake. Defaults to 10s.
	HandshakeTimeout time.Duration
	// DialTimeout bounds the outbound dial. Defaults to 15s.
	DialTimeout time.Duration
}

// Server is a loopback-only SOCKS5 proxy.
type Server struct {
	udpSlots         chan struct{}
	ln               net.Listener
	dial             DialContext
	handshakeTimeout time.Duration
	dialTimeout      time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
	served  chan struct{}
	closeMu sync.Once
}

// ValidateLoopbackAddr checks that addr is a host:port whose host is a
// numeric loopback IP literal (127.0.0.0/8 or ::1). Wildcard, LAN and
// unresolvable hostnames are rejected so the proxy can never be exposed
// beyond the local machine.
func ValidateLoopbackAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: expected host:port", addr)
	}
	if host == "" {
		return fmt.Errorf("address %q must specify a loopback IP, not all interfaces", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || ip.Is4In6() {
		return fmt.Errorf("address %q is not a loopback address (use 127.0.0.1:PORT or [::1]:PORT)", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port in address %q", addr)
	}
	return nil
}

// Listen binds a loopback listener and starts serving SOCKS5 connections.
func Listen(cfg Config) (*Server, error) {
	if cfg.Dial == nil {
		return nil, errors.New("socks: Dial is required")
	}
	if err := ValidateLoopbackAddr(cfg.ListenAddr); err != nil {
		return nil, fmt.Errorf("socks: %w", err)
	}
	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("socks: listen %s: %w", cfg.ListenAddr, err)
	}
	// Defense in depth: never keep serving if the OS handed us something
	// that is not loopback.
	if !addrIsLoopback(ln.Addr()) {
		ln.Close()
		return nil, fmt.Errorf("socks: listener %s is not loopback", ln.Addr())
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		udpSlots:         make(chan struct{}, 128),
		ln:               ln,
		dial:             cfg.Dial,
		handshakeTimeout: handshakeTimeout,
		dialTimeout:      dialTimeout,
		ctx:              ctx,
		cancel:           cancel,
		conns:            make(map[net.Conn]struct{}),
		served:           make(chan struct{}),
	}
	go s.serve()
	return s, nil
}

// Addr returns the actual bound listener address (useful with port 0).
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Close stops accepting connections, closes active client connections and
// waits for all handlers to finish.
func (s *Server) Close() error {
	var closeErr error
	s.closeMu.Do(func() {
		s.mu.Lock()
		s.closed = true
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()

		s.cancel()
		closeErr = s.ln.Close()
		for _, c := range conns {
			_ = c.Close()
		}
		s.wg.Wait()
		<-s.served
	})
	if errors.Is(closeErr, net.ErrClosed) {
		return nil
	}
	return closeErr
}

func (s *Server) serve() {
	defer close(s.served)
	var backoff time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else {
					backoff *= 2
				}
				if backoff > 200*time.Millisecond {
					backoff = 200 * time.Millisecond
				}
				time.Sleep(backoff)
				continue
			}
			return
		}
		backoff = 0
		if !addrIsLoopback(c.RemoteAddr()) {
			_ = c.Close()
			continue
		}
		if !s.track(c) {
			_ = c.Close()
			return
		}
		go func() {
			defer s.wg.Done()
			defer s.untrack(c)
			s.handle(c)
		}()
	}
}

// track registers a client connection unless the server is closing.
func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	_ = c.Close()
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func addrIsLoopback(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP != nil && tcp.IP.IsLoopback()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func (s *Server) handle(client net.Conn) {
	if err := client.SetDeadline(time.Now().Add(s.handshakeTimeout)); err != nil {
		return
	}
	br := bufio.NewReader(client)

	// --- Greeting -------------------------------------------------------
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != version5 {
		// Not SOCKS5: close silently.
		return
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = client.Write([]byte{version5, methodNone})
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == methodNoAu {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = client.Write([]byte{version5, methodNone})
		return
	}
	if _, err := client.Write([]byte{version5, methodNoAu}); err != nil {
		return
	}

	// --- Request --------------------------------------------------------
	var rh [4]byte
	if _, err := io.ReadFull(br, rh[:]); err != nil {
		return
	}
	if rh[0] != version5 || rh[2] != 0x00 {
		_ = writeReply(client, repGeneral, nil)
		return
	}
	cmd, atyp := rh[1], rh[3]
	if cmd == cmdAssociate {
		if atyp != atypIPv4 {
			_ = writeReply(client, repAddrTyp, nil)
			return
		}
		s.associate(client, br)
		return
	}
	if cmd != cmdConnect {
		_ = writeReply(client, repCmdUnsup, nil)
		return
	}

	var host string
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(b).String()
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(b).String()
	case atypDomain:
		lb, err := br.ReadByte()
		if err != nil {
			return
		}
		if lb == 0 {
			_ = writeReply(client, repGeneral, nil)
			return
		}
		domain := make([]byte, int(lb))
		if _, err := io.ReadFull(br, domain); err != nil {
			return
		}
		if !validDomain(domain) {
			_ = writeReply(client, repGeneral, nil)
			return
		}
		host = string(domain)
	default:
		_ = writeReply(client, repAddrTyp, nil)
		return
	}

	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])
	if port == 0 {
		_ = writeReply(client, repNotAllow, nil)
		return
	}

	address := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialCtx, cancel := context.WithTimeout(s.ctx, s.dialTimeout)
	upstream, err := s.dial(dialCtx, "tcp", address)
	cancel()
	// CONNECT is already parsed. A slow dial may outlast the greeting
	// deadline; give the reply its own bounded write, even on dial failure.
	if client.SetDeadline(time.Now().Add(s.handshakeTimeout)) != nil {
		if upstream != nil {
			_ = upstream.Close()
		}
		return
	}
	if err != nil || upstream == nil {
		if err == nil {
			err = errors.New("dial returned nil connection")
		}
		_ = writeReply(client, replyCodeForError(err), nil)
		return
	}
	if s.isClosed() {
		_ = upstream.Close()
		_ = writeReply(client, repGeneral, nil)
		return
	}
	if err := writeReply(client, repSuccess, upstream.LocalAddr()); err != nil {
		_ = upstream.Close()
		return
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		_ = upstream.Close()
		return
	}

	proxy(s.ctx, client, br, upstream)
}

// Match Rill's TCP drain policy. Full-duplex connections have no idle timer.
const halfCloseIdle = 60 * time.Second

type relayWriter struct {
	dst   io.Writer
	timer *atomic.Pointer[time.Timer]
}

func (w relayWriter) Write(p []byte) (int, error) {
	// A chunk just arrived. Bound a blocked write as well as a silent read.
	if t := w.timer.Load(); t != nil {
		t.Reset(halfCloseIdle)
	}
	n, err := w.dst.Write(p)
	if n > 0 {
		if t := w.timer.Load(); t != nil {
			t.Reset(halfCloseIdle)
		}
	}
	return n, err
}

func proxy(ctx context.Context, client net.Conn, clientReader io.Reader, upstream net.Conn) {
	shutdown := sync.OnceFunc(func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer shutdown()
	// Closing the client alone cannot wake a blocked read from tsnet.
	stop := context.AfterFunc(ctx, shutdown)
	defer stop()

	var timer atomic.Pointer[time.Timer]
	startDrain := sync.OnceFunc(func() {
		timer.Store(time.AfterFunc(halfCloseIdle, shutdown))
	})
	forward := func(dst net.Conn, src io.Reader) {
		// Hide WriterTo/ReaderFrom so all progress passes through relayWriter
		// and each direction holds only one small copy buffer while idle.
		_, err := io.CopyBuffer(relayWriter{dst, &timer}, struct{ io.Reader }{src}, make([]byte, 8*1024))
		if err != nil {
			shutdown()
			return
		}
		// Start before CloseWrite: even a peer without half-close support
		// may still have a valid response to send.
		startDrain()
		if hc, ok := dst.(interface{ CloseWrite() error }); ok {
			if err := hc.CloseWrite(); err != nil {
				shutdown()
			}
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { forward(upstream, clientReader) })
	forward(client, upstream)
	wg.Wait()
	if t := timer.Load(); t != nil {
		t.Stop()
	}
}

func writeReply(w io.Writer, rep byte, bound net.Addr) error {
	buf := make([]byte, 0, 22)
	buf = append(buf, version5, rep, 0x00)
	var ip net.IP
	var port int
	if tcp, ok := bound.(*net.TCPAddr); ok && tcp != nil {
		ip, port = tcp.IP, tcp.Port
	} else if udp, ok := bound.(*net.UDPAddr); ok && udp != nil {
		ip, port = udp.IP, udp.Port
	}
	if ip4 := ip.To4(); ip4 != nil {
		buf = append(buf, atypIPv4)
		buf = append(buf, ip4...)
	} else if ip16 := ip.To16(); ip16 != nil {
		buf = append(buf, atypIPv6)
		buf = append(buf, ip16...)
	} else {
		buf = append(buf, atypIPv4, 0, 0, 0, 0)
	}
	buf = append(buf, byte(port>>8), byte(port))
	_, err := w.Write(buf)
	return err
}

func replyCodeForError(err error) byte {
	switch {
	case err == nil:
		return repSuccess
	case errors.Is(err, context.DeadlineExceeded):
		return repTTL
	case errors.Is(err, context.Canceled):
		return repGeneral
	case errors.Is(err, syscall.ECONNREFUSED):
		return repConnRef
	case errors.Is(err, syscall.ENETUNREACH):
		return repNetUnr
	case errors.Is(err, syscall.EHOSTUNREACH):
		return repHostUnr
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return repHostUnr
	}
	return repGeneral
}

// validDomain accepts conservative ASCII hostnames: letters, digits, '-',
// '_' and single dots, 1..253 bytes. Anything else (NULs, whitespace,
// slashes, port separators) is rejected to keep the dial address unambiguous.
func validDomain(b []byte) bool {
	if len(b) == 0 || len(b) > maxDomainLength {
		return false
	}
	if b[0] == '.' || b[len(b)-1] == '.' {
		return false
	}
	prevDot := false
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			prevDot = false
		case c == '.':
			if prevDot {
				return false
			}
			prevDot = true
		default:
			return false
		}
	}
	return true
}
