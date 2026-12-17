package rilldns

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/proxy"
	"nexa-core/internal/model"
)

const (
	maxPacket = 16384
	maxUDP    = 4096
	timeout   = 5 * time.Second
)

type Server struct {
	config
	ctx    context.Context
	cancel context.CancelFunc
	dialer proxy.ContextDialer
	tcp    net.Listener
	udp    *net.UDPConn
	once   sync.Once
	wg     sync.WaitGroup
}

// Start binds both transports to the same IPv4 loopback port.
func Start(cfg model.DnsConfig, mixedPort int, addr string) (*Server, error) {
	c, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || (host != "" && host != "127.0.0.1") || !validPort(port, true) {
		return nil, fmt.Errorf("invalid loopback DNS address %q", addr)
	}
	if mixedPort < 1 || mixedPort > 65535 {
		return nil, fmt.Errorf("invalid mixed port %d", mixedPort)
	}
	d, err := proxy.SOCKS5("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort)), nil, &net.Dialer{})
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, err
	}
	bound := tcp.Addr().(*net.TCPAddr)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bound.IP, Port: bound.Port})
	if err != nil {
		tcp.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{config: c, ctx: ctx, cancel: cancel, dialer: d.(proxy.ContextDialer), tcp: tcp, udp: udp}
	s.wg.Go(s.serveTCP)
	s.wg.Go(s.serveUDP)
	return s, nil
}

func (s *Server) Addr() string { return s.tcp.Addr().String() }

func (s *Server) Close() error {
	s.once.Do(func() {
		s.cancel()
		s.tcp.Close()
		s.udp.Close()
		s.wg.Wait()
	})
	return nil
}

func (s *Server) serveTCP() {
	slots := make(chan struct{}, 64)
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			s.wg.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(s.ctx, func() { conn.Close() })
				defer stop()
				for {
					conn.SetReadDeadline(time.Now().Add(timeout))
					packet, err := readFrame(conn)
					if err != nil {
						return
					}
					response := s.answer(packet, false)
					conn.SetWriteDeadline(time.Now().Add(timeout))
					if response == nil || writeFrame(conn, response) != nil {
						return
					}
				}
			})
		default:
			conn.Close()
		}
	}
}

func (s *Server) serveUDP() {
	slots := make(chan struct{}, 64)
	buf := make([]byte, maxUDP+1)
	for {
		n, peer, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n > maxUDP {
			continue
		}
		select {
		case slots <- struct{}{}:
			packet := append([]byte(nil), buf[:n]...)
			s.wg.Go(func() {
				defer func() { <-slots }()
				if response := s.answer(packet, true); response != nil {
					s.udp.WriteToUDPAddrPort(response, peer)
				}
			})
		default:
			// Drop excess datagrams rather than queueing unbounded work.
		}
	}
}

func readFrame(r io.Reader) ([]byte, error) {
	var size uint16
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size < 12 || size > maxPacket {
		return nil, fmt.Errorf("invalid DNS frame length %d", size)
	}
	packet := make([]byte, size)
	_, err := io.ReadFull(r, packet)
	return packet, err
}

func writeFrame(w io.Writer, packet []byte) error {
	_, err := w.Write(binary.BigEndian.AppendUint16(nil, uint16(len(packet))))
	if err != nil {
		return err
	}
	_, err = w.Write(packet)
	return err
}
