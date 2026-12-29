package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Rill binds before ASSOCIATE. Never learn the UDP sender from the first
// datagram: another local socket could otherwise claim the association.
func (s *Server) associate(client net.Conn, br io.Reader) {
	var request [6]byte
	if _, err := io.ReadFull(br, request[:]); err != nil {
		return
	}
	ip := netip.AddrFrom4([4]byte(request[:4]))
	src := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(request[4:]))
	peer, ok := client.RemoteAddr().(*net.TCPAddr)
	if !ok || !ip.IsLoopback() || src.Port() == 0 || ip != peer.AddrPort().Addr().Unmap() {
		_ = writeReply(client, repNotAllow, nil)
		return
	}
	select {
	case s.udpSlots <- struct{}{}:
		defer func() { <-s.udpSlots }()
	default:
		_ = writeReply(client, repGeneral, nil)
		return
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: client.LocalAddr().(*net.TCPAddr).IP})
	if err != nil {
		_ = writeReply(client, repGeneral, nil)
		return
	}
	defer relay.Close()
	if writeReply(client, repSuccess, relay.LocalAddr()) != nil || client.SetDeadline(time.Time{}) != nil {
		return
	}

	ctx, cancel := context.WithCancel(s.ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = relay.Close()
	})
	wg.Go(func() {
		var b [1]byte
		_, _ = br.Read(b[:]) // EOF or unexpected data both terminate the association.
		cancel()
	})
	const idle = 90 * time.Second
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	var upstream net.Conn
	var header []byte
	buf := make([]byte, 65535)
	for {
		n, from, err := relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if from != src {
			continue
		}
		if upstream == nil {
			address, size := udpTarget(buf[:n])
			if size == 0 {
				continue
			}
			dialCtx, stop := context.WithTimeout(ctx, s.dialTimeout)
			upstream, err = s.dial(dialCtx, "udp4", address)
			stop()
			if err != nil || upstream == nil {
				return
			}
			context.AfterFunc(ctx, func() { _ = upstream.Close() })
			header = bytes.Clone(buf[:size])
			wg.Go(func() {
				defer cancel()
				response := make([]byte, len(header)+65535)
				copy(response, header)
				for {
					n, err := upstream.Read(response[len(header):])
					if err != nil {
						return
					}
					if n+len(header) > 65507 {
						continue // cannot encapsulate without SOCKS fragmentation
					}
					if _, err := relay.WriteToUDPAddrPort(response[:len(header)+n], src); err != nil {
						return
					}
					timer.Reset(idle)
				}
			})
		}
		if !bytes.HasPrefix(buf[:n], header) || ctx.Err() != nil {
			continue
		}
		if _, err := upstream.Write(buf[len(header):n]); err != nil {
			return
		}
		timer.Reset(idle)
	}
}

// udpTarget returns the dial address and length of the immutable SOCKS
// datagram prefix. Reject RSV, fragments, zero ports and ambiguous names.
func udpTarget(p []byte) (string, int) {
	if len(p) < 7 || p[0] != 0 || p[1] != 0 || p[2] != 0 {
		return "", 0
	}
	var host string
	var end int
	switch p[3] {
	case atypIPv4:
		if len(p) < 10 {
			return "", 0
		}
		end = 8
		host = netip.AddrFrom4([4]byte(p[4:8])).String()
	case atypDomain:
		end = 5 + int(p[4])
		if len(p) < end+2 || !validDomain(p[5:end]) {
			return "", 0
		}
		host = string(p[5:end])
	default:
		return "", 0
	}
	port := binary.BigEndian.Uint16(p[end:])
	if port == 0 {
		return "", 0
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), end + 2
}
