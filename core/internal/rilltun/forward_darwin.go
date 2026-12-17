//go:build with_gvisor && !ios

package rilltun

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const handshakeTimeout = 10 * time.Second

// Only numeric loopback endpoints may cross from netstack to host sockets.
func (s *Service) dial(network string, addr netip.AddrPort) (net.Conn, error) {
	if !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return nil, net.InvalidAddrError(addr.String())
	}
	d := net.Dialer{Timeout: handshakeTimeout}
	return d.DialContext(s.ctx, network, addr.String())
}

func (s *Service) forward(client net.Conn, dst netip.AddrPort, datagram bool) {
	defer client.Close()
	defer context.AfterFunc(s.ctx, func() { client.Close() })()
	isDNS := dst.Port() == 53 && s.dns.IsValid()
	addr, network := s.mixed, "tcp"
	if isDNS {
		addr = s.dns
		if datagram {
			network = "udp"
		}
	}
	peer, err := s.dial(network, addr)
	if err != nil {
		return
	}
	defer peer.Close()
	defer context.AfterFunc(s.ctx, func() { peer.Close() })()
	if isDNS {
		if datagram {
			relayUDP(client, peer, nil, nil)
		} else {
			relayTCP(client, peer)
		}
		return
	}
	cmd := byte(socks5.CommandConnect)
	if datagram {
		cmd = socks5.CommandUDPAssociate
	}
	peer.SetDeadline(time.Now().Add(handshakeTimeout))
	target := M.SocksaddrFromNetIP(dst)
	resp, err := socks.ClientHandshake5(peer, cmd, target, "", "")
	if err != nil {
		return
	}
	peer.SetDeadline(time.Time{})
	if !datagram {
		relayTCP(client, peer)
		return
	}

	// Never resolve a relay hostname or trust an off-host BND.ADDR.
	bind := resp.Bind
	if !bind.Addr.IsValid() || bind.Fqdn != "" {
		return
	}
	if bind.Addr.IsUnspecified() {
		bind.Addr = s.mixed.Addr()
	}
	relay, err := s.dial("udp", bind.AddrPort())
	if err != nil {
		return
	}
	defer relay.Close()
	var prefix bytes.Buffer
	prefix.Write([]byte{0, 0, 0}) // RSV, FRAG=0
	if M.SocksaddrSerializer.WriteAddrPort(&prefix, target) != nil {
		return
	}
	relayUDP(client, relay, peer, prefix.Bytes())
}

func relayTCP(a, b net.Conn) {
	var wg sync.WaitGroup
	copyStream := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if w, ok := dst.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
				return
			}
		}
		a.Close()
		b.Close()
	}
	wg.Go(func() { copyStream(a, b) })
	copyStream(b, a)
	wg.Wait()
}

// Each association serves exactly one 4-tuple. Matching the entire response
// prefix rejects fragments, nonzero RSV and replies for other destinations.
func relayUDP(client, relay, control net.Conn, prefix []byte) {
	var wg sync.WaitGroup
	stop := func() {
		client.Close()
		relay.Close()
		if control != nil {
			control.Close()
		}
	}
	if control != nil {
		wg.Go(func() {
			var b [1]byte
			control.Read(b[:])
			stop()
		})
	}
	refresh := func() {
		deadline := time.Now().Add(time.Minute)
		client.SetDeadline(deadline)
		relay.SetDeadline(deadline)
	}
	refresh()
	pump := func(dst, src net.Conn, outgoing bool) {
		defer stop()
		buf := make([]byte, 65535+len(prefix))
		start := 0
		if outgoing {
			start = copy(buf, prefix)
		}
		for {
			n, err := src.Read(buf[start:])
			if err != nil {
				return
			}
			payload := buf[:start+n]
			if !outgoing {
				var ok bool
				payload, ok = bytes.CutPrefix(payload, prefix)
				if !ok {
					continue
				}
			}
			refresh()
			if _, err := dst.Write(payload); err != nil {
				return
			}
		}
	}
	wg.Go(func() { pump(client, relay, false) })
	pump(relay, client, true)
	wg.Wait()
}
