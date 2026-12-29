package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tsnet"
)

// tsnet v1.106.7 Dial uses a system socket for destinations without a
// matching peer. Bind a userspace-only packet socket instead: losing the
// exit node or a subnet route must never send a datagram via the host.
func dialTailnetUDP(ctx context.Context, ts *tsnet.Server, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return nil, errors.New("invalid UDP port")
	}
	src, _ := ts.TailscaleIPs()
	if !src.Is4() {
		return nil, errors.New("tailnet IPv4 not ready")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Unlike LookupIP, QueryDNS does not retry against the host resolver.
		lc, err := ts.LocalClient()
		if err != nil {
			return nil, err
		}
		wire, _, err := lc.QueryDNS(ctx, host, "A")
		if err != nil {
			return nil, err
		}
		ip, err = tailnetA(host, wire)
		if err != nil {
			return nil, err
		}
	}
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip == src {
		return nil, errors.New("invalid tailnet UDP destination")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pc, err := ts.ListenPacket("udp4", netip.AddrPortFrom(src, 0).String())
	if err != nil {
		return nil, err
	}
	return &tailnetUDP{pc, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(p)))}, nil
}

func tailnetA(host string, wire []byte) (netip.Addr, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil {
		return netip.Addr{}, err
	}
	name := host + "."
	if !msg.Response || msg.Truncated || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Questions) != 1 ||
		msg.Questions[0].Type != dnsmessage.TypeA || msg.Questions[0].Class != dnsmessage.ClassINET ||
		!strings.EqualFold(name, msg.Questions[0].Name.String()) {
		return netip.Addr{}, errors.New("invalid tailnet DNS reply")
	}
	for range 16 {
		next := ""
		for _, rr := range msg.Answers {
			if rr.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(rr.Header.Name.String(), name) {
				continue
			}
			switch body := rr.Body.(type) {
			case *dnsmessage.AResource:
				return netip.AddrFrom4(body.A), nil
			case *dnsmessage.CNAMEResource:
				next = body.CNAME.String()
			}
		}
		if next == "" {
			break
		}
		name = next
	}
	return netip.Addr{}, errors.New("no tailnet IPv4 answer")
}

// Present connected UDP semantics and discard packets from unrelated peers.
type tailnetUDP struct {
	net.PacketConn
	dst *net.UDPAddr
}

func (c *tailnetUDP) RemoteAddr() net.Addr        { return c.dst }
func (c *tailnetUDP) Write(p []byte) (int, error) { return c.WriteTo(p, c.dst) }
func (c *tailnetUDP) Read(p []byte) (int, error) {
	for {
		n, from, err := c.ReadFrom(p)
		if err != nil {
			return 0, err
		}
		if addr, ok := from.(*net.UDPAddr); ok && addr.IP.Equal(c.dst.IP) && addr.Port == c.dst.Port {
			return n, nil
		}
	}
}
