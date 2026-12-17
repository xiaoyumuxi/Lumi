package rilldns

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func (s *Server) answer(packet []byte, udp bool) []byte {
	var req dns.Msg
	if len(packet) < 12 || packet[2]&0x80 != 0 {
		return nil
	}
	if binary.BigEndian.Uint16(packet[4:]) != 1 || req.Unpack(packet) != nil || len(req.Question) != 1 || req.Opcode != dns.OpcodeQuery {
		bad := &dns.Msg{MsgHdr: dns.MsgHdr{Id: binary.BigEndian.Uint16(packet), Response: true, Rcode: dns.RcodeFormatError}}
		wire, _ := bad.Pack()
		return wire
	}
	resp := s.local(&req)
	if resp == nil {
		resp = s.exchange(&req, packet)
	}
	if resp != nil {
		limit := maxPacket
		if udp {
			limit = dns.MinMsgSize
			if opt := req.IsEdns0(); opt != nil {
				limit = min(maxUDP, max(limit, int(opt.UDPSize())))
			}
			resp.Truncate(limit)
		}
		resp.Compress = true
		if wire, err := resp.Pack(); err == nil && len(wire) <= limit {
			return wire
		}
	}
	wire, _ := new(dns.Msg).SetRcode(&req, dns.RcodeServerFailure).Pack()
	return wire
}

func (s *Server) local(req *dns.Msg) *dns.Msg {
	q := req.Question[0]
	if q.Qclass != dns.ClassINET || (q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA) {
		return nil
	}
	resp := new(dns.Msg).SetReply(req)
	resp.RecursionAvailable = true
	if (s.strategy == "ipv4_only" && q.Qtype == dns.TypeAAAA) || (s.strategy == "ipv6_only" && q.Qtype == dns.TypeA) {
		return resp
	}
	ips, found := s.hosts[dns.CanonicalName(q.Name)]
	if !found {
		return nil
	}
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
	for _, ip := range ips {
		if ip.Is4() && q.Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: hdr, A: ip.AsSlice()})
		} else if ip.Is6() && q.Qtype == dns.TypeAAAA {
			resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: hdr, AAAA: ip.AsSlice()})
		}
	}
	return resp
}

func (s *Server) exchange(req *dns.Msg, packet []byte) *dns.Msg {
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	// The target (including any hostname) is only ever passed to SOCKS.
	conn, err := s.dialer.DialContext(ctx, "tcp", s.target)
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	var wire []byte
	if s.doh != "" {
		wire, err = exchangeHTTPS(ctx, tunnelTransport(conn), s.doh, packet)
	} else if err = writeFrame(conn, packet); err == nil {
		wire, err = readFrame(conn)
	}
	var resp dns.Msg
	if err != nil || len(wire) < 12 || len(wire) > maxPacket || binary.BigEndian.Uint16(wire[4:]) != 1 || resp.Unpack(wire) != nil ||
		!resp.Response || resp.Id != req.Id || resp.Opcode != req.Opcode || resp.Truncated || len(resp.Question) != 1 {
		return nil
	}
	got, want := resp.Question[0], req.Question[0]
	if got.Qtype != want.Qtype || got.Qclass != want.Qclass || !strings.EqualFold(got.Name, want.Name) {
		return nil
	}
	return &resp
}

const dnsMedia = "application/dns-message"

// Transport verifies TLS against the URL hostname, but can only use the
// already connected SOCKS tunnel.
func tunnelTransport(conn net.Conn) *http.Transport {
	return &http.Transport{
		DialContext:            func(context.Context, string, string) (net.Conn, error) { return conn, nil },
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxPacket,
		TLSHandshakeTimeout:    4 * time.Second,
	}
}

func exchangeHTTPS(ctx context.Context, transport *http.Transport, endpoint string, packet []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packet))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dnsMedia)
	req.Header.Set("Accept", dnsMedia)
	// RoundTrip never follows redirects.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != dnsMedia || resp.StatusCode != http.StatusOK || resp.ContentLength > maxPacket {
		return nil, fmt.Errorf("invalid DNS HTTPS response")
	}
	wire, err := io.ReadAll(io.LimitReader(resp.Body, maxPacket+1))
	if len(wire) > maxPacket {
		return nil, fmt.Errorf("DNS HTTPS response exceeds %d bytes", maxPacket)
	}
	return wire, err
}
