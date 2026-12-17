package rilldns

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"nexa-core/internal/model"
)

func TestValidate(t *testing.T) {
	for input, target := range map[string]string{
		"":                        "dns.google:443",
		"https://dns.test:8443/q": "dns.test:8443",
		"192.0.2.1":               "192.0.2.1:53",
		"192.0.2.2:5353":          "192.0.2.2:5353",
		"tcp://[2001:db8::1]:53":  "[2001:db8::1]:53",
		"2001:db8::2":             "[2001:db8::2]:53",
	} {
		c, err := parseConfig(model.DnsConfig{RemoteServer: input, DirectServer: "ignored"})
		if err != nil || c.target != target {
			t.Fatalf("%q: target %q, err %v", input, c.target, err)
		}
	}
	for _, input := range []string{"dns.test:53", "tcp://dns.test:53", "udp://192.0.2.1", "http://dns.test/q", "https://", "https://user@dns.test/q", "https://dns.test:65536", "192.0.2.1:0"} {
		if Validate(model.DnsConfig{RemoteServer: input}) == nil {
			t.Errorf("accepted %q", input)
		}
	}
	for _, cfg := range []model.DnsConfig{{Strategy: "invalid"}, {Hosts: []string{"x=bad"}}, {Hosts: []string{"=::1"}}} {
		if Validate(cfg) == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	if s, err := Start(model.DnsConfig{}, 1080, "0.0.0.0:0"); err == nil {
		s.Close()
		t.Fatal("accepted wildcard bind")
	}
}

func startTest(t *testing.T, cfg model.DnsConfig, port int) *Server {
	t.Helper()
	s, err := Start(cfg, port, ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if host, port, err := net.SplitHostPort(s.Addr()); err != nil || host != "127.0.0.1" || port == "0" {
		t.Fatalf("bad address %s", s.Addr())
	}
	return s
}

func query(t *testing.T, s *Server, network string, typ uint16) *dns.Msg {
	t.Helper()
	client := dns.Client{Net: network, Timeout: 2 * time.Second}
	q := new(dns.Msg).SetQuestion("Example.test.", typ)
	r, _, err := client.Exchange(q, s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if !r.Response || r.Id != q.Id || len(r.Question) != 1 || r.Question[0] != q.Question[0] {
		t.Fatalf("invalid response %v", r)
	}
	return r
}

func TestHosts(t *testing.T) {
	for _, strategy := range []string{"", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"} {
		s := startTest(t, model.DnsConfig{Strategy: strategy, Hosts: []string{" example.TEST = 192.0.2.1", "example.test.=2001:db8::1"}}, 1)
		for _, network := range []string{"udp", "tcp"} {
			for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
				r := query(t, s, network, typ)
				blocked := strategy == "ipv4_only" && typ == dns.TypeAAAA || strategy == "ipv6_only" && typ == dns.TypeA
				if r.Rcode != dns.RcodeSuccess || (blocked && len(r.Answer) != 0) || (!blocked && len(r.Answer) != 1) {
					t.Fatalf("%s %s: %v", strategy, network, r)
				}
				if !blocked && (typ == dns.TypeA && r.Answer[0].(*dns.A).A.String() != "192.0.2.1" || typ == dns.TypeAAAA && r.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::1") {
					t.Fatalf("wrong host: %v", r)
				}
			}
		}
	}
}

// fakeSOCKS terminates one tunnel locally. It never connects to the target.
func fakeSOCKS(t *testing.T, target string, serve func(net.Conn) error) int {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if err := handshake(c, target); err != nil {
			done <- err
			return
		}
		done <- serve(c)
	}()
	t.Cleanup(func() {
		l.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return l.Addr().(*net.TCPAddr).Port
}

func handshake(c net.Conn, target string) error {
	var buf [260]byte
	if _, err := io.ReadFull(c, buf[:3]); err != nil || string(buf[:3]) != "\x05\x01\x00" {
		return fmt.Errorf("invalid SOCKS greeting: %v", err)
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, buf[:4]); err != nil || string(buf[:3]) != "\x05\x01\x00" {
		return fmt.Errorf("invalid CONNECT: %v", err)
	}
	kind, n := buf[3], 4
	switch kind {
	case 1:
	case 3:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return err
		}
		n = int(buf[0])
	default:
		return fmt.Errorf("unexpected address type %d", kind)
	}
	if _, err := io.ReadFull(c, buf[:n+2]); err != nil {
		return err
	}
	host := string(buf[:n])
	if kind == 1 {
		host = net.IP(buf[:n]).String()
	}
	if got := fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(buf[n:])); got != target {
		return fmt.Errorf("SOCKS target %q, want %q", got, target)
	}
	_, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	return err
}

func TestSOCKSForward(t *testing.T) {
	for _, mode := range []string{"ok", "id", "question", "oversize", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			port := fakeSOCKS(t, "192.0.2.1:5353", func(c net.Conn) error {
				wire, err := readFrame(c)
				if err != nil {
					return err
				}
				var q dns.Msg
				if err := q.Unpack(wire); err != nil {
					return err
				}
				r := new(dns.Msg).SetReply(&q)
				switch mode {
				case "id":
					r.Id++
				case "question":
					r.Question[0].Name = "other.test."
				case "oversize":
					return binary.Write(c, binary.BigEndian, uint16(maxPacket+1))
				case "disconnect":
					return nil
				}
				r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 7)}}
				wire, err = r.Pack()
				if err != nil {
					return err
				}
				return writeFrame(c, wire)
			})
			s := startTest(t, model.DnsConfig{RemoteServer: "tcp://192.0.2.1:5353"}, port)
			r := query(t, s, "udp", dns.TypeA)
			if mode == "ok" {
				if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.7" {
					t.Fatal(r)
				}
			} else if r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
				t.Fatal(r)
			}
		})
	}
}

func TestDefaultUsesRemoteHostname(t *testing.T) {
	port := fakeSOCKS(t, "dns.google:443", func(c net.Conn) error {
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 22 {
			return fmt.Errorf("expected TLS handshake: %v", err)
		}
		return nil
	})
	s := startTest(t, model.DnsConfig{}, port)
	if r := query(t, s, "tcp", dns.TypeAAAA); r.Rcode != dns.RcodeServerFailure {
		t.Fatal(r)
	}
}

func TestCloseInterruptsConnections(t *testing.T) {
	ready := make(chan struct{})
	port := fakeSOCKS(t, "192.0.2.1:53", func(c net.Conn) error {
		if _, err := readFrame(c); err != nil {
			return err
		}
		close(ready)
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			return fmt.Errorf("expected upstream EOF: %v", err)
		}
		return nil
	})
	s := startTest(t, model.DnsConfig{RemoteServer: "192.0.2.1"}, port)
	client, err := net.DialTimeout("tcp4", s.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	q, _ := new(dns.Msg).SetQuestion("example.test.", dns.TypeA).Pack()
	if err := writeFrame(client, q); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream query not received")
	}
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		if err != nil || s.Close() != nil {
			t.Fatal("close failed")
		}
	case <-time.After(time.Second):
		t.Fatal("close blocked")
	}
}
