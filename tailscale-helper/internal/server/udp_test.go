package server

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestTailnetUDPUsesOnlyMatchingDNSAnswers(t *testing.T) {
	q := dnsmessage.MustNewName("device.ts.net.")
	alias := dnsmessage.MustNewName("alias.ts.net.")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: q, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("other.ts.net."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{100, 69, 1, 4}}},
			{Header: dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{100, 70, 1, 2}}},
			{Header: dnsmessage.ResourceHeader{Name: q, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
		},
	}
	resolve := func() (netip.Addr, error) {
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return tailnetA("device.ts.net", wire)
	}
	if ip, err := resolve(); err != nil || ip != netip.MustParseAddr("100.70.1.2") {
		t.Fatalf("resolved %v: %v", ip, err)
	}
	msg.Truncated = true
	if _, err := resolve(); err == nil {
		t.Fatal("accepted truncated response")
	}
	msg.Truncated = false
	msg.Answers = msg.Answers[:2]
	if _, err := resolve(); err == nil {
		t.Fatal("accepted unrelated answer")
	}
}

func TestTailnetUDPFiltersForeignSource(t *testing.T) {
	bind := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	peer, foreign := bind(), bind()
	c := &tailnetUDP{bind(), peer.LocalAddr().(*net.UDPAddr)}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	n, src, err := peer.ReadFrom(b[:])
	if err != nil || string(b[:n]) != "ping" {
		t.Fatalf("missing request: %v", err)
	}
	if _, err := foreign.WriteTo([]byte("wrong"), src); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteTo([]byte("pong"), src); err != nil {
		t.Fatal(err)
	}
	n, err = c.Read(b[:])
	if err != nil || string(b[:n]) != "pong" {
		t.Fatalf("bad reply %q: %v", b[:n], err)
	}
}
