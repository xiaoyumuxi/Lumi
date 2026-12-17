//go:build with_gvisor && !ios

package rilltun

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func closeBounded(t *testing.T, s *Service) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		check(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not stop the stack")
	}
}

// A second, client-side netstack drives real IP packets over a local
// datagram socketpair. Neither documentation address exists on the host.
func pair(t *testing.T, port int, dns string) (*Service, *stack.Stack) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	check(t, err)
	t.Cleanup(func() { unix.Close(fds[0]) })
	flags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFL, 0)
	check(t, err)
	link := channel.New(64, 1500, "")
	ip, err := tun.NewGVisorStack(link)
	check(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	client := &Service{ctx: ctx, cancel: cancel, fd: fds[1], link: link, ip: ip}
	t.Cleanup(func() { closeBounded(t, client) })
	for _, addr := range []string{"192.0.2.10", "2001:db8::10"} {
		a := netip.MustParseAddr(addr)
		proto := header.IPv4ProtocolNumber
		if a.Is6() {
			proto = header.IPv6ProtocolNumber
		}
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
		if e := ip.AddProtocolAddress(tun.DefaultNIC, pa, stack.AddressProperties{}); e != nil {
			t.Fatal(e)
		}
	}
	s, err := Start(fds[0], 1500, port, dns)
	check(t, err)
	t.Cleanup(func() {
		closeBounded(t, s)
		got, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFL, 0)
		check(t, err)
		if flags != got {
			t.Fatal("original descriptor flags changed")
		}
	})
	client.pumps.Go(func() { client.readFrames(1500) })
	client.pumps.Go(client.writeFrames)
	return s, ip
}

func fakeMixed(c net.Conn, u *net.UDPConn, udp bool, dst netip.AddrPort) error {
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(c, greeting); err != nil {
		return err
	}
	if !bytes.Equal(greeting, []byte{5, 1, 0}) {
		return fmt.Errorf("greeting %x", greeting)
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return err
	}
	cmd := byte(1)
	if udp {
		cmd = 3
	}
	if req[0] != 5 || req[1] != cmd || req[2] != 0 || (req[3] != 1 && req[3] != 4) {
		return fmt.Errorf("request %x", req)
	}
	n := 6
	if req[3] == 4 {
		n = 18
	}
	addr := make([]byte, n)
	if _, err := io.ReadFull(c, addr); err != nil {
		return err
	}
	want := binary.BigEndian.AppendUint16(dst.Addr().AsSlice(), dst.Port())
	if !udp && !bytes.Equal(addr, want) {
		return fmt.Errorf("CONNECT %x", addr)
	}
	port := uint16(u.LocalAddr().(*net.UDPAddr).Port)
	_, err := c.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, port))
	return err
}

func echo(c net.Conn, u *net.UDPConn, udp, dns bool, dst netip.AddrPort) error {
	if c != nil {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if !dns {
		if err := fakeMixed(c, u, udp, dst); err != nil {
			return err
		}
	}
	if !udp {
		_, err := io.Copy(c, c)
		return err
	}
	buf := make([]byte, 1500)
	n, src, err := u.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if !dns {
		prefix := append([]byte{0, 0, 0, 4}, dst.Addr().AsSlice()...)
		prefix = binary.BigEndian.AppendUint16(prefix, dst.Port())
		if !bytes.HasPrefix(buf[:n], prefix) {
			return fmt.Errorf("UDP frame %x", buf[:n])
		}
		bad := bytes.Clone(buf[:n])
		bad[2], bad[n-1] = 1, '!'
		if _, err = u.WriteToUDP(bad, src); err != nil {
			return err
		}
	}
	if _, err = u.WriteToUDP(buf[:n], src); err != nil || dns {
		return err
	}
	_, err = c.Read(buf)
	if err != io.EOF {
		return fmt.Errorf("association did not close: %v", err)
	}
	return nil
}

func TestPacketPath(t *testing.T) {
	for _, tc := range []struct {
		name     string
		udp, dns bool
	}{
		{"connect", false, false}, {"associate", true, false}, {"dnsTCP", false, true}, {"dnsUDP", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer ln.Close()
			u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer u.Close()
			deadline := time.Now().Add(5 * time.Second)
			ln.SetDeadline(deadline)
			u.SetDeadline(deadline)
			port := ln.Addr().(*net.TCPAddr).Port
			dns := ""
			dst := netip.MustParseAddrPort("198.51.100.9:443")
			proto := header.IPv4ProtocolNumber
			if tc.udp {
				dst = netip.MustParseAddrPort("[2001:db8::9]:443")
				proto = header.IPv6ProtocolNumber
			}
			if tc.dns {
				dst = netip.AddrPortFrom(dst.Addr(), 53)
				dns = ln.Addr().String()
				if tc.udp {
					dns = u.LocalAddr().String()
				}
				unused, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				check(t, err)
				defer unused.Close()
				port = unused.Addr().(*net.TCPAddr).Port
				if tc.udp && port == u.LocalAddr().(*net.UDPAddr).Port {
					port = ln.Addr().(*net.TCPAddr).Port
				}
			}
			s, ip := pair(t, port, dns)
			done := make(chan error, 1)
			go func() {
				var c net.Conn
				if !tc.udp || !tc.dns {
					conn, e := ln.Accept()
					if e != nil {
						done <- e
						return
					}
					c = conn
				}
				done <- echo(c, u, tc.udp, tc.dns, dst)
			}()
			remote := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tcpip.AddrFromSlice(dst.Addr().AsSlice()), Port: dst.Port()}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			var c net.Conn
			if tc.udp {
				c, err = gonet.DialUDP(ip, nil, &remote, proto)
			} else {
				c, err = gonet.DialContextTCP(ctx, ip, remote, proto)
			}
			check(t, err)
			defer c.Close()
			check(t, c.SetDeadline(deadline))
			msg := []byte("Lumi")
			_, err = c.Write(msg)
			check(t, err)
			got := make([]byte, len(msg))
			_, err = io.ReadFull(c, got)
			check(t, err)
			if !bytes.Equal(got, msg) {
				t.Fatalf("reply %x", got)
			}
			closeBounded(t, s)
			select {
			case err := <-done:
				check(t, err)
			case <-ctx.Done():
				t.Fatal("mock did not exit")
			}
		})
	}
}

func TestCloseDuringSOCKSNegotiation(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	defer ln.Close()
	s, ip := pair(t, ln.Addr().(*net.TCPAddr).Port, "")
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	remote := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 9}), Port: 53}
	client, err := gonet.DialContextTCP(ctx, ip, remote, header.IPv4ProtocolNumber)
	check(t, err)
	defer client.Close()
	check(t, ln.SetDeadline(deadline))
	peer, err := ln.Accept()
	check(t, err)
	defer peer.Close()
	check(t, peer.SetDeadline(deadline))
	var greeting [3]byte
	_, err = io.ReadFull(peer, greeting[:])
	check(t, err)
	if greeting != [3]byte{5, 1, 0} {
		t.Fatalf("expected SOCKS for unredirected DNS, got %x", greeting)
	}
	closeBounded(t, s)
	if _, err = peer.Read(greeting[:]); err != io.EOF {
		t.Fatalf("control still open: %v", err)
	}
}

func TestReject(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.255", "224.0.0.1", "fe80::1", "ff02::1", "169.254.1.1"} {
		if allowed(netip.MustParseAddr(ip)) {
			t.Errorf("allowed %s", ip)
		}
	}
	for _, addr := range []string{"localhost:53", "192.0.2.2:53", "127.0.0.1:0", "127.0.0.1:7890"} {
		if _, err := Start(0, 1500, 7890, addr); err == nil {
			t.Errorf("allowed DNS %s", addr)
		}
	}
}
