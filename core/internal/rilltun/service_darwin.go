//go:build with_gvisor && !ios

// Package rilltun forwards an externally configured macOS utun to Lumi Mixed.
package rilltun

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

type Service struct {
	ctx          context.Context
	cancel       context.CancelFunc
	fd           int
	mixed, dns   netip.AddrPort
	link         *channel.Endpoint
	ip           *stack.Stack
	pumps, flows sync.WaitGroup
	mu           sync.Mutex
	active       int
	once         sync.Once
	closeErr     error
}

// Start borrows fd only during the call; it owns a CLOEXEC duplicate, never
// the original. The caller must supply a configured, exclusively read utun
// with standard 4-byte AF framing and keep Mixed egress outside this tunnel.
// dnsAddr is empty (proxy DNS normally) or a numeric loopback IP:port.
func Start(fd int, mtu int, mixedPort int, dnsAddr string) (*Service, error) {
	if fd < 0 || mtu < 1280 || mtu > 65535 || mixedPort < 1 || mixedPort > 65535 {
		return nil, errors.New("rilltun: invalid fd, MTU or Mixed port")
	}
	s := &Service{mixed: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(mixedPort))}
	if dnsAddr != "" {
		dns, err := netip.ParseAddrPort(dnsAddr)
		if err != nil || !dns.Addr().IsLoopback() || dns.Addr().Zone() != "" || dns.Port() == 0 || dns.Port() == s.mixed.Port() {
			return nil, errors.New("rilltun: DNS requires a distinct loopback IP:port")
		}
		s.dns = dns
	}
	// NativeTun.New sets O_NONBLOCK even on supplied descriptors. dup shares
	// that flag, so use per-call MSG_DONTWAIT and only the in-memory stack.
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	s.fd = dup
	kind, err := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_DGRAM {
		unix.Close(dup)
		return nil, errors.New("rilltun: expected a utun datagram socket")
	}
	// Permit a local datagram pair for simulation, never an IP socket.
	peer, _ := unix.Getpeername(dup)
	if _, local := peer.(*unix.SockaddrUnix); !local {
		const sysProtoControl, utunOptIfName = 2, 2
		name, err := unix.GetsockoptString(dup, sysProtoControl, utunOptIfName)
		if err != nil || !strings.HasPrefix(name, "utun") {
			unix.Close(dup)
			return nil, errors.New("rilltun: not a connected utun")
		}
	}
	s.link = channel.New(256, uint32(mtu), "")
	s.ip, err = tun.NewGVisorStack(s.link)
	if err != nil {
		s.link.Close()
		unix.Close(dup)
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.ip.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s.ip, 0, 128, s.acceptTCP).HandlePacket)
	s.ip.SetTransportProtocolHandler(udp.ProtocolNumber, s.acceptUDP)
	s.pumps.Go(func() { s.readFrames(mtu) })
	s.pumps.Go(s.writeFrames)
	return s, nil
}

// Close stops forwarding and closes only the service's descriptor.
func (s *Service) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.cancel()
		s.mu.Unlock()
		s.pumps.Wait()
		s.ip.Close() // also abort incomplete TCP handshakes
		s.flows.Wait()
		s.ip.Wait()
		s.closeErr = unix.Close(s.fd)
	})
	return s.closeErr
}

func (s *Service) readFrames(mtu int) {
	defer s.cancel()
	poll := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}
	frame := make([]byte, mtu+5)
	for s.ctx.Err() == nil {
		n, err := unix.Poll(poll, 100)
		if err == unix.EINTR || (err == nil && n == 0) {
			continue
		}
		if err != nil || poll[0].Revents&unix.POLLIN == 0 {
			return
		}
		n, _, err = unix.Recvfrom(s.fd, frame, unix.MSG_DONTWAIT)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return
		}
		if n <= 4 || n > mtu+4 {
			continue
		}
		ip := frame[4:n]
		proto := header.IPv4ProtocolNumber
		switch binary.BigEndian.Uint32(frame) {
		case unix.AF_INET:
			if len(ip) < 20 || ip[0]>>4 != 4 {
				continue
			}
		case unix.AF_INET6:
			if len(ip) < 40 || ip[0]>>4 != 6 {
				continue
			}
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), ip...))})
		s.link.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func (s *Service) writeFrames() {
	defer s.cancel()
	frame := make([]byte, 4, 4+int(s.link.MTU()))
	for s.ctx.Err() == nil {
		pkt := s.link.ReadContext(s.ctx)
		if pkt == nil {
			return
		}
		family := uint32(unix.AF_INET)
		if pkt.NetworkProtocolNumber == header.IPv6ProtocolNumber {
			family = unix.AF_INET6
		}
		binary.BigEndian.PutUint32(frame, family)
		frame = frame[:4]
		for _, part := range pkt.AsSlices() {
			frame = append(frame, part...)
		}
		pkt.DecRef()
		// Treat queue pressure as packet loss, not a reason to block Close.
		err := unix.Sendto(s.fd, frame, unix.MSG_DONTWAIT, nil)
		if err != nil && err != unix.EAGAIN && err != unix.ENOBUFS && err != unix.EINTR {
			return
		}
	}
}

func allowed(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() {
		return false
	}
	if a.Is4() {
		v := a.As4()
		// No interface masks are available. Conservatively exclude .255.
		return v[0] != 0 && v[0] < 224 && v[3] != 255
	}
	return true
}

func (s *Service) reserve(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !allowed(dst) || !allowed(src) || dst.Unmap() == src.Unmap() || id.LocalPort == 0 || id.RemotePort == 0 {
		return netip.AddrPort{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || s.active >= 512 {
		return netip.AddrPort{}, false
	}
	s.active++
	s.flows.Add(1)
	return netip.AddrPortFrom(dst.Unmap(), id.LocalPort), true
}

func (s *Service) release() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
	s.flows.Done()
}

func (s *Service) acceptTCP(r *tcp.ForwarderRequest) {
	dst, ok := s.reserve(r.ID())
	if !ok {
		r.Complete(true)
		return
	}
	defer s.release()
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	r.Complete(err != nil)
	if err == nil {
		s.forward(gonet.NewTCPConn(&q, ep), dst, false)
	}
}

func (s *Service) acceptUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	dst, ok := s.reserve(id)
	if !ok {
		return true
	}
	// Register synchronously before the next packet. Borrow pkt for this call.
	var q waiter.Queue
	ep, err := udp.NewForwarderRequest(s.ip, id, pkt).CreateEndpoint(&q)
	if err != nil {
		s.release()
		return true
	}
	go func() {
		defer s.release()
		s.forward(gonet.NewUDPConn(&q, ep), dst, true)
	}()
	return true
}
