package server

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

func TestDirectProbeWarningAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &fakeBackend{pingResult: &ipnstate.PingResult{DERPRegionID: 4}}
		m := &Manager{backend: b, stopCh: make(chan struct{})}
		p := PeerResponse{ID: "test", Online: true, IPs: []string{"100.64.0.9"}, Relay: "test"}
		status := StatusResponse{Running: true, Peers: []PeerResponse{p}}
		status.ExitNode = p.ID
		if m.preferDirect(&status) != "" {
			t.Fatal("premature relay warning")
		}
		synctest.Wait()
		b.mu.Lock()
		bounded := b.lastPingIP == p.IPs[0] && b.lastPingType == tailcfg.PingDisco && b.lastPingHadDeadline
		b.mu.Unlock()
		if !bounded {
			t.Fatal("missing bounded DISCO probe")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if m.preferDirect(&status) != "" {
			t.Fatal("two relay responses must not cause a warning")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if m.preferDirect(&status) == "" || m.probing {
			t.Fatal("expected a relay warning without another probe")
		}
		status.Peers[0].CurAddr = "192.0.2.1:41641"
		if m.preferDirect(&status) != "" || status.Peers[0].Relayed {
			t.Fatal("direct path did not clear relay warning")
		}
		status.Peers[0].CurAddr = ""
		status.Peers[0].Active = true
		time.Sleep(time.Minute)
		b.pingResult = &ipnstate.PingResult{Endpoint: netip.MustParseAddrPort("192.0.2.1:1").String()}
		m.preferDirect(&status)
		synctest.Wait()
		if m.probing || m.preferDirect(&status) != "" {
			t.Fatal("direct result must immediately stop retries")
		}
	})
}

func TestRotateOnlinePeersAndProbeDirectExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &fakeBackend{pingErr: context.DeadlineExceeded}
		m := &Manager{backend: b, stopCh: make(chan struct{})}
		s := StatusResponse{Running: true, ExitNode: "exit", Peers: []PeerResponse{
			{IPs: []string{"100.64.0.1"}},
			{Online: true, IPs: []string{"100.64.0.2"}, CurAddr: "direct"},
			{Online: true, IPs: []string{"100.64.0.3"}, Relay: "home"},
			{Online: true, IPs: []string{"100.64.0.4"}, Active: true},
			{Online: true, IPs: []string{"100.64.0.5"}, ID: "exit", CurAddr: "direct"},
		}}
		for i, want := range []int{4, 3, 4, 2, 4, 4, 4, 3} {
			if i == 4 {
				b.pingErr = nil
				b.pingResult = &ipnstate.PingResult{Endpoint: "direct"}
			}
			if m.preferDirect(&s) != "" || (s.ExitWarning != "") != (i >= 3 && i <= 6) {
				t.Fatalf("round %d: unexpected warning %q", i, s.ExitWarning)
			}
			synctest.Wait()
			if b.lastPingIP != s.Peers[want].IPs[0] {
				t.Fatalf("round %d: probed %s", i, b.lastPingIP)
			}
			time.Sleep(10 * time.Second)
		}
		s.Peers[4].Online = false
		m.preferDirect(&s)
		if s.ExitWarning == "" || len(m.paths) != 2 {
			t.Fatal("offline or already-direct peer retained")
		}
	})
}

func TestExitFailuresExpireAcrossResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &fakeBackend{pingErr: context.DeadlineExceeded}
		m := &Manager{backend: b, stopCh: make(chan struct{})}
		s := StatusResponse{Running: true, Peers: []PeerResponse{
			{Online: true, ExitNode: true, IPs: []string{"100.64.0.5"}},
		}}
		for range 2 {
			m.preferDirect(&s)
			synctest.Wait()
			time.Sleep(20 * time.Second)
		}
		time.Sleep(2 * time.Minute)
		m.preferDirect(&s)
		synctest.Wait()
		m.preferDirect(&s)
		if s.ExitWarning != "" {
			t.Fatal("one new failure revived a stale warning")
		}
	})
}

func TestDirectProbeUnknown(t *testing.T) {
	for _, r := range []*ipnstate.PingResult{nil, {}, {Err: "offline", DERPRegionID: 1}} {
		if confirmedRelay(r) {
			t.Fatal("unknown path reported as relayed")
		}
	}
	if !confirmedRelay(&ipnstate.PingResult{PeerRelay: "test"}) {
		t.Fatal("peer relay misreported as direct")
	}
}

func TestSwitchAndStopCancelDirectProbe(t *testing.T) {
	for _, stop := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			started := make(chan netip.Addr, 1)
			done := make(chan struct{})
			b := &fakeBackend{pingFn: func(ctx context.Context, ip netip.Addr, _ tailcfg.PingType) (*ipnstate.PingResult, error) {
				started <- ip
				<-ctx.Done()
				close(done)
				return nil, ctx.Err()
			}}
			m := &Manager{backend: b, stopCh: make(chan struct{})}
			exit := netip.MustParseAddr("100.64.0.9")
			m.paths = map[netip.Addr]pathResult{exit: {last: time.Now().Add(-2 * time.Minute)}}
			s := StatusResponse{Running: true, ExitNode: "fd00::9", Peers: []PeerResponse{
				{Online: true, IPs: []string{exit.String(), "fd00::9"}},
				{Online: true, Active: true, IPs: []string{"100.64.0.10"}},
			}}
			m.preferDirect(&s)
			if <-started != exit {
				t.Fatal("exit lost priority to older peer")
			}
			if stop {
				m.requestStop()
			} else {
				s.ExitNode = ""
				m.preferDirect(&s)
			}
			synctest.Wait()
			select {
			case <-done:
			default:
				t.Fatal("in-flight ping was not cancelled")
			}
			if m.probing || m.cancelProbe != nil {
				t.Fatal("probe not reclaimed")
			}
		})
	}
}
