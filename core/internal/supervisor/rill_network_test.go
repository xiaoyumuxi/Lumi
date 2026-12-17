package supervisor

import (
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/miekg/dns"
	"nexa-core/internal/model"
)

func TestRillIndependentServices(t *testing.T) {
	st := model.DefaultSettings()
	st.SystemProxy = false
	st.TunMode = false
	st.Mode = "global"
	st.Dns.Override = false
	t.Setenv("LUMI_RILL_DNS_LISTEN", "not-an-address")
	dir := t.TempDir()
	var acquired, released int
	n := rillNetwork{acquire: func(d string, p int, b string) error {
		acquired++
		if d != dir || p != st.MixedPort {
			t.Fatal("wrong proxy target")
		}
		return nil
	}, release: func(string) error { released++; return nil }}
	if err := n.start(dir, st); err != nil {
		t.Fatal(err)
	}
	if n.proxy || n.dns != nil || n.tun != nil {
		t.Fatal("unused resources started")
	}
	if err := n.close(dir); err != nil || released+acquired != 0 {
		t.Fatal("disabled networking touched system")
	}
	st.Dns.Override = true
	if validateRillSettings(st) == nil {
		t.Fatal("invalid local resolver address accepted")
	}
	t.Setenv("LUMI_RILL_DNS_LISTEN", "127.0.0.1:1053")
	if err := validateRillSettings(st); err != nil {
		t.Fatal(err)
	}
	st.Dns.DirectServer = "127.0.0.1:1053"
	if validateRillSettings(st) == nil {
		t.Fatal("bootstrap cycle allowed")
	}
	st.Dns.Override = false
	if runtime.GOOS != "darwin" {
		return
	}
	st.SystemProxy = true
	t.Setenv("LUMI_RILL_SYSTEM_PROXY", "1")
	if err := n.start(dir, st); err != nil {
		t.Fatal(err)
	}
	if !n.proxy || n.dns != nil || n.tun != nil || acquired != 1 {
		t.Fatal("proxy not independent")
	}
	if n.close(dir) != nil || n.close(dir) != nil || released != 1 {
		t.Fatal("lease not released exactly once")
	}
	n.acquire = func(string, int, string) error { return errors.New("simulated settings failure") }
	if n.start(dir, st) == nil || n.proxy || released != 2 {
		t.Fatal("failed start not rolled back")
	}
}

func TestRillBootstrapKeepsTLSName(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(m)
		if len(m.Question) == 1 && m.Question[0].Name == "node.invalid." && m.Question[0].Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "node.invalid.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: net.IPv4(192, 0, 2, 8)}}
		}
		_ = w.WriteMsg(reply)
	})}
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	defer func() {
		_ = srv.Shutdown()
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("bootstrap test stuck")
		}
	}()
	node := rillNode{server: "node.invalid", sni: "tls.invalid"}
	if err := resolveRillNode(&node, model.DnsConfig{Override: true, Strategy: "ipv4_only", DirectServer: conn.LocalAddr().String()}); err != nil {
		t.Fatal(err)
	}
	if node.server != "192.0.2.8" || node.sni != "tls.invalid" {
		t.Fatal("wrong node endpoint or TLS identity")
	}
}
