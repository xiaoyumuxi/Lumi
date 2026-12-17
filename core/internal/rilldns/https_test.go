package rilldns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestHTTPSOverExistingTunnel(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeAAAA)
	packet, _ := q.Pack()
	answer, _ := new(dns.Msg).SetReply(q).Pack()
	var requests atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(body, packet) || r.Method != http.MethodPost || r.Header.Get("Content-Type") != dnsMedia || r.Header.Get("Accept") != dnsMedia {
			t.Error("invalid DoH request")
		}
		w.Header().Set("Content-Type", dnsMedia)
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "/dns-query")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/bad-media":
			w.Header().Set("Content-Type", "text/plain")
		case "/large":
			w.Write(make([]byte, maxPacket+1))
			return
		}
		w.Write(answer)
	}))
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	for _, path := range []string{"/dns-query", "/redirect", "/bad-media", "/large", "/wrong-host"} {
		t.Run(path, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", upstream.Listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			transport := tunnelTransport(conn)
			transport.TLSClientConfig = &tls.Config{RootCAs: roots}
			endpoint := upstream.URL + path
			if path == "/wrong-host" {
				endpoint = "https://wrong.test/dns-query"
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			got, err := exchangeHTTPS(ctx, transport, endpoint, packet)
			if path == "/dns-query" {
				if err != nil || !bytes.Equal(got, answer) {
					t.Fatalf("DoH result %x, error %v", got, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid DoH response")
			}
		})
	}
	if n := requests.Load(); n != 4 {
		t.Fatalf("got %d requests, expected four with no redirects or hostname bypass", n)
	}
}
