package supervisor

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCustomConnectivityInput(t *testing.T) {
	s := testSupervisor(t)
	post := func(body string, want int) {
		t.Helper()
		if w := connectivityRequest(t.Context(), s, "POST", body); w.Code != want {
			t.Errorf("%q: got %d %s", body, w.Code, w.Body.String())
		}
	}
	for _, body := range []string{
		`{"id":"github","url":null}`, `{"id":"github","url":""}`, `{"id":"custom-a"}`,
		`{"id":"custom-a","url":123}`, `{"id":"github","id":"google"}`,
		`{"id":"custom-a","url":"https://example.org","x":1}`,
		`{"id":"custom-a","url":"https://example.org","url":"https://example.com"}`,
	} {
		post(body, 400)
	}
	for _, suffix := range []string{"", "a-b", "ab_", "中", strings.Repeat("a", 33)} {
		post(fmt.Sprintf(`{"id":"custom-%s","url":"https://example.org"}`, suffix), 400)
	}
	check := func(raw string, want int) {
		data, _ := json.Marshal(map[string]string{"id": "custom-" + strings.Repeat("Ab09", 8), "url": raw})
		post(string(data), want)
	}
	for _, raw := range []string{
		"",
		"http://example.org",
		"//example.org",
		"https://user:pass@example.org",
		"https://@example.org",
		"https://example.org:80",
		"https://example.org:",
		"https://example.org:0443",
		"https://example.org?",
		"https://example.org/#",
		"https://example.org/a?x=1",
		"https://example.org/a#b",
		"https://example.org/%0d",
		"https://example.org/a b",
		"https://127.0.0.1",
		"https://8.8.8.8",
		"https://[2606:4700:4700::1111]",
		"https://localhost",
		"https://a.localhost",
		"https://printer.local",
		"https://a.internal",
		"https://a.lan",
		"https://home.arpa",
		"https://-bad.com",
		"https://a..com",
		"https://example.org.",
		"https://" + strings.Repeat("a", 64) + ".org",
	} {
		check(raw, 400)
	}
	check("https://example.org", 200)
	base := "https://www.example.org:443/path%20x/"
	check(base+strings.Repeat("a", 512-len(base)), 200)
	check(base+strings.Repeat("a", 513-len(base)), 400)
}

func TestCustomConnectivityBrowser(t *testing.T) {
	s := testSupervisor(t)
	for _, tc := range []struct {
		origin, site string
		want         int
	}{
		{"http://127.0.0.1:9091", "same-origin", 200}, {"null", "", 403},
		{"https://other.org", "", 403}, {"", "cross-site", 403},
		{"http://127.0.0.1:8080", "same-site", 403}, {"https://other.org", "same-origin", 403},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:9091/api/v1/connectivity", strings.NewReader(`{"id":"custom-x","url":"https://example.org"}`))
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.site != "" {
			r.Header.Set("Sec-Fetch-Site", tc.site)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%+v: %d", tc, w.Code)
		}
	}
}

func TestCustomConnectivityRejectsMixedAnswers(t *testing.T) {
	req := httptest.NewRequest("GET", "https://example.org", nil)
	mixed := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		t.Error("unsafe lookup reached transport")
		return nil, errors.New("unexpected proxy call")
	}}
	for _, raw := range strings.Fields("empty error 0.1.2.3 10.0.0.1 100.64.0.1 127.0.0.1 169.254.169.254 172.16.0.1 192.168.1.2 192.0.2.1 198.18.0.1 224.0.0.1 240.1.1.1 ::1 ::ffff:127.0.0.1 fc00::1 fe80::1 64:ff9b::1 2001:db8::1 2002::1 3fff::1") {
		rt := customConnectivityTransport{mixed, func(context.Context, string, string) ([]netip.Addr, error) {
			if raw == "empty" {
				return nil, nil
			}
			if raw == "error" {
				return nil, errors.New("lookup failed")
			}
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(raw)}, nil
		}}
		if _, err := rt.RoundTrip(req); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestCustomConnectivityPinnedCONNECT(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	for _, ip := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		t.Run(ip, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "CONNECT" || r.RequestURI != net.JoinHostPort(ip, "443") || r.Host != r.RequestURI {
					t.Errorf("unexpected CONNECT %v", r)
					return
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				secure := tls.Server(conn, cert.TLS)
				page, err := http.ReadRequest(bufio.NewReader(secure))
				if err != nil {
					t.Error(err)
					return
				}
				if secure.ConnectionState().ServerName != "example.com" || page.Host != "example.com:443" || page.RequestURI != "/a%2Fb" || page.Method != "GET" {
					t.Errorf("unexpected TLS request %v", page)
				}
				io.WriteString(secure, "HTTP/1.1 302 Found\r\nLocation: https://other.org/\r\nContent-Length: 0\r\n\r\n")
			}))
			defer proxy.Close()
			p, _ := url.Parse(proxy.URL)
			mixed := &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != p.Host {
						return nil, errors.New("direct dial")
					}
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			}
			calls := 0
			rt := customConnectivityTransport{mixed, func(c context.Context, network, name string) ([]netip.Addr, error) {
				calls++
				if c != ctx || network != "ip" || name != "example.com." {
					t.Fatal("unexpected DNS request")
				}
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}}
			code, status, detail := probeHomepage(ctx, rt, connectivityTarget{URL: "https://example.com:443/a%2Fb"})
			if calls != 1 || code != 302 || status != "redirect" {
				t.Fatalf("%d calls, %d %s", calls, code, detail)
			}
		})
	}
}
