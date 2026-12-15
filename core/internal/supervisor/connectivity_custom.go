package supervisor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

var (
	customConnectivityID = regexp.MustCompile(`^custom-[A-Za-z0-9]{1,32}$`)
	connectivityLabel    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Read exact keys once; in particular, a built-in cannot supply even a null URL.
func decodeConnectivity(body io.Reader) (connectivityTarget, bool) {
	var target connectivityTarget
	data, err := io.ReadAll(body)
	if err != nil || !utf8.Valid(data) {
		return target, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return target, false
	}
	for dec.More() {
		key, err := dec.Token()
		var value string
		if err != nil || dec.Decode(&value) != nil || value == "" {
			return target, false
		}
		switch {
		case key == "id" && target.ID == "":
			target.ID = value
		case key == "url" && target.URL == "":
			target.URL = value
		default:
			return target, false
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return target, false
	}
	if target.URL == "" {
		return target, target.ID != "" && !strings.HasPrefix(target.ID, "custom-")
	}
	return target, customConnectivityID.MatchString(target.ID) && validConnectivityURL(target.URL)
}

func validConnectivityURL(raw string) bool {
	if len(raw) > 512 || strings.ContainsAny(raw, "?#\\") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || strings.Contains(u.Path, "\\") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return false
	}
	host := u.Hostname()
	if len(host) > 253 || (u.Host != host && u.Host != host+":443") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !connectivityLabel.MatchString(label) || strings.EqualFold(label, "localhost") {
			return false
		}
	}
	// Check the TLD, not the full name: public sites may use private PSL suffixes.
	tld := strings.ToLower(labels[len(labels)-1])
	_, icann := publicsuffix.PublicSuffix(tld)
	return icann && tld != "arpa"
}

func allowCustomConnectivity(r *http.Request) bool {
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) != 0 && (len(sites) != 1 || sites[0] != "same-origin") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	return len(origins) == 1 && strings.EqualFold(origins[0], scheme+r.Host)
}

// IsGlobalUnicast also admits shared, documentation, benchmark and transition ranges.
var connectivitySpecial = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var connectivityIPv6 = netip.MustParsePrefix("2000::/3")

func publicConnectivityIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && !connectivityIPv6.Contains(ip)) {
		return false
	}
	for _, prefix := range connectivitySpecial {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

type customConnectivityTransport struct {
	mixed  *http.Transport
	lookup func(context.Context, string, string) ([]netip.Addr, error)
}

func (t customConnectivityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	ips, err := t.lookup(req.Context(), "ip", host+".")
	if err != nil || len(ips) == 0 {
		return nil, errors.New("connectivity lookup failed")
	}
	for _, ip := range ips {
		if !publicConnectivityIP(ip) {
			return nil, errors.New("non-public connectivity address")
		}
	}
	// Transport derives CONNECT from URL.Host, independently of the HTTP Host.
	pinned := req.Clone(req.Context())
	pinned.URL.Host = net.JoinHostPort(ips[0].Unmap().String(), "443")
	pinned.Host = req.URL.Host
	mixed := t.mixed.Clone()
	if mixed.TLSClientConfig == nil {
		mixed.TLSClientConfig = &tls.Config{}
	}
	mixed.TLSClientConfig.ServerName = host
	return mixed.RoundTrip(pinned)
}
