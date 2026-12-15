package model

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ValidateTransport checks persisted preferences independently of build support.
// Never include the supplied URL (possibly containing credentials) in errors.
func (c TailscaleConfig) ValidateTransport() error {
	switch c.TransportPolicy {
	case "auto", "direct-preferred", "direct-only", "relay-preferred", "relay-only":
	default:
		return errors.New("invalid transportPolicy")
	}
	if c.PinnedExitID != "" || c.ExitRelayID != "" {
		ip, err := netip.ParseAddr(c.ExitNode)
		if err != nil || ip.Zone() != "" || c.AdvertiseExitNode || !c.Enabled ||
			!stableNodeID.MatchString(c.PinnedExitID) || !stableNodeID.MatchString(c.ExitRelayID) || c.PinnedExitID == c.ExitRelayID {
			return errors.New("exit relay requires an enabled exit IP and two distinct stable node IDs")
		}
	}
	if c.CustomDERPURL != "" && !validDERPURL(c.CustomDERPURL) {
		return errors.New("customDerpUrl must be https://host[:port] without credentials, path, query or fragment")
	}
	return nil
}

var stableNodeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validDERPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "" ||
		strings.ContainsAny(raw, "?#%") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is6()
	}
	if len(host) > 253 || strings.HasSuffix(host, ".") {
		return false
	}
	if strings.Contains(host, ".") && strings.Trim(host, "0123456789.") == "" {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is4()
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}
