package supervisor

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
	"nexa-core/internal/model"
)

type rillNode struct {
	protocol, server, port, sni, auth string
	wsHost, wsPath                    string
	plain                             bool
}

var (
	errRillProfile = errors.New("Rill: invalid or unsupported profile")
	errRillNode    = errors.New("Rill: invalid credentials, TLS or unsupported node options")
	rillUUID       = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	rillLabel      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	rillPath       = regexp.MustCompile(`^/([a-zA-Z0-9._~!$&'()*+,;=:@/?-]|%[a-fA-F0-9]{2})*$`)
)

func rillText(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Match the local Rill control API's display-name and reserved-key limits.
func validRillName(name string) bool {
	if len(name) > 128 || !rillText(name) {
		return false
	}
	switch strings.ToLower(name) {
	case "global", "direct", "reject", "reject-drop", "pass", "compatible",
		"__proto__", "prototype", "constructor", "tostring", "valueof", "hasownproperty":
		return false
	}
	hasText := false
	for _, c := range name {
		if unicode.IsLetter(c) || unicode.IsNumber(c) {
			hasText = true
		} else if !strings.ContainsRune(" -_.()", c) {
			return false
		}
	}
	return hasText
}

func rillHost(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == ""
	}
	if len(s) > 253 || strings.Trim(s, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !rillLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Inspect the syntax tree rather than decoding into permissive structs: duplicate
// keys, YAML merges, aliases and scalar coercions must not change the selected node.
type rillMap map[string]*yaml.Node

func rillObject(n *yaml.Node) rillMap {
	if n == nil || n.Kind != yaml.MappingNode || n.Tag != "!!map" {
		return nil
	}
	m := make(rillMap)
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || m[k.Value] != nil {
			return nil
		}
		m[k.Value] = n.Content[i+1]
	}
	return m
}

func (m rillMap) only(keys ...string) bool {
	for k := range m {
		if !slices.Contains(keys, k) {
			return false
		}
	}
	return m != nil
}

func (m rillMap) text(key string) string {
	if v := m[key]; v != nil && v.Kind == yaml.ScalarNode && v.Tag == "!!str" {
		return v.Value
	}
	return ""
}

func (m rillMap) flag(key, value string) bool {
	v := m[key]
	return v != nil && v.Kind == yaml.ScalarNode && v.Tag == "!!bool" && v.Value == value
}

func parseRillNode(p model.Profile, name string) (rillNode, error) {
	var n rillNode
	list, id, port := "proxies", "name", "port"
	sing := strings.EqualFold(p.Format, "sing-box")
	if sing {
		if !json.Valid([]byte(p.RawConfig)) {
			return n, errRillProfile
		}
		list, id, port = "outbounds", "tag", "server_port"
	} else if !strings.EqualFold(p.Format, "Clash") {
		return n, errRillProfile
	}
	dec := yaml.NewDecoder(strings.NewReader(p.RawConfig))
	var doc, extra yaml.Node
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || dec.Decode(&extra) != io.EOF {
		return n, errRillProfile
	}
	root := rillObject(doc.Content[0])
	items := root[list]
	if items == nil || items.Kind != yaml.SequenceNode || items.Tag != "!!seq" || root["dns"] != nil {
		return n, errRillProfile
	}
	var picked rillMap
	for _, item := range items.Content {
		m := rillObject(item)
		if m == nil || (m[id] != nil && m.text(id) == "") {
			return n, errRillProfile
		}
		if m.text(id) == name {
			if picked != nil {
				return n, errors.New("Rill: ambiguous node name")
			}
			picked = m
		}
	}
	if picked == nil {
		return n, errors.New("Rill: node not found in active profile")
	}
	n.server = picked.text("server")
	v := picked[port]
	if !rillHost(n.server) || v == nil || v.Kind != yaml.ScalarNode || v.Tag != "!!int" {
		return n, errRillNode
	}
	n.port = v.Value
	pnum, err := strconv.Atoi(n.port)
	if err != nil || pnum < 1 || pnum > 65535 || strconv.Itoa(pnum) != n.port {
		return n, errRillNode
	}
	switch picked.text("type") {
	case "vless":
		n.protocol, n.auth = "vless", picked.text("uuid")
		if !rillUUID.MatchString(n.auth) || n.auth == "00000000-0000-0000-0000-000000000000" {
			return rillNode{}, errRillNode
		}
	case "hysteria2", "hy2":
		n.protocol, n.auth = "hy2", picked.text("password")
		if !rillText(n.auth) {
			return rillNode{}, errRillNode
		}
	default:
		return n, errRillNode
	}
	if sing && !n.singOptions(picked) || !sing && !n.clashOptions(picked) {
		return rillNode{}, errRillNode
	}
	if n.plain {
		ip, err := netip.ParseAddr(n.server)
		if err != nil || !ip.IsLoopback() || n.protocol != "vless" || n.wsHost != "" || n.sni != "" {
			return rillNode{}, errRillNode
		}
	} else if !rillHost(n.sni) {
		return rillNode{}, errRillNode
	}
	return n, nil
}

func (n *rillNode) clashOptions(m rillMap) bool {
	if m["skip-cert-verify"] != nil && !m.flag("skip-cert-verify", "false") {
		return false
	}
	if n.protocol == "hy2" {
		n.sni = m.text("sni")
		if m["sni"] == nil {
			n.sni = n.server
		}
		return m.only("name", "type", "server", "port", "password", "sni", "skip-cert-verify")
	}
	if !m.only("name", "type", "server", "port", "uuid", "tls", "servername", "sni", "skip-cert-verify", "network", "ws-opts") {
		return false
	}
	if m["tls"] == nil || m.flag("tls", "false") {
		n.plain = true
		if m["servername"] != nil || m["sni"] != nil || m["skip-cert-verify"] != nil {
			return false
		}
	} else if m.flag("tls", "true") {
		switch {
		case m["servername"] != nil && m["sni"] != nil:
			return false
		case m["servername"] != nil:
			n.sni = m.text("servername")
		case m["sni"] != nil:
			n.sni = m.text("sni")
		default:
			n.sni = n.server
		}
	} else {
		return false
	}
	if m.text("network") == "ws" {
		ws := rillObject(m["ws-opts"])
		return ws.only("path", "headers") && n.websocket(ws)
	}
	return (m["network"] == nil || m.text("network") == "tcp") && m["ws-opts"] == nil
}

func (n *rillNode) singOptions(m rillMap) bool {
	if n.protocol == "hy2" {
		if !m.only("tag", "type", "server", "server_port", "password", "tls") {
			return false
		}
	} else if !m.only("tag", "type", "server", "server_port", "uuid", "tls", "transport") {
		return false
	}
	tls := rillObject(m["tls"])
	if m["tls"] == nil || tls.flag("enabled", "false") && tls.only("enabled") {
		n.plain = true
		return m["transport"] == nil
	}
	if !tls.only("enabled", "server_name", "insecure") || !tls.flag("enabled", "true") || tls["insecure"] != nil && !tls.flag("insecure", "false") {
		return false
	}
	n.sni = tls.text("server_name")
	if tls["server_name"] == nil {
		n.sni = n.server
	}
	if m["transport"] == nil {
		return true
	}
	ws := rillObject(m["transport"])
	return ws.only("type", "path", "headers") && ws.text("type") == "ws" && n.websocket(ws)
}

func (n *rillNode) websocket(ws rillMap) bool {
	headers := rillObject(ws["headers"])
	n.wsHost, n.wsPath = headers.text("Host"), ws.text("path")
	return headers.only("Host") && rillHost(n.wsHost) && !strings.Contains(n.wsHost, ":") && rillPath.MatchString(n.wsPath)
}
