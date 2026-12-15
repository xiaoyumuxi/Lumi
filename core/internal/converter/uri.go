package converter

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParseShareLinksOrBase64 parses raw share URIs (or a base64-encoded subscription list)
// into Clash-compatible proxy maps.
func ParseShareLinksOrBase64(input string) ([]map[string]any, bool) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, false
	}

	// If no URI scheme is visible, attempt base64 decode first.
	if !strings.Contains(trimmed, "://") {
		if decoded, ok := tryDecodeBase64(trimmed); ok && strings.Contains(decoded, "://") {
			trimmed = decoded
		}
	}

	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	var proxies []map[string]any
	for idx, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if p, ok := parseSingleURI(line, idx+1); ok {
			proxies = append(proxies, p)
		}
	}
	return proxies, len(proxies) > 0
}

func tryDecodeBase64(s string) (string, bool) {
	clean := strings.TrimSpace(strings.ReplaceAll(s, "\n", ""))
	clean = strings.ReplaceAll(clean, "\r", "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(clean); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func parseSingleURI(raw string, seq int) (map[string]any, bool) {
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESSURI(raw, seq)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMessURI(raw, seq)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanURI(raw, seq)
	case strings.HasPrefix(lower, "ss://"):
		return parseSSURI(raw, seq)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2URI(raw, seq)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTUICURI(raw, seq)
	default:
		return nil, false
	}
}

func parseVLESSURI(raw string, seq int) (map[string]any, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	q := u.Query()
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("VLESS-%s-%d", u.Hostname(), seq)
	}
	p := map[string]any{
		"name":   name,
		"type":   "vless",
		"server": u.Hostname(),
		"port":   port,
		"uuid":   u.User.Username(),
		"udp":    true,
	}
	if flow := q.Get("flow"); flow != "" {
		p["flow"] = flow
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "tls" || sec == "reality" {
		p["tls"] = true
	}
	if sni := q.Get("sni"); sni != "" {
		p["servername"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if pbk := q.Get("pbk"); pbk != "" {
		p["reality-opts"] = map[string]any{
			"public-key": pbk,
			"short-id":   q.Get("sid"),
		}
	}
	netType := strings.ToLower(q.Get("type"))
	if netType != "" && netType != "tcp" {
		p["network"] = netType
		if netType == "ws" {
			wsOpts := map[string]any{"path": q.Get("path")}
			if h := q.Get("host"); h != "" {
				wsOpts["headers"] = map[string]any{"Host": h}
			}
			p["ws-opts"] = wsOpts
		} else if netType == "grpc" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": q.Get("serviceName")}
		}
	}
	return p, true
}

func parseVMessURI(raw string, seq int) (map[string]any, bool) {
	body := strings.TrimPrefix(raw, "vmess://")
	decoded, ok := tryDecodeBase64(body)
	if !ok {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(decoded), &m); err != nil {
		return nil, false
	}
	server := strVal(m["add"])
	port := intVal(m["port"])
	if server == "" || port == 0 {
		return nil, false
	}
	name := strVal(m["ps"])
	if name == "" {
		name = fmt.Sprintf("VMess-%s-%d", server, seq)
	}
	p := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    strVal(m["id"]),
		"alterId": intVal(m["aid"]),
		"cipher":  firstNonEmpty(strVal(m["scy"]), "auto"),
		"udp":     true,
	}
	if strings.EqualFold(strVal(m["tls"]), "tls") {
		p["tls"] = true
	}
	if sni := strVal(m["sni"]); sni != "" {
		p["servername"] = sni
	}
	if netType := strings.ToLower(strVal(m["net"])); netType != "" && netType != "tcp" {
		p["network"] = netType
		if netType == "ws" {
			wsOpts := map[string]any{"path": strVal(m["path"])}
			if h := strVal(m["host"]); h != "" {
				wsOpts["headers"] = map[string]any{"Host": h}
			}
			p["ws-opts"] = wsOpts
		}
	}
	return p, true
}

func parseTrojanURI(raw string, seq int) (map[string]any, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	q := u.Query()
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Trojan-%s-%d", u.Hostname(), seq)
	}
	p := map[string]any{
		"name":     name,
		"type":     "trojan",
		"server":   u.Hostname(),
		"port":     port,
		"password": u.User.Username(),
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		p["skip-cert-verify"] = true
	}
	return p, true
}

func parseSSURI(raw string, seq int) (map[string]any, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	name := strings.TrimSpace(u.Fragment)
	var method, password, server string
	var port int

	if u.Hostname() != "" && u.User != nil {
		server = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
		userRaw := u.User.Username()
		if p, hasPass := u.User.Password(); hasPass {
			method = userRaw
			password = p
		} else if dec, ok := tryDecodeBase64(userRaw); ok && strings.Contains(dec, ":") {
			parts := strings.SplitN(dec, ":", 2)
			method, password = parts[0], parts[1]
		}
	} else {
		trimmed := strings.TrimPrefix(raw, "ss://")
		if idx := strings.Index(trimmed, "#"); idx >= 0 {
			name, _ = url.QueryUnescape(trimmed[idx+1:])
			trimmed = trimmed[:idx]
		}
		if dec, ok := tryDecodeBase64(trimmed); ok {
			if at := strings.LastIndex(dec, "@"); at >= 0 {
				creds := strings.SplitN(dec[:at], ":", 2)
				if len(creds) == 2 {
					method, password = creds[0], creds[1]
				}
				hp := strings.SplitN(dec[at+1:], ":", 2)
				if len(hp) == 2 {
					server = hp[0]
					port, _ = strconv.Atoi(hp[1])
				}
			}
		}
	}

	if server == "" || port == 0 || method == "" {
		return nil, false
	}
	if name == "" {
		name = fmt.Sprintf("SS-%s-%d", server, seq)
	}
	return map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   server,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}, true
}

func parseHysteria2URI(raw string, seq int) (map[string]any, bool) {
	norm := raw
	if strings.HasPrefix(strings.ToLower(norm), "hy2://") {
		norm = "hysteria2://" + norm[6:]
	}
	u, err := url.Parse(norm)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	q := u.Query()
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Hysteria2-%s-%d", u.Hostname(), seq)
	}
	p := map[string]any{
		"name":     name,
		"type":     "hysteria2",
		"server":   u.Hostname(),
		"port":     port,
		"password": u.User.Username(),
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if q.Get("insecure") == "1" {
		p["skip-cert-verify"] = true
	}
	if obfs := q.Get("obfs"); obfs != "" {
		p["obfs"] = obfs
		p["obfs-password"] = q.Get("obfs-password")
	}
	return p, true
}

func parseTUICURI(raw string, seq int) (map[string]any, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	q := u.Query()
	pass, _ := u.User.Password()
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("TUIC-%s-%d", u.Hostname(), seq)
	}
	p := map[string]any{
		"name":               name,
		"type":               "tuic",
		"server":             u.Hostname(),
		"port":               port,
		"uuid":               u.User.Username(),
		"password":           pass,
		"congestion-control": firstNonEmpty(q.Get("congestion_control"), "bbr"),
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p["alpn"] = strings.Split(alpn, ",")
	}
	return p, true
}
