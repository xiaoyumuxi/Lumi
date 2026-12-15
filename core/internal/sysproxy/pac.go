package sysproxy

import (
	"fmt"
	"strings"
)

// ParseBypass splits a comma/semicolon/newline-separated bypass string into clean entries.
func ParseBypass(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		s := strings.TrimSpace(field)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// GeneratePAC builds a standard Proxy Auto-Config (PAC) script routing non-bypassed
// traffic through the local Lumi mixed proxy.
func GeneratePAC(host string, port int, bypass []string) string {
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = 7890
	}
	var conds []string
	conds = append(conds, "isPlainHostName(host)")
	for _, entry := range bypass {
		e := strings.TrimSpace(entry)
		if e == "" || e == "<local>" {
			continue
		}
		escaped := strings.ReplaceAll(e, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		if strings.Contains(e, "/") {
			// CIDR like 192.168.0.0/16 -> prefix match on first octets when simple
			parts := strings.SplitN(e, "/", 2)
			ip := parts[0]
			if strings.Contains(ip, ".") {
				mask := cidrToMask(parts[1])
				if mask != "" {
					conds = append(conds, fmt.Sprintf(`isInNet(host, "%s", "%s")`, ip, mask))
					continue
				}
			}
		}
		if strings.Contains(e, "*") {
			conds = append(conds, fmt.Sprintf(`shExpMatch(host, "%s")`, escaped))
		} else if strings.HasPrefix(e, ".") {
			conds = append(conds, fmt.Sprintf(`dnsDomainIs(host, "%s")`, escaped))
		} else {
			conds = append(conds, fmt.Sprintf(`host === "%s" || dnsDomainIs(host, ".%s")`, escaped, escaped))
		}
	}
	return fmt.Sprintf(`function FindProxyForURL(url, host) {
  if (%s) {
    return "DIRECT";
  }
  return "PROXY %s:%d; SOCKS5 %s:%d; DIRECT";
}
`, strings.Join(conds, " ||\n      "), host, port, host, port)
}

func cidrToMask(prefix string) string {
	switch prefix {
	case "8":
		return "255.0.0.0"
	case "10":
		return "255.192.0.0"
	case "12":
		return "255.240.0.0"
	case "16":
		return "255.255.0.0"
	case "24":
		return "255.255.255.0"
	case "32":
		return "255.255.255.255"
	default:
		return ""
	}
}
