package converter

import (
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"nexa-core/internal/model"
)

type clashConfig struct {
	Proxies     []map[string]any `yaml:"proxies"`
	ProxyGroups []clashGroup     `yaml:"proxy-groups"`
	Rules       []string         `yaml:"rules"`
}

type clashGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
	URL     string   `yaml:"url"`
}

// ConvertClashToComponents converts Clash YAML (or share-link proxy list) into
// sing-box outbounds, group tags, and route rules.
func ConvertClashToComponents(raw string, delayTestURL string) (outbounds []map[string]any, rules []map[string]any, ruleInfos []model.RuleInfo, nodeCount int, err error) {
	var cfg clashConfig
	if yamlErr := yaml.Unmarshal([]byte(raw), &cfg); yamlErr != nil {
		// Fallback to share links / base64 subscription body.
		if parsed, ok := ParseShareLinksOrBase64(raw); ok {
			cfg.Proxies = parsed
		} else {
			return nil, nil, nil, 0, fmt.Errorf("parse clash yaml: %w", yamlErr)
		}
	} else if len(cfg.Proxies) == 0 && len(cfg.ProxyGroups) == 0 && len(cfg.Rules) == 0 {
		if parsed, ok := ParseShareLinksOrBase64(raw); ok {
			cfg.Proxies = parsed
		}
	}

	validTags := map[string]bool{
		"DIRECT": true,
	}
	seenOutbounds := map[string]bool{}
	var proxyTags []string

	for _, p := range cfg.Proxies {
		ob, tag, ok := convertClashProxy(p)
		if !ok || tag == "" || seenOutbounds[tag] || tag == "DIRECT" || tag == "REJECT" {
			continue
		}
		seenOutbounds[tag] = true
		validTags[tag] = true
		proxyTags = append(proxyTags, tag)
		outbounds = append(outbounds, ob)
	}
	nodeCount = len(proxyTags)
	if nodeCount == 0 {
		nodeCount = 1 // DIRECT
	}

	// Register group names first so cross-group references validate cleanly.
	groupOrder := make([]string, 0, len(cfg.ProxyGroups))
	groupMap := map[string]clashGroup{}
	for _, g := range cfg.ProxyGroups {
		name := strings.TrimSpace(g.Name)
		if name == "" || name == "DIRECT" || name == "REJECT" || seenOutbounds[name] {
			continue
		}
		if _, dup := groupMap[name]; dup {
			continue
		}
		groupMap[name] = g
		groupOrder = append(groupOrder, name)
		validTags[name] = true
	}

	// Build each group while pruning unknown targets and self-references.
	groupGraph := map[string][]string{}
	for _, name := range groupOrder {
		g := groupMap[name]
		members := make([]string, 0, len(g.Proxies))
		seenM := map[string]bool{}
		for _, m := range g.Proxies {
			m = normalizeTargetTag(m)
			if m == "" || m == name || m == "REJECT" || seenM[m] || !validTags[m] {
				continue
			}
			seenM[m] = true
			members = append(members, m)
		}
		if len(members) == 0 {
			members = []string{"DIRECT"}
		}
		groupGraph[name] = members
	}

	// Break any cycles among selector/urltest groups before emitting.
	breakGroupCycles(groupOrder, groupGraph)

	for _, name := range groupOrder {
		g := groupMap[name]
		members := groupGraph[name]
		gType := strings.ToLower(strings.TrimSpace(g.Type))
		switch gType {
		case "url-test", "fallback":
			testURL := firstNonEmpty(g.URL, delayTestURL, "https://www.gstatic.com/generate_204")
			outbounds = append(outbounds, map[string]any{
				"type":      "urltest",
				"tag":       name,
				"outbounds": members,
				"url":       testURL,
				"interval":  "5m",
				"tolerance": 50,
			})
		default:
			outbounds = append(outbounds, map[string]any{
				"type":      "selector",
				"tag":       name,
				"outbounds": members,
				"default":   members[0],
			})
		}
		seenOutbounds[name] = true
	}

	// Ensure a top-level "节点选择" selector exists.
	if !seenOutbounds["节点选择"] {
		defaultMembers := append([]string{}, proxyTags...)
		for _, gn := range groupOrder {
			if gn != "节点选择" {
				defaultMembers = append([]string{gn}, defaultMembers...)
				break
			}
		}
		defaultMembers = append(defaultMembers, "DIRECT")
		outbounds = append(outbounds, map[string]any{
			"type":      "selector",
			"tag":       "节点选择",
			"outbounds": defaultMembers,
			"default":   defaultMembers[0],
		})
		validTags["节点选择"] = true
	}

	// Ensure DIRECT outbound exists.
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "DIRECT",
	})

	// Convert rules.
	seq := 1
	for _, rawRule := range cfg.Rules {
		rObj, rInfo, ok := convertClashRule(rawRule, validTags, seq)
		if !ok {
			continue
		}
		rules = append(rules, rObj)
		ruleInfos = append(ruleInfos, rInfo)
		seq++
	}

	return outbounds, rules, ruleInfos, nodeCount, nil
}

func breakGroupCycles(order []string, graph map[string][]string) {
	state := map[string]int{} // 0=unvisited, 1=visiting, 2=done
	var dfs func(u string)
	dfs = func(u string) {
		state[u] = 1
		next := make([]string, 0, len(graph[u]))
		for _, v := range graph[u] {
			if _, isGrp := graph[v]; isGrp {
				if state[v] == 1 {
					// Cycle detected: drop edge u -> v.
					continue
				}
				if state[v] == 0 {
					dfs(v)
				}
			}
			next = append(next, v)
		}
		if len(next) == 0 {
			next = []string{"DIRECT"}
		}
		graph[u] = next
		state[u] = 2
	}
	for _, name := range order {
		if state[name] == 0 {
			dfs(name)
		}
	}
}

func normalizeTargetTag(tag string) string {
	t := strings.TrimSpace(tag)
	switch strings.ToUpper(t) {
	case "DIRECT":
		return "DIRECT"
	case "REJECT":
		return "REJECT"
	default:
		return t
	}
}

func convertClashProxy(p map[string]any) (map[string]any, string, bool) {
	name := strings.TrimSpace(strVal(p["name"]))
	typ := strings.ToLower(strings.TrimSpace(strVal(p["type"])))
	server := strings.TrimSpace(strVal(p["server"]))
	port := intVal(p["port"])
	if name == "" || server == "" || port <= 0 {
		return nil, "", false
	}

	switch typ {
	case "ss", "shadowsocks":
		ob := map[string]any{
			"type":        "shadowsocks",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"method":      firstNonEmpty(strVal(p["cipher"]), "aes-256-gcm"),
			"password":    strVal(p["password"]),
		}
		if !boolDefault(p["udp"], true) {
			ob["network"] = "tcp"
		}
		return ob, name, true

	case "vmess":
		ob := map[string]any{
			"type":        "vmess",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"uuid":        strVal(p["uuid"]),
			"security":    firstNonEmpty(strVal(p["cipher"]), "auto"),
			"alter_id":    intVal(p["alterId"]),
		}
		if tls := buildTLS(p, false); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildTransport(p); tr != nil {
			ob["transport"] = tr
		}
		return ob, name, true

	case "vless":
		ob := map[string]any{
			"type":        "vless",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"uuid":        strVal(p["uuid"]),
		}
		if flow := strVal(p["flow"]); flow != "" {
			ob["flow"] = flow
		}
		if tls := buildTLS(p, false); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildTransport(p); tr != nil {
			ob["transport"] = tr
		}
		return ob, name, true

	case "trojan":
		ob := map[string]any{
			"type":        "trojan",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"password":    strVal(p["password"]),
		}
		if tls := buildTLS(p, true); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildTransport(p); tr != nil {
			ob["transport"] = tr
		}
		return ob, name, true

	case "hysteria2":
		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"password":    strVal(p["password"]),
		}
		if up := parseMbps(p["up"]); up > 0 {
			ob["up_mbps"] = up
		}
		if down := parseMbps(p["down"]); down > 0 {
			ob["down_mbps"] = down
		}
		if obfs := strVal(p["obfs"]); obfs != "" {
			ob["obfs"] = map[string]any{
				"type":     obfs,
				"password": strVal(p["obfs-password"]),
			}
		}
		if tls := buildTLS(p, true); tls != nil {
			ob["tls"] = tls
		}
		return ob, name, true

	case "tuic":
		ob := map[string]any{
			"type":               "tuic",
			"tag":                name,
			"server":             server,
			"server_port":        port,
			"uuid":               strVal(p["uuid"]),
			"password":           strVal(p["password"]),
			"congestion_control": firstNonEmpty(strVal(p["congestion-control"]), "bbr"),
		}
		if tls := buildTLS(p, true); tls != nil {
			ob["tls"] = tls
		}
		return ob, name, true

	case "http":
		ob := map[string]any{
			"type":        "http",
			"tag":         name,
			"server":      server,
			"server_port": port,
		}
		if u := strVal(p["username"]); u != "" {
			ob["username"] = u
			ob["password"] = strVal(p["password"])
		}
		if tls := buildTLS(p, false); tls != nil {
			ob["tls"] = tls
		}
		return ob, name, true

	case "socks5":
		ob := map[string]any{
			"type":        "socks",
			"tag":         name,
			"server":      server,
			"server_port": port,
		}
		if u := strVal(p["username"]); u != "" {
			ob["username"] = u
			ob["password"] = strVal(p["password"])
		}
		return ob, name, true
	}
	return nil, "", false
}

func buildTLS(p map[string]any, defaultEnabled bool) map[string]any {
	enabled := boolDefault(p["tls"], defaultEnabled)
	realityMap, hasReality := p["reality-opts"].(map[string]any)
	if hasReality {
		enabled = true
	}
	if !enabled {
		return nil
	}
	tls := map[string]any{"enabled": true}
	if sni := firstNonEmpty(strVal(p["servername"]), strVal(p["sni"])); sni != "" {
		tls["server_name"] = sni
	}
	if boolVal(p["skip-cert-verify"]) {
		tls["insecure"] = true
	}
	if alpn := sliceStr(p["alpn"]); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if fp := strVal(p["client-fingerprint"]); fp != "" {
		tls["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if hasReality {
		if pub := strVal(realityMap["public-key"]); pub != "" {
			tls["reality"] = map[string]any{
				"enabled":    true,
				"public_key": pub,
				"short_id":   strVal(realityMap["short-id"]),
			}
		}
	}
	return tls
}

func buildTransport(p map[string]any) map[string]any {
	netType := strings.ToLower(strings.TrimSpace(strVal(p["network"])))
	switch netType {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if wsOpts, ok := p["ws-opts"].(map[string]any); ok {
			if path := strVal(wsOpts["path"]); path != "" {
				tr["path"] = path
			}
			if hdrs, ok := wsOpts["headers"].(map[string]any); ok && len(hdrs) > 0 {
				tr["headers"] = hdrs
			}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if grpcOpts, ok := p["grpc-opts"].(map[string]any); ok {
			if sn := strVal(grpcOpts["grpc-service-name"]); sn != "" {
				tr["service_name"] = sn
			}
		}
		return tr
	case "h2", "http":
		tr := map[string]any{"type": "http"}
		if h2Opts, ok := p["h2-opts"].(map[string]any); ok {
			if path := strVal(h2Opts["path"]); path != "" {
				tr["path"] = path
			}
			if host := sliceStr(h2Opts["host"]); len(host) > 0 {
				tr["host"] = host
			}
		}
		return tr
	}
	return nil
}

func convertClashRule(raw string, validTags map[string]bool, seq int) (map[string]any, model.RuleInfo, bool) {
	parts := strings.Split(raw, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) < 2 {
		return nil, model.RuleInfo{}, false
	}

	rType := strings.ToUpper(parts[0])
	var payload, target string
	if rType == "MATCH" || rType == "FINAL" {
		payload = "*"
		target = parts[1]
	} else if len(parts) >= 3 {
		payload = parts[1]
		target = parts[2]
	} else {
		return nil, model.RuleInfo{}, false
	}

	target = normalizeTargetTag(target)
	// Skip tailscale rules from Clash YAML because compiler injects canonical tailscale rules.
	if strings.EqualFold(target, "tailscale") {
		return nil, model.RuleInfo{}, false
	}
	if target != "REJECT" && !validTags[target] {
		target = "节点选择"
	}

	applyAction := func(rule map[string]any) {
		if target == "REJECT" {
			rule["action"] = "reject"
		} else {
			rule["outbound"] = target
		}
	}

	switch rType {
	case "DOMAIN":
		r := map[string]any{"domain": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "DOMAIN", Payload: payload, Outbound: target}, true
	case "DOMAIN-SUFFIX":
		r := map[string]any{"domain_suffix": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "DOMAIN-SUFFIX", Payload: payload, Outbound: target}, true
	case "DOMAIN-KEYWORD":
		r := map[string]any{"domain_keyword": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "DOMAIN-KEYWORD", Payload: payload, Outbound: target}, true
	case "IP-CIDR", "IP-CIDR6":
		r := map[string]any{"ip_cidr": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: rType, Payload: payload, Outbound: target}, true
	case "PROCESS-NAME":
		r := map[string]any{"process_name": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "PROCESS-NAME", Payload: payload, Outbound: target}, true
	case "GEOIP":
		if strings.EqualFold(payload, "LAN") || strings.EqualFold(payload, "PRIVATE") {
			r := map[string]any{"ip_is_private": true}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOIP", Payload: "private", Outbound: target, Note: "局域网私有 IP"}, true
		}
		if strings.EqualFold(payload, "CN") {
			// Use offline suffix fallback instead of external .srs dependency so offline boots succeed.
			r := map[string]any{"domain_suffix": []string{".cn"}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOIP", Payload: "CN (.cn)", Outbound: target, Note: "国内直连"}, true
		}
		return nil, model.RuleInfo{}, false
	case "GEOSITE":
		if strings.EqualFold(payload, "CN") {
			r := map[string]any{"domain_suffix": []string{".cn", "bilibili.com", "qq.com", "weixin.qq.com", "baidu.com", "taobao.com", "aliyun.com", "alicdn.com", "163.com", "zhihu.com"}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOSITE", Payload: "cn", Outbound: target, Note: "国内常用域名"}, true
		}
		return nil, model.RuleInfo{}, false
	case "MATCH", "FINAL":
		// Handled by route.final; record in RuleInfo list at the end if desired.
		return nil, model.RuleInfo{}, false
	}
	return nil, model.RuleInfo{}, false
}

func strVal(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return ""
	}
}

func intVal(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func boolVal(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	if s, ok := v.(string); ok {
		return strings.EqualFold(s, "true") || s == "1"
	}
	return false
}

func boolDefault(v any, def bool) bool {
	if v == nil {
		return def
	}
	return boolVal(v)
}

func sliceStr(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return ss
		}
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s := strVal(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseMbps(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	case string:
		fields := strings.Fields(x)
		if len(fields) > 0 {
			n, _ := strconv.Atoi(fields[0])
			return n
		}
	}
	return 0
}

func firstNonEmpty(xs ...string) string {
	for _, s := range xs {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
