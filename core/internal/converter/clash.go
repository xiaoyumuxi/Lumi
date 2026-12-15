package converter

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"nexa-core/internal/geodata"
	"nexa-core/internal/model"
)

type clashConfig struct {
	Proxies        []map[string]any            `yaml:"proxies"`
	ProxyGroups    []clashGroup                `yaml:"proxy-groups"`
	ProxyProviders map[string]clashProvider    `yaml:"proxy-providers"`
	RuleProviders  map[string]clashRuleProv    `yaml:"rule-providers"`
	Rules          []string                    `yaml:"rules"`
	DNS            *clashDNS                   `yaml:"dns"`
	Sniffer        *clashSniffer               `yaml:"sniffer"`
	Hosts          map[string]any              `yaml:"hosts"`
}

type clashGroup struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Proxies   []string `yaml:"proxies"`
	Use       []string `yaml:"use"`
	URL       string   `yaml:"url"`
	Interval  int      `yaml:"interval"`
	Tolerance int      `yaml:"tolerance"`
}

type clashProvider struct {
	Type string `yaml:"type"`
	URL  string `yaml:"url"`
	Path string `yaml:"path"`
}

type clashRuleProv struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	URL      string `yaml:"url"`
	Path     string `yaml:"path"`
	Interval int    `yaml:"interval"`
}

type clashDNS struct {
	Enable       bool     `yaml:"enable"`
	EnhancedMode string   `yaml:"enhanced-mode"`
	FakeIPRange  string   `yaml:"fake-ip-range"`
	Nameserver   []string `yaml:"nameserver"`
	Fallback     []string `yaml:"fallback"`
}

type clashSniffer struct {
	Enable *bool `yaml:"enable"`
}

// ClashMeta carries optional DNS and sniffer preferences parsed from a Clash YAML profile.
type ClashMeta struct {
	HasDNS       bool
	DirectDNS    string
	RemoteDNS    string
	FakeIP       bool
	FakeIPRange  string
	Hosts        []string
	SniffDisable bool
}

// ConvertClashToComponents converts Clash YAML (or share-link proxy list) into
// sing-box outbounds, group tags, and route rules.
func ConvertClashToComponents(raw string, delayTestURL string) (outbounds []map[string]any, rules []map[string]any, ruleInfos []model.RuleInfo, nodeCount int, err error) {
	ob, r, _, ri, _, nc, e := ConvertClashFull(raw, delayTestURL, "")
	return ob, r, ri, nc, e
}

// ConvertClashFull converts Clash YAML into sing-box outbounds, route rules,
// rule_set definitions (local Geo SRS + rule-providers), UI rule summaries, and DNS/sniffer metadata.
func ConvertClashFull(raw string, delayTestURL string, dataDir string) (
	outbounds []map[string]any,
	rules []map[string]any,
	ruleSets []map[string]any,
	ruleInfos []model.RuleInfo,
	meta ClashMeta,
	nodeCount int,
	err error,
) {
	var cfg clashConfig
	if yamlErr := yaml.Unmarshal([]byte(raw), &cfg); yamlErr != nil {
		// Fallback to share links / base64 subscription body.
		if parsed, ok := ParseShareLinksOrBase64(raw); ok {
			cfg.Proxies = parsed
		} else {
			return nil, nil, nil, nil, meta, 0, fmt.Errorf("parse clash yaml: %w", yamlErr)
		}
	} else if len(cfg.Proxies) == 0 && len(cfg.ProxyGroups) == 0 && len(cfg.Rules) == 0 {
		if parsed, ok := ParseShareLinksOrBase64(raw); ok {
			cfg.Proxies = parsed
		}
	}

	// Extract Clash YAML DNS / sniffer / hosts metadata.
	if cfg.DNS != nil && cfg.DNS.Enable {
		meta.HasDNS = true
		if len(cfg.DNS.Nameserver) > 0 {
			meta.DirectDNS = strings.TrimSpace(cfg.DNS.Nameserver[0])
		}
		if len(cfg.DNS.Fallback) > 0 {
			meta.RemoteDNS = strings.TrimSpace(cfg.DNS.Fallback[0])
		}
		if strings.EqualFold(strings.TrimSpace(cfg.DNS.EnhancedMode), "fake-ip") {
			meta.FakeIP = true
		}
		meta.FakeIPRange = strings.TrimSpace(cfg.DNS.FakeIPRange)
	}
	if cfg.Sniffer != nil && cfg.Sniffer.Enable != nil && !*cfg.Sniffer.Enable {
		meta.SniffDisable = true
	}
	for host, val := range cfg.Hosts {
		h := strings.TrimSpace(host)
		ip := strings.TrimSpace(strVal(val))
		if h != "" && ip != "" {
			meta.Hosts = append(meta.Hosts, h+"="+ip)
		}
	}

	// Load local file proxy-providers if present on disk under dataDir.
	providerProxies := map[string][]string{}
	if len(cfg.ProxyProviders) > 0 && dataDir != "" {
		for pName, prov := range cfg.ProxyProviders {
			if prov.Path == "" {
				continue
			}
			pPath := prov.Path
			if !filepath.IsAbs(pPath) {
				pPath = filepath.Join(dataDir, pPath)
			}
			if data, rErr := os.ReadFile(pPath); rErr == nil {
				var sub struct {
					Proxies []map[string]any `yaml:"proxies"`
				}
				if yaml.Unmarshal(data, &sub) == nil && len(sub.Proxies) > 0 {
					for _, sp := range sub.Proxies {
						cfg.Proxies = append(cfg.Proxies, sp)
						if n := strings.TrimSpace(strVal(sp["name"])); n != "" {
							providerProxies[pName] = append(providerProxies[pName], n)
						}
					}
				}
			}
		}
	}

	validTags := map[string]bool{
		"DIRECT": true,
	}
	seenOutbounds := map[string]bool{}
	outboundByTag := map[string]map[string]any{}
	var proxyTags []string

	for _, p := range cfg.Proxies {
		ob, tag, ok := convertClashProxy(p)
		if !ok || tag == "" || seenOutbounds[tag] || tag == "DIRECT" || tag == "REJECT" {
			continue
		}
		seenOutbounds[tag] = true
		validTags[tag] = true
		outboundByTag[tag] = ob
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
		rawMembers := append([]string{}, g.Proxies...)
		for _, provName := range g.Use {
			rawMembers = append(rawMembers, providerProxies[provName]...)
		}
		members := make([]string, 0, len(rawMembers))
		seenM := map[string]bool{}
		for _, m := range rawMembers {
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
		interval := "5m"
		if g.Interval > 0 {
			interval = fmt.Sprintf("%ds", g.Interval)
		}
		switch gType {
		case "url-test":
			testURL := firstNonEmpty(g.URL, delayTestURL, "https://www.gstatic.com/generate_204")
			tol := g.Tolerance
			if tol <= 0 {
				tol = 50
			}
			outbounds = append(outbounds, map[string]any{
				"type":      "urltest",
				"tag":       name,
				"outbounds": members,
				"url":       testURL,
				"interval":  interval,
				"tolerance": tol,
			})
		case "fallback":
			// Preserve ordered failover semantics: tolerance=0 and do not interrupt active connections.
			testURL := firstNonEmpty(g.URL, delayTestURL, "https://www.gstatic.com/generate_204")
			outbounds = append(outbounds, map[string]any{
				"type":                        "urltest",
				"tag":                         name,
				"outbounds":                   members,
				"url":                         testURL,
				"interval":                    interval,
				"tolerance":                   0,
				"interrupt_exist_connections": false,
			})
		case "load-balance":
			testURL := firstNonEmpty(g.URL, delayTestURL, "https://www.gstatic.com/generate_204")
			outbounds = append(outbounds, map[string]any{
				"type":      "urltest",
				"tag":       name,
				"outbounds": members,
				"url":       testURL,
				"interval":  interval,
				"tolerance": 150,
			})
		case "relay":
			// Chain hops via detour: hop[0] -> hop[1] (detour=hop[0]) -> ... -> final (tag=name).
			if emitted := emitRelayChain(name, members, outboundByTag); len(emitted) > 0 {
				outbounds = append(outbounds, emitted...)
			} else {
				outbounds = append(outbounds, map[string]any{
					"type":      "selector",
					"tag":       name,
					"outbounds": members,
					"default":   members[0],
				})
			}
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

	// Track emitted rule_sets (from rule-providers and local Geo SRS files).
	seenRuleSets := map[string]bool{}
	addLocalGeoRuleSet := func(tag string) bool {
		srsPath, ok := geodata.RuleSetPath(dataDir, tag)
		if !ok {
			return false
		}
		if !seenRuleSets[tag] {
			seenRuleSets[tag] = true
			ruleSets = append(ruleSets, map[string]any{
				"tag":    tag,
				"type":   "local",
				"format": "binary",
				"path":   srsPath,
			})
		}
		return true
	}

	// Register Clash rule-providers that use sing-box compatible formats (.srs / .json).
	validRuleProviders := map[string]bool{}
	for rpName, rp := range cfg.RuleProviders {
		tag := strings.TrimSpace(rpName)
		if tag == "" || seenRuleSets[tag] {
			continue
		}
		lowerURL := strings.ToLower(strings.TrimSpace(rp.URL))
		if strings.EqualFold(rp.Type, "http") && (strings.HasSuffix(lowerURL, ".srs") || strings.HasSuffix(lowerURL, ".json")) {
			format := "binary"
			if strings.HasSuffix(lowerURL, ".json") {
				format = "source"
			}
			rs := map[string]any{
				"tag":             tag,
				"type":            "remote",
				"format":          format,
				"url":             strings.TrimSpace(rp.URL),
				"download_detour": "节点选择",
			}
			if rp.Interval > 0 {
				rs["update_interval"] = fmt.Sprintf("%ds", rp.Interval)
			}
			seenRuleSets[tag] = true
			validRuleProviders[tag] = true
			ruleSets = append(ruleSets, rs)
		}
	}

	// Convert rules.
	seq := 1
	for _, rawRule := range cfg.Rules {
		rObj, rInfo, ok := convertClashRule(rawRule, validTags, validRuleProviders, addLocalGeoRuleSet, seq)
		if !ok {
			continue
		}
		rules = append(rules, rObj)
		ruleInfos = append(ruleInfos, rInfo)
		seq++
	}

	return outbounds, rules, ruleSets, ruleInfos, meta, nodeCount, nil
}

func emitRelayChain(groupTag string, members []string, outboundByTag map[string]map[string]any) []map[string]any {
	if len(members) < 2 {
		return nil
	}
	var hops []map[string]any
	prevTag := members[0]
	for i := 1; i < len(members); i++ {
		base, ok := outboundByTag[members[i]]
		if !ok {
			return nil
		}
		cloned := maps.Clone(base)
		tag := fmt.Sprintf("%s#hop%d", groupTag, i)
		if i == len(members)-1 {
			tag = groupTag
		}
		cloned["tag"] = tag
		cloned["detour"] = prevTag
		hops = append(hops, cloned)
		prevTag = tag
	}
	return hops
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

func applyCommonProxyOptions(p map[string]any, ob map[string]any) {
	if detour := strings.TrimSpace(strVal(p["dialer-proxy"])); detour != "" {
		ob["detour"] = detour
	}
	if boolVal(p["tfo"]) || boolVal(p["tcp-fast-open"]) {
		ob["tcp_fast_open"] = true
	}
	if smux, ok := p["smux"].(map[string]any); ok && boolVal(smux["enabled"]) {
		mux := map[string]any{
			"enabled":  true,
			"protocol": firstNonEmpty(strVal(smux["protocol"]), "h2mux"),
		}
		if mc := intVal(smux["max-connections"]); mc > 0 {
			mux["max_connections"] = mc
		}
		if ms := intVal(smux["min-streams"]); ms > 0 {
			mux["min_streams"] = ms
		}
		if boolVal(smux["padding"]) {
			mux["padding"] = true
		}
		ob["multiplex"] = mux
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

	var ob map[string]any
	switch typ {
	case "ss", "shadowsocks":
		ob = map[string]any{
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

	case "vmess":
		ob = map[string]any{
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

	case "vless":
		ob = map[string]any{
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

	case "trojan":
		ob = map[string]any{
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

	case "hysteria2":
		ob = map[string]any{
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

	case "hysteria":
		ob = map[string]any{
			"type":        "hysteria",
			"tag":         name,
			"server":      server,
			"server_port": port,
		}
		if auth := firstNonEmpty(strVal(p["auth-str"]), strVal(p["auth_str"])); auth != "" {
			ob["auth_str"] = auth
		}
		if up := parseMbps(p["up"]); up > 0 {
			ob["up_mbps"] = up
		}
		if down := parseMbps(p["down"]); down > 0 {
			ob["down_mbps"] = down
		}
		if obfs := strVal(p["obfs"]); obfs != "" {
			ob["obfs"] = obfs
		}
		if tls := buildTLS(p, true); tls != nil {
			ob["tls"] = tls
		}

	case "tuic":
		ob = map[string]any{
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

	case "anytls":
		ob = map[string]any{
			"type":        "anytls",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"password":    strVal(p["password"]),
		}
		if tls := buildTLS(p, true); tls != nil {
			ob["tls"] = tls
		}

	case "wireguard":
		ob = map[string]any{
			"type":            "wireguard",
			"tag":             name,
			"server":          server,
			"server_port":     port,
			"private_key":     strVal(p["private-key"]),
			"peer_public_key": strVal(p["public-key"]),
		}
		var addrs []string
		if ip := strVal(p["ip"]); ip != "" {
			if !strings.Contains(ip, "/") {
				ip += "/32"
			}
			addrs = append(addrs, ip)
		}
		if ipv6 := strVal(p["ipv6"]); ipv6 != "" {
			if !strings.Contains(ipv6, "/") {
				ipv6 += "/128"
			}
			addrs = append(addrs, ipv6)
		}
		if len(addrs) > 0 {
			ob["local_address"] = addrs
		}
		if psk := strVal(p["pre-shared-key"]); psk != "" {
			ob["pre_shared_key"] = psk
		}
		if mtu := intVal(p["mtu"]); mtu > 0 {
			ob["mtu"] = mtu
		}

	case "ssh":
		ob = map[string]any{
			"type":        "ssh",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"user":        strVal(p["username"]),
		}
		if pw := strVal(p["password"]); pw != "" {
			ob["password"] = pw
		}
		if pk := strVal(p["private-key"]); pk != "" {
			ob["private_key"] = pk
		}
		if pp := strVal(p["private-key-passphrase"]); pp != "" {
			ob["private_key_passphrase"] = pp
		}

	case "shadowtls":
		ob = map[string]any{
			"type":        "shadowtls",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"version":     max(intVal(p["version"]), 3),
			"password":    strVal(p["password"]),
		}
		if tls := buildTLS(p, true); tls != nil {
			ob["tls"] = tls
		}

	case "http":
		ob = map[string]any{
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

	case "socks5":
		ob = map[string]any{
			"type":        "socks",
			"tag":         name,
			"server":      server,
			"server_port": port,
		}
		if u := strVal(p["username"]); u != "" {
			ob["username"] = u
			ob["password"] = strVal(p["password"])
		}
	default:
		return nil, "", false
	}

	applyCommonProxyOptions(p, ob)
	return ob, name, true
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
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if opts, ok := p["ws-opts"].(map[string]any); ok {
			if path := strVal(opts["path"]); path != "" {
				tr["path"] = path
			}
		}
		return tr
	}
	return nil
}

func convertClashRule(
	raw string,
	validTags map[string]bool,
	validRuleProviders map[string]bool,
	addLocalGeoRuleSet func(string) bool,
	seq int,
) (map[string]any, model.RuleInfo, bool) {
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
	case "DOMAIN-REGEX":
		r := map[string]any{"domain_regex": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "DOMAIN-REGEX", Payload: payload, Outbound: target}, true
	case "IP-CIDR", "IP-CIDR6":
		r := map[string]any{"ip_cidr": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: rType, Payload: payload, Outbound: target}, true
	case "SRC-IP-CIDR":
		r := map[string]any{"source_ip_cidr": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "SRC-IP-CIDR", Payload: payload, Outbound: target}, true
	case "DST-PORT":
		if p, err := strconv.Atoi(payload); err == nil && p > 0 && p <= 65535 {
			r := map[string]any{"port": []int{p}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "DST-PORT", Payload: payload, Outbound: target}, true
		}
		return nil, model.RuleInfo{}, false
	case "SRC-PORT":
		if p, err := strconv.Atoi(payload); err == nil && p > 0 && p <= 65535 {
			r := map[string]any{"source_port": []int{p}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "SRC-PORT", Payload: payload, Outbound: target}, true
		}
		return nil, model.RuleInfo{}, false
	case "NETWORK":
		netVal := strings.ToLower(payload)
		if netVal == "tcp" || netVal == "udp" {
			r := map[string]any{"network": []string{netVal}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "NETWORK", Payload: netVal, Outbound: target}, true
		}
		return nil, model.RuleInfo{}, false
	case "PROTOCOL":
		r := map[string]any{"protocol": []string{strings.ToLower(payload)}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "PROTOCOL", Payload: payload, Outbound: target}, true
	case "PROCESS-NAME":
		r := map[string]any{"process_name": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "PROCESS-NAME", Payload: payload, Outbound: target}, true
	case "PROCESS-PATH":
		r := map[string]any{"process_path": []string{payload}}
		applyAction(r)
		return r, model.RuleInfo{ID: seq, Type: "PROCESS-PATH", Payload: payload, Outbound: target}, true
	case "RULE-SET":
		if validRuleProviders[payload] {
			r := map[string]any{"rule_set": []string{payload}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "RULE-SET", Payload: payload, Outbound: target}, true
		}
		return nil, model.RuleInfo{}, false
	case "GEOIP":
		if strings.EqualFold(payload, "LAN") || strings.EqualFold(payload, "PRIVATE") {
			r := map[string]any{"ip_is_private": true}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOIP", Payload: "private", Outbound: target, Note: "局域网私有 IP"}, true
		}
		tag := "geoip-" + strings.ToLower(payload)
		if addLocalGeoRuleSet != nil && addLocalGeoRuleSet(tag) {
			r := map[string]any{"rule_set": []string{tag}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOIP", Payload: payload + " (SRS)", Outbound: target, Note: "本地 GeoIP 规则集"}, true
		}
		if strings.EqualFold(payload, "CN") {
			r := map[string]any{"domain_suffix": []string{".cn"}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOIP", Payload: "CN (.cn)", Outbound: target, Note: "国内直连（离线兜底）"}, true
		}
		return nil, model.RuleInfo{}, false
	case "GEOSITE":
		tag := "geosite-" + strings.ToLower(payload)
		if addLocalGeoRuleSet != nil && addLocalGeoRuleSet(tag) {
			r := map[string]any{"rule_set": []string{tag}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOSITE", Payload: payload + " (SRS)", Outbound: target, Note: "本地 GeoSite 规则集"}, true
		}
		if strings.EqualFold(payload, "CN") {
			r := map[string]any{"domain_suffix": []string{".cn", "bilibili.com", "qq.com", "weixin.qq.com", "baidu.com", "taobao.com", "aliyun.com", "alicdn.com", "163.com", "zhihu.com"}}
			applyAction(r)
			return r, model.RuleInfo{ID: seq, Type: "GEOSITE", Payload: "cn", Outbound: target, Note: "国内常用域名（离线兜底）"}, true
		}
		return nil, model.RuleInfo{}, false
	case "MATCH", "FINAL":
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
