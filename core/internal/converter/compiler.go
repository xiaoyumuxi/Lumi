package converter

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"nexa-core/internal/model"
)

// Compile transforms a Clash YAML, share-link list, or sing-box JSON profile
// into a complete sing-box v1.14.9 configuration JSON and UI-friendly rule summary.
func Compile(profile model.Profile, settings model.Settings, ts model.TailscaleConfig, dataDir string) ([]byte, []model.RuleInfo, error) {
	if strings.EqualFold(profile.Format, "sing-box") && strings.HasPrefix(strings.TrimSpace(profile.RawConfig), "{") {
		return compileSingBoxProfile(profile, settings, ts, dataDir)
	}
	return compileClashProfile(profile, settings, ts, dataDir)
}

func compileClashProfile(profile model.Profile, settings model.Settings, ts model.TailscaleConfig, dataDir string) ([]byte, []model.RuleInfo, error) {
	outbounds, clashRules, ruleSets, clashRuleInfos, clashMeta, _, err := ConvertClashFull(profile.RawConfig, settings.DelayTestURL, dataDir)
	if err != nil {
		return nil, nil, err
	}

	tsActive := ts.Enabled && profile.InjectTailscale
	effectiveSniff := true
	if settings.Dns.Override {
		effectiveSniff = settings.Dns.Sniff
	} else if clashMeta.SniffDisable {
		effectiveSniff = false
	}
	cfg := map[string]any{
		"log":          buildLogSection(settings),
		"dns":          buildDNSSectionWithMeta(settings, tsActive, clashMeta),
		"inbounds":     buildInboundsSection(settings),
		"outbounds":    outbounds,
		"route":        buildRouteSectionWithSets(settings, tsActive, clashRules, ruleSets, effectiveSniff),
		"experimental": buildExperimentalSection(settings, dataDir),
	}

	if tsActive {
		cfg["endpoints"] = []map[string]any{buildTailscaleEndpoint(ts, dataDir)}
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	rules := buildUIRules(tsActive, clashRuleInfos)
	return append(raw, '\n'), rules, nil
}

func compileSingBoxProfile(profile model.Profile, settings model.Settings, ts model.TailscaleConfig, dataDir string) ([]byte, []model.RuleInfo, error) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(profile.RawConfig), &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse sing-box json: %w", err)
	}
	tsActive := ts.Enabled && profile.InjectTailscale

	cfg["log"] = buildLogSection(settings)
	cfg["inbounds"] = buildInboundsSection(settings)
	cfg["experimental"] = buildExperimentalSection(settings, dataDir)

	tsTag := "tailscale"
	if tsActive {
		var eps []map[string]any
		eps, tsTag = mergeTailscaleEndpoint(cfg["endpoints"], buildTailscaleEndpoint(ts, dataDir), ts, dataDir)
		cfg["endpoints"] = eps
	}

	if settings.Dns.Override {
		cfg["dns"] = buildDNSSectionWithMeta(settings, tsActive, ClashMeta{})
	} else if _, ok := cfg["dns"]; !ok {
		cfg["dns"] = buildDNSSection(settings, tsActive)
	} else if tsActive {
		cfg["dns"] = ensureTailscaleInDNS(cfg["dns"], tsTag)
	}

	// Ensure DIRECT outbound exists (respecting existing "direct" or "DIRECT" tag)
	// and include endpoints (e.g., tailscale / wireguard) in the auto-generated selector.
	outbounds := normalizeObjSlice(cfg["outbounds"])
	endpoints := normalizeObjSlice(cfg["endpoints"])
	directTag := ""
	hasSelect := false
	var epTags []string
	var obTags []string
	groupTags := map[string]bool{}
	seenTag := map[string]bool{}
	for _, ep := range endpoints {
		if t, _ := ep["tag"].(string); t != "" && !seenTag[t] {
			seenTag[t] = true
			epTags = append(epTags, t)
		}
	}
	for _, ob := range outbounds {
		if t, _ := ob["tag"].(string); t != "" {
			if t == "DIRECT" || t == "direct" {
				if directTag == "" {
					directTag = t
				}
			}
			if ob["type"] == "selector" || ob["type"] == "urltest" || ob["outbounds"] != nil {
				groupTags[t] = true
			}
			if t == "节点选择" {
				hasSelect = true
			}
			if !seenTag[t] {
				seenTag[t] = true
				obTags = append(obTags, t)
			}
		}
	}
	if directTag == "" {
		directTag = "DIRECT"
		outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "DIRECT"})
		if !seenTag["DIRECT"] {
			seenTag["DIRECT"] = true
			obTags = append(obTags, "DIRECT")
		}
	}

	routeMap, _ := cfg["route"].(map[string]any)
	if routeMap == nil {
		routeMap = map[string]any{}
	}

	tags := append(epTags, obTags...)
	if !hasSelect {
		if len(tags) == 0 {
			tags = []string{directTag}
		}
		defTag := tags[0]
		if rf, _ := routeMap["final"].(string); rf != "" && seenTag[rf] {
			defTag = rf
			if !groupTags[rf] {
				routeMap["final"] = "节点选择"
			}
		}
		outbounds = append([]map[string]any{{
			"type":      "selector",
			"tag":       "节点选择",
			"outbounds": tags,
			"default":   defTag,
		}}, outbounds...)
	}
	cfg["outbounds"] = outbounds
	if _, ok := routeMap["default_domain_resolver"]; !ok {
		routeMap["default_domain_resolver"] = firstDNSTag(cfg["dns"], "dns-local")
	}
	if _, ok := routeMap["final"]; !ok {
		routeMap["final"] = "节点选择"
	}
	routeMap["auto_detect_interface"] = true

	existingRules := normalizeObjSlice(routeMap["rules"])
	routeMap["rules"] = mergePreRulesWithTags(settings, tsActive, tsTag, directTag, existingRules)
	cfg["route"] = routeMap

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return append(raw, '\n'), buildUIRules(tsActive, extractRuleInfos(existingRules)), nil
}

func buildLogSection(s model.Settings) map[string]any {
	level := firstNonEmpty(s.LogLevel, "info")
	return map[string]any{
		"level":     level,
		"timestamp": true,
	}
}

func buildDNSSection(s model.Settings, tsActive bool) map[string]any {
	return buildDNSSectionWithMeta(s, tsActive, ClashMeta{})
}

func parseDNSServer(tag, raw, detour string) map[string]any {
	addr := strings.TrimSpace(raw)
	if addr == "" || strings.EqualFold(addr, "system") || strings.EqualFold(addr, "local") {
		return nil
	}
	if strings.HasPrefix(addr, "https://") {
		u, err := url.Parse(addr)
		if err != nil || u.Hostname() == "" {
			return nil
		}
		srv := map[string]any{
			"type":   "https",
			"tag":    tag,
			"server": u.Hostname(),
		}
		if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
			srv["server_port"] = p
		}
		if u.Path != "" && u.Path != "/dns-query" {
			srv["path"] = u.Path
		}
		if detour != "" {
			srv["detour"] = detour
		}
		return srv
	}
	if strings.HasPrefix(addr, "tls://") {
		u, err := url.Parse(addr)
		if err != nil || u.Hostname() == "" {
			return nil
		}
		srv := map[string]any{
			"type":   "tls",
			"tag":    tag,
			"server": u.Hostname(),
		}
		if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
			srv["server_port"] = p
		}
		if detour != "" {
			srv["detour"] = detour
		}
		return srv
	}
	host := strings.TrimPrefix(addr, "udp://")
	port := 53
	if h, pStr, ok := strings.Cut(host, ":"); ok && !strings.Contains(host, "]") {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			host = h
			port = p
		}
	}
	if host == "" {
		return nil
	}
	srv := map[string]any{
		"type":        "udp",
		"tag":         tag,
		"server":      host,
		"server_port": port,
	}
	if detour != "" {
		srv["detour"] = detour
	}
	return srv
}

func buildDNSSectionWithMeta(s model.Settings, tsActive bool, meta ClashMeta) map[string]any {
	servers := []map[string]any{
		{"type": "local", "tag": "dns-local"},
	}
	var rules []map[string]any
	finalTag := "dns-local"

	if tsActive {
		servers = append(servers, map[string]any{
			"type":                     "tailscale",
			"tag":                      "dns-tailscale",
			"endpoint":                 "tailscale",
			"accept_default_resolvers": false,
		})
		rules = append(rules, map[string]any{
			"domain_suffix": []string{".ts.net"},
			"server":        "dns-tailscale",
		})
	}

	// Custom DNS override from UI settings or Clash YAML dns section.
	useCustom := s.Dns.Override || meta.HasDNS
	directAddr := meta.DirectDNS
	remoteAddr := meta.RemoteDNS
	hostLines := meta.Hosts
	if s.Dns.Override {
		directAddr = s.Dns.DirectServer
		remoteAddr = s.Dns.RemoteServer
		hostLines = s.Dns.Hosts
	}
	if useCustom {
		if ds := parseDNSServer("dns-direct", directAddr, ""); ds != nil {
			servers = append(servers, ds)
			finalTag = "dns-direct"
		}
		if rs := parseDNSServer("dns-remote", remoteAddr, "节点选择"); rs != nil {
			servers = append(servers, rs)
			finalTag = "dns-remote"
			if directAddr != "" {
				rules = append(rules, map[string]any{
					"domain_suffix": []string{".cn"},
					"server":        "dns-direct",
				})
			}
		}
	}

	// Optional static hosts mapping ("domain=ip").
	if len(hostLines) > 0 {
		predefined := map[string][]string{}
		for _, line := range hostLines {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if ok && k != "" && v != "" {
				predefined[k] = append(predefined[k], v)
			}
		}
		if len(predefined) > 0 {
			servers = append(servers, map[string]any{
				"type":       "hosts",
				"tag":        "dns-hosts",
				"predefined": predefined,
			})
			rules = append([]map[string]any{{
				"domain": keysOf(predefined),
				"server": "dns-hosts",
			}}, rules...)
		}
	}

	fakeIP := s.FakeIP || (!s.Dns.Override && meta.FakeIP)
	if fakeIP {
		v4Range := firstNonEmpty(s.Dns.FakeIPv4Range, meta.FakeIPRange, "198.18.0.0/15")
		fSrv := map[string]any{
			"type":        "fakeip",
			"tag":         "dns-fakeip",
			"inet4_range": v4Range,
		}
		if s.IPv6 {
			fSrv["inet6_range"] = firstNonEmpty(s.Dns.FakeIPv6Range, "fc00::/18")
		}
		servers = append(servers, fSrv)
	}

	dns := map[string]any{
		"servers": servers,
		"final":   finalTag,
	}
	if s.Dns.Override && s.Dns.Strategy != "" {
		dns["strategy"] = s.Dns.Strategy
	}
	if len(rules) > 0 {
		dns["rules"] = rules
	}
	return dns
}

func keysOf(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func buildInboundsSection(s model.Settings) []map[string]any {
	listen := "127.0.0.1"
	if s.AllowLan {
		listen = "0.0.0.0"
	}
	port := s.MixedPort
	if port <= 0 {
		port = 7890
	}
	inbounds := []map[string]any{
		{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      listen,
			"listen_port": port,
		},
	}
	if s.TunMode {
		mtu := s.TunMtu
		if mtu <= 0 {
			mtu = 9000
		}
		stack := firstNonEmpty(s.TunStack, "mixed")
		addrs := []string{"172.19.0.1/30"}
		if s.IPv6 {
			addrs = append(addrs, "fdfe:dcba:9876::1/126")
		}
		inbound := map[string]any{
			"type":         "tun",
			"tag":          "tun-in",
			"address":      addrs,
			"mtu":          mtu,
			"auto_route":   true,
			"strict_route": s.StrictRoute,
			"stack":        stack,
		}
		if runtime.GOOS == "darwin" {
			// Leave dns_address unset: sing-box then intercepts the next
			// address of each family itself, before ordinary route rules.
			inbound["dns_mode"] = "native"
		}
		inbounds = append(inbounds, inbound)
	}
	return inbounds
}

func buildTailscaleEndpoint(ts model.TailscaleConfig, dataDir string) map[string]any {
	ep := map[string]any{
		"type":                        "tailscale",
		"tag":                         "tailscale",
		"state_directory":             filepath.Join(dataDir, "tailscale-state"),
		"hostname":                    firstNonEmpty(ts.Hostname, "nexa-macos"),
		"accept_routes":               ts.AcceptRoutes,
		"exit_node_allow_lan_access":  ts.ExitNodeAllowLAN,
		"advertise_exit_node":         ts.AdvertiseExitNode,
	}
	if ts.ControlURL != "" && ts.ControlURL != "https://controlplane.tailscale.com" {
		ep["control_url"] = ts.ControlURL
	}
	if ts.AuthKey != "" {
		ep["auth_key"] = ts.AuthKey
	}
	if ts.ExitNode != "" {
		ep["exit_node"] = ts.ExitNode
	}
	return ep
}

func buildRouteSection(s model.Settings, tsActive bool, extraRules []map[string]any) map[string]any {
	return buildRouteSectionWithSets(s, tsActive, extraRules, nil, true)
}

func buildRouteSectionWithSets(s model.Settings, tsActive bool, extraRules, ruleSets []map[string]any, sniff bool) map[string]any {
	rules := mergePreRulesWithOpts(s, tsActive, "tailscale", "DIRECT", extraRules, sniff)
	route := map[string]any{
		"default_domain_resolver": "dns-local",
		"auto_detect_interface":   true,
		"rules":                   rules,
		"final":                   "节点选择",
	}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	return route
}

func mergePreRules(s model.Settings, tsActive bool, existing []map[string]any) []map[string]any {
	return mergePreRulesWithTags(s, tsActive, "tailscale", "DIRECT", existing)
}

func mergePreRulesWithTags(s model.Settings, tsActive bool, tsTag, directTag string, existing []map[string]any) []map[string]any {
	sniff := true
	if s.Dns.Override {
		sniff = s.Dns.Sniff
	}
	return mergePreRulesWithOpts(s, tsActive, tsTag, directTag, existing, sniff)
}

func mergePreRulesWithOpts(s model.Settings, tsActive bool, tsTag, directTag string, existing []map[string]any, sniff bool) []map[string]any {
	if tsTag == "" {
		tsTag = "tailscale"
	}
	if directTag == "" {
		directTag = "DIRECT"
	}
	macTun := runtime.GOOS == "darwin" && s.TunMode
	hijack := map[string]any{"protocol": "dns", "action": "hijack-dns"}
	if macTun {
		// The TUN's own resolver is intercepted by sing-box before routing.
		// Don't also redirect packets meant for more specific split resolvers.
		hijack["inbound"] = "mixed-in"
	}
	var rules []map[string]any
	if sniff {
		rules = append(rules, map[string]any{"action": "sniff"})
	}
	rules = append(rules,
		hijack,
		map[string]any{"clash_mode": "direct", "outbound": directTag},
		map[string]any{"clash_mode": "global", "outbound": "节点选择"},
	)
	if tsActive {
		rules = append(rules,
			map[string]any{"ip_cidr": []string{"100.64.0.0/10"}, "outbound": tsTag},
			map[string]any{"domain_suffix": []string{".ts.net"}, "outbound": tsTag},
		)
	}
	for _, r := range existing {
		if _, hasAction := r["action"]; hasAction && r["action"] == "sniff" {
			continue
		}
		if !macTun && r["protocol"] == "dns" {
			continue
		}
		rules = append(rules, r)
	}
	return rules
}

func buildExperimentalSection(s model.Settings, dataDir string) map[string]any {
	apiPort := s.ApiPort
	if apiPort <= 0 {
		apiPort = 9090
	}
	mode := firstNonEmpty(s.Mode, "rule")
	return map[string]any{
		"clash_api": map[string]any{
			"external_controller":                  fmt.Sprintf("127.0.0.1:%d", apiPort),
			"default_mode":                         mode,
			"access_control_allow_origin":          []string{"*"},
			"access_control_allow_private_network": true,
		},
		"cache_file": map[string]any{
			"enabled": true,
			"path":    filepath.Join(dataDir, "cache.db"),
		},
	}
}

func firstDNSTag(raw any, fallback string) string {
	m, ok := raw.(map[string]any)
	if !ok {
		return fallback
	}
	for _, s := range normalizeObjSlice(m["servers"]) {
		if t, _ := s["tag"].(string); t != "" {
			if s["type"] == "local" || t == "dns-local" {
				return t
			}
		}
	}
	for _, s := range normalizeObjSlice(m["servers"]) {
		if t, _ := s["tag"].(string); t != "" {
			return t
		}
	}
	return fallback
}

func ensureTailscaleInDNS(raw any, tsTag string) map[string]any {
	m, ok := raw.(map[string]any)
	if !ok {
		return buildDNSSection(model.DefaultSettings(), true)
	}
	if tsTag == "" {
		tsTag = "tailscale"
	}
	servers := normalizeObjSlice(m["servers"])
	hasLocal := false
	hasTS := false
	for _, s := range servers {
		if s["tag"] == "dns-local" || s["type"] == "local" {
			hasLocal = true
		}
		if s["type"] == "tailscale" {
			hasTS = true
		}
	}
	if !hasLocal {
		servers = append([]map[string]any{{"type": "local", "tag": "dns-local"}}, servers...)
	}
	if !hasTS {
		servers = append(servers, map[string]any{
			"type":                     "tailscale",
			"tag":                      "dns-tailscale",
			"endpoint":                 tsTag,
			"accept_default_resolvers": false,
		})
	}
	m["servers"] = servers
	rules := normalizeObjSlice(m["rules"])
	hasTSRule := false
	for _, r := range rules {
		if r["server"] == "dns-tailscale" {
			hasTSRule = true
		}
	}
	if !hasTSRule {
		rules = append([]map[string]any{{"domain_suffix": []string{".ts.net"}, "server": "dns-tailscale"}}, rules...)
	}
	m["rules"] = rules
	return m
}

func mergeTailscaleEndpoint(raw any, tsEp map[string]any, ts model.TailscaleConfig, dataDir string) ([]map[string]any, string) {
	eps := normalizeObjSlice(raw)
	for _, ep := range eps {
		if ep["type"] == "tailscale" {
			// Preserve the user's own Tailscale endpoint (including its tag like "tailscale-exit")
			// so existing route.final / DNS references stay valid.
			tag, _ := ep["tag"].(string)
			if tag == "" {
				tag = "tailscale"
				ep["tag"] = tag
			}
			// Resolve relative state_directory under dataDir so root/elevated workers can always write it.
			if sd, _ := ep["state_directory"].(string); sd != "" && !filepath.IsAbs(sd) {
				ep["state_directory"] = filepath.Join(dataDir, sd)
			} else if sd == "" {
				ep["state_directory"] = filepath.Join(dataDir, "tailscale-state")
			}
			// If user requested interactive browser login, strip stale auth_key from profile.
			if ts.ForceInteractive {
				delete(ep, "auth_key")
			} else if ts.AuthKey != "" {
				ep["auth_key"] = ts.AuthKey
			}
			// Legacy UI preferences stored display names, which need not match MagicDNS.
			// A verified IP selection still overrides the imported endpoint.
			if target := strings.TrimSpace(ts.ExitNode); target != "" {
				original, _ := ep["exit_node"].(string)
				_, originalErr := netip.ParseAddr(original)
				if _, err := netip.ParseAddr(target); err == nil || originalErr != nil {
					ep["exit_node"] = target
				}
			}
			return eps, tag
		}
	}
	return append(eps, tsEp), "tailscale"
}

func normalizeObjSlice(raw any) []map[string]any {
	switch arr := raw.(type) {
	case []map[string]any:
		return arr
	case []any:
		out := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func buildUIRules(tsActive bool, parsed []model.RuleInfo) []model.RuleInfo {
	var out []model.RuleInfo
	id := 1
	if tsActive {
		out = append(out,
			model.RuleInfo{ID: id, Type: "IP-CIDR", Payload: "100.64.0.0/10", Outbound: "tailscale", Hits: 0, Note: "Tailscale CGNAT"},
			model.RuleInfo{ID: id + 1, Type: "DOMAIN-SUFFIX", Payload: ".ts.net", Outbound: "tailscale", Hits: 0, Note: "MagicDNS"},
		)
		id += 2
	}
	for _, r := range parsed {
		r.ID = id
		out = append(out, r)
		id++
	}
	out = append(out, model.RuleInfo{
		ID:       id,
		Type:     "FINAL",
		Payload:  "*",
		Outbound: "节点选择",
		Note:     "默认兜底策略",
	})
	return out
}

func extractRuleInfos(rules []map[string]any) []model.RuleInfo {
	var out []model.RuleInfo
	id := 1
	for _, r := range rules {
		ob, _ := r["outbound"].(string)
		if ob == "" {
			continue
		}
		if d, ok := r["domain_suffix"]; ok {
			for _, s := range sliceStr(d) {
				if s == ".ts.net" && ob == "tailscale" {
					continue
				}
				out = append(out, model.RuleInfo{ID: id, Type: "DOMAIN-SUFFIX", Payload: s, Outbound: ob})
				id++
			}
		}
		if c, ok := r["ip_cidr"]; ok {
			for _, s := range sliceStr(c) {
				if s == "100.64.0.0/10" && ob == "tailscale" {
					continue
				}
				out = append(out, model.RuleInfo{ID: id, Type: "IP-CIDR", Payload: s, Outbound: ob})
				id++
			}
		}
		if boolVal(r["ip_is_private"]) {
			out = append(out, model.RuleInfo{ID: id, Type: "GEOIP", Payload: "private", Outbound: ob})
			id++
		}
	}
	return out
}

// MatchRule evaluates a domain or IP query against compiled rules.
func MatchRule(rules []model.RuleInfo, query string, currentChoice func(string) string) *model.RuleMatchResult {
	q := strings.TrimSpace(strings.ToLower(query))
	q = strings.TrimPrefix(q, "https://")
	q = strings.TrimPrefix(q, "http://")
	if idx := strings.Index(q, "/"); idx >= 0 {
		q = q[:idx]
	}
	if host, _, ok := strings.Cut(q, ":"); ok && host != "" && !strings.Contains(q, "::") {
		q = host
	}
	if q == "" {
		return nil
	}

	var matched *model.RuleInfo
	addr, addrErr := netip.ParseAddr(q)
	for i := range rules {
		r := &rules[i]
		switch r.Type {
		case "IP-CIDR", "IP-CIDR6":
			if addrErr == nil {
				if pfx, err := netip.ParsePrefix(r.Payload); err == nil && pfx.Contains(addr) {
					matched = r
				}
			}
		case "GEOIP":
			if addrErr == nil && strings.Contains(r.Payload, "private") && (addr.IsPrivate() || addr.IsLoopback()) {
				matched = r
			} else if strings.Contains(strings.ToUpper(r.Payload), "CN") && strings.HasSuffix(q, ".cn") {
				matched = r
			}
		case "DOMAIN":
			if q == strings.ToLower(r.Payload) {
				matched = r
			}
		case "DOMAIN-SUFFIX":
			sfx := strings.TrimPrefix(strings.ToLower(r.Payload), ".")
			if q == sfx || strings.HasSuffix(q, "."+sfx) {
				matched = r
			}
		case "DOMAIN-KEYWORD":
			if strings.Contains(q, strings.ToLower(r.Payload)) {
				matched = r
			}
		case "GEOSITE":
			if strings.EqualFold(r.Payload, "cn") {
				for _, kw := range []string{".cn", "bilibili.com", "qq.com", "baidu.com", "taobao.com", "aliyun.com"} {
					if strings.HasSuffix(q, kw) || q == strings.TrimPrefix(kw, ".") {
						matched = r
						break
					}
				}
			}
		case "FINAL":
			if matched == nil {
				matched = r
			}
		}
		if matched != nil && r.Type != "FINAL" {
			break
		}
	}

	if matched == nil && len(rules) > 0 {
		matched = &rules[len(rules)-1]
	}
	if matched == nil {
		return nil
	}

	resolved := matched.Outbound
	if currentChoice != nil {
		resolved = currentChoice(matched.Outbound)
	}
	return &model.RuleMatchResult{
		Rule:         *matched,
		TargetGroup:  matched.Outbound,
		ResolvedNode: resolved,
	}
}
