package model

// DnsConfig stores user-configurable DNS & sniffing overrides.
type DnsConfig struct {
	Override      bool     `json:"override"`
	DirectServer  string   `json:"directServer"`
	RemoteServer  string   `json:"remoteServer"`
	Strategy      string   `json:"strategy"` // "" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
	FakeIPv4Range string   `json:"fakeIpv4Range"`
	FakeIPv6Range string   `json:"fakeIpv6Range"`
	Sniff         bool     `json:"sniff"`
	Hosts         []string `json:"hosts"` // "domain=ip" lines
}

// ShortcutConfig stores desktop global shortcut bindings.
type ShortcutConfig struct {
	ToggleWindow      string `json:"toggleWindow"`
	ToggleSystemProxy string `json:"toggleSystemProxy"`
	ToggleTun         string `json:"toggleTun"`
}

// WebDAVConfig stores WebDAV backup target settings.
type WebDAVConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	Path     string `json:"path"`
}

// Settings stores core, proxy, TUN, DNS, desktop, and delay test configuration.
type Settings struct {
	Engine            string         `json:"engine"`
	Mode              string         `json:"mode"`
	TunMode           bool           `json:"tunMode"`
	TunStack          string         `json:"tunStack"`
	StrictRoute       bool           `json:"strictRoute"`
	SystemProxy       bool           `json:"systemProxy"`
	SystemProxyMode   string         `json:"systemProxyMode"` // "manual" | "pac"
	SystemProxyBypass string         `json:"systemProxyBypass"`
	SystemProxyGuard  bool           `json:"systemProxyGuard"`
	MixedPort         int            `json:"mixedPort"`
	ApiPort           int            `json:"apiPort"`
	TunMtu            int            `json:"tunMtu"`
	AllowLan          bool           `json:"allowLan"`
	IPv6              bool           `json:"ipv6"`
	FakeIP            bool           `json:"fakeIp"`
	LogLevel          string         `json:"logLevel"`
	DelayTestURL      string         `json:"delayTestUrl"`
	DelayTestTimeout  int            `json:"delayTestTimeout"`
	ActiveProfileID   string         `json:"activeProfileId"`
	LaunchAtLogin     bool           `json:"launchAtLogin"`
	SilentStart       bool           `json:"silentStart"`
	Dns               DnsConfig      `json:"dns"`
	Shortcuts         ShortcutConfig `json:"shortcuts"`
	WebDAV            WebDAVConfig   `json:"webdav"`
}

const DefaultSystemProxyBypass = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,*.local"

// DefaultSettings returns safe non-root defaults so the worker boots cleanly on macOS/dev.
func DefaultSettings() Settings {
	return Settings{
		Engine:            "sing-box",
		Mode:              "rule",
		TunMode:           false,
		TunStack:          "mixed",
		StrictRoute:       true,
		SystemProxy:       false,
		SystemProxyMode:   "manual",
		SystemProxyBypass: DefaultSystemProxyBypass,
		SystemProxyGuard:  true,
		MixedPort:         7890,
		ApiPort:           9090,
		TunMtu:            9000,
		AllowLan:          false,
		IPv6:              true,
		FakeIP:            false,
		LogLevel:          "info",
		DelayTestURL:      "https://www.gstatic.com/generate_204",
		DelayTestTimeout:  5000,
		ActiveProfileID:   "local-default",
		LaunchAtLogin:     false,
		SilentStart:       false,
		Dns: DnsConfig{
			Override:      false,
			DirectServer:  "223.5.5.5",
			RemoteServer:  "https://dns.google/dns-query",
			Strategy:      "prefer_ipv4",
			FakeIPv4Range: "198.18.0.0/15",
			FakeIPv6Range: "fc00::/18",
			Sniff:         true,
			Hosts:         []string{},
		},
		Shortcuts: ShortcutConfig{
			ToggleWindow:      "",
			ToggleSystemProxy: "",
			ToggleTun:         "",
		},
		WebDAV: WebDAVConfig{
			Path: "lumi-backup.json",
		},
	}
}

// Profile represents a Clash YAML or sing-box JSON subscription or local config.
type Profile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"` // "remote" | "local"
	URL             string `json:"url,omitempty"`
	Used            int64  `json:"used,omitempty"`
	Total           int64  `json:"total,omitempty"`
	Expire          int64  `json:"expire,omitempty"`
	Updated         int64  `json:"updated"`
	Nodes           int    `json:"nodes"`
	Format          string `json:"format"` // "Clash" | "sing-box"
	AutoUpdate      int    `json:"autoUpdate,omitempty"`
	UserAgent       string `json:"userAgent,omitempty"`
	InjectTailscale bool   `json:"injectTailscale"`
	RawConfig       string `json:"rawConfig"`
}

// TailscaleConfig holds user preferences for the embedded sing-box tailscale endpoint.
type TailscaleConfig struct {
	Enabled           bool   `json:"enabled"`
	Hostname          string `json:"hostname"`
	ControlURL        string `json:"controlUrl"`
	TransportPolicy   string `json:"transportPolicy"`
	PinnedExitID      string `json:"pinnedExitId,omitempty"`
	ExitRelayID       string `json:"exitRelayId,omitempty"`
	CustomDERPURL     string `json:"customDerpUrl,omitempty"`
	AuthKey           string `json:"authKey,omitempty"`
	ForceInteractive  bool   `json:"forceInteractive,omitempty"`
	ExitNode          string `json:"exitNode,omitempty"`
	ExitNodeAllowLAN  bool   `json:"exitNodeAllowLan"`
	MagicDNS          bool   `json:"magicDns"`
	AcceptRoutes      bool   `json:"acceptRoutes"`
	AdvertiseExitNode bool   `json:"advertiseExitNode"`
	SplitMode         string `json:"splitMode"` // "hybrid" | "exit-all" | "tailnet-only"
}

// DefaultTailscaleConfig returns default userspace Tailscale endpoint options.
func DefaultTailscaleConfig() TailscaleConfig {
	return TailscaleConfig{
		Enabled:           true,
		Hostname:          "nexa-macos",
		ControlURL:        "https://controlplane.tailscale.com",
		TransportPolicy:   "auto",
		ExitNode:          "",
		ExitNodeAllowLAN:  true,
		MagicDNS:          true,
		AcceptRoutes:      true,
		AdvertiseExitNode: false,
		SplitMode:         "hybrid",
	}
}

// TailscalePeerInfo describes a device in the tailnet.
type TailscalePeerInfo struct {
	StableID       string `json:"stableId"`
	Name           string `json:"name"`
	IP             string `json:"ip"`
	FQDN           string `json:"fqdn"`
	IPv6           string `json:"ipv6,omitempty"`
	OS             string `json:"os"`
	Online         bool   `json:"online"`
	Self           bool   `json:"self,omitempty"`
	SSH            bool   `json:"ssh,omitempty"`
	ExitNode       bool   `json:"exitNode,omitempty"`
	ExitNodeOption bool   `json:"exitNodeOption,omitempty"`
	Active         bool   `json:"active,omitempty"`
	RxBytes        int64  `json:"rxBytes"`
	TxBytes        int64  `json:"txBytes"`
	LastSeen       int64  `json:"lastSeen,omitempty"`
}

// TailscaleStatus combines live sing-box Tailscale endpoint state with persisted config.
type TailscaleStatus struct {
	ExitRelaySupported  bool                `json:"exitRelaySupported"`
	TransportSupported  bool                `json:"transportSupported"`
	CustomDERPSupported bool                `json:"customDerpSupported"`
	Enabled             bool                `json:"enabled"`
	BackendState        string              `json:"backendState"`
	AuthURL             string              `json:"authUrl,omitempty"`
	NetworkName         string              `json:"networkName,omitempty"`
	MagicDNSSuffix      string              `json:"magicDnsSuffix,omitempty"`
	Self                *TailscalePeerInfo  `json:"self,omitempty"`
	ExitNode            *TailscalePeerInfo  `json:"exitNode,omitempty"`
	Peers               []TailscalePeerInfo `json:"peers"`
	Config              TailscaleConfig     `json:"config"`
	Error               string              `json:"error,omitempty"`
}

// TailscalePingResult retains the original ping fields and reports the actual path.
type TailscalePingResult struct {
	LatencyMs      float64 `json:"latencyMs"`
	IsDirect       bool    `json:"isDirect"`
	Endpoint       string  `json:"endpoint"`
	PeerRelay      string  `json:"peerRelay"`
	DERPRegionCode string  `json:"derpRegionCode"`
	DERPRegionID   int32   `json:"derpRegionId"`
	Path           string  `json:"path"`
	Error          string  `json:"error"`
}

// TunServiceStatus reports whether the platform's persistent privileged TUN helper is ready.
type TunServiceStatus struct {
	Supported bool `json:"supported"`
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
	UpToDate  bool `json:"upToDate"`
}

// DaemonStatus is returned by GET /api/v1/status.
type DaemonStatus struct {
	Warnings        []string          `json:"warnings"`
	CoreState       string            `json:"coreState"`
	Engine          string            `json:"engine"`
	Version         string            `json:"version"`
	WorkerPID       int               `json:"workerPid"`
	StartedAt       int64             `json:"startedAt"`
	RestartCount    int               `json:"restartCount"`
	LastError       string            `json:"lastError,omitempty"`
	MemoryBytes     uint64            `json:"memoryBytes"`
	Goroutines      int               `json:"goroutines"`
	ActiveProfileID string            `json:"activeProfileId"`
	Settings        Settings          `json:"settings"`
	TailscaleState  string            `json:"tailscaleState"`
	TunService      *TunServiceStatus `json:"tunService,omitempty"`
}

// RuleInfo describes a compiled active routing rule.
type RuleInfo struct {
	ID       int    `json:"id"`
	Type     string `json:"type"`
	Payload  string `json:"payload"`
	Outbound string `json:"outbound"`
	Hits     int    `json:"hits"`
	Note     string `json:"note,omitempty"`
}

// RuleMatchResult is returned by POST /api/v1/rules/match.
type RuleMatchResult struct {
	Rule         RuleInfo `json:"rule"`
	TargetGroup  string   `json:"targetGroup"`
	ResolvedNode string   `json:"resolvedNode"`
}
