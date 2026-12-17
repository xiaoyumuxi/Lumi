import { signal } from "nsh";

export const daemonUrl = signal("http://127.0.0.1:9091");

export interface ApiDnsConfig {
  override: boolean;
  directServer: string;
  remoteServer: string;
  strategy: "" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only";
  fakeIpv4Range: string;
  fakeIpv6Range: string;
  sniff: boolean;
  hosts: string[];
}

export interface ApiShortcutConfig {
  toggleWindow: string;
  toggleSystemProxy: string;
  toggleTun: string;
}

export interface ApiWebDAVConfig {
  url: string;
  username: string;
  password?: string;
  path: string;
}

export interface ApiGeoItem {
  tag: string;
  label: string;
  installed: boolean;
  size: number;
  updatedAt: number;
}

export interface ApiSettings {
  engine: "sing-box" | "rill";
  mode: "rule" | "global" | "direct";
  tunMode: boolean;
  tunStack: "mixed" | "system" | "gvisor";
  strictRoute: boolean;
  autoSwitch?: boolean;
  backupNode?: string;
  directFallback?: boolean;
  systemProxy: boolean;
  systemProxyMode: "manual" | "pac";
  systemProxyBypass: string;
  systemProxyGuard: boolean;
  mixedPort: number;
  apiPort: number;
  tunMtu: number;
  allowLan: boolean;
  ipv6: boolean;
  fakeIp: boolean;
  logLevel: "debug" | "info" | "warn" | "error";
  delayTestUrl: string;
  delayTestTimeout: number;
  activeProfileId: string;
  launchAtLogin: boolean;
  silentStart: boolean;
  dns: ApiDnsConfig;
  shortcuts: ApiShortcutConfig;
  webdav: ApiWebDAVConfig;
}

export interface ApiProfile {
  id: string;
  name: string;
  kind: "remote" | "local";
  url?: string;
  used?: number;
  total?: number;
  expire?: number;
  updated: number;
  nodes: number;
  format: "Clash" | "sing-box";
  autoUpdate?: number;
  userAgent?: string;
  injectTailscale: boolean;
  rawConfig: string;
}

export type TransportPolicy = "auto" | "direct-preferred" | "direct-only" | "relay-preferred" | "relay-only";

export interface ApiTailscalePing {
  path?: "direct" | "peer-relay" | "derp" | "unknown";
  derpRegionId?: number;
  derpRegionCode?: string;
  latencyMs: number;
  isDirect: boolean;
  endpoint?: string;
  error?: string;
}

export interface ApiTailscaleConfig {
  transportPolicy?: TransportPolicy;
  pinnedExitId?: string;
  exitRelayId?: string;
  customDerpUrl?: string;
  enabled: boolean;
  hostname: string;
  controlUrl: string;
  authKey?: string;
  exitNode?: string;
  exitNodeAllowLan: boolean;
  magicDns: boolean;
  acceptRoutes: boolean;
  advertiseExitNode: boolean;
  splitMode: "hybrid" | "exit-all" | "tailnet-only";
}

export interface ApiTailscalePeer {
  stableId: string;
  name: string;
  ip: string;
  fqdn: string;
  ipv6?: string;
  os: string;
  online: boolean;
  self?: boolean;
  ssh?: boolean;
  exitNode?: boolean;
  exitNodeOption?: boolean;
  active?: boolean;
  rxBytes: number;
  txBytes: number;
  lastSeen?: number;
}

export interface ApiTailscaleStatus {
  provider?: "system";
  available?: boolean;
  message?: string;
  transportSupported?: boolean;
  exitRelaySupported?: boolean;
  customDerpSupported?: boolean;
  enabled: boolean;
  backendState: string;
  authUrl?: string;
  networkName?: string;
  magicDnsSuffix?: string;
  self?: ApiTailscalePeer;
  exitNode?: ApiTailscalePeer;
  peers: ApiTailscalePeer[];
  config: ApiTailscaleConfig;
  error?: string;
}

export interface ApiCoreReleaseInfo {
  engine: string;
  current: string;
  channel: "release" | "beta";
  targetVersion: string;
  latestRelease: string;
  latestBeta: string;
  hasUpdate: boolean;
  htmlUrl: string;
  publishedAt: string;
}

export interface ApiTunServiceStatus {
  supported: boolean;
  installed: boolean;
  running: boolean;
  upToDate: boolean;
}

export interface ApiDaemonStatus {
  supervisor?: string;
  warnings?: string[];
  coreState: "running" | "restarting" | "stopped" | "error";
  engine: "sing-box" | "rill";
  version: string;
  workerPid: number;
  startedAt: number;
  restartCount: number;
  lastError?: string;
  memoryBytes: number;
  goroutines: number;
  activeProfileId: string;
  settings: ApiSettings;
  tailscaleState: string;
  tunService?: ApiTunServiceStatus;
}

export interface ApiRule {
  id: number;
  type: string;
  payload: string;
  outbound: string;
  hits: number;
  note?: string;
}

export interface ApiRuleMatch {
  rule: ApiRule;
  targetGroup: string;
  resolvedNode: string;
}

export interface ApiClashProxy {
  name: string;
  type: string;
  udp?: boolean;
  now?: string;
  all?: string[];
  history?: { time: string; delay: number }[];
}

export interface ApiClashProxiesResp {
  lastTcpExit?: string;
  proxies: Record<string, ApiClashProxy>;
}

export interface ApiClashConn {
  id: string;
  metadata: {
    network: string;
    type: string;
    sourceIP: string;
    sourcePort: string;
    destinationIP: string;
    destinationPort: string;
    host: string;
    processPath?: string;
  };
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload?: string;
}

export interface ApiClashConnSnapshot {
  downloadTotal: number;
  uploadTotal: number;
  connections: ApiClashConn[] | null;
  memory?: number;
}

function baseUrl(): string {
  return daemonUrl().replace(/\/+$/, "");
}

function wsBaseUrl(): string {
  return baseUrl().replace(/^http:/i, "ws:").replace(/^https:/i, "wss:");
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("请求超时")), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function request<T>(path: string, init?: RequestInit, timeoutMs = 4500): Promise<T> {
  const { resp, text } = await withTimeout(
    fetch(baseUrl() + path, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
    }).then(async (resp) => ({ resp, text: await resp.text() })),
    timeoutMs,
  );
  let parsed: any = {};
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }
  if (!resp.ok) {
    throw new Error(parsed?.error || parsed?.message || `HTTP ${resp.status}`);
  }
  return parsed as T;
}

async function requestText(path: string, timeoutMs = 4500): Promise<string> {
  const resp = await withTimeout(fetch(baseUrl() + path), timeoutMs);
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(text || `HTTP ${resp.status}`);
  }
  return text;
}

export interface ConnectivityTarget {
  id: string;
  name: string;
  url: string;
}

export interface ConnectivityResult {
  proxyStatus?: ConnectivityResult["status"] | "skipped";
  transparentStatus?: ConnectivityResult["status"] | "skipped";
  id: string;
  status: "reachable" | "restricted" | "failed" | "redirect";
  httpStatus: number;
  latencyMs: number;
  checkedAt: number;
  detail: string;
}

const connectivityPath = "/api/v1/connectivity";

export const api = {
  applyAppUpdate: (fromVersion: string, toVersion: string) =>
    request<{ version: string; mode: "delta" | "full"; downloadedBytes: number; fullBytes: number; restarting: boolean }>(
      "/api/v1/app-update/apply", { method: "POST", body: JSON.stringify({ fromVersion, toVersion }) }, 300000),
  connectivityTargets: (signal: AbortSignal) => request<{ targets: ConnectivityTarget[] }>(connectivityPath, { signal }),
  checkConnectivity: (target: { id: string; url?: string }, signal: AbortSignal) =>
    request<ConnectivityResult>(connectivityPath, { method: "POST", body: JSON.stringify(target), signal }, 30000),
  status: () => request<ApiDaemonStatus>("/api/v1/status", undefined, 2000),
  coreStart: () => request<ApiDaemonStatus>("/api/v1/core/start", { method: "POST" }, 90000),
  coreStop: () => request<ApiDaemonStatus>("/api/v1/core/stop", { method: "POST" }, 8000),
  coreRestart: () => request<ApiDaemonStatus>("/api/v1/core/restart", { method: "POST" }, 90000),
  checkCoreReleases: (channel: "release" | "beta") =>
    request<ApiCoreReleaseInfo>(`/api/v1/core/releases?channel=${channel}`, undefined, 14000),
  geoStatus: () => request<{ items: ApiGeoItem[] }>("/api/v1/geo/status", undefined, 5000),
  geoUpdate: () => request<{ items: ApiGeoItem[] }>("/api/v1/geo/update", { method: "POST" }, 120000),
  backupExport: () => request<Record<string, unknown>>("/api/v1/backup/export", undefined, 10000),
  backupImport: (snapshot: unknown) =>
    request<{ ok: boolean; profiles: number }>("/api/v1/backup/import", { method: "POST", body: JSON.stringify(snapshot) }, 30000),
  webdavTest: (cfg?: Partial<ApiWebDAVConfig>) =>
    request<{ ok: boolean; status: number }>("/api/v1/backup/webdav/test", { method: "POST", body: JSON.stringify(cfg ?? {}) }, 25000),
  webdavUpload: (cfg?: Partial<ApiWebDAVConfig>) =>
    request<{ ok: boolean; bytes: number }>("/api/v1/backup/webdav/upload", { method: "POST", body: JSON.stringify(cfg ?? {}) }, 30000),
  webdavDownload: (cfg?: Partial<ApiWebDAVConfig>) =>
    request<{ ok: boolean; profiles: number }>("/api/v1/backup/webdav/download", { method: "POST", body: JSON.stringify(cfg ?? {}) }, 30000),

  getSettings: () => request<ApiSettings>("/api/v1/settings"),
  patchSettings: (patch: Partial<ApiSettings>) =>
    request<ApiSettings>(
      "/api/v1/settings",
      { method: "PATCH", body: JSON.stringify(patch) },
      patch.tunMode ? 90000 : 12000,
    ),
  getTunService: () => request<ApiTunServiceStatus>("/api/v1/tun/service"),
  installTunService: (enableTun = false) =>
    request<ApiDaemonStatus>(
      "/api/v1/tun/service/install",
      { method: "POST", body: JSON.stringify({ enableTun }) },
      90000,
    ),
  uninstallTunService: () =>
    request<ApiDaemonStatus>("/api/v1/tun/service/uninstall", { method: "POST" }, 90000),

  getProfiles: () =>
    request<{ profiles: ApiProfile[]; activeProfileId: string }>("/api/v1/profiles"),
  importProfile: (body: {
    name?: string;
    url?: string;
    rawConfig?: string;
    format?: "Clash" | "sing-box";
    injectTailscale?: boolean;
    activate?: boolean;
    userAgent?: string;
  }) =>
    request<ApiProfile>("/api/v1/profiles/import", { method: "POST", body: JSON.stringify(body) }, 16000),
  importProfileFile: (body: {
    path?: string;
    name?: string;
    dataBase64?: string;
    injectTailscale?: boolean;
    activate?: boolean;
  }) =>
    request<ApiProfile>("/api/v1/profiles/import-file", { method: "POST", body: JSON.stringify(body) }, 16000),
  updateProfile: (id: string) =>
    request<ApiProfile>(`/api/v1/profiles/${encodeURIComponent(id)}/update`, { method: "POST" }, 16000),
  saveProfile: (id: string, body: Partial<ApiProfile>) =>
    request<ApiProfile>(`/api/v1/profiles/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }, 8000),
  activateProfile: (id: string) =>
    request<{ activeProfileId: string; status: ApiDaemonStatus }>(
      `/api/v1/profiles/${encodeURIComponent(id)}/activate`,
      { method: "POST" },
      8000,
    ),
  deleteProfile: (id: string) =>
    request<{ deleted: string; activeProfileId: string }>(
      `/api/v1/profiles/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  getCompiledProfile: (id: string) =>
    requestText(`/api/v1/profiles/${encodeURIComponent(id)}/compiled`),

  getTailscaleStatus: () => request<ApiTailscaleStatus>("/api/v1/tailscale/status", undefined, 3000),
  patchTailscaleConfig: (patch: Partial<ApiTailscaleConfig>) =>
    request<ApiTailscaleStatus>("/api/v1/tailscale/config", { method: "PATCH", body: JSON.stringify(patch) }, 8000),
  pingTailscale: (ipOrName: string, signal?: AbortSignal) =>
    request<ApiTailscalePing>(
      "/api/v1/tailscale/ping",
      { method: "POST", signal, body: JSON.stringify({ target: ipOrName, ip: ipOrName }) },
      8000,
    ),
  loginTailscale: () =>
    request<{ authUrl?: string; opened?: boolean; alreadyLoggedIn?: boolean; status?: ApiTailscaleStatus }>(
      "/api/v1/tailscale/login",
      { method: "POST" },
      90000,
    ),
  logoutTailscale: () => request<{ ok: boolean }>("/api/v1/tailscale/logout", { method: "POST" }, 5000),

  getRules: () => request<{ rules: ApiRule[] }>("/api/v1/rules"),
  matchRule: (query: string) =>
    request<ApiRuleMatch>("/api/v1/rules/match", { method: "POST", body: JSON.stringify({ query }) }),

  getClashProxies: () => request<ApiClashProxiesResp>("/api/v1/clash/proxies"),
  selectClashProxy: (group: string, name: string) =>
    request<Record<string, never>>(`/api/v1/clash/proxies/${encodeURIComponent(group)}`, {
      method: "PUT",
      body: JSON.stringify({ name }),
    }),
  testClashDelay: (name: string, url: string, timeout: number) =>
    request<{ delay?: number }>(
      `/api/v1/clash/proxies/${encodeURIComponent(name)}/delay?url=${encodeURIComponent(url)}&timeout=${timeout}`,
      undefined,
      timeout + 1500,
    ),
  closeClashConn: (id: string) =>
    request<Record<string, never>>(`/api/v1/clash/connections/${encodeURIComponent(id)}`, { method: "DELETE" }),
  closeAllClashConns: () =>
    request<Record<string, never>>("/api/v1/clash/connections", { method: "DELETE" }),

  openWs: (path: string): WebSocket => new WebSocket(wsBaseUrl() + path),
};
