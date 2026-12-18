import { pingDetails, validDerpUrl } from "./pages/Transport";
import type { TransportPolicy } from "./api";
import { openUrl, platform, setColorScheme, signal } from "nsh";
import {
  api,
  daemonUrl,
  type ApiClashConnSnapshot,
  type ApiDaemonStatus,
  type ApiDnsConfig,
  type ApiProfile,
  type ApiSettings,
  type ApiShortcutConfig,
  type ApiTailscaleConfig,
  type ApiTailscaleStatus,
  type ApiTunServiceStatus,
  type ApiWebDAVConfig,
} from "./api";

// ───────────────────────── navigation & core state ─────────────────────────

export type Page =
  | "dashboard"
  | "proxies"
  | "profiles"
  | "tailscale"
  | "rules"
  | "connections"
  | "connectivity"
  | "logs"
  | "settings";
export type Mode = "rule" | "global" | "direct";
export type Engine = "sing-box" | "rill";
export type CoreState = "running" | "restarting" | "stopped" | "error";
export type ThemePref = "light" | "dark" | "system";
export type TunStack = "system" | "gvisor" | "mixed";
export type LogLevel = "debug" | "info" | "warn" | "error";
export type SplitMode = "hybrid" | "exit-all" | "tailnet-only";

export const backendMode = signal<"live" | "offline">("offline");
export const daemonWarnings = signal<string[]>([]);
export const daemonError = signal("");
export const daemonVersion = signal("未连接");
export const workerPid = signal<number | null>(null);
export const restartCount = signal(0);
export const lastCoreError = signal<string | null>(null);

export const page = signal<Page>("dashboard");
export const connected = signal(false);
export const coreState = signal<CoreState>("stopped");
export const mode = signal<Mode>("rule");
export const engine = signal<Engine>("sing-box");
export const tunMode = signal(false);
export const tunService = signal<ApiTunServiceStatus | null>(null);
export const tunServiceBusy = signal(false);
export const systemProxy = signal(false);
export const systemProxyMode = signal<"manual" | "pac">("manual");
export const systemProxyBypass = signal("localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,*.local");
export const systemProxyGuard = signal(true);
export const allowLan = signal(false);
export const launchAtLogin = signal(false);
export const silentStart = signal(false);
export const dnsConfig = signal<ApiDnsConfig>({
  override: false,
  directServer: "223.5.5.5",
  remoteServer: "https://dns.google/dns-query",
  strategy: "prefer_ipv4",
  fakeIpv4Range: "198.18.0.0/15",
  fakeIpv6Range: "fc00::/18",
  sniff: true,
  hosts: [],
});
export const shortcuts = signal<ApiShortcutConfig>({
  toggleWindow: "",
  toggleSystemProxy: "",
  toggleTun: "",
});
export const webdavConfig = signal<ApiWebDAVConfig>({
  url: "",
  username: "",
  password: "",
  path: "lumi-backup.json",
});
export const ipv6 = signal(true);
export const fakeIp = signal(false);
export const strictRoute = signal(true);
export const rustSupervisor = signal(false);
export const autoSwitch = signal(false);
export const backupNode = signal("");
export const directFallback = signal(false);
export const fallbackSaving = signal(false);
export const lastTcpExit = signal("");
let fallbackRevision = 0;
let exitRequest = 0;
export const tunStack = signal<TunStack>("mixed");
export const mixedPort = signal("7890");
export const apiPort = signal("9090");
export const tunMtu = signal("9000");
export const logLevel = signal<LogLevel>("info");
export const delayTestUrl = signal("https://www.gstatic.com/generate_204");
export const delayTestTimeout = signal("5000");

export const sidebarCollapsed = signal(false);
export const mobileMoreOpen = signal(false);
export const themePref = signal<ThemePref>("light");

export function applyTheme(pref: ThemePref) {
  themePref.set(pref);
  setColorScheme(pref);
}

export const startedAt = signal(0);
export const now = signal(Date.now());

export const MODE_LABEL: Record<Mode, string> = {
  rule: "规则",
  global: "全局",
  direct: "直连",
};

export const SPLIT_MODE_LABEL: Record<SplitMode, string> = {
  hybrid: "Clash + Tailscale 共存",
  "exit-all": "全流量经出口节点",
  "tailnet-only": "仅 Tailnet 内网",
};

// ───────────────────────── toast ─────────────────────────

export const toast = signal<{ id: number; text: string; tone: "ok" | "info" | "err" } | null>(null);
let toastTimer = 0;
export function notify(text: string, tone: "ok" | "info" | "err" = "ok") {
  clearTimeout(toastTimer);
  toast.set({ id: Date.now(), text, tone });
  toastTimer = setTimeout(() => toast.set(null), 2600);
}

// ───────────────────────── formatting ─────────────────────────

export function fmtBytes(n: number): string {
  const units = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(1)} ${units[i]}`;
}
export const fmtSpeed = (n: number) => `${fmtBytes(n)}/s`;

export function fmtDuration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const p = (v: number) => String(v).padStart(2, "0");
  return `${p(h)}:${p(m)}:${p(sec)}`;
}

export function fmtAgo(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return "刚刚";
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
}

const p2 = (v: number) => String(v).padStart(2, "0");
export function fmtClock(ts: number): string {
  const d = new Date(ts);
  return `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}
export function fmtDate(ts: number): string {
  const d = new Date(ts);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
}
export function fmtHours(hours: number): string {
  return hours % 24 === 0 ? `${hours / 24} 天` : `${hours} 小时`;
}

// ───────────────────────── live traffic & runtime telemetry ─────────────────────────

export interface Sample {
  i: number;
  up: number;
  down: number;
}
const POINTS = 48;
let seq = 0;
function emptyTraffic(): Sample[] {
  return Array.from({ length: POINTS }, () => ({ i: seq++, up: 0, down: 0 }));
}

export const traffic = signal<Sample[]>(emptyTraffic());
export const upTotal = signal(0);
export const downTotal = signal(0);
export const memory = signal(0);
export const goroutines = signal(0);
export const inbound = signal(0);
export const outbound = signal(0);

export function peakUp(): number {
  let m = 0;
  for (const s of traffic()) if (s.up > m) m = s.up;
  return m;
}
export function peakDown(): number {
  let m = 0;
  for (const s of traffic()) if (s.down > m) m = s.down;
  return m;
}

// ───────────────────────── proxies ─────────────────────────

export type Proto =
  | "Hysteria2"
  | "VLESS"
  | "Trojan"
  | "Shadowsocks"
  | "TUIC"
  | "VMess"
  | "Tailscale"
  | "Direct"
  | "Group"
  | (string & {});

export interface ProxyNode {
  name: string;
  proto: Proto;
  region: string;
  udp: boolean;
  tfo?: boolean;
  server?: string;
  base: number;
}

export interface ProxyGroup {
  name: string;
  type: "Selector" | "URLTest" | "Fallback";
  icon: string;
  nodes: string[];
}

export const nodes = signal<Record<string, ProxyNode>>({});
export const groups = signal<ProxyGroup[]>([]);
export const selected = signal<Record<string, string>>({});
export const delays = signal<Record<string, number>>({});
export const testing = signal<Record<string, boolean>>({});
export const collapsed = signal<Record<string, boolean>>({});

function requireLive(): boolean {
  if (backendMode() !== "live") {
    notify("请先通过启动脚本运行 nexa-core，再检查连接", "err");
    return false;
  }
  return true;
}

function resolveDelay(name: string, d: Record<string, number>, sel: Record<string, string>, depth = 0): number | undefined {
  if (depth > 4) return undefined;
  const n = nodes()[name];
  if (n?.proto === "Group") return sel[name] ? resolveDelay(sel[name], d, sel, depth + 1) : undefined;
  return d[name];
}

function refreshGroupDelays() {
  const d = delays();
  const sel = selected();
  const allNodes = nodes();
  const updates: Record<string, number> = {};
  for (const g of groups()) {
    const val = resolveDelay(sel[g.name] ?? "", d, sel);
    if (val !== undefined && allNodes[g.name]) updates[g.name] = val;
  }
  if (Object.keys(updates).length > 0) {
    delays.update((x) => ({ ...x, ...updates }));
  }
}

export function testNodes(names: string[]) {
  if (!requireLive()) return;
  const allNodes = nodes();
  const unique = [...new Set(names)].filter((n) => allNodes[n] && allNodes[n].proto !== "Group");
  if (unique.length === 0) return;

  testing.update((t) => ({ ...t, ...Object.fromEntries(unique.map((n) => [n, true])) }));
  const url = delayTestUrl() || "https://www.gstatic.com/generate_204";
  const timeout = Number(delayTestTimeout()) || 5000;

  const finishNode = (name: string, delay: number) => {
    delays.update((d) => ({ ...d, [name]: delay }));
    testing.update((t) => {
      if (!t[name]) return t;
      const next = { ...t };
      delete next[name];
      return next;
    });
    refreshGroupDelays();
  };

  const runHttpFallback = (pending: string[]) => {
    const queue = [...pending];
    const runNext = async (): Promise<void> => {
      const name = queue.shift();
      if (!name) return;
      try {
        const res = await api.testClashDelay(name, url, timeout);
        finishNode(name, res.delay ?? 0);
      } catch {
        finishNode(name, 0);
      }
      await runNext();
    };
    const workers = Array.from({ length: Math.min(16, queue.length) }, () => runNext());
    void Promise.all(workers).then(() => {
      refreshGroupDelays();
      void syncClashProxies();
    });
  };

  // Single-node click: fast direct HTTP request.
  if (unique.length === 1) {
    runHttpFallback(unique);
    return;
  }

  // Multi-node batch: stream concurrent Go goroutine results (24-way parallel) over WebSocket.
  try {
    const ws = api.openWs("/api/v1/proxies/delay-ws");
    const remaining = new Set(unique);
    let settled = false;

    ws.onopen = () => {
      ws.send(JSON.stringify({ names: unique, url, timeout, concurrency: 24 }));
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data)) as { name?: string; delay?: number; done?: boolean };
        if (msg.name) {
          remaining.delete(msg.name);
          finishNode(msg.name, msg.delay ?? 0);
        }
        if (msg.done) {
          settled = true;
          try {
            ws.close();
          } catch {}
          refreshGroupDelays();
          void syncClashProxies();
        }
      } catch {}
    };
    ws.onerror = () => {
      if (settled) return;
      settled = true;
      try {
        ws.close();
      } catch {}
      if (remaining.size > 0) runHttpFallback(Array.from(remaining));
    };
    ws.onclose = () => {
      if (settled) return;
      settled = true;
      if (remaining.size > 0) runHttpFallback(Array.from(remaining));
    };
  } catch {
    runHttpFallback(unique);
  }
}

export function testAllGroups(): number {
  if (!requireLive()) return 0;
  const allNodes = nodes();
  const all = Object.keys(allNodes).filter((n) => allNodes[n].proto !== "Group");
  if (all.length === 0) {
    notify("当前配置没有可测速的节点", "info");
    return 0;
  }
  testNodes(all);
  notify(`正在测试全部 ${all.length} 个节点延迟`, "info");
  return all.length;
}

export function selectNode(group: string, node: string) {
  if (!requireLive()) return;
  selected.update((s) => ({ ...s, [group]: node }));
  refreshGroupDelays();
  void api.selectClashProxy(group, node).catch((err: any) => {
    notify(`切换失败: ${err?.message ?? err}`, "err");
  });
}

export function resolveGroupDelay(group: string): number | undefined {
  return resolveDelay(selected()[group] ?? "", delays(), selected());
}

export function currentNode(): string {
  const s = selected();
  const allNodes = nodes();
  const rootGroup = groups()[0]?.name;
  if (!rootGroup) return connected() ? "DIRECT" : "未连接";
  let name = s[rootGroup] ?? groups()[0]?.nodes[0] ?? "DIRECT";
  if (allNodes[name]?.proto === "Group") name = s[name] ?? name;
  return name;
}

export function currentChain(): string {
  const s = selected();
  const allNodes = nodes();
  const rootGroup = groups()[0]?.name;
  if (!rootGroup) return backendMode() === "live" ? "等待策略组加载" : "未连接到 nexa-core";
  const first = s[rootGroup] ?? "DIRECT";
  if (allNodes[first]?.proto === "Group") {
    const leaf = s[first] ?? first;
    return `${rootGroup} › ${first} › ${leaf}`;
  }
  return `${rootGroup} › ${first}`;
}

export function currentNodeDelay(): number | undefined {
  return delays()[currentNode()];
}

// ───────────────────────── profiles ─────────────────────────

export type Profile = ApiProfile;

export const profiles = signal<Profile[]>([]);
export const activeProfile = signal("");
export const updatingProfile = signal<Record<string, boolean>>({});

export function activateProfile(id: string) {
  if (!requireLive()) return;
  activeProfile.set(id);
  const p = profiles().find((x) => x.id === id);
  void api
    .activateProfile(id)
    .then(async () => {
      await syncCoreStateAfterRestart();
      notify(`已切换到「${p?.name ?? id}」`);
    })
    .catch((err: any) => notify(`切换配置失败: ${err?.message ?? err}`, "err"));
}

export function updateProfile(id: string) {
  if (!requireLive()) return;
  updatingProfile.update((u) => ({ ...u, [id]: true }));
  void api
    .updateProfile(id)
    .then(async (updated) => {
      profiles.update((ps) => ps.map((p) => (p.id === id ? updated : p)));
      if (activeProfile() === id) await syncCoreStateAfterRestart();
      notify(`已更新「${updated.name}」`);
    })
    .catch((err: any) => notify(`更新失败: ${err?.message ?? err}`, "err"))
    .finally(() => updatingProfile.update((u) => ({ ...u, [id]: false })));
}

export function updateAllProfiles() {
  if (!requireLive()) return;
  const remote = profiles().filter((p) => p.kind === "remote");
  if (remote.length === 0) {
    notify("当前没有远程订阅需要更新", "info");
    return;
  }
  for (const p of remote) updateProfile(p.id);
}

export function importProfile(input: string, opts?: { injectTailscale?: boolean; activate?: boolean }): boolean {
  if (!requireLive()) return false;
  const trimmed = input.trim();
  const isSubUrl = /^(https?|clash|sing-box):\/\//i.test(trimmed);
  const isNodeUri = /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//i.test(trimmed);
  if (!isSubUrl && !isNodeUri) {
    notify("请输入有效订阅链接或节点 URI（vless / hysteria2 / clash）", "err");
    return false;
  }
  const injectTs = opts?.injectTailscale ?? true;
  void api
    .importProfile({
      url: isSubUrl ? trimmed : undefined,
      rawConfig: isNodeUri ? trimmed : undefined,
      injectTailscale: injectTs,
      activate: !!opts?.activate,
    })
    .then(async (created) => {
      profiles.update((ps) => [...ps, created]);
      if (opts?.activate) {
        activeProfile.set(created.id);
        await syncCoreStateAfterRestart();
      }
      notify(`导入成功：${created.name} · ${created.nodes} 个节点`);
    })
    .catch((err: any) => notify(`导入失败: ${err?.message ?? err}`, "err"));
  return true;
}

export function importRawProfile(
  name: string,
  format: "Clash" | "sing-box",
  rawConfig: string,
  injectTailscale: boolean,
): boolean {
  if (!requireLive()) return false;
  const cleanName = name.trim() || `本地配置 ${profiles().length + 1}`;
  const body = rawConfig.trim();
  if (!body) {
    notify("配置内容不能为空", "err");
    return false;
  }
  void api
    .importProfile({ name: cleanName, format, rawConfig: body, injectTailscale })
    .then((created) => {
      profiles.update((ps) => [...ps, created]);
      notify(`已保存本地配置「${created.name}」`);
    })
    .catch((err: any) => notify(`保存失败: ${err?.message ?? err}`, "err"));
  return true;
}

function bytesToBase64(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += alphabet[(n >> 18) & 63];
    out += alphabet[(n >> 12) & 63];
    out += i + 1 < bytes.length ? alphabet[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? alphabet[n & 63] : "=";
  }
  return out;
}

const SUPPORTED_PROFILE_EXT = /\.(ya?ml|json|bpf|conf|txt)$/i;

export function importDroppedFiles(e: {
  uris?: string[];
  files?: { file: File | null; name: string; status?: string }[];
}) {
  if (!requireLive()) return;
  const uris = (e.uris ?? []).filter((u) => SUPPORTED_PROFILE_EXT.test(u));
  const files = (e.files ?? []).filter((f) => f.file && SUPPORTED_PROFILE_EXT.test(f.name));

  if (uris.length === 0 && files.length === 0) {
    notify("仅支持导入 .yaml / .yml / .json / .bpf / .conf / .txt 配置文件", "err");
    return;
  }

  const run = async () => {
    let lastImported: Profile | null = null;
    if (rustSupervisor() && files.length === 0) {
      notify("Rust 后台需要文件内容，暂不支持仅路径导入", "err");
      return;
    }
    if (uris.length > 0 && !rustSupervisor()) {
      for (let i = 0; i < uris.length; i++) {
        const isLast = i === uris.length - 1;
        const saved = await api.importProfileFile({
          path: uris[i],
          injectTailscale: !rustSupervisor(),
          activate: isLast,
        });
        profiles.update((ps) => [...ps, saved]);
        lastImported = saved;
      }
    } else {
      for (let i = 0; i < files.length; i++) {
        const entry = files[i];
        if (!entry.file) continue;
        const buf = new Uint8Array(await entry.file.arrayBuffer());
        const isLast = i === files.length - 1;
        const saved = await api.importProfileFile({
          name: entry.name,
          dataBase64: bytesToBase64(buf),
          injectTailscale: !rustSupervisor(),
          activate: isLast,
        });
        profiles.update((ps) => [...ps, saved]);
        lastImported = saved;
      }
    }
    if (lastImported) {
      activeProfile.set(lastImported.id);
      await syncCoreStateAfterRestart();
      page.set("profiles");
      notify(`已导入并启用「${lastImported.name}」（${lastImported.nodes} 节点）`);
    }
  };

  notify("正在导入配置文件…", "info");
  void run().catch((err: any) => notify(`导入文件失败: ${err?.message ?? err}`, "err"));
}

export function saveProfile(id: string, patch: Partial<Profile>) {
  if (!requireLive()) return;
  void api
    .saveProfile(id, patch)
    .then(async (saved) => {
      profiles.update((ps) => ps.map((p) => (p.id === id ? saved : p)));
      if (activeProfile() === id) await syncCoreStateAfterRestart();
      notify(`已保存「${saved.name}」`);
    })
    .catch((err: any) => notify(`保存失败: ${err?.message ?? err}`, "err"));
}

export function removeProfile(id: string) {
  if (!requireLive()) return;
  const p = profiles().find((x) => x.id === id);
  void api
    .deleteProfile(id)
    .then((res) => {
      profiles.update((ps) => ps.filter((x) => x.id !== id));
      activeProfile.set(res.activeProfileId);
      if (p) notify(`已删除「${p.name}」`, "info");
    })
    .catch((err: any) => notify(`删除失败: ${err?.message ?? err}`, "err"));
}

// ───────────────────────── tailscale ─────────────────────────

export type OS = "macOS" | "Windows" | "Linux" | "Android" | "iOS";
export interface Peer {
  stableId?: string;
  name: string;
  ip: string;
  fqdn: string;
  ipv6: string;
  os: OS;
  osVersion: string;
  online: boolean;
  lastSeen?: number;
  ssh?: boolean;
  exitNode?: boolean;
  path?: string;
  endpoint?: string;
  rtt?: number;
  self?: boolean;
  subnetRoutes?: string[];
  rxBytes: number;
  txBytes: number;
}

export const tsRunning = signal(false);
export const tsTransportSupported = signal(false);
export const tsExitRelaySupported = signal(false);
export const tsPinnedExitId = signal("");
export const tsExitRelayId = signal("");
export const tsCustomDerpSupported = signal(false);
export const tsTransportPolicy = signal<TransportPolicy>("auto");
export const tsCustomDerpUrl = signal("");

function syncTransport(st?: ApiTailscaleStatus) {
  tsTransportSupported.set(st?.transportSupported === true);
  tsExitRelaySupported.set(st?.exitRelaySupported === true);
  tsPinnedExitId.set(st?.config?.pinnedExitId ?? "");
  tsExitRelayId.set(st?.config?.exitRelayId ?? "");
  tsCustomDerpSupported.set(st?.customDerpSupported === true);
  tsTransportPolicy.set(st?.config?.transportPolicy ?? "auto");
  tsCustomDerpUrl.set(st?.config?.customDerpUrl ?? "");
}
export const tsBackendState = signal("Stopped");
export const tsSystem = signal<ApiTailscaleStatus | null>(null);
export const tsLinkPending = signal(false);
let tsRevision = 0;
export async function setSystemLink(enabled: boolean) {
  if (!rustSupervisor() || tsLinkPending() || !requireLive()) return;
  tsLinkPending.set(true);
  const revision = ++tsRevision;
  try {
    const st = await api.patchTailscaleConfig({enabled});
    if (revision === tsRevision && rustSupervisor()) applyTailscaleStatus(st);
  } catch {
    notify("无法更新联动，请检查 Lumi 后台后重试", "err");
  } finally {
    if (revision === tsRevision) { tsRevision++; tsLinkPending.set(false); }
  }
}
export const tsAuthUrl = signal("");
export const tsUser = signal("—");
export const tsTailnet = signal("未加入 Tailnet");
export const tsHostname = signal("nexa-macos");
export const tsControlUrl = signal("https://controlplane.tailscale.com");
export const exitNode = signal<string | null>(null);
export const actualExitIP = signal<string | null>(null);
export const exitNodeAllowLan = signal(true);
export const magicDns = signal(true);
export const acceptRoutes = signal(true);
export const advertiseExitNode = signal(false);
export const tsSplitMode = signal<SplitMode>("hybrid");
export const peers = signal<Peer[]>([]);
export const pinging = signal<Record<string, boolean>>({});

export function setExitNode(ip: string | null) {
  if (!requireLive()) return;
  void api
    .patchTailscaleConfig({ exitNode: ip ?? "" })
    .then((st) => {
      applyTailscaleStatus(st);
      notify(ip ? `已保存出口配置：${ip}` : "已清除出口配置", "info");
    })
    .catch((err: any) => notify(`设置出口节点失败: ${err?.message ?? err}`, "err"));
}

export function updateTailscaleConfig(patch: Partial<ApiTailscaleConfig>, label?: string) {
  if (!requireLive()) return;
  if (patch.transportPolicy !== undefined && !tsTransportSupported()) return;
  if ((patch.pinnedExitId || patch.exitRelayId) && !tsExitRelaySupported()) return;
  if (patch.customDerpUrl !== undefined && (!tsCustomDerpSupported() || !validDerpUrl(patch.customDerpUrl))) return;
  if (patch.enabled !== undefined) tsRunning.set(patch.enabled);
  if (patch.magicDns !== undefined) magicDns.set(patch.magicDns);
  if (patch.acceptRoutes !== undefined) acceptRoutes.set(patch.acceptRoutes);
  if (patch.exitNodeAllowLan !== undefined) exitNodeAllowLan.set(patch.exitNodeAllowLan);
  if (patch.advertiseExitNode !== undefined) advertiseExitNode.set(patch.advertiseExitNode);
  if (patch.splitMode !== undefined) tsSplitMode.set(patch.splitMode);
  if (patch.controlUrl !== undefined) tsControlUrl.set(patch.controlUrl);
  if (patch.hostname !== undefined) tsHostname.set(patch.hostname);

  void api
    .patchTailscaleConfig(patch)
    .then((st) => {
      applyTailscaleStatus(st);
      if (label) notify(label, "info");
    })
    .catch((err: any) => notify(`更新 Tailscale 设置失败: ${err?.message ?? err}`, "err"));
}

export const tsLoggingIn = signal(false);

export function loginTailscale() {
  if (!requireLive()) return;
  if (tsLoggingIn()) return;
  tsLoggingIn.set(true);
  notify("正在获取 Tailscale 登录链接并打开浏览器…", "info");
  void api
    .loginTailscale()
    .then((res) => {
      if (res.status) applyTailscaleStatus(res.status);
      if (res.alreadyLoggedIn) {
        notify("Tailscale 已登录");
        return;
      }
      if (res.authUrl) {
        tsAuthUrl.set(res.authUrl);
        notify(res.opened ? "已在浏览器打开 Tailscale 登录页，授权后将自动同步设备与 IP" : "已生成登录链接，请点击复制并在浏览器打开", "ok");
      } else {
        notify("尚未获取到登录链接，请稍候点击「刷新」重试", "info");
      }
    })
    .catch((err: any) => notify(`发起 Tailscale 登录失败: ${err?.message ?? err}`, "err"))
    .finally(() => tsLoggingIn.set(false));
}

export function logoutTailscale() {
  if (!requireLive()) return;
  void api
    .logoutTailscale()
    .then(async () => {
      const st = await api.getTailscaleStatus();
      applyTailscaleStatus(st);
      notify("已注销当前 Tailscale 会话，请重新登录", "info");
    })
    .catch((err: any) => notify(`注销失败: ${err?.message ?? err}`, "err"));
}

export function pingPeer(name: string) {
  if (!requireLive()) return;
  pinging.update((p) => ({ ...p, [name]: true }));
  const peer = peers().find((x) => x.ip === name) ?? peers().find((x) => x.name === name);
  const target = peer?.ip || name;
  void api
    .pingTailscale(target)
    .then((res) => {
      const { via, rtt } = pingDetails(res);
      peers.update((ps) => ps.map((p) => (p.ip === target ? { ...p, rtt, path: via, endpoint: res.endpoint } : p)));
      notify(`pong ${name} (${target}) · ${rtt} ms via ${via}`, "info");
    })
    .catch((err: any) => notify(`Ping 失败: ${err?.message ?? err}`, "err"))
    .finally(() => pinging.update((p) => ({ ...p, [name]: false })));
}

export function refreshPeers() {
  if (!requireLive()) return;
  void api
    .getTailscaleStatus()
    .then((st) => {
      applyTailscaleStatus(st);
      notify("已同步 Tailscale 设备状态", "info");
    })
    .catch((err: any) => notify(`刷新失败: ${err?.message ?? err}`, "err"));
}

// ───────────────────────── rules ─────────────────────────

export interface RuleItem {
  id: number;
  type: "IP-CIDR" | "DOMAIN-SUFFIX" | "GEOSITE" | "GEOIP" | "PROCESS-NAME" | "FINAL" | (string & {});
  payload: string;
  outbound: string;
  hits: number;
  note?: string;
}

export const rules = signal<RuleItem[]>([]);

export interface RuleMatchResult {
  rule: RuleItem;
  targetGroup: string;
  resolvedNode: string;
  delay?: number;
}

function resolveGroupLeaf(target: string): string {
  if (target === "DIRECT" || target === "tailscale" || target === "REJECT") return target;
  const sel = selected();
  const allNodes = nodes();
  let cur = sel[target] ?? target;
  for (let i = 0; i < 4; i++) {
    if (allNodes[cur]?.proto === "Group") cur = sel[cur] ?? cur;
    else break;
  }
  return cur;
}

function ipInTailscaleCidr(ip: string): boolean {
  const m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return a === 100 && b >= 64 && b <= 127;
}

function isPrivateIp(ip: string): boolean {
  return /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(ip);
}

const CN_KEYWORDS = ["bilibili", "qq.com", "weixin", "aliyun", "alicdn", "baidu", "taobao", "zhihu", "163.com", ".cn"];

export function matchRule(query: string): RuleMatchResult | null {
  const q = query.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (!q) return null;

  const list = rules();
  if (list.length === 0) return null;

  let matched: RuleItem = list[list.length - 1];
  for (const r of list) {
    if (r.type === "IP-CIDR" && r.payload === "100.64.0.0/10" && ipInTailscaleCidr(q)) {
      matched = r;
      break;
    }
    if (r.type === "DOMAIN-SUFFIX") {
      const sfx = r.payload.replace(/^\./, "").toLowerCase();
      if (q === sfx || q.endsWith("." + sfx)) {
        matched = r;
        break;
      }
    }
    if (r.type === "DOMAIN" && q === r.payload.toLowerCase()) {
      matched = r;
      break;
    }
    if (r.type === "GEOIP" && r.payload.includes("private") && isPrivateIp(q)) {
      matched = r;
      break;
    }
    if ((r.type === "GEOSITE" || r.type === "GEOIP") && r.payload.toUpperCase().includes("CN") && CN_KEYWORDS.some((kw) => q.includes(kw))) {
      matched = r;
      break;
    }
  }

  const targetGroup = matched.outbound;
  const resolvedNode = resolveGroupLeaf(targetGroup);
  return {
    rule: matched,
    targetGroup,
    resolvedNode,
    delay: delays()[resolvedNode],
  };
}

// ───────────────────────── connections ─────────────────────────

export interface Conn {
  id: string | number;
  net: "TCP" | "UDP";
  host: string;
  port: number;
  dstIp: string;
  srcIp: string;
  srcPort: number;
  process: string;
  processPath: string;
  inbound: string;
  outbound: string;
  chain: string;
  rule: string;
  up: number;
  down: number;
  upSpeed: number;
  downSpeed: number;
  start: number;
  closed: boolean;
}

export const conns = signal<Conn[]>([]);
export const connsPaused = signal(false);

export function closeConn(id: string | number) {
  if (!requireLive()) return;
  conns.update((cs) => cs.map((c) => (c.id === id ? { ...c, closed: true, upSpeed: 0, downSpeed: 0 } : c)));
  void api.closeClashConn(String(id)).catch((err: any) => notify(`关闭连接失败: ${err?.message ?? err}`, "err"));
  notify(`已关闭连接 #${id}`, "info");
}

export function closeAll() {
  if (!requireLive()) return;
  conns.update((cs) => cs.map((c) => ({ ...c, closed: true, upSpeed: 0, downSpeed: 0 })));
  void api.closeAllClashConns().catch((err: any) => notify(`关闭全部连接失败: ${err?.message ?? err}`, "err"));
  notify("已关闭全部连接", "info");
}

export function activeConnections(): number {
  return conns().filter((c) => !c.closed).length;
}

// ───────────────────────── logs ─────────────────────────

export type Level = "DEBUG" | "INFO" | "WARN" | "ERROR";
export interface LogLine {
  id: number;
  seq: number;
  connId: number;
  elapsedMs: number;
  time: number;
  level: Level;
  tag: string;
  text: string;
}

let logId = 1;
let logSeqNum = 1;
export const logs = signal<LogLine[]>([]);
export const logsPaused = signal(false);

export function clearLogs() {
  logs.set([]);
}

// ───────────────────────── live daemon sync ─────────────────────────

let trafficWs: WebSocket | null = null;
let connWs: WebSocket | null = null;
let logsWs: WebSocket | null = null;
let prevConnBytes: Record<string, { up: number; down: number }> = {};
let closedHistory: Conn[] = [];

type FallbackPatch = Pick<ApiSettings, "autoSwitch" | "backupNode" | "directFallback">;

// Only the serialized status poll and our own PATCH may update this policy.
// Other settings responses can contain an older snapshot.
function applyFallback(s: FallbackPatch) {
  backupNode.set(s.backupNode?.trim() ?? "");
  autoSwitch.set(s.autoSwitch === true);
  directFallback.set(s.directFallback === true);
}

function resetFallback() {
  fallbackRevision++;
  exitRequest++;
  rustSupervisor.set(false);
  fallbackSaving.set(false);
  lastTcpExit.set("");
  applyFallback({});
}

export async function saveFallback(patch: FallbackPatch) {
  if (!rustSupervisor() || fallbackSaving() || disposed) return;
  const name = (patch.backupNode ?? backupNode()).trim();
  if ((patch.autoSwitch ?? autoSwitch()) && !name) {
    notify("请先填写备用节点名称", "err");
    return;
  }
  const revision = ++fallbackRevision;
  fallbackSaving.set(true);
  try {
    const saved = await api.patchSettings(patch.backupNode === undefined ? patch : { ...patch, backupNode: name });
    if (!disposed && revision === fallbackRevision) applyFallback(saved);
  } catch (err) {
    if (!disposed && revision === fallbackRevision) notify(err instanceof Error ? err.message : "保存失败", "err");
  } finally {
    if (revision === fallbackRevision) {
      fallbackRevision++;
      fallbackSaving.set(false);
    }
  }
}

function applySettings(s: ApiSettings) {
  engine.set(s.engine || "sing-box");
  mode.set(s.mode || "rule");
  tunMode.set(!!s.tunMode);
  tunStack.set(s.tunStack || "mixed");
  strictRoute.set(s.strictRoute ?? true);
  systemProxy.set(!!s.systemProxy);
  systemProxyMode.set(s.systemProxyMode === "pac" ? "pac" : "manual");
  if (typeof s.systemProxyBypass === "string") systemProxyBypass.set(s.systemProxyBypass);
  systemProxyGuard.set(s.systemProxyGuard ?? true);
  mixedPort.set(String(s.mixedPort || 7890));
  apiPort.set(String(s.apiPort || 9090));
  tunMtu.set(String(s.tunMtu || 9000));
  allowLan.set(!!s.allowLan);
  ipv6.set(s.ipv6 ?? true);
  fakeIp.set(!!s.fakeIp);
  logLevel.set(s.logLevel || "info");
  delayTestUrl.set(s.delayTestUrl || "https://www.gstatic.com/generate_204");
  delayTestTimeout.set(String(s.delayTestTimeout || 5000));
  launchAtLogin.set(!!s.launchAtLogin);
  silentStart.set(!!s.silentStart);
  if (s.dns) {
    dnsConfig.set({
      override: !!s.dns.override,
      directServer: s.dns.directServer ?? "223.5.5.5",
      remoteServer: s.dns.remoteServer ?? "https://dns.google/dns-query",
      strategy: s.dns.strategy ?? "prefer_ipv4",
      fakeIpv4Range: s.dns.fakeIpv4Range ?? "198.18.0.0/15",
      fakeIpv6Range: s.dns.fakeIpv6Range ?? "fc00::/18",
      sniff: s.dns.sniff ?? true,
      hosts: Array.isArray(s.dns.hosts) ? s.dns.hosts : [],
    });
  }
  if (s.shortcuts) {
    shortcuts.set({
      toggleWindow: s.shortcuts.toggleWindow ?? "",
      toggleSystemProxy: s.shortcuts.toggleSystemProxy ?? "",
      toggleTun: s.shortcuts.toggleTun ?? "",
    });
  }
  if (s.webdav) {
    webdavConfig.set({
      url: s.webdav.url ?? "",
      username: s.webdav.username ?? "",
      password: s.webdav.password ?? "",
      path: s.webdav.path || "lumi-backup.json",
    });
  }
  if (s.activeProfileId) activeProfile.set(s.activeProfileId);
}

function applyDaemonStatus(st: ApiDaemonStatus) {
  if (disposed || backendMode() !== "live") return;
  daemonWarnings.set(Array.isArray(st.warnings)
    ? [...new Set(st.warnings.filter((w) => typeof w === "string" && w.trim()).map((w) => w.trim()))]
    : []);
  coreState.set(st.coreState);
  if (st.coreState !== "running") clearConnections();
  connected.set(st.coreState === "running");
  engine.set(st.engine || "sing-box");
  daemonVersion.set(st.engine === "rill" ? `Rill ${(st.version || "").replace(/^rill\//i, "")}`.trim() : `sing-box ${st.version || "1.14.9"}`);
  workerPid.set(st.workerPid || null);
  restartCount.set(st.restartCount || 0);
  lastCoreError.set(st.lastError || null);
  startedAt.set(st.startedAt || 0);
  memory.set(st.memoryBytes || 0);
  goroutines.set(st.goroutines || 0);
  if (!rustSupervisor() && st.tailscaleState) tsBackendState.set(st.tailscaleState);
  tunService.set(st.tunService ?? null);
  if (st.settings) applySettings(st.settings);
  const profileId = st.activeProfileId ?? st.settings?.activeProfileId;
  if (profileId !== undefined) activeProfile.set(profileId);
}

function applyTailscaleStatus(st: ApiTailscaleStatus) {
  if (disposed || backendMode() !== "live") return;
  tsSystem.set(st.provider === "system" ? st : null);
  syncTransport(st);
  tsRunning.set(st.provider === "system" ? st.enabled && st.backendState === "Running" : st.enabled);
  tsBackendState.set(st.backendState || (st.enabled ? "Starting" : "Stopped"));
  tsAuthUrl.set(st.authUrl || "");
  tsUser.set(st.networkName || "未登录");
  tsTailnet.set(st.magicDnsSuffix || "未加入 Tailnet");
  if (st.config) {
    tsHostname.set(st.config.hostname || "nexa-macos");
    tsControlUrl.set(st.config.controlUrl || "https://controlplane.tailscale.com");
    exitNode.set(st.config.exitNode || null);
    exitNodeAllowLan.set(st.config.exitNodeAllowLan);
    magicDns.set(st.config.magicDns);
    acceptRoutes.set(st.config.acceptRoutes);
    advertiseExitNode.set(st.config.advertiseExitNode);
    tsSplitMode.set(st.config.splitMode || "hybrid");
  }
  if (st.peers && st.peers.length > 0) {
    peers.set(
      st.peers.map((p) => ({
        stableId: p.stableId,
        name: p.name || p.fqdn || p.ip || "本机",
        ip: p.ip || p.ipv6 || "未分配",
        fqdn: p.fqdn || p.name || "—",
        ipv6: p.ipv6 || "",
        os: (p.os as OS) || "Linux",
        osVersion: p.os || "Tailnet",
        online: p.online,
        self: p.self,
        ssh: p.ssh,
        exitNode: !p.self && !!(p.ip || p.ipv6) && (p.exitNodeOption || p.exitNode),
        path: p.self ? "本机" : p.online ? "在线" : "离线",
        rxBytes: p.rxBytes || 0,
        txBytes: p.txBytes || 0,
        lastSeen: p.lastSeen || undefined,
      })),
    );
  } else {
    peers.set([]);
  }

  const reported = st.exitNode;
  const self = st.self || st.peers?.find((p) => p.self);
  const ip = reported?.ip || reported?.ipv6;
  const isSelf = reported?.self || (reported?.stableId && reported.stableId === self?.stableId)
    || ip === self?.ip || ip === self?.ipv6;
  setActualExitIP(st.enabled && st.backendState === "Running" && ip && !isSelf ? ip : null);
}

function setActualExitIP(ip: string | null) {
  actualExitIP.set(ip);
  const server = ip || undefined;
  nodes.update((cur) => {
    let next = cur;
    for (const [k, v] of Object.entries(cur)) {
      if (v.proto === "Tailscale" && v.server !== server) {
        if (next === cur) next = { ...cur };
        next[k] = { ...v, server };
      }
    }
    return next;
  });
}

function guessRegion(name: string, type: string): string {
  if (type === "Direct") return "—";
  if (type === "Tailscale") return "TS";
  if (type === "Selector" || type === "URLTest" || type === "Fallback") return "GRP";
  const checks: [RegExp, string][] = [
    [/香港|HK|Hong/i, "HK"],
    [/台湾|TW|Taiwan/i, "TW"],
    [/日本|JP|Tokyo|Osaka|Japan/i, "JP"],
    [/新加坡|SG|Singapore/i, "SG"],
    [/美国|US|America|Los|San/i, "US"],
    [/英国|UK|London/i, "UK"],
    [/德国|DE|Frankfurt/i, "DE"],
  ];
  for (const [re, code] of checks) if (re.test(name)) return code;
  return "NET";
}

function mapProxyProto(type: string, isGroup: boolean): Proto {
  if (isGroup) return "Group";
  switch (type) {
    case "Direct":
      return "Direct";
    case "Tailscale":
      return "Tailscale";
    case "Shadowsocks":
      return "Shadowsocks";
    default:
      return type || "VLESS";
  }
}

export const selectedGlobal = signal("");

export async function syncClashProxies() {
  if (backendMode() !== "live") return;
  try {
    const request = ++exitRequest;
    const resp = await api.getClashProxies();
    if (disposed || backendMode() !== "live") return;
    if (rustSupervisor() && request === exitRequest) {
      lastTcpExit.set(typeof resp.lastTcpExit === "string" ? resp.lastTcpExit.trim() : "");
    }
    const map = resp.proxies ?? {};
    const nextNodes: Record<string, ProxyNode> = {};
    const nextGroups: ProxyGroup[] = [];
    const nextSel: Record<string, string> = {};
    const nextDelays: Record<string, number> = {};

    for (const [name, p] of Object.entries(map)) {
      if (name === "GLOBAL" && engine() !== "rill") continue;
      const isGroup = Array.isArray(p.all) && p.all.length > 0;
      const proto = mapProxyProto(p.type, isGroup);
      const serverHint = proto === "Tailscale" ? actualExitIP() : undefined;
      nextNodes[name] = {
        name,
        proto,
        region: guessRegion(name, p.type),
        udp: p.udp ?? true,
        server: serverHint || undefined,
        base: 0,
      };
      if (p.history && p.history.length > 0) {
        const last = p.history[p.history.length - 1];
        nextDelays[name] = last.delay;
      }
      if (isGroup) {
        const gType: ProxyGroup["type"] =
          p.type === "URLTest" ? "URLTest" : p.type === "Fallback" ? "Fallback" : "Selector";
        nextGroups.push({
          name,
          type: gType,
          icon: name.includes("自动") ? "auto" : name.includes("Tailscale") ? "ts" : "rocket",
          nodes: p.all!,
        });
        if (p.now) nextSel[name] = p.now;
      }
    }

    selectedGlobal.set(map.GLOBAL?.now ?? "");
    nodes.set(nextNodes);
    nextGroups.sort((a, b) => (a.name === "节点选择" ? -1 : b.name === "节点选择" ? 1 : 0));
    groups.set(nextGroups);
    selected.set(nextSel);
    delays.update((d) => ({ ...d, ...nextDelays }));
  } catch {
    // Worker may be restarting
  }
}

let socketGeneration = 0;
function closeSockets() {
  socketGeneration++;
  try {
    trafficWs?.close();
  } catch {}
  try {
    connWs?.close();
  } catch {}
  try {
    logsWs?.close();
  } catch {}
  trafficWs = null;
  connWs = null;
  logsWs = null;
}

let disposed = false;

function startLiveSockets() {
  closeSockets();
  if (engine() === "rill") return; // The preview does not expose Clash telemetry streams.
  if (disposed || backendMode() !== "live" || !connected()) return;
  const generation = socketGeneration;

  try {
    trafficWs = api.openWs("/api/v1/clash/traffic");
    trafficWs.onmessage = (ev) => {
      if (generation !== socketGeneration) return;
      try {
        const d = JSON.parse(String(ev.data)) as { up?: number; down?: number };
        traffic.update((xs) => [...xs.slice(1), { i: seq++, up: d.up ?? 0, down: d.down ?? 0 }]);
      } catch {}
    };
  } catch {}

  try {
    connWs = api.openWs("/api/v1/clash/connections");
    connWs.onmessage = (ev) => {
      if (generation !== socketGeneration) return;
      if (connsPaused()) return;
      try {
        const snap = JSON.parse(String(ev.data)) as ApiClashConnSnapshot;
        upTotal.set(snap.uploadTotal ?? 0);
        downTotal.set(snap.downloadTotal ?? 0);
        const rawList = snap.connections ?? [];
        const activeIds = new Set<string>();
        const activeMapped: Conn[] = rawList.map((c) => {
          activeIds.add(c.id);
          const prev = prevConnBytes[c.id];
          const upSpeed = prev ? Math.max(0, c.upload - prev.up) : 0;
          const downSpeed = prev ? Math.max(0, c.download - prev.down) : 0;
          prevConnBytes[c.id] = { up: c.upload, down: c.download };
          const procPath = c.metadata?.processPath || "";
          const procName = procPath ? procPath.split("/").pop() || "system" : "system";
          const host = c.metadata?.host || c.metadata?.destinationIP || "unknown";
          const port = Number(c.metadata?.destinationPort || 0);
          return {
            id: c.id,
            net: (c.metadata?.network || "TCP").toUpperCase() === "UDP" ? "UDP" : "TCP",
            host,
            port,
            dstIp: c.metadata?.destinationIP || host,
            srcIp: c.metadata?.sourceIP || "127.0.0.1",
            srcPort: Number(c.metadata?.sourcePort || 0),
            process: procName,
            processPath: procPath || "—",
            inbound: c.metadata?.type || "mixed",
            outbound: c.chains?.[0] || "DIRECT",
            chain: (c.chains ?? ["DIRECT"]).slice().reverse().join(" › "),
            rule: c.rulePayload ? `${c.rule}: ${c.rulePayload}` : c.rule || "final",
            up: c.upload ?? 0,
            down: c.download ?? 0,
            upSpeed,
            downSpeed,
            start: c.start ? Date.parse(c.start) : Date.now(),
            closed: false,
          };
        });

        const prevOpen = conns().filter((x) => !x.closed);
        for (const old of prevOpen) {
          if (!activeIds.has(String(old.id))) {
            closedHistory = [{ ...old, closed: true, upSpeed: 0, downSpeed: 0 }, ...closedHistory].slice(0, 15);
            delete prevConnBytes[String(old.id)];
          }
        }
        inbound.set(activeMapped.length);
        outbound.set(activeMapped.length);
        conns.set([...activeMapped, ...closedHistory]);
      } catch {}
    };
  } catch {}

  try {
    logsWs = api.openWs(`/api/v1/clash/logs?level=${encodeURIComponent(logLevel())}`);
    logsWs.onmessage = (ev) => {
      if (generation !== socketGeneration) return;
      if (logsPaused()) return;
      try {
        const d = JSON.parse(String(ev.data)) as { type?: string; payload?: string };
        const t = (d.type || "info").toUpperCase();
        const level: Level =
          t === "WARNING" || t === "WARN"
            ? "WARN"
            : t === "ERROR" || t === "ERR"
              ? "ERROR"
              : t === "DEBUG"
                ? "DEBUG"
                : "INFO";
        const rawMsg = String(d.payload ?? "").trim();
        let connId = 0;
        let elapsedMs = 0;
        let tag = "core";
        let text = rawMsg;

        const m = rawMsg.match(/^\[(\d+)\s+(\d+)ms\]\s+([^:]+):\s*(.*)$/);
        if (m) {
          connId = Number(m[1]);
          elapsedMs = Number(m[2]);
          tag = m[3];
          text = m[4];
        } else {
          const colonIdx = rawMsg.indexOf(":");
          if (colonIdx > 0 && colonIdx < 40) {
            tag = rawMsg.slice(0, colonIdx).trim();
            text = rawMsg.slice(colonIdx + 1).trim();
          }
        }
        logs.update((ls) =>
          [
            ...ls,
            {
              id: logId++,
              seq: logSeqNum++,
              connId,
              elapsedMs,
              time: Date.now(),
              level,
              tag,
              text,
            },
          ].slice(-300),
        );
      } catch {}
    };
  } catch {}
}

async function syncCoreStateAfterRestart() {
  await syncClashProxies();
  try {
    const [st, rulesRes, tsRes] = await Promise.all([
      api.status(),
      api.getRules(),
      api.getTailscaleStatus(),
    ]);
    applyDaemonStatus(st);
    if (rulesRes.rules) rules.set(rulesRes.rules as RuleItem[]);
    applyTailscaleStatus(tsRes);
  } catch {}
  startLiveSockets();
}

function clearConnections() {
  closeSockets();
  conns.set([]);
  closedHistory = [];
  prevConnBytes = {};
  traffic.set(emptyTraffic());
  upTotal.set(0);
  downTotal.set(0);
  inbound.set(0);
  outbound.set(0);
}

function clearDevices() {
  syncTransport();
  peers.set([]);
  pinging.set({});
  tsRunning.set(false);
  tsBackendState.set("Stopped");
  tsAuthUrl.set("");
  tsLoggingIn.set(false);
  tsUser.set("—");
  tsTailnet.set("未加入 Tailnet");
  exitNode.set(null);
  setActualExitIP(null);
}

function resetOfflineState() {
  resetFallback();
  tsSystem.set(null);
  tsRevision++;
  tsLinkPending.set(false);
  clearConnections();
  clearDevices();
  daemonWarnings.set([]);
  startedAt.set(0);
  restartCount.set(0);
  lastCoreError.set(null);
  groups.set([]);
  nodes.set({});
  selected.set({});
  delays.set({});
  profiles.set([]);
  activeProfile.set("");
  rules.set([]);
  backendMode.set("offline");
  connected.set(false);
  coreState.set("stopped");
  daemonVersion.set("未连接");
  workerPid.set(null);
  memory.set(0);
  goroutines.set(0);
}

// Only /status determines daemon availability. Worker endpoints may not be
// available until later, or at all while the worker is stopped.
async function checkDaemon(): Promise<boolean> {
  const revision = fallbackRevision;
  const url = daemonUrl();
  const current = () => !disposed && url === daemonUrl();
  let st: ApiDaemonStatus;
  try {
    st = await api.status();
    if (!["running", "restarting", "stopped", "error"].includes(st?.coreState)) {
      throw new Error("端口返回的不是 nexa-core 状态");
    }
  } catch (err) {
    if (current()) {
      daemonError.set(err instanceof Error ? err.message : "请求失败");
      if (backendMode() === "live") resetOfflineState();
    }
    return false;
  }
  if (!current()) return false;
  const initial = backendMode() !== "live";
  const wasRunning = connected();
  daemonError.set("");
  backendMode.set("live");
  if (st.supervisor === "lumi-rust") {
    if (!fallbackSaving() && revision === fallbackRevision) applyFallback(st.settings ?? {});
    rustSupervisor.set(true);
  } else if (rustSupervisor()) {
    resetFallback();
  }
  applyDaemonStatus(st);
  if (connected() && (!wasRunning || !trafficWs)) startLiveSockets();
  const deviceRevision = tsRevision;
  const devices = api.getTailscaleStatus().then((ts) => {
    if (current() && deviceRevision === tsRevision && !tsLinkPending()) applyTailscaleStatus(ts);
  }).catch(() => {
    if (current() && deviceRevision === tsRevision && !tsLinkPending() && !tsSystem()) clearDevices();
  });
  if (initial || (!wasRunning && connected())) {
    await Promise.all([
      api.getProfiles().then((res) => {
        if (!current()) return;
        profiles.set(res.profiles ?? []);
        activeProfile.set(res.activeProfileId ?? "");
      }).catch(() => {}),
      api.getRules().then((res) => {
        if (current()) rules.set((res.rules ?? []) as RuleItem[]);
      }).catch(() => {}),
    ]);
  }
  if (current() && connected() && (initial || !wasRunning || page() === "connectivity" || (rustSupervisor() && page() === "settings"))) {
    await syncClashProxies();
  }
  await devices;
  return current();
}

let pendingCheck: Promise<boolean> | undefined;
export function connectDaemon(): Promise<boolean> {
  if (!pendingCheck) {
    const check = checkDaemon().finally(() => {
      if (pendingCheck === check) pendingCheck = undefined;
    });
    pendingCheck = check;
  }
  return pendingCheck;
}

export function reconnectDaemon(address?: string) {
  if (address && address !== daemonUrl()) {
    resetOfflineState();
    daemonError.set("");
    daemonUrl.set(address);
    pendingCheck = undefined;
  }
  const target = daemonUrl();
  void connectDaemon().then((ok) => {
    if (disposed || target !== daemonUrl()) return;
    notify(ok ? `已连接核心守护进程 (${daemonUrl()})` : `无法连接 ${daemonUrl()}，请先启动 nexa-core daemon`, ok ? "ok" : "err");
  });
}

// ───────────────────────── core & settings actions ─────────────────────────

export function setMode(next: Mode) {
  if (!requireLive()) return;
  if (mode() === next) return;
  mode.set(next);
  void api
    .patchSettings({ mode: next })
    .then(() => notify(`已切换为${MODE_LABEL[next]}模式`, "info"))
    .catch((err: any) => notify(`模式切换失败: ${err?.message ?? err}`, "err"));
}

export function updateSettingsPatch(patch: Partial<ApiSettings>, okMsg?: string) {
  if (!requireLive()) return;
  if (patch.engine !== undefined) engine.set(patch.engine);
  if (patch.mode !== undefined) mode.set(patch.mode);
  if (patch.tunMode !== undefined) tunMode.set(patch.tunMode);
  if (patch.tunStack !== undefined) tunStack.set(patch.tunStack);
  if (patch.strictRoute !== undefined) strictRoute.set(patch.strictRoute);
  if (patch.systemProxy !== undefined) systemProxy.set(patch.systemProxy);
  if (patch.systemProxyMode !== undefined) systemProxyMode.set(patch.systemProxyMode);
  if (patch.systemProxyBypass !== undefined) systemProxyBypass.set(patch.systemProxyBypass);
  if (patch.systemProxyGuard !== undefined) systemProxyGuard.set(patch.systemProxyGuard);
  if (patch.launchAtLogin !== undefined) launchAtLogin.set(patch.launchAtLogin);
  if (patch.silentStart !== undefined) silentStart.set(patch.silentStart);
  if (patch.dns !== undefined) dnsConfig.set(patch.dns);
  if (patch.shortcuts !== undefined) shortcuts.set(patch.shortcuts);
  if (patch.webdav !== undefined) webdavConfig.set(patch.webdav);
  if (patch.mixedPort !== undefined) mixedPort.set(String(patch.mixedPort));
  if (patch.apiPort !== undefined) apiPort.set(String(patch.apiPort));
  if (patch.tunMtu !== undefined) tunMtu.set(String(patch.tunMtu));
  if (patch.allowLan !== undefined) allowLan.set(patch.allowLan);
  if (patch.ipv6 !== undefined) ipv6.set(patch.ipv6);
  if (patch.fakeIp !== undefined) fakeIp.set(patch.fakeIp);
  if (patch.logLevel !== undefined) logLevel.set(patch.logLevel);
  if (patch.delayTestUrl !== undefined) delayTestUrl.set(patch.delayTestUrl);
  if (patch.delayTestTimeout !== undefined) delayTestTimeout.set(String(patch.delayTestTimeout));

  void api
    .patchSettings(patch)
    .then(async (saved) => {
      applySettings(saved);
      if (
        patch.tunMode !== undefined ||
        patch.mixedPort !== undefined ||
        patch.allowLan !== undefined ||
        patch.logLevel !== undefined ||
        patch.engine !== undefined
      ) {
        await syncCoreStateAfterRestart();
      }
      if (okMsg) notify(okMsg, "info");
    })
    .catch(async (err: any) => {
      try {
        const st = await api.status();
        applyDaemonStatus(st);
      } catch {}
      notify(err?.message ?? "应用设置失败", "err");
    });
}

export function openAndroidSetup() {
  if (platform.os !== "android" || backendMode() === "live") return;
  void openUrl("lumi://vpn/setup").then(({ opened }) => {
    if (!opened) notify("请更新 Lumi 安装包后再导入", "err");
  }).catch(() => notify("无法打开订阅向导", "err"));
}

export function toggleConnection() {
  if (platform.os === "android") {
    // On Android the management API lives inside the VPN service, even before a profile is active.
    const action = backendMode() === "live" ? "stop" : "start";
    void openUrl(`lumi://vpn/${action}`).then(({opened}) => {
      if (!opened) notify("无法打开 Android VPN 授权界面", "err");
    }).catch(() => notify("无法调用 Android VPN 服务", "err"));
    return;
  }
  if (!requireLive()) return;
  if (coreState() === "restarting") return;
  const stopping = connected();
  coreState.set("restarting");
  const call = stopping ? api.coreStop() : api.coreStart();
  void call
    .then(async (st) => {
      applyDaemonStatus(st);
      if (stopping) {
        closeSockets();
        notify("已停止服务，系统网络已恢复", "info");
      } else {
        await syncCoreStateAfterRestart();
        notify(`已启动 · ${currentNode()}`);
      }
    })
    .catch((err: any) => {
      coreState.set("error");
      notify(err?.message ?? "操作失败", "err");
    });
}

export function installTunServiceAction(enableTun = false) {
  if (!requireLive() || tunServiceBusy()) return;
  tunServiceBusy.set(true);
  void api
    .installTunService(enableTun)
    .then(async (st) => {
      applyDaemonStatus(st);
      if (st.coreState === "running") await syncCoreStateAfterRestart();
      notify("TUN 后台服务已就绪，后续启停与切换无需再次输入密码");
    })
    .catch((err: any) => {
      notify(err?.message ?? "安装 TUN 后台服务失败", "err");
    })
    .finally(() => tunServiceBusy.set(false));
}

export function uninstallTunServiceAction() {
  if (!requireLive() || tunServiceBusy()) return;
  tunServiceBusy.set(true);
  void api
    .uninstallTunService()
    .then(async (st) => {
      applyDaemonStatus(st);
      if (st.coreState === "running") await syncCoreStateAfterRestart();
      notify("TUN 后台服务已卸载", "info");
    })
    .catch((err: any) => {
      notify(err?.message ?? "卸载 TUN 后台服务失败", "err");
    })
    .finally(() => tunServiceBusy.set(false));
}

export function restartCore() {
  if (!requireLive()) return;
  if (coreState() === "restarting") return;
  coreState.set("restarting");
  void api
    .coreRestart()
    .then(async (st) => {
      applyDaemonStatus(st);
      await syncCoreStateAfterRestart();
      notify(`内核已重启 · ${daemonVersion()}`);
    })
    .catch((err: any) => {
      coreState.set("error");
      notify(`重启失败: ${err?.message ?? err}`, "err");
    });
}

// ───────────────────────── uptime clock & daemon poller ─────────────────────────

const g = globalThis as { __nexaDispose?: () => void };
if (typeof g.__nexaDispose === "function") {
  try {
    g.__nexaDispose();
  } catch {}
}

const clockTimer = setInterval(() => {
  if (disposed) return;
  now.set(Date.now());
}, 1000);

const pollTimer = setInterval(() => {
  if (!disposed) void connectDaemon();
}, 2500);

const disposeAll = () => {
  disposed = true;
  clearInterval(clockTimer);
  clearInterval(pollTimer);
  closeSockets();
};
g.__nexaDispose = disposeAll;

const win = globalThis as { addEventListener?: (ev: string, fn: () => void) => void };
if (typeof win.addEventListener === "function") {
  win.addEventListener("pagehide", disposeAll);
  win.addEventListener("beforeunload", disposeAll);
}

// Connect to real local nexa-core daemon immediately on startup.
void connectDaemon();
