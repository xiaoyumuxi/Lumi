import { Clipboard, Scroll, Text, View, signal, windowSize } from "nsh";
import type { JSX } from "nsh";
import { Input, Select, Switch } from "nsh/base";
import { Icon, type IconName } from "../icons";
import {
  Badge,
  Btn,
  MiniStat,
  SectionHeader,
  SideSheet,
  SWITCH_THUMB,
  SWITCH_TRACK,
  isCompact,
} from "../ui";
import {
  acceptRoutes,
  advertiseExitNode,
  backendMode,
  actualExitIP,
  exitNode,
  exitNodeAllowLan,
  fmtAgo,
  fmtBytes,
  loginTailscale,
  logoutTailscale,
  magicDns,
  notify,
  now,
  peers,
  pingPeer,
  pinging,
  refreshPeers,
  setExitNode,
  SPLIT_MODE_LABEL,
  tsAuthUrl,
  tsBackendState,
  tsControlUrl,
  tsHostname,
  tsLoggingIn,
  tsRunning,
  tsSplitMode,
  tsTailnet,
  tsUser,
  updateTailscaleConfig,
  type OS,
  type SplitMode,
} from "../store";

type PeerFilter = "all" | "online" | "exit" | "ssh";

const OS_ICON: Record<OS, IconName> = {
  macOS: "laptop",
  Windows: "monitor",
  Linux: "server",
  Android: "phone",
  iOS: "phone",
};

const SPLIT_ITEMS: { value: SplitMode; title: string }[] = [
  { value: "hybrid", title: "Clash + Tailscale 共存" },
  { value: "exit-all", title: "全流量经出口节点" },
  { value: "tailnet-only", title: "仅 Tailnet 内网" },
];

function NetworkRow(props: { title: string; desc?: string; stacked?: boolean; children?: JSX.Element }) {
  return (
    <View
      class="gap-2 border-t border-border px-4 py-2.5"
      classList={{ "flex-col": !!props.stacked, "flex-row items-center justify-between gap-3": !props.stacked }}
    >
      <View class="min-w-0 flex-1 gap-0.5">
        <Text class="text-xs font-medium text-foreground">{props.title}</Text>
        {props.desc ? <Text class="text-[11px] text-muted-foreground">{props.desc}</Text> : null}
      </View>
      {props.children}
    </View>
  );
}

function DetailRow(props: { label: string; value: string; mono?: boolean; onCopy?: () => void }) {
  return (
    <View class="flex-row items-center justify-between gap-3 border-b border-border py-2.5">
      <Text class="text-xs text-muted-foreground">{props.label}</Text>
      <View class="min-w-0 flex-row items-center gap-1.5">
        <Text
          class="truncate text-xs font-medium text-foreground"
          classList={{ "font-mono": !!props.mono }}
        >
          {props.value}
        </Text>
        {props.onCopy ? (
          <View
            role="button"
            accessibilityLabel={`复制 ${props.label}`}
            onPress={props.onCopy}
            class="size-6 items-center justify-center rounded-md bg-surface hover:bg-secondary"
          >
            <Icon name="copy" size={12} color="muted-foreground" />
          </View>
        ) : null}
      </View>
    </View>
  );
}

export function Tailscale() {
  const q = signal("");
  const filter = signal<PeerFilter>("all");
  const selectedPeerIP = signal<string | null>(null);

  const onlineCount = () => peers().filter((p) => p.online).length;
  const selectedPeer = () => peers().find((p) => p.ip === selectedPeerIP()) ?? null;
  const selfPeer = () => peers().find((p) => p.self);
  const exitItems = () => [
    { value: "none", title: "不使用出口节点" },
    ...peers()
      .filter((p) => p.exitNode && !p.self)
      .map((p) => ({ value: p.ip, title: `${p.name} · ${p.ip}` })),
  ];
  const stateLabel = () => {
    if (!tsRunning()) return "已停止";
    const st = tsBackendState();
    if (st === "NeedsLogin") return "需要登录";
    if (st === "Running") return "运行中";
    return st || "启动中";
  };
  const stateTone = () => {
    if (!tsRunning()) return "slate" as const;
    if (tsBackendState() === "NeedsLogin") return "amber" as const;
    if (tsBackendState() === "Running") return "green" as const;
    return "sky" as const;
  };

  const filteredPeers = () => {
    const query = q().trim().toLowerCase();
    const f = filter();
    return peers().filter((p) => {
      if (f === "online" && !p.online) return false;
      if (f === "exit" && !p.exitNode) return false;
      if (f === "ssh" && !p.ssh) return false;
      if (!query) return true;
      return (
        p.name.toLowerCase().includes(query) ||
        p.ip.includes(query) ||
        p.os.toLowerCase().includes(query) ||
        (p.path?.toLowerCase().includes(query) ?? false)
      );
    });
  };

  const compact = () => isCompact();
  const stackSelect = () => !compact() && windowSize().width < 1140;

  return (
    <Scroll class="flex-1" contentClass={compact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-4 px-5 py-4 pb-8"}>
      <View class="gap-3.5 rounded-xl border border-border bg-card p-4 shadow-xs">
        <View class="flex-row items-center justify-between gap-3">
          <View class="min-w-0 flex-1 flex-row items-center gap-3">
            <View class="size-10 shrink-0 items-center justify-center rounded-xl bg-good/12">
              <Icon name="tailscale" size={22} color="good" />
            </View>
            <View class="min-w-0 flex-1 gap-0.5">
              <View class="flex-row items-center gap-2">
                <Text class="text-base font-semibold text-foreground">Tailscale</Text>
                <Badge text={stateLabel()} tone={stateTone()} solid={tsRunning() && tsBackendState() === "Running"} />
              </View>
              <Text class="truncate text-xs text-muted-foreground">
                {tsUser()} · {tsTailnet()} · sing-box endpoint
              </Text>
            </View>
          </View>
          <Switch
            checked={tsRunning()}
            onChange={({ checked }) =>
              updateTailscaleConfig({ enabled: checked }, checked ? "Tailscale endpoint 已启用" : "Tailscale endpoint 已停用")
            }
            accessibilityLabel="Tailscale 开关"
            trackClass={SWITCH_TRACK}
            thumbClass={SWITCH_THUMB}
          />
        </View>

        <If when={tsRunning() && (!!tsAuthUrl() || tsBackendState() === "NeedsLogin")}>
          <View class="flex-row flex-wrap items-center justify-between gap-3 rounded-xl border border-warn/30 bg-warn/10 px-3.5 py-2.5">
            <View class="min-w-0 flex-1 gap-0.5">
              <Text class="text-xs font-semibold text-foreground">需要登录 Tailscale 完成节点授权</Text>
              <Text class="truncate font-mono text-[11px] text-muted-foreground">
                {tsAuthUrl() || "当前配置的 Auth Key 已失效或未授权，点击右侧按钮切换为浏览器交互登录"}
              </Text>
            </View>
            <View class="flex-row items-center gap-2">
              <If when={!!tsAuthUrl()}>
                <Btn
                  kind="outline"
                  size="xs"
                  onPress={() => {
                    Clipboard.writeText(tsAuthUrl());
                    notify("已复制 Tailscale 登录链接");
                  }}
                >
                  <Icon name="copy" size={12} color="muted-foreground" />
                  <Text class="text-xs text-foreground">复制链接</Text>
                </Btn>
              </If>
              <Btn kind="primary" size="xs" disabled={tsLoggingIn()} onPress={loginTailscale}>
                <Icon name="arrowUpRight" size={12} color="primary-foreground" />
                <Text class="text-xs font-medium text-primary-foreground">
                  {tsLoggingIn() ? "正在打开…" : "打开浏览器登录"}
                </Text>
              </Btn>
            </View>
          </View>
        </If>

        <View class="grid gap-2.5" classList={{ "grid-cols-2": compact(), "grid-cols-4": !compact() }}>
          <MiniStat label="此设备" value={selfPeer()?.name ?? tsHostname()} sub={selfPeer()?.ip || "登录后分配 100.x IP"} />
          <MiniStat
            label="实际出口"
            value={actualExitIP() ?? "无"}
            sub={exitNode() ? `配置：${exitNode()}` : "未配置出口"}
          />
          <MiniStat label="在线设备" value={`${onlineCount()} / ${peers().length}`} sub={tsUser()} />
          <MiniStat label="分流模式" value={SPLIT_MODE_LABEL[tsSplitMode()]} sub={magicDns() ? "MagicDNS 开启" : "MagicDNS 关闭"} />
        </View>
      </View>

      <View class="grid gap-3.5" classList={{ "grid-cols-1": compact(), "grid-cols-12": !compact() }}>
        <View class="gap-3.5" classList={{ "col-span-5": !compact() }}>
          <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
            <View class="px-4 py-3">
              <SectionHeader icon="globe" iconColor="primary" title="状态与路由" />
            </View>
            <NetworkRow title="状态">
              <View class="flex-row items-center gap-1.5">
                <View
                  class="size-2 rounded-full"
                  classList={{ "bg-good animate-pulse": tsRunning(), "bg-muted-foreground/40": !tsRunning() }}
                />
                <Text class="text-xs font-medium" classList={{ "text-good": tsRunning(), "text-muted-foreground": !tsRunning() }}>
                  {tsRunning() ? "运行中" : "已停止"}
                </Text>
              </View>
            </NetworkRow>
            <NetworkRow title="此设备" desc="点击复制本机 Tailscale IP">
              <View
                role="button"
                onPress={() => {
                  const ip = selfPeer()?.ip;
                  if (!ip) {
                    notify("尚未分配本机 Tailscale IP", "info");
                    return;
                  }
                  Clipboard.writeText(ip);
                  notify(`已复制本机 IP: ${ip}`);
                }}
                class="flex-row items-center gap-1.5 rounded-md bg-surface px-2 py-1 hover:bg-secondary"
              >
                <Text class="font-mono text-xs text-foreground">{selfPeer()?.ip || "未分配"}</Text>
                <Icon name="copy" size={11} color="muted-foreground" />
              </View>
            </NetworkRow>
            <NetworkRow title="出口配置" desc="实际出口以运行状态为准" stacked={stackSelect()}>
              <Select
                items={exitItems()}
                value={exitNode() ?? "none"}
                onChange={({ value }) => {
                  const v = !value || value === "none" ? null : value;
                  setExitNode(v);
                }}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View
                    class="h-8 flex-row items-center justify-between gap-2 rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary"
                    classList={{ "w-full": stackSelect(), "w-[144px]": !stackSelect() }}
                  >
                    <Text class="truncate text-xs font-medium text-foreground">{exitNode() ?? "不使用"}</Text>
                    <Icon name="chevronDown" size={12} color="muted-foreground" />
                  </View>
                }
              />
            </NetworkRow>
            <NetworkRow title="分流协同" desc="Tailscale 与代理组如何配合" stacked={stackSelect()}>
              <Select
                items={SPLIT_ITEMS}
                value={tsSplitMode()}
                onChange={({ value }) => {
                  if (value === "hybrid" || value === "exit-all" || value === "tailnet-only") {
                    updateTailscaleConfig({ splitMode: value }, `已切换为「${SPLIT_MODE_LABEL[value]}」`);
                  }
                }}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View
                    class="h-8 flex-row items-center justify-between gap-2 overflow-hidden rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary"
                    classList={{ "w-full": stackSelect(), "w-[168px]": !stackSelect() }}
                  >
                    <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs font-medium text-foreground">
                      {SPLIT_MODE_LABEL[tsSplitMode()]}
                    </Text>
                    <Icon name="chevronDown" size={12} color="muted-foreground" />
                  </View>
                }
              />
            </NetworkRow>
          </View>

          <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
            <View class="px-4 py-3">
              <SectionHeader icon="sliders" iconColor="chart-5" title="sing-box Endpoint 设置" />
            </View>
            <NetworkRow title="MagicDNS" desc="使用节点主机名直接解析访问">
              <Switch
                checked={magicDns()}
                onChange={({ checked }) => updateTailscaleConfig({ magicDns: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </NetworkRow>
            <NetworkRow title="接受子网路由" desc="使用其他节点广播的局域网段">
              <Switch
                checked={acceptRoutes()}
                onChange={({ checked }) => updateTailscaleConfig({ acceptRoutes: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </NetworkRow>
            <NetworkRow title="出口节点允许局域网" desc="使用出口节点时仍保留本地局域网直连">
              <Switch
                checked={exitNodeAllowLan()}
                onChange={({ checked }) => updateTailscaleConfig({ exitNodeAllowLan: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </NetworkRow>
            <NetworkRow title="广播为出口节点" desc="允许 tailnet 内其他设备经由本机上网">
              <Switch
                checked={advertiseExitNode()}
                onChange={({ checked }) => updateTailscaleConfig({ advertiseExitNode: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </NetworkRow>
            <View class="gap-1.5 border-t border-border px-4 py-3">
              <Text class="text-xs font-medium text-foreground">Control URL（支持自建 Headscale）</Text>
              <View class="h-8 flex-row items-center rounded-lg border border-input bg-surface px-2.5">
                <Input
                  class="h-8 flex-1 font-mono text-xs text-foreground"
                  value={tsControlUrl()}
                  onChange={({ value }) => tsControlUrl.set(value)}
                  onSubmit={({ text }) => updateTailscaleConfig({ controlUrl: text }, "已更新 Control URL 并重载")}
                />
              </View>
              <View class="flex-row items-center justify-between pt-1">
                <Text class="text-[11px] text-muted-foreground">
                  {backendMode() === "live" ? `状态：${stateLabel()}` : "未连接核心"}
                </Text>
                <Btn
                  kind="outline"
                  size="xs"
                  onPress={() => {
                    if (tsAuthUrl()) {
                      Clipboard.writeText(tsAuthUrl());
                      notify("已复制认证登录链接", "info");
                    } else {
                      logoutTailscale();
                    }
                  }}
                >
                  <Icon name="key" size={12} color="muted-foreground" />
                  <Text class="text-xs text-foreground">{tsAuthUrl() ? "复制登录链接" : "注销并重连"}</Text>
                </Btn>
              </View>
            </View>
          </View>
        </View>

        <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs" classList={{ "col-span-7": !compact() }}>
          <View class="gap-2.5 p-4 pb-3">
            <SectionHeader
              icon="users"
              iconColor="chart-5"
              title={`设备 · ${tsUser()}`}
              subtitle={`${onlineCount()} 台在线 / 共 ${peers().length} 台`}
              right={
                <Btn kind="outline" size="xs" onPress={refreshPeers}>
                  <Icon name="refresh" size={12} color="muted-foreground" />
                  <Text class="text-xs text-foreground">刷新</Text>
                </Btn>
              }
            />

            <View class="flex-row flex-wrap items-center gap-2">
              <View class="h-8 flex-1 min-w-[160px] flex-row items-center gap-2 rounded-lg border border-input bg-surface px-2.5">
                <Icon name="search" size={13} color="muted-foreground" />
                <Input
                  class="h-8 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
                  value={q()}
                  onChange={({ value }) => q.set(value)}
                  placeholder="搜索设备名、IP 或系统"
                  accessibilityLabel="搜索 Tailscale 设备"
                />
              </View>

              <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-muted p-0.5">
                {(
                  [
                    ["all", "全部"],
                    ["online", "在线"],
                    ["exit", "出口"],
                    ["ssh", "SSH"],
                  ] as const
                ).map(([k, label]) => {
                  const active = () => filter() === k;
                  return (
                    <View
                      role="button"
                      onPress={() => filter.set(k)}
                      class="h-6 items-center justify-center rounded-md px-2"
                      classList={{ "bg-card shadow-xs": active() }}
                    >
                      <Text
                        class="text-xs font-medium"
                        classList={{ "text-foreground": active(), "text-muted-foreground": !active() }}
                      >
                        {label}
                      </Text>
                    </View>
                  );
                })}
              </View>
            </View>
          </View>

          <If when={filteredPeers().length === 0}>
            <View class="items-center justify-center gap-1.5 border-t border-border py-10">
              <Text class="text-xs font-medium text-foreground">暂无设备</Text>
              <Text class="text-[11px] text-muted-foreground">
                {backendMode() !== "live"
                  ? "未连接到 nexa-core 核心守护进程"
                  : tsBackendState() === "NeedsLogin"
                    ? "请点击上方「复制登录链接」在浏览器中完成 Tailscale 授权"
                    : "当前筛选条件下没有 Tailnet 设备"}
              </Text>
            </View>
          </If>

          <Each of={filteredPeers()} key={(p) => p.name}>
            {(item) => {
              const p = () => item();
              const isCurrentExit = () => !p().self && actualExitIP() === p().ip;
              return (
                <View
                  class="flex-row items-center gap-3 border-t border-border px-4 py-3 hover:bg-surface/60"
                  classList={{ "opacity-60": !p().online }}
                >
                  <View
                    role="button"
                    onPress={() => selectedPeerIP.set(p().ip)}
                    class="min-w-0 flex-1 flex-row items-center gap-3"
                  >
                    <View class="size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-surface">
                      <Icon name={OS_ICON[p().os]} size={15} color="muted-foreground" />
                    </View>
                    <View class="min-w-0 flex-1 gap-0.5">
                      <View class="flex-row flex-wrap items-center gap-1.5">
                        <View
                          class="size-1.5 rounded-full"
                          classList={{ "bg-good": p().online, "bg-muted-foreground/40": !p().online }}
                        />
                        <Text class="text-[13px] font-semibold text-foreground">{p().name}</Text>
                        <If when={!!p().self}>
                          <Badge text="本设备" tone="blue" />
                        </If>
                        <If when={!!p().ssh}>
                          <Badge text="SSH" tone="green" solid />
                        </If>
                        <If when={!!p().exitNode}>
                          <Badge text="出口节点" tone="blue" solid={isCurrentExit()} />
                        </If>
                        <If when={isCurrentExit()}>
                          <Badge text="当前使用" tone="sky" />
                        </If>
                      </View>
                      <Text class="truncate font-mono text-[11px] text-muted-foreground">
                        {p().ip} · {p().online ? (p().path ?? "直连") : `${fmtAgo(now() - (p().lastSeen ?? now()))}在线`}
                      </Text>
                    </View>
                  </View>

                  <View class="flex-row items-center gap-2">
                    <If when={p().online && !p().self}>
                      <If when={p().rtt !== undefined}>
                        <Text class="text-xs font-medium tabular-nums text-foreground">{p().rtt} ms</Text>
                      </If>
                      <Btn kind="outline" size="xs" onPress={() => pingPeer(p().name)}>
                        <Text class="text-xs text-foreground">{pinging()[p().name] ? "Ping…" : "Ping"}</Text>
                      </Btn>
                    </If>
                    <View
                      role="button"
                      accessibilityLabel={`查看 ${p().name} 详情`}
                      onPress={() => selectedPeerIP.set(p().ip)}
                      class="size-6 items-center justify-center rounded-md hover:bg-secondary"
                    >
                      <Icon name="chevronRight" size={14} color="muted-foreground" />
                    </View>
                  </View>
                </View>
              );
            }}
          </Each>
        </View>
      </View>

      <SideSheet
        open={!!selectedPeer()}
        onClose={() => selectedPeerIP.set(null)}
        title={selectedPeer()?.name ?? ""}
        subtitle={`${selectedPeer()?.osVersion ?? ""} · ${selectedPeer()?.online ? "在线" : "离线"}`}
        footer={
          selectedPeer() ? (
            <View class="flex-row flex-wrap items-center justify-between gap-2">
              <View class="flex-row items-center gap-2">
                <If when={!!selectedPeer()?.exitNode}>
                  <Btn
                    kind={exitNode() === selectedPeer()?.ip ? "danger" : "primary"}
                    size="sm"
                    onPress={() => {
                      const p = selectedPeer();
                      if (!p) return;
                      setExitNode(exitNode() === p.ip ? null : p.ip);
                    }}
                  >
                    <Text
                      class="text-xs font-medium"
                      classList={{
                        "text-destructive": exitNode() === selectedPeer()?.ip,
                        "text-primary-foreground": exitNode() !== selectedPeer()?.ip,
                      }}
                    >
                      {exitNode() === selectedPeer()?.ip ? "取消出口节点" : "设为出口节点"}
                    </Text>
                  </Btn>
                </If>
                <If when={!!selectedPeer()?.online && !selectedPeer()?.self}>
                  <Btn kind="outline" size="sm" onPress={() => selectedPeer() && pingPeer(selectedPeer()!.name)}>
                    <Icon name="activity" size={13} color="muted-foreground" />
                    <Text class="text-xs text-foreground">
                      {selectedPeer() && pinging()[selectedPeer()!.name] ? "Ping 中…" : "Ping 测速"}
                    </Text>
                  </Btn>
                </If>
              </View>
              <Btn
                kind="outline"
                size="sm"
                onPress={() => {
                  const p = selectedPeer();
                  if (!p) return;
                  Clipboard.writeText(`ssh root@${p.ip}`);
                  notify(`已复制 ssh root@${p.ip}`);
                }}
              >
                <Icon name="terminal" size={13} color="muted-foreground" />
                <Text class="text-xs text-foreground">复制 SSH</Text>
              </Btn>
            </View>
          ) : undefined
        }
      >
        <If when={selectedPeer()}>
          {(pAccessor) => {
            const p = () => pAccessor();
            return (
              <View class="gap-4">
                <View class="flex-row flex-wrap items-center gap-1.5">
                  <Badge text={p().online ? "在线" : "离线"} tone={p().online ? "green" : "slate"} solid={p().online} />
                  <If when={!!p().self}>
                    <Badge text="本设备" tone="blue" />
                  </If>
                  <If when={!!p().ssh}>
                    <Badge text="Tailscale SSH" tone="green" />
                  </If>
                  <If when={!!p().exitNode}>
                    <Badge text="支持出口节点" tone="blue" />
                  </If>
                </View>

                <View class="rounded-xl border border-border bg-surface px-4">
                  <DetailRow
                    label="Tailscale IPv4"
                    value={p().ip}
                    mono
                    onCopy={() => {
                      Clipboard.writeText(p().ip);
                      notify(`已复制 ${p().ip}`);
                    }}
                  />
                  <DetailRow
                    label="MagicDNS"
                    value={p().fqdn}
                    mono
                    onCopy={() => {
                      Clipboard.writeText(p().fqdn);
                      notify(`已复制 ${p().fqdn}`);
                    }}
                  />
                  <DetailRow label="IPv6" value={p().ipv6} mono />
                  <DetailRow label="链路方式" value={p().online ? `${p().path ?? "直连"}${p().endpoint ? ` (${p().endpoint})` : ""}` : "离线"} mono />
                  <DetailRow label="往返延迟" value={p().rtt !== undefined ? `${p().rtt} ms` : "—"} />
                  <DetailRow label="累计流量" value={`↓ ${fmtBytes(p().rxBytes)} · ↑ ${fmtBytes(p().txBytes)}`} />
                </View>

                <If when={!!p().subnetRoutes?.length}>
                  <View class="gap-2">
                    <Text class="text-xs font-medium text-muted-foreground">广播的子网路由</Text>
                    <View class="flex-row flex-wrap gap-1.5">
                      <Each of={p().subnetRoutes ?? []} key={(r) => r}>
                        {(r) => <Badge text={r()} tone="sky" />}
                      </Each>
                    </View>
                  </View>
                </If>
              </View>
            );
          }}
        </If>
      </SideSheet>
    </Scroll>
  );
}
