import { Clipboard, Scroll, Text, View, signal, windowSize } from "nsh";
import { Select, Switch } from "nsh/base";
import { Area, Grid, Line, Plot } from "nsh/base/plot";
import { Icon } from "../icons";
import {
  Badge,
  Btn,
  DelayPill,
  Progress,
  ProtoTag,
  SectionHeader,
  SWITCH_THUMB,
  SWITCH_TRACK,
  isCompact,
} from "../ui";
import {
  activateProfile,
  activeConnections,
  activeProfile,
  backendMode,
  connected,
  conns,
  lastCoreError,
  currentChain,
  currentNode,
  daemonVersion,
  downTotal,
  engine,
  actualExitIP,
  exitNode,
  fmtAgo,
  fmtBytes,
  fmtDuration,
  fmtSpeed,
  groups,
  goroutines,
  inbound,
  memory,
  mixedPort,
  MODE_LABEL,
  mode,
  nodes,
  notify,
  now,
  outbound,
  page,
  peakDown,
  peakUp,
  peers,
  profiles,
  restartCount,
  selected,
  selectNode,
  setExitNode,
  startedAt,
  systemProxy,
  testNodes,
  toggleConnection,
  isAndroid,
  traffic,
  tsBackendState,
  tsRunning,
  tsTailnet,
  tunMode,
  updateProfile,
  updateSettingsPatch,
  updatingProfile,
  upTotal,
  workerPid,
} from "../store";

function ActiveStrip() {
  const stack = () => windowSize().width < 1080;
  const portText = () => `127.0.0.1:${mixedPort()}`;
  const copyEnv = () => {
    const p = mixedPort();
    Clipboard.writeText(`export https_proxy=http://127.0.0.1:${p} http_proxy=http://127.0.0.1:${p} all_proxy=socks5://127.0.0.1:${p}`);
    notify("已复制终端代理环境变量");
  };

  return (
    <View
      class="gap-3 rounded-xl border border-border bg-card px-4 py-3 shadow-xs"
      classList={{ "flex-col": stack(), "flex-row items-center justify-between": !stack() }}
    >
      <View class="min-w-0 flex-1 gap-1">
        <View class="flex-row flex-wrap items-center gap-2">
          <View
            class="size-2 shrink-0 rounded-full"
            classList={{ "bg-good animate-pulse": connected(), "bg-muted-foreground/40": !connected() }}
          />
          <Text class="text-base font-semibold tracking-tight text-foreground">{currentNode()}</Text>
          <If when={!isAndroid || connected()}>
            <ProtoTag proto={nodes()[currentNode()]?.proto} />
            <DelayPill name={currentNode()} onPress={() => testNodes([currentNode()])} />
          </If>
        </View>
        <Text class="line-clamp-1 overflow-hidden truncate text-xs text-muted-foreground">
          {currentChain()} · {MODE_LABEL[mode()]}模式 · {daemonVersion()}
        </Text>
      </View>

      <View class="shrink-0 flex-row flex-wrap items-center gap-2.5">
        <If when={isAndroid}>
          <View class="flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1">
            <Text class="text-xs font-medium text-foreground">VPN</Text>
            <Switch
              checked={connected()}
              onChange={() => toggleConnection()}
              accessibilityLabel="VPN 开关"
              trackClass={SWITCH_TRACK}
              thumbClass={SWITCH_THUMB}
            />
          </View>
        </If>
        <If when={!isAndroid}>
        <View class="flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1">
          <Text class="text-xs font-medium text-foreground">TUN</Text>
          <Switch
            checked={tunMode()}
            onChange={({ checked }) => updateSettingsPatch({ tunMode: checked }, checked ? "已开启 TUN 模式" : "已关闭 TUN 模式")}
            accessibilityLabel="TUN 开关"
            trackClass={SWITCH_TRACK}
            thumbClass={SWITCH_THUMB}
          />
        </View>

        <View class="flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1">
          <Text class="text-xs font-medium text-foreground">系统代理</Text>
          <Switch
            checked={systemProxy()}
            onChange={({ checked }) => updateSettingsPatch({ systemProxy: checked }, checked ? "已开启系统代理" : "已关闭系统代理")}
            accessibilityLabel="系统代理开关"
            trackClass={SWITCH_TRACK}
            thumbClass={SWITCH_THUMB}
          />
        </View>

        <View
          role="button"
          accessibilityLabel="复制代理端口环境变量"
          onPress={copyEnv}
          class="h-7 flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary"
        >
          <Icon name="terminal" size={12} color="muted-foreground" />
          <Text class="font-mono text-xs text-muted-foreground">{portText()}</Text>
        </View>
        </If>

        <Btn kind="outline" size="xs" disabled={isAndroid && !connected()} onPress={() => page.set("proxies")}>
          <Text class="text-xs text-foreground">切换节点</Text>
          <Icon name="chevronRight" size={13} color="muted-foreground" />
        </Btn>
      </View>
    </View>
  );
}

function TrafficCard() {
  const latest = () => {
    const xs = traffic();
    return xs[xs.length - 1];
  };
  const max = () => {
    let m = 0;
    for (const s of traffic()) m = Math.max(m, s.up, s.down);
    return Math.max(1, m * 1.15);
  };
  const compact = () => isCompact();

  return (
    <View class="gap-2.5 rounded-xl border border-border bg-card p-4 shadow-xs">
      <View
        class="gap-2"
        classList={{ "flex-col": compact(), "flex-row items-center justify-between": !compact() }}
      >
        <View class="flex-row flex-wrap items-center gap-4">
          <View class="flex-row items-baseline gap-2">
            <View class="flex-row items-center gap-1.5">
              <View class="size-2 rounded-full bg-up" />
              <Text class="text-xs font-medium text-muted-foreground">上传</Text>
            </View>
            <Text class="text-lg font-semibold tracking-tight tabular-nums text-foreground">
              {fmtSpeed(latest()?.up ?? 0)}
            </Text>
            <Text class="text-[11px] tabular-nums text-muted-foreground">
              总计 {fmtBytes(upTotal())}
            </Text>
          </View>

          <View class="h-4 w-px bg-border" />

          <View class="flex-row items-baseline gap-2">
            <View class="flex-row items-center gap-1.5">
              <View class="size-2 rounded-full bg-down" />
              <Text class="text-xs font-medium text-muted-foreground">下载</Text>
            </View>
            <Text class="text-lg font-semibold tracking-tight tabular-nums text-foreground">
              {fmtSpeed(latest()?.down ?? 0)}
            </Text>
            <Text class="text-[11px] tabular-nums text-muted-foreground">
              总计 {fmtBytes(downTotal())}
            </Text>
          </View>
        </View>

        <Text class="text-[11px] tabular-nums text-muted-foreground">
          峰值 ↑ {fmtSpeed(peakUp())} · ↓ {fmtSpeed(peakDown())}
        </Text>
      </View>

      <Plot
        data={traffic()}
        class="h-20"
        interactive={false}
        yScale={{ type: "linear", domain: [0, max()] }}
      >
        <Grid ticks={4} style={{ strokeDasharray: "3 3" }} class="stroke-border" />
        <Area y1="down" curve="linear" backgroundClass="bg-linear-to-b from-down/20 to-transparent" />
        <Area y1="up" curve="linear" backgroundClass="bg-linear-to-b from-up/18 to-transparent" />
        <Line y="down" curve="linear" class="stroke-down stroke-[1.75]" />
        <Line y="up" curve="linear" class="stroke-up stroke-[1.75]" />
      </Plot>
    </View>
  );
}

function StatusRowCard() {
  const expanded = signal(false);
  const memPct = () => Math.min(100, (memory() / 140e6) * 100);
  const ver = () => (backendMode() === "live" ? daemonVersion() : "未连接");
  const uptimeText = () => (connected() && startedAt() > 0 ? fmtDuration(now() - startedAt()) : "00:00:00");

  return (
    <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
      <View
        role="button"
        accessibilityLabel="展开或收起内核状态"
        onPress={() => expanded.update((v) => !v)}
        class="flex-row items-center justify-between gap-2.5 px-3.5 py-2.5 hover:bg-surface/60"
      >
        <View class="min-w-0 flex-1 flex-row items-center gap-2">
          <Icon name="cpu" size={14} color="primary" />
          <Text class="text-xs font-semibold text-foreground">状态</Text>
          <Badge text={ver()} tone={backendMode() === "live" ? "blue" : "slate"} />
          <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs tabular-nums text-muted-foreground">
            {fmtBytes(memory())} · {goroutines()} 协程 · {uptimeText()}
          </Text>
        </View>
        <Icon name={expanded() ? "chevronDown" : "chevronRight"} size={14} color="muted-foreground" />
      </View>

      <If when={expanded()}>
        <View class="gap-2.5 border-t border-border bg-surface/40 px-4 py-3">
          <View class="gap-1.5">
            <View class="flex-row items-center justify-between">
              <Text class="text-xs text-muted-foreground">内存</Text>
              <Text class="text-xs font-medium tabular-nums text-foreground">{fmtBytes(memory())}</Text>
            </View>
            <Progress value={memPct()} />
          </View>
          <View class="flex-row items-center justify-between">
            <Text class="text-xs text-muted-foreground">Goroutines / PID</Text>
            <Text class="text-xs font-medium tabular-nums text-foreground">
              {goroutines()}{workerPid() ? ` · #${workerPid()}` : ""}
            </Text>
          </View>
          <View class="flex-row items-center justify-between">
            <Text class="text-xs text-muted-foreground">运行时长{restartCount() > 0 ? ` (守护重启 ${restartCount()})` : ""}</Text>
            <Text class="text-xs font-medium tabular-nums text-foreground">{uptimeText()}</Text>
          </View>
          <View class="flex-row items-center justify-between">
            <Text class="text-xs text-muted-foreground">混合端口</Text>
            <Text class="font-mono text-xs text-foreground">127.0.0.1:{mixedPort()}</Text>
          </View>
        </View>
      </If>
    </View>
  );
}

function ConnRowCard() {
  const expanded = signal(false);
  const breakdown = () => {
    const active = conns().filter((c) => !c.closed);
    const total = active.length;
    if (total === 0) return { total: 0, proxy: 0, direct: 0, ts: 0 };
    let direct = 0;
    let ts = 0;
    let proxy = 0;
    for (const c of active) {
      const ch = c.chain.toLowerCase();
      if (ch.includes("tailscale")) ts++;
      else if (ch === "direct" || ch.endsWith("direct")) direct++;
      else proxy++;
    }
    const pPct = Math.round((proxy / total) * 100);
    const dPct = Math.round((direct / total) * 100);
    const tPct = Math.max(0, 100 - pPct - dPct);
    return { total, proxy: pPct, direct: dPct, ts: tPct };
  };

  return (
    <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
      <View
        role="button"
        accessibilityLabel="展开或收起连接统计"
        onPress={() => expanded.update((v) => !v)}
        class="flex-row items-center justify-between gap-2.5 px-3.5 py-2.5 hover:bg-surface/60"
      >
        <View class="min-w-0 flex-1 flex-row items-center gap-2">
          <Icon name="activity" size={14} color="good" />
          <Text class="text-xs font-semibold text-foreground">连接</Text>
          <View class="flex-row items-center gap-1 rounded-md bg-surface px-1.5 py-0.5">
            <View
              class="size-1.5 rounded-full"
              classList={{ "bg-good": activeConnections() > 0, "bg-muted-foreground/40": activeConnections() === 0 }}
            />
            <Text class="text-[11px] font-semibold tabular-nums text-foreground">{activeConnections()}</Text>
          </View>
          <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs tabular-nums text-muted-foreground">
            {breakdown().total > 0
              ? `入站 ${inbound()} · 出站 ${outbound()} · 代理 ${breakdown().proxy}% / 直连 ${breakdown().direct}%`
              : "暂无活动连接"}
          </Text>
        </View>
        <Icon name={expanded() ? "chevronDown" : "chevronRight"} size={14} color="muted-foreground" />
      </View>

      <If when={expanded()}>
        <View class="gap-2.5 border-t border-border bg-surface/40 px-4 py-3">
          <View class="flex-row items-center justify-between">
            <Text class="text-xs text-muted-foreground">入站 / 出站 / 活跃</Text>
            <Text class="text-xs font-medium tabular-nums text-foreground">
              {inbound()} / {outbound()} / {activeConnections()}
            </Text>
          </View>
          <View class="gap-1">
            <View class="h-1.5 w-full flex-row overflow-hidden rounded-full bg-muted">
              <If when={breakdown().total > 0}>
                <View class="h-full bg-primary" style={{ width: `${breakdown().proxy}%` }} />
                <View class="h-full bg-good" style={{ width: `${breakdown().direct}%` }} />
                <View class="h-full bg-chart-5" style={{ width: `${breakdown().ts}%` }} />
              </If>
            </View>
            <View class="flex-row items-center justify-between">
              <Text class="text-[11px] text-muted-foreground">
                {breakdown().total > 0
                  ? `代理 ${breakdown().proxy}% · 直连 ${breakdown().direct}% · Tailscale ${breakdown().ts}%`
                  : "暂无活动连接"}
              </Text>
              <Btn kind="ghost" size="xs" onPress={() => page.set("connections")}>
                <Text class="text-xs text-primary">查看明细</Text>
                <Icon name="chevronRight" size={12} color="primary" />
              </Btn>
            </View>
          </View>
        </View>
      </If>
    </View>
  );
}

function SubCard() {
  const p = () => profiles().find((x) => x.id === activeProfile());
  const items = () => profiles().map((x) => ({ value: x.id, title: x.name }));
  const pct = () => {
    const x = p();
    return x?.total ? ((x.used ?? 0) / x.total) * 100 : 0;
  };
  const days = () => {
    const x = p();
    return x?.expire ? Math.max(0, Math.ceil((x.expire - now()) / 86400e3)) : null;
  };

  return (
    <View class="gap-3 rounded-xl border border-border bg-card p-4 shadow-xs">
      <SectionHeader
        icon="layers"
        iconColor="chart-4"
        title="配置"
        right={<Badge text={p()?.format ?? "—"} tone="blue" />}
      />
      <Select
        items={items()}
        value={activeProfile()}
        onChange={({ value }) => {
          if (value && value !== activeProfile()) {
            activateProfile(value);
          }
        }}
        offset={4}
        popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
        itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
        trigger={
          <View class="h-8 flex-row items-center justify-between gap-2 rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary">
            <Text class="truncate text-xs font-medium text-foreground">{p()?.name ?? "选择配置"}</Text>
            <Icon name="chevronDown" size={13} color="muted-foreground" />
          </View>
        }
      />

      <If
        when={p()?.kind === "remote"}
        else={
          <Text class="text-xs text-muted-foreground">
            本地配置 · {p()?.nodes ?? 0} 个节点 · {p()?.injectTailscale ? "含 Tailscale" : "纯代理"}
          </Text>
        }
      >
        <View class="gap-1.5">
          <View class="flex-row items-center justify-between">
            <Text class="text-xs font-medium tabular-nums text-foreground">
              {fmtBytes(p()?.used ?? 0)} / {fmtBytes(p()?.total ?? 0)}
            </Text>
            <Text class="text-xs font-medium tabular-nums text-muted-foreground">{Math.round(pct())}%</Text>
          </View>
          <Progress value={pct()} tone={pct() > 85 ? "amber" : "blue"} />
          <Text class="text-[11px] text-muted-foreground">
            剩余 {days() ?? "—"} 天 · {p()?.nodes ?? 0} 个节点 · 更新于 {fmtAgo(now() - (p()?.updated ?? now()))}
          </Text>
        </View>
      </If>

      <View class="flex-row items-center gap-2">
        <Btn kind="outline" size="xs" onPress={() => updateProfile(activeProfile())}>
          <Icon name="refresh" size={12} color="muted-foreground" />
          <Text class="text-xs text-foreground">{updatingProfile()[activeProfile()] ? "更新中…" : "更新"}</Text>
        </Btn>
        <Btn kind="ghost" size="xs" onPress={() => page.set("profiles")}>
          <Text class="text-xs text-muted-foreground">管理</Text>
          <Icon name="chevronRight" size={12} color="muted-foreground" />
        </Btn>
      </View>
    </View>
  );
}

function TailscaleCard() {
  const online = () => peers().filter((p) => p.online && !p.self);
  const onlineCount = () => peers().filter((p) => p.online).length;
  const exitItems = () => [
    { value: "none", title: "不使用出口节点" },
    ...peers()
      .filter((p) => p.exitNode && !p.self)
      .map((p) => ({ value: p.ip, title: `${p.name} · ${p.ip}` })),
  ];
  const compact = () => isCompact();

  return (
    <View
      class="gap-3.5 rounded-xl border border-border bg-card p-4 shadow-xs"
      classList={{ "col-span-7": !compact() }}
    >
      <SectionHeader
        icon="tailscale"
        iconColor="good"
        title="Tailscale"
        subtitle={`${tsTailnet()} · ${onlineCount()} / ${peers().length} 在线`}
        right={
          <View class="flex-row items-center gap-2">
            <Badge
              text={tsRunning() ? (tsBackendState() === "NeedsLogin" ? "待登录" : "运行中") : "已停止"}
              tone={tsRunning() ? (tsBackendState() === "NeedsLogin" ? "amber" : "green") : "slate"}
            />
            <Btn kind="ghost" size="xs" onPress={() => page.set("tailscale")}>
              <Text class="text-xs text-muted-foreground">管理</Text>
              <Icon name="chevronRight" size={12} color="muted-foreground" />
            </Btn>
          </View>
        }
      />

      <View class="gap-3" classList={{ "flex-col": compact(), "flex-row": !compact() }}>
        <View class="gap-1.5" classList={{ "w-[196px]": !compact() }}>
          <Text class="text-xs text-muted-foreground">出口配置 · 实际：{actualExitIP() ?? "无"}</Text>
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
              <View class="h-8 flex-row items-center justify-between gap-2 rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary">
                <View class="flex-row items-center gap-1.5">
                  <Icon name="exit" size={13} color="muted-foreground" />
                  <Text class="text-xs font-medium text-foreground">{exitNode() ?? "不使用"}</Text>
                </View>
                <Icon name="chevronDown" size={13} color="muted-foreground" />
              </View>
            }
          />
          <Text class="text-[11px] text-muted-foreground">点击右侧设备可复制 IP</Text>
        </View>

        <View class="flex-1 gap-1.5">
          <Text class="text-xs text-muted-foreground">在线设备</Text>
          <If
            when={online().length > 0}
            else={
              <View class="items-center justify-center rounded-lg border border-dashed border-border bg-surface/50 py-5">
                <Text class="text-xs text-muted-foreground">
                  {tsBackendState() === "NeedsLogin" ? "请在 Tailscale 页面复制登录链接完成授权" : "暂无在线对端设备"}
                </Text>
              </View>
            }
          >
            <View class="grid grid-cols-2 gap-2">
              <Each of={online()} key={(p) => p.name}>
                {(item) => (
                  <View
                    role="button"
                    onPress={() => {
                      Clipboard.writeText(item().ip);
                      notify(`已复制 ${item().name} IP (${item().ip})`);
                    }}
                    class="flex-row items-center justify-between gap-2 overflow-hidden rounded-lg border border-border bg-surface px-2.5 py-2 hover:border-primary/40"
                  >
                    <View class="min-w-0 flex-1 flex-row items-center gap-1.5 overflow-hidden">
                      <View class="size-1.5 shrink-0 rounded-full bg-good" />
                      <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs font-medium text-foreground">
                        {item().name}
                      </Text>
                    </View>
                    <Text class="shrink-0 text-[11px] tabular-nums text-muted-foreground">
                      {item().rtt ? `${item().rtt}ms` : item().path}
                    </Text>
                  </View>
                )}
              </Each>
            </View>
          </If>
        </View>
      </View>
    </View>
  );
}

function QuickNodesCard() {
  const compact = () => isCompact();
  const rootGroup = () => groups()[0];
  const quickList = () => (rootGroup()?.nodes ?? []).slice(0, 6);
  const rootName = () => rootGroup()?.name ?? "未加载";

  return (
    <View
      class="gap-2.5 rounded-xl border border-border bg-card p-4 shadow-xs"
      classList={{ "col-span-5": !compact() }}
    >
      <SectionHeader
        icon="gauge"
        iconColor="warn"
        title="快捷节点"
        subtitle={rootName()}
        right={
          <Btn
            kind="outline"
            size="xs"
            onPress={() => {
              testNodes(quickList());
              notify("正在测试快捷节点延迟", "info");
            }}
          >
            <Icon name="refresh" size={12} color="muted-foreground" />
            <Text class="text-xs text-foreground">测速</Text>
          </Btn>
        }
      />

      <If
        when={quickList().length > 0}
        else={
          <View class="items-center justify-center rounded-lg border border-dashed border-border bg-surface/50 py-6">
            <Text class="text-xs text-muted-foreground">暂无节点，请先连接核心或导入订阅</Text>
          </View>
        }
      >
        <View class="gap-1">
          <Each of={quickList()} key={(n) => n}>
            {(item) => {
              const active = () => selected()[rootName()] === item();
              return (
                <View
                  class="flex-row items-center justify-between gap-2 rounded-lg px-2 py-1"
                  classList={{ "bg-primary/8": active(), "hover:bg-surface": !active() }}
                >
                  <View
                    role="button"
                    onPress={() => {
                      if (rootGroup()?.type === "Selector") void selectNode(rootName(), item());
                      else testNodes([item()]);
                    }}
                    class="min-w-0 flex-1 flex-row items-center gap-2 py-0.5"
                  >
                    <View
                      class="size-3.5 shrink-0 items-center justify-center rounded-full border"
                      classList={{ "border-primary bg-primary": active(), "border-input": !active() }}
                    >
                      <If when={active()}>
                        <View class="size-1.5 rounded-full bg-primary-foreground" />
                      </If>
                    </View>
                    <Text
                      class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs"
                      classList={{ "font-semibold text-foreground": active(), "text-muted-foreground": !active() }}
                    >
                      {item()}
                    </Text>
                  </View>
                  <DelayPill name={item()} onPress={() => testNodes([item()])} />
                </View>
              );
            }}
          </Each>
        </View>
      </If>
    </View>
  );
}

export function Dashboard() {
  const compact = () => isCompact();

  return (
    <Scroll class="flex-1" contentClass={compact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-3.5 px-5 py-4 pb-8"}>
      <ActiveStrip />
      <If when={isAndroid && !connected() && !!lastCoreError()}>
        <View class="gap-2 rounded-xl border border-bad/30 bg-card px-4 py-3">
          <View class="flex-row items-center justify-between gap-2">
            <Text class="text-sm font-medium text-bad">VPN 启动失败</Text>
            <Btn kind="outline" size="xs" onPress={async () => {
              const message = lastCoreError();
              if (!message) return;
              try {
                const result = await Clipboard.writeText(message);
                if (result === "failed") notify("复制失败", "err");
                else if (result === "written") notify("已复制错误详情");
              } catch {
                notify("复制失败", "err");
              }
            }}>
              <Text class="text-xs text-foreground">复制错误详情</Text>
            </Btn>
          </View>
          <Text class="text-xs text-foreground">{lastCoreError()}</Text>
        </View>
      </If>

      <TrafficCard />

      <View class="grid items-start gap-3" classList={{ "grid-cols-1": compact(), "grid-cols-2": !compact() }}>
        <StatusRowCard />
        <ConnRowCard />
      </View>

      <SubCard />

      <View class="grid gap-3.5" classList={{ "grid-cols-1": compact(), "grid-cols-12": !compact() }}>
        <TailscaleCard />
        <If when={!isAndroid || connected()}>
          <QuickNodesCard />
        </If>
      </View>
    </Scroll>
  );
}
