import mark from "./assets/mark.png";
import { cleanup, effect, Image, colorScheme, mount, platform, signal, Text, View, windowSize } from "nsh";
import { Switch } from "nsh/base";
import { Application, GlobalShortcut, isAvailable, titleBar, Tray, Window, windowState } from "nsh/desktop";
import { Icon, type IconName } from "./src/icons";
import { Badge, Btn, Progress, SideSheet, SWITCH_THUMB, SWITCH_TRACK, isCompact } from "./src/ui";
import { daemonUrl } from "./src/api";
import { Dashboard } from "./src/pages/Dashboard";
import { Proxies } from "./src/pages/Proxies";
import { Profiles } from "./src/pages/Profiles";
import { Tailscale } from "./src/pages/Tailscale";
import { Rules } from "./src/pages/Rules";
import { Connections } from "./src/pages/Connections";
import { Connectivity } from "./src/pages/Connectivity";
import { Logs } from "./src/pages/Logs";
import { Settings } from "./src/pages/Settings";
import {
  activeConnections,
  activeProfile,
  applyTheme,
  backendMode,
  connected,
  coreState,
  currentNodeDelay,
  daemonVersion,
  daemonError,
  daemonWarnings,
  fmtBytes,
  fmtDuration,
  importDroppedFiles,
  MODE_LABEL,
  mobileMoreOpen,
  mode,
  notify,
  now,
  page,
  peers,
  profiles,
  reconnectDaemon,
  setMode,
  shortcuts,
  sidebarCollapsed,
  silentStart,
  startedAt,
  systemProxy,
  toast,
  toggleConnection,
  openAndroidSetup,
  tsRunning,
  tunMode,
  updateSettingsPatch,
  workerPid,
  type Mode,
  type Page,
} from "./src/store";

const NAV: { id: Page; label: string; icon: IconName }[] = [
  { id: "dashboard", label: "仪表", icon: "dashboard" },
  { id: "proxies", label: "节点", icon: "layers" },
  { id: "profiles", label: "订阅", icon: "link" },
  { id: "tailscale", label: "Tailscale", icon: "tailscale" },
  { id: "rules", label: "规则", icon: "route" },
  { id: "connections", label: "连接", icon: "globe" },
  { id: "logs", label: "日志", icon: "logs" },
  { id: "connectivity", label: "测试", icon: "activity" },
  { id: "settings", label: "设置", icon: "sliders" },
];

const MORE_NAV: { id: Page; label: string; desc: string; icon: IconName }[] = [
  { id: "rules", label: "规则", desc: "分流策略与域名匹配测试", icon: "route" },
  { id: "connections", label: "连接", desc: "实时活动连接与流量明细", icon: "globe" },
  { id: "logs", label: "日志", desc: "内核实时输出与过滤", icon: "logs" },
  { id: "connectivity", label: "测试", desc: "HTTP 连通性与响应延迟", icon: "activity" },
  { id: "settings", label: "设置", desc: "内核切换、TUN 与外观", icon: "sliders" },
];

const MOBILE_TABS: { id: Page | "more"; label: string; icon: IconName }[] = [
  { id: "dashboard", label: "仪表", icon: "dashboard" },
  { id: "proxies", label: "节点", icon: "layers" },
  { id: "profiles", label: "订阅", icon: "link" },
  { id: "tailscale", label: "Tailscale", icon: "tailscale" },
  { id: "more", label: "更多", icon: "more" },
];

const PAGE_TITLE: Record<Page, { title: string; sub: string }> = {
  dashboard: { title: "仪表", sub: "实时流量、内核与网络概览" },
  proxies: { title: "节点", sub: "策略组选择、排序与批量测速" },
  profiles: { title: "订阅", sub: "订阅链接导入、编辑与 Tailscale 注入" },
  tailscale: { title: "Tailscale", sub: "Tailnet 设备、出口节点与路由控制" },
  rules: { title: "规则", sub: "分流规则列表与路由命中测试" },
  connections: { title: "连接", sub: "当前转发连接与进程明细" },
  logs: { title: "日志", sub: "内核实时日志输出" },
  connectivity: { title: "测试", sub: "HTTP 状态与响应延迟" },
  settings: { title: "设置", sub: "内核、网络栈与外观偏好" },
};

const MODES: Mode[] = ["rule", "global", "direct"];

function ServicePill(props: { compact?: boolean }) {
  const st = () => coreState();
  const isRun = () => st() === "running";
  const isBusy = () => st() === "restarting";

  return (
    <View
      role="button"
      accessibilityLabel={isRun() ? "停止服务" : "启动服务"}
      onPress={toggleConnection}
      class="h-8 flex-row items-center gap-2 rounded-full border border-border bg-surface px-2.5 hover:bg-secondary"
    >
      <View
        class="size-2 rounded-full"
        classList={{
          "bg-good animate-pulse": isRun(),
          "bg-warn animate-pulse": isBusy(),
          "bg-muted-foreground/45": !isRun() && !isBusy(),
        }}
      />
      <Text class="text-xs font-medium tabular-nums text-foreground">
        {isBusy()
          ? "重启中…"
          : isRun()
            ? props.compact
              ? "运行中"
              : startedAt() > 0
                ? fmtDuration(now() - startedAt())
                : "00:00:00"
            : "未运行"}
      </Text>
      <View
        class="size-5 items-center justify-center rounded-full"
        classList={{
          "bg-secondary": isRun(),
          "bg-primary": !isRun() && !isBusy(),
          "bg-muted": isBusy(),
        }}
      >
        <Icon
          name={isRun() ? "stop" : "play"}
          size={10}
          color={isRun() ? "foreground" : isBusy() ? "muted-foreground" : "primary-foreground"}
        />
      </View>
    </View>
  );
}

function ModeSegmented() {
  return (
    <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-muted p-0.5">
      <Each of={MODES} key={(m) => m}>
        {(item) => {
          const active = () => mode() === item();
          return (
            <View
              role="button"
              onPress={() => setMode(item())}
              class="h-[26px] items-center justify-center rounded-md px-2.5"
              classList={{
                "bg-card shadow-xs": active(),
                "hover:bg-card/50": !active(),
              }}
            >
              <Text
                class="text-xs font-medium"
                classList={{
                  "text-foreground": active(),
                  "text-muted-foreground": !active(),
                }}
              >
                {MODE_LABEL[item()]}
              </Text>
            </View>
          );
        }}
      </Each>
    </View>
  );
}

function Sidebar() {
  const collapsed = () => sidebarCollapsed();
  const tbLeft = () => (isAvailable ? titleBar().left : 0);
  const activeProf = () => profiles().find((p) => p.id === activeProfile());
  const activeUsed = () => activeProf()?.used ?? 0;
  const activeTotal = () => activeProf()?.total ?? 0;
  const activePct = () => (activeTotal() ? (activeUsed() / activeTotal()) * 100 : 0);
  const onlinePeers = () => peers().filter((p) => p.online).length;

  return (
    <View
      class="shrink-0 flex-col border-r border-sidebar-border bg-sidebar"
      classList={{ "w-[60px]": collapsed(), "w-[204px]": !collapsed() }}
    >
      <View
        class="h-[50px] shrink-0 flex-row items-center justify-between gap-2"
        desktop={{ windowDrag: true }}
        style={{
          paddingLeft: collapsed() ? 10 : tbLeft() + 12,
          paddingRight: 10,
        }}
      >
        <If when={!collapsed()}>
          <View class="flex-row items-center gap-2">
            <Image src={mark} style={{ width: 24, height: 24 }} />
            <Text class="text-sm font-semibold tracking-tight text-foreground">Lumi</Text>
          </View>
        </If>
        <View
          role="button"
          accessibilityLabel={collapsed() ? "展开侧边栏" : "收起侧边栏"}
          onPress={() => sidebarCollapsed.update((v) => !v)}
          class="size-7 items-center justify-center rounded-lg hover:bg-sidebar-accent"
          classList={{ "mx-auto": collapsed() }}
        >
          <Icon name="sidebar" size={15} color="muted-foreground" />
        </View>
      </View>

      <View class="flex-1 gap-0.5 px-2.5 pt-2">
        <Each of={NAV} key={(n) => n.id}>
          {(item) => {
            const active = () => page() === item().id;
            const d = () => currentNodeDelay();
            return (
              <View
                role="button"
                accessibilityLabel={item().label}
                onPress={() => page.set(item().id)}
                class="h-8 flex-row items-center gap-2.5 rounded-lg"
                classList={{
                  "justify-center px-0": collapsed(),
                  "px-2.5": !collapsed(),
                  "bg-primary shadow-xs": active(),
                  "hover:bg-sidebar-accent": !active(),
                }}
              >
                <Icon
                  name={item().icon}
                  size={item().id === "tailscale" ? 16 : 15}
                  color={active() ? "primary-foreground" : "muted-foreground"}
                />
                <If when={!collapsed()}>
                  <Text
                    class="flex-1 text-[13px] font-medium"
                    classList={{
                      "text-primary-foreground": active(),
                      "text-sidebar-foreground": !active(),
                    }}
                  >
                    {item().label}
                  </Text>
                  <If when={item().id === "proxies" && d() !== undefined && (d() ?? 0) > 0}>
                    <Text
                      class="text-[11px] font-medium tabular-nums"
                      classList={{
                        "text-primary-foreground/85": active(),
                        "text-muted-foreground": !active(),
                      }}
                    >
                      {d()}ms
                    </Text>
                  </If>
                  <If when={item().id === "tailscale"}>
                    <View class="flex-row items-center gap-1">
                      <View
                        class="size-1.5 rounded-full"
                        classList={{
                          "bg-primary-foreground": active() && tsRunning(),
                          "bg-good": !active() && tsRunning(),
                          "bg-muted-foreground/40": !tsRunning(),
                        }}
                      />
                      <Text
                        class="text-[11px] font-medium tabular-nums"
                        classList={{
                          "text-primary-foreground/85": active(),
                          "text-muted-foreground": !active(),
                        }}
                      >
                        {onlinePeers()}
                      </Text>
                    </View>
                  </If>
                  <If when={item().id === "connections"}>
                    <View
                      class="h-4 min-w-4 items-center justify-center rounded px-1"
                      classList={{
                        "bg-primary-foreground/20": active(),
                        "bg-sidebar-border": !active(),
                      }}
                    >
                      <Text
                        class="text-[10px] font-medium tabular-nums"
                        classList={{
                          "text-primary-foreground": active(),
                          "text-muted-foreground": !active(),
                        }}
                      >
                        {activeConnections()}
                      </Text>
                    </View>
                  </If>
                </If>
              </View>
            );
          }}
        </Each>
      </View>

      <If when={!collapsed()}>
        <View
          role="button"
          onPress={() => page.set("profiles")}
          class="mx-2.5 mb-2.5 mt-auto gap-2 rounded-xl border border-sidebar-border bg-card p-2.5 hover:border-primary/40"
        >
          <View class="flex-row items-center justify-between gap-1">
            <View class="flex-row items-center gap-1.5">
              <View
                class="size-1.5 rounded-full"
                classList={{
                  "bg-good": backendMode() === "live" && connected(),
                  "bg-warn": backendMode() === "live" && !connected(),
                  "bg-bad": backendMode() === "offline",
                }}
              />
              <Text class="text-[11px] font-medium text-muted-foreground">
                {backendMode() === "live"
                  ? `实时内核${workerPid() ? ` · PID ${workerPid()}` : ""}`
                  : "未连接核心"}
              </Text>
            </View>
            <Text class="text-[11px] text-muted-foreground">{activeProf()?.format ?? "—"}</Text>
          </View>
          <Text class="truncate text-xs font-semibold text-foreground">{activeProf()?.name ?? "未选择订阅"}</Text>
          <If
            when={activeTotal() > 0}
            else={<Text class="text-[11px] text-muted-foreground">本地配置 · {activeProf()?.nodes ?? 0} 节点</Text>}
          >
            <View class="gap-1">
              <Progress value={activePct()} />
              <Text class="text-[11px] tabular-nums text-muted-foreground">
                {fmtBytes(activeUsed())} / {fmtBytes(activeTotal())}
              </Text>
            </View>
          </If>
        </View>
      </If>
    </View>
  );
}

function titleBarRightInset(): number {
  if (!isAvailable) return 0;
  const reported = titleBar().right;
  if (reported > 0) return reported;
  return platform.os === "windows" && windowState()?.mode !== "fullScreen" ? 138 : 0;
}

function DesktopTopBar() {
  const tbRight = () => titleBarRightInset();
  const showSub = () => windowSize().width - tbRight() >= 1000;
  return (
    <View
      class="h-[50px] shrink-0 flex-row items-center gap-3 border-b border-border bg-card"
      desktop={{ windowDrag: true }}
      style={{
        paddingLeft: 20,
        paddingRight: tbRight() > 0 ? tbRight() + 12 : 20,
      }}
    >
      <ServicePill />

      <View class="min-w-0 flex-1 flex-row items-baseline gap-2 pl-1">
        <Text class="text-[15px] font-semibold tracking-tight text-foreground">{PAGE_TITLE[page()].title}</Text>
        <If when={showSub()}>
          <Text class="truncate text-xs text-muted-foreground">{PAGE_TITLE[page()].sub}</Text>
        </If>
      </View>

      <ModeSegmented />

      <View
        role="button"
        accessibilityLabel="切换 TUN 模式"
        onPress={() => {
          const next = !tunMode();
          updateSettingsPatch({ tunMode: next }, next ? "已开启 TUN 模式" : "已关闭 TUN 模式");
        }}
        class="h-8 flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary"
      >
        <View
          class="size-1.5 rounded-full"
          classList={{ "bg-good": tunMode(), "bg-muted-foreground/40": !tunMode() }}
        />
        <Text class="text-xs font-medium text-foreground">TUN</Text>
      </View>

      <View
        role="button"
        accessibilityLabel="切换系统代理"
        onPress={() => {
          const next = !systemProxy();
          updateSettingsPatch({ systemProxy: next }, next ? "已开启系统代理" : "已关闭系统代理");
        }}
        class="h-8 flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 hover:bg-secondary"
      >
        <View
          class="size-1.5 rounded-full"
          classList={{ "bg-primary": systemProxy(), "bg-muted-foreground/40": !systemProxy() }}
        />
        <Text class="text-xs font-medium text-foreground">系统代理</Text>
      </View>

      <View
        role="button"
        accessibilityLabel="切换深浅色模式"
        onPress={() => {
          const next = colorScheme() === "dark" ? "light" : "dark";
          applyTheme(next);
          notify(next === "dark" ? "已切换深色模式" : "已切换浅色模式", "info");
        }}
        class="size-8 items-center justify-center rounded-lg border border-border bg-surface hover:bg-secondary"
      >
        <Icon name={colorScheme() === "dark" ? "sun" : "moon"} size={15} color="muted-foreground" />
      </View>
    </View>
  );
}

function MobileTopBar() {
  const tbLeft = () => (isAvailable ? titleBar().left : 0);
  const tbRight = () => titleBarRightInset();
  return (
    <View
      class="h-[48px] shrink-0 flex-row items-center justify-between gap-2 border-b border-border bg-card"
      desktop={{ windowDrag: true }}
      style={{
        paddingLeft: tbLeft() > 0 ? tbLeft() + 12 : 14,
        paddingRight: tbRight() > 0 ? tbRight() + 12 : 14,
      }}
    >
      <View class="min-w-0 flex-row items-center gap-2">
        <View class="size-6 items-center justify-center rounded-lg bg-primary">
          <Icon name="zap" size={13} color="primary-foreground" />
        </View>
        <Text class="truncate text-[15px] font-semibold text-foreground">{PAGE_TITLE[page()].title}</Text>
      </View>

      <View class="flex-row items-center gap-2">
        <ServicePill compact />
        <View
          role="button"
          accessibilityLabel="切换深浅色模式"
          onPress={() => {
            const next = colorScheme() === "dark" ? "light" : "dark";
            applyTheme(next);
          }}
          class="size-8 items-center justify-center rounded-lg border border-border bg-surface"
        >
          <Icon name={colorScheme() === "dark" ? "sun" : "moon"} size={15} color="muted-foreground" />
        </View>
      </View>
    </View>
  );
}

function MobileTabBar() {
  const isMoreActive = () =>
    MORE_NAV.some((item) => item.id === page());

  return (
    <View class="h-[56px] shrink-0 flex-row items-center border-t border-border bg-card px-1">
      <Each of={MOBILE_TABS} key={(t) => t.id}>
        {(item) => {
          const active = () => (item().id === "more" ? isMoreActive() : page() === item().id);
          return (
            <View
              role="button"
              accessibilityLabel={item().label}
              onPress={() => {
                const id = item().id;
                if (id === "more") {
                  mobileMoreOpen.set(true);
                } else {
                  mobileMoreOpen.set(false);
                  page.set(id);
                }
              }}
              class="flex-1 items-center justify-center gap-0.5 py-1"
            >
              <Icon
                name={item().icon}
                size={18}
                color={active() ? "primary" : "muted-foreground"}
              />
              <Text
                class="text-[10px] font-medium"
                classList={{
                  "text-primary": active(),
                  "text-muted-foreground": !active(),
                }}
              >
                {item().label}
              </Text>
            </View>
          );
        }}
      </Each>
    </View>
  );
}

function MobileMoreSheet() {
  return (
    <SideSheet
      open={isCompact() && mobileMoreOpen()}
      onClose={() => mobileMoreOpen.set(false)}
      title="更多功能"
      subtitle={`${daemonVersion()} · ${MODE_LABEL[mode()]}模式`}
    >
      <View class="gap-3">
        <View class="gap-2 rounded-xl border border-border bg-surface p-3">
          <Text class="text-xs font-medium text-muted-foreground">出站模式</Text>
          <ModeSegmented />
          <View class="flex-row items-center justify-between pt-1">
            <Text class="text-xs font-medium text-foreground">TUN 虚拟网卡</Text>
            <Switch
              checked={tunMode()}
              onChange={({ checked }) => updateSettingsPatch({ tunMode: checked })}
              trackClass={SWITCH_TRACK}
              thumbClass={SWITCH_THUMB}
            />
          </View>
          <View class="flex-row items-center justify-between">
            <Text class="text-xs font-medium text-foreground">系统代理</Text>
            <Switch
              checked={systemProxy()}
              onChange={({ checked }) => updateSettingsPatch({ systemProxy: checked })}
              trackClass={SWITCH_TRACK}
              thumbClass={SWITCH_THUMB}
            />
          </View>
        </View>

        <View class="overflow-hidden rounded-xl border border-border bg-card">
          <Each of={MORE_NAV} key={(item) => item.id}>
            {(item) => {
              const active = () => page() === item().id;
              return (
                <View
                  role="button"
                  accessibilityLabel={item().label}
                  onPress={() => {
                    page.set(item().id);
                    mobileMoreOpen.set(false);
                  }}
                  class="flex-row items-center gap-3 border-b border-border px-4 py-3"
                  classList={{ "bg-primary/5": active() }}
                >
                  <Icon name={item().icon} size={17} color={active() ? "primary" : "muted-foreground"} />
                  <View class="min-w-0 flex-1 gap-0.5">
                    <Text class="text-sm font-medium text-foreground">{item().label}</Text>
                    <Text class="text-xs text-muted-foreground">{item().desc}</Text>
                  </View>
                  <If when={item().id === "connections"}>
                    <Badge text={String(activeConnections())} tone="green" />
                  </If>
                  <Icon name="chevronRight" size={14} color="muted-foreground" />
                </View>
              );
            }}
          </Each>
        </View>
      </View>
    </SideSheet>
  );
}

function ToastLayer() {
  return (
    <If when={toast()}>
      {(t) => (
        <View
          class="pointer-events-none absolute left-0 right-0 flex-row justify-center"
          classList={{ "bottom-16": isCompact(), "bottom-5": !isCompact() }}
        >
          <View class="h-9 flex-row items-center gap-2 rounded-full border border-border bg-card px-4 shadow-lg">
            <Icon
              name={t().tone === "err" ? "x" : "check"}
              size={13}
              color={t().tone === "err" ? "bad" : t().tone === "info" ? "primary" : "good"}
            />
            <Text class="text-xs font-medium text-foreground">{t().text}</Text>
          </View>
        </View>
      )}
    </If>
  );
}

function PageContent() {
  return (
    <View class="min-w-0 flex-1 flex-col">
      <If when={platform.os === "android" && backendMode() === "offline" && page() !== "dashboard"}>
        <View class="gap-2 border-b border-border bg-card px-4 py-3">
          <Text class="text-sm font-semibold text-foreground">尚未连接 Android VPN</Text>
          <Text class="text-xs text-muted-foreground">可先导入并选好节点，连接时再授权。</Text>
          <View class="flex-row flex-wrap gap-2">
            <Btn kind="primary" size="sm" onPress={openAndroidSetup}><Text class="text-sm text-primary-foreground">导入订阅</Text></Btn>
            <Btn kind="outline" size="sm" onPress={() => reconnectDaemon()}><Text class="text-sm text-foreground">重新检查</Text></Btn>
          </View>
        </View>
      </If>
      <If when={platform.os === "android" && backendMode() === "live" && activeProfile() === "local-default" && coreState() === "stopped" && page() !== "profiles"}>
        <View class="gap-2 border-b border-warn/30 bg-warn/10 px-4 py-3">
          <Text class="text-sm text-foreground">VPN 已授权，正在等待代理配置。接管的流量暂不转发。</Text>
            <View class="flex-row flex-wrap gap-2">
              <Btn kind="outline" size="sm" onPress={() => page.set("profiles")}><Text class="text-sm text-foreground">去导入配置</Text></Btn>
              <Btn kind="outline" size="sm" onPress={toggleConnection}><Text class="text-sm text-foreground">断开 VPN</Text></Btn>
            </View>
        </View>
      </If>
      <If when={platform.os !== "android" && backendMode() === "offline"}>
        <View class="flex-row flex-wrap items-center justify-between gap-2 border-b border-bad/25 bg-bad/8 px-4 py-2">
          <View class="min-w-0 flex-1 flex-row items-center gap-2">
            <View class="size-2 shrink-0 rounded-full bg-bad" />
            <Text class="min-w-0 flex-1 text-xs text-foreground">
              {`未连接 nexa-core（${daemonUrl()}）：${daemonError() || "正在检查"}。请核对端口，或在项目目录运行 macOS ./start.sh、Windows .\\start.ps1。检查连接不会启动进程。`}
            </Text>
          </View>
          <Btn kind="outline" size="xs" onPress={() => reconnectDaemon()}>
            <Icon name="refresh" size={12} color="muted-foreground" />
            <Text class="text-xs text-foreground">检查连接</Text>
          </Btn>
        </View>
      </If>
      <If when={backendMode() === "live" && daemonWarnings().length > 0}>
        <View class="border-b border-warn/30 bg-warn/10 px-4 py-2">
          <Text class="text-xs text-foreground">{`警告：${daemonWarnings().join("；")}`}</Text>
        </View>
      </If>
      <If when={page() === "dashboard" && platform.os === "android" && backendMode() === "offline"}>
        <View class="flex-1 justify-center gap-5 px-5 py-4">
          <View class="gap-2">
            <Text class="text-xs font-semibold text-muted-foreground">LUMI  /  未连接</Text>
            <Text class="text-2xl font-semibold text-foreground">先选节点，再连接</Text>
            <Text class="text-sm text-muted-foreground">导入时无需开启 VPN。完成选择后，Android 才会请求连接权限。</Text>
          </View>
          <View class="gap-4 rounded-2xl border border-border bg-card p-4">
            <Text class="text-base font-semibold text-foreground">01　导入订阅或配置</Text>
            <Text class="text-sm text-muted-foreground">02　选择一个代理节点</Text>
            <Text class="text-sm text-muted-foreground">03　确认并连接 VPN</Text>
            <Btn kind="primary" size="md" onPress={openAndroidSetup}><Text class="text-sm font-semibold text-primary-foreground">导入订阅</Text></Btn>
          </View>
          <Btn kind="outline" size="md" onPress={toggleConnection}><Text class="text-sm text-foreground">用已保存的配置连接</Text></Btn>
        </View>
      </If>
      <If when={page() === "dashboard" && (platform.os !== "android" || backendMode() !== "offline")}>
        <Dashboard />
      </If>
      <If when={page() === "proxies"}>
        <Proxies />
      </If>
      <If when={page() === "profiles"}>
        <Profiles />
      </If>
      <If when={page() === "tailscale"}>
        <Tailscale />
      </If>
      <If when={page() === "rules"}>
        <Rules />
      </If>
      <If when={page() === "connections"}>
        <Connections />
      </If>
      <If when={page() === "logs"}>
        <Logs />
      </If>
      <If when={page() === "connectivity"}>
        <Connectivity />
      </If>
      <If when={page() === "settings"}>
        <Settings />
      </If>
    </View>
  );
}

function App() {
  const fileDragging = signal(false);

  return (
    <View
      class="relative flex-1 bg-background text-foreground"
      classList={{ "flex-col": isCompact(), "flex-row": !isCompact() }}
      onFileDragEnter={() => fileDragging.set(true)}
      onFileDragLeave={() => fileDragging.set(false)}
      onFileDrop={(e) => {
        fileDragging.set(false);
        importDroppedFiles(e);
      }}
    >
      <If when={!isCompact()}>
        <Sidebar />
      </If>
      <View class="min-w-0 min-h-0 flex-1 flex-col">
        <If when={isCompact()} else={<DesktopTopBar />}>
          <MobileTopBar />
        </If>
        <PageContent />
        <If when={isCompact()}>
          <MobileTabBar />
        </If>
      </View>
      <MobileMoreSheet />
      <If when={fileDragging()}>
        <View class="pointer-events-none absolute inset-0 z-50 items-center justify-center bg-background/85 p-6">
          <View class="items-center gap-2.5 rounded-2xl border-2 border-dashed border-primary bg-card px-10 py-8 shadow-xl">
            <View class="size-12 items-center justify-center rounded-2xl bg-primary/12">
              <Icon name="download" size={24} color="primary" />
            </View>
            <Text class="text-base font-semibold text-foreground">松开以导入配置文件</Text>
            <Text class="text-xs text-muted-foreground">
              支持 Clash (.yaml / .yml)、sing-box (.json / .bpf) 与节点分享文本
            </Text>
          </View>
        </View>
      </If>
      <ToastLayer />
    </View>
  );
}

function MainWindow() {
  const open = signal(true);
  let silentApplied = false;

  const showMainWindow = () => {
    if (!open()) open.set(true);
    const win = Window.get("main");
    win?.show();
    win?.focus();
  };

  const toggleMainWindow = () => {
    const win = Window.get("main");
    if (open() && win) {
      open.set(false);
    } else {
      showMainWindow();
    }
  };

  if (isAvailable) {
    cleanup(Application.on("reopen", showMainWindow));

    // Apply silent start once after initial settings hydrate from daemon.
    effect(() => {
      if (!silentApplied && backendMode() === "live") {
        silentApplied = true;
        if (silentStart()) {
          open.set(false);
        }
      }
    });

    // Native system tray / macOS menu bar icon & dynamic menu.
    effect(() => {
      const m = mode();
      const sys = systemProxy();
      const tun = tunMode();
      const running = coreState() === "running";
      Tray.set({
        icon: mark,
        tooltip: `Lumi · ${running ? "运行中" : "已停止"} (${MODE_LABEL[m]})`,
        onClick: toggleMainWindow,
        menu: [
          { label: open() ? "隐藏主窗口" : "显示 Lumi", onSelect: toggleMainWindow },
          { type: "separator" },
          { label: "规则模式", checked: m === "rule", onSelect: () => setMode("rule") },
          { label: "全局模式", checked: m === "global", onSelect: () => setMode("global") },
          { label: "直连模式", checked: m === "direct", onSelect: () => setMode("direct") },
          { type: "separator" },
          {
            label: "系统代理",
            checked: sys,
            onSelect: () => updateSettingsPatch({ systemProxy: !sys }, !sys ? "已开启系统代理" : "已关闭系统代理"),
          },
          {
            label: "TUN 虚拟网卡",
            checked: tun,
            onSelect: () => updateSettingsPatch({ tunMode: !tun }, !tun ? "已开启 TUN 模式" : "已关闭 TUN 模式"),
          },
          { type: "separator" },
          { label: "退出 Lumi", onSelect: () => Application.quit() },
        ],
      });
    });
    cleanup(() => Tray.set(null));

    // Global shortcuts bound from persisted settings.
    effect(() => {
      const sc = shortcuts();
      GlobalShortcut.unregisterAll();
      if (sc.toggleWindow.trim()) {
        void GlobalShortcut.register(sc.toggleWindow.trim(), toggleMainWindow);
      }
      if (sc.toggleSystemProxy.trim()) {
        void GlobalShortcut.register(sc.toggleSystemProxy.trim(), () => {
          const next = !systemProxy();
          updateSettingsPatch({ systemProxy: next }, next ? "已开启系统代理" : "已关闭系统代理");
        });
      }
      if (sc.toggleTun.trim()) {
        void GlobalShortcut.register(sc.toggleTun.trim(), () => {
          const next = !tunMode();
          updateSettingsPatch({ tunMode: next }, next ? "已开启 TUN 模式" : "已关闭 TUN 模式");
        });
      }
    });
    cleanup(() => GlobalShortcut.unregisterAll());
  }

  return (
    <Window
      id="main"
      title="Lumi"
      defaultSize={{ width: 1240, height: 800 }}
      minSize={{ width: 380, height: 560 }}
      titleBar={{ style: "hidden", height: 52 }}
      open={open()}
      restoreBounds
      onOpenChange={({ open: next }) => open.set(next)}
    >
      <App />
    </Window>
  );
}

mount(() => <MainWindow />);
