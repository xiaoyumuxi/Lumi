import { appInfo, Clipboard, openUrl, platform, Scroll, Text, View, signal } from "nsh";
import { arch } from "os";
import { checkAppUpdate, type AppUpdate } from "../appUpdate";
import type { JSX } from "nsh";
import { Input, Select, Switch } from "nsh/base";
import { Icon, type IconName } from "../icons";
import { Badge, Btn, SectionHeader, SWITCH_THUMB, SWITCH_TRACK, isCompact } from "../ui";
import { api, daemonUrl, type ApiCoreReleaseInfo } from "../api";
import {
  allowLan,
  apiPort,
  backendMode,
  coreState,
  daemonVersion,
  delayTestTimeout,
  delayTestUrl,
  engine,
  fakeIp,
  fmtBytes,
  installTunServiceAction,
  ipv6,
  lastCoreError,
  launchAtLogin,
  logLevel,
  mixedPort,
  notify,
  reconnectDaemon,
  restartCore,
  restartCount,
  strictRoute,
  systemProxy,
  tunMode,
  tunMtu,
  tunService,
  tunServiceBusy,
  tunStack,
  uninstallTunServiceAction,
  updateSettingsPatch,
  workerPid,
  type LogLevel,
  type TunStack,
} from "../store";

const ENGINE_ITEMS = [
  { value: "sing-box", title: "sing-box（推荐 · 原生 Tailscale）" },
  { value: "mihomo", title: "mihomo（Clash Meta）" },
];

const STACK_ITEMS: { value: TunStack; title: string }[] = [
  { value: "mixed", title: "Mixed（系统 + gVisor 混合）" },
  { value: "system", title: "System（系统协议栈）" },
  { value: "gvisor", title: "gVisor（用户态协议栈）" },
];

const LOG_LEVEL_ITEMS: { value: LogLevel; title: string }[] = [
  { value: "debug", title: "Debug" },
  { value: "info", title: "Info" },
  { value: "warn", title: "Warn" },
  { value: "error", title: "Error" },
];

const TIMEOUT_ITEMS = [
  { value: "3000", title: "3000 ms" },
  { value: "5000", title: "5000 ms" },
  { value: "8000", title: "8000 ms" },
];

const DELAY_PRESETS = [
  { label: "gstatic", url: "https://www.gstatic.com/generate_204" },
  { label: "cloudflare", url: "https://cp.cloudflare.com/generate_204" },
  { label: "apple", url: "http://captive.apple.com/hotspot-detect.html" },
];

function SettingCard(props: { icon: IconName; iconColor?: string; title: string; subtitle?: string; children?: JSX.Element }) {
  return (
    <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
      <View class="px-4 py-3">
        <SectionHeader icon={props.icon} iconColor={props.iconColor ?? "primary"} title={props.title} subtitle={props.subtitle} />
      </View>
      {props.children}
    </View>
  );
}

function SettingRow(props: { title: string; desc?: string; children?: JSX.Element }) {
  return (
    <View class="flex-row items-center justify-between gap-3 border-t border-border px-4 py-3">
      <View class="min-w-0 flex-1 gap-0.5">
        <Text class="text-xs font-medium text-foreground">{props.title}</Text>
        {props.desc ? <Text class="text-[11px] text-muted-foreground">{props.desc}</Text> : null}
      </View>
      {props.children}
    </View>
  );
}

function LumiUpdate() {
  const version = appInfo().version;
  const update = signal<AppUpdate | null>(null);
  const status = signal<"idle" | "checking" | "failed" | "current" | "available" | "opening" | "opened" | "blocked">("idle");
  const applyState = signal<"idle" | "working" | "failed" | "restarting">("idle");
  const applyError = signal("");
  const busy = () => status() === "checking" || status() === "opening" || applyState() === "working" || applyState() === "restarting";
  const applyLabel = () => applyState() === "working" ? "正在下载并更新…" : applyState() === "restarting" ? "正在重启…" : applyState() === "failed" ? "重试更新" : "立即更新";
  const checkLabel = () => status() === "checking" ? "正在检查…" : status() === "failed" ? "重试检查" : "检查 Lumi 更新";
  const openLabel = () => status() === "opening" ? "正在打开…" : status() === "blocked" ? "重试打开"
    : update()?.autoUpdate ? "下载安装包" : update()?.installer ? "下载更新" : "查看发布页";

  async function applyAutoUpdate() {
    const target = update();
    if (!target?.autoUpdate || busy()) return;
    status.set("available");
    applyState.set("working");
    applyError.set("");
    try {
      const result = await api.applyAppUpdate(target.autoUpdate.fromVersion, target.version);
      if (result?.version !== target.version || !result.restarting) {
        throw new Error("无法确认更新结果");
      }
      applyState.set("restarting");
    } catch (err) {
      applyError.set(err instanceof Error && err.message ? err.message : "自动更新失败，请稍后重试或下载安装包。");
      applyState.set("failed");
    }
  }

  async function check() {
    if (busy()) return;
    applyState.set("idle");
    applyError.set("");
    status.set("checking");
    update.set(null);
    try {
      const result = await checkAppUpdate(version, platform.os, arch());
      update.set(result);
      status.set(result ? "available" : "current");
    } catch {
      status.set("failed");
    }
  }

  async function openUpdate() {
    const target = update();
    if (!target || busy()) return;
    status.set("opening");
    try {
      const { opened } = await openUrl(target.url);
      status.set(opened ? "opened" : "blocked");
    } catch {
      status.set("blocked");
    }
  }

  return (
    <View class="gap-2 border-t border-border px-4 py-3">
      <View class="flex-row items-center justify-between gap-2">
        <View class="flex-row items-center gap-2">
          <Text class="text-xs font-medium text-foreground">当前版本</Text>
          <Badge text={version ? `v${version}` : "未知"} tone="blue" />
        </View>
        <Btn kind="outline" size="xs" accessibilityLabel={checkLabel()} disabled={busy()} onPress={check}>
          <Icon name="refresh" size={12} color="muted-foreground" />
          <Text class="text-xs text-foreground">{checkLabel()}</Text>
        </Btn>
      </View>
      <If when={status() === "failed"}>
        <Text class="text-[11px] text-bad">检查失败，无法获取或确认 GitHub 正式版，请稍后重试。</Text>
      </If>
      <If when={status() === "current"}>
        <Text class="text-[11px] text-muted-foreground">当前已是最新版本</Text>
      </If>
      <If when={update()}>
        {(target) => (
          <View class="gap-2">
            <Text class="text-xs font-medium text-foreground">{`发现新版本 v${target().version}`}</Text>
            <If when={target().autoUpdate}>
              {(auto) => (
                <View class="gap-1">
                  <Text class="text-xs text-foreground">
                    {auto().deltaBytes
                      ? `增量 ${fmtBytes(auto().deltaBytes!)} · 全量 ${fmtBytes(auto().fullBytes)}`
                      : `更新包 ${fmtBytes(auto().fullBytes)}`}
                  </Text>
                  <If when={applyState() === "failed"}>
                    <Text class="text-[11px] text-bad">{applyError() || "自动更新失败，请稍后重试或下载安装包。"}</Text>
                  </If>
                  <If when={applyState() === "restarting"}>
                    <Text class="text-xs text-foreground">更新已就绪，正在重启 Lumi…</Text>
                  </If>
                </View>
              )}
            </If>
            <View class="flex-row items-center gap-2">
              <If when={target().autoUpdate && applyState() !== "restarting"}>
                <Btn size="xs" accessibilityLabel={applyLabel()} disabled={busy()} onPress={applyAutoUpdate}>
                  <Text class="text-xs text-primary-foreground">{applyLabel()}</Text>
                </Btn>
              </If>
              <Btn kind={target().autoUpdate ? "outline" : "primary"} size="xs" accessibilityLabel={openLabel()} disabled={busy()} onPress={openUpdate}>
                <Text class={target().autoUpdate ? "text-xs text-foreground" : "text-xs text-primary-foreground"}>{openLabel()}</Text>
              </Btn>
            </View>
            <Text class="text-[11px] text-muted-foreground">
              {target().autoUpdate ? "点击立即更新会自动下载、校验并替换应用后重启，无需手动解压或保留旧安装包。"
                : target().installer ? `使用系统浏览器下载 ${target().installer}，下载后需手动安装。`
                : "未找到适配此设备的正式安装包。请在 GitHub 发布页核对版本，下载后需手动安装。"}
            </Text>
            <If when={status() === "opened"}>
              <Text class="text-[11px] text-muted-foreground">已打开系统浏览器</Text>
            </If>
            <If when={status() === "blocked"}>
              <Text class="text-[11px] text-bad">无法打开系统浏览器，请检查默认浏览器设置后重试。</Text>
            </If>
          </View>
        )}
      </If>
    </View>
  );
}

export function Settings() {
  const address = signal(daemonUrl());
  const checkAddress = () => {
    const next = address().trim().replace(/\/+$/, "");
    if (!/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/i.test(next)) {
      notify("请输入本机地址，例如 http://127.0.0.1:9091", "err");
      return;
    }
    reconnectDaemon(next);
  };
  const compact = () => isCompact();
  const releaseChannel = signal<"release" | "beta">("release");
  const checkingUpdate = signal(false);
  const releaseInfo = signal<ApiCoreReleaseInfo | null>(null);

  const checkCoreUpdate = (ch?: "release" | "beta") => {
    const channel = ch ?? releaseChannel();
    if (backendMode() !== "live") {
      notify("请先连接核心守护进程", "err");
      return;
    }
    checkingUpdate.set(true);
    void api
      .checkCoreReleases(channel)
      .then((info) => {
        releaseInfo.set(info);
        const chName = channel === "beta" ? "Beta" : "Release";
        if (info.hasUpdate) {
          notify(`发现上游 ${chName} 新版本：v${info.targetVersion}`, "info");
        } else {
          notify(`当前已是最新 ${chName} 版本 (v${info.current})`);
        }
      })
      .catch((err: any) => notify(err?.message ?? "检查更新失败", "err"))
      .finally(() => checkingUpdate.set(false));
  };

  return (
    <Scroll class="flex-1" contentClass={compact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-4 px-5 py-4 pb-8"}>
      <View class="grid gap-4" classList={{ "grid-cols-1": compact(), "grid-cols-2": !compact() }}>
        <View class="gap-4">
          <SettingCard icon="sliders" iconColor="primary" title="常规" subtitle="启动与系统驻留">
            <SettingRow title="登录时自动启动" desc="开机自动驻留菜单栏与守护进程">
              <Switch
                checked={launchAtLogin()}
                onChange={({ checked }) => launchAtLogin.set(checked)}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
          </SettingCard>

          <SettingCard icon="cpu" iconColor="primary" title="内核与守护进程" subtitle="独立子进程隔离运行">
            <View class="gap-2 border-t border-border px-4 py-3">
              <View class="flex-row items-center justify-between">
                <Text class="text-xs font-medium text-foreground">核心守护地址</Text>
                <Badge
                  text={backendMode() === "live" ? `实时连接${workerPid() ? ` · PID ${workerPid()}` : ""}` : "未连接核心"}
                  tone={backendMode() === "live" ? "green" : "red"}
                />
              </View>
              <View class="flex-row items-center gap-2">
                <View class="h-8 flex-1 flex-row items-center rounded-lg border border-input bg-surface px-2.5">
                  <Input
                    class="h-8 flex-1 font-mono text-xs text-foreground"
                    value={address()}
                    onChange={({ value }) => address.set(value)}
                    onSubmit={checkAddress}
                  />
                </View>
                <Btn kind="outline" size="xs" onPress={checkAddress}>
                  <Text class="text-xs text-foreground">检查连接</Text>
                </Btn>
              </View>
              <If when={!!lastCoreError()}>
                <Text class="text-[11px] text-bad">{lastCoreError()}</Text>
              </If>
            </View>
            <SettingRow title="代理内核" desc="sing-box 原生支持 Tailscale endpoint">
              <Select
                items={ENGINE_ITEMS}
                value={engine()}
                onChange={({ value }) => {
                  const v = value === "mihomo" ? "mihomo" : "sing-box";
                  updateSettingsPatch({ engine: v }, `已切换为 ${v}`);
                }}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View class="h-8 w-[154px] flex-row items-center justify-between gap-2 rounded-lg border border-border bg-surface px-2.5">
                    <Text class="truncate text-xs font-medium text-foreground">{engine()}</Text>
                    <Icon name="chevronDown" size={12} color="muted-foreground" />
                  </View>
                }
              />
            </SettingRow>
            <SettingRow
              title="内核状态"
              desc={`${daemonVersion()}${restartCount() > 0 ? ` · 崩溃自动拉起 ${restartCount()} 次` : ""}`}
            >
              <View class="flex-row items-center gap-2">
                <Badge
                  text={coreState() === "running" ? "运行中" : coreState() === "restarting" ? "重启中" : coreState() === "error" ? "异常" : "已停止"}
                  tone={coreState() === "running" ? "green" : coreState() === "restarting" ? "amber" : coreState() === "error" ? "red" : "slate"}
                />
                <Btn kind="outline" size="xs" onPress={restartCore}>
                  <Icon name="refresh" size={12} color="muted-foreground" />
                  <Text class="text-xs text-foreground">重启内核</Text>
                </Btn>
              </View>
            </SettingRow>
            <View class="gap-2 border-t border-border px-4 py-3">
              <View class="flex-row flex-wrap items-center justify-between gap-2">
                <View class="min-w-0 flex-1 gap-0.5">
                  <Text class="text-xs font-medium text-foreground">内核版本更新</Text>
                  <Text class="text-[11px] text-muted-foreground">区分上游 Release 稳定版与 Beta 测试版通道</Text>
                </View>
                <View class="flex-row items-center gap-1.5">
                  <View class="h-7 flex-row items-center gap-0.5 rounded-lg border border-border bg-muted p-0.5">
                    {(
                      [
                        ["release", "Release"],
                        ["beta", "Beta"],
                      ] as const
                    ).map(([ch, label]) => {
                      const active = () => releaseChannel() === ch;
                      return (
                        <View
                          role="button"
                          onPress={() => {
                            releaseChannel.set(ch);
                            if (releaseInfo()) checkCoreUpdate(ch);
                          }}
                          class="h-5 items-center justify-center rounded-md px-2"
                          classList={{ "bg-card shadow-xs": active() }}
                        >
                          <Text
                            class="text-[11px] font-medium"
                            classList={{ "text-foreground": active(), "text-muted-foreground": !active() }}
                          >
                            {label}
                          </Text>
                        </View>
                      );
                    })}
                  </View>
                  <Btn kind="outline" size="xs" disabled={checkingUpdate()} onPress={() => checkCoreUpdate()}>
                    <Icon name="download" size={12} color="muted-foreground" />
                    <Text class="text-xs text-foreground">{checkingUpdate() ? "检查中…" : "检查更新"}</Text>
                  </Btn>
                </View>
              </View>
              <If when={releaseInfo()}>
                {(infoAccessor) => {
                  const info = () => infoAccessor();
                  return (
                    <View class="flex-row flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-surface px-2.5 py-2">
                      <View class="min-w-0 flex-1 gap-0.5">
                        <View class="flex-row items-center gap-1.5">
                          <Badge
                            text={info().channel === "beta" ? "Beta" : "Release"}
                            tone={info().channel === "beta" ? "amber" : "blue"}
                          />
                          <Text class="font-mono text-xs font-medium text-foreground">
                            v{info().targetVersion || info().current}
                          </Text>
                          <Badge
                            text={info().hasUpdate ? "可更新" : "已是最新"}
                            tone={info().hasUpdate ? "green" : "slate"}
                          />
                        </View>
                        <Text class="text-[11px] text-muted-foreground">
                          稳定版 v{info().latestRelease || "—"} · 测试版 v{info().latestBeta || "—"}
                        </Text>
                      </View>
                      <If when={!!info().htmlUrl}>
                        <Btn
                          kind="ghost"
                          size="xs"
                          onPress={() => {
                            Clipboard.writeText(info().htmlUrl);
                            notify("已复制上游 Release 页面链接");
                          }}
                        >
                          <Icon name="copy" size={12} color="muted-foreground" />
                          <Text class="text-xs text-muted-foreground">复制链接</Text>
                        </Btn>
                      </If>
                    </View>
                  );
                }}
              </If>
            </View>
            <SettingRow title="外部控制 API" desc="Clash REST API 地址（点击复制）">
              <View
                role="button"
                onPress={() => {
                  Clipboard.writeText(`http://127.0.0.1:${apiPort()}`);
                  notify(`已复制 http://127.0.0.1:${apiPort()}`);
                }}
                class="flex-row items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1 hover:bg-secondary"
              >
                <Text class="font-mono text-xs text-foreground">127.0.0.1:{apiPort()}</Text>
                <Icon name="copy" size={11} color="muted-foreground" />
              </View>
            </SettingRow>
            <SettingRow title="日志级别">
              <Select
                items={LOG_LEVEL_ITEMS}
                value={logLevel()}
                onChange={({ value }) => {
                  if (value === "debug" || value === "info" || value === "warn" || value === "error") {
                    updateSettingsPatch({ logLevel: value }, `日志级别已设为 ${value}`);
                  }
                }}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View class="h-8 w-28 flex-row items-center justify-between rounded-lg border border-border bg-surface px-2.5">
                    <Text class="text-xs text-foreground">{logLevel()}</Text>
                    <Icon name="chevronDown" size={12} color="muted-foreground" />
                  </View>
                }
              />
            </SettingRow>
          </SettingCard>

          <SettingCard icon="shield" iconColor="muted-foreground" title="关于 Lumi" subtitle="穿过雨幕，遇见晨光。">
            <LumiUpdate />
            <SettingRow title="运行架构">
              <Text class="text-xs text-muted-foreground">独立核心进程 + NSH Native UI</Text>
            </SettingRow>
          </SettingCard>
        </View>

        <View class="gap-4">
          <SettingCard icon="globe" iconColor="good" title="代理与 TUN 网络" subtitle="虚拟网卡、系统代理与 DNS">
            <SettingRow
              title="TUN 虚拟网卡"
              desc={
                tunService()?.supported
                  ? tunService()?.running && tunService()?.upToDate
                    ? "接管设备全部 TCP/UDP 流量（后台服务已安装，启停免密）"
                    : "首次开启时安装 TUN 后台服务（仅需一次管理员授权）"
                  : "接管设备全部 TCP/UDP 流量（需管理员权限）"
              }
            >
              <Switch
                checked={tunMode()}
                onChange={({ checked }) => updateSettingsPatch({ tunMode: checked }, checked ? "已开启 TUN 模式" : "已关闭 TUN 模式")}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
            <If when={!!tunService()?.supported}>
              <SettingRow
                title="TUN 后台服务"
                desc={
                  tunService()?.running && tunService()?.upToDate
                    ? "已安装并运行中，切换配置、重启或开关 TUN 均无需重复输入密码"
                    : tunService()?.installed
                      ? "检测到新版本核心，更新一次后即可恢复免密启停"
                      : "安装一次后，后续所有 TUN 启停与配置切换不再弹窗输密码"
                }
              >
                <View class="flex-row items-center gap-2">
                  <If
                    when={!!(tunService()?.running && tunService()?.upToDate)}
                    else={
                      <Btn
                        size="xs"
                        disabled={tunServiceBusy()}
                        onPress={() => installTunServiceAction(false)}
                      >
                        <Text class="text-xs font-medium text-primary-foreground">
                          {tunServiceBusy() ? "授权中…" : tunService()?.installed ? "更新 TUN 服务" : "安装 TUN 服务"}
                        </Text>
                      </Btn>
                    }
                  >
                    <Badge text="已安装 · 免密" tone="green" />
                    <Btn
                      kind="outline"
                      size="xs"
                      disabled={tunServiceBusy()}
                      onPress={uninstallTunServiceAction}
                    >
                      <Text class="text-xs text-foreground">{tunServiceBusy() ? "处理中…" : "卸载"}</Text>
                    </Btn>
                  </If>
                </View>
              </SettingRow>
            </If>
            <SettingRow title="TUN 协议栈">
              <Select
                items={STACK_ITEMS}
                value={tunStack()}
                onChange={({ value }) => {
                  if (value === "mixed" || value === "system" || value === "gvisor") {
                    updateSettingsPatch({ tunStack: value });
                  }
                }}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View class="h-8 w-36 flex-row items-center justify-between rounded-lg border border-border bg-surface px-2.5">
                    <Text class="text-xs text-foreground">{tunStack()}</Text>
                    <Icon name="chevronDown" size={12} color="muted-foreground" />
                  </View>
                }
              />
            </SettingRow>
            <SettingRow title="严格路由 (strict_route)" desc="防止 DNS 泄漏与非 TUN 默认路由绕过">
              <Switch
                checked={strictRoute()}
                onChange={({ checked }) => updateSettingsPatch({ strictRoute: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
            <SettingRow title="系统代理" desc="自动配置系统 HTTP / SOCKS5 代理">
              <Switch
                checked={systemProxy()}
                onChange={({ checked }) => updateSettingsPatch({ systemProxy: checked }, checked ? "已开启系统代理" : "已关闭系统代理")}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
            <SettingRow title="混合代理端口" desc="HTTP 与 SOCKS5 共用入站端口">
              <View class="h-8 w-24 flex-row items-center rounded-lg border border-input bg-surface px-2.5">
                <Input
                  class="h-8 flex-1 text-right font-mono text-xs text-foreground"
                  value={mixedPort()}
                  onChange={({ value }) => mixedPort.set(value)}
                  onSubmit={({ text }) => {
                    const p = Number(text);
                    if (p > 0 && p < 65536) updateSettingsPatch({ mixedPort: p }, `混合端口已设为 ${p}`);
                  }}
                />
              </View>
            </SettingRow>
            <SettingRow title="TUN MTU">
              <View class="h-8 w-24 flex-row items-center rounded-lg border border-input bg-surface px-2.5">
                <Input
                  class="h-8 flex-1 text-right font-mono text-xs text-foreground"
                  value={tunMtu()}
                  onChange={({ value }) => tunMtu.set(value)}
                  onSubmit={({ text }) => {
                    const m = Number(text);
                    if (m >= 1280 && m <= 65535) updateSettingsPatch({ tunMtu: m }, `TUN MTU 已设为 ${m}`);
                  }}
                />
              </View>
            </SettingRow>
            <SettingRow title="允许局域网连接" desc="允许同一局域网设备通过本机代理">
              <Switch
                checked={allowLan()}
                onChange={({ checked }) => updateSettingsPatch({ allowLan: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
            <SettingRow title="IPv6 路由">
              <Switch
                checked={ipv6()}
                onChange={({ checked }) => updateSettingsPatch({ ipv6: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
            <SettingRow title="FakeIP DNS" desc="加速域名解析并支持规则精准分流">
              <Switch
                checked={fakeIp()}
                onChange={({ checked }) => updateSettingsPatch({ fakeIp: checked })}
                trackClass={SWITCH_TRACK}
                thumbClass={SWITCH_THUMB}
              />
            </SettingRow>
          </SettingCard>

          <SettingCard icon="gauge" iconColor="chart-5" title="延迟测速偏好" subtitle="URLTest 与节点测速设置">
            <View class="gap-2 border-t border-border px-4 py-3">
              <Text class="text-xs font-medium text-foreground">测速目标 URL</Text>
              <View class="h-8 flex-row items-center rounded-lg border border-input bg-surface px-2.5">
                <Input
                  class="h-8 flex-1 font-mono text-xs text-foreground"
                  value={delayTestUrl()}
                  onChange={({ value }) => delayTestUrl.set(value)}
                  onSubmit={({ text }) => updateSettingsPatch({ delayTestUrl: text }, "已更新测速 URL")}
                />
              </View>
              <View class="flex-row flex-wrap gap-1.5">
                {DELAY_PRESETS.map((p) => (
                  <View
                    role="button"
                    onPress={() => updateSettingsPatch({ delayTestUrl: p.url }, `已设为 ${p.label} 测速地址`)}
                    class="rounded-md border border-border bg-surface px-2 py-1 hover:border-primary/40"
                  >
                    <Text class="text-[11px] text-muted-foreground">{p.label}</Text>
                  </View>
                ))}
              </View>
            </View>
            <SettingRow title="测速超时时间">
              <Select
                items={TIMEOUT_ITEMS}
                value={delayTestTimeout()}
                onChange={({ value }) => {
                  const n = Number(value);
                  if (n > 0) updateSettingsPatch({ delayTestTimeout: n });
                }}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View class="h-8 w-28 flex-row items-center justify-between rounded-lg border border-border bg-surface px-2.5">
                    <Text class="text-xs tabular-nums text-foreground">{delayTestTimeout()} ms</Text>
                    <Icon name="chevronDown" size={12} color="muted-foreground" />
                  </View>
                }
              />
            </SettingRow>
          </SettingCard>
        </View>
      </View>
    </Scroll>
  );
}
