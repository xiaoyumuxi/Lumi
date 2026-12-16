import { Scroll, Text, View, signal, windowSize } from "nsh";
import { Input } from "nsh/base";
import { Icon, type IconName } from "../icons";
import { Badge, Btn, DelayPill, ProtoTag, isCompact } from "../ui";
import {
  collapsed,
  connected,
  isAndroid,
  delays,
  groups,
  nodes,
  notify,
  resolveGroupDelay,
  selected,
  selectNode,
  testAllGroups,
  testNodes,
  type ProxyGroup,
} from "../store";

type SortBy = "default" | "delay" | "name";
type ViewMode = "grid" | "list";

const GROUP_ICON: Record<string, IconName> = {
  rocket: "zap",
  auto: "refresh",
  ts: "tailscale",
  ai: "box",
  stream: "play",
  fish: "route",
};

const GROUP_TYPE_LABEL: Record<ProxyGroup["type"], string> = {
  Selector: "手动选择",
  URLTest: "自动测速",
  Fallback: "故障转移",
};

function groupTypeTone(type: ProxyGroup["type"]): "blue" | "green" | "amber" {
  return type === "Selector" ? "blue" : type === "URLTest" ? "green" : "amber";
}

function pickNode(group: ProxyGroup, nodeName: string) {
  if (group.type === "Selector") {
    void selectNode(group.name, nodeName);
  } else {
    testNodes([nodeName]);
    notify(`正在测试 ${nodeName}`, "info");
  }
}

export function Proxies() {
  const q = signal("");
  const sortBy = signal<SortBy>("default");
  const hideTimeout = signal(false);
  const viewMode = signal<ViewMode>("grid");

  const visibleNodes = (group: ProxyGroup): string[] => {
    const query = q().trim().toLowerCase();
    const d = delays();
    const hide = hideTimeout();
    let list = group.nodes.filter((name) => {
      if (hide && d[name] === 0) return false;
      if (!query) return true;
      const n = nodes()[name];
      return (
        name.toLowerCase().includes(query) ||
        (n?.proto.toLowerCase().includes(query) ?? false) ||
        (n?.region.toLowerCase().includes(query) ?? false)
      );
    });
    const mode = sortBy();
    if (mode === "delay") {
      list = list.slice().sort((a, b) => {
        const da = d[a];
        const db = d[b];
        const va = da === undefined ? 99999 : da === 0 ? 99998 : da;
        const vb = db === undefined ? 99999 : db === 0 ? 99998 : db;
        return va - vb;
      });
    } else if (mode === "name") {
      list = list.slice().sort((a, b) => a.localeCompare(b, "zh-CN"));
    }
    return list;
  };

  const compact = () => isCompact();
  const width = () => windowSize().width;

  return (
    <Scroll class="flex-1" contentClass={compact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-3.5 px-5 py-4 pb-8"}>
      <If when={!isAndroid || connected()}>
      <View class="flex-row flex-wrap items-center gap-2">
        <View
          class="h-8 flex-row items-center gap-2 rounded-lg border border-input bg-card px-2.5"
          classList={{ "w-full": compact(), "w-56": !compact() }}
        >
          <Icon name="search" size={14} color="muted-foreground" />
          <Input
            class="h-8 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
            value={q()}
            onChange={({ value }) => q.set(value)}
            placeholder="搜索节点名称、协议或地区"
            accessibilityLabel="搜索节点"
          />
        </View>

        <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-card p-0.5">
          {(["default", "delay", "name"] as const).map((k) => {
            const label = k === "default" ? "默认" : k === "delay" ? "延迟" : "名称";
            const active = () => sortBy() === k;
            return (
              <View
                role="button"
                onPress={() => sortBy.set(k)}
                class="h-6 items-center justify-center rounded-md px-2.5"
                classList={{ "bg-primary": active(), "hover:bg-surface": !active() }}
              >
                <Text
                  class="text-xs font-medium"
                  classList={{ "text-primary-foreground": active(), "text-muted-foreground": !active() }}
                >
                  {label}
                </Text>
              </View>
            );
          })}
        </View>

        <View
          role="button"
          onPress={() => hideTimeout.update((v) => !v)}
          class="h-8 flex-row items-center gap-1.5 rounded-lg border px-2.5"
          classList={{
            "border-primary/40 bg-accent": hideTimeout(),
            "border-border bg-card hover:bg-surface": !hideTimeout(),
          }}
        >
          <Icon name="filter" size={13} color={hideTimeout() ? "primary" : "muted-foreground"} />
          <Text
            class="text-xs font-medium"
            classList={{ "text-accent-foreground": hideTimeout(), "text-foreground": !hideTimeout() }}
          >
            隐藏超时
          </Text>
        </View>

        <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-card p-0.5">
          <View
            role="button"
            accessibilityLabel="网格视图"
            onPress={() => viewMode.set("grid")}
            class="size-6 items-center justify-center rounded-md"
            classList={{ "bg-secondary": viewMode() === "grid" }}
          >
            <Icon name="grid" size={13} color={viewMode() === "grid" ? "foreground" : "muted-foreground"} />
          </View>
          <View
            role="button"
            accessibilityLabel="列表视图"
            onPress={() => viewMode.set("list")}
            class="size-6 items-center justify-center rounded-md"
            classList={{ "bg-secondary": viewMode() === "list" }}
          >
            <Icon name="list" size={13} color={viewMode() === "list" ? "foreground" : "muted-foreground"} />
          </View>
        </View>

        <View class="flex-1" />

        <Btn kind="primary" size="sm" onPress={testAllGroups}>
          <Icon name="gauge" size={14} color="primary-foreground" />
          <Text class="text-xs font-medium text-primary-foreground">全部测速</Text>
        </Btn>
      </View>

      </If>
      <If when={groups().length === 0}>
        <View class="items-center justify-center gap-2 rounded-xl border border-dashed border-border bg-card py-12">
          <Icon name="layers" size={24} color="muted-foreground" />
          <Text class="text-sm font-medium text-foreground">暂无策略组与节点</Text>
          <Text class="text-xs text-muted-foreground">{isAndroid ? (connected() ? "请在「订阅」页面检查当前配置" : "VPN 未连接，请先在「仪表」开启 VPN") : "请确保 nexa-core 已启动，并在「订阅」页面导入 Clash / sing-box 配置"}</Text>
        </View>
      </If>

      <Each of={groups()} key={(g) => g.name}>
        {(item) => {
          const g = () => item();
          const isCollapsed = () => !!collapsed()[g().name];
          const groupSel = () => selected()[g().name] ?? "";
          const groupDelay = () => resolveGroupDelay(g().name);
          const nodesList = () => visibleNodes(g());
          const testable = () => g().nodes.filter((n) => nodes()[n]?.proto !== "Group");
          const okCount = () => g().nodes.filter((n) => (delays()[n] ?? 1) > 0).length;

          return (
            <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
              <View class="flex-row items-center justify-between gap-2 px-4 py-3">
                <View
                  role="button"
                  onPress={() => collapsed.update((c) => ({ ...c, [g().name]: !c[g().name] }))}
                  class="min-w-0 flex-1 flex-row items-center gap-2.5"
                >
                  <Icon
                    name={isCollapsed() ? "chevronRight" : "chevronDown"}
                    size={15}
                    color="muted-foreground"
                  />
                  <Icon name={GROUP_ICON[g().icon] ?? "layers"} size={15} color="primary" />
                  <Text class="text-sm font-semibold text-foreground">{g().name}</Text>
                  <Badge text={GROUP_TYPE_LABEL[g().type]} tone={groupTypeTone(g().type)} />
                  <If when={!compact()}>
                    <Text class="truncate text-xs text-muted-foreground">
                      当前：{groupSel()} · {okCount()}/{g().nodes.length} 可用
                    </Text>
                  </If>
                </View>

                <View class="flex-row items-center gap-2">
                  <If when={groupDelay() !== undefined}>
                    <View class="rounded-md bg-surface px-2 py-0.5">
                      <Text
                        class="text-[11px] font-medium tabular-nums"
                        classList={{
                          "text-good": (groupDelay() ?? 0) > 0 && (groupDelay() ?? 0) < 100,
                          "text-warn": (groupDelay() ?? 0) >= 100 && (groupDelay() ?? 0) < 220,
                          "text-bad": (groupDelay() ?? 0) === 0 || (groupDelay() ?? 0) >= 220,
                        }}
                      >
                        {groupDelay() === 0 ? "超时" : `${groupDelay()} ms`}
                      </Text>
                    </View>
                  </If>
                  <Btn
                    kind="outline"
                    size="xs"
                    onPress={() => {
                      testNodes(testable());
                      notify(`正在测试「${g().name}」的 ${testable().length} 个节点`, "info");
                    }}
                  >
                    <Icon name="refresh" size={12} color="muted-foreground" />
                    <Text class="text-xs text-foreground">测速</Text>
                  </Btn>
                </View>
              </View>

              <If when={!isCollapsed()}>
                <View class="border-t border-border">
                  <If
                    when={nodesList().length > 0}
                    else={
                      <View class="items-center py-6">
                        <Text class="text-xs text-muted-foreground">没有符合筛选条件的节点</Text>
                      </View>
                    }
                  >
                    <If
                      when={viewMode() === "grid"}
                      else={
                        <View>
                          <Each of={nodesList()} key={(n) => n}>
                            {(nodeNameItem) => {
                              const nodeName = () => nodeNameItem();
                              const node = () => nodes()[nodeName()];
                              const isSel = () => groupSel() === nodeName();
                              return (
                                <View
                                  class="flex-row items-center gap-3 border-b border-border px-4 py-2.5"
                                  classList={{ "bg-primary/6": isSel(), "hover:bg-surface": !isSel() }}
                                >
                                  <View
                                    role="button"
                                    onPress={() => pickNode(g(), nodeName())}
                                    class="min-w-0 flex-1 flex-row items-center gap-2.5"
                                  >
                                    <View
                                      class="size-4 shrink-0 items-center justify-center rounded-full border-2"
                                      classList={{ "border-primary": isSel(), "border-input": !isSel() }}
                                    >
                                      <If when={isSel()}>
                                        <View class="size-2 rounded-full bg-primary" />
                                      </If>
                                    </View>
                                    <View class="w-10 shrink-0 items-center justify-center rounded bg-muted px-1 py-0.5">
                                      <Text class="text-[10px] font-medium text-muted-foreground">
                                        {node()?.region ?? "—"}
                                      </Text>
                                    </View>
                                    <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs font-medium text-foreground">
                                      {nodeName()}
                                    </Text>
                                    <ProtoTag proto={node()?.proto} />
                                    <If when={!compact() && !!node()?.server}>
                                      <Text class="truncate font-mono text-[11px] text-muted-foreground">
                                        {node()?.server}
                                      </Text>
                                    </If>
                                    <If when={!!node()?.udp && node()?.proto !== "Group"}>
                                      <Text class="text-[10px] text-muted-foreground">UDP</Text>
                                    </If>
                                  </View>
                                  <DelayPill
                                    name={nodeName()}
                                    onPress={node()?.proto === "Group" ? undefined : () => testNodes([nodeName()])}
                                  />
                                </View>
                              );
                            }}
                          </Each>
                        </View>
                      }
                    >
                      <View
                        class="grid gap-2.5 p-3.5"
                        classList={{
                          "grid-cols-1": width() < 680,
                          "grid-cols-2": width() >= 680 && width() < 1080,
                          "grid-cols-3": width() >= 1080,
                        }}
                      >
                        <Each of={nodesList()} key={(n) => n}>
                          {(nodeNameItem) => {
                            const nodeName = () => nodeNameItem();
                            const node = () => nodes()[nodeName()];
                            const isSel = () => groupSel() === nodeName();
                            return (
                              <View
                                class="flex-row items-start justify-between gap-2 rounded-xl border p-3"
                                classList={{
                                  "border-primary bg-primary/[0.06]": isSel(),
                                  "border-border bg-surface/60 hover:border-primary/40": !isSel(),
                                }}
                              >
                                <View
                                  role="button"
                                  onPress={() => pickNode(g(), nodeName())}
                                  class="min-w-0 flex-1 gap-2"
                                >
                                  <View class="flex-row items-center gap-1.5">
                                    <View class="rounded bg-muted px-1.5 py-0.5">
                                      <Text class="text-[10px] font-semibold text-muted-foreground">
                                        {node()?.region ?? "—"}
                                      </Text>
                                    </View>
                                    <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-[13px] font-semibold text-foreground">
                                      {nodeName()}
                                    </Text>
                                    <If when={isSel()}>
                                      <Icon name="check" size={13} color="primary" />
                                    </If>
                                  </View>
                                  <View class="flex-row flex-wrap items-center gap-1.5">
                                    <ProtoTag proto={node()?.proto} />
                                    <If when={node()?.proto === "Group"}>
                                      <Text class="truncate text-[11px] text-muted-foreground">
                                        {selected()[nodeName()] ?? "—"}
                                      </Text>
                                    </If>
                                    <If when={node()?.proto !== "Group" && !!node()?.server}>
                                      <Text class="truncate font-mono text-[11px] text-muted-foreground">
                                        {node()?.server}
                                      </Text>
                                    </If>
                                    <If when={node()?.proto !== "Group" && !!node()?.udp}>
                                      <Text class="rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground">
                                        UDP
                                      </Text>
                                    </If>
                                    <If when={!!node()?.tfo}>
                                      <Text class="rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground">
                                        TFO
                                      </Text>
                                    </If>
                                  </View>
                                </View>

                                <DelayPill
                                  name={nodeName()}
                                  onPress={node()?.proto === "Group" ? undefined : () => testNodes([nodeName()])}
                                />
                              </View>
                            );
                          }}
                        </Each>
                      </View>
                    </If>
                  </If>
                </View>
              </If>
            </View>
          );
        }}
      </Each>
    </Scroll>
  );
}
