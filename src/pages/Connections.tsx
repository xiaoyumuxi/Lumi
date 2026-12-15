import { Clipboard, Scroll, Text, View, computed, signal } from "nsh";
import { Input, Select } from "nsh/base";
import { Icon } from "../icons";
import { Badge, Btn, SideSheet, isCompact } from "../ui";
import {
  closeAll,
  closeConn,
  conns,
  connsPaused,
  fmtBytes,
  fmtDuration,
  fmtSpeed,
  notify,
  now,
} from "../store";

type StatusFilter = "open" | "closed" | "all";
type SortKey = "latest" | "downSpeed" | "upSpeed" | "total";

const SORT_ITEMS = [
  { value: "latest", title: "最新建立" },
  { value: "downSpeed", title: "下载速率" },
  { value: "upSpeed", title: "上传速率" },
  { value: "total", title: "累计流量" },
];

function ConnDetailRow(props: { label: string; value: string; mono?: boolean }) {
  return (
    <View class="flex-row items-center justify-between gap-3 border-b border-border py-2.5">
      <Text class="text-xs text-muted-foreground">{props.label}</Text>
      <Text class="max-w-[260px] truncate text-xs font-medium text-foreground" classList={{ "font-mono": !!props.mono }}>
        {props.value}
      </Text>
    </View>
  );
}

export function Connections() {
  const q = signal("");
  const statusFilter = signal<StatusFilter>("all");
  const sortBy = signal<SortKey>("latest");
  const selectedConnId = signal<string | number | null>(null);

  const openCount = computed(() => conns().filter((c) => !c.closed).length);
  const closedCount = computed(() => conns().filter((c) => c.closed).length);

  const filtered = computed(() => {
    const query = q().trim().toLowerCase();
    const st = statusFilter();
    const s = sortBy();

    const list = conns().filter((c) => {
      if (st === "open" && c.closed) return false;
      if (st === "closed" && !c.closed) return false;
      if (!query) return true;
      return (
        c.host.toLowerCase().includes(query) ||
        c.process.toLowerCase().includes(query) ||
        c.chain.toLowerCase().includes(query) ||
        c.rule.toLowerCase().includes(query)
      );
    });

    return list.slice().sort((a, b) => {
      if (s === "downSpeed") return b.downSpeed - a.downSpeed;
      if (s === "upSpeed") return b.upSpeed - a.upSpeed;
      if (s === "total") return b.up + b.down - (a.up + a.down);
      if (a.closed !== b.closed) return Number(a.closed) - Number(b.closed);
      return b.start - a.start;
    });
  });

  const selectedConn = () => conns().find((c) => c.id === selectedConnId()) ?? null;
  const compact = () => isCompact();

  return (
    <View class="flex-1 min-h-0 flex-col gap-3" classList={{ "px-3.5 py-3": compact(), "px-5 py-4": !compact() }}>
      <View class="flex-row flex-wrap items-center gap-2">
        <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-card p-0.5">
          {(
            [
              ["all", `全部 (${conns().length})`],
              ["open", `活动 (${openCount()})`],
              ["closed", `已关闭 (${closedCount()})`],
            ] as const
          ).map(([k, label]) => {
            const active = () => statusFilter() === k;
            return (
              <View
                role="button"
                onPress={() => statusFilter.set(k)}
                class="h-6 items-center justify-center rounded-md px-2.5"
                classList={{ "bg-primary": active(), "hover:bg-surface": !active() }}
              >
                <Text
                  class="text-xs font-medium tabular-nums"
                  classList={{ "text-primary-foreground": active(), "text-muted-foreground": !active() }}
                >
                  {label}
                </Text>
              </View>
            );
          })}
        </View>

        <View
          class="h-8 flex-row items-center gap-2 rounded-lg border border-input bg-card px-2.5"
          classList={{ "flex-1 min-w-[150px]": compact(), "w-56": !compact() }}
        >
          <Icon name="search" size={13} color="muted-foreground" />
          <Input
            class="h-8 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
            value={q()}
            onChange={({ value }) => q.set(value)}
            placeholder="搜索主机、进程或策略"
            accessibilityLabel="搜索连接"
          />
        </View>

        <Select
          items={SORT_ITEMS}
          value={sortBy()}
          onChange={({ value }) => {
            if (value === "latest" || value === "downSpeed" || value === "upSpeed" || value === "total") {
              sortBy.set(value);
            }
          }}
          offset={4}
          popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
          itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
          trigger={
            <View class="h-8 flex-row items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 hover:bg-surface">
              <Icon name="sort" size={12} color="muted-foreground" />
              <Text class="text-xs text-foreground">
                {SORT_ITEMS.find((x) => x.value === sortBy())?.title ?? "排序"}
              </Text>
            </View>
          }
        />

        <View class="flex-1" />

        <Btn kind="outline" size="sm" onPress={() => connsPaused.update((p) => !p)}>
          <Icon name={connsPaused() ? "play" : "pause"} size={12} color="muted-foreground" />
          <Text class="text-xs text-foreground">{connsPaused() ? "继续" : "暂停"}</Text>
        </Btn>

        <Btn kind="danger" size="sm" disabled={openCount() === 0} onPress={closeAll}>
          <Icon name="x" size={12} color="bad" />
          <Text class="text-xs font-medium text-destructive">关闭全部</Text>
        </Btn>
      </View>

      <Scroll class="flex-1 min-h-0 overflow-hidden rounded-xl border border-border bg-card shadow-xs" contentClass="pb-1">
        <Each of={filtered()} key={(c) => c.id}>
          {(item) => {
            const c = () => item();
            return (
              <View class="flex-row items-center gap-3 border-b border-border px-4 py-2.5 hover:bg-surface/60">
                <View
                  role="button"
                  onPress={() => selectedConnId.set(c().id)}
                  class="min-w-0 flex-1 flex-row items-center justify-between gap-3"
                >
                  <View class="min-w-0 flex-1 gap-1">
                    <View class="flex-row flex-wrap items-center gap-1.5">
                      <Badge text={c().net} tone={c().net === "TCP" ? "blue" : "amber"} />
                      <Text class="truncate font-mono text-[13px] font-semibold text-foreground">
                        {c().host}:{c().port}
                      </Text>
                      <Badge text={c().process} tone="slate" />
                    </View>
                    <View class="flex-row flex-wrap items-center gap-x-3 gap-y-0.5">
                      <Text class="font-mono text-[11px] tabular-nums text-muted-foreground">
                        ↑ {fmtSpeed(c().upSpeed)} · {fmtBytes(c().up)}
                      </Text>
                      <Text class="font-mono text-[11px] tabular-nums text-muted-foreground">
                        ↓ {fmtSpeed(c().downSpeed)} · {fmtBytes(c().down)}
                      </Text>
                      <If when={!compact()}>
                        <Text class="truncate text-[11px] text-muted-foreground">{c().rule}</Text>
                      </If>
                    </View>
                  </View>

                  <View class="shrink-0 items-end gap-0.5">
                    <Text
                      class="text-[11px] font-semibold"
                      classList={{ "text-good": !c().closed, "text-bad": c().closed }}
                    >
                      {c().closed ? "已关闭" : "活动"}
                    </Text>
                    <Text class="max-w-[170px] truncate font-mono text-[11px] text-muted-foreground">
                      {c().chain}
                    </Text>
                    <Text class="font-mono text-[10px] tabular-nums text-muted-foreground">
                      {c().inbound} · {fmtDuration(now() - c().start)}
                    </Text>
                  </View>
                </View>

                <If when={!c().closed}>
                  <View
                    role="button"
                    accessibilityLabel="关闭连接"
                    onPress={() => closeConn(c().id)}
                    class="size-7 shrink-0 items-center justify-center rounded-lg bg-muted hover:bg-bad/15"
                  >
                    <Icon name="x" size={12} color="muted-foreground" />
                  </View>
                </If>
              </View>
            );
          }}
        </Each>

        <If when={filtered().length === 0}>
          <View class="items-center gap-1 py-16">
            <Text class="text-sm text-muted-foreground">没有匹配的连接</Text>
            <Text class="text-xs text-muted-foreground">试试切换状态筛选或搜索关键词</Text>
          </View>
        </If>
      </Scroll>

      <SideSheet
        open={!!selectedConn()}
        onClose={() => selectedConnId.set(null)}
        title={selectedConn() ? `${selectedConn()!.host}:${selectedConn()!.port}` : ""}
        subtitle={selectedConn() ? `连接 #${selectedConn()!.id} · ${selectedConn()!.process}` : ""}
        footer={
          selectedConn() ? (
            <View class="flex-row items-center justify-between gap-2">
              <Btn
                kind="outline"
                size="sm"
                onPress={() => {
                  const c = selectedConn();
                  if (!c) return;
                  Clipboard.writeText(`${c.net} ${c.host}:${c.port} -> ${c.chain} (${c.rule})`);
                  notify("已复制连接信息");
                }}
              >
                <Icon name="copy" size={12} color="muted-foreground" />
                <Text class="text-xs text-foreground">复制详情</Text>
              </Btn>
              <If when={!selectedConn()?.closed}>
                <Btn
                  kind="danger"
                  size="sm"
                  onPress={() => {
                    const c = selectedConn();
                    if (!c) return;
                    closeConn(c.id);
                    selectedConnId.set(null);
                  }}
                >
                  <Icon name="x" size={12} color="bad" />
                  <Text class="text-xs font-medium text-destructive">关闭连接</Text>
                </Btn>
              </If>
            </View>
          ) : undefined
        }
      >
        <If when={selectedConn()}>
          {(cAccessor) => {
            const c = () => cAccessor();
            return (
              <View class="gap-4">
                <View class="flex-row items-center gap-2">
                  <Badge text={c().closed ? "已关闭" : "活动"} tone={c().closed ? "red" : "green"} solid />
                  <Badge text={c().net} tone={c().net === "TCP" ? "blue" : "amber"} />
                  <Badge text={c().process} tone="slate" />
                </View>

                <View class="rounded-xl border border-border bg-surface px-4">
                  <ConnDetailRow label="目标主机" value={`${c().host}:${c().port}`} mono />
                  <ConnDetailRow label="目标 IP" value={c().dstIp} mono />
                  <ConnDetailRow label="源地址" value={`${c().srcIp}:${c().srcPort}`} mono />
                  <ConnDetailRow label="进程路径" value={c().processPath} mono />
                  <ConnDetailRow label="入站接口" value={c().inbound} mono />
                  <ConnDetailRow label="匹配规则" value={c().rule} mono />
                  <ConnDetailRow label="出站链路" value={c().chain} />
                  <ConnDetailRow label="上传速率 / 总计" value={`${fmtSpeed(c().upSpeed)} · ${fmtBytes(c().up)}`} mono />
                  <ConnDetailRow label="下载速率 / 总计" value={`${fmtSpeed(c().downSpeed)} · ${fmtBytes(c().down)}`} mono />
                  <ConnDetailRow label="持续时间" value={fmtDuration(now() - c().start)} mono />
                </View>
              </View>
            );
          }}
        </If>
      </SideSheet>
    </View>
  );
}
