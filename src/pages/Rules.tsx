import { Scroll, Text, View, computed, signal } from "nsh";
import { Input } from "nsh/base";
import { Icon } from "../icons";
import { Badge, Btn, DelayPill, SectionHeader, isCompact } from "../ui";
import { api } from "../api";
import { backendMode, matchRule, rules, testNodes, type RuleItem } from "../store";

const EXAMPLES = [
  "chatgpt.com",
  "github.com",
  "www.bilibili.com",
  "100.64.0.1",
];

function ruleTypeTone(t: RuleItem["type"]): "blue" | "green" | "amber" | "sky" | "slate" {
  if (t === "IP-CIDR") return "sky";
  if (t === "DOMAIN-SUFFIX") return "blue";
  if (t === "GEOSITE" || t === "GEOIP") return "green";
  if (t === "FINAL") return "amber";
  return "slate";
}

function outboundTone(o: string): "blue" | "green" | "amber" | "sky" | "violet" | "slate" {
  if (o === "Tailscale 出口" || o === "tailscale") return "sky";
  if (o === "DIRECT") return "green";
  if (o === "AI 服务") return "violet";
  if (o === "流媒体") return "amber";
  return "blue";
}

export function Rules() {
  const queryInput = signal("chatgpt.com");
  const activeQuery = signal("chatgpt.com");
  const ruleSearch = signal("");
  const outboundFilter = signal<string>("全部");

  const remoteMatch = signal<{ rule: RuleItem; targetGroup: string; resolvedNode: string } | null>(null);

  const outboundFilters = computed(() => {
    const uniq = new Set<string>();
    for (const r of rules()) uniq.add(r.outbound);
    return ["全部", ...Array.from(uniq).slice(0, 6)];
  });

  const matchResult = computed(() => remoteMatch() ?? matchRule(activeQuery()));

  const runMatch = (q: string) => {
    activeQuery.set(q);
    remoteMatch.set(null);
    if (backendMode() === "live" && q.trim()) {
      void api
        .matchRule(q.trim())
        .then((res) => {
          if (res?.rule) {
            remoteMatch.set({
              rule: {
                id: res.rule.id,
                type: res.rule.type as RuleItem["type"],
                payload: res.rule.payload,
                outbound: res.rule.outbound,
                hits: res.rule.hits,
                note: res.rule.note,
              },
              targetGroup: res.targetGroup,
              resolvedNode: res.resolvedNode,
            });
          }
        })
        .catch(() => {});
    }
  };

  const filteredRules = computed(() => {
    const q = ruleSearch().trim().toLowerCase();
    const out = outboundFilter();
    return rules().filter((r) => {
      if (out !== "全部" && r.outbound !== out) return false;
      if (!q) return true;
      return (
        r.payload.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q) ||
        r.outbound.toLowerCase().includes(q) ||
        (r.note?.toLowerCase().includes(q) ?? false)
      );
    });
  });

  const compact = () => isCompact();

  return (
    <Scroll class="flex-1" contentClass={compact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-4 px-5 py-4 pb-8"}>
      <View class="gap-3 rounded-xl border border-border bg-card p-4 shadow-xs">
        <SectionHeader
          icon="locate"
          iconColor="primary"
          title="规则命中测试"
          subtitle="输入域名、IPv4 或 MagicDNS 主机名，模拟内核分流决策"
        />

        <View class="flex-row items-center gap-2">
          <View class="h-9 flex-1 flex-row items-center gap-2 rounded-lg border border-input bg-surface px-3">
            <Icon name="search" size={14} color="muted-foreground" />
            <Input
              class="h-9 flex-1 font-mono text-xs text-foreground placeholder:text-muted-foreground"
              value={queryInput()}
              onChange={({ value }) => queryInput.set(value)}
              onSubmit={({ text }) => runMatch(text)}
              placeholder="例如 chatgpt.com、100.64.0.42 或 www.bilibili.com"
              accessibilityLabel="测试域名或 IP"
            />
          </View>
          <Btn onPress={() => runMatch(queryInput())}>
            <Text class="text-xs font-medium text-primary-foreground">测试匹配</Text>
          </Btn>
        </View>

        <View class="flex-row flex-wrap items-center gap-1.5">
          <Text class="text-[11px] text-muted-foreground">示例：</Text>
          {EXAMPLES.map((ex) => (
            <View
              role="button"
              onPress={() => {
                queryInput.set(ex);
                runMatch(ex);
              }}
              class="rounded-md border border-border bg-surface px-2 py-1 hover:border-primary/40"
            >
              <Text class="font-mono text-[11px] text-foreground">{ex}</Text>
            </View>
          ))}
        </View>

        <If when={matchResult()}>
          {(resAccessor) => {
            const res = () => resAccessor();
            return (
              <View class="flex-row flex-wrap items-center justify-between gap-3 rounded-lg border border-primary/25 bg-accent/50 px-3.5 py-2.5">
                <View class="min-w-0 flex-1 flex-row flex-wrap items-center gap-2">
                  <Badge text={`#${res().rule.id} ${res().rule.type}`} tone={ruleTypeTone(res().rule.type)} />
                  <Text class="font-mono text-xs font-semibold text-foreground">{res().rule.payload}</Text>
                  <Icon name="chevronRight" size={13} color="muted-foreground" />
                  <Badge text={res().targetGroup} tone={outboundTone(res().targetGroup)} solid />
                  <Icon name="chevronRight" size={13} color="muted-foreground" />
                  <Text class="text-xs font-semibold text-foreground">{res().resolvedNode}</Text>
                </View>
                <DelayPill name={res().resolvedNode} onPress={() => testNodes([res().resolvedNode])} />
              </View>
            );
          }}
        </If>
      </View>

      <View class="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
        <View class="gap-3 p-4 pb-3">
          <SectionHeader
            icon="route"
            iconColor="good"
            title="活动分流规则"
            subtitle={`共 ${rules().length} 条，按从上到下优先级匹配`}
          />

          <View class="flex-row flex-wrap items-center gap-2">
            <View
              class="h-8 flex-row items-center gap-2 rounded-lg border border-input bg-surface px-2.5"
              classList={{ "w-full": compact(), "w-56": !compact() }}
            >
              <Icon name="search" size={13} color="muted-foreground" />
              <Input
                class="h-8 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
                value={ruleSearch()}
                onChange={({ value }) => ruleSearch.set(value)}
                placeholder="筛选规则关键词或策略"
                accessibilityLabel="搜索规则"
              />
            </View>

            <View class="flex-row flex-wrap items-center gap-1">
              <Each of={outboundFilters()} key={(f) => f}>
                {(fItem) => {
                  const active = () => outboundFilter() === fItem();
                  return (
                    <View
                      role="button"
                      onPress={() => outboundFilter.set(fItem())}
                      class="h-7 items-center justify-center rounded-lg border px-2.5"
                      classList={{
                        "border-primary bg-primary": active(),
                        "border-border bg-surface hover:bg-secondary": !active(),
                      }}
                    >
                      <Text
                        class="text-xs font-medium"
                        classList={{ "text-primary-foreground": active(), "text-muted-foreground": !active() }}
                      >
                        {fItem()}
                      </Text>
                    </View>
                  );
                }}
              </Each>
            </View>
          </View>
        </View>

        <If when={filteredRules().length === 0}>
          <View class="items-center justify-center border-t border-border py-10">
            <Text class="text-xs text-muted-foreground">
              {rules().length === 0 ? "暂无已加载的分流规则，请先连接核心" : "没有匹配当前筛选条件的规则"}
            </Text>
          </View>
        </If>

        <Each of={filteredRules()} key={(r) => r.id}>
          {(item) => {
            const r = () => item();
            return (
              <View class="flex-row items-center gap-3 border-t border-border px-4 py-2.5 hover:bg-surface/60">
                <Text class="w-6 shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                  {r().id}
                </Text>
                <View class="w-28 shrink-0">
                  <Badge text={r().type} tone={ruleTypeTone(r().type)} />
                </View>
                <View class="min-w-0 flex-1 flex-row items-baseline gap-2">
                  <Text class="truncate font-mono text-xs font-medium text-foreground">{r().payload}</Text>
                  <If when={!!r().note && !compact()}>
                    <Text class="truncate text-[11px] text-muted-foreground">{r().note}</Text>
                  </If>
                </View>
                <Badge text={r().outbound} tone={outboundTone(r().outbound)} />
                <Text class="w-16 shrink-0 text-right font-mono text-[11px] tabular-nums text-muted-foreground">
                  {r().hits} 次
                </Text>
              </View>
            );
          }}
        </Each>
      </View>
    </Scroll>
  );
}
