import { Scroll, Text, View, computed, effect, network, signal, windowSize } from "nsh";
import { api, daemonUrl, type ConnectivityResult, type ConnectivityTarget } from "../api";
import { Icon } from "../icons";
import {
  activeProfile, actualExitIP, backendMode, coreState, currentNode, engine, exitNode, mode,
  profiles, restartCount, selected, selectedGlobal, startedAt, systemProxy, tunMode, workerPid,
} from "../store";
import { Badge, Btn, isCompact, type Tone } from "../ui";

const statuses: Record<ConnectivityResult["status"], { label: string; tone: Tone }> = {
  reachable: { label: "可达", tone: "green" },
  restricted: { label: "访问受限", tone: "amber" },
  failed: { label: "测试失败", tone: "red" },
  redirect: { label: "重定向", tone: "blue" },
};

type Check = { pending?: boolean; result?: ConnectivityResult; error?: string };

function formatTime(ms: number) {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function routeKey() {
  const profile = profiles().find((p) => p.id === activeProfile());
  const choices = selected();
  return JSON.stringify([
    daemonUrl(), coreState(), workerPid(), startedAt(), restartCount(), engine(), mode(), tunMode(), systemProxy(),
    activeProfile(), profile?.updated, actualExitIP(), exitNode(), currentNode(), selectedGlobal(),
    Object.keys(choices).sort().map((key) => [key, choices[key]]),
  ]);
}

export function Connectivity() {
  const online = () => backendMode() === "live" && network().online && coreState() === "running";
  const retry = signal(0);
  const targets = signal<ConnectivityTarget[]>([]);
  const expanded = signal(false);
  const primary = ["google", "youtube", "github", "chatgpt", "claude", "gemini", "cloudflare", "telegram", "bilibili"];
  const common = computed(() => primary.flatMap(id => targets().filter(t => t.id === id)));
  const additional = computed(() => targets().filter(t => !primary.includes(t.id)));
  const hasMore = () => common().length > 0 && additional().length > 0;
  const visible = computed(() => !hasMore() ? targets() : expanded() ? [...common(), ...additional()] : common());
  const loading = signal(false);
  const loadError = signal("");
  const checks = signal(new Map<string, Check>());
  const busy = () => Array.from(checks().values()).some((c) => c.pending);
  const context = computed(() => online() ? routeKey() : "");
  let run: (items: ConnectivityTarget[]) => void;

  effect(() => {
    const key = context();
    retry();
    targets.set([]);
    checks.set(new Map());
    loadError.set("");
    loading.set(!!key);
    if (!key) return;

    const list = new AbortController();
    const active = new Set<AbortController>();
    const current = () => !list.signal.aborted && context() === key;
    void api.connectivityTargets(list.signal).then(({ targets: items }) => {
      if (!current()) return;
      if (!Array.isArray(items) || items.some((t) => !t?.id || !t.name || !t.url) ||
          new Set(items.map((t) => t.id)).size !== items.length) throw new Error("测试目标无效");
      targets.set(items);
    }).catch((err) => {
      if (current()) loadError.set(err.message || "获取测试目标失败");
    }).finally(() => {
      if (current()) loading.set(false);
    });

    async function check(id: string) {
      const controller = new AbortController();
      active.add(controller);
      let state: Check;
      try {
        const result = await api.checkConnectivity(id, controller.signal);
        if (result?.id !== id || !Object.prototype.hasOwnProperty.call(statuses, result.status) ||
            !Number.isFinite(result.checkedAt) || !Number.isFinite(result.latencyMs) ||
            !Number.isInteger(result.httpStatus)) throw new Error("测试响应无效");
        state = { result };
      } catch (err) {
        state = { error: err instanceof Error ? err.message : "请求失败" };
      } finally {
        controller.abort();
        active.delete(controller);
      }
      if (current()) checks.update((prev) => new Map(prev).set(id, state));
    }

    run = (items) => {
      if (!current() || busy() || !items.length) return;
      const next = new Map(checks());
      for (const item of items) next.set(item.id, { pending: true });
      checks.set(next);
      let index = 0;
      async function worker() {
        while (current() && index < items.length) await check(items[index++].id);
      }
      for (let i = 0; i < Math.min(4, items.length); i++) void worker();
    };
    return () => {
      list.abort();
      for (const controller of active) controller.abort();
    };
  });

  const width = () => windowSize().width;
  return (
    <Scroll class="flex-1" contentClass={isCompact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-4 px-5 py-4 pb-8"}>
      <View class="gap-1.5">
        <View class="flex-row items-center justify-between gap-2">
          <Text class="text-base font-semibold text-foreground">连通性测试</Text>
          <Btn accessibilityLabel={hasMore() && !expanded() ? "测试常用" : "测试全部"} disabled={!online() || busy() || !visible().length} onPress={() => run(visible())}>
            <Icon name="refresh" size={14} color="primary-foreground" />
            <Text class="text-sm font-medium text-primary-foreground">{busy() ? "测试中…" : hasMore() && !expanded() ? "测试常用" : "测试全部"}</Text>
          </Btn>
        </View>
        <Text class="text-xs text-muted-foreground">仅检查 HTTP 连通性，不代表服务已解锁。</Text>
      </View>
      <If when={hasMore()}>
        <View class="flex-row items-center justify-between gap-2">
          <Text class="text-sm font-medium text-foreground">{expanded() ? "全部服务" : "常用服务"} · {visible().length}</Text>
          <Btn kind="outline" accessibilityLabel={expanded() ? "只看常用" : "更多服务"} disabled={busy()} onPress={() => expanded.update(v => !v)}>
            <Text class="text-xs text-foreground">{expanded() ? "只看常用" : '更多服务 +' + additional().length}</Text>
          </Btn>
        </View>
      </If>
      <If when={!targets().length}>
        <View class="items-center gap-3 rounded-xl border border-border bg-card px-4 py-8">
          <Text class="text-sm text-muted-foreground">
            {!online() ? "请连接网络并启动核心后再测试" : loading() ? "正在加载测试目标…" : loadError() || "暂无测试目标"}
          </Text>
          <If when={online() && !loading()}>
            <Btn kind="outline" onPress={() => retry.update((n) => n + 1)}><Text class="text-sm text-foreground">重新加载</Text></Btn>
          </If>
        </View>
      </If>
      <View class="grid gap-3" classList={{
        "grid-cols-1": width() < 600,
        "grid-cols-2": width() >= 600 && width() < 1000,
        "grid-cols-3": width() >= 1000,
      }}>
        <Each of={visible()} key={(target) => target.id}>
          {(target) => {
            const state = () => checks().get(target().id);
            const result = () => state()?.result;
            const status = () => statuses[result()?.status ?? "failed"];
            const detail = () => state()?.error || result()?.detail;
            return (
              <View class="min-w-0 gap-2 rounded-xl border border-border bg-card p-3 shadow-xs hover:border-primary/40">
                <View class="flex-row items-center gap-2">
                  <Text class="min-w-0 flex-1 truncate text-sm font-semibold text-foreground">{target().name}</Text>
                  <View role="button" accessibilityLabel={`重测 ${target().name}`} onPress={() => run([target()])}
                    class="shrink-0 items-center justify-center rounded-full border border-primary/35 hover:bg-primary/10"
                    classList={{ "size-11": isCompact(), "size-8": !isCompact(), "opacity-50": busy() || !online() }}>
                    <Icon name="refresh" size={16} color="primary" />
                  </View>
                </View>
                <View class="flex-row flex-wrap items-center gap-2">
                  <Badge text={state()?.pending ? "测试中…" : state() ? status().label : "未测试"}
                    tone={state()?.pending ? "blue" : state() ? status().tone : "slate"} />
                  <If when={result()}>
                    {(r) => <>
                      <Text class="text-xs text-foreground">{r().httpStatus ? `HTTP ${r().httpStatus}` : "无 HTTP 响应"}</Text>
                      <Text class="text-xs text-muted-foreground">{`${r().latencyMs} ms`}</Text>
                    </>}
                  </If>
                </View>
                <If when={detail()}><Text class="text-xs text-muted-foreground">{detail()}</Text></If>
                <View class="mt-auto items-end border-t border-dashed border-border pt-2">
                  <Text class="text-[11px] text-muted-foreground">{result() ? formatTime(result()!.checkedAt) : "—"}</Text>
                </View>
              </View>
            );
          }}
        </Each>
      </View>
    </Scroll>
  );
}
