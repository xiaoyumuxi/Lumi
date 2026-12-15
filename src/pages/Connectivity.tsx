import { Input } from "nsh/base";
import { PanResponder, Scroll, Storage, Text, View, computed, effect, network, signal, windowSize } from "nsh";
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

const storageKey = "connectivity.favorites.v1";
const primary = ["google", "youtube", "github", "chatgpt", "claude", "gemini", "cloudflare", "telegram", "bilibili"];
const customLimit = 20;
type Favorites = { ids: string[]; custom: ConnectivityTarget[] };

function defaults(items: ConnectivityTarget[]) {
  const ids = primary.filter(id => items.some(t => t.id === id));
  return ids.length ? ids : items.map(t => t.id);
}

// Check the raw authority before URL normalization can hide credentials or an IP literal.
function validWebsite(url: string) {
  const match = /^https:\/\/([a-z0-9.-]+)(?::443)?(?:\/[^?#\\]*)?$/i.exec(url);
  if (!match || /[\s\x00-\x1f\x7f]/.test(url) || /%(?:00|0d|0a|5c|(?![\da-f]{2}))/i.test(url)) return false;
  if (new TextEncoder().encode(url).length > 512) return false;
  const host = match[1].toLowerCase();
  const labels = host.split(".");
  return host.length <= 253 && labels.length > 1 && /^[a-z]{2,63}$/.test(labels[labels.length - 1]) &&
    labels.every(label => label !== "localhost" && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
    !/(^|\.)(localhost|local|localdomain|lan|intranet|internal|private|home|corp|arpa|onion|test|invalid|example)$/.test(host);
}

function parseFavorites(raw: string): Favorites | null {
  const data = JSON.parse(raw);
  if (!Array.isArray(data?.ids) || !Array.isArray(data.custom)) return null;
  const custom: ConnectivityTarget[] = [];
  for (const t of data.custom) {
    if (typeof t?.id === "string" && /^custom-[A-Za-z0-9]{1,32}$/.test(t.id) && !custom.some(c => c.id === t.id) &&
        typeof t.name === "string" && t.name.trim() && typeof t.url === "string" && validWebsite(t.url)) custom.push(t);
    if (custom.length === customLimit) break;
  }
  return { ids: [...new Set<string>(data.ids.filter((id: unknown) => typeof id === "string"))], custom };
}

function FavoritesEditor(props: { items: ConnectivityTarget[]; initial: Favorites; cancel: () => void; saved: (value: Favorites) => void }) {
  const items = props.items;
  const custom = signal(props.initial.custom);
  const all = computed(() => [...items, ...custom()]);
  const ids = signal(props.initial.ids.filter(id => all().some(t => t.id === id)));
  const selectedItems = computed(() => ids().map(id => all().find(t => t.id === id)!));
  const others = computed(() => all().filter(t => !ids().includes(t.id)));
  const name = signal("");
  const url = signal("");
  const error = signal("");
  const saving = signal(false);
  const dragging = signal("");

  function add() {
    const title = name().trim();
    const site = url().trim();
    if (custom().length >= customLimit) return error.set("最多添加 20 个自定义服务");
    if (!title) return error.set("请输入服务名称");
    if (!validWebsite(site)) return error.set("请输入公网 HTTPS 域名网址，仅限默认端口，不含凭据、参数或片段");
    let id: string;
    do { id = "custom-" + crypto.randomUUID().replace(/-/g, ""); } while (all().some(t => t.id === id));
    custom.set([...custom(), { id, name: title, url: site }]);
    ids.set([...ids(), id]);
    name.set("");
    url.set("");
    error.set("");
  }

  async function save() {
    if (saving()) return;
    saving.set(true);
    const value = { ids: ids(), custom: custom() };
    try {
      await Storage.setItem(storageKey, JSON.stringify(value));
      props.saved(value);
    } catch {
      error.set("保存失败，请重试");
      saving.set(false);
    }
  }

  function move(id: string, index: number) {
    const next = ids().filter(key => key !== id);
    next.splice(Math.max(0, index), 0, id);
    ids.set(next);
  }

  function row(target: () => ConnectivityTarget, checked: boolean) {
    const { id, name: title, url: site } = target();
    const index = () => ids().indexOf(id);
    const remove = () => ids.set(ids().filter(key => key !== id));
    const isCustom = custom().some(t => t.id === id);
    let origin = 0;
    const pan = PanResponder.create({
      onStartShouldSetPanResponder: () => true,
      onPanResponderGrant: () => { origin = index(); dragging.set(id); },
      onPanResponderMove: (_, gesture) => {
        // Rows have a fixed 52-point pitch, including the URL line.
        const to = Math.max(0, Math.min(ids().length - 1, origin + Math.round(gesture.dy / 52)));
        if (to !== index()) move(id, to);
      },
      onPanResponderTerminationRequest: () => false,
      onPanResponderTerminate: () => { move(id, origin); dragging.set(""); },
      onPanResponderRelease: () => dragging.set(""),
    });
    return (
      <View class="h-[52px] flex-row items-center rounded-lg bg-card" classList={{ "bg-primary/10": dragging() === id }}>
        <If when={checked}>
          <View {...pan.panHandlers} accessibilityLabel={`拖动 ${title}`} class="size-11 items-center justify-center">
            <Text class="text-xl text-muted-foreground">≡</Text>
          </View>
        </If>
        <View role="button" accessibilityLabel={`${checked ? "取消常用" : "设为常用"} ${title}`}
          class="h-11 min-w-0 flex-1 flex-row items-center gap-1 px-1" onPress={() => checked ? remove() : ids.set([...ids(), id])}>
          <Text class="text-lg text-primary">{checked ? "☑" : "☐"}</Text>
          <View class="min-w-0 flex-1">
            <Text class="truncate text-sm text-foreground">{title}</Text>
            <If when={isCustom}><Text class="truncate text-xs text-muted-foreground">{site}</Text></If>
          </View>
        </View>
        <If when={checked}>
          <Btn kind="ghost" class="size-11" accessibilityLabel={`上移 ${title}`} disabled={index() === 0} onPress={() => move(id, index() - 1)}><Text class="text-sm text-foreground">↑</Text></Btn>
          <Btn kind="ghost" class="size-11" accessibilityLabel={`下移 ${title}`} disabled={index() === ids().length - 1} onPress={() => move(id, index() + 1)}><Text class="text-sm text-foreground">↓</Text></Btn>
        </If>
        <If when={isCustom}>
          <Btn size="xs" kind="danger" accessibilityLabel={`删除 ${title}`} onPress={() => {
            remove();
            custom.set(custom().filter(t => t.id !== id));
            error.set("");
          }}><Text class="text-sm text-destructive">删除</Text></Btn>
        </If>
      </View>
    );
  }

  return (
    <View class="flex-1 gap-2 p-3">
      <Text class="text-base font-semibold text-foreground">管理常用</Text>
      <View class="flex-row flex-wrap items-center gap-2">
        <Btn kind="outline" accessibilityLabel="恢复默认" disabled={saving()} onPress={() => ids.set(defaults(items))}><Text class="text-sm text-foreground">恢复默认</Text></Btn>
        <Btn kind="outline" accessibilityLabel="取消" disabled={saving()} onPress={props.cancel}><Text class="text-sm text-foreground">取消</Text></Btn>
        <Btn accessibilityLabel="保存" disabled={saving()} onPress={save}><Text class="text-sm text-primary-foreground">保存</Text></Btn>
      </View>
      <If when={error()}><Text class="text-xs text-destructive">{error()}</Text></If>
      <Scroll class="flex-1" contentClass="gap-2 pb-6">
        <Text class="text-sm text-muted-foreground">常用 · 拖动手柄排序</Text>
        <View><Each of={selectedItems()} key={t => t.id}>{t => row(t, true)}</Each></View>
        <Text class="text-sm text-muted-foreground">更多服务 · 勾选加入常用</Text>
        <View><Each of={others()} key={t => t.id}>{t => row(t, false)}</Each></View>
        <Text class="text-sm text-foreground">自定义服务 · {custom().length}/20</Text>
        <Input accessibilityLabel="服务名称" class="h-11 rounded-lg border border-border px-3 text-foreground" placeholder="服务名称" value={name()} onChange={({ value }) => name.set(value)} />
        <Input accessibilityLabel="网站 URL" class="h-11 rounded-lg border border-border px-3 text-foreground" placeholder="https://www.example.org/path" value={url()} onChange={({ value }) => url.set(value)} />
        <Btn kind="outline" accessibilityLabel="添加自定义" disabled={custom().length >= customLimit} onPress={add}><Text class="text-sm text-foreground">添加自定义</Text></Btn>
      </Scroll>
    </View>
  );
}

export function Connectivity() {
  const online = () => backendMode() === "live" && network().online && coreState() === "running";
  const retry = signal(0);
  const targets = signal<ConnectivityTarget[]>([]);
  const expanded = signal(false);
  const editing = signal(false);
  const ready = signal(false);
  const saved = signal<Favorites | null>(null);
  void Storage.getItem(storageKey).then(raw => {
    if (raw) saved.set(parseFavorites(raw));
  }).catch(() => saved.set(null)).finally(() => ready.set(true));
  const preferences = computed(() => saved() ?? { ids: defaults(targets()), custom: [] });
  const all = computed(() => ready() && targets().length ? [...targets(), ...preferences().custom] : []);
  const common = computed(() => preferences().ids.flatMap(id => all().filter(t => t.id === id)));
  const additional = computed(() => all().filter(t => !preferences().ids.includes(t.id)));
  const hasMore = () => additional().length > 0;
  const visible = computed(() => expanded() ? [...common(), ...additional()] : common());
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
      if (!Array.isArray(items) || items.some((t) => !t?.id || t.id.startsWith("custom-") || !t.name || !t.url) ||
          new Set(items.map((t) => t.id)).size !== items.length) throw new Error("测试目标无效");
      targets.set(items);
    }).catch((err) => {
      if (current()) loadError.set(err.message || "获取测试目标失败");
    }).finally(() => {
      if (current()) loading.set(false);
    });

    async function check({ id, url }: ConnectivityTarget) {
      const controller = new AbortController();
      active.add(controller);
      let state: Check;
      try {
        const custom = preferences().custom.some(t => t.id === id);
        const result = await api.checkConnectivity(custom ? { id, url } : { id }, controller.signal);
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
        while (current() && index < items.length) await check(items[index++]);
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
    <>
    <If when={editing()}>
      <FavoritesEditor items={targets()} initial={preferences()} cancel={() => editing.set(false)} saved={value => {
        saved.set(value);
        expanded.set(false);
        editing.set(false);
      }} />
    </If>
    <If when={!editing()}>
    <Scroll class="flex-1" contentClass={isCompact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-4 px-5 py-4 pb-8"}>
      <View class="gap-1.5">
        <View class="flex-row items-center justify-between gap-2">
          <Text class="text-base font-semibold text-foreground">连通性测试</Text>
          <Btn accessibilityLabel={hasMore() && !expanded() ? "测试常用" : "测试全部"} disabled={!online() || busy() || !visible().length} onPress={() => run(visible())}>
            <Icon name="refresh" size={14} color="primary-foreground" />
            <Text class="text-sm font-medium text-primary-foreground">{busy() ? "测试中…" : hasMore() && !expanded() ? "测试常用" : "测试全部"}</Text>
          </Btn>
        </View>
        <Text class="text-xs text-muted-foreground">HTTP 状态码和延迟仅代表显式代理。TUN 开启时另测透明访问，结果不代表服务已解锁。</Text>
      </View>
      <If when={all().length > 0}>
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <Btn kind="outline" accessibilityLabel="管理常用" disabled={busy()} onPress={() => editing.set(true)}>
            <Text class="text-xs text-foreground">管理常用</Text>
          </Btn>
          <Text class="text-sm font-medium text-foreground">{expanded() ? "全部服务" : "常用服务"} · {visible().length}</Text>
          <If when={hasMore()}>
            <Btn kind="outline" accessibilityLabel={expanded() ? "只看常用" : "更多服务"} disabled={busy()} onPress={() => expanded.update(v => !v)}>
              <Text class="text-xs text-foreground">{expanded() ? "只看常用" : '更多服务 +' + additional().length}</Text>
            </Btn>
          </If>
        </View>
        <If when={!visible().length}><Text class="text-sm text-muted-foreground">暂无常用服务</Text></If>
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
            const detail = () => {
              const r = result();
              if (state()?.error || !r || !r.transparentStatus || r.transparentStatus === "skipped" || !r.proxyStatus || r.proxyStatus === "skipped") return state()?.error || r?.detail;
              const hint = r.proxyStatus === "reachable" && r.transparentStatus === "failed" ? "。请检查系统 DNS 和 TUN 路由。" : "";
              return `显式代理：${statuses[r.proxyStatus].label} · 透明访问：${statuses[r.transparentStatus].label}${hint}`;
            };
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
                <If when={target().id.startsWith("custom-")}><Text class="truncate text-xs text-muted-foreground">{target().url}</Text></If>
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
    </If>
    </>
  );
}
