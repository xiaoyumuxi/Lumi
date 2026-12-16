import { Clipboard, Scroll, Text, View, signal } from "nsh";
import { Editor, Input, Select, Switch, type EditorRef } from "nsh/base";
import {
  analyzeConfigText,
  CONFIG_LANGUAGE_ITEMS,
  CONFIG_LANGUAGE_LABELS,
  detectConfigLanguage,
  formatConfigMetrics,
  formatConfigText,
  resolveConfigLanguage,
  toEditorSyntaxLanguage,
  type ConfigLanguageChoice,
} from "../configEditor";
import { Icon } from "../icons";
import {
  Badge,
  Btn,
  Progress,
  SectionHeader,
  SideSheet,
  SWITCH_THUMB,
  SWITCH_TRACK,
  isCompact,
} from "../ui";
import { api } from "../api";
import {
  activateProfile,
  activeProfile,
  backendMode,
  fmtAgo,
  fmtBytes,
  fmtDate,
  fmtHours,
  importProfile,
  importRawProfile,
  isAndroid,
  pickProfileFile,
  notify,
  now,
  profiles,
  removeProfile,
  saveProfile,
  updateAllProfiles,
  updateProfile,
  updatingProfile,
} from "../store";

type ImportTab = "url" | "uri" | "new";

const FORMAT_ITEMS = [
  { value: "Clash", title: "Clash YAML" },
  { value: "sing-box", title: "sing-box JSON" },
];

const AUTO_UPDATE_ITEMS = [
  { value: "0", title: "关闭自动更新" },
  { value: "6", title: "每 6 小时" },
  { value: "12", title: "每 12 小时" },
  { value: "24", title: "每 24 小时" },
  { value: "72", title: "每 3 天" },
];

export function Profiles() {
  const tab = signal<ImportTab>("url");
  const url = signal("");
  const rawName = signal("");
  const rawFormat = signal<"Clash" | "sing-box">("Clash");
  const rawBody = signal("");
  const injectTs = signal(true);
  const importing = signal(false);
  const saving = signal(false);

  const editingId = signal<string | null>(null);
  const editName = signal("");
  const editUrl = signal("");
  const editAutoUpdate = signal("24");
  const editUa = signal("");
  const editInjectTs = signal(true);
  const editRaw = signal("");
  const editorView = signal<"raw" | "compiled">("raw");
  const compiledText = signal("");
  const wrapLines = signal(true);
  const wideDrawer = signal(false);
  const langChoice = signal<ConfigLanguageChoice>("auto");
  const findOpen = signal(false);
  const findQuery = signal("");
  const findCount = signal(0);
  const findCurrent = signal<number | null>(null);
  let activeEditorRef: EditorRef | null = null;

  const editingProfile = () => profiles().find((p) => p.id === editingId()) ?? null;
  const rawImportLang = () => detectConfigLanguage(rawBody(), rawFormat());
  const rawImportAnalysis = () => analyzeConfigText(rawBody(), rawImportLang());

  const nativeRaw = () => isAndroid && editorView() === "raw";
  const activeEditorLang = () =>
    editorView() === "compiled"
      ? "json"
      : resolveConfigLanguage(langChoice(), editRaw(), editingProfile()?.format);
  const activeEditorText = () => (editorView() === "compiled" ? compiledText() : editRaw());
  const activeAnalysis = () => analyzeConfigText(activeEditorText(), activeEditorLang());

  const openEditor = (id: string) => {
    const p = profiles().find((x) => x.id === id);
    if (!p) return;
    editingId.set(p.id);
    editName.set(p.name);
    editUrl.set(p.url ?? "");
    editAutoUpdate.set(String(p.autoUpdate ?? 0));
    editUa.set(p.userAgent ?? "clash-verge/v2.0.3");
    editInjectTs.set(p.injectTailscale);
    editRaw.set(p.rawConfig);
    editorView.set("raw");
    langChoice.set("auto");
    findOpen.set(false);
    findQuery.set("");
    compiledText.set("");
  };

  const editPatch = () => ({
    name: editName().trim() || "未命名配置",
    url: editUrl().trim() || undefined,
    autoUpdate: Number(editAutoUpdate()) || undefined,
    userAgent: editUa().trim() || undefined,
    injectTailscale: editInjectTs(),
    rawConfig: editRaw(),
  });

  const saveEdits = async () => {
    const id = editingId();
    if (!id || saving()) return;
    const patch = editPatch();
    saving.set(true);
    try {
      if (!await saveProfile(id, patch) || editingId() !== id) return;
      // Keep edits made while the request was in flight.
      const current = editPatch();
      if ((Object.keys(patch) as (keyof typeof patch)[]).every(key => patch[key] === current[key])) {
        editingId.set(null);
      }
    } finally {
      saving.set(false);
    }
  };

  const formatEditingConfig = () => {
    const res = formatConfigText(editRaw(), activeEditorLang());
    if (res.ok) {
      editRaw.set(res.value);
      notify(res.note, "info");
    } else {
      notify(res.error, "err");
    }
  };

  const loadCompiled = () => {
    const id = editingId();
    if (!id) return;
    editorView.set("compiled");
    if (backendMode() !== "live") {
      compiledText.set("// 未连接 nexa-core 核心守护进程，无法编译预览 sing-box JSON");
      return;
    }
    compiledText.set("正在编译预览…");
    void api
      .getCompiledProfile(id)
      .then((txt) => compiledText.set(txt))
      .catch((err: any) => compiledText.set(`// 编译失败: ${err?.message ?? err}`));
  };

  const runImport = async (action: () => Promise<void>) => {
    if (importing()) return;
    importing.set(true);
    try {
      await action();
    } finally {
      importing.set(false);
    }
  };

  const submitUrl = (text: string) => runImport(async () => {
    if (await importProfile(text, { injectTailscale: injectTs(), activate: true }) && url() === text) {
      url.set("");
    }
  });

  const submitRaw = () => runImport(async () => {
    const name = rawName();
    const draft = rawBody();
    const body = draft.trim();
    const link = /^(https?|clash|sing-box|vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//i.test(body);
    const result = link
      ? await importProfile(body, { injectTailscale: injectTs(), activate: true })
      : await importRawProfile(name, rawFormat(), body, injectTs());
    if (!result || rawBody() !== draft) return;
    if (!link && rawName() === name) rawName.set("");
    rawBody.set("");
  });

  const createLocal = () => runImport(async () => {
    const name = rawName();
    const template =
      rawFormat() === "sing-box"
        ? '{\n  "outbounds": [{ "type": "direct", "tag": "direct" }]\n}'
        : "mixed-port: 7890\nmode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT";
    const created = await importRawProfile(name, rawFormat(), template, injectTs());
    if (!created) return;
    if (rawName() === name) rawName.set("");
    if (!editingId()) openEditor(created.id);
  });

  const paste = () => {
    Clipboard.readText().then((t) => {
      if (t && t.trim()) {
        if (tab() === "url") url.set(t.trim());
        else rawBody.set(t.trim());
        notify("已粘贴剪贴板内容", "info");
      } else {
        notify("剪贴板里没有文本", "err");
      }
    });
  };

  const compact = () => isCompact();

  return (
    <>
    <Scroll class="flex-1" contentClass={compact() ? "gap-3 px-3.5 py-3 pb-6" : "gap-4 px-5 py-4 pb-8"}>
      <View class="gap-3.5 rounded-xl border border-border bg-card p-4 shadow-xs">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <SectionHeader
            icon="link"
            iconColor="primary"
            title="导入订阅或配置"
            subtitle={isAndroid ? "支持订阅链接或选择本地配置文件" : "支持 Clash 订阅、sing-box JSON / .bpf，或直接拖入 .yaml / .json / .bpf 文件"}
          />
          <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-muted p-0.5">
            {(
              [
                ["url", "订阅链接"],
                ["uri", "节点 URI / 配置"],
                ["new", "新建本地"],
              ] as const
            ).map(([k, label]) => {
              const active = () => tab() === k;
              return (
                <View
                  role="button"
                  onPress={() => tab.set(k)}
                  class="h-6 items-center justify-center rounded-md px-2.5"
                  classList={{ "bg-card shadow-xs": active(), "hover:bg-card/50": !active() }}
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

        <If when={isAndroid}>
          <Btn kind="outline" disabled={importing()} onPress={() => runImport(() => pickProfileFile(injectTs()))}>
            <Text class="text-xs text-foreground">从文件导入</Text>
          </Btn>
        </If>

        <If when={tab() === "url"}>
          <View class="gap-2" classList={{ "flex-col": compact(), "flex-row items-center": !compact() }}>
            <View class="h-9 flex-1 flex-row items-center gap-2 rounded-lg border border-input bg-surface px-3">
              <Icon name="link" size={14} color="muted-foreground" />
              <Input
                class="h-9 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
                value={url()}
                onChange={({ value }) => url.set(value)}
                onSubmit={({ text }) => submitUrl(text)}
                placeholder="https://sub.example.com/api/v1/client/subscribe?token=..."
                accessibilityLabel="订阅链接"
              />
            </View>
            <View class="flex-row items-center gap-2">
              <Btn kind="outline" size="md" onPress={paste}>
                <Icon name="clipboard" size={13} color="muted-foreground" />
                <Text class="text-xs text-foreground">粘贴</Text>
              </Btn>
              <Btn disabled={importing()} onPress={() => submitUrl(url())}>
                <Icon name="plus" size={14} color="primary-foreground" />
                <Text class="text-xs font-medium text-primary-foreground">导入并启用</Text>
              </Btn>
            </View>
          </View>
        </If>

        <If when={tab() === "uri"}>
          <View class="gap-2.5">
            <View class="flex-row flex-wrap items-center gap-2">
              <View class="h-8 flex-1 min-w-[160px] flex-row items-center rounded-lg border border-input bg-surface px-2.5">
                <Input
                  class="h-8 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
                  value={rawName()}
                  onChange={({ value }) => rawName.set(value)}
                  placeholder="配置名称（可选，如：自建节点）"
                />
              </View>
              <Select
                items={FORMAT_ITEMS}
                value={rawFormat()}
                onChange={({ value }) => rawFormat.set(value === "sing-box" ? "sing-box" : "Clash")}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View class="h-8 w-36 flex-row items-center justify-between gap-2 rounded-lg border border-border bg-surface px-2.5">
                    <Text class="text-xs text-foreground">{rawFormat()}</Text>
                    <Icon name="chevronDown" size={13} color="muted-foreground" />
                  </View>
                }
              />
              <Btn kind="outline" size="sm" onPress={paste}>
                <Icon name="clipboard" size={13} color="muted-foreground" />
                <Text class="text-xs text-foreground">粘贴</Text>
              </Btn>
            </View>
            <View class="overflow-hidden rounded-lg border border-input bg-surface">
              <If when={isAndroid} else={
                <Editor
                  class="w-full"
                  value={rawBody()}
                  onChange={({ value }) => rawBody.set(value)}
                  language={toEditorSyntaxLanguage(rawImportLang())}
                  decorations={rawImportAnalysis().decorations}
                  diagnostics={rawImportAnalysis().diagnostics}
                  highlighting
                  lineNumbers={false}
                  folding={false}
                  softWrap
                  minRows={5}
                  maxRows={12}
                  tabSize={2}
                  fontSize={12}
                  lineHeight={18}
                  scrollBeyondLastLine={false}
                  placeholder="粘贴 vless:// / hysteria2:// 节点链接，或完整的 Clash YAML / sing-box JSON / TOML / INI 配置"
                  accessibilityLabel="节点 URI 或配置内容"
                />
              }>
                <Input
                  class="h-36 w-full p-2 font-mono text-xs text-foreground"
                  multiline
                  autoCapitalize="none"
                  autoCorrect={false}
                  placeholder="粘贴节点链接、Clash YAML 或 sing-box JSON"
                  value={rawBody()}
                  onChange={({ value }) => rawBody.set(value)}
                  accessibilityLabel="节点 URI 或配置内容"
                />
              </If>
              <View class="flex-row items-center justify-between border-t border-border bg-muted/40 px-2.5 py-1">
                <Text
                  class="truncate text-[11px]"
                  classList={{
                    "text-bad": rawImportAnalysis().hasError,
                    "text-muted-foreground": !rawImportAnalysis().hasError,
                  }}
                >
                  {CONFIG_LANGUAGE_LABELS[rawImportLang()]} · {rawImportAnalysis().statusText}
                </Text>
                <Text class="shrink-0 font-mono text-[11px] text-muted-foreground">
                  {formatConfigMetrics(rawBody())}
                </Text>
              </View>
            </View>
            <View class="flex-row items-center justify-end gap-2">
              <If when={rawImportLang() === "json" || rawImportLang() === "yaml"}>
                <Btn
                  kind="outline"
                  size="sm"
                  onPress={() => {
                    const res = formatConfigText(rawBody(), rawImportLang());
                    if (res.ok) {
                      rawBody.set(res.value);
                      notify(res.note, "info");
                    } else {
                      notify(res.error, "err");
                    }
                  }}
                >
                  <Text class="text-xs text-foreground">格式化</Text>
                </Btn>
              </If>
              <Btn size="sm" disabled={importing()} onPress={submitRaw}>
                <Icon name="plus" size={13} color="primary-foreground" />
                <Text class="text-xs font-medium text-primary-foreground">解析并导入</Text>
              </Btn>
            </View>
          </View>
        </If>

        <If when={tab() === "new"}>
          <View class="flex-row flex-wrap items-center gap-2">
            <View class="h-9 flex-1 min-w-[180px] flex-row items-center rounded-lg border border-input bg-surface px-3">
              <Input
                class="h-9 flex-1 text-xs text-foreground placeholder:text-muted-foreground"
                value={rawName()}
                onChange={({ value }) => rawName.set(value)}
                accessibilityLabel="新本地配置名称"
                placeholder="新本地配置名称，例如：home-lab"
              />
            </View>
            <Select
              items={FORMAT_ITEMS}
              value={rawFormat()}
              onChange={({ value }) => rawFormat.set(value === "sing-box" ? "sing-box" : "Clash")}
              offset={4}
              popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
              itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
              trigger={
                <View class="h-9 w-36 flex-row items-center justify-between gap-2 rounded-lg border border-border bg-surface px-3">
                  <Text class="text-xs text-foreground">{rawFormat()}</Text>
                  <Icon name="chevronDown" size={13} color="muted-foreground" />
                </View>
              }
            />
            <Btn disabled={importing()} onPress={createLocal}>
              <Icon name="edit" size={13} color="primary-foreground" />
              <Text class="text-xs font-medium text-primary-foreground">创建并编辑</Text>
            </Btn>
          </View>
        </If>

        <View class="flex-row items-center justify-between gap-3 rounded-lg border border-border bg-surface px-3 py-2">
          <View class="min-w-0 flex-1 gap-0.5">
            <Text class="text-xs font-medium text-foreground">自动注入 Tailscale Endpoint</Text>
            <Text class="text-[11px] text-muted-foreground">
              导入 Clash 订阅并转为 sing-box 运行时，自动保留本机 Tailscale 节点与 100.64.0.0/10 路由
            </Text>
          </View>
          <Switch
            checked={injectTs()}
            onChange={({ checked }) => injectTs.set(checked)}
            accessibilityLabel="自动注入 Tailscale Endpoint"
            trackClass={SWITCH_TRACK}
            thumbClass={SWITCH_THUMB}
          />
        </View>
      </View>

      <View class="flex-row items-center justify-between px-0.5">
        <View class="flex-row items-center gap-2">
          <Text class="text-sm font-semibold text-foreground">我的订阅</Text>
          <Badge text={`${profiles().length} 个配置`} tone="slate" />
        </View>
        <Btn kind="outline" size="xs" onPress={updateAllProfiles}>
          <Icon name="refresh" size={12} color="muted-foreground" />
          <Text class="text-xs text-foreground">全部更新</Text>
        </Btn>
      </View>

      <If
        when={profiles().length > 0}
        else={
          <View class="items-center justify-center gap-2 rounded-xl border border-dashed border-border bg-card py-10">
            <Icon name="link" size={22} color="muted-foreground" />
            <Text class="text-sm font-medium text-foreground">暂无配置</Text>
            <Text class="text-xs text-muted-foreground">{isAndroid ? "请在上方导入订阅链接或选择本地配置文件" : "连接 nexa-core 后将加载已有配置，也可在上方直接导入订阅链接"}</Text>
          </View>
        }
      >
        <View class="grid gap-3.5" classList={{ "grid-cols-1": compact(), "grid-cols-2": !compact() }}>
        <Each of={profiles()} key={(p) => p.id}>
          {(item) => {
            const p = () => item();
            const isActive = () => activeProfile() === p().id;
            const pct = () => (p().total ? ((p().used ?? 0) / (p().total ?? 1)) * 100 : 0);
            const days = () => (p().expire ? Math.max(0, Math.ceil((p().expire! - now()) / 86400e3)) : 0);
            const busy = () => !!updatingProfile()[p().id];
            const formatLabel = () =>
              p().format === "Clash" && p().injectTailscale ? "Clash → sing-box" : p().format;

            return (
              <View
                class="gap-3 rounded-xl border bg-card p-4 shadow-xs"
                classList={{
                  "border-primary ring-2 ring-primary/10": isActive(),
                  "border-border hover:border-primary/40": !isActive(),
                }}
              >
                <View class="flex-row items-start justify-between gap-2">
                  <View
                    role="button"
                    onPress={() => {
                      if (!isActive()) activateProfile(p().id);
                    }}
                    class="min-w-0 flex-1 gap-1"
                  >
                    <View class="flex-row flex-wrap items-center gap-1.5">
                      <Icon
                        name={p().kind === "remote" ? "link" : "code"}
                        size={14}
                        color={isActive() ? "primary" : "muted-foreground"}
                      />
                      <Text class="text-sm font-semibold text-foreground">{p().name}</Text>
                      <Badge text={formatLabel()} tone="blue" />
                      <If when={isActive()}>
                        <Badge text="使用中" tone="green" solid />
                      </If>
                      <If when={p().injectTailscale}>
                        <Badge text="Tailscale" tone="sky" />
                      </If>
                    </View>
                    <Text class="truncate font-mono text-[11px] text-muted-foreground">
                      {p().url ?? "本地配置文件"}
                    </Text>
                  </View>
                </View>

                <If
                  when={p().kind === "remote"}
                  else={
                    <Text class="text-xs text-muted-foreground">
                      本地规则配置 · {p().nodes} 个节点 · 不消耗订阅流量配额
                    </Text>
                  }
                >
                  <View class="gap-1.5">
                    <View class="flex-row items-center justify-between">
                      <Text class="text-xs font-medium tabular-nums text-foreground">
                        {fmtBytes(p().used ?? 0)} / {fmtBytes(p().total ?? 0)}
                      </Text>
                      <Text class="text-xs font-medium tabular-nums text-muted-foreground">{Math.round(pct())}%</Text>
                    </View>
                    <Progress value={pct()} tone={pct() > 85 ? "amber" : "blue"} />
                  </View>
                </If>

                <View class="flex-row flex-wrap items-center gap-x-3 gap-y-1">
                  <Text class="text-[11px] text-muted-foreground">节点 {p().nodes}</Text>
                  <If when={!!p().expire}>
                    <Text class="text-[11px] text-muted-foreground">
                      到期 {fmtDate(p().expire ?? 0)}（剩 {days()} 天）
                    </Text>
                  </If>
                  <Text class="text-[11px] text-muted-foreground">更新于 {fmtAgo(now() - p().updated)}</Text>
                  <If when={!!p().autoUpdate}>
                    <Text class="text-[11px] text-muted-foreground">每 {fmtHours(p().autoUpdate ?? 24)}</Text>
                  </If>
                </View>

                <View class="flex-row flex-wrap items-center justify-between gap-2 border-t border-border pt-2.5">
                  <View class="flex-row items-center gap-1.5">
                    <If when={!isActive()}>
                      <Btn size="xs" onPress={() => activateProfile(p().id)}>
                        <Text class="text-xs font-medium text-primary-foreground">设为当前</Text>
                      </Btn>
                    </If>
                    <If when={p().kind === "remote"}>
                      <Btn kind="outline" size="xs" onPress={() => updateProfile(p().id)}>
                        <Icon name="refresh" size={12} color="muted-foreground" />
                        <Text class="text-xs text-foreground">{busy() ? "更新中…" : "更新"}</Text>
                      </Btn>
                    </If>
                    <Btn kind="outline" size="xs" onPress={() => openEditor(p().id)}>
                      <Icon name="edit" size={12} color="muted-foreground" />
                      <Text class="text-xs text-foreground">编辑</Text>
                    </Btn>
                  </View>

                  <View class="flex-row items-center gap-1">
                    <If when={p().kind === "remote"}>
                      <Btn
                        kind="ghost"
                        size="xs"
                        accessibilityLabel="复制订阅链接"
                        onPress={() => {
                          Clipboard.writeText(p().url ?? "");
                          notify("订阅链接已复制");
                        }}
                      >
                        <Icon name="copy" size={12} color="muted-foreground" />
                      </Btn>
                    </If>
                    <If when={!isActive()}>
                      <Btn
                        kind="ghost"
                        size="xs"
                        accessibilityLabel="删除配置"
                        onPress={() => removeProfile(p().id)}
                      >
                        <Icon name="trash" size={12} color="muted-foreground" />
                      </Btn>
                    </If>
                  </View>
                </View>
              </View>
            );
          }}
        </Each>
      </View>
      </If>

    </Scroll>
    <SideSheet
        open={!!editingProfile()}
        onClose={() => editingId.set(null)}
        title={`编辑配置 · ${editingProfile()?.name ?? ""}`}
        subtitle={`${editingProfile()?.format ?? ""} · ${editingProfile()?.nodes ?? 0} 个节点`}
        widthClass={wideDrawer() ? "w-[840px]" : "w-[620px]"}
        footer={
          <View class="flex-row items-center justify-end gap-2">
            <Btn kind="outline" size="sm" onPress={() => editingId.set(null)}>
              <Text class="text-xs text-foreground">取消</Text>
            </Btn>
            <Btn size="sm" disabled={saving()} onPress={saveEdits}>
              <Text class="text-xs font-medium text-primary-foreground">保存修改</Text>
            </Btn>
          </View>
        }
      >
        <View class="gap-3.5">
          <View class="gap-1.5">
            <Text class="text-xs font-medium text-muted-foreground">配置名称</Text>
            <View class="h-9 flex-row items-center rounded-lg border border-input bg-surface px-3">
              <Input class="h-9 flex-1 text-xs text-foreground" value={editName()} onChange={({ value }) => editName.set(value)} />
            </View>
          </View>

          <If when={editingProfile()?.kind === "remote"}>
            <View class="gap-1.5">
              <Text class="text-xs font-medium text-muted-foreground">订阅链接</Text>
              <View class="h-9 flex-row items-center rounded-lg border border-input bg-surface px-3">
                <Input
                  class="h-9 flex-1 font-mono text-xs text-foreground"
                  value={editUrl()}
                  onChange={({ value }) => editUrl.set(value)}
                />
              </View>
            </View>
          </If>

          <View class="grid grid-cols-2 gap-3">
            <View class="gap-1.5">
              <Text class="text-xs font-medium text-muted-foreground">自动更新频率</Text>
              <Select
                items={AUTO_UPDATE_ITEMS}
                value={editAutoUpdate()}
                onChange={({ value }) => value && editAutoUpdate.set(value)}
                offset={4}
                popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                itemClass="rounded-lg px-2.5 py-1.5 text-sm text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                trigger={
                  <View class="h-9 flex-row items-center justify-between rounded-lg border border-input bg-surface px-3">
                    <Text class="text-xs text-foreground">
                      {AUTO_UPDATE_ITEMS.find((x) => x.value === editAutoUpdate())?.title ?? "关闭"}
                    </Text>
                    <Icon name="chevronDown" size={13} color="muted-foreground" />
                  </View>
                }
              />
            </View>
            <View class="gap-1.5">
              <Text class="text-xs font-medium text-muted-foreground">请求 User-Agent</Text>
              <View class="h-9 flex-row items-center rounded-lg border border-input bg-surface px-3">
                <Input class="h-9 flex-1 font-mono text-xs text-foreground" value={editUa()} onChange={({ value }) => editUa.set(value)} />
              </View>
            </View>
          </View>

          <View class="flex-row items-center justify-between rounded-lg border border-border bg-surface px-3 py-2.5">
            <View class="min-w-0 flex-1 gap-0.5">
              <Text class="text-xs font-medium text-foreground">自动注入 Tailscale Endpoint</Text>
              <Text class="text-[11px] text-muted-foreground">保持 Tailnet 路由与出口节点可用</Text>
            </View>
            <Switch
              checked={editInjectTs()}
              onChange={({ checked }) => editInjectTs.set(checked)}
              trackClass={SWITCH_TRACK}
              thumbClass={SWITCH_THUMB}
            />
          </View>

          <View class="gap-1.5">
            <View class="flex-row flex-wrap items-center justify-between gap-2">
              <View class="h-7 flex-row items-center gap-0.5 rounded-lg border border-border bg-muted p-0.5">
                <View
                  role="button"
                  onPress={() => editorView.set("raw")}
                  class="h-5 items-center justify-center rounded-md px-2"
                  classList={{ "bg-card shadow-xs": editorView() === "raw" }}
                >
                  <Text
                    class="text-[11px] font-medium"
                    classList={{ "text-foreground": editorView() === "raw", "text-muted-foreground": editorView() !== "raw" }}
                  >
                    原始配置
                  </Text>
                </View>
                <View
                  role="button"
                  onPress={loadCompiled}
                  class="h-5 items-center justify-center rounded-md px-2"
                  classList={{ "bg-card shadow-xs": editorView() === "compiled" }}
                >
                  <Text
                    class="text-[11px] font-medium"
                    classList={{ "text-foreground": editorView() === "compiled", "text-muted-foreground": editorView() !== "compiled" }}
                  >
                    查看 sing-box 配置
                  </Text>
                </View>
              </View>
              <View class="flex-row flex-wrap items-center gap-1">
                <If
                  when={editorView() === "raw"}
                  else={<Badge text="JSON" tone="blue" />}
                >
                  <Select
                    items={CONFIG_LANGUAGE_ITEMS}
                    value={langChoice()}
                    onChange={({ value }) => {
                      if (value) langChoice.set(value as ConfigLanguageChoice);
                    }}
                    offset={4}
                    popupClass="rounded-xl border border-border bg-popover p-1 shadow-lg"
                    itemClass="rounded-lg px-2.5 py-1.5 text-xs text-popover-foreground focus:bg-accent focus:text-accent-foreground"
                    trigger={
                      <View class="h-6 flex-row items-center gap-1 rounded-md border border-border bg-surface px-2">
                        <Text class="text-[11px] font-medium text-foreground">
                          {langChoice() === "auto"
                            ? `自动 · ${CONFIG_LANGUAGE_LABELS[activeEditorLang()]}`
                            : CONFIG_LANGUAGE_LABELS[activeEditorLang()]}
                        </Text>
                        <Icon name="chevronDown" size={11} color="muted-foreground" />
                      </View>
                    }
                  />
                </If>
                <If when={editorView() === "raw" && (activeEditorLang() === "json" || activeEditorLang() === "yaml")}>
                  <Btn kind="ghost" size="xs" onPress={formatEditingConfig}>
                    <Text class="text-xs text-muted-foreground">格式化</Text>
                  </Btn>
                </If>
                <If when={!nativeRaw()}>
                  <Btn kind="ghost" size="xs" onPress={() => findOpen.set(!findOpen())}>
                    <Text class="text-xs text-muted-foreground">查找</Text>
                  </Btn>
                  <Btn kind="ghost" size="xs" onPress={() => wrapLines.set(!wrapLines())}>
                    <Text class="text-xs text-muted-foreground">{wrapLines() ? "自动换行" : "不换行"}</Text>
                  </Btn>
                </If>
                <If when={!compact()}>
                  <Btn kind="ghost" size="xs" onPress={() => wideDrawer.set(!wideDrawer())}>
                    <Text class="text-xs text-muted-foreground">{wideDrawer() ? "窄屏" : "加宽"}</Text>
                  </Btn>
                </If>
                <Btn
                  kind="ghost"
                  size="xs"
                  onPress={() => {
                    Clipboard.writeText(activeEditorText());
                    notify("已复制配置内容");
                  }}
                >
                  <Icon name="copy" size={12} color="muted-foreground" />
                  <Text class="text-xs text-muted-foreground">复制</Text>
                </Btn>
              </View>
            </View>
            <If when={!nativeRaw() && findOpen()}>
              <View class="flex-row items-center gap-1.5 rounded-lg border border-input bg-surface px-2.5 py-1.5">
                <Input
                  class="h-6 flex-1 font-mono text-xs text-foreground placeholder:text-muted-foreground"
                  value={findQuery()}
                  onChange={({ value }) => findQuery.set(value)}
                  onSubmit={() => activeEditorRef?.run("findNext")}
                  placeholder="在配置中搜索关键字…"
                  accessibilityLabel="配置查找关键字"
                />
                <Text class="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {findQuery()
                    ? findCount() > 0
                      ? `${(findCurrent() ?? 0) + 1}/${findCount()}`
                      : "0/0"
                    : ""}
                </Text>
                <Btn kind="ghost" size="xs" onPress={() => activeEditorRef?.run("findPrevious")}>
                  <Text class="text-xs text-muted-foreground">上一个</Text>
                </Btn>
                <Btn kind="ghost" size="xs" onPress={() => activeEditorRef?.run("findNext")}>
                  <Text class="text-xs text-muted-foreground">下一个</Text>
                </Btn>
                <Btn
                  kind="ghost"
                  size="xs"
                  onPress={() => {
                    findOpen.set(false);
                    findQuery.set("");
                  }}
                >
                  <Icon name="x" size={12} color="muted-foreground" />
                </Btn>
              </View>
            </If>
            <View class="w-full overflow-hidden rounded-lg border border-input bg-surface">
              <View class={wideDrawer() ? "h-[460px] w-full" : "h-[380px] w-full"}>
                <If
                  when={editorView() === "raw"}
                  else={
                    <Editor
                      ref={(r) => {
                        activeEditorRef = r;
                      }}
                      class="h-full w-full"
                      value={compiledText()}
                      language="json"
                      decorations={activeAnalysis().decorations}
                      diagnostics={activeAnalysis().diagnostics}
                      search={findOpen() && findQuery() ? { query: findQuery() } : null}
                      onSearchChange={({ result }) => {
                        findCount.set(result.count);
                        findCurrent.set(result.current ?? null);
                      }}
                      readOnly
                      highlighting
                      lineNumbers
                      folding
                      softWrap={wrapLines()}
                      tabSize={2}
                      fontSize={12}
                      lineHeight={18}
                      scrollBeyondLastLine={false}
                      accessibilityLabel="sing-box 配置预览"
                    />
                  }
                >
                  <If when={isAndroid} else={
                    <Editor
                      ref={(r) => {
                        activeEditorRef = r;
                      }}
                      class="h-full w-full"
                      value={editRaw()}
                      onChange={({ value }) => editRaw.set(value)}
                      language={toEditorSyntaxLanguage(activeEditorLang())}
                      decorations={activeAnalysis().decorations}
                      diagnostics={activeAnalysis().diagnostics}
                      search={findOpen() && findQuery() ? { query: findQuery() } : null}
                      onSearchChange={({ result }) => {
                        findCount.set(result.count);
                        findCurrent.set(result.current ?? null);
                      }}
                      highlighting
                      lineNumbers
                      folding
                      autoClose
                      autoIndent
                      indentGuides
                      softWrap={wrapLines()}
                      tabSize={2}
                      fontSize={12}
                      lineHeight={18}
                      scrollBeyondLastLine={false}
                      accessibilityLabel="原始配置编辑器"
                    />
                  }>
                    <Input
                      class="h-full w-full p-2 font-mono text-xs text-foreground"
                      multiline
                      autoCapitalize="none"
                      autoCorrect={false}
                      value={editRaw()}
                      onChange={({ value }) => editRaw.set(value)}
                      accessibilityLabel="原始配置编辑器"
                    />
                  </If>
                </If>
              </View>
              <View class="flex-row items-center justify-between gap-2 border-t border-border bg-muted/40 px-3 py-1.5">
                <Text
                  class="min-w-0 flex-1 truncate text-[11px]"
                  classList={{
                    "text-bad": activeAnalysis().hasError,
                    "text-good": !activeAnalysis().hasError && activeAnalysis().diagnostics.length === 0 && !!activeEditorText().trim(),
                    "text-warn": !activeAnalysis().hasError && activeAnalysis().diagnostics.length > 0,
                    "text-muted-foreground": !activeEditorText().trim(),
                  }}
                >
                  {activeAnalysis().hasError ? "✕ " : activeAnalysis().diagnostics.length === 0 && activeEditorText().trim() ? "✓ " : "⚠ "}
                  {activeAnalysis().statusText}
                </Text>
                <Text class="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                  {formatConfigMetrics(activeEditorText())}
                </Text>
              </View>
            </View>
          </View>
        </View>
    </SideSheet>
    </>
  );
}
