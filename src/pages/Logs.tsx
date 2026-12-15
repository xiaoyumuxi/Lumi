import { Clipboard, Scroll, Text, View, colorScheme, computed, signal } from "nsh";
import { Input } from "nsh/base";
import { Icon } from "../icons";
import { Btn, isCompact } from "../ui";
import { clearLogs, fmtClock, logs, logsPaused, notify, type Level } from "../store";

const LEVELS = ["全部", "INFO", "WARN", "ERROR", "DEBUG"] as const;
type LevelFilter = (typeof LEVELS)[number];

const CONN_COLORS_LIGHT = ["#16a34a", "#0284c7", "#9333ea", "#d97706", "#db2777", "#0891b2"];
const CONN_COLORS_DARK = ["#34d399", "#38bdf8", "#c084fc", "#fbbf24", "#f472b6", "#22d3ee"];

function connColor(connId: number): string {
  const palette = colorScheme() === "dark" ? CONN_COLORS_DARK : CONN_COLORS_LIGHT;
  return palette[Math.abs(connId) % palette.length];
}

function levelLabel(level: Level): string {
  if (level === "DEBUG") return "DEBG";
  if (level === "ERROR") return "ERRO";
  return level;
}

export function Logs() {
  const level = signal<LevelFilter>("全部");
  const q = signal("");

  const rows = computed(() => {
    const lv = level();
    const query = q().trim().toLowerCase();
    const xs = logs().filter((l) => {
      if (lv !== "全部" && l.level !== lv) return false;
      if (!query) return true;
      return (
        l.text.toLowerCase().includes(query) ||
        l.tag.toLowerCase().includes(query) ||
        l.level.toLowerCase().includes(query) ||
        String(l.connId).includes(query)
      );
    });
    return xs.slice().reverse();
  });

  const copyVisible = () => {
    const lines = rows()
      .slice(0, 100)
      .map((l) => `${fmtClock(l.time)} ${l.level}[${l.seq}] [${l.connId} ${l.elapsedMs}ms] ${l.tag}: ${l.text}`)
      .join("\n");
    Clipboard.writeText(lines);
    notify(`已复制 ${Math.min(rows().length, 100)} 条日志`);
  };

  const compact = () => isCompact();

  return (
    <View class="flex-1 min-h-0 flex-col gap-3" classList={{ "px-3.5 py-3": compact(), "px-5 py-4": !compact() }}>
      <View class="flex-row flex-wrap items-center gap-2">
        <View class="h-8 flex-row items-center gap-0.5 rounded-lg border border-border bg-card p-0.5">
          <Each of={LEVELS} key={(l) => l}>
            {(item) => {
              const active = () => level() === item();
              return (
                <View
                  role="button"
                  onPress={() => level.set(item())}
                  class="h-6 items-center justify-center rounded-md px-2.5"
                  classList={{
                    "bg-primary": active(),
                    "hover:bg-surface": !active(),
                  }}
                >
                  <Text
                    class="text-xs font-medium"
                    classList={{
                      "text-primary-foreground": active(),
                      "text-muted-foreground": !active(),
                    }}
                  >
                    {item()}
                  </Text>
                </View>
              );
            }}
          </Each>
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
            placeholder="搜索日志、标签或连接 ID"
            accessibilityLabel="搜索日志"
          />
        </View>

        <If when={!compact()}>
          <Text class="text-xs tabular-nums text-muted-foreground">
            {rows().length} / {logs().length} 条 · 最新在上
          </Text>
        </If>

        <View class="flex-1" />

        <Btn kind="outline" size="sm" onPress={() => logsPaused.update((p) => !p)}>
          <Icon name={logsPaused() ? "play" : "pause"} size={12} color="muted-foreground" />
          <Text class="text-xs text-foreground">{logsPaused() ? "继续" : "暂停"}</Text>
        </Btn>

        <Btn kind="outline" size="sm" onPress={copyVisible} disabled={rows().length === 0}>
          <Icon name="copy" size={12} color="muted-foreground" />
          <Text class="text-xs text-foreground">复制</Text>
        </Btn>

        <Btn kind="ghost" size="sm" onPress={clearLogs}>
          <Icon name="trash" size={12} color="muted-foreground" />
          <Text class="text-xs text-muted-foreground">清空</Text>
        </Btn>
      </View>

      <Scroll
        class="flex-1 min-h-0 overflow-hidden rounded-xl border border-border bg-card shadow-xs"
        contentClass="py-2"
      >
        <Each of={rows()} key={(l) => l.id}>
          {(item) => {
            const l = () => item();
            return (
              <View class="flex-row flex-wrap items-baseline gap-1.5 px-4 py-1 hover:bg-surface/60">
                <If when={!compact()}>
                  <Text class="w-16 shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {fmtClock(l().time)}
                  </Text>
                </If>
                <Text
                  class="font-mono text-xs font-semibold"
                  classList={{
                    "text-primary": l().level === "INFO",
                    "text-warn": l().level === "WARN",
                    "text-bad": l().level === "ERROR",
                    "text-muted-foreground": l().level === "DEBUG",
                  }}
                >
                  {levelLabel(l().level)}
                </Text>
                <Text class="font-mono text-xs tabular-nums text-muted-foreground">[{l().seq}]</Text>
                <Text
                  class="font-mono text-xs font-medium tabular-nums"
                  style={{ color: connColor(l().connId) }}
                >
                  [{l().connId} {l().elapsedMs}ms]
                </Text>
                <Text class="font-mono text-xs font-medium text-muted-foreground">{l().tag}:</Text>
                <Text class="font-mono text-xs text-foreground">{l().text}</Text>
              </View>
            );
          }}
        </Each>

        <If when={rows().length === 0}>
          <View class="items-center gap-1 py-16">
            <Text class="text-sm text-muted-foreground">没有匹配的日志</Text>
            <Text class="text-xs text-muted-foreground">
              {logs().length === 0 ? "日志已清空，新的内核输出会出现在这里" : "试试调整级别或搜索词"}
            </Text>
          </View>
        </If>
      </Scroll>
    </View>
  );
}
