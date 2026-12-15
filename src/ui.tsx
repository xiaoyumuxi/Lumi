import { Scroll, Text, View, windowSize } from "nsh";
import type { JSX } from "nsh";
import { Sheet } from "nsh/base";
import { Icon, type IconName } from "./icons";
import { delays, testing, type Proto } from "./store";

export type Tone = "blue" | "green" | "amber" | "red" | "sky" | "violet" | "slate";

export const SWITCH_TRACK = "h-5 w-9 rounded-full bg-input p-0.5 transition-colors checked:bg-primary";
export const SWITCH_THUMB = "size-4 rounded-full bg-primary-foreground shadow-xs transition-transform checked:translate-x-4";

export const isCompact = () => windowSize().width < 760;

const REGION: Record<string, string> = {
  HK: "香港",
  TW: "台湾",
  JP: "日本",
  SG: "新加坡",
  US: "美国",
  UK: "英国",
  DE: "德国",
  TS: "Tailscale",
  AUTO: "自动",
  SEL: "选择",
  "—": "本机",
};

export function regionLabel(code: string | undefined): string {
  return (code && REGION[code]) || code || "—";
}

/** Compact section header for cards and panels. */
export function SectionHeader(props: {
  icon: IconName;
  title: string;
  subtitle?: string;
  iconColor?: string;
  right?: JSX.Element;
}) {
  return (
    <View class="flex-row items-center justify-between gap-2 overflow-hidden">
      <View class="min-w-0 flex-1 flex-row items-center gap-2 overflow-hidden">
        <Icon name={props.icon} size={15} color={props.iconColor ?? "primary"} />
        <View class="min-w-0 flex-1 flex-row items-baseline gap-2 overflow-hidden">
          <Text class="shrink-0 text-[13px] font-semibold text-foreground">{props.title}</Text>
          {props.subtitle ? (
            <Text class="min-w-0 flex-1 overflow-hidden line-clamp-1 truncate text-xs text-muted-foreground">
              {props.subtitle}
            </Text>
          ) : null}
        </View>
      </View>
      {props.right ? <View class="shrink-0">{props.right}</View> : null}
    </View>
  );
}

export function Badge(props: { text: string; tone?: Tone; solid?: boolean }) {
  const tone = () => props.tone ?? "slate";
  const solid = () => !!props.solid;
  return (
    <View
      class="shrink-0 items-center justify-center rounded-md px-2 py-0.5"
      classList={{
        "bg-primary": solid() && tone() === "blue",
        "bg-good": solid() && tone() === "green",
        "bg-warn": solid() && tone() === "amber",
        "bg-bad": solid() && tone() === "red",
        "bg-chart-5": solid() && tone() === "sky",
        "bg-chart-4": solid() && tone() === "violet",
        "bg-secondary": solid() && tone() === "slate",
        "bg-primary/10": !solid() && tone() === "blue",
        "bg-good/10": !solid() && tone() === "green",
        "bg-warn/10": !solid() && tone() === "amber",
        "bg-bad/10": !solid() && tone() === "red",
        "bg-chart-5/10": !solid() && tone() === "sky",
        "bg-chart-4/10": !solid() && tone() === "violet",
        "bg-muted": !solid() && tone() === "slate",
      }}
    >
      <Text
        class="text-[11px] font-medium"
        classList={{
          "text-primary-foreground": solid() && tone() !== "slate",
          "text-secondary-foreground": solid() && tone() === "slate",
          "text-primary": !solid() && tone() === "blue",
          "text-good": !solid() && tone() === "green",
          "text-warn": !solid() && tone() === "amber",
          "text-bad": !solid() && tone() === "red",
          "text-chart-5": !solid() && tone() === "sky",
          "text-chart-4": !solid() && tone() === "violet",
          "text-muted-foreground": !solid() && tone() === "slate",
        }}
      >
        {props.text}
      </Text>
    </View>
  );
}

export function ProtoTag(props: { proto: Proto | undefined }) {
  const p = () => props.proto ?? "Direct";
  const isOther = () =>
    p() !== "Hysteria2" &&
    p() !== "VLESS" &&
    p() !== "Trojan" &&
    p() !== "Shadowsocks" &&
    p() !== "Tailscale" &&
    p() !== "TUIC" &&
    p() !== "VMess" &&
    p() !== "Group";
  return (
    <View
      class="shrink-0 items-center justify-center rounded-md px-1.5 py-0.5"
      classList={{
        "bg-chart-4/12": p() === "Hysteria2",
        "bg-primary/12": p() === "VLESS",
        "bg-warn/12": p() === "Trojan",
        "bg-good/12": p() === "Shadowsocks" || p() === "Tailscale",
        "bg-chart-5/12": p() === "TUIC",
        "bg-chart-3/12": p() === "VMess",
        "bg-secondary": p() === "Group",
        "bg-muted": isOther(),
      }}
    >
      <Text
        class="text-[11px] font-medium"
        classList={{
          "text-chart-4": p() === "Hysteria2",
          "text-primary": p() === "VLESS",
          "text-warn": p() === "Trojan",
          "text-good": p() === "Shadowsocks" || p() === "Tailscale",
          "text-chart-5": p() === "TUIC",
          "text-chart-3": p() === "VMess",
          "text-secondary-foreground": p() === "Group",
          "text-muted-foreground": isOther(),
        }}
      >
        {p()}
      </Text>
    </View>
  );
}

export function Btn(props: {
  children?: JSX.Element;
  onPress?: () => void;
  kind?: "primary" | "outline" | "ghost" | "danger";
  size?: "xs" | "sm" | "md";
  disabled?: boolean;
  accessibilityLabel?: string;
  class?: string;
}) {
  return (
    <View
      role="button"
      accessibilityLabel={props.accessibilityLabel}
      onPress={() => {
        if (!props.disabled) props.onPress?.();
      }}
      class={props.class ?? ""}
      classList={{
        "flex-row items-center justify-center gap-1.5 rounded-lg font-medium active:opacity-75": true,
        "bg-primary text-primary-foreground shadow-xs hover:bg-primary/90": (props.kind ?? "primary") === "primary",
        "border border-border bg-card text-foreground hover:bg-surface": props.kind === "outline",
        "text-muted-foreground hover:bg-muted hover:text-foreground": props.kind === "ghost",
        "border border-destructive/20 bg-destructive/10 text-destructive hover:bg-destructive/15": props.kind === "danger",
        "h-7 px-2.5": props.size === "xs",
        "h-8 px-3": props.size === "sm",
        "h-9 px-3.5": !props.size || props.size === "md",
        "opacity-50": !!props.disabled,
      }}
    >
      {props.children}
    </View>
  );
}

export function Progress(props: { value: number; tone?: Tone }) {
  return (
    <View class="h-1.5 w-full overflow-hidden rounded-full bg-muted">
      <View
        class="h-full rounded-full"
        classList={{
          "bg-primary": !props.tone || props.tone === "blue",
          "bg-good": props.tone === "green",
          "bg-warn": props.tone === "amber",
          "bg-bad": props.tone === "red",
          "bg-chart-5": props.tone === "sky",
          "bg-chart-4": props.tone === "violet",
          "bg-muted-foreground": props.tone === "slate",
        }}
        style={{ width: `${Math.max(0, Math.min(100, props.value))}%` }}
      />
    </View>
  );
}

export function Divider() {
  return <View class="h-px w-full bg-border" />;
}

/** A small stat tile: label on top, value, optional sub line. */
export function MiniStat(props: { label: string; value: string; sub?: string }) {
  return (
    <View class="gap-0.5 rounded-xl border border-border bg-surface px-3 py-2.5">
      <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      <Text class="truncate text-sm font-semibold text-foreground">{props.value}</Text>
      {props.sub ? <Text class="truncate font-mono text-[11px] text-muted-foreground">{props.sub}</Text> : null}
    </View>
  );
}

/** Latency pill for a proxy node: green / amber / red by ms, "超时", or "未测". */
export function DelayPill(props: { name: string; onPress?: () => void }) {
  const busy = () => !!testing()[props.name];
  const d = () => delays()[props.name];
  const tier = () => {
    const x = d();
    if (x === undefined) return "none";
    if (x === 0) return "dead";
    if (x < 100) return "good";
    if (x < 220) return "mid";
    return "slow";
  };
  return (
    <View
      role={props.onPress ? "button" : undefined}
      accessibilityLabel={props.onPress ? `测试 ${props.name} 延迟` : undefined}
      onPress={props.onPress}
      class="h-6 shrink-0 items-center justify-center rounded-md px-2"
      classList={{
        "hover:ring-1 hover:ring-primary/40": !!props.onPress,
        "bg-muted": busy() || tier() === "none",
        "bg-good/12": !busy() && tier() === "good",
        "bg-warn/12": !busy() && tier() === "mid",
        "bg-bad/12": !busy() && (tier() === "slow" || tier() === "dead"),
      }}
    >
      <Text
        class="text-[11px] font-medium tabular-nums"
        classList={{
          "text-muted-foreground": busy() || tier() === "none",
          "text-good": !busy() && tier() === "good",
          "text-warn": !busy() && tier() === "mid",
          "text-bad": !busy() && (tier() === "slow" || tier() === "dead"),
        }}
      >
        {busy() ? "测速…" : d() === undefined ? "未测" : d() === 0 ? "超时" : `${d()} ms`}
      </Text>
    </View>
  );
}

/** Responsive drawer: right panel on desktop, bottom sheet on phone/compact viewport. */
export function SideSheet(props: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  widthClass?: string;
  footer?: JSX.Element;
  children?: JSX.Element;
}) {
  return (
    <Sheet
      open={props.open}
      side={isCompact() ? "bottom" : "right"}
      closeOnEscape
      closeOnBackdropPress
      closeOnSwipe={isCompact()}
      accessibilityLabel={props.title}
      onOpenChange={({ open }) => {
        if (!open) props.onClose();
      }}
      backdropClass="bg-foreground/25"
      popupClass={
        isCompact()
          ? "max-h-[88%] w-full flex-col overflow-hidden rounded-t-2xl border-t border-border bg-card shadow-2xl"
          : `${props.widthClass ?? "w-[460px]"} max-w-full h-full flex-col overflow-hidden border-l border-border bg-card shadow-2xl`
      }
      footer={props.footer}
      footerClass="border-t border-border bg-card px-5 py-3"
    >
      <View class="flex-1 min-h-0 flex-col">
        <View class="shrink-0 flex-row items-center justify-between gap-3 border-b border-border px-5 py-3.5">
          <View class="min-w-0 flex-1 gap-0.5">
            <Text class="truncate text-sm font-semibold text-foreground">{props.title}</Text>
            {props.subtitle ? <Text class="truncate text-xs text-muted-foreground">{props.subtitle}</Text> : null}
          </View>
          <View
            role="button"
            accessibilityLabel="关闭"
            onPress={props.onClose}
            class="size-7 items-center justify-center rounded-lg bg-muted hover:bg-secondary"
          >
            <Icon name="x" size={14} color="muted-foreground" />
          </View>
        </View>
        <Scroll class="flex-1 min-h-0" contentClass="gap-4 p-5">
          {props.children}
        </Scroll>
      </View>
    </Sheet>
  );
}
