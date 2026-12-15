import type { ApiTailscalePing, TransportPolicy } from "../api";

export const transportItems: { value: TransportPolicy; title: string }[] = [
  { value: "auto", title: "自动" },
  { value: "direct-preferred", title: "优先直连" },
  { value: "direct-only", title: "仅直连（严格）" },
  { value: "relay-preferred", title: "优先中继" },
  { value: "relay-only", title: "仅中继（严格）" },
];

export function validDerpUrl(value: string) {
  if (!value) return true;
  // Check the raw authority before URL normalizes paths, credentials or ports.
  const match = /^https:\/\/(\[[\da-f:.]+\]|[a-z\d.-]+)(?::(\d+))?$/i.exec(value);
  if (!match || (match[2] && Number(match[2]) === 0)) return false;
  const host = match[1];
  if (!host.startsWith("[") && (host.length > 253 || host.split(".").some(label =>
    !label || label.length > 63 || label.startsWith("-") || label.endsWith("-")))) return false;
  return URL.canParse(value);
}

export function pingDetails(res: ApiTailscalePing) {
  if (res.error) throw new Error(res.error);
  if (!Number.isFinite(res.latencyMs) || res.latencyMs < 0) throw new Error("无效的探测延迟");
  const id = res.derpRegionId;
  const region = [res.derpRegionCode?.trim(), id && id > 0 ? `#${id}` : ""].filter(Boolean).join(" ");
  // Only infer a path for legacy responses; non-direct alone doesn't imply DERP.
  const path = res.path ?? (res.isDirect === true ? "direct" : region ? "derp" : "unknown");
  const via = path === "direct" ? "P2P 直连" : path === "peer-relay" ? "Peer Relay"
    : path === "derp" ? `DERP ${region || "地区未知"}` : "链路未知";
  return { via, rtt: Math.round(res.latencyMs * 10) / 10 };
}
