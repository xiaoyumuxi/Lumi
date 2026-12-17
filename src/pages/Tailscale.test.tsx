import { expect, open, test } from "nsh/test";
import { pingDetails, transportItems, validDerpUrl } from "./Transport";

test("Rust system link is explicit, works with stopped proxy and never exposes embedded controls", async () => {
  const sent: unknown[] = [];
  const st = { provider: "system", available: true, enabled: false, backendState: "Stopped", peers: [{name: "Laptop", ip: "100.64.0.8", online: true, stableId: "demo"}] };
  const app = await open("../../App.tsx", {width: 1060, height: 880, platform: "macos", clock: {}, network: {
    "*/api/v1/status": { body: {coreState: "stopped", supervisor: "lumi-rust"} },
    "*/api/v1/tailscale/status": {body: st},
    "PATCH */api/v1/tailscale/config": ({body}) => {
      const patch = JSON.parse(body!); sent.push(patch);
      st.enabled = patch.enabled; st.backendState = st.enabled ? "Running" : "Stopped";
      return {body: st};
    },
  }});
  await app.clock!.runFor(300);
  await app.press("label:Tailscale");
  expect(app.texts()).toContain("开启联动");
  expect(app.texts()).not.toContain("传输策略");
  await app.press("开启联动");
  await app.clock!.runFor(250);
  expect(app.texts()).toContain("Laptop");
  await app.press("关闭联动");
  await app.clock!.runFor(250);
  expect(app.texts()).not.toContain("Laptop");
  expect(sent).toEqual([{enabled:true},{enabled:false}]);
});

test("Tailscale distinguishes explicit and legacy ping paths", () => {
  const ping = { latencyMs: 3, isDirect: false };
  expect(pingDetails(ping).via).toBe("链路未知");
  expect(pingDetails({ ...ping, isDirect: true }).via).toBe("P2P 直连");
  expect(pingDetails({ ...ping, derpRegionCode: "sin" }).via).toBe("DERP sin");
  expect(pingDetails({ ...ping, path: "derp", derpRegionId: 4 }).via).toBe("DERP #4");
  expect(pingDetails({ ...ping, path: "peer-relay", isDirect: true }).via).toBe("Peer Relay");
  expect(pingDetails({ ...ping, path: "unknown", derpRegionCode: "sin" }).via).toBe("链路未知");
  expect(() => pingDetails({ ...ping, error: "timeout" })).toThrow();
});

test("DERP accepts only empty or HTTPS authority", () => {
  expect(transportItems.map(item => item.value)).toEqual(["auto", "direct-preferred", "direct-only", "relay-preferred", "relay-only"]);
  for (const url of ["", "https://host", "https://example.com:8443", "https://[::1]:443"]) expect(validDerpUrl(url)).toBe(true);
  for (const url of ["http://host", "https://", "https://a:b@host", "https://host/", "https://host/path", "https://host?", "https://host#x", "https://a b", "https://host:0", "https://host:65536"]) expect(validDerpUrl(url)).toBe(false);
});

test("supported DERP saves only the edited URL and preserves a draft across polls", async () => {
  const patches: unknown[] = [];
  const status = { enabled: true, backendState: "Running", peers: [], transportSupported: true,
    customDerpSupported: true, config: { transportPolicy: "relay-only", customDerpUrl: "" } };
  const app = await open("../../App.tsx", {
    width: 1240, height: 1400, platform: "macos", clock: {}, network: {
      "*/api/v1/status": { body: { coreState: "running" } },
      "*/api/v1/tailscale/status": { body: status },
      "PATCH */api/v1/tailscale/config": ({ body }) => {
        const patch = JSON.parse(body!);
        patches.push(patch);
        Object.assign(status.config, patch);
        return { body: status };
      },
    },
  });
  await app.clock!.runFor(200);
  await app.press("label:Tailscale");
  expect(app.texts()).toContain("仅中继（严格）");
  const customDerpUrl = "https://relay.example.org:8443";
  await app.type("label:首选 DERP URL", customDerpUrl);
  await app.clock!.runFor(3000);
  await app.press("保存");
  await app.clock!.runFor(200);
  expect(patches).toEqual([{ customDerpUrl }]);
});

test("exit binding saves stable IDs together without changing the global policy", async () => {
  const patches: unknown[] = [];
  const status = { enabled: true, backendState: "Running", exitRelaySupported: true, transportSupported: true,
    config: { exitNode: "", transportPolicy: "relay-only" }, peers: [
      { stableId: "local", self: true, name: "Local", ip: "100.64.0.1" },
      { stableId: "nTokyo", name: "Tokyo", ip: "100.64.0.4", exitNodeOption: true },
      { stableId: "nAli", name: "Ali", ip: "100.64.0.5" },
    ] };
  const app = await open("../../App.tsx", {
    width: 1240, height: 1400, platform: "macos", clock: {}, network: {
      "*/api/v1/status": { body: { coreState: "running" } },
      "*/api/v1/tailscale/status": { body: status },
      "PATCH */api/v1/tailscale/config": ({ body }) => {
        const patch = JSON.parse(body!);
        patches.push(patch);
        Object.assign(status.config, patch);
        return { body: status };
      },
    },
  });
  await app.clock!.runFor(200);
  await app.press("label:Tailscale");
  expect(app.texts()).toContain("未指定中继");
  expect(app.texts().includes("选择待绑定出口")).toBe(false);
  await app.press("label:指定中继开关");
  expect(patches).toEqual([]);
  await app.press("选择待绑定出口");
  await app.press("Tokyo · 100.64.0.4");
  expect(patches).toEqual([]);
  await app.press("选择并绑定中继");
  await app.press("Ali · 100.64.0.5");
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("已绑定：Tokyo → Ali");
  expect(app.texts()).toContain("仅中继（严格）");
  await app.press("label:指定中继开关");
  await app.clock!.runFor(200);
  expect(patches).toEqual([{ exitNode: "100.64.0.4", pinnedExitId: "nTokyo", exitRelayId: "nAli" }, { pinnedExitId: "", exitRelayId: "" }]);
});

test("exit probes follow actual exit, reject stale results and stop off page", async () => {
  const targets: string[] = [];
  let ip = "100.64.0.2";
  const app = await open("../../App.tsx", {
    width: 1240, height: 940, platform: "macos", clock: {}, network: {
      "*/api/v1/status": { body: { coreState: "running" } },
      "*/api/v1/tailscale/status": () => ({ body: { enabled: true, backendState: "Running", peers: [],
        config: { exitNode: "100.64.0.1" }, exitNode: { ip } } }),
      "POST */api/v1/tailscale/ping": req => {
        targets.push(JSON.parse(req.body!).target);
        if (targets.length === 1) return { delay: 4000, body: { path: "direct", latencyMs: 1 } };
        if (targets.length === 3) return { body: { error: "timeout" } };
        return { body: { path: "derp", derpRegionCode: "sin", derpRegionId: 3, latencyMs: 12 } };
      },
    },
  });
  await app.clock!.runFor(200);
  expect(targets.length).toBe(0);
  await app.press("label:Tailscale");
  await app.clock!.runFor(300);
  expect(app.texts()).toContain("当前核心不支持传输策略");
  expect(app.texts()).toContain("当前核心不支持自定义 DERP");
  ip = "100.64.0.3";
  await app.clock!.runFor(5000);
  expect(targets).toEqual(["100.64.0.2", ip]);
  expect(app.texts().join(" ")).toContain("DERP sin #3 · 12 ms · 采样");
  await app.press("刷新链路");
  await app.clock!.runFor(200);
  expect(app.texts().join(" ")).toContain("探测失败：timeout");
  await app.clock!.runFor(31000);
  expect(targets.length).toBe(4);
  await app.setLifecycle("background");
  await app.clock!.runFor(31000);
  expect(targets.length).toBe(4);
  await app.setLifecycle("active");
  await app.clock!.runFor(300);
  await app.press("label:节点");
  await app.clock!.runFor(31000);
  expect(targets.length).toBe(5);
});
