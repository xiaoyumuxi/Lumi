import { expect, open, test } from "nsh/test";

test("opens desktop dashboard in honest offline state with zero mock data", async () => {
  const app = await open("./App.tsx", { width: 1240, height: 800, platform: "macos" });
  const texts = app.texts();
  expect(texts).toContain("仪表");
  expect(texts).toContain("Tailscale");
  expect(texts).toContain("节点");
  expect(texts).toContain("上传");
  expect(texts).toContain("下载");
  expect(texts).toContain("未连接核心");
  expect(texts).toContain("暂无活动连接");
  expect(texts).not.toContain("香港 HKT 01");
  expect(texts).toContain("检查连接");
  expect(texts.join(" ")).toContain("检查连接不会启动进程");
  expect(texts).not.toContain("test-device");
});

test("status warnings survive navigation and clear with stale devices on disconnect", async () => {
  let online = true;
  const app = await open("./App.tsx", {
    width: 1240, height: 800, platform: "windows", clock: {},
    network: {
      "*/api/v1/status": () => online
        ? { body: { coreState: "running", warnings: ["代理未生效", "代理未生效", "", "检查权限"] } }
        : { error: "daemon unavailable" },
      "*/api/v1/tailscale/status": { body: {
        enabled: true, backendState: "Running", peers: [{ name: "test-device", online: true }],
      } },
    },
  });
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("警告：代理未生效；检查权限");
  await app.press("label:Tailscale");
  expect(app.texts()).toContain("警告：代理未生效；检查权限");
  expect(app.texts()).toContain("test-device");
  online = false;
  await app.clock!.runFor(3000);
  expect(app.texts()).not.toContain("test-device");
  expect(app.texts()).not.toContain("警告：代理未生效；检查权限");
  expect(app.texts()).toContain("暂无设备");
  expect(app.texts()).toContain("检查连接");
});

test("worker endpoint failures do not mark the daemon offline", async () => {
  const app = await open("./App.tsx", {
    width: 1240, height: 800, platform: "macos", clock: {},
    network: { "*/api/v1/status": { body: { coreState: "stopped" } } },
  });
  await app.clock!.runFor(3000);
  expect(app.texts()).not.toContain("检查连接");
  expect(app.texts()).not.toContain("未连接核心");
});

test("opens mobile android layout", async () => {
  const app = await open("./App.tsx", { width: 390, height: 844, platform: "android" });
  const texts = app.texts();
  expect(texts).toContain("仪表");
  expect(texts).toContain("节点");
  expect(texts).toContain("订阅");
  expect(texts).toContain("Tailscale");
  expect(texts).toContain("更多");
  expect(texts).not.toContain("香港 HKT 01");
});

test("only a reported remote exit is marked in use", async () => {
  const self = { name: "local", self: true, ip: "100.64.0.1", online: true };
  const peer = { name: "example-peer", ip: "100.64.0.42", exitNodeOption: true, online: true };
  for (const exitNode of [undefined, self, peer]) {
    const app = await open("./App.tsx", {
      width: 1240, height: 800, platform: "macos", clock: {},
      network: {
        "*/api/v1/status": { body: { coreState: "running" } },
        "*/api/v1/tailscale/status": { body: {
          enabled: true, backendState: "Running", config: { exitNode: peer.ip }, self, peers: [self, peer], exitNode,
        } },
      },
    });
    await app.clock!.runFor(200);
    await app.press("label:Tailscale");
    expect(app.texts()).toContain(`配置：${peer.ip}`);
    if (exitNode === peer) expect(app.texts()).toContain("当前使用");
    else expect(app.texts()).not.toContain("当前使用");
  }
});

test("switches pages cleanly when offline", async () => {
  const app = await open("./App.tsx", { width: 1240, height: 800, platform: "macos" });

  await app.press("label:节点");
  expect(app.texts()).toContain("全部测速");
  expect(app.texts()).toContain("暂无策略组与节点");

  await app.press("label:Tailscale");
  expect(app.texts()).toContain("sing-box Endpoint 设置");
  expect(app.texts()).toContain("暂无设备");

  await app.press("label:规则");
  expect(app.texts()).toContain("规则命中测试");
  expect(app.texts()).toContain("暂无已加载的分流规则，请先连接核心");

  await app.press("label:订阅");
  expect(app.texts()).toContain("自动注入 Tailscale Endpoint");
  expect(app.texts()).toContain("暂无配置");

  await app.press("label:设置");
  expect(app.texts()).toContain("重启内核");
  expect(app.texts()).toContain("严格路由 (strict_route)");
  expect(app.texts()).toContain("未连接核心");
});
