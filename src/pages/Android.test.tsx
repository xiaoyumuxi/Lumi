import { expect, open, test } from "nsh/test";

const status = (coreState: string) => ({
  coreState,
  settings: { tunMode: true, tunStack: "mixed", strictRoute: true, mixedPort: 7890, apiPort: 9090, tunMtu: 1500 },
});

test("android offline banner explains the embedded core, not desktop start scripts", async () => {
  const app = await open("../../App.tsx", {
    platform: "android",
    clock: {},
    network: {},
  });
  await app.clock!.runFor(250);
  const text = app.texts().join("\n");
  expect(text).toContain("Lumi 内置核心未就绪");
  expect(text.includes("start.sh")).toBe(false);
});

test("android shows the full VPN error, copies it and clears it after recovery", async () => {
  const reason = "start sing-box: start outbound: start outbound/urltest[自动选择]: interval must be less or equal than idle_timeout";
  let failed = true;
  const app = await open("../../App.tsx", {
    platform: "android", clock: {},
    network: { "*/api/v1/status": () => ({ body: failed ? { ...status("error"), lastError: reason } : status("running") }) },
  });
  await app.clock!.runFor(250);
  expect(app.texts()).toContain(reason);
  await app.press("text:复制错误详情");
  await app.clock!.runFor(100);
  expect(app.clipboard()).toBe(reason);
  failed = false;
  await app.clock!.runFor(3000);
  expect(app.texts().includes(reason)).toBe(false);
});

test("android retains a wrapped, sanitized error across teardown and transient poll failures", async () => {
  const tail = "start outbound/urltest[自动选择]: interval must be less or equal than idle_timeout";
  const reason = `start sing-box: https://private:private@example.com/private?token=private\npassword=private\n${tail}`;
  let state = "error";
  const app = await open("../../App.tsx", {
    platform: "android", width: 360, height: 800, clock: {},
    network: { "*/api/v1/status": () => state === "offline" ? { status: 503 } : {
      body: { ...status(state), lastError: state === "error" ? reason : undefined },
    } },
  });
  await app.clock!.runFor(250);
  const visible = app.texts().find(text => text.includes(tail))!;
  expect(visible.includes("private")).toBe(false);
  const box = app.layout(`text:${visible}`)!;
  expect(box.height > 48 && box.x + box.width <= 360 && !box.clipped).toBe(true);
  for (state of ["stopped", "offline", "restarting"]) {
    await app.clock!.runFor(2600);
    expect(app.texts()).toContain(visible);
  }
  await app.press("text:复制错误详情");
  await app.clock!.runFor(100);
  expect(app.clipboard()).toBe(visible);
  for (state of ["running", "stopped"]) {
    await app.clock!.runFor(2600);
    expect(app.texts().includes("VPN 启动失败")).toBe(false);
  }
});

test("android dashboard offers a VPN switch and hides desktop-only settings", async () => {
  const app = await open("../../App.tsx", {
    platform: "android",
    safeArea: { top: 32, right: 0, bottom: 24, left: 0 },
    clock: {},
    network: { "*/api/v1/status": () => ({ body: status("stopped") }) },
  });
  await app.clock!.runFor(250);
  const dash = app.texts();
  expect(dash).toContain("VPN");
  expect(dash.includes("TUN")).toBe(false);
  expect(dash.includes("系统代理")).toBe(false);

  await app.press("label:更多");
  await app.clock!.runFor(200);
  await app.press("label:设置");
  await app.clock!.runFor(200);
  const settings = app.texts();
  expect(settings).toContain("日志级别");
  for (const hidden of ["核心守护地址", "内核版本更新", "登录时自动启动", "TUN 虚拟网卡", "系统代理", "TUN MTU", "允许局域网连接"]) {
    expect(settings.includes(hidden)).toBe(false);
  }
});
