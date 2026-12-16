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
