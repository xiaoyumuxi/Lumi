import { expect, open, test } from "nsh/test";

test("profiles drawer opens highlighted YAML/JSON editor and switches compiled preview", async () => {
  const profile = {
    id: "p1",
    name: "3pfy",
    kind: "remote",
    url: "https://example.invalid/sub",
    updated: 1700000000000,
    nodes: 52,
    format: "Clash",
    injectTailscale: true,
    rawConfig: "mixed-port: 7890\nmode: rule\n",
  };
  const app = await open("../../App.tsx", {
    width: 1200,
    height: 840,
    platform: "macos",
    clock: {},
    network: {
      "*/api/v1/status": { body: { coreState: "running", activeProfileId: "p1" } },
      "*/api/v1/profiles": { body: { profiles: [profile], activeProfileId: "p1" } },
      "*/api/v1/profiles/p1/compiled": { body: '{\n  "log": { "level": "info" }\n}\n' },
    },
  });
  await app.clock!.runFor(250);
  await app.press("label:订阅");
  await app.clock!.runFor(200);
  await app.press("编辑");
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("编辑配置 · 3pfy");
  expect(app.texts()).toContain("YAML");
  expect(app.texts()).toContain("自动换行");
  await app.press("自动换行");
  await app.clock!.runFor(100);
  expect(app.texts()).toContain("不换行");
  await app.press("查看 sing-box 配置");
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("JSON");
});

test("settings displays macOS TUN helper install and ready states", async () => {
  let installed = false;
  const statusBody = () => ({
    coreState: "running",
    settings: { tunMode: false, tunStack: "mixed", strictRoute: true, mixedPort: 7890, apiPort: 9090, tunMtu: 9000 },
    tunService: { supported: true, installed, running: installed, upToDate: installed },
  });
  const app = await open("../../App.tsx", {
    width: 1200,
    height: 900,
    platform: "macos",
    clock: {},
    network: {
      "*/api/v1/status": () => ({ body: statusBody() }),
      "POST */api/v1/tun/service/install": () => {
        installed = true;
        return { body: statusBody() };
      },
    },
  });
  await app.clock!.runFor(250);
  await app.press("label:设置");
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("安装 TUN 服务");
  await app.press("安装 TUN 服务");
  await app.clock!.runFor(250);
  expect(app.requests().some((r) => r.method === "POST" && r.url.endsWith("/api/v1/tun/service/install"))).toBe(true);
  expect(app.texts()).toContain("已安装 · 免密");
});
