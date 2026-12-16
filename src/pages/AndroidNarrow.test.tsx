import { expect, open, test } from "nsh/test";

const profile = { id: "local", name: "本地配置", kind: "local", format: "Clash", nodes: 2, updated: 1, rawConfig: "dns:\n  enable: true" };

for (const width of [375, 360]) {
  test(`Android ${width}: disconnected dashboard and More omit desktop network controls`, async () => {
    const app = await open("../../App.tsx", {
      platform: "android", width, height: 800, clock: {},
      network: { "*/api/v1/status": { body: { coreState: "stopped" } } },
    });
    await app.clock!.runFor(250);
    expect(app.texts()).not.toContain("快捷节点");
    expect(app.texts()).not.toContain("未测");
    await app.press("label:更多");
    await app.clock!.runFor(300);
    expect(app.texts()).toContain("出站模式");
    expect(app.texts().filter(t => /TUN|系统代理/.test(t))).toEqual([]);
  });

  test(`Android ${width}: file picker and raw editor fit the screen without desktop controls`, async () => {
    const app = await open("../../App.tsx", {
      platform: "android", width, height: 800, clock: {},
      network: {
        "*/api/v1/status": { body: { coreState: "stopped" } },
        "*/api/v1/profiles": { body: { profiles: [profile], activeProfileId: profile.id } },
      },
    });
    const fits = (selector: string) => {
      const box = app.layout(selector)!;
      expect(box.width > 0 && box.x >= 0 && box.x + box.width <= width).toBe(true);
    };
    await app.clock!.runFor(250);
    await app.press("label:订阅");
    await app.clock!.runFor(250);
    fits("text:从文件导入");
    app.onPick(() => null);
    await app.press("text:从文件导入");
    await app.clock!.runFor(250);
    expect(app.picks().length).toBe(1);
    await app.press("text:编辑");
    await app.clock!.runFor(500);
    for (const selector of ["label:原始配置编辑器", "text:保存修改", "text:查看 sing-box 配置", "label:关闭"]) fits(selector);
    expect(app.layout("text:保存修改")!.clipped).toBe(false);
    for (const label of ["加宽", "查找", "不换行", "自动换行"]) expect(app.texts()).not.toContain(label);
  });

  test(`Android ${width}: switch only after confirmation and discard stopped VPN nodes`, async () => {
    let running = true;
    let reject = true;
    const app = await open("../../App.tsx", {
      platform: "android", width, height: 800, clock: {},
      network: {
        "*/api/v1/status": () => ({ body: { coreState: running ? "running" : "stopped" } }),
        "*/api/v1/clash/proxies": { body: { proxies: {
          group: { type: "Selector", all: ["first", "second"], now: "first" },
          first: { type: "Direct" }, second: { type: "Direct" },
        } } },
        "PUT */api/v1/clash/proxies/group": () => reject
          ? { delay: 500, status: 400, body: { error: "不可用" } }
          : { delay: 500, body: {} },
      },
    });
    await app.clock!.runFor(250);
    await app.press("text:second");
    await app.clock!.runFor(200);
    expect(app.texts()).not.toContain("「group」已切换到 second");
    await app.clock!.runFor(500);
    expect(app.texts().some(t => t.includes("切换失败"))).toBe(true);
    expect(app.texts().some(t => t.includes("group › first"))).toBe(true);
    reject = false;
    await app.press("label:节点");
    await app.clock!.runFor(250);
    await app.press("text:second");
    await app.clock!.runFor(700);
    expect(app.texts()).toContain("「group」已切换到 second");
    running = false;
    await app.clock!.runFor(3000);
    expect(app.texts()).not.toContain("second");
    expect(app.texts()).not.toContain("全部测速");
    expect(app.texts().some(t => t.includes("VPN 未连接"))).toBe(true);
  });
}
