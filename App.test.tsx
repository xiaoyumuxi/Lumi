import { expect, open, test } from "nsh/test";

test("Android offline offers system VPN instead of desktop setup commands", async () => {
  const app = await open("./App.tsx", { width: 360, height: 800, platform: "android", clock: {} });
  await app.clock!.runFor(500);
  expect(app.texts()).toContain("导入订阅");
  expect(app.texts()).toContain("用已保存的配置连接");
  expect(app.texts()).not.toContain("启动 VPN");
  expect(app.texts().join(" ")).not.toContain("start.sh");
});

const targets = ["a", "b", "c", "d", "e", "f"].map((id) => ({ id, name: `目标 ${id}`, url: `https://${id}.invalid` }));
const response = { status: "reachable", httpStatus: 204, latencyMs: 37, checkedAt: 1700000000000, detail: "" };

async function openFavorites(storage: Record<string, string> = {}, mobile = false) {
  const app = await open("./App.tsx", {
    width: mobile ? 360 : 1024, height: 844, platform: mobile ? "android" : "macos", clock: {}, storage,
    network: {
      "*/api/v1/status": { body: { coreState: "running" } },
      "*/api/v1/connectivity": { body: { targets: ["other", "google", "github"].map(id => ({ id, name: id, url: "https://example.org" })) } },
      "POST */api/v1/connectivity": ({ body }) => ({ body: { ...response, id: JSON.parse(body!).id } }),
    },
  });
  await app.clock!.runFor(200);
  if (mobile) {
    await app.press("label:更多");
    await app.clock!.runFor(400);
  }
  await app.press("label:测试");
  await app.clock!.runFor(400);
  const press = async (label: string) => {
    await app.press(`label:${label}`);
    await app.clock!.runFor(150);
  };
  const posts = () => app.requests().filter(r => r.method === "POST" && r.url.endsWith("/connectivity")).map(r => JSON.parse(r.body!));
  return { app, press, posts };
}

test("favorites drag, save and reopen with stable custom requests", async () => {
  const { app, press, posts } = await openFavorites();
  await press("管理常用");
  await app.drag("label:拖动 google", { y: 54 });
  await app.clock!.runFor(100);
  expect(app.layout("label:拖动 github")!.y < app.layout("label:拖动 google")!.y).toBe(true);
  const url = "https://example.org:443/news/index.html";
  await app.type("label:服务名称", "News");
  await app.type("label:网站 URL", url);
  await press("添加自定义");
  await press("保存");
  await press("测试常用");
  const id = posts()[2]?.id;
  expect(/^custom-[a-zA-Z0-9]+$/.test(id)).toBe(true);
  expect(posts()).toEqual([{ id: "github" }, { id: "google" }, { id, url }]);
  const reopened = await openFavorites(app.storage(), true);
  await reopened.press("测试常用");
  expect(reopened.posts()).toEqual(posts());
  await reopened.press("管理常用");
  const del = reopened.app.layout("label:删除 News")!;
  expect(del.x + del.width <= 360 && !del.clipped).toBe(true);
  await reopened.press("取消常用 News");
  await reopened.press("保存");
  expect(reopened.app.texts()).not.toContain("News");
  await reopened.press("更多服务");
  await reopened.press("重测 News");
  expect(reopened.posts()[3]).toEqual({ id, url });
  await reopened.press("管理常用");
  await reopened.press("设为常用 News");
  await reopened.press("删除 News");
  await reopened.press("保存");
  await reopened.press("更多服务");
  expect(reopened.app.texts()).not.toContain("News");
});

test("favorites preserve an empty selection, cancel edits and restore defaults", async () => {
  const { app, press, posts } = await openFavorites({}, true);
  await press("管理常用");
  await app.drag("label:拖动 github", { y: -52 });
  await app.clock!.runFor(100);
  expect(app.layout("label:拖动 github")!.y < app.layout("label:拖动 google")!.y).toBe(true);
  await press("下移 github");
  expect(app.layout("label:拖动 github")!.y > app.layout("label:拖动 google")!.y).toBe(true);
  await press("取消常用 google");
  await press("取消常用 github");
  await press("保存");
  await press("测试常用");
  expect(posts()).toEqual([]);
  expect(app.texts()).toContain("暂无常用服务");
  const next = await openFavorites(app.storage());
  expect(next.app.texts()).toContain("暂无常用服务");
  await next.press("管理常用");
  await next.press("设为常用 other");
  await next.press("取消");
  expect(next.app.texts()).toContain("暂无常用服务");
  await next.press("管理常用");
  await next.press("恢复默认");
  await next.press("保存");
  await next.press("测试常用");
  expect(next.posts()).toEqual([{ id: "google" }, { id: "github" }]);
});

test("favorites reject invalid websites without adding a service", async () => {
  const { app, press } = await openFavorites({}, true);
  for (const url of ["http://example.org", "https://example.org:8443", "https://example.org/path?a=b",
    "https://example.org/#part", "https://user@example.org", "https://127.0.0.1", "https://[::1]",
    "https://localhost", "https://host.local", "https://office.internal", "https://bad..org"]) {
    await press("管理常用");
    await app.type("label:服务名称", "Rejected");
    await app.type("label:网站 URL", url);
    await press("添加自定义");
    expect(app.texts().join(" ")).toContain("请输入公网 HTTPS");
    expect(app.layout("label:删除 Rejected")).toBe(null);
    await press("取消");
  }
});

test("favorites cap custom services at twenty and allow replacing a deleted one", async () => {
  const custom = Array.from({ length: 20 }, (_, i) => ({ id: `custom-${i}`, name: `Site${i}`, url: `https://example.org/${i}` }));
  const { app, press } = await openFavorites({ "connectivity.favorites.v1": JSON.stringify({ ids: [], custom }) });
  await press("管理常用");
  await app.scroll("label:设为常用 google", 1200);
  await app.type("label:服务名称", "New");
  await app.type("label:网站 URL", "https://example.org/new");
  await press("添加自定义");
  expect(app.texts().join(" ")).toContain("20/20");
  await press("删除 Site19");
  await press("添加自定义");
  await press("保存");
  expect(app.texts()).toContain("New");
  expect(JSON.parse(app.storage()["connectivity.favorites.v1"]).custom.length).toBe(20);
});

test("connectivity skips hidden services and expands on demand", async () => {
  const ids = ["bahamut", "google", "youtube", "github", "chatgpt", "claude", "gemini", "cloudflare", "telegram", "bilibili"];
  const app = await open("./App.tsx", {width:1024, height:776, platform:"macos", clock:{}, network:{
    "*/api/v1/status": {body:{coreState:"running"}},
    "*/api/v1/connectivity": {body:{targets:ids.map(id => ({id,name:id,url:"https://example.org/"}))}},
    "POST */api/v1/connectivity": ({body}) => ({body:{...response,id:JSON.parse(body!).id}}),
  }});
  await app.clock!.runFor(200);
  await app.press("label:测试");
  await app.clock!.runFor(150);
  expect(app.texts()).not.toContain("bahamut");
  await app.press("label:测试常用");
  await app.clock!.runFor(500);
  const posts = () => app.requests().filter(r => r.method === "POST" && r.url.endsWith("/connectivity")).map(r => JSON.parse(r.body!).id);
  expect(posts()).toEqual(ids.slice(1));
  await app.press("label:更多服务");
  await app.clock!.runFor(100);
  expect(app.texts()).toContain("bahamut");
  await app.press("label:测试全部");
  await app.clock!.runFor(500);
  expect(posts().slice(9)).toEqual([...ids.slice(1), "bahamut"]);
});

test("connectivity batches four IDs, reports each outcome and retests one", async () => {
  const app = await open("./App.tsx", {
    width: 1024, height: 776, platform: "macos", clock: {},
    network: {
      "*/api/v1/status": { body: { coreState: "running" } },
      "*/api/v1/connectivity": { body: { targets } },
      "POST */api/v1/connectivity": ({ body }) => {
        const { id } = JSON.parse(body!);
        if (id === "e") return { status: 503, body: { error: "接口繁忙" } };
        if (id === "f") return { body: { ...response, id: "wrong" } };
        const extra = id === "b" ? { status: "redirect", httpStatus: 302 }
          : id === "c" ? { status: "restricted", httpStatus: 403 }
          : id === "d" ? { status: "failed", httpStatus: 0, detail: "DNS 查询失败" } : {};
        return { delay: 600, body: { ...response, id, ...extra } };
      },
    },
  });
  const posts = () => app.requests().filter((r) => r.method === "POST" && r.url.endsWith("/connectivity"));
  await app.clock!.runFor(200);
  await app.press("label:测试");
  await app.clock!.runFor(150);
  expect(app.layout("label:重测 目标 a")!.y).toBe(app.layout("label:重测 目标 c")!.y);
  await app.press("label:测试全部");
  await app.press("label:重测 目标 a");
  await app.clock!.runFor(100);
  expect(posts().length).toBe(4);
  await app.clock!.runFor(900);
  expect(posts().map((r) => JSON.parse(r.body!))).toEqual(targets.map(({ id }) => ({ id })));
  for (const text of ["可达", "HTTP 204", "37 ms", "重定向", "HTTP 302", "访问受限", "HTTP 403", "测试失败",
    "无 HTTP 响应", "DNS 查询失败", "接口繁忙", "测试响应无效"]) expect(app.texts()).toContain(text);
  expect(app.texts().join(" ")).toContain("2023-11-");
  await app.press("label:重测 目标 b");
  await app.clock!.runFor(100);
  expect(posts().length).toBe(7);
  expect(posts()[6].body).toBe('{"id":"b"}');
  expect(app.texts()).not.toContain("HTTP 302");
  expect(app.texts()).toContain("HTTP 204");
});

test("mobile connectivity stacks cards and discards results on node, profile and network changes", async () => {
  let node = "first";
  let profile = "one";
  let delay = 0;
  const app = await open("./App.tsx", {
    width: 390, height: 844, platform: "android", clock: {},
    network: {
      "*/api/v1/status": () => ({ body: { coreState: "running", activeProfileId: profile } }),
      "*/api/v1/clash/proxies": () => ({ body: { proxies: { group: { type: "Selector", all: ["first", "second"], now: node } } } }),
      "*/api/v1/connectivity": { body: { targets } },
      "POST */api/v1/connectivity": ({ body }) => ({ delay, body: { ...response, id: JSON.parse(body!).id } }),
    },
  });
  await app.clock!.runFor(200);
  await app.press("label:更多");
  await app.clock!.runFor(400);
  await app.press("label:测试");
  await app.clock!.runFor(400);
  const a = app.layout("label:重测 目标 a")!;
  const b = app.layout("label:重测 目标 b")!;
  expect(a.x === b.x && a.y + a.height < b.y && a.width >= 44 && a.x + a.width <= 390 && !a.clipped).toBe(true);
  await app.press("label:重测 目标 a");
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("可达");
  await app.clock!.runFor(3000);
  expect(app.texts()).toContain("可达");
  node = "second";
  await app.clock!.runFor(3000);
  expect(app.texts()).not.toContain("可达");
  delay = 3500;
  await app.press("label:测试全部");
  profile = "two";
  await app.clock!.runFor(4200);
  expect(app.texts()).not.toContain("可达");
  expect(app.texts()).toContain("未测试");
  expect(app.requests().filter((r) => r.url.endsWith("/connectivity") && r.method === "POST").length).toBe(5);
  await app.setNetworkState({ kind: "none" });
  expect(app.texts()).toContain("请连接网络并启动核心后再测试");
});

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

  await app.press("label:测试");
  expect(app.texts()).toContain("请连接网络并启动核心后再测试");
  await app.press("label:测试全部");
  expect(app.requests().some((r) => r.url.endsWith("/connectivity"))).toBe(false);

  await app.press("label:设置");
  expect(app.texts()).toContain("重启内核");
  expect(app.texts()).toContain("严格路由 (strict_route)");
  expect(app.texts()).toContain("未连接核心");
});

test("reopens main window on macOS after close while keeping windows quit behavior", async () => {
  const mac = await open("./App.tsx", { width: 1240, height: 800, platform: "macos" });
  expect(mac.windowIds()).toEqual(["main"]);

  await mac.window("main").pressClose();
  expect(mac.quit()).toBe(false);
  expect(mac.windowIds()).toEqual([]);

  await mac.reopen();
  expect(mac.windowIds()).toEqual(["main"]);
  expect(mac.window("main").state()?.visible).toBe(true);
  expect(mac.window("main").state()?.focused).toBe(true);
  expect(mac.texts()).toContain("仪表");

  // Reopening while already open keeps a single focused main window.
  await mac.reopen();
  expect(mac.windowIds()).toEqual(["main"]);
  expect(mac.window("main").state()?.focused).toBe(true);

  const win = await open("./App.tsx", { width: 1240, height: 800, platform: "windows" });
  expect(win.windowIds()).toEqual(["main"]);
  const themeBtn = win.layout("label:切换深浅色模式")!;
  expect(themeBtn.x + themeBtn.width).toBeLessThanOrEqual(1240 - 138);
  await win.window("main").pressClose();
  expect(win.quit()).toBe(true);
});
