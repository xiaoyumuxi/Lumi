import { expect, open, test } from "nsh/test";
import { analyzeConfigText, detectConfigLanguage, formatConfigText } from "../configEditor";

test("configEditor detects YAML, JSON, JSONC, TOML, INI and node URIs", () => {
  expect(detectConfigLanguage("mixed-port: 7890\nmode: rule\n")).toBe("yaml");
  expect(detectConfigLanguage('{\n  "outbounds": []\n}')).toBe("json");
  expect(detectConfigLanguage('// sing-box config\n{\n  "log": {}\n}')).toBe("json");
  expect(detectConfigLanguage('[server]\nhost = "127.0.0.1"\nport = 443\n')).toBe("toml");
  expect(detectConfigLanguage("[General]\nloglevel = notify\n[Proxy]\nDirect = direct\n")).toBe("ini");
  expect(detectConfigLanguage("vless://uuid@example.com:443?security=tls#HK\nhy2://pass@a.b:443#JP")).toBe("uri");
});

test("configEditor highlights JSONC comments, URI tokens, diagnostics and formats JSON/YAML", () => {
  const jsonc = '// comment\n{\n  "log": { "level": "info" }\n}';
  const okJsonc = analyzeConfigText(jsonc, "json");
  expect(okJsonc.hasError).toBe(false);
  expect(okJsonc.decorations.length).toBe(1);
  expect(okJsonc.decorations[0].token).toBe("comment");

  const badJson = '{\n  "log": { "level": "info", }\n}';
  const errJson = analyzeConfigText(badJson, "json");
  expect(errJson.hasError).toBe(true);
  expect(errJson.diagnostics.length).toBe(1);

  const badYaml = "dns:\n\tenable: true\n";
  const errYaml = analyzeConfigText(badYaml, "yaml");
  expect(errYaml.hasError).toBe(true);
  expect(errYaml.diagnostics[0].message).toContain("Tab");

  const uriRes = analyzeConfigText("vless://abc@hk.example.com:443?sni=a.com&fp=chrome#HK1", "uri");
  expect(uriRes.decorations.map((d) => d.token)).toContain("keyword");
  expect(uriRes.decorations.map((d) => d.token)).toContain("title");
  expect(uriRes.decorations.map((d) => d.token)).toContain("number");
  expect(uriRes.decorations.map((d) => d.token)).toContain("attr");
  expect(uriRes.decorations.map((d) => d.token)).toContain("comment");

  const fmtJson = formatConfigText('{"a":1,"b":[2,3]}', "json");
  expect(fmtJson.ok).toBe(true);
  if (fmtJson.ok) expect(fmtJson.value).toContain('\n  "a": 1,');

  const fmtYaml = formatConfigText("dns:\n\tenable: true   \n", "yaml");
  expect(fmtYaml.ok).toBe(true);
  if (fmtYaml.ok) expect(fmtYaml.value).toBe("dns:\n  enable: true\n");
});

const old = { id: "old", name: "旧配置", kind: "local", format: "Clash", nodes: 0, updated: 1, rawConfig: "old: true", injectTailscale: true };

async function openProfiles(failCreate = false) {
  let saves = 0;
  const app = await open("../../App.tsx", {
    width: 360, height: 844, platform: "android", clock: {},
    network: {
      "*/api/v1/status": { body: { coreState: "stopped" } },
      "*/api/v1/profiles": { body: { profiles: [old], activeProfileId: "old" } },
      "POST */api/v1/profiles/import": ({ body }) => failCreate
        ? { status: 400, body: { error: "无效配置" } }
        : { delay: 800, body: { ...old, ...JSON.parse(body!), id: "new", name: "服务端名称" } },
      "PUT */api/v1/profiles/new": ({ body }) => ++saves === 1
        ? { status: 400, body: { error: "校验失败" } }
        : { body: { ...old, ...JSON.parse(body!), id: "new" } },
      "POST */api/v1/profiles/import-file": { body: { ...old, id: "file", name: "文件配置" } },
    },
  });
  const press = async (label: string) => {
    await app.press(label === "订阅" || label === "自动注入 Tailscale Endpoint" ? `label:${label}` : `text:${label}`);
    await app.clock!.runFor(200);
  };
  await app.clock!.runFor(200);
  await press("订阅");
  const writes = () => app.requests().filter(r => r.url.includes("/profiles/") && r.method !== "GET");
  return { app, press, writes };
}

test("Android delayed creation opens only the returned profile and failed save preserves multiline edits", async () => {
  const { app, press, writes } = await openProfiles();
  await press("新建本地");
  await app.type("label:新本地配置名称", "home");
  await press("创建并编辑");
  await press("创建并编辑");
  expect(writes().length).toBe(1);
  expect(app.texts()).not.toContain("保存修改");
  await app.clock!.runFor(800);
  expect(app.texts()).toContain("编辑配置 · 服务端名称");
  expect(JSON.parse(writes()[0].body!).name).toBe("home");
  const template = JSON.parse(writes()[0].body!).rawConfig;
  expect(template).toContain("MATCH,DIRECT");
  const change = "\n# change\n";
  await app.type("label:原始配置编辑器", change);
  await press("保存修改");
  expect(app.texts()).toContain("保存修改");
  await press("保存修改");
  expect(writes().length).toBe(3);
  for (const req of writes().slice(1)) {
    expect(req.method).toBe("PUT");
    expect(req.url.endsWith("/profiles/new")).toBe(true);
    expect(JSON.parse(req.body!).rawConfig).toBe(template + change);
  }
  await app.clock!.runFor(400);
  expect(app.texts()).not.toContain("保存修改");
});

test("Android failed raw import keeps the editable draft", async () => {
  const { app, press, writes } = await openProfiles(true);
  await press("节点 URI / 配置");
  await app.type("label:节点 URI 或配置内容", "a: 1\nb: 2");
  await press("解析并导入");
  await app.type("label:节点 URI 或配置内容", "3");
  await press("解析并导入");
  expect(JSON.parse(writes()[1].body!).rawConfig).toBe("a: 1\nb: 23");
});

test("Android picker cancels silently and imports one file by bytes with injection disabled", async () => {
  const { app, press, writes } = await openProfiles();
  app.onPick(() => null);
  await press("从文件导入");
  expect(app.picks().length).toBe(1);
  expect(writes().length).toBe(0);
  expect(app.texts().some(t => /失败|仅支持|正在导入/.test(t))).toBe(false);
  await press("自动注入 Tailscale Endpoint");
  app.onPick(() => [{ name: "demo.bpf", data: new Uint8Array([0, 255, 128, 1]) }]);
  await press("从文件导入");
  const pick = app.picks()[1];
  expect(pick.kind).toBe("files");
  expect(pick.multiple).toBe(false);
  expect(pick.maxSize).toBe(10 * 1024 * 1024);
  expect(writes().length).toBe(1);
  expect(writes()[0].url.endsWith("/profiles/import-file")).toBe(true);
  expect(JSON.parse(writes()[0].body!)).toEqual({ name: "demo.bpf", dataBase64: "AP+AAQ==", injectTailscale: false, activate: true });
  expect(app.texts()).toContain("文件配置");
});

test("Android picker rejects oversized files before upload", async () => {
  const { app, press, writes } = await openProfiles();
  app.onPick(() => [{ name: "large.yaml", data: new Uint8Array(10 * 1024 * 1024 + 1) }]);
  await press("从文件导入");
  expect(writes().length).toBe(0);
  expect(app.texts()).toContain("配置文件不能超过 10 MiB");
});

test("profiles drawer opens highlighted YAML/JSON editor with search, format and compiled preview", async () => {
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
  expect(app.texts()).toContain("自动 · YAML");
  expect(app.texts()).toContain("格式化");
  expect(app.texts()).toContain("查找");
  expect(app.texts().join(" ")).toContain("YAML 检查通过");
  await app.press("查找");
  await app.clock!.runFor(100);
  expect(app.texts()).toContain("下一个");
  await app.press("自动换行");
  await app.clock!.runFor(100);
  expect(app.texts()).toContain("不换行");
  await app.press("查看 sing-box 配置");
  await app.clock!.runFor(200);
  expect(app.texts()).toContain("JSON");
  expect(app.texts().join(" ")).toContain("JSON 语法正常");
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
