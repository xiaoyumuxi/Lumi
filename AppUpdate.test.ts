import { expect, open, test } from "nsh/test";
import { resolveAppUpdate } from "./src/appUpdate";

const latest = "https://api.github.com/repos/xiaoyumuxi/Lumi-release/releases/latest";
const releases = "https://github.com/xiaoyumuxi/Lumi-release/releases";
const stable = { tag_name: "v10.2.3", draft: false, prerelease: false, html_url: "https://example.invalid/" };
const page = `${releases}/tag/v10.2.3`;
function asset(name: string) {
  return { name, size: 123, state: "uploaded", browser_download_url: `${releases}/download/v10.2.3/${name}` };
}
const mac = asset("Lumi-10.2.3-macOS-arm64.dmg");
const win = asset("Lumi-10.2.3-Windows-x64.exe");
const android = asset("Lumi-10.2.3-Android-arm64.apk");
const release = { ...stable, assets: [mac, win, android, asset("SHA256SUMS")] };

const deltaUrl = "http://127.0.0.1:9091/api/v1/app-update/delta";
const patch = (installer: typeof mac) => ({ ...asset(`${installer.name}.from-0.0.3.bsdiff`), size: 89 });

test("Lumi only offers official desktop deltas below 90% for the exact version pair", () => {
  const full = { ...mac, size: 100 };
  const valid = patch(mac);
  const check = (assets: unknown[]) => resolveAppUpdate({ ...stable, assets }, "v0.0.3", "macos", "aarch64");
  expect(check([full, valid])?.delta).toEqual({ fromVersion: "0.0.3", patchBytes: 89, fullBytes: 100 });
  expect(check([valid])?.delta).toBeUndefined();
  const small = (name: string) => ({ ...asset(name), size: 10 });
  for (const bad of [patch(win), patch(android), small(`${mac.name}.from-0.0.9.bsdiff`),
    small(valid.name.replace("10.2.3", "10.2.2")), small(valid.name.replace("from-", "from-v")),
    { ...valid, state: "starter" }, { ...valid, browser_download_url: "https://example.invalid/" },
    ...[0, -1, 1.5, 90, 91].map(size => ({ ...valid, size }))]) {
    expect(check([full, bad])?.delta).toBeUndefined();
  }
  expect(resolveAppUpdate({ ...release, assets: [android, patch(android)] }, "0.0.3", "android", "aarch64")?.delta).toBeUndefined();
});

test("Lumi posts versions only on click and waits minutes for a local installer", async () => {
  const app = await open("./App.tsx", { width: 1240, height: 1100, platform: "macos", clock: {},
    modules: { os: { arch: "aarch64" } },
    network: {
      [latest]: { body: { ...stable, assets: [mac, patch(mac)] } },
      [`POST ${deltaUrl}`]: { delay: 121000, body: { installer: mac.name, downloadedBytes: 89, fullBytes: 123 } },
    },
  });
  await app.press("label:设置");
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(100);
  const requests = () => app.requests().filter(r => r.url === deltaUrl);
  expect(requests().length).toBe(0);
  expect(app.texts()).toContain("增量 89 B · 全量 123 B");
  expect(app.texts().join(" ")).toContain("下载文件夹保留 v0.0.3 的旧安装包");
  await app.press("label:增量更新");
  await app.press("label:正在准备安装包…");
  await app.clock!.runFor(122000);
  expect(requests().length).toBe(1);
  expect(requests()[0].method).toBe("POST");
  expect(JSON.parse(requests()[0].body!)).toEqual({ fromVersion: "0.0.3", toVersion: "10.2.3" });
  expect(app.texts().join(" ")).toContain(`下载文件夹中打开 ${mac.name} 手动安装`);
  expect(app.texts()).toContain("全量下载");
  expect(app.openedUrls()).toEqual([]);
});

test("Lumi leaves full download to the user after a failed Windows delta", async () => {
  const app = await open("./App.tsx", { width: 1240, height: 1100, platform: "windows", clock: {},
    modules: { os: { arch: "x86_64" } },
    network: {
      [latest]: { body: { ...stable, assets: [win, patch(win)] } },
      [`POST ${deltaUrl}`]: { status: 404, body: {} },
    },
  });
  await app.press("label:设置");
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(100);
  await app.press("label:增量更新");
  await app.clock!.runFor(100);
  expect(app.texts().join(" ")).toContain("增量更新失败");
  expect(app.openedUrls()).toEqual([]);
  await app.press("label:全量下载");
  expect(app.openedUrls()).toEqual([win.browser_download_url]);
});

test("Lumi compares three numeric components and never offers a downgrade", () => {
  const check = (tag_name: string, current: string) =>
    resolveAppUpdate({ ...stable, tag_name }, current, "macos", "aarch64");
  expect(check("v10.0.0", "9.99.99")?.version).toBe("10.0.0");
  expect(check("1.10.0", "1.9.99")?.version).toBe("1.10.0");
  expect(check("v1.2.10", "v1.2.9")?.version).toBe("1.2.10");
  expect(check("v1.2.3", "1.2.3")).toBeNull();
  expect(check("v1.9.99", "1.10.0")).toBeNull();
});

test("Lumi rejects drafts, previews, invalid tags and missing version metadata", () => {
  for (const data of [null, {}, { tag_name: "v10.2.3" }, { ...release, draft: true }, { ...release, prerelease: true },
    ...["v10.2", "10.2.3-rc.1", "v10.2.3/evil", "10.2.3?x", "v9007199254740992.0.0", 123].map(tag_name => ({ ...release, tag_name }))]) {
    expect(() => resolveAppUpdate(data, "1.0.0", "macos", "aarch64")).toThrow();
  }
  expect(() => resolveAppUpdate(release, null, "windows", "x86_64")).toThrow();
});

test("Lumi matches only the exact official installer for each OS and CPU", () => {
  for (const [os, cpu, expected] of [["macos", "aarch64", mac], ["windows", "x86_64", win],
    ["android", "aarch64", android]] as const) {
    expect(resolveAppUpdate(release, "1.0.0", os, cpu)).toEqual({
      version: "10.2.3", installer: expected.name, url: expected.browser_download_url,
    });
  }
  for (const [os, cpu] of [["linux", "aarch64"], ["macos", "x86_64"], ["windows", "aarch64"], ["android", "x86_64"]]) {
    expect(resolveAppUpdate(release, "1.0.0", os, cpu)?.url).toBe(page);
  }
});

test("Lumi falls back to the official tag on missing, unofficial or incomplete assets", () => {
  const invalid = [null, win, android, asset("SHA256SUMS"), asset("nexa-core-macos-arm64.tar.gz"),
    asset("Lumi-10.2.3-macOS-arm64-test.dmg"), asset("Lumi-10.2.3-macOS-x64.dmg"), asset("Lumi-10.2.2-macOS-arm64.dmg"),
    { ...mac, size: 0 }, { ...mac, state: "starter" }, { ...mac, name: "other.dmg" },
    ...["file:///tmp/bad", mac.browser_download_url.replace("github.com", "github.com.evil.invalid"),
      mac.browser_download_url.replace("Lumi-release/", "Lumi/"),
      mac.browser_download_url.replace("xiaoyumuxi", "other"), mac.browser_download_url.replace("v10", "v11"),
      mac.browser_download_url + "?redirect=bad"].map(browser_download_url => ({ ...mac, browser_download_url }))];
  for (const assets of [undefined, [], invalid]) {
    expect(resolveAppUpdate({ ...stable, assets }, "1.0.0", "macos", "aarch64")).toEqual({
      version: "10.2.3", installer: null, url: page,
    });
  }
});

test("Lumi check is manual, independent of core, retries HTTP errors and only opens on click", async () => {
  let attempt = 0;
  const app = await open("./App.tsx", { width: 1240, height: 1100, platform: "macos", clock: {},
    modules: { os: { arch: "aarch64" } },
    network: { [latest]: () => ++attempt === 1 ? { status: 503, body: {} } : { delay: 500, body: release } },
  });
  await app.press("label:设置");
  expect(app.texts()).toContain("关于 Lumi");
  expect(app.texts()).toContain("未连接核心");
  expect(attempt).toBe(0);
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(100);
  expect(app.texts().join(" ")).toContain("检查失败");
  await app.press("label:重试检查");
  await app.press("label:正在检查…");
  await app.clock!.runFor(600);
  expect(attempt).toBe(2);
  expect(app.texts()).toContain("发现新版本 v10.2.3");
  expect(app.texts().join(" ")).toContain("需手动安装");
  expect(app.openedUrls()).toEqual([]);
  await app.press("label:下载更新");
  await app.clock!.runFor(100);
  expect(app.openedUrls()).toEqual([mac.browser_download_url]);
  expect(app.texts()).toContain("已打开系统浏览器");
  expect(app.requests().filter(r => r.url.startsWith("https://")).map(r => r.url)).toEqual([latest, latest]);
});

test("Lumi stops a stalled check and ignores its late response after a retry", async () => {
  let attempt = 0;
  const app = await open("./App.tsx", { width: 1240, height: 1100, platform: "windows", clock: {},
    modules: { os: { arch: "x86_64" } },
    network: { [latest]: () => ++attempt === 1 ? { delay: 12000, body: stable } : { body: release } },
  });
  await app.press("label:设置");
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(10500);
  expect(app.texts()).toContain("重试检查");
  await app.press("label:重试检查");
  await app.clock!.runFor(2000);
  await app.press("label:下载更新");
  expect(app.openedUrls()).toEqual([win.browser_download_url]);
});

test("Lumi offers the official page on Android, handles browser refusal and clears stale offers", async () => {
  let body = stable;
  const app = await open("./App.tsx", { width: 390, height: 844, platform: "android", clock: {},
    modules: { os: { arch: "aarch64" } },
    network: { [latest]: () => ({ body }) },
  });
  await app.press("label:更多");
  await app.clock!.runFor(400);
  await app.press("label:设置");
  await app.clock!.runFor(400);
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(100);
  expect(app.texts()).not.toContain("下载更新");
  await app.failOpenUrls("*");
  await app.press("label:查看发布页");
  await app.clock!.runFor(100);
  expect(app.texts().join(" ")).toContain("无法打开系统浏览器");
  await app.press("label:重试打开");
  await app.clock!.runFor(100);
  expect(app.openedUrls()).toEqual([page, page]);
  body = { ...stable, tag_name: "v0.0.0" };
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(100);
  expect(app.texts()).toContain("当前已是最新版本");
  expect(app.texts()).not.toContain("重试打开");
  expect(app.texts()).not.toContain("查看发布页");
  body = release;
  await app.press("label:检查 Lumi 更新");
  await app.clock!.runFor(100);
  await app.press("label:下载更新");
  expect(app.openedUrls()).toEqual([page, page, android.browser_download_url]);
});
