const REPO = "xiaoyumuxi/Lumi-release";
const RELEASES = `https://github.com/${REPO}/releases`;
const LATEST = `https://api.github.com/repos/${REPO}/releases/latest`;

export interface AppUpdate {
  version: string;
  installer: string | null;
  url: string;
  autoUpdate?: {
    fromVersion: string;
    fullBytes: number;
    deltaBytes?: number;
  };
}

function parseVersion(value: unknown) {
  if (typeof value !== "string" || !/^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(value)) return null;
  const parts = value.replace(/^v/, "").split(".").map(Number);
  return parts.every(Number.isSafeInteger) ? parts : null;
}

// NSH's os.arch() uses Rust target names, not Node's arm64/x64.
function installerSuffix(os: string, arch: string) {
  if (os === "macos" && arch === "aarch64") return "macOS-arm64.dmg";
  if (os === "windows" && arch === "x86_64") return "Windows-x64.exe";
  if (os === "android" && arch === "aarch64") return "Android-arm64.apk";
  return null;
}

function desktopPlatform(os: string, arch: string) {
  if (os === "macos" && arch === "aarch64") return "macOS-arm64";
  if (os === "windows" && arch === "x86_64") return "Windows-x64";
  return null;
}

export function resolveAppUpdate(data: unknown, current: string | null, os: string, arch: string): AppUpdate | null {
  const local = parseVersion(current);
  if (!local) throw new Error("无法识别当前 Lumi 版本");
  if (!data || typeof data !== "object" || !("draft" in data) || !("prerelease" in data) ||
      data.draft !== false || data.prerelease !== false || !("tag_name" in data)) {
    throw new Error("未获取到 Lumi 正式版");
  }
  const tag = data.tag_name;
  const remote = parseVersion(tag);
  if (!remote) throw new Error("无法识别 Lumi 正式版标签");
  const diff = remote.findIndex((part, i) => part !== local[i]);
  if (diff === -1 || remote[diff] < local[diff]) return null;

  const version = remote.join(".");
  const suffix = installerSuffix(os, arch);
  // Never open arbitrary URLs from release metadata, including html_url.
  if (suffix && "assets" in data && Array.isArray(data.assets)) {
    const installer = `Lumi-${version}-${suffix}`;
    const base = `${RELEASES}/download/${tag}/`;
    const assets = data.assets;
    const officialSize = (name: string): number | undefined => assets.find(asset =>
      asset?.name === name && asset.state === "uploaded" && Number.isSafeInteger(asset.size) &&
      asset.size > 0 && asset.browser_download_url === base + name)?.size;
    const fullBytes = officialSize(installer);
    if (fullBytes) {
      const result: AppUpdate = { version, installer, url: base + installer };
      const plat = desktopPlatform(os, arch);
      if (os === "android") {
        // The core patches the installed APK when an official BSDIFF40 patch
        // from this exact version exists, otherwise downloads the full APK.
        const fromVersion = local.join(".");
        const auto: NonNullable<AppUpdate["autoUpdate"]> = { fromVersion, fullBytes };
        const deltaBytes = officialSize(`${installer}.from-${fromVersion}.bsdiff`);
        if (deltaBytes && fullBytes - deltaBytes > fullBytes / 10) auto.deltaBytes = deltaBytes;
        result.autoUpdate = auto;
      } else if (plat) {
        const fromVersion = local.join(".");
        const manifestBytes = officialSize(`Lumi-${version}-${plat}.update.json`);
        const updateZipBytes = officialSize(`Lumi-${version}-${plat}.update.zip`);
        if (manifestBytes && updateZipBytes) {
          const auto: NonNullable<AppUpdate["autoUpdate"]> = { fromVersion, fullBytes: updateZipBytes };
          const deltaBytes = officialSize(`Lumi-${version}-${plat}.from-${fromVersion}.update.zip`);
          if (deltaBytes && updateZipBytes - deltaBytes > updateZipBytes / 10) {
            auto.deltaBytes = deltaBytes;
          }
          result.autoUpdate = auto;
        }
      }
      return result;
    }
  }
  return { version, installer: null, url: `${RELEASES}/tag/${tag}` };
}

export async function checkAppUpdate(current: string | null, os: string, arch: string) {
  const response = await fetch(LATEST, {
    headers: { Accept: "application/vnd.github+json", "User-Agent": "Lumi-Update-Check" },
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) throw new Error(`GitHub HTTP ${response.status}`);
  return resolveAppUpdate(await response.json(), current, os, arch);
}
