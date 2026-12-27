//! Android in-app update checker, BSDIFF40 delta applier, and verified APK stager.
use bzip2_rs::DecoderReader;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::Duration,
};

const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/xiaoyumuxi/Lumi-release/releases/latest";
const RELEASES_PAGE: &str = "https://github.com/xiaoyumuxi/Lumi-release/releases";
const ANDROID_PLATFORM: &str = "Android-arm64";
const MAX_APK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PATCH_BYTES: u64 = 192 * 1024 * 1024;

#[derive(Default)]
struct AppInfo {
    version: Option<String>,
    apk_path: Option<PathBuf>,
}

static APP_INFO: OnceLock<Mutex<AppInfo>> = OnceLock::new();
// A single producer owns the staging file. Callers join the current
// operation by observing its snapshot rather than queueing another download.
static PROGRESS: Mutex<Value> = Mutex::new(Value::Null);
static FINISHED: std::sync::Condvar = std::sync::Condvar::new();

pub fn progress() -> Value {
    PROGRESS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn stage(phase: &str, bytes: u64, size: u64) {
    let mut p = PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
    p["phase"] = json!(phase);
    p["bytes"] = json!(bytes);
    p["total"] = json!(size);
}

fn run_once(phase: &str, job: impl FnOnce() -> Result<Value,String>) -> Result<Value,String> {
    {
        let mut p = PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        let checking = phase == "检查更新";
        // A download requested during a check must not complete as a check.
        // Wait only for that transition; other taps follow the same producer.
        while p["active"] == true && p["checking"] == true && !checking {
            p = FINISHED.wait(p).unwrap_or_else(|e| e.into_inner());
        }
        if p["active"] == true { return Ok(json!({"joined":true})); }
        *p = json!({"active":true,"phase":phase});
        if checking { p["checking"] = json!(true); }
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
        .unwrap_or_else(|_| Err("更新中断，可重新尝试".into()));
    let mut p = PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
    *p = match &result {
        Ok(v) => json!({"active":false,"result":v}),
        Err(_) => json!({"active":false,"failed":true,"retryDownload":phase != "检查更新"}),
    };
    FINISHED.notify_all();
    result
}

fn app_info_lock() -> &'static Mutex<AppInfo> {
    APP_INFO.get_or_init(|| Mutex::new(AppInfo::default()))
}

pub fn set_app_info(version: String, apk_path: PathBuf) {
    if let Ok(mut guard) = app_info_lock().lock() {
        let v = version.trim().trim_start_matches('v').to_owned();
        if !v.is_empty() {
            guard.version = Some(v);
        }
        if !apk_path.as_os_str().is_empty() {
            guard.apk_path = Some(apk_path);
        }
    }
}

pub fn current_version() -> String {
    if let Ok(guard) = app_info_lock().lock()
        && let Some(v) = &guard.version
        && !v.is_empty()
    {
        return v.clone();
    }
    serde_json::from_str::<Value>(include_str!("../../../nsh.json"))
        .ok()
        .and_then(|v| v["version"].as_str().map(str::to_owned))
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned())
}

fn installed_apk_path() -> Option<PathBuf> {
    app_info_lock()
        .lock()
        .ok()
        .and_then(|g| g.apk_path.clone())
        .filter(|p| p.is_absolute() && p.is_file())
}

pub fn staged_apk_path(dir: &Path) -> PathBuf {
    dir.join("update").join("Lumi.apk")
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim().trim_start_matches('v');
    let mut parts = s.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(next)) => next > cur,
        _ => false,
    }
}

#[derive(Clone)]
struct ReleaseAsset {
    name: String,
    url: String,
    size: u64,
    sha256: Option<String>,
}

struct ReleasePlan {
    current_version: String,
    latest_version: String,
    release_url: String,
    notes: String,
    has_update: bool,
    full: Option<ReleaseAsset>,
    patch: Option<ReleaseAsset>,
}

fn http_client() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .user_agent("Lumi-Android")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|_| "无法初始化网络客户端".to_owned())
}

fn parse_sha256_file(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?;
        if name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn fetch_asset_digest(
    client: &reqwest::blocking::Client,
    assets: &[ReleaseAsset],
    sums_name: &str,
    target_name: &str,
) -> Option<String> {
    let sums_asset = assets.iter().find(|a| a.name == sums_name)?;
    let resp = client.get(&sums_asset.url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().ok()?;
    parse_sha256_file(&text, target_name)
}

fn fetch_manifest_notes(client: &reqwest::blocking::Client, assets: &[ReleaseAsset]) -> String {
    let Some(manifest_asset) = assets.iter().find(|a| a.name == "latest.json") else {
        return String::new();
    };
    let Ok(resp) = client.get(&manifest_asset.url).send() else {
        return String::new();
    };
    if !resp.status().is_success() {
        return String::new();
    }
    let Ok(raw) = resp.text() else {
        return String::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return String::new();
    };
    val["notes"].as_str().unwrap_or_default().trim().to_owned()
}

fn fetch_release_plan(client: &reqwest::blocking::Client) -> Result<ReleasePlan, String> {
    let current = current_version();
    let resp = client
        .get(LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(|_| "无法连接更新服务器，请检查网络连接".to_owned())?;
    if !resp.status().is_success() {
        return Err(format!(
            "获取最新版本失败（HTTP {}）",
            resp.status().as_u16()
        ));
    }
    let raw = resp.text().map_err(|_| "更新元数据读取失败".to_owned())?;
    let body: Value = serde_json::from_str(&raw).map_err(|_| "更新元数据解析失败".to_owned())?;
    let tag = body["tag_name"]
        .as_str()
        .ok_or_else(|| "发布信息缺少版本号".to_owned())?;
    let latest = tag.trim().trim_start_matches('v').to_owned();
    if parse_semver(&latest).is_none() {
        return Err("发布版本号格式无效".to_owned());
    }
    let release_url = body["html_url"]
        .as_str()
        .filter(|s| s.starts_with("https://"))
        .unwrap_or(RELEASES_PAGE)
        .to_owned();

    let has_update = is_newer(&current, &latest);
    if !has_update {
        return Ok(ReleasePlan {
            current_version: current,
            latest_version: latest,
            release_url,
            notes: String::new(),
            has_update: false,
            full: None,
            patch: None,
        });
    }

    let assets: Vec<ReleaseAsset> = body["assets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| {
            let name = a["name"].as_str()?.to_owned();
            let url = a["browser_download_url"].as_str()?.to_owned();
            if !url.starts_with("https://") {
                return None;
            }
            let size = if a["size"].is_null() { 0 } else { a["size"].as_u64()? };
            let sha256 = a["digest"]
                .as_str()
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(|h| h.to_ascii_lowercase())
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            Some(ReleaseAsset {
                name,
                url,
                size,
                sha256,
            })
        })
        .collect();

    let full_name = format!("Lumi-{latest}-{ANDROID_PLATFORM}.apk");
    let mut full = assets
        .iter()
        .find(|a| a.name == full_name)
        .cloned()
        .ok_or_else(|| "最新版本尚未包含 Android 安装包".to_owned())?;
    if full.sha256.is_none() {
        full.sha256 = fetch_asset_digest(client, &assets, "SHA256SUMS", &full.name);
    }
    if full.sha256.is_none() {
        return Err("缺少安装包校验摘要，无法验证完整性".to_owned());
    }

    let patch_name = format!("{full_name}.from-{current}.bsdiff");
    let patch = if installed_apk_path().is_some() {
        assets.iter().find(|a| a.name == patch_name).and_then(|p| {
            // Only prefer a delta patch when it saves strictly more than 10%.
            if p.size > 0 && full.size > p.size && (full.size - p.size) > full.size / 10 {
                let mut patch = p.clone();
                if patch.sha256.is_none() {
                    patch.sha256 =
                        fetch_asset_digest(client, &assets, "SHA256SUMS.bsdiff", &patch.name);
                }
                patch.sha256.is_some().then_some(patch)
            } else {
                None
            }
        })
    } else {
        None
    };

    let notes = fetch_manifest_notes(client, &assets);

    Ok(ReleasePlan {
        current_version: current,
        latest_version: latest,
        release_url,
        notes,
        has_update: true,
        full: Some(full),
        patch,
    })
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|_| "无法读取文件".to_owned())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|_| "读取文件失败".to_owned())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn download_verified(
    client: &reqwest::blocking::Client,
    asset: &ReleaseAsset,
    dst: &Path,
    max_bytes: u64,
) -> Result<(), String> {
    if asset.size > max_bytes {
        return Err("更新文件大小异常".to_owned());
    }
    let expected = asset
        .sha256
        .as_deref()
        .ok_or_else(|| "缺少文件校验摘要".to_owned())?;

    let kind = if max_bytes == MAX_APK_BYTES { "下载安装包" } else { "下载增量补丁" };
    stage(kind, 0, asset.size);
    let mut resp = client
        .get(&asset.url)
        .send()
        .map_err(|_| "下载更新失败，请检查网络".to_owned())?;
    if !resp.status().is_success() {
        return Err(format!("下载失败（HTTP {}）", resp.status().as_u16()));
    }

    let length = if asset.size > 0 { asset.size } else { resp.content_length().unwrap_or(0) };
    if length > max_bytes { return Err("更新文件过大".into()); }
    let mut file = fs::File::create(dst).map_err(|_| "无法创建临时更新文件".to_owned())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = resp
            .read(&mut buf)
            .map_err(|_| "下载中断，请重试".to_owned())?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes || (length > 0 && total > length) {
            return Err("下载文件超出大小限制".to_owned());
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|_| "写入更新文件失败".to_owned())?;
        stage(kind, total, length);
    }
    if total == 0 || (length > 0 && total != length) { return Err("下载大小不符".into()); }
    stage("校验更新", total, length);
    file.flush().map_err(|_| "写入更新文件失败".to_owned())?;

    let actual = hex_lower(&hasher.finalize());
    if actual != expected {
        return Err("更新文件校验不通过".to_owned());
    }
    Ok(())
}

fn read_offtin(buf: &[u8; 8]) -> i64 {
    let mut y = i64::from(buf[7] & 0x7f);
    for i in (0..7).rev() {
        y = (y << 8) | i64::from(buf[i]);
    }
    if (buf[7] & 0x80) != 0 { -y } else { y }
}

/// Applies a standard BSDIFF40 patch to `old` and returns the reconstructed bytes.
pub fn apply_bsdiff(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, String> {
    if patch.len() < 32 || &patch[..8] != b"BSDIFF40" {
        return Err("无效的 BSDIFF40 补丁头".to_owned());
    }
    let ctrl_len = read_offtin(patch[8..16].try_into().unwrap());
    let diff_len = read_offtin(patch[16..24].try_into().unwrap());
    let new_size = read_offtin(patch[24..32].try_into().unwrap());
    if ctrl_len < 0 || diff_len < 0 || new_size < 0 || (new_size as u64) > MAX_APK_BYTES {
        return Err("补丁头部长度无效".to_owned());
    }
    let ctrl_end = 32usize
        .checked_add(ctrl_len as usize)
        .ok_or_else(|| "补丁偏移溢出".to_owned())?;
    let diff_end = ctrl_end
        .checked_add(diff_len as usize)
        .ok_or_else(|| "补丁偏移溢出".to_owned())?;
    if diff_end > patch.len() {
        return Err("补丁数据不完整".to_owned());
    }

    let mut ctrl_reader = DecoderReader::new(&patch[32..ctrl_end]);
    let mut diff_reader = DecoderReader::new(&patch[ctrl_end..diff_end]);
    let mut extra_reader = DecoderReader::new(&patch[diff_end..]);

    let new_len = new_size as usize;
    let mut out = vec![0u8; new_len];
    let mut old_pos: i64 = 0;
    let mut new_pos: usize = 0;

    while new_pos < new_len {
        let mut ctrl_buf = [0u8; 24];
        ctrl_reader
            .read_exact(&mut ctrl_buf)
            .map_err(|_| "补丁控制流损坏".to_owned())?;
        let add_len = read_offtin(ctrl_buf[0..8].try_into().unwrap());
        let copy_len = read_offtin(ctrl_buf[8..16].try_into().unwrap());
        let seek_delta = read_offtin(ctrl_buf[16..24].try_into().unwrap());
        if add_len < 0 || copy_len < 0 {
            return Err("补丁控制块无效".to_owned());
        }
        let add_usize = add_len as usize;
        if new_pos
            .checked_add(add_usize)
            .is_none_or(|end| end > new_len)
        {
            return Err("补丁写入越界".to_owned());
        }
        diff_reader
            .read_exact(&mut out[new_pos..new_pos + add_usize])
            .map_err(|_| "补丁差分流损坏".to_owned())?;
        for i in 0..add_usize {
            let src_idx = old_pos.saturating_add(i as i64);
            if src_idx >= 0 && (src_idx as usize) < old.len() {
                out[new_pos + i] = out[new_pos + i].wrapping_add(old[src_idx as usize]);
            }
        }
        new_pos += add_usize;
        old_pos = old_pos
            .checked_add(add_len)
            .ok_or_else(|| "补丁偏移溢出".to_owned())?;

        let copy_usize = copy_len as usize;
        if new_pos
            .checked_add(copy_usize)
            .is_none_or(|end| end > new_len)
        {
            return Err("补丁附加流越界".to_owned());
        }
        extra_reader
            .read_exact(&mut out[new_pos..new_pos + copy_usize])
            .map_err(|_| "补丁附加流损坏".to_owned())?;
        new_pos += copy_usize;
        old_pos = old_pos
            .checked_add(seek_delta)
            .ok_or_else(|| "补丁偏移溢出".to_owned())?;
    }

    Ok(out)
}

fn try_stage_delta(
    client: &reqwest::blocking::Client,
    installed_apk: &Path,
    patch: &ReleaseAsset,
    full: &ReleaseAsset,
    part_dst: &Path,
) -> Result<(), String> {
    let patch_file = part_dst.with_extension("bsdiff");
    let result = (|| -> Result<(), String> {
        download_verified(client, patch, &patch_file, MAX_PATCH_BYTES)?;
        stage("合成安装包", patch.size, patch.size);
        let old_bytes = fs::read(installed_apk).map_err(|_| "无法读取当前安装包".to_owned())?;
        let patch_bytes = fs::read(&patch_file).map_err(|_| "无法读取补丁文件".to_owned())?;
        let rebuilt = apply_bsdiff(&old_bytes, &patch_bytes)?;
        let expected = full
            .sha256
            .as_deref()
            .ok_or_else(|| "缺少目标校验摘要".to_owned())?;
        let actual = hex_lower(&Sha256::digest(&rebuilt));
        if actual != expected {
            return Err("增量合成结果校验不通过".to_owned());
        }
        fs::write(part_dst, &rebuilt).map_err(|_| "写入合成安装包失败".to_owned())?;
        Ok(())
    })();
    let _ = fs::remove_file(&patch_file);
    result
}

pub fn check_update(dir: &Path) -> Result<Value, String> {
    run_once("检查更新", || check_release(dir))
}

fn check_release(dir: &Path) -> Result<Value, String> {
    let client = http_client()?;
    let plan = fetch_release_plan(&client)?;
    let staged = staged_apk_path(dir);
    let ready = plan.full.as_ref().is_some_and(|full| {
        full.sha256.as_deref().is_some_and(|expected| {
            staged.is_file() && sha256_file(&staged).ok().as_deref() == Some(expected)
        })
    });
    let (mode, download_size, full_size) = match (&plan.patch, &plan.full) {
        (Some(p), Some(f)) => ("delta", p.size, f.size),
        (None, Some(f)) => ("full", f.size, f.size),
        _ => ("none", 0, 0),
    };
    Ok(json!({
        "currentVersion": plan.current_version,
        "latestVersion": plan.latest_version,
        "hasUpdate": plan.has_update,
        "mode": mode,
        "downloadSize": download_size,
        "fullSize": full_size,
        "readyToInstall": ready,
        "releaseUrl": plan.release_url,
        "notes": plan.notes,
    }))
}

pub fn download_update(dir: &Path) -> Result<Value, String> {
    run_once("获取版本信息", || download_release(dir))
}

fn download_release(dir: &Path) -> Result<Value, String> {

    let client = http_client()?;
    let plan = fetch_release_plan(&client)?;
    if !plan.has_update {
        return Err("当前已是最新版本".to_owned());
    }
    let full = plan
        .full
        .ok_or_else(|| "最新版本缺少 Android 安装包".to_owned())?;

    let dst = staged_apk_path(dir);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|_| "无法创建更新目录".to_owned())?;
    }

    // Reuse already-staged verified APK if the user cancelled the installer earlier.
    if let Some(expected) = full.sha256.as_deref()
        && dst.is_file()
        && sha256_file(&dst).ok().as_deref() == Some(expected)
    {
        return Ok(json!({
            "version": plan.latest_version,
            "mode": "cached",
            "downloadedBytes": 0,
            "fullBytes": full.size,
            "readyToInstall": true,
            "releaseUrl": plan.release_url,
        }));
    }

    let part = dst.with_extension("apk.part");
    let _ = fs::remove_file(&part);

    let mut mode = "full";
    let mut downloaded = full.size;
    if let (Some(patch), Some(installed)) = (&plan.patch, installed_apk_path()) {
        if try_stage_delta(&client, &installed, patch, &full, &part).is_ok() {
            mode = "delta";
            downloaded = patch.size;
        } else {
            let _ = fs::remove_file(&part);
        }
    }
    if mode == "full"
        && let Err(err) = download_verified(&client, &full, &part, MAX_APK_BYTES)
    {
        let _ = fs::remove_file(&part);
        return Err(err);
    }
    if downloaded == 0 { downloaded = fs::metadata(&part).map_err(|_| "更新文件不可用")?.len(); }
    fs::rename(&part, &dst).map_err(|_| {
        let _ = fs::remove_file(&part);
        "保存更新安装包失败".to_owned()
    })?;

    Ok(json!({
        "version": plan.latest_version,
        "mode": mode,
        "downloadedBytes": downloaded,
        "fullBytes": if full.size == 0 { downloaded } else { full.size },
        "readyToInstall": true,
        "releaseUrl": plan.release_url,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_taps_join_progress_and_retry_after_failure() {
        let (entered, wait) = std::sync::mpsc::channel();
        let (finish, hold) = std::sync::mpsc::channel();
        let task = std::thread::spawn(move || run_once("准备", || {
            stage("下载", 1024, 4096);
            entered.send(()).unwrap();
            hold.recv().unwrap();
            Err("模拟失败".to_owned())
        }));
        wait.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        for _ in 0..25 {
            let v = run_once("重复", || panic!("restarted the download")).unwrap();
            assert_eq!(v["joined"], true);
        }
        assert_eq!(progress(),json!({"active":true,"phase":"下载","bytes":1024,"total":4096}));
        finish.send(()).unwrap();
        assert!(task.join().unwrap().is_err());
        assert_eq!(progress()["failed"],true);
        run_once("重试", || Ok(json!({"readyToInstall":true}))).unwrap();
        assert_eq!(progress()["result"]["readyToInstall"], true);
    }

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer("0.1.0", "0.1.1"));
        assert!(is_newer("v0.1.1", "v0.2.0"));
        assert!(is_newer("0.1.9", "0.1.10"));
        assert!(!is_newer("0.1.1", "0.1.1"));
        assert!(!is_newer("0.2.0", "0.1.9"));
        assert!(!is_newer("0.1.1", "invalid"));
    }

    #[test]
    fn parse_sha256_sums_matches_exact_filename() {
        let hash = "a".repeat(64);
        let sums = format!("{hash}  Lumi-0.1.2-Android-arm64.apk\n");
        assert_eq!(
            parse_sha256_file(&sums, "Lumi-0.1.2-Android-arm64.apk").as_deref(),
            Some(hash.as_str())
        );
        assert!(parse_sha256_file(&sums, "other.apk").is_none());
    }

    #[test]
    fn offtin_handles_positive_and_negative() {
        assert_eq!(read_offtin(&[5, 0, 0, 0, 0, 0, 0, 0]), 5);
        assert_eq!(read_offtin(&[5, 0, 0, 0, 0, 0, 0, 0x80]), -5);
        assert_eq!(read_offtin(&[0, 1, 0, 0, 0, 0, 0, 0]), 256);
    }

    #[test]
    fn bsdiff_rejects_bad_magic() {
        assert!(apply_bsdiff(b"old", b"NOTBSDIFF").is_err());
    }
}
