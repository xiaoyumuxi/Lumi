//! Windows checks signed manifests only. The UI shares the launcher's install
//! root, but the launcher still owns a kill-on-close Job. Keep staging disabled.
use super::Ui;
use nsh_core::prelude::*;
#[cfg(not(windows))]
use nsh_core::runtime::{UpdatePromptOptions, prompt_for_update};
use nsh_updater::{CONFIG_ASSET, Config, install::Installation};
use serde_json::Value;
use std::{
    fs, io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const RELEASES: &str = "https://github.com/xiaoyumuxi/Lumi-release/releases";
// The tray can recreate the main window (and its Ui) during a single launch.
static STARTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub(super) enum Status {
    #[default]
    Idle,
    Checking,
    Unavailable,
    InvalidConfig,
    #[cfg(not(windows))]
    Prompt,
    #[cfg(any(windows, test))]
    Available,
    #[cfg(any(windows, test))]
    NoOffer,
    #[cfg(any(windows, test))]
    Failed,
}

impl Status {
    fn should_check_on_start(self, enabled: bool, save: Option<bool>) -> bool {
        enabled && save.is_none() && self == Self::Idle
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "尚未检查更新",
            Self::Checking => "正在检查更新…",
            Self::Unavailable => "当前环境不支持内置更新，请查看官方发布页",
            Self::InvalidConfig => "签名更新未配置或配置无效，请查看官方发布页",
            #[cfg(any(windows, test))]
            Self::Available => "签名清单有新版本，请到官方发布页手动下载",
            #[cfg(any(windows, test))]
            Self::NoOffer => "签名清单未提供适用的新版本",
            #[cfg(any(windows, test))]
            Self::Failed => "清单获取或验签失败，无法确认更新状态",
            #[cfg(not(windows))]
            Self::Prompt => "以 NSH 提示为准，无提示时无法确认更新状态",
        }
    }
}

pub(super) fn is_translocated() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(|s| s.contains("/AppTranslocation/")))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

pub(super) fn current() -> String {
    let runtime = app_info()
        .and_then(|info| info.version)
        .filter(|v| !v.is_empty());
    let raw = runtime.unwrap_or_else(|| {
        serde_json::from_str::<Value>(include_str!("../../nsh.json"))
            .ok()
            .and_then(|v| v["version"].as_str().map(str::to_owned))
            .unwrap_or_default()
    });
    raw.strip_prefix('v').unwrap_or(&raw).to_owned()
}

// NSH 0.10 treats missing config like no update, and permits unsigned GitHub
// feeds. Check the packaged Rust runner's actual asset before invoking it.
fn validate(bytes: &[u8], id: &str, version: &str) -> Result<Config, Status> {
    let config = Config::parse(bytes).map_err(|_| Status::InvalidConfig)?;
    if config.id != id
        || config.version != version
        || !config.has_source()
        || config.public_key.is_none()
    {
        return Err(Status::InvalidConfig);
    }
    Ok(config)
}

fn preflight(id: &str, version: &str) -> Result<Config, Status> {
    if std::env::var_os("NSH_APP_DIR").is_some() {
        return Err(Status::Unavailable);
    }
    let exe = std::env::current_exe().map_err(|_| Status::Unavailable)?;
    let bin = exe.parent().ok_or(Status::Unavailable)?;
    #[cfg(target_os = "macos")]
    let resources = bin
        .parent()
        .ok_or(Status::Unavailable)?
        .join("Resources/nsh");
    #[cfg(not(target_os = "macos"))]
    let resources = bin.join("nsh");
    let bytes =
        fs::read(resources.join("assets").join(CONFIG_ASSET)).map_err(|_| Status::InvalidConfig)?;
    let config = validate(&bytes, id, version)?;
    Installation::current(id, &bytes).ok_or(Status::Unavailable)?;
    Ok(config)
}

#[cfg(any(windows, test))]
fn signed_check(
    config: &Config,
    platform: &str,
    get: impl Fn(&str, u64) -> Option<Vec<u8>>,
) -> Status {
    let Some(url) = config.signature_url() else {
        return Status::InvalidConfig;
    };
    let Some(manifest) = get(&config.manifest_url(), 1 << 20) else {
        return Status::Failed;
    };
    let Some(signature) = get(&url, 4096) else {
        return Status::Failed;
    };
    match config.check(&manifest, Some(&signature), platform) {
        Ok(Some(_)) => Status::Available,
        Ok(None) => Status::NoOffer,
        Err(_) => Status::Failed,
    }
}

#[cfg(windows)]
fn manual_check(config: &Config) -> Status {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .build()
        .into();
    signed_check(config, &nsh_updater::platform(), |url, limit| {
        let mut response = agent.get(url).call().ok()?;
        if response.status() != 200 {
            return None;
        }
        response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .ok()
    })
}

pub(super) fn check(ui: Ui) {
    request(ui, false);
}

fn request(ui: Ui, quiet: bool) {
    #[cfg(windows)]
    let _ = quiet;
    if ui.release_status.get_untracked() == Status::Checking {
        return;
    }
    STARTED.store(true, Ordering::Relaxed);
    let Some((id, version)) = app_info()
        .filter(|info| !info.development)
        .and_then(|info| info.id.zip(info.version))
    else {
        ui.release_status.set(Status::Unavailable);
        return;
    };
    ui.release_status.set(Status::Checking);
    ui.owner.run(|| {
        spawn(async move {
            #[cfg(windows)]
            let status = blocking(move || {
                preflight(&id, &version)
                    .map(|config| manual_check(&config))
                    .unwrap_or_else(|status| status)
            })
            .await
            .unwrap_or(Status::Unavailable);
            #[cfg(not(windows))]
            let status = match blocking(move || preflight(&id, &version)).await {
                Ok(Ok(_)) => {
                    // Returns () even without a host; never infer success or latest.
                    prompt_for_update(UpdatePromptOptions::default().quiet(quiet)).await;
                    Status::Prompt
                }
                Ok(Err(status)) => status,
                Err(_) => Status::Unavailable,
            };
            ui.release_status.set(status);
        })
    });
}

pub(super) fn open(ui: Ui) {
    ui.owner.run(|| {
        spawn(async move {
            if !open_url(RELEASES).await {
                ui.message.set("无法打开 GitHub 官方发布页".into());
            }
        })
    });
}

fn preference(dir: &Path, save: Option<bool>) -> io::Result<bool> {
    let file = dir.join("desktop-auto-check.json");
    if let Some(enabled) = save {
        fs::create_dir_all(dir)?;
        let temp = file.with_extension(format!("{}.tmp", std::process::id()));
        let mut output = fs::File::create_new(&temp)?;
        let result = (|| {
            use io::Write;
            output.write_all(enabled.to_string().as_bytes())?;
            drop(output);
            fs::rename(&temp, file)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result?;
        return Ok(enabled);
    }
    match fs::read(file) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

pub(super) fn sync_preference(ui: Ui, save: Option<bool>) {
    if ui.update_pending.get_untracked() {
        return;
    }
    let Some(dir) = data_dir() else {
        ui.message
            .set("无法访问应用数据目录，自动检查偏好不可用".into());
        return;
    };
    ui.update_pending.set(true);
    ui.owner.run(|| {
        spawn(async move {
            match blocking(move || preference(&dir, save)).await {
                Ok(Ok(enabled)) => {
                    ui.update_auto_check.set(enabled);
                    if ui
                        .release_status
                        .get_untracked()
                        .should_check_on_start(enabled, save)
                        && !STARTED.swap(true, Ordering::Relaxed)
                    {
                        request(ui, true);
                    }
                }
                _ => ui.message.set(
                    if save.is_some() {
                        "自动检查偏好保存失败"
                    } else {
                        "读取偏好失败，已跳过自动检查"
                    }
                    .into(),
                ),
            }
            ui.update_pending.set(false);
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsigned_or_invalid_feeds() {
        for bytes in [
            "",
            "{}",
            r#"{"id":"test","version":"1.0.0","github":"owner/repo"}"#,
            r#"{"id":"test","version":"1.0.0","github":"owner/repo","publicKey":"bad"}"#,
        ] {
            assert_eq!(
                validate(bytes.as_bytes(), "test", "1.0.0"),
                Err(Status::InvalidConfig)
            );
        }
    }

    #[test]
    fn requires_signed_feed_for_this_build() {
        // Public Ed25519 base point, not an application key.
        let feed = serde_json::json!({
            "id": "test", "version": "1.0.0", "github": "owner/repo",
            "publicKey": format!("WG{}Y=", "Zm".repeat(20)),
        });
        let bytes = serde_json::to_vec(&feed).unwrap();
        assert!(validate(&bytes, "test", "1.0.0").is_ok());
        assert_eq!(
            validate(&bytes, "other", "1.0.0"),
            Err(Status::InvalidConfig)
        );
        assert_eq!(
            validate(&bytes, "test", "1.0.1"),
            Err(Status::InvalidConfig)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn nested_runner_finds_the_whole_app() {
        let root = std::env::temp_dir().join(format!("Lumi-test-{}.app", std::process::id()));
        fs::create_dir(&root).unwrap();
        let bin = root.join("Contents/MacOS");
        let resources = root.join("Contents/Resources/nsh");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(resources.join("assets")).unwrap();
        let config = br#"{"id":"test","version":"1.0.0"}"#;
        fs::write(resources.join("assets").join(CONFIG_ASSET), config).unwrap();
        fs::write(resources.join("app.json"), config).unwrap();
        for name in ["Lumi", "Lumi-ui", "lumi-core", "rill"] {
            fs::write(bin.join(name), name).unwrap();
        }
        let runner = bin.join("Lumi-ui");
        assert!(Installation::of(&runner, "test", b"different").is_none());
        let app = Installation::of(&runner, "test", config).unwrap();
        let base = app.delta_base(io::sink()).unwrap();
        assert_eq!(base, nsh_updater::delta::base(&root, io::sink()).unwrap());
        fs::write(bin.join("Lumi"), "new launcher").unwrap();
        assert_ne!(base, app.delta_base(io::sink()).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn windows_checks_only_signed_metadata() {
        // Disposable test vector: 32 bytes of 0x01.
        let mut config = Config::default();
        config.id = "test".into();
        config.version = "1.0.0".into();
        config.github = Some("owner/repo".into());
        config.public_key = Some("iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=".into());
        let platform = "windows-x86_64";
        let manifest =
            br#"{"id":"test","version":"2.0.0","platforms":{"windows-x86_64":{"url":"Lumi.zip"}}}"#;
        let sig =
            nsh_updater::sign("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", manifest).unwrap();
        let check = |config: &Config, bytes: &[u8], signature: Option<&[u8]>| {
            signed_check(config, platform, |url, _| {
                if url == config.manifest_url() {
                    return Some(bytes.to_vec());
                }
                assert_eq!(Some(url), config.signature_url().as_deref());
                signature.map(<[u8]>::to_vec)
            })
        };
        let signed = Some(sig.as_bytes());
        assert_eq!(check(&config, manifest, signed), Status::Available);
        assert_eq!(check(&config, manifest, None), Status::Failed);
        let mut changed = manifest.to_vec();
        changed.push(b' ');
        assert_eq!(check(&config, &changed, signed), Status::Failed);
        config.version = "2.0.0".into();
        assert_eq!(check(&config, manifest, signed), Status::NoOffer);
        config.public_key = None;
        assert_eq!(check(&config, manifest, None), Status::InvalidConfig);
    }

    #[test]
    fn startup_respects_preference_and_manual_checks() {
        assert!(Status::Idle.should_check_on_start(true, None));
        assert!(!Status::Idle.should_check_on_start(false, None));
        assert!(!Status::Idle.should_check_on_start(true, Some(true)));
        assert!(!Status::Checking.should_check_on_start(true, None));
        #[cfg(not(windows))]
        assert!(!Status::Prompt.should_check_on_start(true, None));
    }

    #[test]
    fn preference_round_trip_in_isolation() {
        let dir = std::env::temp_dir().join(format!("lumi-update-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        assert!(preference(&dir, None).unwrap());
        for enabled in [false, true] {
            preference(&dir, Some(enabled)).unwrap();
            assert_eq!(preference(&dir, None).unwrap(), enabled);
        }
        fs::write(dir.join("desktop-auto-check.json"), "broken").unwrap();
        assert!(preference(&dir, None).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
