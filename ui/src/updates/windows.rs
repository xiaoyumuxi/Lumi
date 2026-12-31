use super::{Status, Ui, windows_package as package};
use nsh_core::prelude::*;
use nsh_updater::{Available, Config, delta};
use std::{
    env,
    fs::{self, File},
    io::{self, BufWriter, Read},
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(test)]
mod tests;

struct Offer {
    update: Available,
    manifest: Vec<u8>,
    signature: Vec<u8>,
    bin: PathBuf,
    session: PathBuf,
}

fn get(url: &str, seconds: u64) -> io::Result<impl Read + use<>> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_global(Some(Duration::from_secs(seconds)))
        .build()
        .into();
    let response = agent.get(url).call().map_err(io::Error::other)?;
    if response.status() != 200 {
        return Err(io::Error::other("Unexpected update response"));
    }
    Ok(response.into_body().into_reader())
}

fn metadata(url: &str, limit: u64) -> Result<Vec<u8>, Status> {
    let mut bytes = Vec::new();
    get(url, 20)
        .and_then(|reader| reader.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|_| Status::Failed)?;
    Ok(bytes)
}

fn check(config: Config) -> Result<Offer, Status> {
    if !package::pinned(&config) {
        return Err(Status::InvalidConfig);
    }
    let session = session().ok_or(Status::Unavailable)?;
    let exe = env::current_exe().map_err(|_| Status::Unavailable)?;
    let bin = exe.parent().ok_or(Status::Unavailable)?.to_owned();
    package::check_layout(&bin).map_err(|_| Status::Unavailable)?;
    let manifest = metadata(&config.manifest_url(), 1 << 20)?;
    let signature = metadata(&config.signature_url().ok_or(Status::InvalidConfig)?, 4096)?;
    let update = package::verify(&config, &manifest, &signature)
        .map_err(|_| Status::Failed)?
        .ok_or(Status::NoOffer)?;
    Ok(Offer {
        update,
        manifest,
        signature,
        bin,
        session,
    })
}

fn session() -> Option<PathBuf> {
    env::var_os(package::SESSION)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_dir())
}

pub(super) fn ready() -> Option<Status> {
    let dir = session()?.join("ready");
    if dir.join("delta.tar").is_file() {
        Some(Status::ReadyDelta)
    } else if dir.join("full.zip").is_file() {
        Some(Status::ReadyFull)
    } else {
        None
    }
}

// Build NSH's canonical tar from the distributed files only. Hard links in
// our private scratch avoid copying the installed binaries on the same drive.
fn baseline(bin: &Path, scratch: &Path, expected: &str) -> io::Result<Vec<u8>> {
    package::check_layout(bin)?;
    let mut size = 0;
    for file in package::FILES {
        let src = bin.join(file);
        size += src.metadata()?.len();
        if size > package::LIMIT {
            return Err(io::Error::other("Oversized delta base"));
        }
        let dest = scratch.join(file);
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::hard_link(&src, &dest).or_else(|_| fs::copy(&src, &dest).map(|_| ()))?;
    }
    let mut base = Vec::with_capacity(size as usize + 64 * 1024);
    if !delta::base(scratch, &mut base)
        .map_err(io::Error::other)?
        .eq_ignore_ascii_case(expected)
    {
        return Err(io::Error::other("Installed files differ from delta base"));
    }
    Ok(base)
}

impl Offer {
    fn patch(
        &self,
        dir: &Path,
        fetch: &impl Fn(&str) -> io::Result<Box<dyn Read>>,
    ) -> io::Result<()> {
        let d = self
            .update
            .delta
            .as_ref()
            .filter(|d| d.size > 0 && d.size < self.update.size.unwrap_or(0))
            .ok_or_else(|| io::Error::other("No compatible delta"))?;
        let scratch = tempfile::tempdir_in(&self.session)?;
        let base = baseline(&self.bin, &scratch.path().join("base"), &d.base)?;
        let patch = scratch.path().join("patch");
        package::checked_copy(
            fetch(&d.url)?,
            File::create_new(&patch)?,
            &d.sha256,
            Some(d.size),
        )?;
        let out = scratch.path().join("result");
        delta::apply(
            &base,
            File::open(patch)?,
            BufWriter::new(File::create_new(&out)?),
            &d.result,
        )
        .map_err(io::Error::other)?;
        if out.metadata()?.len() > package::LIMIT {
            return Err(io::Error::other("Oversized delta result"));
        }
        fs::rename(out, dir.join("delta.tar"))
    }

    fn download(&self, fetch: impl Fn(&str) -> io::Result<Box<dyn Read>>) -> io::Result<Status> {
        let scratch = tempfile::tempdir_in(&self.session)?;
        let dir = scratch.path();
        let status = if self.patch(dir, &fetch).is_ok() {
            Status::ReadyDelta
        } else {
            let hash = self
                .update
                .sha256
                .as_deref()
                .ok_or_else(|| io::Error::other("Missing digest"))?;
            package::checked_copy(
                fetch(&self.update.url)?,
                File::create_new(dir.join("full.zip"))?,
                hash,
                self.update.size,
            )?;
            Status::ReadyFull
        };
        fs::write(dir.join("latest.json"), &self.manifest)?;
        fs::write(dir.join("latest.json.sig"), &self.signature)?;
        // The supervisor must never see a partial download, even on quit.
        fs::rename(dir, self.session.join("ready"))?;
        Ok(status)
    }
}

pub(crate) fn restart(ui: Ui) {
    if !request_restart() {
        ui.release_status.set(Status::RestartFailed);
    }
}

fn request_restart() -> bool {
    if let Some(dir) = session().filter(|_| ready().is_some())
        && fs::write(dir.join("ready/restart"), []).is_ok()
    {
        nsh_core::element::desktop::quit();
        return true;
    }
    false
}

pub(super) async fn request(ui: Ui, id: String, version: String, quiet: bool) -> Status {
    let prefs = data_dir();
    let (offer, automatic) = match blocking(move || {
        let offer = super::preflight(&id, &version).and_then(check)?;
        // The window can be disposed while checking. Read the latest saved
        // consent, not the original window's signals.
        let automatic = quiet
            && prefs.is_some_and(|dir| {
                super::preference(&dir, None).unwrap_or(false)
                    && super::bool_pref(&dir.join("desktop-auto-install.json"), None, false)
                        .unwrap_or(false)
            });
        Ok((offer, automatic))
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(status)) => return status,
        Err(_) => return Status::Failed,
    };
    let now = if automatic {
        false
    } else {
        let notes: String = offer
            .update
            .notes
            .as_deref()
            .unwrap_or_default()
            .chars()
            .take(450)
            .collect();
        let answer = nsh_base::alert_dialog()
            .title(format!("发现 Lumi v{}", offer.update.version))
            .description(format!(
                "优先下载增量补丁，不适用时下载完整更新包。安装会短暂中断连接。\n\n{notes}"
            ))
            .cancel("later", "稍后提醒")
            .action("exit", "退出时安装")
            .action("now", "更新并重启")
            .show()
            .await;
        match answer.ok().and_then(|a| a.action).as_deref() {
            Some("now") => true,
            Some("exit") => false,
            _ => return Status::Available,
        }
    };
    ui.release_status.set(Status::Downloading);
    let status = match blocking(move || offer.download(|url| Ok(Box::new(get(url, 300)?)))).await {
        Ok(Ok(status)) => status,
        _ => return Status::DownloadFailed,
    };
    if now && !request_restart() {
        return Status::RestartFailed;
    }
    status
}
