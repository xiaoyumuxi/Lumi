use super::*;
use reqwest::Url;
use std::sync::{LazyLock, Mutex};
pub(super) use subscription::agent;
use subscription::{LIMIT, UserInfo, allowed};

pub(super) fn hours(p: &V) -> u64 {
    p["intervalHours"]
        .as_u64()
        .filter(|n| matches!(n, 6 | 12 | 24))
        .unwrap_or(12)
}

pub(super) fn preferences(p: &mut V, body: &V) -> Result<(), &'static str> {
    if let Some(value) = body.get("url") {
        let url = value.as_str().ok_or("invalid url")?;
        if url.is_empty() {
            p["kind"] = json!("local");
            for k in [
                "url",
                "autoUpdate",
                "intervalHours",
                "intervalMinutes",
                "timeoutSeconds",
                "userAgent",
                "used",
                "total",
                "expire",
            ] {
                p.as_object_mut().unwrap().remove(k);
            }
        } else {
            if url.len() > 8192
                || url.chars().any(char::is_control)
                || !Url::parse(url).is_ok_and(|u| allowed(&u))
            {
                return Err("invalid url");
            }
            p["kind"] = json!("remote");
            p["url"] = json!(url);
        }
    }
    if body.get("intervalHours").is_some() && body.get("intervalMinutes").is_none() {
        p.as_object_mut().unwrap().remove("intervalMinutes");
    }
    subscription::apply_metadata(p, body)?;
    for k in ["autoUpdate", "intervalHours", "userAgent"] {
        if let Some(value) = body.get(k) {
            if p["kind"] != "remote" || !p["url"].is_string() {
                return Err("remote subscription required");
            }
            p[k] = value.clone();
            match k {
                "autoUpdate" if !value.is_boolean() => return Err("invalid autoUpdate"),
                "intervalHours" if !matches!(value.as_u64(), Some(6 | 12 | 24)) => {
                    return Err("invalid intervalHours");
                }
                "userAgent" => p[k] = json!(agent(p)?),
                _ => {}
            }
        }
    }
    Ok(())
}

pub(super) fn public_stats(v: &V) -> lumi_types::SourceStats {
    let count = |key: &str| v[key].as_u64().filter(|n| *n <= LIMIT as u64);
    lumi_types::SourceStats {
        groups: count("groups"),
        rule_sets: count("ruleSets"),
        rules: count("rules"),
    }
}

// A manual refresh and a scheduled one must share the same reservation.
static RUNNING: LazyLock<Mutex<HashSet<(usize, String)>>> = LazyLock::new(Mutex::default);
struct Reservation((usize, String));
impl Reservation {
    fn acquire(s: &Shared, id: &str) -> Option<Self> {
        let key = (std::sync::Arc::as_ptr(s) as usize, id.to_owned());
        if !RUNNING.lock().unwrap().insert(key.clone()) {
            return None;
        }
        Some(Self(key))
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        RUNNING.lock().unwrap().remove(&self.0);
    }
}

fn due(p: &V, time: u64) -> bool {
    subscription::refresh_due(p, time)
}

#[test]
fn subscription_offline_schedule() {
    let hour = 3_600_000;
    let mut p = json!({"kind":"remote","url":"https://example.invalid/","updated":42});
    assert!(!due(&p, u64::MAX));
    p["autoUpdate"] = json!(true);
    for h in [6, 12, 24] {
        p["intervalHours"] = json!(h);
        assert!(!due(&p, 41 + h * hour));
        assert!(due(&p, 42 + h * hour));
    }
    p["kind"] = json!("local");
    assert!(!due(&p, u64::MAX));
}

#[cfg(test)]
pub(super) fn check_reservation(s: &Shared) {
    let first = Reservation::acquire(s, "r").unwrap();
    assert!(Reservation::acquire(s, "r").is_none());
    assert!(Reservation::acquire(s, "other").is_some());
    drop(first);
    assert!(Reservation::acquire(s, "r").is_some());
}

pub(crate) async fn schedule(s: Shared) {
    let mut retry = std::collections::HashMap::<String, u64>::new();
    loop {
        let ids = {
            let d = s.lock().await;
            let time = now();
            retry.retain(|_, until| *until > time);
            d.profiles
                .iter()
                .filter(|p| due(p, time))
                .filter_map(|p| p["id"].as_str())
                .filter(|id| !retry.contains_key(*id))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        for id in ids {
            if refresh(s.clone(), id.clone(), true).await.is_err() {
                retry.insert(id, now() + 15 * 60_000);
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

pub(super) async fn refresh(s: Shared, id: String, automatic: bool) -> Reply {
    let reservation =
        Reservation::acquire(&s, &id).ok_or_else(|| bad("subscription update in progress"))?;
    let before = {
        let d = s.lock().await;
        let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
        let p = &d.profiles[idx];
        if p["kind"] != "remote" || (automatic && !due(p, now())) {
            return Err(bad("subscription not eligible"));
        }
        p.clone()
    };
    let url = before["url"]
        .as_str()
        .ok_or_else(|| bad("missing url"))?
        .to_owned();
    let ua = agent(&before).map_err(bad)?.to_owned();
    let seconds = subscription::timeout_seconds(&before).map_err(bad)?;
    // A disconnected HTTP client cannot cancel blocking I/O. Keep the guard
    // with the actual download, then hold it through the atomic installation.
    let (_reservation, result) = tokio::task::spawn_blocking(move || {
        (
            reservation,
            subscription::fetch_remote_with_timeout(&url, &ua, seconds),
        )
    })
    .await
    .map_err(|_| bad(subscription::INVALID))?;
    let (payload, info) = result.map_err(bad)?;
    install(s, id, before, &payload, info).await
}

pub(super) async fn install(
    s: Shared,
    id: String,
    before: V,
    payload: &str,
    info: UserInfo,
) -> Reply {
    let payload = subscription::decode_payload(payload).map_err(bad)?;
    let report = config::inspect_import(&payload).map_err(|_| bad(subscription::INVALID))?;
    let names: Vec<_> = report.accepted.iter().map(|n| n.name.clone()).collect();
    let mut d = s.lock().await;
    let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
    if d.profiles[idx] != before {
        return Err(bad("subscription changed during download"));
    }
    let active = d.settings["activeProfileId"] == id;
    let update = state::Update {
        payload: &report.sanitized_payload,
        names: &names,
        stats: subscription::stats(&payload),
        usage: info,
        skipped: report.skipped.len() as u64,
    };
    let next = state::refreshed(&before, active, update, now()).map_err(refuse)?;
    let reload = active && d.worker.is_some() && before["rawConfig"] != next["rawConfig"];
    d.profiles[idx] = next.clone();
    if active && config::selected(&d.settings, &d.profiles).is_err() {
        d.profiles[idx] = before;
        return Err(bad("subscription conflicts with active selection"));
    }
    let path = d.dir.join("profiles.json");
    if let Err(e) = save(&path, &V::Array(d.profiles.clone())) {
        d.profiles[idx] = before;
        return Err(bad(e));
    }
    if reload {
        let settings = d.settings.clone();
        let started = d.started;
        if d.apply(settings, false).await.is_err() {
            d.profiles[idx] = before;
            save(&path, &V::Array(d.profiles.clone())).map_err(bad)?;
            // apply can restart with the candidate profile before returning an
            // error. Restore the previous document before retrying the worker.
            if d.worker.is_none() || d.started != started {
                if d.worker.is_some() {
                    d.stop()
                        .await
                        .map_err(|_| bad("subscription rollback failed"))?;
                }
                d.start()
                    .await
                    .map_err(|_| bad("previous subscription restored; worker stopped"))?;
            }
            return Err(bad("subscription reload failed"));
        }
    }
    Ok(Json(json!(summary(&next))))
}
