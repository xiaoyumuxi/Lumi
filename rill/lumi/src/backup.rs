//! Desktop side of backups: persistence and worker restart around the shared
//! format in `lumi_shared::backup`.
use crate::{
    engine::{Daemon, now, save},
    state,
};
use lumi_shared::backup::{self, Platform, Restored, install_rule_sets, validate_import};
use serde_json::{Value as V, json};

pub enum RestoreError {
    Invalid(String),
    Failed(String),
}

/// Settings come from `Daemon::public()`, which strips WebDAV credentials.
pub fn export(d: &Daemon) -> Result<V, String> {
    backup::export(d.public(), &d.profiles, &d.dir, Platform::Desktop, now())
}

/// Transactionally replace settings and profiles. The running worker is stopped
/// first and either restarted from the restored state or fully rolled back.
pub async fn restore(d: &mut Daemon, body: &V) -> Result<V, RestoreError> {
    let restored =
        validate_import(body, &d.settings, Platform::Desktop).map_err(RestoreError::Invalid)?;
    let sets = install_rule_sets(&d.dir, body).map_err(RestoreError::Invalid)?;
    let result = replace(d, restored).await;
    if result.is_err() {
        sets.rollback();
    }
    result
}

async fn replace(d: &mut Daemon, restored: Restored) -> Result<V, RestoreError> {
    let old_settings = d.settings.clone();
    let old_profiles = d.profiles.clone();
    let was_running = d.is_running();
    if was_running {
        d.stop().await.map_err(RestoreError::Failed)?;
    }
    let profiles_path = d.dir.join("profiles.json");
    let settings_path = d.dir.join("settings.json");
    let write = |settings: &V, profiles: &[V]| -> Result<(), String> {
        save(&profiles_path, &V::Array(profiles.to_vec()))?;
        save(&settings_path, settings)?;
        Ok(())
    };
    let has_active = state::active(&restored.settings, &restored.profiles).is_some();
    d.settings = restored.settings;
    d.profiles = restored.profiles;
    if let Err(error) = write(&d.settings, &d.profiles) {
        d.settings = old_settings;
        d.profiles = old_profiles;
        let _ = write(&d.settings, &d.profiles);
        if was_running {
            let _ = d.start().await;
        }
        return Err(RestoreError::Failed(error));
    }
    if was_running
        && has_active
        && let Err(error) = d.start().await
    {
        d.settings = old_settings;
        d.profiles = old_profiles;
        let _ = write(&d.settings, &d.profiles);
        if was_running {
            let _ = d.start().await;
        }
        return Err(RestoreError::Failed(error));
    }
    let count = d.profiles.len();
    Ok(json!({"restoredProfiles": count, "status": d.status()}))
}
