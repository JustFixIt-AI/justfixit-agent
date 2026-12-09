use log::{info, warn};
use std::time::Duration;
use tauri::Manager;
use tauri_plugin_updater::UpdaterExt;

/// Env override for the updater endpoint (https only). See `check_and_download`.
pub const UPDATER_ENDPOINT_ENV: &str = "JUSTFIXIT_UPDATER_ENDPOINT";

const INITIAL_DELAY: Duration = Duration::from_secs(30);
const CHECK_INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);

/// Returns `true` when update checks must be skipped because zero-egress
/// `local_only` mode is active (persisted `settings.local_only` OR
/// `JUSTFIXIT_LOCAL_ONLY`).
pub fn is_update_check_disabled(settings: &crate::settings::Settings) -> bool {
  crate::settings::is_local_only_enabled(settings)
}

/// Pure variant accepting an explicit env override for deterministic unit tests.
pub(crate) fn is_update_check_disabled_with_env(
  settings: &crate::settings::Settings,
  env_val: Option<&str>,
) -> bool {
  crate::settings::is_local_only_enabled_with_env(settings, env_val)
}

/// Evaluate whether `check_now` should short-circuit with zero HTTP requests.
pub(crate) fn local_only_disabled_outcome(
  settings: &crate::settings::Settings,
  env_val: Option<&str>,
) -> Option<UpdateOutcome> {
  is_update_check_disabled_with_env(settings, env_val).then_some(UpdateOutcome::DisabledLocalOnly)
}

pub fn spawn_update_checker(app: &tauri::AppHandle) {
  if crate::settings::is_local_only_active() {
    info!("[updater] local-only mode enabled — skipping automatic update checker");
    return;
  }

  let handle = app.clone();

  tauri::async_runtime::spawn(async move {
    tokio::time::sleep(INITIAL_DELAY).await;

    loop {
      if crate::settings::is_local_only_active() {
        info!("[updater] local-only mode enabled — skipping periodic update check");
        tokio::time::sleep(CHECK_INTERVAL).await;
        continue;
      }

      match check_and_download(&handle).await {
        Ok(Some(version)) => {
          info!("[updater] v{version} downloaded. Will apply on next restart.");
          break;
        }
        Ok(None) => {
          info!("[updater] No update available.");
        }
        Err(e) if is_no_update_for_this_platform(e.as_ref()) => {
          info!("[updater] No update for this platform: {e}");
        }
        Err(e) => {
          warn!("[updater] Update check failed: {e}");
        }
      }

      tokio::time::sleep(CHECK_INTERVAL).await;
    }
  });
}

/// What a user-initiated update check found. The background loop only ever
/// logs; a person who clicked a menu item is owed a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
  UpToDate(String),
  Downloaded(String),
  /// Feed has no entry for this OS/arch (e.g. live latest.json is Mac-only
  /// while Windows is still unsigned). Not a transport failure — report it
  /// clearly on a manual check instead of pretending we are "up to date".
  PlatformUnavailable {
    current: String,
    detail: String,
  },
  /// Zero-egress local-only mode is active (`settings.local_only` or
  /// `JUSTFIXIT_LOCAL_ONLY`); update checks are skipped with zero HTTP calls.
  DisabledLocalOnly,
}

/// Check now, because someone asked. Same work as the background loop — the
/// loop's whole job is to do this without being asked.
pub async fn check_now(
  app: &tauri::AppHandle,
) -> Result<UpdateOutcome, Box<dyn std::error::Error>> {
  if crate::settings::is_local_only_active() {
    info!("[updater] local-only mode enabled — skipping manual update check");
    return Ok(UpdateOutcome::DisabledLocalOnly);
  }
  let current = app.package_info().version.to_string();
  match check_and_download(app).await {
    Ok(Some(version)) => Ok(UpdateOutcome::Downloaded(version)),
    Ok(None) => Ok(UpdateOutcome::UpToDate(current)),
    Err(e) if is_no_update_for_this_platform(e.as_ref()) => {
      info!("[updater] No update for this platform: {e}");
      Ok(UpdateOutcome::PlatformUnavailable {
        current,
        detail: e.to_string(),
      })
    }
    Err(e) => Err(e),
  }
}

/// "Nothing for me" outcomes that are not failures: the manifest has no entry
/// for this platform (a Mac-only release seen from another OS, or the reverse)
/// or no release at all. They are logged at INFO, so they never become
/// warnings or Sentry events, and a manual check reports "up to date".
fn is_no_update_for_this_platform(e: &(dyn std::error::Error + 'static)) -> bool {
  matches!(
    e.downcast_ref::<tauri_plugin_updater::Error>(),
    Some(
      tauri_plugin_updater::Error::TargetNotFound(_)
        | tauri_plugin_updater::Error::TargetsNotFound(_)
        | tauri_plugin_updater::Error::ReleaseNotFound
    )
  ) || {
    // Fallback: some call sites box the error so downcast fails; the Tauri
    // plugin's wording is stable and distinct.
    let msg = e.to_string();
    msg.contains("were found in the response `platforms` object")
      || msg.contains("was not found in the response `platforms` object")
  }
}

async fn check_and_download(
  app: &tauri::AppHandle,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
  if crate::settings::is_local_only_active() {
    info!("[updater] local-only mode enabled — skipping update check");
    return Ok(None);
  }
  // QA/staging override (debug builds ONLY, #189): JUSTFIXIT_UPDATER_ENDPOINT
  // points the updater at a staged latest.json on a trusted HTTPS host.
  // In release builds this env var is ignored so an unprivileged process cannot
  // redirect update checks or feed stale/downgrade metadata.
  let updater = {
    #[cfg(debug_assertions)]
    {
      match crate::manifest::https_override(std::env::var(UPDATER_ENDPOINT_ENV).ok().as_deref()) {
        Some(url) => {
          warn!("[updater] {UPDATER_ENDPOINT_ENV} override in effect (debug build): {url}");
          app
            .updater_builder()
            .endpoints(vec![tauri::Url::parse(&url)?])?
            .build()?
        }
        None => app.updater()?,
      }
    }
    #[cfg(not(debug_assertions))]
    {
      if std::env::var_os(UPDATER_ENDPOINT_ENV).is_some() {
        warn!("[updater] ignoring {UPDATER_ENDPOINT_ENV} override in release build");
      }
      app.updater()?
    }
  };
  let response = updater.check().await?;

  match response {
    Some(update) => {
      let version = update.version.clone();
      info!(
        "[updater] Update available: v{version} (current: {})",
        update.current_version
      );

      let mut downloaded: usize = 0;
      update
        .download_and_install(
          |chunk_length, content_length| {
            downloaded += chunk_length;
            if let Some(total) = content_length {
              let pct = (downloaded as f64 / total as f64 * 100.0) as u32;
              if pct % 25 == 0 {
                info!("[updater] Download progress: {pct}%");
              }
            }
          },
          || {
            info!("[updater] Download complete.");
          },
        )
        .await?;

      info!("[updater] v{version} downloaded and staged. Restart to apply.");
      Ok(Some(version))
    }
    None => Ok(None),
  }
}

#[cfg(test)]
mod tests {
  use super::{
    is_no_update_for_this_platform, is_update_check_disabled_with_env, local_only_disabled_outcome,
    UpdateOutcome,
  };
  use crate::settings::Settings;

  #[test]
  fn missing_windows_platforms_message_is_not_a_hard_failure() {
    let msg = r#"None of the fallback platforms `["windows-x86_64-nsis", "windows-x86_64"]` were found in the response `platforms` object"#;
    let err: Box<dyn std::error::Error> = msg.into();
    assert!(is_no_update_for_this_platform(err.as_ref()));
  }

  #[test]
  fn local_only_setting_or_env_disables_update_checks_with_clean_outcome() {
    let default_settings = Settings::default();
    assert!(
      !is_update_check_disabled_with_env(&default_settings, None),
      "default settings must preserve standard updater behavior"
    );
    assert_eq!(local_only_disabled_outcome(&default_settings, None), None);

    let local_only_settings = Settings {
      local_only: true,
      ..Settings::default()
    };
    assert!(is_update_check_disabled_with_env(
      &local_only_settings,
      None
    ));
    assert_eq!(
      local_only_disabled_outcome(&local_only_settings, None),
      Some(UpdateOutcome::DisabledLocalOnly)
    );

    for env_val in ["1", "true", "TRUE"] {
      assert!(is_update_check_disabled_with_env(
        &default_settings,
        Some(env_val)
      ));
      assert_eq!(
        local_only_disabled_outcome(&default_settings, Some(env_val)),
        Some(UpdateOutcome::DisabledLocalOnly)
      );
    }
  }
}
