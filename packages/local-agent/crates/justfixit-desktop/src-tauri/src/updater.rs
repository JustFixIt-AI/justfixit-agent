use log::{info, warn};
use std::time::Duration;
use tauri::Manager;
use tauri_plugin_updater::UpdaterExt;

/// Env override for the updater endpoint (https only). See `check_and_download`.
pub const UPDATER_ENDPOINT_ENV: &str = "JUSTFIXIT_UPDATER_ENDPOINT";

const INITIAL_DELAY: Duration = Duration::from_secs(30);
const CHECK_INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);

pub fn spawn_update_checker(app: &tauri::AppHandle) {
  let handle = app.clone();

  tauri::async_runtime::spawn(async move {
    tokio::time::sleep(INITIAL_DELAY).await;

    loop {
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
}

/// Check now, because someone asked. Same work as the background loop — the
/// loop's whole job is to do this without being asked.
pub async fn check_now(
  app: &tauri::AppHandle,
) -> Result<UpdateOutcome, Box<dyn std::error::Error>> {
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
  use super::is_no_update_for_this_platform;

  #[test]
  fn missing_windows_platforms_message_is_not_a_hard_failure() {
    let msg = r#"None of the fallback platforms `["windows-x86_64-nsis", "windows-x86_64"]` were found in the response `platforms` object"#;
    let err: Box<dyn std::error::Error> = msg.into();
    assert!(is_no_update_for_this_platform(err.as_ref()));
  }
}
