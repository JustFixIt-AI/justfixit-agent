use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Persisted desktop settings. Stored as JSON at `~/.justfixit/settings.json`,
/// mirroring the persistence pattern used by `consent.rs` and `outcome.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
  /// Start on boot. Defaults to ON everywhere — `Default`, a settings file
  /// without the key, startup sync and the Settings page all agree (a file
  /// missing the key used to read as OFF while startup sync treated "no file"
  /// as ON).
  #[serde(default = "default_auto_start")]
  pub auto_start: bool,
  #[serde(default = "default_notifications")]
  pub notifications: bool,
  #[serde(default = "default_model_id")]
  pub model_id: String,
  #[serde(default)]
  pub model_size: String,
  /// Crash/error reports to Sentry (see telemetry.rs). Kept in the struct so
  /// a hand-set `"telemetry": false` survives the next settings save.
  #[serde(default = "default_telemetry")]
  pub telemetry: bool,
}

fn default_auto_start() -> bool {
  true
}

fn default_telemetry() -> bool {
  true
}

fn default_notifications() -> bool {
  true
}

fn default_model_id() -> String {
  "none".to_string()
}

impl Default for Settings {
  fn default() -> Self {
    Self {
      auto_start: true,
      notifications: true,
      model_id: "none".to_string(),
      model_size: String::new(),
      telemetry: true,
    }
  }
}

/// Partial update from the frontend. Only the fields present are applied; the
/// rest are preserved from the currently-persisted settings. The Settings page
/// only edits `auto_start`/`notifications`, while `model_id`/`model_size` are
/// managed by the model download flow — merging avoids clobbering them.
#[derive(Debug, Default, Deserialize)]
pub struct SettingsPatch {
  pub auto_start: Option<bool>,
  pub notifications: Option<bool>,
  pub model_id: Option<String>,
  pub model_size: Option<String>,
  pub telemetry: Option<bool>,
}

impl Settings {
  fn apply(&mut self, patch: SettingsPatch) {
    if let Some(v) = patch.auto_start {
      self.auto_start = v;
    }
    if let Some(v) = patch.notifications {
      self.notifications = v;
    }
    if let Some(v) = patch.model_id {
      self.model_id = v;
    }
    if let Some(v) = patch.model_size {
      self.model_size = v;
    }
    if let Some(v) = patch.telemetry {
      self.telemetry = v;
    }
  }
}

fn settings_path() -> Result<PathBuf, String> {
  let home = dirs::home_dir().ok_or_else(|| "Unable to resolve home directory".to_string())?;
  Ok(home.join(".justfixit").join("settings.json"))
}

// ---------------------------------------------------------------------------
// macOS LaunchAgent reconciliation (D-06, D-07)
//
// Ported from `resources/launchd-install.sh` natively (rather than shelling
// out to the .sh, which isn't bundled with the .app). The plist template is
// compiled into the binary via `include_str!` so no runtime resource lookup
// is needed.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
const LAUNCH_AGENT_LABEL: &str = "ai.justfixit.agent";

#[cfg(target_os = "macos")]
const LAUNCH_AGENT_PLIST_TEMPLATE: &str =
  include_str!("../../../../resources/ai.justfixit.agent.plist.template");

#[cfg(target_os = "macos")]
fn launch_agent_plist_path(home: &Path) -> PathBuf {
  home
    .join("Library")
    .join("LaunchAgents")
    .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
}

/// Write the expanded LaunchAgent plist under `home`. Pure file I/O — no
/// `launchctl` call — kept separate so it can be exercised in unit tests
/// without touching the real system.
#[cfg(target_os = "macos")]
fn write_launch_agent_plist(home: &Path) -> Result<PathBuf, String> {
  let expanded = LAUNCH_AGENT_PLIST_TEMPLATE.replace("${HOME}", &home.to_string_lossy());
  let path = launch_agent_plist_path(home);
  if let Some(parent) = path.parent() {
    std::fs::create_dir_all(parent)
      .map_err(|e| format!("Failed to create LaunchAgents directory: {e}"))?;
  }
  std::fs::write(&path, expanded).map_err(|e| format!("Failed to write LaunchAgent plist: {e}"))?;
  Ok(path)
}

/// Remove the LaunchAgent plist under `home` if present. Pure file I/O — no
/// `launchctl` call.
#[cfg(target_os = "macos")]
fn remove_launch_agent_plist(home: &Path) -> Result<(), String> {
  let path = launch_agent_plist_path(home);
  if path.exists() {
    std::fs::remove_file(&path).map_err(|e| format!("Failed to remove LaunchAgent plist: {e}"))?;
  }
  Ok(())
}

// The functions below (`current_uid` through `reconcile_launch_agent`) are
// only reachable from `maybe_reconcile_launch_agent`'s `#[cfg(not(test))]`
// variant, so under `cargo test` they have no caller in the compiled graph.
// That's intentional (see `maybe_reconcile_launch_agent`'s doc comment) —
// `cfg_attr(test, allow(dead_code))` documents it instead of leaving a
// dead_code warning on every `cargo test` run.
#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn current_uid() -> Result<String, String> {
  let output = std::process::Command::new("id")
    .arg("-u")
    .output()
    .map_err(|e| format!("Failed to determine current user id: {e}"))?;
  if !output.status.success() {
    return Err("Failed to determine current user id".to_string());
  }
  Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Bootout is best-effort: booting out a label that isn't currently loaded
/// returns a non-zero exit status, which is expected and not an error.
#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn bootout_launch_agent(uid: &str) {
  let _ = std::process::Command::new("launchctl")
    .args(["bootout", &format!("gui/{uid}/{LAUNCH_AGENT_LABEL}")])
    .output();
}

/// Register the LaunchAgent: write the expanded plist to
/// `~/Library/LaunchAgents/`, then `launchctl bootstrap` it into the user's
/// GUI domain. Idempotent — bootouts any stale prior registration first.
#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn register_launch_agent() -> Result<(), String> {
  let home = dirs::home_dir().ok_or_else(|| "Could not determine home directory".to_string())?;
  let plist_path = write_launch_agent_plist(&home)?;
  let uid = current_uid()?;
  bootout_launch_agent(&uid);

  let output = std::process::Command::new("launchctl")
    .args([
      "bootstrap",
      &format!("gui/{uid}"),
      &plist_path.to_string_lossy(),
    ])
    .output()
    .map_err(|e| format!("Failed to run launchctl bootstrap: {e}"))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(format!("launchctl bootstrap failed: {stderr}"));
  }
  Ok(())
}

/// Unregister the LaunchAgent: `launchctl bootout` it from the user's GUI
/// domain AND remove the plist file — a stored-boolean-only toggle would
/// leave a stale entry in macOS Login Items (D-07). Returns `Ok` even if the
/// plist was already absent (idempotent).
#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn unregister_launch_agent() -> Result<(), String> {
  let home = dirs::home_dir().ok_or_else(|| "Could not determine home directory".to_string())?;
  let uid = current_uid()?;
  bootout_launch_agent(&uid);
  remove_launch_agent_plist(&home)?;
  Ok(())
}

#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn reconcile_launch_agent(enabled: bool) -> Result<(), String> {
  if enabled {
    register_launch_agent()
  } else {
    unregister_launch_agent()
  }
}

#[cfg(not(target_os = "macos"))]
#[cfg_attr(test, allow(dead_code))]
fn reconcile_launch_agent(_enabled: bool) -> Result<(), String> {
  Ok(())
}

/// Reconcile the LaunchAgent to match `auto_start_change` (if any), mapping a
/// failure to an "autostart-reconcile:" prefixed error so the frontend can
/// humanize it instead of showing a raw launchctl error. Disabled under
/// `cfg(test)` so `cargo test` never registers/unregisters a real LaunchAgent
/// on the developer's machine — see `reconcile_unregister_removes_launch_agent_plist`
/// for isolated coverage of the plist-removal behavior.
#[cfg(not(test))]
fn maybe_reconcile_launch_agent(auto_start_change: Option<bool>) -> Result<(), String> {
  if let Some(enabled) = auto_start_change {
    reconcile_launch_agent(enabled).map_err(|e| format!("autostart-reconcile: {e}"))?;
  }
  Ok(())
}

#[cfg(test)]
#[allow(clippy::unnecessary_wraps)] // signature must match the #[cfg(not(test))] variant above
fn maybe_reconcile_launch_agent(_auto_start_change: Option<bool>) -> Result<(), String> {
  Ok(())
}

/// Read settings from `path`, returning defaults when the file is absent.
fn read_settings_at(path: &Path) -> Result<Settings, String> {
  let contents = match crate::logging::read_private_string(path, 64 * 1024) {
    Ok(c) => c,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
    Err(e) => return Err(format!("Failed to read settings.json: {e}")),
  };
  serde_json::from_str(&contents).map_err(|e| format!("Failed to parse settings.json: {e}"))
}

/// Merge `patch` into the persisted settings at `path` and write the result.
/// If `patch.auto_start` changed, the LaunchAgent is reconciled AFTER the
/// settings write succeeds (persist first, reconcile second) — a reconcile
/// failure is surfaced as a distinguishable "autostart-reconcile:" error but
/// does not roll back the already-persisted settings.
fn update_settings_at(path: &Path, changes: SettingsPatch) -> Result<Settings, String> {
  let mut settings = read_settings_at(path)?;
  let auto_start_change = changes.auto_start;
  settings.apply(changes);

  let json = serde_json::to_string_pretty(&settings)
    .map_err(|e| format!("Failed to serialize settings: {e}"))?;
  crate::logging::write_private_atomic(path, json.as_bytes())
    .map_err(|e| format!("Failed to write settings.json: {e}"))?;

  maybe_reconcile_launch_agent(auto_start_change)?;

  Ok(settings)
}

#[tauri::command]
pub async fn get_settings() -> Result<Settings, String> {
  read_settings_at(&settings_path()?)
}

/// Reconcile the tauri-plugin-autostart login-item registration to match
/// `enabled` — this is what makes the actual `justfixit-desktop` GUI/tray
/// app itself appear at login. Separate from `maybe_reconcile_launch_agent`
/// above, which only ever registered the headless `justfixit-agent
/// --daemon` binary: before this fix, "Start on boot" silently meant
/// "start the invisible background daemon," and the visible app a user
/// actually associates with that toggle never appeared after a reboot.
/// Kept in the `#[tauri::command]`/`setup()` layer (not `update_settings_at`)
/// specifically so `cargo test`, which only exercises `update_settings_at`
/// directly, can never register/unregister a real login item on the
/// machine running the tests — same safety property
/// `maybe_reconcile_launch_agent` gets from its own `#[cfg(test)]` no-op.
fn reconcile_autostart_app<R: tauri::Runtime>(
  app: &tauri::AppHandle<R>,
  enabled: bool,
) -> Result<(), String> {
  use tauri_plugin_autostart::ManagerExt;
  let autolaunch = app.autolaunch();
  if enabled {
    return autolaunch
      .enable()
      .map_err(|e| format!("autostart-reconcile: {e}"));
  }
  // Turning off when nothing is registered is already the desired state.
  // auto-launch's Windows disable() deletes the Run value and errors with
  // os error 2 when it is absent; macOS LaunchAgent removal is the same.
  // Treat that as success so Save and startup sync do not fail or WARN
  // (Windows GUI QA desktop log, pipelines 2909742371 / 2911101303).
  match autolaunch.disable() {
    Ok(()) => Ok(()),
    Err(e) if is_autostart_already_off(&e.to_string()) => Ok(()),
    Err(e) => Err(format!("autostart-reconcile: {e}")),
  }
}

/// Pure: the underlying auto-launch crate's "nothing to remove" errors.
pub(crate) fn is_autostart_already_off(message: &str) -> bool {
  let m = message.to_ascii_lowercase();
  m.contains("os error 2")
    || m.contains("cannot find the file")
    || m.contains("no such file")
    || m.contains("not found")
}

/// Sync the login-item registration to the persisted `auto_start` setting
/// on every app launch, not just after an explicit Settings save. Without
/// this, a fresh install's default (`auto_start: true`) never actually
/// registered anything until the user happened to open Settings and click
/// Save — the toggle showed on, but nothing backed it. Best-effort: a
/// failure here (e.g. the autostart plugin's underlying login-item API
/// erroring) must never block app startup, just gets logged.
pub fn sync_autostart_on_startup<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
  let enabled = settings_path()
    .and_then(|p| read_settings_at(&p))
    .map(|s| s.auto_start)
    .unwrap_or(true);
  if let Err(e) = reconcile_autostart_app(app, enabled) {
    log::warn!("startup autostart sync failed: {e}");
  }
}

#[tauri::command]
pub async fn update_settings(
  app: tauri::AppHandle,
  settings: SettingsPatch,
) -> Result<Settings, String> {
  let auto_start_change = settings.auto_start;
  let result = update_settings_at(&settings_path()?, settings)?;
  if let Some(enabled) = auto_start_change {
    reconcile_autostart_app(&app, enabled)?;
  }
  Ok(result)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn missing_run_entry_is_already_off() {
    assert!(is_autostart_already_off(
      "autostart-reconcile: The system cannot find the file specified. (os error 2)"
    ));
    assert!(is_autostart_already_off(
      "No such file or directory (os error 2)"
    ));
    assert!(!is_autostart_already_off("access is denied"));
  }

  #[test]
  fn default_auto_start_is_true() {
    assert!(Settings::default().auto_start);
    let partial: Settings = serde_json::from_str(r#"{"notifications":false}"#).unwrap();
    assert!(
      partial.auto_start,
      "a settings file without auto_start means the default (ON)"
    );
  }

  #[test]
  fn read_missing_file_returns_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let s = read_settings_at(&path).unwrap();
    assert_eq!(s, Settings::default());
  }

  #[test]
  #[allow(clippy::similar_names)] // `path` (filesystem path) and `patch` (settings patch) are distinct domain terms
  fn update_then_read_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    let patch = SettingsPatch {
      auto_start: Some(true),
      notifications: Some(false),
      ..Default::default()
    };
    let written = update_settings_at(&path, patch).unwrap();
    assert!(written.auto_start);
    assert!(!written.notifications);

    let read_back = read_settings_at(&path).unwrap();
    assert_eq!(written, read_back);
    assert!(read_back.auto_start);
    assert!(!read_back.notifications);
    // Untouched fields keep their defaults.
    assert_eq!(read_back.model_id, "none");
    assert_eq!(read_back.model_size, "");
  }

  #[test]
  fn partial_update_preserves_other_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Seed model fields (as the model download flow would).
    update_settings_at(
      &path,
      SettingsPatch {
        model_id: Some("qwen-3b".to_string()),
        model_size: Some("2.1 GB".to_string()),
        ..Default::default()
      },
    )
    .unwrap();

    // Frontend Settings page only sends auto_start/notifications.
    let merged = update_settings_at(
      &path,
      SettingsPatch {
        auto_start: Some(true),
        notifications: Some(false),
        ..Default::default()
      },
    )
    .unwrap();

    assert!(merged.auto_start);
    assert!(!merged.notifications);
    // Model fields must survive the partial update.
    assert_eq!(merged.model_id, "qwen-3b");
    assert_eq!(merged.model_size, "2.1 GB");
  }

  /// Exercises the plist-removal half of what `reconcile_launch_agent(false)`
  /// does on macOS (via `unregister_launch_agent`), against a temp HOME. The
  /// real `launchctl` invocation is intentionally not exercised here — it
  /// would touch the real `gui/<uid>` launchd domain on whatever machine runs
  /// the test suite — and is reserved for manual macOS QA per the plan.
  #[cfg(target_os = "macos")]
  #[test]
  fn reconcile_unregister_removes_launch_agent_plist() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();

    write_launch_agent_plist(home).unwrap();
    assert!(launch_agent_plist_path(home).exists());

    remove_launch_agent_plist(home).unwrap();
    assert!(!launch_agent_plist_path(home).exists());
  }

  /// `update_settings_at` must not attempt a real LaunchAgent
  /// register/unregister under `cargo test` — `maybe_reconcile_launch_agent`
  /// is a no-op in test builds (see its `#[cfg(test)]` definition), so
  /// toggling `auto_start` through the full settings round-trip must never
  /// touch the real `~/Library/LaunchAgents/` on the machine running the
  /// tests. Compares before/after existence of the real plist (rather than
  /// asserting absence outright) so this passes even on a machine where the
  /// agent was legitimately installed via `--install-service` beforehand.
  #[cfg(target_os = "macos")]
  #[test]
  fn update_settings_does_not_touch_real_launch_agents_dir_under_test() {
    let real_home = dirs::home_dir().unwrap();
    let real_plist = launch_agent_plist_path(&real_home);
    let existed_before = real_plist.exists();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    update_settings_at(
      &path,
      SettingsPatch {
        auto_start: Some(true),
        ..Default::default()
      },
    )
    .unwrap();

    update_settings_at(
      &path,
      SettingsPatch {
        auto_start: Some(false),
        ..Default::default()
      },
    )
    .unwrap();

    assert_eq!(
      real_plist.exists(),
      existed_before,
      "cargo test must not register/unregister the real LaunchAgent"
    );
  }
}
