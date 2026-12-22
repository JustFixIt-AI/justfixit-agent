use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Release-honored environment variable forcing zero-egress local-only mode.
///
/// Honored in BOTH debug and release builds because it strictly restricts
/// outbound network traffic (`1`, `true`, `yes`, `on` — case-insensitive).
pub const LOCAL_ONLY_ENV: &str = "JUSTFIXIT_LOCAL_ONLY";

/// Debug/test-only environment override for silent Tier-1 background auto-fix.
/// Stripped by the desktop launcher and ignored by `justfixit-agent` in release
/// builds.
pub const BACKGROUND_AUTO_FIX_ENV: &str = "JUSTFIXIT_BACKGROUND_AUTO_FIX";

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
  /// Crash/error reports to Sentry (see telemetry.rs). Opt-in only (`false` by
  /// default) to match Onboarding and About copy; toggled via Settings.
  #[serde(default = "default_telemetry")]
  pub telemetry: bool,
  /// Zero-egress local-only mode. Defaults to `false` to preserve
  /// standard hosted behavior. When `true` (or when `JUSTFIXIT_LOCAL_ONLY` is
  /// set in either debug or release builds), disables updater checks, remote
  /// bootstrap manifest fetches, remote catalog/config fetches, telemetry, and
  /// hosted billing HTTP requests.
  #[serde(default = "default_local_only")]
  pub local_only: bool,
  /// Explicit per-user local opt-in for silent Tier-1 background auto-fix
  ///. Defaults to `false` everywhere and can NEVER be flipped to
  /// `true` by remote config or release manifests; remote inputs may only
  /// disable it via kill switch.
  #[serde(default = "default_background_auto_fix_enabled")]
  pub background_auto_fix_enabled: bool,
  /// Local RFC-3339 timestamp recorded when the user explicitly confirmed the
  /// background auto-fix consent dialog in Settings.
  #[serde(default)]
  pub background_auto_fix_consent_at: Option<String>,
  /// Tier-1 background auto-fix policy version accepted by the user.
  #[serde(default)]
  pub background_auto_fix_policy_version: Option<String>,
}

fn default_auto_start() -> bool {
  true
}

fn default_telemetry() -> bool {
  false
}

fn default_local_only() -> bool {
  false
}

fn default_background_auto_fix_enabled() -> bool {
  false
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
      telemetry: false,
      local_only: false,
      background_auto_fix_enabled: false,
      background_auto_fix_consent_at: None,
      background_auto_fix_policy_version: None,
    }
  }
}

/// Partial update from the frontend. Only the fields present are applied; the
/// rest are preserved from the currently-persisted settings. The Settings page
/// edits `auto_start`, `notifications`, `telemetry`, and the local opt-in
/// `background_auto_fix_*` fields, while `model_id`/`model_size` are managed
/// by the model download flow — merging avoids clobbering them.
#[derive(Debug, Default, Deserialize)]
pub struct SettingsPatch {
  pub auto_start: Option<bool>,
  pub notifications: Option<bool>,
  pub model_id: Option<String>,
  pub model_size: Option<String>,
  pub telemetry: Option<bool>,
  pub local_only: Option<bool>,
  pub background_auto_fix_enabled: Option<bool>,
  pub background_auto_fix_consent_at: Option<String>,
  pub background_auto_fix_policy_version: Option<String>,
}

/// Parse a boolean restrictive environment variable (`1`, `true`, `yes`, `on` —
/// case-insensitive, trimmed). Honored in both debug and release builds because
/// it strictly restricts outbound network egress.
pub fn parse_local_only_env(raw: Option<&str>) -> bool {
  raw.is_some_and(|v| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "1" | "true" | "yes" | "on"
    )
  })
}

/// Pure evaluator combining persisted [`Settings::local_only`] with an explicit
/// `JUSTFIXIT_LOCAL_ONLY` value for deterministic unit tests.
pub fn is_local_only_enabled_with_env(settings: &Settings, env_val: Option<&str>) -> bool {
  settings.local_only || parse_local_only_env(env_val)
}

/// Evaluate whether zero-egress `local_only` mode is active from persisted
/// `settings` OR the release-honored `JUSTFIXIT_LOCAL_ONLY` environment variable.
pub fn is_local_only_enabled(settings: &Settings) -> bool {
  is_local_only_enabled_with_env(settings, std::env::var(LOCAL_ONLY_ENV).ok().as_deref())
}

/// Evaluate whether zero-egress `local_only` mode is currently active in this
/// process (checking `JUSTFIXIT_LOCAL_ONLY` first, then active Kid Mode, then
/// persisted `~/.justfixit/settings.json`). Defaults to `false` when unset/missing.
pub fn is_local_only_active() -> bool {
  if parse_local_only_env(std::env::var(LOCAL_ONLY_ENV).ok().as_deref()) {
    return true;
  }
  if crate::kid_mode::is_kid_mode_enabled_on_disk() {
    return true;
  }
  settings_path()
    .and_then(|p| read_settings_at(&p))
    .map(|s| s.local_only)
    .unwrap_or(false)
}

impl Settings {
  /// Evaluate effective background Tier-1 auto-fix status combining local
  /// persisted opt-in with optional remote kill-switch inputs.
  ///
  /// Invariant (`never_remote_enabled`):
  /// - Remote config (`feature_flags["auto_fix_enabled"] = true`) and manifest
  ///   (`Features { auto_fix_enabled: true }`) can NEVER enable local
  ///   `background_auto_fix_enabled`.
  /// - Remote inputs may ONLY turn auto-fix OFF via kill switch
  ///   (`kill_switch: true`, `halt_all_auto_fixes: true`, or explicit
  ///   `auto_fix_enabled: false`).
  #[allow(dead_code)] // Consumed by tests and future agent-sync callers.
  pub fn effective_background_auto_fix(
    &self,
    remote_config: Option<&crate::remote_config::RemoteConfig>,
    manifest_features: Option<&crate::manifest::Features>,
  ) -> bool {
    let has_consent_ts = self
      .background_auto_fix_consent_at
      .as_deref()
      .is_some_and(|s| !s.trim().is_empty());
    let has_policy_ver = self
      .background_auto_fix_policy_version
      .as_deref()
      .is_some_and(|s| !s.trim().is_empty());

    // Local opt-in with explicit consent metadata is strictly required.
    if !self.background_auto_fix_enabled || !has_consent_ts || !has_policy_ver {
      return false;
    }

    // Remote manifest kill switch or explicit remote disable overrides local opt-in to OFF.
    if let Some(features) = manifest_features {
      if features.kill_switch || !features.auto_fix_enabled {
        return false;
      }
    }

    // Remote config kill switches override local opt-in to OFF.
    if let Some(cfg) = remote_config {
      let remote_killed = cfg.feature_flags.get("kill_switch") == Some(&true)
        || cfg.feature_flags.get("halt_all_auto_fixes") == Some(&true)
        || cfg.feature_flags.get("auto_fix_enabled") == Some(&false)
        || cfg.feature_flags.get("background_auto_fix_enabled") == Some(&false);
      if remote_killed {
        return false;
      }
    }

    true
  }

  fn apply(&mut self, patch: SettingsPatch) -> Result<(), String> {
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
    if let Some(v) = patch.local_only {
      self.local_only = v;
    }
    if let Some(enabled) = patch.background_auto_fix_enabled {
      if enabled {
        // Only reuse existing consent metadata when background auto-fix is
        // already enabled; every `false -> true` transition MUST supply fresh
        // consent metadata in the incoming patch.
        let consent_at = patch
          .background_auto_fix_consent_at
          .or_else(|| {
            self
              .background_auto_fix_enabled
              .then(|| self.background_auto_fix_consent_at.clone())
              .flatten()
          })
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty());
        let policy_version = patch
          .background_auto_fix_policy_version
          .or_else(|| {
            self
              .background_auto_fix_enabled
              .then(|| self.background_auto_fix_policy_version.clone())
              .flatten()
          })
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty());
        if consent_at.is_none() || policy_version.is_none() {
          return Err(
            "background_auto_fix_enabled requires explicit local consent timestamp and policy version"
              .to_string(),
          );
        }
        self.background_auto_fix_enabled = true;
        self.background_auto_fix_consent_at = consent_at;
        self.background_auto_fix_policy_version = policy_version;
      } else {
        // Turning OFF clears local opt-in immediately without friction.
        self.background_auto_fix_enabled = false;
        self.background_auto_fix_consent_at = None;
        self.background_auto_fix_policy_version = None;
      }
    }
    Ok(())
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
  settings.apply(changes)?;

  let json = serde_json::to_string_pretty(&settings)
    .map_err(|e| format!("Failed to serialize settings: {e}"))?;
  crate::logging::write_private_atomic(path, json.as_bytes())
    .map_err(|e| format!("Failed to write settings.json: {e}"))?;

  maybe_reconcile_launch_agent(auto_start_change)?;

  Ok(settings)
}

/// Effective runtime egress and community-build flags exposed to the desktop
/// frontend so `Settings.svelte` can suppress hosted billing controls and
/// requests whenever any persisted, runtime-env, or compile-time restriction
/// is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressFlags {
  /// True when `JUSTFIXIT_LOCAL_ONLY` is set to a truthy value (`1`/`true`/`yes`/`on`).
  pub local_only_env: bool,
  /// True when `JUSTFIXIT_COMMUNITY_BUILD` or compile-time `VITE_JUSTFIXIT_COMMUNITY_BUILD` is truthy.
  pub community_build: bool,
  /// True when hosted billing UI and HTTP requests must be disabled.
  pub hosted_billing_disabled: bool,
}

/// Pure evaluator computing [`EgressFlags`] from explicit inputs for deterministic unit tests.
pub fn compute_egress_flags_with(
  settings: &Settings,
  local_only_env: Option<&str>,
  community_env: Option<&str>,
  compile_time_community: Option<&str>,
) -> EgressFlags {
  let local_only_from_env = parse_local_only_env(local_only_env);
  let community_build =
    parse_local_only_env(community_env) || parse_local_only_env(compile_time_community);
  let hosted_billing_disabled = settings.local_only || local_only_from_env || community_build;
  EgressFlags {
    local_only_env: local_only_from_env,
    community_build,
    hosted_billing_disabled,
  }
}

#[tauri::command]
pub async fn get_egress_flags() -> Result<EgressFlags, String> {
  let persisted = settings_path()
    .and_then(|p| read_settings_at(&p))
    .unwrap_or_default();
  Ok(compute_egress_flags_with(
    &persisted,
    std::env::var(LOCAL_ONLY_ENV).ok().as_deref(),
    std::env::var(crate::billing::COMMUNITY_BUILD_ENV)
      .ok()
      .as_deref(),
    option_env!("VITE_JUSTFIXIT_COMMUNITY_BUILD"),
  ))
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

/// Pure helper determining whether a settings change requires restarting a
/// running `justfixit-agent` child process so zero-egress environment variables
/// or persisted `background_auto_fix_enabled` opt-in state take effect immediately.
pub(crate) fn should_restart_agent_for_settings_change(prev: &Settings, next: &Settings) -> bool {
  prev.local_only != next.local_only
    || prev.background_auto_fix_enabled != next.background_auto_fix_enabled
}

/// Restart an owned `justfixit-agent` child process after a settings change so
/// updated runtime flags or `~/.justfixit/settings.json` opt-in state take
/// effect immediately, failing closed on unowned external agent processes.
pub(crate) async fn restart_agent_for_settings_change(
  agent_state: &crate::commands::AgentState,
  unowned_err: &str,
  context: &str,
) -> Result<bool, String> {
  let mut proc = agent_state.process.lock().await;
  if !proc.is_running().await {
    agent_state.ipc.disconnect().await;
    return Ok(false);
  }

  agent_state.ipc.disconnect().await;

  if !proc.owns_child() {
    // Fail closed on adopted/unowned agents:
    // `stop()` cannot terminate a process we did not spawn, so returning
    // `Ok(true)` would silently leave an external agent running with stale settings.
    return Err(unowned_err.to_string());
  }

  proc.restart().await?;
  if let Err(e) = agent_state.ipc.connect().await {
    log::warn!("[settings] agent restarted after {context}, reconnect deferred: {e}");
  }
  Ok(true)
}

/// Apply runtime transitions when `local_only` changes while the desktop app is
/// running:
/// - When enabling `local_only`, advances `AuthState::session_epoch` and clears
///   any cached Firebase ID token held in memory by a running agent.
/// - Disconnects the stale IPC stream and restarts a running `justfixit-agent`
///   child so `JUSTFIXIT_LOCAL_ONLY=1` (or hosted URLs when disabling) takes
///   effect immediately without an app restart.
/// - Returns `Ok(true)` if an active agent was restarted, `Ok(false)` if no
///   agent process was running.
pub(crate) async fn reconcile_runtime_local_only_transition(
  agent_state: &crate::commands::AgentState,
  auth_state: &crate::auth::AuthState,
  new_local_only: bool,
) -> Result<bool, String> {
  if new_local_only {
    auth_state.bump_session_epoch();
    crate::auth::clear_agent_auth_token(agent_state, "update_settings(local_only)").await;
  }

  let unowned_err = if new_local_only {
    "Local-Only Mode was saved and cached auth tokens were cleared, but an externally started justfixit-agent process is still running. Please restart the external justfixit-agent (with JUSTFIXIT_LOCAL_ONLY=1) or quit and reopen JustFixIt so zero-egress mode takes effect immediately."
  } else {
    "Settings were saved, but an externally started justfixit-agent process is still running. Please restart the external justfixit-agent for the updated network mode to take effect."
  };
  restart_agent_for_settings_change(agent_state, unowned_err, "local_only toggle").await
}

#[tauri::command]
pub async fn update_settings(
  app: tauri::AppHandle,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
  auth_state: tauri::State<'_, crate::auth::AuthState>,
  settings: SettingsPatch,
) -> Result<Settings, String> {
  let path = settings_path()?;
  let prev = read_settings_at(&path).unwrap_or_default();
  let auto_start_change = settings.auto_start;
  let result = update_settings_at(&path, settings)?;
  if let Some(enabled) = auto_start_change {
    reconcile_autostart_app(&app, enabled)?;
  }
  if should_restart_agent_for_settings_change(&prev, &result) {
    if prev.local_only == result.local_only {
      restart_agent_for_settings_change(
        &agent_state,
        "Settings were saved, but an externally started justfixit-agent process is still running. Please restart the external justfixit-agent so the updated background auto-fix setting takes effect.",
        "background_auto_fix_enabled toggle",
      )
      .await?;
    } else {
      reconcile_runtime_local_only_transition(&agent_state, &auth_state, result.local_only).await?;
    }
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
  fn default_telemetry_is_false_opt_in() {
    assert!(
      !Settings::default().telemetry,
      "telemetry must default to OFF (true opt-in)"
    );
    let partial: Settings = serde_json::from_str(r#"{"notifications":false}"#).unwrap();
    assert!(
      !partial.telemetry,
      "a settings file without telemetry means the opt-in default (OFF)"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let opted_in = update_settings_at(
      &path,
      SettingsPatch {
        telemetry: Some(true),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(opted_in.telemetry);
    assert!(read_settings_at(&path).unwrap().telemetry);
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

  #[test]
  fn background_auto_fix_defaults_off_and_requires_local_consent_metadata() {
    let defaults = Settings::default();
    assert!(!defaults.background_auto_fix_enabled);
    assert!(defaults.background_auto_fix_consent_at.is_none());
    assert!(defaults.background_auto_fix_policy_version.is_none());

    // Partial legacy settings.json without background_auto_fix fields defaults OFF.
    let partial: Settings = serde_json::from_str(r#"{"notifications":true}"#).unwrap();
    assert!(!partial.background_auto_fix_enabled);
    assert!(partial.background_auto_fix_consent_at.is_none());
    assert!(partial.background_auto_fix_policy_version.is_none());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Enabling without explicit consent timestamp & policy version fails closed.
    let err = update_settings_at(
      &path,
      SettingsPatch {
        background_auto_fix_enabled: Some(true),
        ..Default::default()
      },
    )
    .expect_err("enabling without local consent metadata must fail closed");
    assert!(err.contains("consent"));
    assert!(!read_settings_at(&path).unwrap().background_auto_fix_enabled);

    // Enabling WITH explicit local consent timestamp + policy version persists cleanly.
    let opted_in = update_settings_at(
      &path,
      SettingsPatch {
        background_auto_fix_enabled: Some(true),
        background_auto_fix_consent_at: Some("2026-12-07T01:30:00Z".into()),
        background_auto_fix_policy_version: Some("2026-12-tier1-v1".into()),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(opted_in.background_auto_fix_enabled);
    assert_eq!(
      opted_in.background_auto_fix_consent_at.as_deref(),
      Some("2026-12-07T01:30:00Z")
    );
    assert_eq!(
      opted_in.background_auto_fix_policy_version.as_deref(),
      Some("2026-12-tier1-v1")
    );

    // Unrelated patch preserves background_auto_fix consent fields.
    let after_other = update_settings_at(
      &path,
      SettingsPatch {
        telemetry: Some(true),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(after_other.background_auto_fix_enabled);
    assert_eq!(
      after_other.background_auto_fix_policy_version.as_deref(),
      Some("2026-12-tier1-v1")
    );

    // Turning OFF disables immediately and clears consent fields.
    let disabled = update_settings_at(
      &path,
      SettingsPatch {
        background_auto_fix_enabled: Some(false),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(!disabled.background_auto_fix_enabled);
    assert!(disabled.background_auto_fix_consent_at.is_none());
    assert!(disabled.background_auto_fix_policy_version.is_none());

    // Even if a settings file has stale consent metadata alongside `enabled: false`,
    // a `false -> true` transition MUST supply fresh consent metadata in the patch.
    std::fs::write(
      &path,
      r#"{
        "background_auto_fix_enabled": false,
        "background_auto_fix_consent_at": "2026-12-01T00:00:00Z",
        "background_auto_fix_policy_version": "stale-v0"
      }"#,
    )
    .unwrap();
    let stale_err = update_settings_at(
      &path,
      SettingsPatch {
        background_auto_fix_enabled: Some(true),
        ..Default::default()
      },
    )
    .expect_err("false -> true transition must not reuse stale consent metadata");
    assert!(stale_err.contains("consent"));
    assert!(!read_settings_at(&path).unwrap().background_auto_fix_enabled);
  }

  #[test]
  fn remote_config_auto_fix_enabled_true_never_flips_local_setting_to_true() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Local settings start OFF by default.
    let local = read_settings_at(&path).unwrap();
    assert!(!local.background_auto_fix_enabled);

    // Construct a remote config + manifest BOTH claiming auto_fix_enabled: true,
    // and pass the remote config through `sanitize_config` (the live verifier path).
    let mut raw_true_cfg = crate::remote_config::RemoteConfig::default();
    raw_true_cfg
      .feature_flags
      .insert("auto_fix_enabled".into(), true);
    raw_true_cfg
      .feature_flags
      .insert("background_auto_fix_enabled".into(), true);
    let sanitized_true_cfg =
      crate::remote_config::RemoteConfigManager::sanitize_config(raw_true_cfg);

    let mut explicit_false_cfg = crate::remote_config::RemoteConfig::default();
    explicit_false_cfg
      .feature_flags
      .insert("auto_fix_enabled".into(), false);
    let sanitized_explicit_false_cfg =
      crate::remote_config::RemoteConfigManager::sanitize_config(explicit_false_cfg);

    let remote_manifest_features = crate::manifest::Features {
      local_llm_enabled: true,
      cloud_diagnosis_enabled: true,
      auto_fix_enabled: true,
      kill_switch: false,
    };

    // Invariant: remote inputs MUST NEVER flip local default-OFF setting to true.
    assert!(
      !local
        .effective_background_auto_fix(Some(&sanitized_true_cfg), Some(&remote_manifest_features),),
      "remote auto_fix_enabled=true must NEVER enable local background_auto_fix_enabled"
    );
    assert!(
      !local.effective_background_auto_fix(Some(&sanitized_true_cfg), None),
      "sanitized remote auto_fix_enabled=true must keep default-OFF users disabled"
    );
    assert!(
      !read_settings_at(&path).unwrap().background_auto_fix_enabled,
      "persisted local background_auto_fix_enabled must stay false"
    );

    // Now opt in locally with explicit consent:
    // - sanitized remote `true` must NOT forge a fake kill switch against opted-in users
    // - explicit remote `false` / `kill_switch` / `halt_all_auto_fixes` MUST force OFF
    let opted_in = update_settings_at(
      &path,
      SettingsPatch {
        background_auto_fix_enabled: Some(true),
        background_auto_fix_consent_at: Some("2026-12-07T01:35:00Z".into()),
        background_auto_fix_policy_version: Some("2026-12-tier1-v1".into()),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(
      opted_in.effective_background_auto_fix(Some(&sanitized_true_cfg), None),
      "stripped remote true flag must NOT falsely disable a locally opted-in user"
    );
    assert!(
      opted_in
        .effective_background_auto_fix(Some(&sanitized_true_cfg), Some(&remote_manifest_features),),
      "explicit local opt-in should be active when no remote kill switch is engaged"
    );
    assert!(
      !opted_in.effective_background_auto_fix(Some(&sanitized_explicit_false_cfg), None),
      "explicit remote auto_fix_enabled=false kill switch must force background auto-fix OFF"
    );

    let kill_switch_manifest = crate::manifest::Features {
      kill_switch: true,
      ..remote_manifest_features
    };
    assert!(
      !opted_in.effective_background_auto_fix(None, Some(&kill_switch_manifest)),
      "remote manifest kill_switch=true must force background auto-fix OFF"
    );

    let mut halt_cfg = crate::remote_config::RemoteConfig::default();
    halt_cfg
      .feature_flags
      .insert("halt_all_auto_fixes".into(), true);
    assert!(
      !opted_in.effective_background_auto_fix(Some(&halt_cfg), None),
      "remote config halt_all_auto_fixes=true must force background auto-fix OFF"
    );
  }

  #[test]
  fn local_only_defaults_false_and_round_trips() {
    assert!(
      !Settings::default().local_only,
      "local_only must default to false to preserve default behavior"
    );
    let legacy: Settings = serde_json::from_str(r#"{"notifications":true}"#).unwrap();
    assert!(!legacy.local_only);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    let enabled = update_settings_at(
      &path,
      SettingsPatch {
        local_only: Some(true),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(enabled.local_only);
    assert!(read_settings_at(&path).unwrap().local_only);

    // Partial updates preserve local_only.
    let after_other = update_settings_at(
      &path,
      SettingsPatch {
        notifications: Some(false),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(after_other.local_only);

    // Turning local_only off persists cleanly.
    let disabled = update_settings_at(
      &path,
      SettingsPatch {
        local_only: Some(false),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(!disabled.local_only);
    assert!(!read_settings_at(&path).unwrap().local_only);
  }

  #[test]
  fn local_only_env_honored_for_truthy_values_and_overrides_persisted_false() {
    let default_settings = Settings::default();
    assert!(!is_local_only_enabled_with_env(&default_settings, None));
    assert!(!is_local_only_enabled_with_env(&default_settings, Some("")));
    assert!(!is_local_only_enabled_with_env(
      &default_settings,
      Some("0")
    ));
    assert!(!is_local_only_enabled_with_env(
      &default_settings,
      Some("false")
    ));

    for truthy in ["1", "true", "TRUE", " yes ", "On"] {
      assert!(
        is_local_only_enabled_with_env(&default_settings, Some(truthy)),
        "expected truthy JUSTFIXIT_LOCAL_ONLY={truthy:?} to enable local-only mode"
      );
    }

    let persisted_local_only = Settings {
      local_only: true,
      ..Settings::default()
    };
    assert!(is_local_only_enabled_with_env(&persisted_local_only, None));
    assert!(
      is_local_only_enabled_with_env(&persisted_local_only, Some("0")),
      "persisted local_only=true stays active even if env is unset or 0"
    );
  }

  #[test]
  fn egress_flags_combine_persisted_local_only_runtime_env_and_community_build() {
    let default_settings = Settings::default();
    assert_eq!(
      compute_egress_flags_with(&default_settings, None, None, None),
      EgressFlags {
        local_only_env: false,
        community_build: false,
        hosted_billing_disabled: false,
      }
    );

    let persisted_local = Settings {
      local_only: true,
      ..Settings::default()
    };
    assert_eq!(
      compute_egress_flags_with(&persisted_local, None, None, None),
      EgressFlags {
        local_only_env: false,
        community_build: false,
        hosted_billing_disabled: true,
      }
    );

    assert_eq!(
      compute_egress_flags_with(&default_settings, Some("1"), None, None),
      EgressFlags {
        local_only_env: true,
        community_build: false,
        hosted_billing_disabled: true,
      }
    );

    assert_eq!(
      compute_egress_flags_with(&default_settings, None, Some("yes"), None),
      EgressFlags {
        local_only_env: false,
        community_build: true,
        hosted_billing_disabled: true,
      }
    );

    assert_eq!(
      compute_egress_flags_with(&default_settings, None, None, Some("on")),
      EgressFlags {
        local_only_env: false,
        community_build: true,
        hosted_billing_disabled: true,
      }
    );
  }

  #[tokio::test]
  async fn runtime_local_only_transition_detects_toggle_bumps_epoch_and_clears_agent_token() {
    let base = Settings::default();
    let mut local = base.clone();
    local.local_only = true;
    let mut notif_only = base.clone();
    notif_only.notifications = false;

    assert!(should_restart_agent_for_settings_change(&base, &local));
    assert!(should_restart_agent_for_settings_change(&local, &base));
    assert!(!should_restart_agent_for_settings_change(
      &base,
      &notif_only
    ));

    // When no agent is running, enabling local_only still bumps session_epoch
    // and returns Ok(false) without trying to spawn a missing binary.
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("absent-agent.sock");
    let agent_state = crate::commands::AgentState {
      ipc: crate::ipc::AgentIpc::new(sock.clone()),
      process: tokio::sync::Mutex::new(crate::process::AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock,
      )),
    };
    let auth_state = crate::auth::AuthState::new();
    let before_epoch = auth_state.current_session_epoch();

    let restarted = reconcile_runtime_local_only_transition(&agent_state, &auth_state, true)
      .await
      .expect("idle local_only transition must succeed");
    assert!(!restarted);
    assert_eq!(auth_state.current_session_epoch(), before_epoch + 1);
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn runtime_local_only_transition_fails_closed_for_unowned_external_agent() {
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("orphan-agent.sock");
    let listener = UnixListener::bind(&sock).expect("bind external listener");
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = captured.clone();

    let server = tokio::spawn(async move {
      loop {
        let Ok((stream, _)) = listener.accept().await else {
          break;
        };
        let captured_conn = captured_srv.clone();
        tokio::spawn(async move {
          let (r, mut w) = tokio::io::split(stream);
          let mut r = BufReader::new(r);
          let mut line = String::new();
          if r.read_line(&mut line).await.unwrap_or(0) > 0 {
            if let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) {
              if let Some(m) = req.get("method").and_then(|v| v.as_str()) {
                captured_conn.lock().await.push(m.to_string());
              }
              let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
              let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}});
              let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
            }
          }
        });
      }
    });

    let agent_state = crate::commands::AgentState {
      ipc: crate::ipc::AgentIpc::new(sock.clone()),
      process: Mutex::new(crate::process::AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock,
      )),
    };
    agent_state
      .ipc
      .connect()
      .await
      .expect("connect to external listener");
    let auth_state = crate::auth::AuthState::new();
    let before_epoch = auth_state.current_session_epoch();

    // Unowned external agent listening on the socket MUST fail closed instead
    // of silently returning Ok(true) after a no-op stop()/start().
    let err = reconcile_runtime_local_only_transition(&agent_state, &auth_state, true)
      .await
      .expect_err("adopted/unowned agent must fail closed on local_only transition");
    assert!(
      err.contains("externally started justfixit-agent"),
      "expected clear external-agent restart instruction, got: {err}"
    );
    assert_eq!(auth_state.current_session_epoch(), before_epoch + 1);
    assert!(
      !agent_state.ipc.is_connected().await,
      "IPC must be disconnected on fail-closed unowned agent"
    );
    assert!(
      captured.lock().await.iter().any(|m| m == "set_auth_token"),
      "cached agent auth token must still be cleared before failing closed"
    );

    server.abort();
  }

  #[test]
  fn should_restart_agent_triggers_for_local_only_and_background_auto_fix_changes() {
    let base = Settings::default();

    let mut local_only_on = base.clone();
    local_only_on.local_only = true;
    assert!(should_restart_agent_for_settings_change(
      &base,
      &local_only_on
    ));
    assert!(should_restart_agent_for_settings_change(
      &local_only_on,
      &base
    ));

    let mut autofix_on = base.clone();
    autofix_on.background_auto_fix_enabled = true;
    assert!(should_restart_agent_for_settings_change(&base, &autofix_on));
    assert!(should_restart_agent_for_settings_change(&autofix_on, &base));

    let mut both = base.clone();
    both.local_only = true;
    both.background_auto_fix_enabled = true;
    assert!(should_restart_agent_for_settings_change(&base, &both));
    assert!(should_restart_agent_for_settings_change(&autofix_on, &both));

    let mut unrelated = base.clone();
    unrelated.notifications = !base.notifications;
    unrelated.telemetry = !base.telemetry;
    unrelated.auto_start = !base.auto_start;
    unrelated.model_id = "qwen-3b".to_string();
    assert!(!should_restart_agent_for_settings_change(&base, &unrelated));
  }

  #[tokio::test]
  async fn background_auto_fix_restart_handles_idle_and_fails_closed_for_unowned_agent() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("absent-autofix-agent.sock");
    let agent_state = crate::commands::AgentState {
      ipc: crate::ipc::AgentIpc::new(sock.clone()),
      process: tokio::sync::Mutex::new(crate::process::AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock.clone(),
      )),
    };

    let restarted = restart_agent_for_settings_change(
      &agent_state,
      "Settings were saved, but an externally started justfixit-agent process is still running. Please restart the external justfixit-agent so the updated background auto-fix setting takes effect.",
      "background_auto_fix_enabled toggle",
    )
    .await
    .expect("idle restart must succeed");
    assert!(!restarted);

    #[cfg(unix)]
    {
      use tokio::net::UnixListener;

      let orphan_sock = dir.path().join("orphan-autofix-agent.sock");
      let listener = UnixListener::bind(&orphan_sock).expect("bind external listener");
      let server = tokio::spawn(async move {
        loop {
          if listener.accept().await.is_err() {
            break;
          }
        }
      });

      let orphan_state = crate::commands::AgentState {
        ipc: crate::ipc::AgentIpc::new(orphan_sock.clone()),
        process: tokio::sync::Mutex::new(crate::process::AgentProcess::new(
          dir.path().join("nonexistent-agent"),
          orphan_sock,
        )),
      };
      orphan_state
        .ipc
        .connect()
        .await
        .expect("connect to external listener");

      let err = restart_agent_for_settings_change(
        &orphan_state,
        "Settings were saved, but an externally started justfixit-agent process is still running. Please restart the external justfixit-agent so the updated background auto-fix setting takes effect.",
        "background_auto_fix_enabled toggle",
      )
      .await
      .expect_err("adopted/unowned external agent must fail closed on background_auto_fix toggle");
      assert!(
        err.contains("externally started justfixit-agent"),
        "expected external-agent restart instruction, got: {err}"
      );
      assert!(!orphan_state.ipc.is_connected().await);

      server.abort();
    }
  }
}
