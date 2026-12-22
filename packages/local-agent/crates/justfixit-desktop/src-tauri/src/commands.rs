use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use log::warn;
use serde_json::Value;
use tauri::Emitter;
use tokio::sync::{watch, Mutex};

use crate::bootstrap::{BootstrapManager, BootstrapStatus};
use crate::ipc::{AgentIpc, IpcError};
use crate::manifest::Manifest;
use crate::process::AgentProcess;

pub struct AgentState {
  pub ipc: AgentIpc,
  pub process: Mutex<AgentProcess>,
}

pub struct BootstrapState {
  pub status_rx: watch::Receiver<BootstrapStatus>,
  pub manager: Arc<BootstrapManager>,
  pub manifest: Arc<Mutex<Option<Manifest>>>,
  /// Prevents duplicate concurrent bootstrap downloads on double-click/reload.
  pub in_flight: Arc<AtomicBool>,
}

async fn ensure_agent(state: &AgentState) -> Result<(), String> {
  let mut proc = state.process.lock().await;
  if proc.is_running().await {
    let (desired_kid, desired_local) = proc.desired_modes();
    if proc.needs_mode_restart(desired_kid, desired_local) {
      state.ipc.disconnect().await;
      proc.restart().await?;
      state.ipc.connect().await.map_err(|e| format!("{e}"))?;
    } else if !state.ipc.is_connected().await {
      state.ipc.connect().await.map_err(|e| format!("{e}"))?;
    }
  } else {
    proc.start().await?;
    state.ipc.connect().await.map_err(|e| format!("{e}"))?;
  }
  Ok(())
}

/// Pure helper deciding which token (if any) may be pushed to `justfixit-agent`
/// after `get_stored_token_internal` resolves.
///
/// Re-checks BOTH `auth_state.current_session_epoch() == start_epoch` AND
/// `!is_local_only_now` right before `set_auth_token` so a concurrent sign-out
/// or `local_only=true` toggle can never resurrect a token inside the agent.
fn resolve_agent_sync_token(
  fetched: Option<String>,
  auth_state: &crate::auth::AuthState,
  start_epoch: u64,
  is_local_only_now: bool,
) -> Option<String> {
  if is_local_only_now || auth_state.current_session_epoch() != start_epoch {
    return None;
  }
  fetched.filter(|t| !t.trim().is_empty())
}

/// Forward the signed-in user's Firebase ID token strictly Rust-to-Rust over
/// the authenticated local IPC socket/pipe so the agent can escalate to cloud
/// `repair-api` on JFX misses while keeping raw tokens completely out of the
/// WebView (D-10, #204).
///
/// Ignores `-32601` (method not found) on older agent binaries. When the user
/// is signed out (`token: None`), fails closed if clearing the agent's cached
/// token fails so a stale token cannot be reused across sessions.
pub(crate) async fn sync_auth_token_to_agent(
  state: &AgentState,
  auth_state: &crate::auth::AuthState,
) -> Result<(), String> {
  sync_auth_token_to_agent_with_local_only(
    state,
    auth_state,
    crate::settings::is_local_only_active(),
  )
  .await
}

pub(crate) async fn sync_auth_token_to_agent_with_local_only(
  state: &AgentState,
  auth_state: &crate::auth::AuthState,
  local_only: bool,
) -> Result<(), String> {
  let start_epoch = auth_state.current_session_epoch();
  let fetched = if local_only {
    log::info!("[ipc] local-only mode enabled — skipping cloud auth token sync to agent");
    None
  } else {
    match crate::auth::get_stored_token_internal(auth_state).await {
      Ok(Some(t)) if !t.id_token.trim().is_empty() => Some(t.id_token),
      _ => None,
    }
  };
  let token = resolve_agent_sync_token(
    fetched,
    auth_state,
    start_epoch,
    local_only || crate::settings::is_local_only_active(),
  );
  let is_clearing = token.is_none();
  let payload = serde_json::json!({ "token": token });
  if let Err(e) = state.ipc.call("set_auth_token", Some(payload)).await {
    match e {
      IpcError::RpcError {
        code: METHOD_NOT_FOUND,
        ..
      } => {}
      other if is_clearing => {
        warn!("[ipc] set_auth_token clear failed (failing closed): {other}");
        return Err(format!("failed to clear agent auth session: {other}"));
      }
      other => {
        warn!("[ipc] set_auth_token sync failed (non-fatal): {other}");
      }
    }
  }
  Ok(())
}

#[tauri::command]
pub async fn get_health(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  let result = state
    .ipc
    .call("health", None)
    .await
    .map_err(|e| format!("{e}"))?;
  // A successful health round-trip proves the agent daemon is alive right
  // now — record it so auth.rs can grant a 30-day grace window on transient
  // token-refresh failures instead of forcing sign-in.
  crate::liveness::record_agent_liveness();
  Ok(result)
}

#[tauri::command]
pub async fn diagnose(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  // Use JFX-based scan engine (all detection via JFX packages)
  state
    .ipc
    .call("scan", None)
    .await
    .map_err(|e| format!("{e}"))
}

#[tauri::command]
pub async fn scan_category(
  state: tauri::State<'_, AgentState>,
  category: String,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  state
    .ipc
    .call("scan", Some(serde_json::json!({ "category": category })))
    .await
    .map_err(|e| format!("{e}"))
}

// FIX-H / SEC-CRIT-2: the `execute_fix` Tauri command + agent IPC method were
// removed. That path ran fixes with no signature gate and only a presence
// check on the consent token. Fixes now route through `propose_fix` +
// `approve_and_execute_fix` (the gated, argv/whitelist/snapshot/rollback path).

#[tauri::command]
pub async fn get_fix_history(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  state
    .ipc
    .call("get_history", Some(serde_json::json!({"limit": 20})))
    .await
    .map_err(|e| format!("{e}"))
}

#[tauri::command]
pub async fn get_bootstrap_status(
  state: tauri::State<'_, BootstrapState>,
) -> Result<BootstrapStatus, String> {
  Ok(state.status_rx.borrow().clone())
}

#[tauri::command]
pub async fn start_bootstrap(state: tauri::State<'_, BootstrapState>) -> Result<(), String> {
  // Deduplicate concurrent bootstrap invocations so double-clicks or hot reloads
  // never race on downloading and replacing the same agent/catalog files.
  if state
    .in_flight
    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
    .is_err()
  {
    return Ok(());
  }

  let manager = state.manager.clone();
  let manifest_store = state.manifest.clone();
  let in_flight = state.in_flight.clone();

  tokio::spawn(async move {
    struct InFlightReset(Arc<AtomicBool>);
    impl Drop for InFlightReset {
      fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
      }
    }
    let _reset = InFlightReset(in_flight);

    let result = manager.run().await;
    match result {
      Ok(manifest) => {
        *manifest_store.lock().await = Some(manifest);
      }
      Err(crate::bootstrap::BootstrapError::LocalOnlyDisabled) => {
        log::info!("[bootstrap] Remote bootstrap skipped in local-only mode");
      }
      Err(e) => {
        eprintln!("[bootstrap] Bootstrap failed: {e}");
      }
    }
  });

  Ok(())
}

#[tauri::command]
pub async fn get_manifest(state: tauri::State<'_, BootstrapState>) -> Result<Manifest, String> {
  let guard = state.manifest.lock().await;
  guard
    .clone()
    .ok_or_else(|| "Manifest not yet available — bootstrap not complete".into())
}

/// Request an AI-generated fix proposal for an issue with no known JFX package.
///
/// The agent routes through the diagnostic cascade (signature DB -> local LLM ->
/// cloud), generates a fix, and runs it through the safety pipeline. Returns a
/// proposal with human-readable steps for the user to review before approving.
#[tauri::command]
pub async fn propose_fix(
  state: tauri::State<'_, AgentState>,
  auth_state: tauri::State<'_, crate::auth::AuthState>,
  problem_id: String,
  title: String,
  description: String,
  category: String,
  evidence: Vec<String>,
  fix_package_id: Option<String>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  sync_auth_token_to_agent(&state, &auth_state).await?;
  let issue = IssueParams {
    problem_id,
    title,
    description,
    category,
    evidence,
    fix_package_id,
  };
  state
    .ipc
    .call("propose_fix", Some(issue.propose()))
    .await
    .map_err(|e| format!("{e}"))
}

/// What the agent knows: catalog state, loaded diagnostic packages, and a
/// summary of the last scan. An agent older than 0.1.5 has no such method;
/// that is reported as `null` so the UI simply hides the section.
#[tauri::command]
pub async fn get_knowledge_status(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  knowledge_or_null(state.ipc.call("knowledge_status", None).await)
}

const METHOD_NOT_FOUND: i32 = -32601;

fn knowledge_or_null(result: Result<Value, IpcError>) -> Result<Value, String> {
  match result {
    Ok(v) => Ok(v),
    Err(IpcError::RpcError {
      code: METHOD_NOT_FOUND,
      ..
    }) => Ok(Value::Null),
    Err(e) => Err(format!("{e}")),
  }
}

/// The issue as the scan reported it. The agent keeps no per-problem state
/// between calls, so every field has to travel with the request — without
/// them it can only see an id and treats the problem as unknown.
struct IssueParams {
  problem_id: String,
  title: String,
  description: String,
  category: String,
  evidence: Vec<String>,
  fix_package_id: Option<String>,
}

impl IssueParams {
  fn propose(&self) -> Value {
    serde_json::json!({
      "problem_id": self.problem_id,
      "title": self.title,
      "description": self.description,
      "category": self.category,
      "evidence": self.evidence,
      "fix_package_id": self.fix_package_id,
    })
  }

  fn approve(&self, consent_token: &str, backup_scope: Option<&str>) -> Value {
    let mut params = self.propose();
    params["consent_token"] = Value::String(consent_token.to_string());
    if let Some(scope) = backup_scope {
      params["backup_scope"] = Value::String(scope.to_string());
    }
    params
  }
}

/// Check if the local AI model is available.
#[tauri::command]
pub async fn get_model_status(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  state
    .ipc
    .call("get_model_status", None)
    .await
    .map_err(|e| format!("{e}"))
}

pub(crate) async fn download_model_with_local_only(
  state: &AgentState,
  local_only: bool,
) -> Result<Value, String> {
  if local_only {
    return Err("Model downloads are disabled in local-only mode.".to_string());
  }
  ensure_agent(state).await?;
  state
    .ipc
    .call("download_model", None)
    .await
    .map_err(|e| format!("{e}"))
}

/// Download the local AI model via Ollama.
#[tauri::command]
pub async fn download_model(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  download_model_with_local_only(&state, crate::settings::is_local_only_active()).await
}

/// Roll back a previously applied fix to restore the system to its pre-fix state.
///
/// Requires the snapshot_name returned from the original fix execution.
/// `changed_paths` lists the files modified during fix execution so the
/// APFS rollback can restore them individually from the snapshot.
///
/// Two-step consent gate (pick-list #7, mirrors `minecraft_fix`):
/// 1. `request_rollback_consent` mints a CSPRNG token server-side, bound to
///    the exact snapshot + changed-path set.
/// 2. `rollback_fix` consumes that token (single-use, constant-time) and
///    checks the kill switch before restoring any file.
/// The user's click on "Undo Fix" is the consent action; this command runs
/// both steps on their behalf. `user_confirmed_emergency` lets a future
/// confirm dialog force an undo while the kill switch is engaged.
#[tauri::command]
pub async fn rollback_fix(
  state: tauri::State<'_, AgentState>,
  snapshot_name: String,
  changed_paths: Option<Vec<String>>,
  user_confirmed_emergency: Option<bool>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  let changed_paths = changed_paths.unwrap_or_default();

  let mint_resp = state
    .ipc
    .call(
      "request_rollback_consent",
      Some(serde_json::json!({
        "snapshot_name": snapshot_name,
        "changed_paths": changed_paths,
      })),
    )
    .await
    .map_err(|e| format!("failed to mint rollback consent token: {e}"))?;

  let consent_token = mint_resp
    .get("consent_token")
    .and_then(|v| v.as_str())
    .ok_or_else(|| "agent returned no consent_token from request_rollback_consent".to_string())?
    .to_string();

  state
    .ipc
    .call(
      "rollback_fix",
      Some(serde_json::json!({
        "snapshot_name": snapshot_name,
        "changed_paths": changed_paths,
        "consent_token": consent_token,
        "user_confirmed_emergency": user_confirmed_emergency.unwrap_or(false),
      })),
    )
    .await
    .map_err(|e| format!("{e}"))
}

// ---------------------------------------------------------------------------
// Minecraft commands — kid-friendly, local-only
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn minecraft_detect_instances(
  state: tauri::State<'_, AgentState>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  state
    .ipc
    .call("minecraft_detect_instances", None)
    .await
    .map_err(|e| format!("{e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MinecraftScanMode {
  /// Full scan returning all fixable and diagnostic Minecraft issues.
  Full,
  /// Crash, Java, memory, config, and world issues (excludes mod-only issues).
  Problems,
  /// Mod conflicts, missing dependencies, loader, mixin, and version issues.
  Mods,
}

fn is_minecraft_mod_problem(problem: &Value) -> bool {
  let category = problem
    .get("category")
    .and_then(|v| v.as_str())
    .unwrap_or_default()
    .to_ascii_lowercase();
  if matches!(
    category.as_str(),
    "loader_mismatch"
      | "missing_dependency"
      | "mod_conflict"
      | "mixin_conflict"
      | "version_incompatibility"
      | "duplicate_mods"
      | "mods"
  ) {
    return true;
  }
  problem
    .get("affected_mods")
    .and_then(|v| v.as_array())
    .is_some_and(|arr| !arr.is_empty())
}

fn filter_minecraft_scan_response(mut resp: Value, mode: MinecraftScanMode) -> Value {
  let mode_str = match mode {
    MinecraftScanMode::Full => "full",
    MinecraftScanMode::Problems => "problems",
    MinecraftScanMode::Mods => "mods",
  };
  let target = if resp.get("result").and_then(|v| v.as_object()).is_some() {
    resp.get_mut("result")
  } else {
    Some(&mut resp)
  };
  if let Some(obj) = target.and_then(|v| v.as_object_mut()) {
    if let Some(problems) = obj.get_mut("problems").and_then(|v| v.as_array_mut()) {
      match mode {
        MinecraftScanMode::Full => {}
        MinecraftScanMode::Problems => {
          problems.retain(|p| !is_minecraft_mod_problem(p));
        }
        MinecraftScanMode::Mods => {
          problems.retain(is_minecraft_mod_problem);
        }
      }
      let total = problems.len();
      obj.insert("issues_total".to_string(), Value::from(total));
    }
    obj.insert("scan_mode".to_string(), Value::String(mode_str.to_string()));
  }
  resp
}

fn build_minecraft_apply_fix_params(
  consent_token: &str,
  problem_id: &str,
) -> Result<Value, String> {
  let trimmed_id = problem_id.trim();
  if trimmed_id.is_empty() {
    return Err("problem_id is required to apply a Minecraft fix".to_string());
  }
  let trimmed_token = consent_token.trim();
  if trimmed_token.is_empty() {
    return Err("consent_token is required to apply a Minecraft fix".to_string());
  }
  Ok(serde_json::json!({
    "consent_token": trimmed_token,
    "problem_id": trimmed_id,
  }))
}

#[tauri::command]
pub async fn minecraft_scan(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  let resp = state
    .ipc
    .call("minecraft_scan_issues", None)
    .await
    .map_err(|e| format!("{e}"))?;
  Ok(filter_minecraft_scan_response(
    resp,
    MinecraftScanMode::Full,
  ))
}

#[tauri::command]
pub async fn minecraft_check_problems(
  state: tauri::State<'_, AgentState>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  let resp = state
    .ipc
    .call("minecraft_scan_issues", None)
    .await
    .map_err(|e| format!("{e}"))?;
  Ok(filter_minecraft_scan_response(
    resp,
    MinecraftScanMode::Problems,
  ))
}

#[tauri::command]
pub async fn minecraft_check_mods(state: tauri::State<'_, AgentState>) -> Result<Value, String> {
  ensure_agent(&state).await?;
  let resp = state
    .ipc
    .call("minecraft_scan_issues", None)
    .await
    .map_err(|e| format!("{e}"))?;
  Ok(filter_minecraft_scan_response(
    resp,
    MinecraftScanMode::Mods,
  ))
}

// SEC-CRIT-1: generate_minecraft_consent_token is removed. The Tauri command
// no longer generates the consent token locally — it calls the agent IPC
// `request_minecraft_consent` which mints the token server-side (CSPRNG-only,
// no clock fallback) and stores it in AI_CONSENT_TOKENS. minecraft_apply_fix
// then validates the caller-supplied token against the STORED value. This
// ensures `expected` always comes from server state, never from the caller.

#[tauri::command]
pub async fn minecraft_fix(
  state: tauri::State<'_, AgentState>,
  problem_id: String,
) -> Result<Value, String> {
  let trimmed_problem_id = problem_id.trim();
  if trimmed_problem_id.is_empty() {
    return Err("problem_id is required to apply a Minecraft fix".to_string());
  }
  ensure_agent(&state).await?;

  // SEC-CRIT-1: two-step consent gate.
  //
  // Step 1: call `request_minecraft_consent` to have the agent mint a CSPRNG
  // token server-side and store it in AI_CONSENT_TOKENS. The token is
  // returned here and never generated locally (no clock fallback possible).
  //
  // Step 2: pass the returned token AND the consented `problem_id` to
  // `minecraft_apply_fix`. The agent consumes
  // the token, verifies `problem_id` exists in the fresh diagnosis (failing
  // closed if unknown), and repairs ONLY that consented issue.
  let mint_resp = state
    .ipc
    .call("request_minecraft_consent", None)
    .await
    .map_err(|e| format!("failed to mint consent token: {e}"))?;

  let consent_token = mint_resp
    .get("consent_token")
    .and_then(|v| v.as_str())
    .ok_or_else(|| "agent returned no consent_token from request_minecraft_consent".to_string())?
    .to_string();

  let params = build_minecraft_apply_fix_params(&consent_token, trimmed_problem_id)?;

  state
    .ipc
    .call("minecraft_apply_fix", Some(params))
    .await
    .map_err(|e| format!("{e}"))
}

/// Mint a Minecraft consent token server-side.
///
/// Exposed as a Tauri command for cases where the UI needs to drive the
/// two-step flow explicitly (e.g. custom confirm dialogs). In normal use
/// `minecraft_fix` calls this automatically; callers that want to mint the
/// token in advance (e.g. to show a preview before applying) can call this
/// first, then pass the token to `minecraft_apply_fix` directly.
#[tauri::command]
pub async fn request_minecraft_consent(
  state: tauri::State<'_, AgentState>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  state
    .ipc
    .call("request_minecraft_consent", None)
    .await
    .map_err(|e| format!("{e}"))
}

// ---------------------------------------------------------------------------
// Certified-repository fix commands (AGNT-03)
// ---------------------------------------------------------------------------

/// Build the JSON-RPC parameters payload for `discover_and_fix`, forwarding
/// optional `backup_scope` and `fix_package_id` only
/// when provided.
fn build_discover_and_fix_params(
  problem_id: &str,
  consent_token: &str,
  symptoms: &[String],
  platform: Option<&str>,
  dry_run: Option<bool>,
  title: Option<&str>,
  risk_level: Option<&str>,
  backup_scope: Option<&str>,
  fix_package_id: Option<&str>,
) -> Value {
  let mut params = serde_json::json!({
    "problem_id": problem_id,
    "consent_token": consent_token,
    "symptoms": symptoms,
    "platform": platform,
    "dry_run": dry_run,
    "title": title,
    "risk_level": risk_level,
  });
  if let Some(scope) = backup_scope {
    params["backup_scope"] = Value::String(scope.to_string());
  }
  if let Some(pkg_id) = fix_package_id {
    params["fix_package_id"] = Value::String(pkg_id.to_string());
  }
  params
}

/// Expose the certified-repository `discover_and_fix` flow as a Tauri command.
///
/// Performs the two-step server-side-consent pattern (mirroring `minecraft_fix`):
///   1. Call `request_discover_consent` so the agent mints a CSPRNG token keyed
///      to `problem_id` and stores it in `AI_CONSENT_TOKENS`. The token is
///      NEVER generated or stored client-side (T-32-10, 29-05 invariant).
///   2. Call `discover_and_fix` with the returned token, optional
///      `backup_scope` (`"targeted_files"`, `"full_machine"`, or
///      `"skip_malware_safe"`), and optional `fix_package_id`. The agent
///      handler validates it constant-time + single-use then runs through the
///      full gated path (kill-switch, trust-anchor, execute_package_gated).
#[tauri::command]
pub async fn discover_and_fix(
  state: tauri::State<'_, AgentState>,
  auth_state: tauri::State<'_, crate::auth::AuthState>,
  problem_id: String,
  symptoms: Vec<String>,
  platform: Option<String>,
  dry_run: Option<bool>,
  title: Option<String>,
  risk_level: Option<String>,
  backup_scope: Option<String>,
  fix_package_id: Option<String>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  sync_auth_token_to_agent(&state, &auth_state).await?;

  // Step 1: mint a server-side consent token keyed to this problem_id.
  let mint_resp = state
    .ipc
    .call(
      "request_discover_consent",
      Some(serde_json::json!({ "problem_id": problem_id })),
    )
    .await
    .map_err(|e| format!("failed to mint discover consent token: {e}"))?;

  let consent_token = mint_resp
    .get("consent_token")
    .and_then(|v| v.as_str())
    .ok_or_else(|| "agent returned no consent_token from request_discover_consent".to_string())?
    .to_string();

  let params = build_discover_and_fix_params(
    &problem_id,
    &consent_token,
    &symptoms,
    platform.as_deref(),
    dry_run,
    title.as_deref(),
    risk_level.as_deref(),
    backup_scope.as_deref(),
    fix_package_id.as_deref(),
  );

  // Step 2: execute via the gated handler (consent gate + kill-switch + trust anchor).
  state
    .ipc
    .call("discover_and_fix", Some(params))
    .await
    .map_err(|e| {
      // No secrets/PII in IpcError Display (token never included).
      warn!("[ipc] discover_and_fix failed: {e}");
      format!("{e}")
    })
}

/// Format an `updater::UpdateOutcome` into a plain-English status string for
/// the Settings UI.
pub(crate) fn format_update_outcome(outcome: &crate::updater::UpdateOutcome) -> String {
  match outcome {
    crate::updater::UpdateOutcome::UpToDate(v) => {
      format!("JustFixIt {v} is the latest version.")
    }
    crate::updater::UpdateOutcome::Downloaded(v) => format!(
      "JustFixIt {v} has been downloaded. It will be installed the next time you quit and reopen the app."
    ),
    crate::updater::UpdateOutcome::PlatformUnavailable { current, .. } => format!(
      "JustFixIt {current} has no update published for this computer yet."
    ),
    crate::updater::UpdateOutcome::DisabledLocalOnly => {
      "Updates are disabled in local-only mode.".to_string()
    }
  }
}

/// Check for desktop application updates on demand from the Settings screen.
///
/// In local-only mode (persisted `settings.local_only` or `JUSTFIXIT_LOCAL_ONLY`),
/// returns a clean disabled status without hitting external endpoints.
/// In debug builds, returns a clear development-mode status string without
/// hitting external endpoints. In release builds, delegates to
/// `crate::updater::check_now`.
#[tauri::command]
pub async fn check_for_updates(app: tauri::AppHandle) -> Result<String, String> {
  if crate::settings::is_local_only_active() {
    return Ok(format_update_outcome(
      &crate::updater::UpdateOutcome::DisabledLocalOnly,
    ));
  }
  if cfg!(debug_assertions) {
    return Ok("Updates are disabled in development builds.".to_string());
  }
  match crate::updater::check_now(&app).await {
    Ok(outcome) => Ok(format_update_outcome(&outcome)),
    Err(e) => {
      warn!("[updater] manual check failed: {e}");
      Err(
        "Couldn't check for updates right now. Please check your internet connection and try again."
          .to_string(),
      )
    }
  }
}

/// Format a `catalog::CatalogInfo` refresh outcome into a user-facing status
/// string for the Settings UI.
pub(crate) fn format_catalog_refresh(info: &crate::catalog::CatalogInfo) -> String {
  if info.updated {
    format!(
      "Updated to {} — {} fixes available.",
      info.version, info.fixes
    )
  } else {
    format!(
      "Already up to date — {} fixes available ({}).",
      info.fixes, info.version
    )
  }
}

/// Refresh the signed certified-fix catalog on demand from the Settings screen.
#[tauri::command]
pub async fn refresh_catalog() -> Result<String, String> {
  match crate::catalog::refresh().await {
    Ok(info) => Ok(format_catalog_refresh(&info)),
    Err(e) => {
      warn!("[catalog] manual refresh failed: {e}");
      Err(e.to_string())
    }
  }
}

/// Real stage-progress event payload emitted on `"fix:progress"` during
/// `approve_and_execute_fix`. Never fabricates step counts before the agent
/// completes or reports granular progress.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct FixProgressPayload {
  pub problem_id: String,
  pub stage: &'static str,
  pub label: String,
  pub step_current: Option<usize>,
  pub step_total: Option<usize>,
}

impl FixProgressPayload {
  pub(crate) fn running(problem_id: &str) -> Self {
    Self {
      problem_id: problem_id.to_string(),
      stage: "running",
      label: "Applying approved fix and verifying...".to_string(),
      step_current: None,
      step_total: None,
    }
  }

  pub(crate) fn from_execution_response(problem_id: &str, response: &Value) -> Self {
    let body = response
      .get("result")
      .filter(|v| v.is_object())
      .unwrap_or(response);
    let success = body
      .get("success")
      .and_then(Value::as_bool)
      .unwrap_or(false);
    let step_current = body
      .get("steps_completed")
      .and_then(Value::as_u64)
      .and_then(|n| usize::try_from(n).ok());
    let step_total = body
      .get("steps_total")
      .and_then(Value::as_u64)
      .and_then(|n| usize::try_from(n).ok())
      .filter(|&n| n > 0);
    Self {
      problem_id: problem_id.to_string(),
      stage: if success { "completed" } else { "failed" },
      label: if success {
        "Fix execution completed.".to_string()
      } else {
        "Fix execution did not complete.".to_string()
      },
      step_current: step_total.and_then(|total| step_current.map(|cur| cur.min(total))),
      step_total,
    }
  }

  pub(crate) fn failed(problem_id: &str) -> Self {
    Self {
      problem_id: problem_id.to_string(),
      stage: "failed",
      label: "Fix execution failed.".to_string(),
      step_current: None,
      step_total: None,
    }
  }
}

/// Execute an approved AI-generated fix after user consent.
///
/// Takes the problem ID, a consent token (generated when the user clicks
/// "Fix It"), and an optional `backup_scope` (`"targeted_files"`,
/// `"full_machine"`, or `"skip_malware_safe"`). When omitted, the local agent
/// applies its server-computed recommendation (including malware-safe defaults
/// for security/malware cleanups).
#[tauri::command]
pub async fn approve_and_execute_fix(
  app: tauri::AppHandle,
  state: tauri::State<'_, AgentState>,
  problem_id: String,
  consent_token: String,
  title: String,
  description: String,
  category: String,
  evidence: Vec<String>,
  fix_package_id: Option<String>,
  backup_scope: Option<String>,
) -> Result<Value, String> {
  ensure_agent(&state).await?;
  let issue = IssueParams {
    problem_id: problem_id.clone(),
    title,
    description,
    category,
    evidence,
    fix_package_id,
  };
  // Best-effort real lifecycle milestone; execution proceeds even if no UI listener is attached.
  let _ = app.emit("fix:progress", FixProgressPayload::running(&problem_id));
  match state
    .ipc
    .call(
      "approve_and_execute_fix",
      Some(issue.approve(&consent_token, backup_scope.as_deref())),
    )
    .await
  {
    Ok(val) => {
      let _ = app.emit(
        "fix:progress",
        FixProgressPayload::from_execution_response(&problem_id, &val),
      );
      Ok(val)
    }
    Err(e) => {
      let _ = app.emit("fix:progress", FixProgressPayload::failed(&problem_id));
      warn!("[ipc] approve_and_execute_fix failed: {e}");
      Err(format!("{e}"))
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn issue(fix_package_id: Option<&str>) -> IssueParams {
    IssueParams {
      problem_id: "log-cluster-7".into(),
      title: "Printing keeps failing".into(),
      description: "The print service stopped 14 times today".into(),
      category: "printing".into(),
      evidence: vec!["cupsd exited".into(), "queue stalled".into()],
      fix_package_id: fix_package_id.map(str::to_string),
    }
  }

  #[test]
  fn propose_forwards_the_whole_issue() {
    let p = issue(Some("jfx-print-restart")).propose();
    assert_eq!(p["problem_id"], "log-cluster-7");
    assert_eq!(p["title"], "Printing keeps failing");
    assert_eq!(p["description"], "The print service stopped 14 times today");
    assert_eq!(p["category"], "printing");
    assert_eq!(
      p["evidence"],
      serde_json::json!(["cupsd exited", "queue stalled"])
    );
    assert_eq!(p["fix_package_id"], "jfx-print-restart");
    assert!(p.get("consent_token").is_none());
  }

  #[test]
  fn a_problem_without_a_package_sends_null_not_a_missing_key() {
    let p = issue(None).propose();
    assert!(p.as_object().unwrap().contains_key("fix_package_id"));
    assert!(p["fix_package_id"].is_null());
  }

  #[test]
  fn approve_forwards_the_whole_issue_and_the_consent_token() {
    let p = issue(Some("jfx-print-restart")).approve("ai-consent-abc", None);
    assert_eq!(p["consent_token"], "ai-consent-abc");
    assert_eq!(p["problem_id"], "log-cluster-7");
    assert_eq!(p["title"], "Printing keeps failing");
    assert_eq!(p["description"], "The print service stopped 14 times today");
    assert_eq!(p["category"], "printing");
    assert_eq!(p["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(p["fix_package_id"], "jfx-print-restart");
    assert!(p.get("backup_scope").is_none());
  }

  #[test]
  fn approve_forwards_explicit_backup_scope_when_selected() {
    let p = issue(Some("com.justfixit.browser.popup-hijack-cleanup.fix"))
      .approve("ai-consent-xyz", Some("skip_malware_safe"));
    assert_eq!(p["backup_scope"], "skip_malware_safe");
    assert_eq!(p["consent_token"], "ai-consent-xyz");
  }

  #[test]
  fn an_older_agent_without_knowledge_status_yields_null() {
    let old = Err(IpcError::RpcError {
      code: -32601,
      message: "method not found".into(),
    });
    assert_eq!(knowledge_or_null(old), Ok(Value::Null));
  }

  #[test]
  fn other_knowledge_status_failures_are_still_errors() {
    let failed = Err(IpcError::RpcError {
      code: -32603,
      message: "catalog unreadable".into(),
    });
    assert!(knowledge_or_null(failed).is_err());
    let ok = Ok(serde_json::json!({"agent_version": "0.1.5"}));
    assert_eq!(knowledge_or_null(ok).unwrap()["agent_version"], "0.1.5");
  }

  #[test]
  fn discover_and_fix_params_forward_backup_scope_and_package_id_when_present() {
    let symptoms = vec!["wifi drops".to_string()];
    let with_opts = build_discover_and_fix_params(
      "df-1",
      "tok-1",
      &symptoms,
      Some("macos"),
      Some(false),
      Some("WiFi drops"),
      Some("low"),
      Some("full_machine"),
      Some("com.justfixit.net.dns-flush"),
    );
    assert_eq!(with_opts["backup_scope"], "full_machine");
    assert_eq!(with_opts["fix_package_id"], "com.justfixit.net.dns-flush");
    assert_eq!(with_opts["problem_id"], "df-1");

    let without_opts = build_discover_and_fix_params(
      "df-2",
      "tok-2",
      &symptoms,
      None,
      Some(true),
      None,
      None,
      None,
      None,
    );
    assert!(without_opts.get("backup_scope").is_none());
    assert!(without_opts.get("fix_package_id").is_none());
  }

  #[test]
  fn format_update_and_catalog_status_messages() {
    assert_eq!(
      format_update_outcome(&crate::updater::UpdateOutcome::UpToDate("0.1.5".into())),
      "JustFixIt 0.1.5 is the latest version."
    );
    assert!(
      format_update_outcome(&crate::updater::UpdateOutcome::Downloaded("0.1.6".into()))
        .contains("0.1.6")
    );
    assert!(
      format_update_outcome(&crate::updater::UpdateOutcome::PlatformUnavailable {
        current: "0.1.5".into(),
        detail: "missing target".into(),
      })
      .contains("0.1.5")
    );
    assert_eq!(
      format_update_outcome(&crate::updater::UpdateOutcome::DisabledLocalOnly),
      "Updates are disabled in local-only mode."
    );

    let updated = crate::catalog::CatalogInfo {
      version: "2026.12.06".into(),
      fixes: 42,
      updated: true,
    };
    assert_eq!(
      format_catalog_refresh(&updated),
      "Updated to 2026.12.06 — 42 fixes available."
    );

    let current = crate::catalog::CatalogInfo {
      version: "2026.12.06".into(),
      fixes: 42,
      updated: false,
    };
    assert_eq!(
      format_catalog_refresh(&current),
      "Already up to date — 42 fixes available (2026.12.06)."
    );
  }

  #[tokio::test]
  async fn local_only_blocks_model_download_before_agent_ipc() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("missing-agent.sock");
    let state = AgentState {
      ipc: AgentIpc::new(sock.clone()),
      process: Mutex::new(AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock,
      )),
    };

    let err = download_model_with_local_only(&state, true)
      .await
      .expect_err("local_only must refuse download_model");
    assert!(err.contains("local-only"), "unexpected error: {err}");
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn local_only_sync_auth_token_sends_null_and_never_forwards_cloud_token() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&sock).expect("bind fake agent socket");
    let captured: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = captured.clone();

    let server = tokio::spawn(async move {
      let Ok((stream, _)) = listener.accept().await else {
        return;
      };
      let (r, mut w) = tokio::io::split(stream);
      let mut r = BufReader::new(r);
      let mut line = String::new();
      if r.read_line(&mut line).await.unwrap_or(0) > 0 {
        let req: Value = serde_json::from_str(&line).expect("valid JSON-RPC");
        let id = req["id"].clone();
        let method = req["method"].as_str().unwrap_or_default().to_string();
        let params = req["params"].clone();
        captured_srv.lock().await.push((method, params));
        let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}});
        let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
      }
    });

    let state = AgentState {
      ipc: AgentIpc::new(sock.clone()),
      process: Mutex::new(AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock,
      )),
    };
    state.ipc.connect().await.expect("connect fake agent");

    let auth_state = crate::auth::AuthState::new();
    sync_auth_token_to_agent_with_local_only(&state, &auth_state, true)
      .await
      .expect("clearing token in local_only mode must succeed");

    let calls = captured.lock().await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "set_auth_token");
    assert!(
      calls[0].1.get("token").is_some_and(Value::is_null),
      "local_only must send null token, got {:?}",
      calls[0].1
    );

    // Pure race guard: stale epoch or newly activated local_only MUST drop the
    // fetched token before pushing to `set_auth_token`.
    let e0 = auth_state.current_session_epoch();
    assert_eq!(
      resolve_agent_sync_token(Some("tok-live".to_string()), &auth_state, e0, false),
      Some("tok-live".to_string())
    );
    assert_eq!(
      resolve_agent_sync_token(Some("tok-live".to_string()), &auth_state, e0, true),
      None,
      "local_only becoming active must drop fetched token before set_auth_token"
    );
    auth_state.bump_session_epoch();
    assert_eq!(
      resolve_agent_sync_token(Some("tok-live".to_string()), &auth_state, e0, false),
      None,
      "sign-out epoch bump must drop fetched token before set_auth_token"
    );

    server.abort();
  }

  #[test]
  fn minecraft_scan_modes_differentiate_problems_mods_and_full_and_require_problem_id() {
    let raw = serde_json::json!({
      "problems": [
        { "id": "minecraft-out_of_memory-0", "category": "out_of_memory", "affected_mods": [] },
        { "id": "minecraft-missing_dependency-1", "category": "missing_dependency", "affected_mods": ["sodium"] },
        { "id": "minecraft-java_version-2", "category": "java_version", "affected_mods": [] },
        { "id": "minecraft-mod_conflict-3", "category": "mod_conflict", "affected_mods": ["iris", "optifine"] }
      ],
      "issues_total": 4
    });

    let full = filter_minecraft_scan_response(raw.clone(), MinecraftScanMode::Full);
    assert_eq!(full["scan_mode"], "full");
    assert_eq!(full["problems"].as_array().unwrap().len(), 4);

    let problems_only = filter_minecraft_scan_response(raw.clone(), MinecraftScanMode::Problems);
    assert_eq!(problems_only["scan_mode"], "problems");
    assert_eq!(problems_only["issues_total"], 2);
    let prob_ids: Vec<&str> = problems_only["problems"]
      .as_array()
      .unwrap()
      .iter()
      .map(|p| p["id"].as_str().unwrap())
      .collect();
    assert_eq!(
      prob_ids,
      vec!["minecraft-out_of_memory-0", "minecraft-java_version-2"]
    );

    let mods_only = filter_minecraft_scan_response(raw, MinecraftScanMode::Mods);
    assert_eq!(mods_only["scan_mode"], "mods");
    assert_eq!(mods_only["issues_total"], 2);
    let mod_ids: Vec<&str> = mods_only["problems"]
      .as_array()
      .unwrap()
      .iter()
      .map(|p| p["id"].as_str().unwrap())
      .collect();
    assert_eq!(
      mod_ids,
      vec!["minecraft-missing_dependency-1", "minecraft-mod_conflict-3"]
    );

    assert!(
      build_minecraft_apply_fix_params("tok-1", "").is_err(),
      "empty problem_id must fail closed"
    );
    assert!(
      build_minecraft_apply_fix_params("tok-1", "   ").is_err(),
      "whitespace problem_id must fail closed"
    );
    let params = build_minecraft_apply_fix_params("tok-1", "minecraft-out_of_memory-0")
      .expect("valid params must serialize");
    assert_eq!(params["consent_token"], "tok-1");
    assert_eq!(params["problem_id"], "minecraft-out_of_memory-0");
  }

  #[test]
  fn fix_progress_payload_never_fabricates_in_flight_steps() {
    let running = FixProgressPayload::running("p-1");
    assert_eq!(running.problem_id, "p-1");
    assert_eq!(running.stage, "running");
    assert_eq!(running.step_current, None);
    assert_eq!(running.step_total, None);

    let done = FixProgressPayload::from_execution_response(
      "p-1",
      &serde_json::json!({
        "success": true,
        "steps_completed": 2,
        "steps_total": 2,
      }),
    );
    assert_eq!(done.stage, "completed");
    assert_eq!(done.step_current, Some(2));
    assert_eq!(done.step_total, Some(2));

    let wrapped_fail = FixProgressPayload::from_execution_response(
      "p-2",
      &serde_json::json!({
        "result": {
          "success": false,
          "steps_completed": 1,
          "steps_total": 3,
        }
      }),
    );
    assert_eq!(wrapped_fail.stage, "failed");
    assert_eq!(wrapped_fail.step_current, Some(1));
    assert_eq!(wrapped_fail.step_total, Some(3));

    let failed = FixProgressPayload::failed("p-3");
    assert_eq!(failed.stage, "failed");
    assert_eq!(failed.step_current, None);
    assert_eq!(failed.step_total, None);
  }
}
