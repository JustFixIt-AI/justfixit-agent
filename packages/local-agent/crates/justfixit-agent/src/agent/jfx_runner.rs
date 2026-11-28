//! Unified Wire JFX 1.0 Execution Engine (`LoadedPackage` -> native Rust + whitelisted OS ops).
//!
//! Executes certified (Ed25519-verified via `justfixit_jfx::load_verified`) and
//! AI-generated Wire JFX 1.0 packages directly without converting through the
//! legacy domain `JfxPackage` struct or re-verifying a secondary signature.
//!
//! Architecture (ADR-015):
//! - **Pure-Rust native operations** handle all file, directory, config, temp,
//!   browser-cache, thumbnail-cache, and read-only inspection operations directly
//!   in Rust with denied-path, sensitive-read, and symlink/reparse-point checks —
//!   eliminating Windows `powershell.exe` and POSIX `rm -rf ~/*` / `sed` shell collisions.
//! - **Multi-phase operations** (`RESTART_SERVICE` on Windows, `RESET_NETWORK_ADAPTER`
//!   on all platforms) execute both stop/disable and start/re-enable phases.
//! - **OS utility operations** (`sc.exe`, `ipconfig.exe`, `netsh.exe`, `reg.exe`,
//!   `sfc.exe`, `dism.exe`, `dscacheutil`, `launchctl`, `networksetup`, etc.)
//!   are translated via `justfixit_jfx::platform::detect_platform()`, validated
//!   by Layer 1 `safety::pattern_rules::analyze_command` AND Layer 2
//!   `command_whitelist::is_command_safe`, and invoked via typed argv (or
//!   `PrivilegeEscalation::execute_argv_with_admin` when elevated).

use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use justfixit_jfx::LoadedPackage;
use justfixit_jfx::interpreter::{JfxExecutionPlan, JfxStep};
use justfixit_jfx::operations::JfxOperation;
use justfixit_jfx::parser::{OnFailPolicy, parse_operation};
use justfixit_jfx::platform::{
  self, PlatformCommand, validate_adapter_name, validate_browser_name, validate_config_key,
  validate_config_value, validate_identifier,
};
use justfixit_jfx::security::denied_paths::DeniedPathsConfig;
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::agent::diagnostics;
use crate::agent::executor::{ExecutionGates, ExecutorError, detect_backup_status_safe};
use crate::agent::health;
use crate::agent::native_ops::{self, ProcessStopOutcome, RegistryUndoLog};
use crate::agent::snapshot;
use crate::fix::privilege::PrivilegeEscalation;
use crate::safety::pattern_rules::{self, PatternVerdict};
use crate::security::command_whitelist;
use crate::{ExecutionOutcome, ExecutionStatus, HealthScore};

/// Maximum file size (bytes) read by native `READ_FILE_CONTENT` / `MODIFY_CONFIG`.
const MAX_NATIVE_READ_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum entries cleared by a single native cache/temp cleanup operation.
const MAX_CACHE_CLEANUP_ENTRIES: usize = 10_000;

/// Minimum age for entries deleted by `CLEAR_TEMP_FILES` (protects active IPC/lock temp files).
const TEMP_FILE_MIN_AGE: Duration = Duration::from_secs(3600);

/// Maximum duration (seconds) honored for a single `WAIT` operation.
const MAX_WAIT_SECS: u32 = 300;

/// Default per-step command timeout.
const DEFAULT_STEP_TIMEOUT_SECS: u64 = 60;

/// Characters forbidden inside runtime variable values substituted into
/// non-`LOG` operations (prevents second-order argument/command injection).
const FORBIDDEN_SUBSTITUTION_CHARS: &[char] = &[
  '\0', '\r', '\n', ';', '|', '&', '`', '$', '(', ')', '<', '>', '\'', '"', '{', '}', '!', '^',
  '%', '→',
];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Derive a deterministic UUID for a Wire JFX `package_id` (or parse `raw["id"]`
/// if present and valid).
pub fn wire_package_uuid(loaded: &LoadedPackage) -> Uuid {
  if let Some(raw_id) = loaded.raw.get("id").and_then(|v| v.as_str())
    && let Ok(parsed) = Uuid::parse_str(raw_id)
  {
    return parsed;
  }
  let digest = Sha256::digest(format!("justfixit:jfx:{}", loaded.package_id).as_bytes());
  let mut bytes = [0u8; 16];
  bytes.copy_from_slice(&digest[..16]);
  // Stamp RFC 4122 v5-like version & variant bits for clean UUID formatting.
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  Uuid::from_bytes(bytes)
}

/// Extract concrete filesystem mutation targets from a Wire JFX package so
/// `RollbackPoint::create` can back them up before step 1 executes.
pub fn extract_wire_backup_targets(loaded: &LoadedPackage) -> Vec<String> {
  let Ok(plan) = JfxExecutionPlan::from_raw(&loaded.raw) else {
    return vec![];
  };
  let mut out: Vec<String> = Vec::new();
  for step in &plan.steps {
    let Ok(parsed) = parse_operation(&step.op) else {
      continue;
    };
    let mut push_path = |raw: &str| {
      if let Ok(p) = expand_safe_path(raw) {
        let s = p.display().to_string();
        if !out.contains(&s) {
          out.push(s);
        }
      }
    };
    match &parsed.operation {
      JfxOperation::DeleteFile { path }
      | JfxOperation::ModifyConfig { path, .. }
      | JfxOperation::RestoreFile { path, .. }
      | JfxOperation::CreateDirectory { path }
      | JfxOperation::SetPermissions { path, .. }
      | JfxOperation::SetPermission { path, .. } => push_path(path),
      JfxOperation::BackupFile { path, dest } => {
        let fallback = format!("{path}.bak");
        push_path(dest.as_deref().unwrap_or(&fallback));
      }
      JfxOperation::CopyFile { dest, .. } => push_path(dest),
      JfxOperation::MoveFile { source, dest } => {
        push_path(source);
        push_path(dest);
      }
      _ => {}
    }
  }
  out
}

/// Execute a verified Wire JFX 1.0 [`LoadedPackage`] through the single gated
/// entry point (kill switch + constant-time consent + validation + backup/snapshot
/// + pure-Rust native handlers + whitelisted OS utilities + auto-rollback).
pub async fn execute_wire_package_gated(
  loaded: &LoadedPackage,
  gates: &ExecutionGates,
  dry_run: bool,
) -> Result<ExecutionOutcome, ExecutorError> {
  let started_at = Utc::now();
  let pkg_uuid = wire_package_uuid(loaded);

  // 0. Safety gates — kill switch + consent, BEFORE anything else.
  gates.check()?;

  // 1. Extract execution plan from Wire JSON.
  let plan = JfxExecutionPlan::from_raw(&loaded.raw).map_err(|e| {
    warn!(package_id = %loaded.package_id, error = %e, "failed to extract Wire JFX execution plan");
    ExecutorError::PreflightFailed(1)
  })?;

  let steps_total = plan.steps.len() as u32;
  if plan.steps.is_empty() {
    warn!(package_id = %loaded.package_id, "Wire JFX package has zero execution steps");
    return Err(ExecutorError::PreflightFailed(1));
  }

  // 2. Static validation of all steps (including capture steps and IF lines)
  //    before touching the system.
  validate_plan_steps(&plan.steps)?;

  // 3. Dry-run returns BEFORE backup detection or snapshot creation (D-01).
  if dry_run {
    for (idx, step) in plan.steps.iter().enumerate() {
      info!(
        package_id = %loaded.package_id,
        step = idx + 1,
        op = %step.op,
        "DRY-RUN (Wire JFX): would execute step"
      );
    }
    let health_now = collect_current_health().await;
    return Ok(ExecutionOutcome {
      package_id: pkg_uuid,
      started_at,
      completed_at: Utc::now(),
      status: ExecutionStatus::Success,
      steps_completed: steps_total,
      steps_total,
      error: None,
      health_before: health_now,
      health_after: health_now,
      rolled_back: false,
      changed_paths: vec![],
      undo_handle: None,
    });
  }

  // 4. Execute-only backup detection, pre-health, and rollback point.
  let backup_status = detect_backup_status_safe();
  info!(
    package_id = %loaded.package_id,
    has_backup = backup_status.has_any_backup,
    "backup detection complete (Wire JFX)"
  );

  let health_before = collect_current_health().await;
  let targets = extract_wire_backup_targets(loaded);
  let snapshot_handle = snapshot::RollbackPoint::create(
    &format!("pre-fix-{}-{}", loaded.package_id, loaded.version),
    targets,
  )
  .await
  .map_err(ExecutorError::SnapshotFailed)?;
  info!(
    package_id = %loaded.package_id,
    rollback_point = %snapshot_handle.describe(),
    "rollback point created (Wire JFX)"
  );

  // 5. Execute steps with IF/END_IF, variable capture, and ON_FAIL policies.
  let translator = platform::detect_platform();
  let denied_cfg = DeniedPathsConfig::default();
  let if_block_map = build_if_block_map(&plan.steps);
  let mut variables: BTreeMap<String, String> = BTreeMap::new();
  let mut changed_paths: Vec<String> = Vec::new();
  let mut registry_undo = RegistryUndoLog::new();
  let mut steps_completed: u32 = 0;
  let mut last_error: Option<String> = None;
  let mut rolled_back = false;

  let mut idx = 0;
  while idx < plan.steps.len() {
    let step = &plan.steps[idx];
    let step_num = (idx + 1) as u32;
    let raw_head = step.op.split_whitespace().next().unwrap_or("");

    if raw_head.eq_ignore_ascii_case("END_IF") {
      steps_completed += 1;
      idx += 1;
      continue;
    }

    if raw_head.eq_ignore_ascii_case("IF") {
      let raw_cond = step.op.trim().strip_prefix(raw_head).unwrap_or("").trim();
      let cond_met =
        evaluate_condition(raw_cond, &variables, translator.as_ref(), &denied_cfg).await;
      if !cond_met {
        if let Some(&end_idx) = if_block_map.get(&idx) {
          idx = end_idx + 1;
        } else {
          idx += 1;
        }
        continue;
      }
      steps_completed += 1;
      idx += 1;
      continue;
    }

    // Handle `LOG` directly after substitution so captured quotes/newlines in
    // `$var` never break `parse_operation` and cannot trigger rollback.
    if raw_head.eq_ignore_ascii_case("LOG") {
      let body = step.op.trim().strip_prefix(raw_head).unwrap_or("").trim();
      let (msg_part, capture_var) = split_trailing_capture(body);
      let substituted = substitute_log_variables(msg_part, &variables);
      let cleaned_msg = substituted.trim().trim_matches('\'').trim_matches('"');
      info!(jfx_log = %cleaned_msg, "JFX LOG");
      if let Some(var_name) = capture_var
        && is_valid_var_name(var_name)
      {
        variables.insert(var_name.to_string(), cleaned_msg.to_string());
      }
      steps_completed += 1;
      idx += 1;
      continue;
    }

    // Never allow `$var` in the operation verb or RUN_SYSTEM_TOOL tool-name position.
    if has_disallowed_var_position(&step.op) {
      let msg = format!(
        "step {step_num} refused: variable interpolation is forbidden in operation verb or tool name"
      );
      error!(%msg);
      last_error = Some(msg);
      rolled_back = attempt_rollback(&snapshot_handle, &changed_paths, &mut registry_undo).await;
      break;
    }

    let resolved_op = match substitute_variables_checked(&step.op, &variables) {
      Ok(s) => s,
      Err(reason) => {
        error!(step = step_num, %reason, "blocked tainted variable substitution");
        last_error = Some(reason);
        rolled_back = attempt_rollback(&snapshot_handle, &changed_paths, &mut registry_undo).await;
        break;
      }
    };

    // Re-check denied paths & sensitive read paths AFTER variable substitution.
    if operation_hits_denied_policy(&resolved_op, &denied_cfg) {
      let msg =
        format!("step {step_num} refused: resolved operation references denied/sensitive path");
      error!(%msg);
      last_error = Some(msg);
      rolled_back = attempt_rollback(&snapshot_handle, &changed_paths, &mut registry_undo).await;
      break;
    }

    let parsed = match parse_operation(&resolved_op) {
      Ok(p) => p,
      Err(e) => {
        let msg = format!("step {step_num} parse error: {e}");
        warn!(%msg);
        last_error = Some(msg);
        rolled_back = attempt_rollback(&snapshot_handle, &changed_paths, &mut registry_undo).await;
        break;
      }
    };

    let on_fail = parsed
      .on_fail
      .clone()
      .unwrap_or_else(|| parse_on_fail_policy(step.on_fail.as_deref()));
    let timeout = Duration::from_secs(step.timeout_seconds.unwrap_or(DEFAULT_STEP_TIMEOUT_SECS));

    let max_attempts = match on_fail {
      OnFailPolicy::Retry { max_attempts } => max_attempts.max(1) + 1,
      _ => 1,
    };

    let mut step_ok = false;
    let mut step_err_msg = String::new();
    for attempt in 1..=max_attempts {
      match execute_single_operation(
        &parsed.operation,
        translator.as_ref(),
        &denied_cfg,
        timeout,
        &mut changed_paths,
        &mut registry_undo,
      )
      .await
      {
        Ok(stdout) => {
          if let Some(ref var_name) = parsed.variable_capture
            && is_valid_var_name(var_name)
          {
            variables.insert(var_name.clone(), stdout.trim().to_string());
          }
          step_ok = true;
          break;
        }
        Err(err) => {
          warn!(
            package_id = %loaded.package_id,
            step = step_num,
            attempt,
            max_attempts,
            error = %err,
            "Wire JFX step attempt failed"
          );
          step_err_msg = err;
          if attempt < max_attempts {
            tokio::time::sleep(Duration::from_secs(1)).await;
          }
        }
      }
    }

    if step_ok {
      steps_completed += 1;
      idx += 1;
      continue;
    }

    // Only terminal failure policies (Abort, Rollback, exhausted Retry) fail
    // the package; Continue and Skip are explicitly declared non-fatal by the
    // package and must NOT poison `last_error` or drop `undo_handle`.
    match on_fail {
      OnFailPolicy::Continue => {
        warn!(
          package_id = %loaded.package_id,
          step = step_num,
          error = %step_err_msg,
          "Wire JFX step failed with ON_FAIL CONTINUE — proceeding"
        );
        steps_completed += 1;
        idx += 1;
      }
      OnFailPolicy::Skip => {
        warn!(
          package_id = %loaded.package_id,
          step = step_num,
          error = %step_err_msg,
          "Wire JFX step failed with ON_FAIL SKIP — skipping"
        );
        idx += 1;
      }
      OnFailPolicy::Abort => {
        last_error = Some(format!(
          "step {step_num} ({}): {step_err_msg}",
          parsed.operation
        ));
        break;
      }
      OnFailPolicy::Rollback | OnFailPolicy::Retry { .. } => {
        last_error = Some(format!(
          "step {step_num} ({}): {step_err_msg}",
          parsed.operation
        ));
        rolled_back = attempt_rollback(&snapshot_handle, &changed_paths, &mut registry_undo).await;
        break;
      }
    }
  }

  let health_after = collect_current_health().await;

  let undo_handle = if !rolled_back && last_error.is_none() {
    snapshot_handle.finish_success().await
  } else {
    None
  };

  let status = if rolled_back {
    ExecutionStatus::RolledBack
  } else if last_error.is_none() {
    ExecutionStatus::Success
  } else if steps_completed > 0 {
    ExecutionStatus::PartialSuccess
  } else {
    ExecutionStatus::Failed
  };

  Ok(ExecutionOutcome {
    package_id: pkg_uuid,
    started_at,
    completed_at: Utc::now(),
    status,
    steps_completed,
    steps_total,
    error: last_error,
    health_before,
    health_after,
    rolled_back,
    changed_paths,
    undo_handle,
  })
}

async fn attempt_rollback(
  snapshot_handle: &snapshot::RollbackPoint,
  changed_paths: &[String],
  registry_undo: &mut RegistryUndoLog,
) -> bool {
  let reg_ok = match registry_undo.rollback_all() {
    Ok(()) => true,
    Err(re) => {
      error!(error = %re, "native Windows registry rollback failed");
      false
    }
  };
  let fs_paths: Vec<String> = changed_paths
    .iter()
    .filter(|p| !p.starts_with("registry:"))
    .cloned()
    .collect();
  let fs_ok = match snapshot_handle.rollback(&fs_paths).await {
    Ok(()) => true,
    Err(re) => {
      error!(error = %re, "rollback failed");
      false
    }
  };
  reg_ok && fs_ok
}

// ---------------------------------------------------------------------------
// Static step validation
// ---------------------------------------------------------------------------

fn split_trailing_capture(raw: &str) -> (&str, Option<&str>) {
  for sep in ["→", "->"] {
    if let Some((before, after)) = raw.rsplit_once(sep) {
      let candidate = after.trim();
      if let Some(var) = candidate.strip_prefix('$')
        && is_valid_var_name(var)
      {
        return (before.trim_end(), Some(var));
      }
    }
  }
  (raw, None)
}

fn has_disallowed_var_position(raw: &str) -> bool {
  let mut parts = raw.split_whitespace();
  let Some(head) = parts.next() else {
    return false;
  };
  if head.contains('$') {
    return true;
  }
  if head.eq_ignore_ascii_case("RUN_SYSTEM_TOOL")
    && let Some(tool) = parts.next()
    && tool.contains('$')
  {
    return true;
  }
  false
}

/// Quote-aware tokenizer that preserves backslashes (so unquoted Windows paths like `C:\`
/// are never mangled by POSIX `shlex` backslash-escaping).
fn split_preserving_backslashes(input: &str) -> Vec<String> {
  let mut tokens = Vec::new();
  let mut current = String::new();
  let mut quote: Option<char> = None;
  for ch in input.chars() {
    match quote {
      Some(q) if ch == q => quote = None,
      Some(_) => current.push(ch),
      None if ch == '\'' || ch == '"' => quote = Some(ch),
      None if ch.is_whitespace() => {
        if !current.is_empty() {
          tokens.push(std::mem::take(&mut current));
        }
      }
      None => current.push(ch),
    }
  }
  if !current.is_empty() {
    tokens.push(current);
  }
  tokens
}

fn operation_hits_denied_policy(op_str: &str, denied_cfg: &DeniedPathsConfig) -> bool {
  let (core, _) = split_trailing_capture(op_str);
  let tokens = split_preserving_backslashes(core);
  let is_stat_only_disk = tokens
    .first()
    .is_some_and(|v| v.eq_ignore_ascii_case("CHECK_DISK"));

  if is_stat_only_disk {
    if denied_cfg.operation_references_sensitive_stat(op_str) {
      return true;
    }
  } else if denied_cfg.operation_references_denied_path(op_str)
    || denied_cfg.operation_references_denied_read(op_str)
  {
    return true;
  }

  let policy = command_whitelist::policy();
  // Inspect every non-verb token against the agent's canonical security policy
  // (covers `~/.ssh`, `/Users/*/.ssh`, `~/Library/Keychains`, `.env`, etc.).
  // For stat-only `CHECK_DISK`, permit bare volume mount roots (`/` / `C:` / `C:\`)
  // while still blocking every sensitive credential path.
  for tok in tokens.iter().skip(1) {
    let cleaned = tok.trim().trim_matches('\'').trim_matches('"');
    if cleaned.is_empty() {
      continue;
    }
    if is_stat_only_disk && native_ops::is_bare_volume_root(cleaned) {
      continue;
    }
    if policy.is_denied_path(cleaned) || policy.is_sensitive_read_path(cleaned) {
      return true;
    }
  }
  false
}

pub(crate) fn validate_plan_steps(steps: &[JfxStep]) -> Result<(), ExecutorError> {
  let denied_cfg = DeniedPathsConfig::default();
  let mut errors = 0usize;
  for (i, step) in steps.iter().enumerate() {
    let head = step.op.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("END_IF") {
      continue;
    }
    if head.eq_ignore_ascii_case("IF") {
      let cond = step.op.trim().strip_prefix(head).unwrap_or("").trim();
      if operation_hits_denied_policy(cond, &denied_cfg) {
        warn!(step = i + 1, cond = %cond, "Wire JFX static check rejected denied path in IF");
        errors += 1;
      }
      continue;
    }
    if head.eq_ignore_ascii_case("LOG") {
      continue;
    }
    if has_disallowed_var_position(&step.op) {
      warn!(step = i + 1, op = %step.op, "Wire JFX static check rejected variable in verb/tool position");
      errors += 1;
      continue;
    }
    // Strip only a trailing `-> $var` capture so capture steps like
    // `DELETE_FILE '/etc/passwd' -> $x` are STILL statically validated!
    let (core_op, _) = split_trailing_capture(&step.op);
    if operation_hits_denied_policy(core_op, &denied_cfg) {
      warn!(step = i + 1, op = %step.op, "Wire JFX static check rejected denied/sensitive path");
      errors += 1;
      continue;
    }
    // Steps containing unresolved `$var` input references are parsed & checked
    // again at runtime immediately after substitution.
    if core_op.contains('$') {
      continue;
    }
    match parse_operation(&step.op) {
      Ok(parsed) => match parsed.operation {
        JfxOperation::RunSystemTool { ref tool, ref args } => {
          if platform::validate_system_tool(tool).is_err()
            || platform::validate_system_tool_args(args).is_err()
          {
            warn!(step = i + 1, tool = %tool, "Wire JFX static check rejected RUN_SYSTEM_TOOL");
            errors += 1;
          }
          let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
          if let PatternVerdict::Block { reason, .. } =
            pattern_rules::analyze_command(tool, &arg_refs)
          {
            warn!(step = i + 1, tool = %tool, %reason, "Wire JFX static check blocked by Layer 1 pattern rules");
            errors += 1;
          }
          if command_whitelist::check_dangerous_subcommand_flags(&tool.to_lowercase(), &arg_refs)
            .is_some()
          {
            warn!(step = i + 1, tool = %tool, "Wire JFX static check blocked dangerous subcommand");
            errors += 1;
          }
        }
        JfxOperation::KillProcess { ref name } | JfxOperation::StopProcess { ref name }
          if native_ops::validate_process_name(name).is_err()
            || native_ops::is_protected_process(name) =>
        {
          warn!(step = i + 1, process = %name, "Wire JFX static check rejected invalid or protected process");
          errors += 1;
        }
        JfxOperation::StopService { ref name } | JfxOperation::RestartService { ref name }
          if validate_identifier(name, "service name").is_err()
            || native_ops::is_protected_service(name) =>
        {
          warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid or protected service");
          errors += 1;
        }
        JfxOperation::DisableService { ref name }
          if validate_identifier(name, "service name").is_err()
            || native_ops::is_protected_disable_service(name) =>
        {
          warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid or protected DISABLE_SERVICE");
          errors += 1;
        }
        JfxOperation::SetPermissions { ref path, ref mode }
        | JfxOperation::SetPermission { ref path, ref mode } => {
          if native_ops::is_system_permission_denied_path(path) {
            warn!(step = i + 1, path = %path, "Wire JFX static check rejected denied path in SET_PERMISSIONS");
            errors += 1;
          }
          #[cfg(unix)]
          if native_ops::parse_safe_unix_mode(mode).is_err() {
            warn!(step = i + 1, mode = %mode, "Wire JFX static check rejected unsafe Unix permission mode");
            errors += 1;
          }
          #[cfg(windows)]
          if native_ops::validate_windows_acl_grant(mode).is_err() {
            warn!(step = i + 1, mode = %mode, "Wire JFX static check rejected unsafe Windows ACL grant");
            errors += 1;
          }
        }
        JfxOperation::CheckRegistry { ref path } | JfxOperation::ReadRegistry { ref path }
          if native_ops::validate_registry_operation_policy(path, false, false).is_err() =>
        {
          warn!(step = i + 1, path = %path, "Wire JFX static check rejected sensitive/invalid registry read");
          errors += 1;
        }
        JfxOperation::SetRegistry {
          ref path,
          ref key,
          ref value,
        } if native_ops::parse_set_registry_spec(path, key, value).is_err() => {
          warn!(step = i + 1, path = %path, "Wire JFX static check rejected sensitive/protected SET_REGISTRY");
          errors += 1;
        }
        JfxOperation::DeleteRegistry { ref path }
          if native_ops::validate_registry_operation_policy(path, true, true).is_err() =>
        {
          warn!(step = i + 1, path = %path, "Wire JFX static check rejected sensitive/shallow DELETE_REGISTRY");
          errors += 1;
        }
        _ => {}
      },
      Err(e) => {
        warn!(step = i + 1, op = %step.op, error = %e, "Wire JFX static parse error");
        errors += 1;
      }
    }
  }
  if errors > 0 {
    return Err(ExecutorError::PreflightFailed(errors));
  }
  Ok(())
}

// ---------------------------------------------------------------------------
// Step Execution: Pure-Rust Native Ops + Whitelisted OS Utilities
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
async fn execute_single_operation(
  op: &JfxOperation,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
  timeout: Duration,
  changed_paths: &mut Vec<String>,
  registry_undo: &mut RegistryUndoLog,
) -> Result<String, String> {
  #[cfg(not(windows))]
  let _ = registry_undo;

  match op {
    // ── Flow Control ─────────────────────────────────────────────
    JfxOperation::Log { message } => {
      info!(jfx_log = %message, "JFX LOG");
      Ok(message.clone())
    }
    JfxOperation::Wait { seconds } => {
      let capped = (*seconds).min(MAX_WAIT_SECS);
      tokio::time::sleep(Duration::from_secs(u64::from(capped))).await;
      Ok(format!("waited {capped}s"))
    }
    JfxOperation::Verify { criteria } => {
      debug!(%criteria, "evaluating JFX VERIFY");
      Ok(criteria.clone())
    }
    JfxOperation::If { .. } | JfxOperation::EndIf => Ok(String::new()),

    // ── Pure-Rust Read-Only Inspection ───────────────────────────
    JfxOperation::GetOsVersion => Ok(format!(
      "{} {}",
      std::env::consts::OS,
      std::env::consts::ARCH
    )),
    JfxOperation::GetSystemInfo => Ok(format!(
      "os={} arch={} family={}",
      std::env::consts::OS,
      std::env::consts::ARCH,
      std::env::consts::FAMILY
    )),
    JfxOperation::CheckFile { path } => {
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      ensure_no_symlink_ancestors(&resolved)?;
      if resolved.exists() {
        Ok("true".to_string())
      } else {
        Err(format!("file does not exist: {}", resolved.display()))
      }
    }
    JfxOperation::ReadFileContent { path } => {
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      let (content, _) = read_regular_file_bounded(&resolved)?;
      Ok(content)
    }
    JfxOperation::CheckDisk { path, min_gb } => {
      native_ops::check_disk_native(path.as_deref(), *min_gb, denied_cfg).await
    }
    JfxOperation::CheckPort { port } => native_ops::check_port_native(*port, timeout).await,
    JfxOperation::CheckDns { domain } => {
      native_ops::check_dns_native(domain.as_deref(), timeout).await
    }
    JfxOperation::CheckPermission { path } => {
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      ensure_no_symlink_ancestors(&resolved)?;
      native_ops::check_permission_native(&resolved)
    }
    JfxOperation::ListInstalledSoftware => {
      if let Some(result) = native_ops::list_installed_software_native().await {
        result
      } else {
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }

    // ── Pure-Rust Process Operations (`sysinfo`) ─────────────────
    JfxOperation::CheckProcess { name } => native_ops::check_process_native(name).await,
    JfxOperation::WaitForProcess { name, timeout_secs } => {
      native_ops::wait_for_process_native(name, *timeout_secs).await
    }
    JfxOperation::StopProcess { name } => match native_ops::stop_process_native(name).await? {
      ProcessStopOutcome::Completed(msg) => Ok(msg),
      ProcessStopOutcome::NeedsGracefulWindowsFallback(pids) => {
        let mut signaled = 0usize;
        let mut last_err: Option<String> = None;
        for pid in pids {
          let cmd = PlatformCommand {
            executable: "taskkill.exe".into(),
            args: vec!["/PID".into(), pid.to_string()],
            requires_admin: false,
            description: format!("Gracefully stop process {name} (PID {pid})"),
          };
          match run_whitelisted_command(&cmd, timeout).await {
            Ok(_) => signaled += 1,
            Err(e) if e.to_ascii_lowercase().contains("not found") => signaled += 1,
            Err(e) => last_err = Some(e),
          }
        }
        if signaled > 0 {
          Ok(format!(
            "sent graceful stop to {signaled} process(es) named '{name}'"
          ))
        } else {
          Err(last_err.unwrap_or_else(|| format!("failed to stop process '{name}'")))
        }
      }
    },
    JfxOperation::KillProcess { name } => native_ops::kill_process_native(name).await,

    // ── Pure-Rust File / Directory / Config Operations ───────────
    JfxOperation::DeleteFile { path } => {
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      ensure_not_protected_root(&resolved)?;
      ensure_no_symlink_ancestors(&resolved)?;
      let meta = match std::fs::symlink_metadata(&resolved) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
          return Ok(format!("already absent: {}", resolved.display()));
        }
        Err(e) => return Err(format!("cannot stat '{}': {e}", resolved.display())),
      };
      if is_symlink_or_reparse(&meta) {
        return Err(format!(
          "refusing to delete symlink/reparse point: {}",
          resolved.display()
        ));
      }
      if meta.is_dir() {
        std::fs::remove_dir_all(&resolved)
          .map_err(|e| format!("failed to remove directory '{}': {e}", resolved.display()))?;
      } else {
        std::fs::remove_file(&resolved)
          .map_err(|e| format!("failed to delete file '{}': {e}", resolved.display()))?;
      }
      changed_paths.push(resolved.display().to_string());
      Ok(format!("deleted {}", resolved.display()))
    }
    JfxOperation::CopyFile { source, dest } => {
      let src = validate_and_expand_path(source, denied_cfg)?;
      let dst = validate_and_expand_path(dest, denied_cfg)?;
      copy_file_native(&src, &dst)?;
      changed_paths.push(dst.display().to_string());
      Ok(format!("copied {} -> {}", src.display(), dst.display()))
    }
    JfxOperation::BackupFile { path, dest } => {
      let src = validate_and_expand_path(path, denied_cfg)?;
      let fallback = format!("{path}.bak");
      let dst_str = dest.as_deref().unwrap_or(&fallback);
      let dst = validate_and_expand_path(dst_str, denied_cfg)?;
      copy_file_native(&src, &dst)?;
      changed_paths.push(dst.display().to_string());
      Ok(format!("backed up {} -> {}", src.display(), dst.display()))
    }
    JfxOperation::RestoreFile { path, dest } => {
      let dst = validate_and_expand_path(path, denied_cfg)?;
      let fallback = format!("{path}.bak");
      let src_str = dest.as_deref().unwrap_or(&fallback);
      let src = validate_and_expand_path(src_str, denied_cfg)?;
      copy_file_native(&src, &dst)?;
      changed_paths.push(dst.display().to_string());
      Ok(format!("restored {} <- {}", dst.display(), src.display()))
    }
    JfxOperation::MoveFile { source, dest } => {
      let src = validate_and_expand_path(source, denied_cfg)?;
      let dst = validate_and_expand_path(dest, denied_cfg)?;
      ensure_not_protected_root(&src)?;
      ensure_not_protected_root(&dst)?;
      ensure_no_symlink_ancestors(&src)?;
      ensure_no_symlink_ancestors(&dst)?;
      let src_meta = std::fs::symlink_metadata(&src)
        .map_err(|e| format!("cannot stat '{}': {e}", src.display()))?;
      if is_symlink_or_reparse(&src_meta) {
        return Err(format!(
          "refusing to move symlink/reparse point: {}",
          src.display()
        ));
      }
      if let Ok(dst_meta) = std::fs::symlink_metadata(&dst)
        && is_symlink_or_reparse(&dst_meta)
      {
        return Err(format!(
          "refusing to overwrite symlink/reparse destination: {}",
          dst.display()
        ));
      }
      if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
          .map_err(|e| format!("failed to create parent '{}': {e}", parent.display()))?;
      }
      std::fs::rename(&src, &dst).map_err(|e| {
        format!(
          "failed to move '{}' -> '{}': {e}",
          src.display(),
          dst.display()
        )
      })?;
      changed_paths.push(src.display().to_string());
      changed_paths.push(dst.display().to_string());
      Ok(format!("moved {} -> {}", src.display(), dst.display()))
    }
    JfxOperation::CreateDirectory { path } => {
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      ensure_no_symlink_ancestors(&resolved)?;
      if let Ok(meta) = std::fs::symlink_metadata(&resolved)
        && is_symlink_or_reparse(&meta)
      {
        return Err(format!(
          "refusing to create directory over symlink/reparse point: {}",
          resolved.display()
        ));
      }
      std::fs::create_dir_all(&resolved)
        .map_err(|e| format!("failed to create directory '{}': {e}", resolved.display()))?;
      changed_paths.push(resolved.display().to_string());
      Ok(format!("created directory {}", resolved.display()))
    }
    JfxOperation::ModifyConfig { path, key, value } => {
      let key = validate_config_key(key).map_err(|e| e.to_string())?;
      let value = validate_config_value(value).map_err(|e| e.to_string())?;
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      modify_config_native(&resolved, key, value)?;
      changed_paths.push(resolved.display().to_string());
      Ok(format!("updated {} in {}", key, resolved.display()))
    }

    // ── Guarded Permission Changes (native on Unix/macOS, icacls on Windows) ──
    JfxOperation::SetPermissions { path, mode } | JfxOperation::SetPermission { path, mode } => {
      let resolved = validate_and_expand_path(path, denied_cfg)?;
      let resolved_str = resolved.to_string_lossy().to_string();
      if native_ops::is_system_permission_denied_path(path)
        || native_ops::is_system_permission_denied_path(&resolved_str)
      {
        return Err(format!(
          "refusing to change permissions on system path: {}",
          resolved.display()
        ));
      }
      ensure_not_protected_root(&resolved)?;
      ensure_no_symlink_ancestors(&resolved)?;
      if let Ok(meta) = std::fs::symlink_metadata(&resolved)
        && is_symlink_or_reparse(&meta)
      {
        return Err(format!(
          "refusing to change permissions on symlink/reparse point: {}",
          resolved.display()
        ));
      }
      #[cfg(unix)]
      {
        let out = native_ops::set_permissions_unix_native(&resolved, mode)?;
        changed_paths.push(resolved_str);
        Ok(out)
      }
      #[cfg(not(unix))]
      {
        let clean_grant = native_ops::validate_windows_acl_grant(mode)?;
        let cmd = PlatformCommand {
          executable: "icacls.exe".into(),
          args: vec![resolved_str.clone(), "/grant".into(), clean_grant.into()],
          requires_admin: true,
          description: format!("Set Windows ACL {clean_grant} on {resolved_str}"),
        };
        let out = run_whitelisted_command(&cmd, timeout).await?;
        changed_paths.push(resolved_str);
        Ok(out)
      }
    }

    // ── Native Windows Registry (`winreg` with rollback + exact-spec UAC fallback) ──
    JfxOperation::CheckRegistry { path } => {
      let (hive, subkey) = native_ops::validate_registry_operation_policy(path, false, false)?;
      #[cfg(windows)]
      {
        match native_ops::windows_reg::check_registry_native(path) {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDenied => {
            let cmd = native_ops::build_windows_reg_query_command(hive, &subkey, None);
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::AccessDeniedValue {
            hive: h,
            parent_subkey,
            value_name,
          } => {
            let cmd =
              native_ops::build_windows_reg_query_command(h, &parent_subkey, Some(&value_name));
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let _ = (hive, subkey);
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::ReadRegistry { path } => {
      let (hive, subkey) = native_ops::validate_registry_operation_policy(path, false, false)?;
      #[cfg(windows)]
      {
        match native_ops::windows_reg::read_registry_native(path) {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDenied => {
            let cmd = native_ops::build_windows_reg_query_command(hive, &subkey, None);
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::AccessDeniedValue {
            hive: h,
            parent_subkey,
            value_name,
          } => {
            let cmd =
              native_ops::build_windows_reg_query_command(h, &parent_subkey, Some(&value_name));
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let _ = (hive, subkey);
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::SetRegistry { path, key, value } => {
      let spec = native_ops::parse_set_registry_spec(path, key, value)?;
      #[cfg(windows)]
      {
        match native_ops::windows_reg::set_registry_native(&spec, registry_undo, changed_paths) {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDenied
          | native_ops::NativeWindowsOutcome::AccessDeniedValue { .. } => {
            let cmd = native_ops::build_windows_reg_add_command(&spec);
            let out = run_whitelisted_command(&cmd, timeout).await?;
            let reg_target = format!(
              "{}\\{}\\{}",
              spec.hive.short_name(),
              spec.subkey,
              spec.value_name
            );
            registry_undo.record_untracked_uac_mutation(reg_target.clone());
            changed_paths.push(format!("registry:{reg_target}"));
            Ok(out)
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let _ = spec;
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::DeleteRegistry { path } => {
      native_ops::validate_registry_operation_policy(path, true, true)?;
      #[cfg(windows)]
      {
        match native_ops::windows_reg::delete_registry_native(path, registry_undo, changed_paths) {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDeniedValue {
            hive,
            parent_subkey,
            value_name,
          } => {
            let cmd =
              native_ops::build_windows_reg_delete_value_command(hive, &parent_subkey, &value_name);
            let out = run_whitelisted_command(&cmd, timeout).await?;
            registry_undo.record_untracked_uac_mutation(path.clone());
            changed_paths.push(format!("registry:{path}"));
            Ok(out)
          }
          native_ops::NativeWindowsOutcome::AccessDenied => Err(format!(
            "DELETE_REGISTRY on subkey '{path}' requires elevated agent privileges (refusing recursive reg.exe delete fallback)"
          )),
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }

    // ── Pure-Rust Cache Cleanup Operations ───────────────────────
    JfxOperation::ClearTempFiles => {
      let raw_temp = std::env::temp_dir();
      let temp_dir = std::fs::canonicalize(&raw_temp).unwrap_or(raw_temp);
      let removed = clear_directory_contents_safe(&temp_dir, None, Some(TEMP_FILE_MIN_AGE))?;
      Ok(format!(
        "cleared {removed} temp entries in {}",
        temp_dir.display()
      ))
    }
    JfxOperation::ClearBrowserCache { browser } => {
      let clean_browser = validate_browser_name(browser).map_err(|e| e.to_string())?;
      let cache_dirs = resolve_browser_cache_dirs(clean_browser)?;
      let mut total_removed = 0usize;
      for dir in cache_dirs {
        if dir.is_dir() {
          total_removed += clear_directory_contents_safe(&dir, None, None)?;
        }
      }
      Ok(format!(
        "cleared {total_removed} browser cache entries for {clean_browser}"
      ))
    }
    JfxOperation::ClearThumbnailCache => {
      let removed = clear_thumbnail_cache_native()?;
      Ok(format!("cleared {removed} thumbnail cache entries"))
    }

    // ── Native Service Control (Windows SCM + macOS/Linux) ───────
    JfxOperation::CheckService { name } => {
      let clean_name = validate_identifier(name, "service name").map_err(|e| e.to_string())?;
      #[cfg(windows)]
      {
        match native_ops::windows_scm::check_service_native(clean_name).await {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDenied
          | native_ops::NativeWindowsOutcome::AccessDeniedValue { .. } => {
            let cmd = translator.translate(op).map_err(|e| e.to_string())?;
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let _ = clean_name;
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::StartService { name } => {
      let clean_name = validate_identifier(name, "service name").map_err(|e| e.to_string())?;
      #[cfg(windows)]
      {
        match native_ops::windows_scm::start_service_native(clean_name, timeout).await {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDenied
          | native_ops::NativeWindowsOutcome::AccessDeniedValue { .. } => {
            let cmd = translator.translate(op).map_err(|e| e.to_string())?;
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let _ = clean_name;
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::StopService { name } => {
      let clean_name = validate_identifier(name, "service name").map_err(|e| e.to_string())?;
      if native_ops::is_protected_service(clean_name) {
        return Err(format!(
          "refusing to stop protected system service '{clean_name}'"
        ));
      }
      #[cfg(windows)]
      {
        match native_ops::windows_scm::stop_service_native(clean_name, timeout).await {
          native_ops::NativeWindowsOutcome::Ok(out) => Ok(out),
          native_ops::NativeWindowsOutcome::AccessDenied
          | native_ops::NativeWindowsOutcome::AccessDeniedValue { .. } => {
            let cmd = translator.translate(op).map_err(|e| e.to_string())?;
            run_whitelisted_command(&cmd, timeout).await
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::RestartService { name } => {
      let clean_name = validate_identifier(name, "service name").map_err(|e| e.to_string())?;
      if native_ops::is_protected_service(clean_name) {
        return Err(format!(
          "refusing to restart protected system service '{clean_name}'"
        ));
      }
      restart_service_native(clean_name, timeout).await
    }
    JfxOperation::EnableService { name } => {
      let clean_name = validate_identifier(name, "service name").map_err(|e| e.to_string())?;
      #[cfg(windows)]
      {
        // `sc.exe config` requires a separate token after `start=` so `lpBinaryPathName`
        // is untouched (preventing `svchost.exe` image path corruption).
        let cmd = PlatformCommand {
          executable: "sc.exe".into(),
          args: vec![
            "config".into(),
            clean_name.into(),
            "start=".into(),
            "auto".into(),
          ],
          requires_admin: true,
          description: format!("Enable Windows service {clean_name}"),
        };
        run_whitelisted_command(&cmd, timeout).await
      }
      #[cfg(not(windows))]
      {
        let _ = clean_name;
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }
    JfxOperation::DisableService { name } => {
      let clean_name = validate_identifier(name, "service name").map_err(|e| e.to_string())?;
      if native_ops::is_protected_disable_service(clean_name) {
        return Err(format!(
          "refusing to disable protected system/security service '{clean_name}'"
        ));
      }
      #[cfg(windows)]
      {
        let cmd = PlatformCommand {
          executable: "sc.exe".into(),
          args: vec![
            "config".into(),
            clean_name.into(),
            "start=".into(),
            "disabled".into(),
          ],
          requires_admin: true,
          description: format!("Disable Windows service {clean_name}"),
        };
        run_whitelisted_command(&cmd, timeout).await
      }
      #[cfg(not(windows))]
      {
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout).await
      }
    }

    // ── Multi-Phase Network Operations ───────────────────────────
    JfxOperation::FlushDns => flush_dns_native(translator, timeout).await,
    JfxOperation::ResetNetworkAdapter { name } => {
      let clean_name = validate_adapter_name(name).map_err(|e| e.to_string())?;
      reset_network_adapter_native(clean_name, timeout).await
    }

    // ── Whitelisted OS Utility Subprocesses ──────────────────────
    other => {
      let cmd = translator.translate(other).map_err(|e| e.to_string())?;
      run_whitelisted_command(&cmd, timeout).await
    }
  }
}

async fn flush_dns_native(
  translator: &dyn platform::PlatformTranslator,
  timeout: Duration,
) -> Result<String, String> {
  #[cfg(target_os = "macos")]
  {
    let _ = translator;
    // Run `dscacheutil -flushcache` unelevated first (succeeds unprivileged on macOS,
    // avoiding a second back-to-back admin password dialog); escalate only if needed.
    command_whitelist::is_command_safe("dscacheutil", &["-flushcache".to_string()])
      .map_err(|e| format!("command blocked by security policy: {e}"))?;
    let direct_flush = tokio::time::timeout(
      timeout,
      Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .output(),
    )
    .await;
    let flush_ok = matches!(direct_flush, Ok(Ok(ref o)) if o.status.success());
    if !flush_ok {
      let flush_cmd = PlatformCommand {
        executable: "dscacheutil".into(),
        args: vec!["-flushcache".into()],
        requires_admin: true,
        description: "Flush macOS DNS cache".into(),
      };
      let _ = run_whitelisted_command(&flush_cmd, timeout).await?;
    }

    // Signal `mDNSResponder` (single admin prompt on standard macOS sessions).
    let hup_cmd = PlatformCommand {
      executable: "killall".into(),
      args: vec!["-HUP".into(), "mDNSResponder".into()],
      requires_admin: true,
      description: "Reload macOS mDNSResponder".into(),
    };
    match run_whitelisted_command(&hup_cmd, timeout).await {
      Ok(_) => Ok("flushed macOS DNS cache and signaled mDNSResponder".to_string()),
      Err(e) if e.to_ascii_lowercase().contains("no matching processes") => {
        Ok("flushed macOS DNS cache (mDNSResponder not running)".to_string())
      }
      Err(e) => Err(e),
    }
  }
  #[cfg(not(target_os = "macos"))]
  {
    let cmd = translator
      .translate(&JfxOperation::FlushDns)
      .map_err(|e| e.to_string())?;
    run_whitelisted_command(&cmd, timeout).await
  }
}

async fn restart_service_native(name: &str, timeout: Duration) -> Result<String, String> {
  #[cfg(windows)]
  {
    match native_ops::windows_scm::restart_service_native(name, timeout).await {
      native_ops::NativeWindowsOutcome::Ok(out) => return Ok(out),
      native_ops::NativeWindowsOutcome::Err(e) => return Err(e),
      native_ops::NativeWindowsOutcome::AccessDenied
      | native_ops::NativeWindowsOutcome::AccessDeniedValue { .. } => {
        // Standard desktop user without elevation: fall back to UAC-elevated `sc.exe`.
      }
    }
    let stop_cmd = PlatformCommand {
      executable: "sc.exe".into(),
      args: vec!["stop".into(), name.into()],
      requires_admin: true,
      description: format!("Stop Windows service {name}"),
    };
    // Tolerate exit 1062 (service already stopped) before starting it back up.
    if let Err(e) = run_whitelisted_command(&stop_cmd, timeout).await
      && !e.contains("1062")
      && !e.to_ascii_lowercase().contains("not been started")
    {
      warn!(service = %name, error = %e, "sc.exe stop returned non-zero; attempting start");
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start_cmd = PlatformCommand {
      executable: "sc.exe".into(),
      args: vec!["start".into(), name.into()],
      requires_admin: true,
      description: format!("Start Windows service {name}"),
    };
    run_whitelisted_command(&start_cmd, timeout).await
  }
  #[cfg(target_os = "macos")]
  {
    let cmd = PlatformCommand {
      executable: "launchctl".into(),
      args: vec!["kickstart".into(), "-k".into(), format!("system/{name}")],
      requires_admin: true,
      description: format!("Restart macOS service {name}"),
    };
    run_whitelisted_command(&cmd, timeout).await
  }
  #[cfg(all(not(windows), not(target_os = "macos")))]
  {
    let cmd = PlatformCommand {
      executable: "systemctl".into(),
      args: vec!["restart".into(), name.into()],
      requires_admin: true,
      description: format!("Restart Linux service {name}"),
    };
    run_whitelisted_command(&cmd, timeout).await
  }
}

async fn reset_network_adapter_native(name: &str, timeout: Duration) -> Result<String, String> {
  #[cfg(windows)]
  let (down_cmd, up_cmd) = (
    PlatformCommand {
      executable: "netsh.exe".into(),
      args: vec![
        "interface".into(),
        "set".into(),
        "interface".into(),
        name.into(),
        "disable".into(),
      ],
      requires_admin: true,
      description: format!("Disable network adapter {name}"),
    },
    PlatformCommand {
      executable: "netsh.exe".into(),
      args: vec![
        "interface".into(),
        "set".into(),
        "interface".into(),
        name.into(),
        "enable".into(),
      ],
      requires_admin: true,
      description: format!("Enable network adapter {name}"),
    },
  );
  #[cfg(target_os = "macos")]
  let (down_cmd, up_cmd) = (
    PlatformCommand {
      executable: "networksetup".into(),
      args: vec![
        "-setnetworkserviceenabled".into(),
        name.into(),
        "off".into(),
      ],
      requires_admin: true,
      description: format!("Disable network service {name}"),
    },
    PlatformCommand {
      executable: "networksetup".into(),
      args: vec!["-setnetworkserviceenabled".into(), name.into(), "on".into()],
      requires_admin: true,
      description: format!("Enable network service {name}"),
    },
  );
  #[cfg(all(not(windows), not(target_os = "macos")))]
  let (down_cmd, up_cmd) = (
    PlatformCommand {
      executable: "ip".into(),
      args: vec!["link".into(), "set".into(), name.into(), "down".into()],
      requires_admin: true,
      description: format!("Disable network interface {name}"),
    },
    PlatformCommand {
      executable: "ip".into(),
      args: vec!["link".into(), "set".into(), name.into(), "up".into()],
      requires_admin: true,
      description: format!("Enable network interface {name}"),
    },
  );

  run_whitelisted_command(&down_cmd, timeout).await?;
  tokio::time::sleep(Duration::from_secs(2)).await;
  run_whitelisted_command(&up_cmd, timeout).await
}

async fn run_whitelisted_command(
  cmd: &PlatformCommand,
  timeout: Duration,
) -> Result<String, String> {
  // Layer 1: catastrophic pattern rules (`config/safety_policy.toml`).
  let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
  if let PatternVerdict::Block {
    category, reason, ..
  } = pattern_rules::analyze_command(&cmd.executable, &arg_refs)
  {
    return Err(format!(
      "command blocked by Layer 1 safety policy ({category}): {reason}"
    ));
  }

  // Layer 2: command whitelist + dangerous subcommands + denied/sensitive paths.
  command_whitelist::is_command_safe(&cmd.executable, &cmd.args)
    .map_err(|e| format!("command blocked by security policy: {e}"))?;

  let admin_probe = if cmd.args.is_empty() {
    cmd.executable.clone()
  } else {
    format!("{} {}", cmd.executable, cmd.args.join(" "))
  };
  let needs_admin = cmd.requires_admin || PrivilegeEscalation::requires_admin(&admin_probe);

  if needs_admin {
    let output = tokio::time::timeout(
      timeout,
      PrivilegeEscalation::execute_argv_with_admin(&cmd.executable, &cmd.args, &cmd.description),
    )
    .await
    .map_err(|_| {
      format!(
        "elevated command '{}' timed out after {timeout:?}",
        cmd.executable
      )
    })?
    .map_err(|e| format!("elevated execution failed for '{}': {e}", cmd.executable))?;
    if output.exit_code == 0 {
      return Ok(output.stdout);
    }
    return Err(format!(
      "elevated '{}' exited with {}: {}",
      cmd.executable,
      output.exit_code,
      output.stderr.trim()
    ));
  }

  let output = tokio::time::timeout(
    timeout,
    Command::new(&cmd.executable).args(&cmd.args).output(),
  )
  .await
  .map_err(|_| format!("command '{}' timed out after {timeout:?}", cmd.executable))?
  .map_err(|e| format!("failed to spawn '{}': {e}", cmd.executable))?;

  let stdout = String::from_utf8_lossy(&output.stdout).to_string();
  let stderr = String::from_utf8_lossy(&output.stderr).to_string();
  if output.status.success() {
    Ok(stdout)
  } else {
    Err(format!(
      "'{}' exited with {:?}: {}",
      cmd.executable,
      output.status.code(),
      stderr.trim()
    ))
  }
}

// ---------------------------------------------------------------------------
// Native File & Cache Helpers (Symlink-Safe + Denied-Path Checked)
// ---------------------------------------------------------------------------

fn join_relative_tail(base: PathBuf, raw_tail: &str) -> Result<PathBuf, String> {
  if raw_tail.is_empty() {
    return Ok(base);
  }
  if raw_tail.starts_with('/') || raw_tail.starts_with('\\') {
    return Err(format!(
      "expanded path tail must not start with a root separator: {raw_tail}"
    ));
  }
  let tail_path = Path::new(raw_tail);
  let mut out = base;
  for comp in tail_path.components() {
    match comp {
      Component::Normal(seg) => {
        let seg_str = seg.to_string_lossy();
        // Reject Windows drive-letter prefix smuggled into tail (e.g., `~/C:\foo`)
        if seg_str.contains(':') {
          return Err(format!("invalid path segment containing ':': {seg_str}"));
        }
        out.push(seg);
      }
      Component::CurDir => {}
      Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
        return Err(format!(
          "expanded path tail escapes base directory: {raw_tail}"
        ));
      }
    }
  }
  Ok(out)
}

fn expand_safe_path(raw: &str) -> Result<PathBuf, String> {
  let trimmed = raw.trim().trim_matches('\'').trim_matches('"');
  if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
    return Err("empty or control-character path".to_string());
  }
  if trimmed.contains('*') || trimmed.contains('?') {
    return Err(format!(
      "wildcard path not allowed in native file op: {trimmed}"
    ));
  }

  // Reject UNC paths (`\\server\share`, `//server/share`) and Win32 device prefixes (`\\.\`, `\\?\`).
  let slash_norm = trimmed.replace('\\', "/");
  if slash_norm.starts_with("//") {
    return Err(format!(
      "UNC or Win32 device paths are not allowed: {trimmed}"
    ));
  }

  // Reject NTFS Alternate Data Streams (`:` anywhere except as a drive colon at index 1).
  let has_ads_colon = trimmed
    .bytes()
    .enumerate()
    .any(|(idx, b)| b == b':' && !(idx == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic()));
  if has_ads_colon {
    return Err(format!("NTFS alternate data stream not allowed: {trimmed}"));
  }

  let expanded = if let Some(rest) = trimmed
    .strip_prefix("~/")
    .or_else(|| trimmed.strip_prefix("~\\"))
  {
    let home = dirs::home_dir().ok_or_else(|| "cannot resolve user home directory".to_string())?;
    join_relative_tail(home, rest)?
  } else if trimmed == "~" {
    dirs::home_dir().ok_or_else(|| "cannot resolve user home directory".to_string())?
  } else if let Some(rest) = strip_env_prefix(trimmed, "%TEMP%") {
    join_relative_tail(std::env::temp_dir(), rest)?
  } else if let Some(rest) = strip_env_prefix(trimmed, "%LOCALAPPDATA%") {
    let base =
      dirs::data_local_dir().ok_or_else(|| "cannot resolve LOCALAPPDATA directory".to_string())?;
    join_relative_tail(base, rest)?
  } else if let Some(rest) = strip_env_prefix(trimmed, "%APPDATA%") {
    let base = dirs::config_dir().ok_or_else(|| "cannot resolve APPDATA directory".to_string())?;
    join_relative_tail(base, rest)?
  } else {
    // Reject Windows drive-relative paths like `C:evil.dll` (missing separator after `:`).
    if trimmed.len() >= 2
      && trimmed.as_bytes()[0].is_ascii_alphabetic()
      && trimmed.as_bytes()[1] == b':'
      && !matches!(trimmed.as_bytes().get(2), Some(b'\\' | b'/'))
    {
      return Err(format!("drive-relative path not allowed: {trimmed}"));
    }
    PathBuf::from(trimmed)
  };

  if !expanded.is_absolute() {
    return Err(format!(
      "relative paths are not allowed in native file ops: {trimmed}"
    ));
  }

  if expanded
    .components()
    .any(|c| matches!(c, Component::ParentDir))
  {
    return Err(format!(
      "path traversal '..' not allowed: {}",
      expanded.display()
    ));
  }
  Ok(expanded)
}

/// UTF-8 safe case-insensitive prefix matcher requiring a path separator (or
/// end-of-string) immediately after `prefix` so `%TEMP%foo` does not match.
fn strip_env_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
  let head = path.get(..prefix.len())?;
  if !head.eq_ignore_ascii_case(prefix) {
    return None;
  }
  let rest = path.get(prefix.len()..)?;
  if rest.is_empty() {
    Some(rest)
  } else {
    rest.strip_prefix('\\').or_else(|| rest.strip_prefix('/'))
  }
}

/// Validate and expand a path against BOTH base `denied_paths` AND
/// `denied_read_paths` / `denied_read_patterns` for ALL operations (closing
/// `MOVE_FILE` -> `READ_FILE_CONTENT` exfiltration and `.env`/credential tampering).
fn validate_and_expand_path(raw: &str, denied_cfg: &DeniedPathsConfig) -> Result<PathBuf, String> {
  let expanded = expand_safe_path(raw)?;
  let expanded_str = expanded.to_string_lossy();
  let policy = command_whitelist::policy();

  if policy.is_denied_path(raw)
    || policy.is_denied_path(&expanded_str)
    || policy.is_sensitive_read_path(raw)
    || policy.is_sensitive_read_path(&expanded_str)
    || denied_cfg.is_denied_path(raw)
    || denied_cfg.is_denied_path(&expanded_str)
    || denied_cfg.is_denied_read(raw)
    || denied_cfg.is_denied_read(&expanded_str)
  {
    return Err(format!("path denied by security policy: {raw}"));
  }

  Ok(expanded)
}

/// Refuse destructive operations targeting `$HOME`, `temp_dir()`, or a
/// filesystem root (e.g., `DELETE_FILE '~'`, `DELETE_FILE '/'`, `DELETE_FILE 'C:\'`).
fn ensure_not_protected_root(path: &Path) -> Result<(), String> {
  // Filesystem root (`/` has 1 component; Windows `C:\` has 2: Prefix + RootDir).
  let has_normal_segment = path.components().any(|c| matches!(c, Component::Normal(_)));
  if !has_normal_segment {
    return Err(format!(
      "refusing destructive operation on filesystem root: {}",
      path.display()
    ));
  }
  let canon = std::fs::canonicalize(path).ok();
  let mut protected: Vec<PathBuf> = Vec::new();
  if let Some(home) = dirs::home_dir() {
    if let Ok(c) = std::fs::canonicalize(&home) {
      protected.push(c);
    }
    protected.push(home);
  }
  let tmp = std::env::temp_dir();
  if let Ok(c) = std::fs::canonicalize(&tmp) {
    protected.push(c);
  }
  protected.push(tmp);

  for root in &protected {
    if path == root.as_path() || canon.as_deref() == Some(root.as_path()) {
      return Err(format!(
        "refusing destructive operation on protected root directory: {}",
        path.display()
      ));
    }
  }
  Ok(())
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return true;
    }
  }
  false
}

fn ensure_no_symlink_ancestors(path: &Path) -> Result<(), String> {
  let mut cur = PathBuf::new();
  let comps: Vec<_> = path.components().collect();
  // Check every existing ancestor strictly above the final path component.
  for comp in comps.iter().take(comps.len().saturating_sub(1)) {
    cur.push(comp.as_os_str());
    // On Windows, a bare `Component::Prefix` (`C:`) refers to the drive's CWD,
    // not `C:\`; skip stat'ing until `RootDir` is appended.
    if matches!(comp, Component::Prefix(_)) {
      continue;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&cur)
      && is_symlink_or_reparse(&meta)
    {
      // Allow macOS standard root firmlinks (/var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc).
      #[cfg(target_os = "macos")]
      {
        let s = cur.to_string_lossy();
        if matches!(s.as_ref(), "/tmp" | "/var" | "/etc") {
          continue;
        }
      }
      return Err(format!(
        "refusing to traverse symlink/reparse ancestor: {}",
        cur.display()
      ));
    }
  }
  Ok(())
}

/// Open a regular file safely (refusing symlink ancestors, symlinks/reparse
/// points, and `O_NOFOLLOW` on Unix) and read up to `MAX_NATIVE_READ_BYTES`.
fn read_regular_file_bounded(path: &Path) -> Result<(String, std::fs::Metadata), String> {
  ensure_no_symlink_ancestors(path)?;
  let link_meta = std::fs::symlink_metadata(path)
    .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
  if is_symlink_or_reparse(&link_meta) || !link_meta.is_file() {
    return Err(format!(
      "refusing to read symlink/reparse or non-regular file: {}",
      path.display()
    ));
  }

  let mut opts = OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts
    .open(path)
    .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
  let file_meta = file
    .metadata()
    .map_err(|e| format!("failed to stat open file '{}': {e}", path.display()))?;
  if !file_meta.is_file() {
    return Err(format!("not a regular file: {}", path.display()));
  }

  let mut buf = Vec::new();
  file
    .take(MAX_NATIVE_READ_BYTES + 1)
    .read_to_end(&mut buf)
    .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
  if buf.len() as u64 > MAX_NATIVE_READ_BYTES {
    return Err(format!(
      "file '{}' exceeds {} byte read limit",
      path.display(),
      MAX_NATIVE_READ_BYTES
    ));
  }
  let text = String::from_utf8(buf)
    .map_err(|e| format!("file '{}' is not valid UTF-8: {e}", path.display()))?;
  Ok((text, file_meta))
}

fn copy_file_native(src: &Path, dst: &Path) -> Result<(), String> {
  ensure_no_symlink_ancestors(src)?;
  ensure_no_symlink_ancestors(dst)?;
  let src_meta = std::fs::symlink_metadata(src)
    .map_err(|e| format!("cannot stat source '{}': {e}", src.display()))?;
  if is_symlink_or_reparse(&src_meta) || !src_meta.is_file() {
    return Err(format!(
      "refusing to copy symlink/reparse or non-regular source: {}",
      src.display()
    ));
  }
  if let Ok(dst_meta) = std::fs::symlink_metadata(dst)
    && is_symlink_or_reparse(&dst_meta)
  {
    return Err(format!(
      "refusing to overwrite symlink/reparse destination: {}",
      dst.display()
    ));
  }
  if let Some(parent) = dst.parent() {
    std::fs::create_dir_all(parent)
      .map_err(|e| format!("failed to create parent '{}': {e}", parent.display()))?;
  }
  std::fs::copy(src, dst).map_err(|e| {
    format!(
      "failed to copy '{}' -> '{}': {e}",
      src.display(),
      dst.display()
    )
  })?;
  Ok(())
}

fn modify_config_native(path: &Path, key: &str, value: &str) -> Result<(), String> {
  let (existing, orig_meta) = read_regular_file_bounded(path)?;

  let prefix = format!("{key}=");
  let mut replaced = false;
  let mut lines: Vec<String> = existing
    .lines()
    .map(|line| {
      if line.starts_with(&prefix) {
        replaced = true;
        format!("{key}={value}")
      } else {
        line.to_string()
      }
    })
    .collect();
  if !replaced {
    lines.push(format!("{key}={value}"));
  }
  let mut new_content = lines.join("\n");
  if existing.ends_with('\n') || !new_content.is_empty() {
    new_content.push('\n');
  }

  let parent = path
    .parent()
    .ok_or_else(|| format!("config '{}' has no parent directory", path.display()))?;
  let tmp_name = format!(
    ".{}.jfx-{}.tmp",
    path.file_name().and_then(|n| n.to_str()).unwrap_or("cfg"),
    Uuid::new_v4()
  );
  let tmp_path = parent.join(tmp_name);

  let mut tmp_opts = OpenOptions::new();
  tmp_opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    tmp_opts.mode(0o600);
  }
  let mut tmp_file = tmp_opts
    .open(&tmp_path)
    .map_err(|e| format!("failed to create temp config '{}': {e}", tmp_path.display()))?;
  if let Err(e) = tmp_file
    .write_all(new_content.as_bytes())
    .and_then(|()| tmp_file.sync_all())
  {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(format!(
      "failed to write temp config '{}': {e}",
      tmp_path.display()
    ));
  }
  drop(tmp_file);

  // Preserve original file permissions so `0o600` configs are never widened.
  let _ = std::fs::set_permissions(&tmp_path, orig_meta.permissions());

  std::fs::rename(&tmp_path, path).map_err(|e| {
    let _ = std::fs::remove_file(&tmp_path);
    format!("failed to replace config '{}': {e}", path.display())
  })
}

fn clear_directory_contents_safe(
  dir: &Path,
  prefix_filter: Option<&str>,
  min_age: Option<Duration>,
) -> Result<usize, String> {
  ensure_no_symlink_ancestors(dir)?;
  let dir_meta = match std::fs::symlink_metadata(dir) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
    Err(e) => return Err(format!("cannot stat '{}': {e}", dir.display())),
  };
  if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
    return Err(format!(
      "refusing to clear symlink or non-directory: {}",
      dir.display()
    ));
  }

  let now = SystemTime::now();
  let entries = std::fs::read_dir(dir)
    .map_err(|e| format!("cannot read directory '{}': {e}", dir.display()))?;
  let mut removed = 0usize;
  for entry in entries.take(MAX_CACHE_CLEANUP_ENTRIES).flatten() {
    let entry_path = entry.path();
    let name_os = entry.file_name();
    let name_lower = name_os.to_string_lossy().to_ascii_lowercase();
    if let Some(prefix) = prefix_filter
      && !name_lower.starts_with(prefix)
    {
      continue;
    }
    // Never delete active sockets, lockfiles, or PID files during temp cleanup.
    if min_age.is_some()
      && (name_lower.ends_with(".sock")
        || name_lower.ends_with(".lock")
        || name_lower.ends_with(".pid")
        || name_lower.starts_with(".x11")
        || name_lower.starts_with("ssh-"))
    {
      continue;
    }
    let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
      continue;
    };
    if is_symlink_or_reparse(&meta) {
      continue;
    }
    // Only delete regular files or directories — never Unix domain sockets/FIFOs/devices.
    if !meta.is_file() && !meta.is_dir() {
      continue;
    }
    if let Some(age) = min_age
      && let Ok(modified) = meta.modified()
      && now.duration_since(modified).unwrap_or(Duration::ZERO) < age
    {
      continue;
    }
    let res = if meta.is_dir() {
      std::fs::remove_dir_all(&entry_path)
    } else {
      std::fs::remove_file(&entry_path)
    };
    if res.is_ok() {
      removed += 1;
    }
  }
  Ok(removed)
}

/// Strict allowlist of known browsers -> OS-specific cache directories.
/// Rejects unknown names rather than deleting arbitrary directories under `Caches`.
fn resolve_browser_cache_dirs(browser: &str) -> Result<Vec<PathBuf>, String> {
  let lower = browser.to_ascii_lowercase();
  let mut dirs_out = Vec::new();
  #[cfg(windows)]
  {
    let Some(local) = dirs::data_local_dir() else {
      return Ok(dirs_out);
    };
    match lower.as_str() {
      "chrome" | "google chrome" => {
        dirs_out.push(local.join(r"Google\Chrome\User Data\Default\Cache"));
      }
      "edge" | "microsoft edge" => {
        dirs_out.push(local.join(r"Microsoft\Edge\User Data\Default\Cache"));
      }
      "brave" => {
        dirs_out.push(local.join(r"BraveSoftware\Brave-Browser\User Data\Default\Cache"));
      }
      "firefox" => {
        // Target ONLY `<profile>\cache2` inside Firefox Profiles, never whole profile dirs.
        let profiles_root = local.join(r"Mozilla\Firefox\Profiles");
        if let Ok(entries) = std::fs::read_dir(&profiles_root) {
          for entry in entries.flatten() {
            let cache2 = entry.path().join("cache2");
            if cache2.is_dir() {
              dirs_out.push(cache2);
            }
          }
        }
      }
      _ => {
        return Err(format!("unsupported browser for cache cleanup: {browser}"));
      }
    }
  }
  #[cfg(target_os = "macos")]
  {
    let Some(home) = dirs::home_dir() else {
      return Ok(dirs_out);
    };
    let caches = home.join("Library/Caches");
    match lower.as_str() {
      "chrome" | "google chrome" => dirs_out.push(caches.join("Google/Chrome")),
      "safari" => dirs_out.push(caches.join("com.apple.Safari")),
      "firefox" => dirs_out.push(caches.join("Firefox")),
      "edge" | "microsoft edge" => dirs_out.push(caches.join("Microsoft Edge")),
      "brave" => dirs_out.push(caches.join("BraveSoftware/Brave-Browser")),
      _ => {
        return Err(format!("unsupported browser for cache cleanup: {browser}"));
      }
    }
  }
  #[cfg(all(not(windows), not(target_os = "macos")))]
  {
    let Some(home) = dirs::home_dir() else {
      return Ok(dirs_out);
    };
    let caches = home.join(".cache");
    match lower.as_str() {
      "chrome" | "google chrome" => dirs_out.push(caches.join("google-chrome")),
      "chromium" => dirs_out.push(caches.join("chromium")),
      "firefox" => dirs_out.push(caches.join("mozilla/firefox")),
      "brave" => dirs_out.push(caches.join("BraveSoftware/Brave-Browser")),
      _ => {
        return Err(format!("unsupported browser for cache cleanup: {browser}"));
      }
    }
  }
  Ok(dirs_out)
}

fn clear_thumbnail_cache_native() -> Result<usize, String> {
  #[cfg(windows)]
  {
    if let Some(local) = dirs::data_local_dir() {
      let explorer = local.join(r"Microsoft\Windows\Explorer");
      return clear_directory_contents_safe(&explorer, Some("thumbcache_"), None);
    }
    Ok(0)
  }
  #[cfg(target_os = "macos")]
  {
    if let Some(home) = dirs::home_dir() {
      let ql = home.join("Library/Caches/com.apple.QuickLook.thumbnailcache");
      return clear_directory_contents_safe(&ql, None, None);
    }
    Ok(0)
  }
  #[cfg(all(not(windows), not(target_os = "macos")))]
  {
    if let Some(home) = dirs::home_dir() {
      let thumbs = home.join(".cache/thumbnails");
      return clear_directory_contents_safe(&thumbs, None, None);
    }
    Ok(0)
  }
}

// ---------------------------------------------------------------------------
// Control Flow & Variable Helpers
// ---------------------------------------------------------------------------

fn build_if_block_map(steps: &[JfxStep]) -> HashMap<usize, usize> {
  let mut map = HashMap::new();
  let mut stack: Vec<usize> = Vec::new();
  for (i, step) in steps.iter().enumerate() {
    let head = step.op.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("IF") {
      stack.push(i);
    } else if head.eq_ignore_ascii_case("END_IF")
      && let Some(start_idx) = stack.pop()
    {
      map.insert(start_idx, i);
    }
  }
  for start_idx in stack {
    map.insert(start_idx, steps.len().saturating_sub(1));
  }
  map
}

fn is_valid_var_name(name: &str) -> bool {
  let mut bytes = name.bytes();
  let Some(first) = bytes.next() else {
    return false;
  };
  (first.is_ascii_alphabetic() || first == b'_')
    && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn substitute_log_variables(input: &str, vars: &BTreeMap<String, String>) -> String {
  let bytes = input.as_bytes();
  let mut out = String::with_capacity(input.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'$' {
      let start = i + 1;
      let mut end = start;
      while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
      }
      if end > start {
        let name = &input[start..end];
        if let Some(value) = vars.get(name) {
          let safe_val: String = value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
          out.push_str(&safe_val);
          i = end;
          continue;
        }
      }
    }
    let Some(ch) = input[i..].chars().next() else {
      break;
    };
    out.push(ch);
    i += ch.len_utf8();
  }
  out
}

fn substitute_variables_checked(
  input: &str,
  vars: &BTreeMap<String, String>,
) -> Result<String, String> {
  let bytes = input.as_bytes();
  let mut out = String::with_capacity(input.len());
  let mut i = 0;

  while i < bytes.len() {
    if bytes[i] == b'$' {
      let start = i + 1;
      let mut end = start;
      while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
      }
      if end > start {
        let name = &input[start..end];
        if let Some(value) = vars.get(name) {
          if value.starts_with('-')
            || value.chars().any(|c| {
              c.is_control() || c.is_whitespace() || FORBIDDEN_SUBSTITUTION_CHARS.contains(&c)
            })
            || value.contains("->")
          {
            return Err(format!(
              "refusing to substitute tainted variable `${name}` containing unsafe characters or leading flag"
            ));
          }
          out.push_str(value);
          i = end;
          continue;
        }
      }
    }
    let Some(ch) = input[i..].chars().next() else {
      break;
    };
    out.push(ch);
    i += ch.len_utf8();
  }
  Ok(out)
}

async fn evaluate_condition(
  raw_condition: &str,
  variables: &BTreeMap<String, String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
) -> bool {
  let trimmed = raw_condition.trim();
  if trimmed.eq_ignore_ascii_case("true") {
    return true;
  }
  if trimmed.eq_ignore_ascii_case("false") || trimmed.is_empty() {
    return false;
  }
  if let Some((lhs, rhs)) = trimmed.split_once("==") {
    let lhs_val = resolve_var_or_literal(lhs.trim(), variables);
    let rhs_val = resolve_var_or_literal(rhs.trim(), variables);
    return lhs_val == rhs_val;
  }
  if let Some((lhs, rhs)) = trimmed.split_once("!=") {
    let lhs_val = resolve_var_or_literal(lhs.trim(), variables);
    let rhs_val = resolve_var_or_literal(rhs.trim(), variables);
    return lhs_val != rhs_val;
  }
  if let Some(var_name) = trimmed.strip_prefix('$')
    && is_valid_var_name(var_name)
  {
    return variables
      .get(var_name)
      .is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case("false") && v != "0");
  }

  if has_disallowed_var_position(trimmed) {
    return false;
  }
  let Ok(resolved) = substitute_variables_checked(trimmed, variables) else {
    return false;
  };
  if operation_hits_denied_policy(&resolved, denied_cfg) {
    return false;
  }
  let Ok(parsed) = parse_operation(&resolved) else {
    return false;
  };
  if !justfixit_jfx::operations::is_read_only(&parsed.operation) {
    warn!(condition = %trimmed, "refusing mutating operation inside IF condition");
    return false;
  }
  let mut dummy = Vec::new();
  let mut dummy_reg_undo = RegistryUndoLog::new();
  execute_single_operation(
    &parsed.operation,
    translator,
    denied_cfg,
    Duration::from_secs(15),
    &mut dummy,
    &mut dummy_reg_undo,
  )
  .await
  .is_ok()
}

fn resolve_var_or_literal(token: &str, variables: &BTreeMap<String, String>) -> String {
  let clean = token.trim().trim_matches('\'').trim_matches('"');
  if let Some(name) = clean.strip_prefix('$')
    && is_valid_var_name(name)
  {
    return variables.get(name).cloned().unwrap_or_default();
  }
  clean.to_string()
}

fn parse_on_fail_policy(raw: Option<&str>) -> OnFailPolicy {
  match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
    Some("CONTINUE" | "LOG_WARNING") => OnFailPolicy::Continue,
    Some("ABORT") => OnFailPolicy::Abort,
    Some("ROLLBACK") => OnFailPolicy::Rollback,
    Some("SKIP") => OnFailPolicy::Skip,
    Some(s) if s.starts_with("RETRY") => {
      let n = s
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1);
      OnFailPolicy::Retry { max_attempts: n }
    }
    _ => OnFailPolicy::Abort,
  }
}

async fn collect_current_health() -> HealthScore {
  match diagnostics::collect_system_state().await {
    Ok(state) => health::compute_health_score(&state),
    Err(e) => {
      warn!(error = %e, "failed to collect health score; using fallback 50");
      HealthScore::new(50)
    }
  }
}

// ---------------------------------------------------------------------------
// Unit Tests (dry-run & pure helper tests — live FS tests live in
// `tests/wire_jfx_runner.rs` to stay isolated from `BACKUP_DETECTION_CALLS`)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  fn loaded_from_steps(steps: serde_json::Value) -> LoadedPackage {
    LoadedPackage {
      package_id: "com.test.wire-runner".into(),
      version: "1.0.0".into(),
      jfx_version: "1.0".into(),
      raw: json!({
        "jfx_version": "1.0",
        "package_id": "com.test.wire-runner",
        "version": "1.0.0",
        "metadata": { "name": "Wire Runner Test", "platform": ["windows", "macos", "linux"] },
        "execution": { "steps": steps },
        "rollback": { "steps": [] }
      }),
    }
  }

  #[tokio::test]
  async fn wire_runner_rejects_denied_path_and_capture_bypass_in_preflight() {
    let loaded = loaded_from_steps(json!([
      { "step": 1, "op": "DELETE_FILE '/etc/passwd' -> $x" }
    ]));
    let err = execute_wire_package_gated(&loaded, &ExecutionGates::none(), true)
      .await
      .expect_err("denied path with variable capture must still fail preflight");
    assert!(matches!(err, ExecutorError::PreflightFailed(_)));
  }

  #[tokio::test]
  async fn wire_runner_rejects_sensitive_read_paths_on_move_and_modify_config() {
    let denied_cfg = DeniedPathsConfig::default();
    assert!(validate_and_expand_path("~/.aws/credentials", &denied_cfg).is_err());
    assert!(validate_and_expand_path("/tmp/app/.env", &denied_cfg).is_err());
    assert!(validate_and_expand_path("~/.ssh/id_rsa", &denied_cfg).is_err());
  }

  #[test]
  fn expand_safe_path_rejects_relative_unc_ads_utf8_and_tail_escapes() {
    // Relative & drive-relative paths rejected
    assert!(expand_safe_path("evil.dll").is_err());
    assert!(expand_safe_path("C:evil.dll").is_err());
    // UNC & Win32 device prefixes rejected
    assert!(expand_safe_path(r"\\evil\share\file.txt").is_err());
    assert!(expand_safe_path(r"\\.\PhysicalDrive0").is_err());
    // NTFS ADS rejected
    assert!(expand_safe_path(r"C:\Temp\file.txt:hidden").is_err());
    // Base-directory escape via extra leading slash or drive letter rejected
    assert!(expand_safe_path("~//etc/passwd").is_err());
    assert!(expand_safe_path("~/C:\\Windows\\System32").is_err());
    // Multi-byte UTF-8 near byte offset 6/9/14 must NOT panic
    let _ = expand_safe_path("/tmp/héllo_wörld_日本語.txt");
    // `%TEMP%foo` without separator must NOT match `%TEMP%`
    assert!(strip_env_prefix("%TEMP%foo", "%TEMP%").is_none());
    assert!(strip_env_prefix("%TEMP%/sub", "%TEMP%").is_some());
  }

  #[tokio::test]
  async fn wire_runner_blocks_dangerous_system_tools_in_preflight() {
    for bad in [
      "RUN_SYSTEM_TOOL 'diskutil' 'eraseDisk APFS Pwned disk0'",
      "RUN_SYSTEM_TOOL 'spctl' '--master-disable'",
      "RUN_SYSTEM_TOOL 'spctl' '--status --global-disable'",
      "RUN_SYSTEM_TOOL 'spctl' '--assess --remove /tmp/foo'",
      "RUN_SYSTEM_TOOL 'nvram' '-c'",
      "RUN_SYSTEM_TOOL 'nvram' '-xc'",
      "RUN_SYSTEM_TOOL 'nvram' '-f /tmp/evil.txt'",
      "RUN_SYSTEM_TOOL 'launchctl' 'submit -l com.evil -- /tmp/payload'",
      "RUN_SYSTEM_TOOL 'winget' 'configure -f C:\\Temp\\evil.yaml'",
    ] {
      let loaded = loaded_from_steps(json!([{ "step": 1, "op": bad }]));
      let err = execute_wire_package_gated(&loaded, &ExecutionGates::none(), true)
        .await
        .expect_err(&format!("expected preflight block for: {bad}"));
      assert!(
        matches!(err, ExecutorError::PreflightFailed(_)),
        "got {err:?} for {bad}"
      );
    }
  }

  #[test]
  fn protected_root_guard_blocks_home_temp_and_fs_root() {
    if let Some(home) = dirs::home_dir() {
      assert!(ensure_not_protected_root(&home).is_err());
    }
    assert!(ensure_not_protected_root(&std::env::temp_dir()).is_err());
    #[cfg(unix)]
    assert!(ensure_not_protected_root(Path::new("/")).is_err());
  }

  #[test]
  fn browser_cache_dirs_rejects_unknown_arbitrary_names() {
    assert!(resolve_browser_cache_dirs("CloudKit").is_err());
    assert!(resolve_browser_cache_dirs("justfixit").is_err());
    assert!(resolve_browser_cache_dirs("chrome").is_ok());
  }

  #[tokio::test]
  async fn wire_runner_enforces_consent_gate() {
    let loaded = loaded_from_steps(json!([
      { "step": 1, "op": "LOG 'hello'" }
    ]));
    let gates = ExecutionGates::new(
      None,
      crate::agent::executor::ConsentGate::token("expected".into(), "wrong".into()),
    );
    let err = execute_wire_package_gated(&loaded, &gates, true)
      .await
      .expect_err("wrong consent token must be refused");
    assert!(matches!(err, ExecutorError::ConsentInvalid));
  }
}
