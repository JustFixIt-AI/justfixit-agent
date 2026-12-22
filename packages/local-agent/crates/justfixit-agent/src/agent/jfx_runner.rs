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

/// Extract concrete filesystem mutation targets from a parsed [`JfxExecutionPlan`]
/// so `RollbackPoint::create` backs up ONLY the active plan/slice targets.
pub fn extract_wire_backup_targets_from_plan(plan: &JfxExecutionPlan) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  for step in plan.pre_flight.iter().chain(plan.steps.iter()) {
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

/// Extract concrete filesystem mutation targets from a Wire JFX package so
/// `RollbackPoint::create` can back them up before step 1 executes.
pub fn extract_wire_backup_targets(loaded: &LoadedPackage) -> Vec<String> {
  let Ok(plan) = JfxExecutionPlan::from_raw(&loaded.raw) else {
    return vec![];
  };
  extract_wire_backup_targets_from_plan(&plan)
}

/// Optional undo store & caller-identity context passed by the Phase 1B
/// privileged helper so undo records land in the helper's own store and bind
/// to the OS-verified caller.
#[derive(Debug, Clone, Default)]
pub(crate) struct UndoContext {
  pub base_dir: Option<std::path::PathBuf>,
  pub caller_id: Option<String>,
}

/// Evaluate post-execution `plan.verify_criteria` against live OS state.
pub(crate) async fn evaluate_plan_verify_criteria(criteria: &[String]) -> Result<(), String> {
  let translator = platform::detect_platform();
  let denied_cfg = DeniedPathsConfig::default();
  let empty_vars = BTreeMap::new();
  for criterion in criteria {
    evaluate_verify_criterion(criterion, &empty_vars, translator.as_ref(), &denied_cfg).await?;
  }
  Ok(())
}

/// Execute a verified Wire JFX 1.0 [`LoadedPackage`] through the single gated
/// entry point (kill switch + constant-time consent + validation + optional
/// single-elevation delegation + backup/snapshot + pure-Rust native handlers +
/// whitelisted OS utilities + auto-rollback).
pub async fn execute_wire_package_gated(
  loaded: &LoadedPackage,
  gates: &ExecutionGates,
  dry_run: bool,
) -> Result<ExecutionOutcome, ExecutorError> {
  execute_wire_package_inner(loaded, gates, dry_run, true).await
}

/// Internal implementation supporting `allow_elevation_delegation = false` for
/// the one-shot elevated child (`--execute-signed-package`) and Phase 1B
/// privileged helper so they can never recursively re-elevate.
pub(crate) async fn execute_wire_package_inner(
  loaded: &LoadedPackage,
  gates: &ExecutionGates,
  dry_run: bool,
  allow_elevation_delegation: bool,
) -> Result<ExecutionOutcome, ExecutorError> {
  // 0. Safety gates — local + remote catalog kill switch + consent, BEFORE anything else.
  gates.check_package_for_mode(&loaded.package_id, &loaded.version, dry_run)?;

  // 1. Extract execution plan from Wire JSON.
  let plan = JfxExecutionPlan::from_raw(&loaded.raw).map_err(|e| {
    warn!(package_id = %loaded.package_id, error = %e, "failed to extract Wire JFX execution plan");
    ExecutorError::PreflightFailed(1)
  })?;

  execute_wire_package_plan_inner(loaded, &plan, gates, dry_run, allow_elevation_delegation).await
}

/// Execute an explicit, already-parsed [`JfxExecutionPlan`] (either the full
/// signed package or a validated pure-system step slice for Phase 1B
/// split-transaction mixed-package execution).
pub(crate) async fn execute_wire_package_plan_inner(
  loaded: &LoadedPackage,
  plan: &JfxExecutionPlan,
  gates: &ExecutionGates,
  dry_run: bool,
  allow_elevation_delegation: bool,
) -> Result<ExecutionOutcome, ExecutorError> {
  execute_wire_package_plan_with_undo_context(
    loaded,
    plan,
    gates,
    dry_run,
    allow_elevation_delegation,
    UndoContext::default(),
  )
  .await
}

pub(crate) async fn execute_wire_package_plan_with_undo_context(
  loaded: &LoadedPackage,
  plan: &JfxExecutionPlan,
  gates: &ExecutionGates,
  dry_run: bool,
  allow_elevation_delegation: bool,
  undo_ctx: UndoContext,
) -> Result<ExecutionOutcome, ExecutorError> {
  let started_at = Utc::now();
  let pkg_uuid = wire_package_uuid(loaded);

  // 0. Safety gates — local + remote catalog kill switch + consent, BEFORE anything else.
  gates.check_package_for_mode(&loaded.package_id, &loaded.version, dry_run)?;

  let steps_total = plan.steps.len() as u32;
  if plan.steps.is_empty() {
    warn!(package_id = %loaded.package_id, "Wire JFX package has zero execution steps");
    return Err(ExecutorError::PreflightFailed(1));
  }

  // 2. Static validation of all pre_flight, execution, and rollback steps (including
  //    capture steps and IF lines) before touching the system.
  let combined_exec_steps: Vec<JfxStep> = plan
    .pre_flight
    .iter()
    .chain(plan.steps.iter())
    .cloned()
    .collect();
  let allowed_transient_stops =
    allowed_transient_stop_services_for_plan(&combined_exec_steps, &plan.rollback_steps);
  if !plan.pre_flight.is_empty() {
    validate_plan_steps_with_transient(&plan.pre_flight, &allowed_transient_stops)?;
  }
  validate_plan_steps_with_transient(&plan.steps, &allowed_transient_stops)?;
  if !plan.rollback_steps.is_empty() {
    let empty = std::collections::HashSet::new();
    validate_plan_steps_with_transient(&plan.rollback_steps, &empty)?;
  }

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

  // 3b. Phase 1B / 1A: If running unelevated on a pure-system signed package,
  //     try the installed Privileged Helper (0 prompts) first, then fall back
  //     to ONE elevated child process (1 UAC / 1 macOS prompt total + real
  //     WMI VSS / APFS snapshot).
  if allow_elevation_delegation {
    if let Some(delegated_result) =
      crate::agent::elevated_runner::try_delegate_elevated_execution(loaded, plan, gates).await
    {
      return delegated_result;
    }
    // 3c. Phase 1B mixed user-profile + system split-transaction batching:
    //     run user-profile steps in the user session and batch contiguous
    //     pure-system admin steps into the Privileged Helper (0 prompts) or
    //     a single elevated child call (1 prompt).
    if let Some(split_result) =
      crate::agent::elevated_runner::try_execute_split_transactions(loaded, plan, gates).await
    {
      return split_result;
    }
  }

  // 4. Execute-only backup detection (skipped in malware-safe mode so we never
  //    probe Time Machine/backup state when backups are intentionally skipped),
  //    pre-health, and rollback point.
  if gates.backup_scope() != snapshot::BackupScope::SkipMalwareSafe {
    let backup_status = detect_backup_status_safe();
    info!(
      package_id = %loaded.package_id,
      has_backup = backup_status.has_any_backup,
      "backup detection complete (Wire JFX)"
    );
  }

  let health_before = collect_current_health().await;
  let targets = extract_wire_backup_targets_from_plan(plan);
  let snapshot_handle = snapshot::RollbackPoint::create_for_scope_in_home(
    &format!("pre-fix-{}-{}", loaded.package_id, loaded.version),
    targets,
    gates.backup_scope(),
    gates
      .backup_home_override()
      .map(std::path::Path::to_path_buf),
  )
  .await
  .map_err(ExecutorError::SnapshotFailed)?;
  info!(
    package_id = %loaded.package_id,
    rollback_point = %snapshot_handle.describe(),
    "rollback point created (Wire JFX)"
  );

  // 5. Execute pre_flight checks and main steps with IF/END_IF, variable capture, and ON_FAIL policies.
  let translator = platform::detect_platform();
  let denied_cfg = DeniedPathsConfig::default();
  let mut variables: BTreeMap<String, String> = BTreeMap::new();
  let mut changed_paths: Vec<String> = Vec::new();
  let mut registry_undo = RegistryUndoLog::new();
  let mut steps_completed: u32 = 0;
  let mut last_error: Option<String> = None;
  let mut rolled_back = if !plan.pre_flight.is_empty()
    && let Err(err) = execute_pre_flight_steps(
      loaded,
      &plan.pre_flight,
      &allowed_transient_stops,
      translator.as_ref(),
      &denied_cfg,
      &mut variables,
      &mut changed_paths,
      &mut registry_undo,
    )
    .await
  {
    last_error = Some(err);
    attempt_rollback(
      &snapshot_handle,
      &changed_paths,
      &mut registry_undo,
      &plan.rollback_steps,
      &variables,
      translator.as_ref(),
      &denied_cfg,
    )
    .await
  } else {
    false
  };

  let if_block_map = build_if_block_map(&plan.steps);
  let mut idx = 0;
  while last_error.is_none() && idx < plan.steps.len() {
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

    // Handle `VERIFY` directly so inner quotes inside criteria and whitespace
    // in captured `$var` values never trip `parse_operation` or `substitute_variables_checked`.
    if raw_head.eq_ignore_ascii_case("VERIFY") {
      let body = step.op.trim().strip_prefix(raw_head).unwrap_or("").trim();
      let (criteria_expr, inline_on_fail) = split_trailing_on_fail(body);
      let on_fail = inline_on_fail.unwrap_or_else(|| parse_on_fail_policy(step.on_fail.as_deref()));
      let max_attempts = match on_fail {
        OnFailPolicy::Retry { max_attempts } => max_attempts.max(1) + 1,
        _ => 1,
      };
      let mut verify_ok = false;
      let mut verify_err = String::new();
      for attempt in 1..=max_attempts {
        match evaluate_verify_criterion(criteria_expr, &variables, translator.as_ref(), &denied_cfg)
          .await
        {
          Ok(_) => {
            verify_ok = true;
            break;
          }
          Err(err) => {
            warn!(
              package_id = %loaded.package_id,
              step = step_num,
              attempt,
              max_attempts,
              error = %err,
              "Wire JFX VERIFY step attempt failed"
            );
            verify_err = err;
            if attempt < max_attempts {
              tokio::time::sleep(Duration::from_secs(1)).await;
            }
          }
        }
      }
      if verify_ok {
        steps_completed += 1;
        idx += 1;
        continue;
      }
      match on_fail {
        OnFailPolicy::Continue => {
          warn!(
            package_id = %loaded.package_id,
            step = step_num,
            error = %verify_err,
            "Wire JFX VERIFY failed with ON_FAIL CONTINUE — proceeding"
          );
          steps_completed += 1;
          idx += 1;
        }
        OnFailPolicy::Skip => {
          warn!(
            package_id = %loaded.package_id,
            step = step_num,
            error = %verify_err,
            "Wire JFX VERIFY failed with ON_FAIL SKIP — skipping"
          );
          idx += 1;
        }
        OnFailPolicy::Abort => {
          last_error = Some(format!("step {step_num} (VERIFY): {verify_err}"));
          break;
        }
        OnFailPolicy::Rollback | OnFailPolicy::Retry { .. } => {
          last_error = Some(format!("step {step_num} (VERIFY): {verify_err}"));
          rolled_back = attempt_rollback(
            &snapshot_handle,
            &changed_paths,
            &mut registry_undo,
            &plan.rollback_steps,
            &variables,
            translator.as_ref(),
            &denied_cfg,
          )
          .await;
          break;
        }
      }
      continue;
    }

    // Never allow `$var` in the operation verb or RUN_SYSTEM_TOOL tool-name position.
    if has_disallowed_var_position(&step.op) {
      let msg = format!(
        "step {step_num} refused: variable interpolation is forbidden in operation verb or tool name"
      );
      error!(%msg);
      last_error = Some(msg);
      rolled_back = attempt_rollback(
        &snapshot_handle,
        &changed_paths,
        &mut registry_undo,
        &plan.rollback_steps,
        &variables,
        translator.as_ref(),
        &denied_cfg,
      )
      .await;
      break;
    }

    // Split trailing `-> $var` capture BEFORE variable substitution so reusing
    // an already-bound variable name as a capture target is never substituted!
    let (core_op, trailing_capture) = split_trailing_capture(&step.op);
    let (resolved_core_op, parsed) =
      match resolve_operation_for_execution(core_op, &variables, false) {
        Ok(pair) => pair,
        Err(reason) => {
          error!(step = step_num, %reason, "step resolve/parse failed");
          last_error = Some(format!("step {step_num}: {reason}"));
          rolled_back = attempt_rollback(
            &snapshot_handle,
            &changed_paths,
            &mut registry_undo,
            &plan.rollback_steps,
            &variables,
            translator.as_ref(),
            &denied_cfg,
          )
          .await;
          break;
        }
      };

    // Re-check denied paths & sensitive read paths AFTER variable substitution.
    if operation_hits_denied_policy(&resolved_core_op, &denied_cfg) {
      let msg =
        format!("step {step_num} refused: resolved operation references denied/sensitive path");
      error!(%msg);
      last_error = Some(msg);
      rolled_back = attempt_rollback(
        &snapshot_handle,
        &changed_paths,
        &mut registry_undo,
        &plan.rollback_steps,
        &variables,
        translator.as_ref(),
        &denied_cfg,
      )
      .await;
      break;
    }
    let capture_var_name = trailing_capture
      .map(str::to_string)
      .or_else(|| parsed.variable_capture.clone());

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
      let step_result = if let JfxOperation::Verify { ref criteria } = parsed.operation {
        evaluate_verify_criterion(criteria, &variables, translator.as_ref(), &denied_cfg).await
      } else {
        execute_single_operation(
          &parsed.operation,
          translator.as_ref(),
          &denied_cfg,
          &allowed_transient_stops,
          timeout,
          &mut changed_paths,
          &mut registry_undo,
        )
        .await
      };
      match step_result {
        Ok(stdout) => {
          if let Some(ref var_name) = capture_var_name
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
        rolled_back = attempt_rollback(
          &snapshot_handle,
          &changed_paths,
          &mut registry_undo,
          &plan.rollback_steps,
          &variables,
          translator.as_ref(),
          &denied_cfg,
        )
        .await;
        break;
      }
    }
  }

  // 6. Post-execution verification of `plan.verify_criteria`: if any structured
  //    assertion fails after all steps ran, roll back and report failure.
  if last_error.is_none() && !plan.verify_criteria.is_empty() {
    for criterion in &plan.verify_criteria {
      if let Err(err) =
        evaluate_verify_criterion(criterion, &variables, translator.as_ref(), &denied_cfg).await
      {
        warn!(package_id = %loaded.package_id, %criterion, %err, "post-fix verification failed");
        last_error = Some(err);
        rolled_back = attempt_rollback(
          &snapshot_handle,
          &changed_paths,
          &mut registry_undo,
          &plan.rollback_steps,
          &variables,
          translator.as_ref(),
          &denied_cfg,
        )
        .await;
        break;
      }
    }
  }

  let health_after = collect_current_health().await;

  let undo_handle = if !rolled_back && last_error.is_none() {
    let persisted_reg = registry_undo.to_persisted();
    let rollback_ops: Vec<String> = plan
      .rollback_steps
      .iter()
      .map(|s| materialize_rollback_step_op(&s.op, &variables))
      .collect();
    snapshot_handle
      .finish_success_with_metadata(
        persisted_reg,
        rollback_ops,
        changed_paths.clone(),
        undo_ctx.base_dir.or_else(|| {
          gates
            .undo_base_dir_override()
            .map(std::path::Path::to_path_buf)
        }),
        undo_ctx.caller_id,
      )
      .await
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
  rollback_steps: &[JfxStep],
  variables: &BTreeMap<String, String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
) -> bool {
  if snapshot_handle.is_malware_safe_skipped() {
    // Malware-safe mode: intentionally skip ALL rollback actions
    // (file restore, Windows registry undo, and package rollback_steps) so
    // partially removed malware files or persistence keys are never re-created,
    // and report `false` so callers never falsely claim `RolledBack`.
    let _ = std::mem::take(registry_undo);
    info!(
      "skipping rollback in malware-safe mode (no snapshot, registry undo, or rollback steps replayed)"
    );
    return false;
  }
  let mut owned_reg = std::mem::take(registry_undo);
  let reg_ok = if owned_reg.is_empty() {
    true
  } else {
    match tokio::task::spawn_blocking(move || owned_reg.rollback_all()).await {
      Ok(Ok(())) => true,
      Ok(Err(re)) => {
        error!(error = %re, "native Windows registry rollback failed");
        false
      }
      Err(je) => {
        error!(error = %je, "native Windows registry rollback task failed");
        false
      }
    }
  };
  let steps_ok = match execute_rollback_steps_internal(
    rollback_steps,
    variables,
    translator,
    denied_cfg,
  )
  .await
  {
    Ok(()) => true,
    Err(se) => {
      error!(error = %se, "package rollback_steps execution failed");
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
  reg_ok && steps_ok && fs_ok
}

/// Materialize captured runtime `$var` values into a rollback step before persisting
/// into `UndoRecord` so manual Undo does not see unresolved variable placeholders.
fn materialize_rollback_step_op(op: &str, variables: &BTreeMap<String, String>) -> String {
  let head = op.split_whitespace().next().unwrap_or("");
  if head.eq_ignore_ascii_case("LOG") {
    let body = op.trim().strip_prefix(head).unwrap_or("").trim();
    return format!("LOG {}", substitute_log_variables(body, variables));
  }
  if head.eq_ignore_ascii_case("IF") {
    let cond = op.trim().strip_prefix(head).unwrap_or("").trim();
    if let Some(var_name) = cond.strip_prefix('$')
      && is_valid_var_name(var_name)
    {
      let is_set = variables.get(var_name).is_some_and(|v| !v.is_empty());
      return if is_set {
        "IF true".to_string()
      } else {
        "IF false".to_string()
      };
    }
    return op.to_string();
  }
  if head.eq_ignore_ascii_case("END_IF") {
    return op.to_string();
  }
  if head.eq_ignore_ascii_case("SET_REGISTRY")
    && let Ok(parsed) = parse_operation(op.trim())
    && let JfxOperation::SetRegistry { path, key, value } = parsed.operation
  {
    let r_path = substitute_segment_checked(&path, variables).unwrap_or(path);
    let r_key = substitute_segment_checked(&key, variables).unwrap_or(key);
    let r_value = if let Some(var_name) = value.strip_prefix('$')
      && is_valid_var_name(var_name)
      && let Some(captured) = variables.get(var_name)
    {
      if justfixit_jfx::platform::validate_windows_registry_token(captured, true, "value").is_ok()
        && !captured.contains('\'')
      {
        captured.clone()
      } else {
        return op.to_string();
      }
    } else {
      substitute_segment_checked(&value, variables).unwrap_or(value)
    };
    return format!("SET_REGISTRY '{r_path}' '{r_key}' '{r_value}'");
  }
  substitute_variables_checked(op, variables).unwrap_or_else(|_| op.to_string())
}

/// Returns `true` if `s` still contains an unresolved `$var` reference.
fn has_unresolved_var_ref(s: &str) -> bool {
  let bytes = s.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'$'
      && let Some(&next) = bytes.get(i + 1)
      && (next.is_ascii_alphabetic() || next == b'_')
    {
      return true;
    }
    i += 1;
  }
  false
}

/// Execute persisted JFX rollback step ops during manual `rollback_fix` IPC.
/// Re-validates every step against static policy before executing.
pub(crate) async fn execute_rollback_step_ops(ops: &[String]) -> Result<(), String> {
  if ops.is_empty() {
    return Ok(());
  }
  let steps: Vec<JfxStep> = ops
    .iter()
    .enumerate()
    .map(|(idx, op)| JfxStep {
      step: idx + 1,
      op: op.clone(),
      on_fail: Some("CONTINUE".to_string()),
      timeout_seconds: Some(DEFAULT_STEP_TIMEOUT_SECS),
      verify: None,
    })
    .collect();
  validate_plan_steps(&steps).map_err(|e| format!("rollback step failed policy check: {e}"))?;
  let translator = platform::detect_platform();
  let denied_cfg = DeniedPathsConfig::default();
  let vars = BTreeMap::new();
  execute_rollback_steps_internal(&steps, &vars, translator.as_ref(), &denied_cfg).await
}

async fn execute_rollback_steps_internal(
  rollback_steps: &[JfxStep],
  variables: &BTreeMap<String, String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
) -> Result<(), String> {
  if rollback_steps.is_empty() {
    return Ok(());
  }
  let if_block_map = build_if_block_map(rollback_steps);
  let mut errors = Vec::new();
  let mut dummy_paths = Vec::new();
  let mut dummy_reg = RegistryUndoLog::new();
  let mut idx = 0;
  while idx < rollback_steps.len() {
    let step = &rollback_steps[idx];
    let step_num = idx + 1;
    let head = step.op.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("END_IF") {
      idx += 1;
      continue;
    }
    if head.eq_ignore_ascii_case("IF") {
      let raw_cond = step.op.trim().strip_prefix(head).unwrap_or("").trim();
      let cond_met = evaluate_condition(raw_cond, variables, translator, denied_cfg).await;
      if !cond_met {
        if let Some(&end_idx) = if_block_map.get(&idx) {
          idx = end_idx + 1;
        } else {
          idx += 1;
        }
      } else {
        idx += 1;
      }
      continue;
    }
    if head.eq_ignore_ascii_case("LOG") {
      let body = step.op.trim().strip_prefix(head).unwrap_or("").trim();
      let msg = substitute_log_variables(body, variables);
      info!(rollback_step = step_num, op = %msg, "JFX rollback LOG");
      idx += 1;
      continue;
    }
    if has_disallowed_var_position(&step.op) {
      errors.push(format!(
        "rollback step {step_num}: disallowed variable position"
      ));
      idx += 1;
      continue;
    }
    let (core_op, _) = split_trailing_capture(&step.op);
    let (resolved, parsed) = match resolve_operation_for_execution(core_op, variables, true) {
      Ok(pair) => pair,
      Err(e) => {
        errors.push(format!("rollback step {step_num}: {e}"));
        idx += 1;
        continue;
      }
    };
    if operation_hits_denied_policy(&resolved, denied_cfg) {
      errors.push(format!("rollback step {step_num}: references denied path"));
      idx += 1;
      continue;
    }
    let empty_transient_stops = std::collections::HashSet::new();
    let timeout = Duration::from_secs(step.timeout_seconds.unwrap_or(DEFAULT_STEP_TIMEOUT_SECS));
    if let Err(e) = execute_single_operation(
      &parsed.operation,
      translator,
      denied_cfg,
      &empty_transient_stops,
      timeout,
      &mut dummy_paths,
      &mut dummy_reg,
    )
    .await
    {
      warn!(rollback_step = step_num, op = %step.op, error = %e, "rollback step failed");
      errors.push(format!(
        "rollback step {step_num} ({}): {e}",
        parsed.operation
      ));
    }
    idx += 1;
  }
  if errors.is_empty() {
    Ok(())
  } else {
    Err(errors.join("; "))
  }
}

// ---------------------------------------------------------------------------
// Static step validation
// ---------------------------------------------------------------------------

pub(crate) fn split_trailing_capture(raw: &str) -> (&str, Option<&str>) {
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

/// Check whether an `IF`/`VERIFY` condition places `$var` in a forbidden
/// verb/tool position. Unlike regular steps, a condition may legitimately start
/// with a standalone `$var` (e.g. `VERIFY $status == 'ok'` or `IF $flag`).
fn condition_has_disallowed_var_position(cond: &str) -> bool {
  let trimmed = cond.trim();
  let mut parts = trimmed.split_whitespace();
  let Some(first) = parts.next() else {
    return false;
  };
  if let Some(var_name) = first.strip_prefix('$')
    && is_valid_var_name(var_name)
  {
    return false;
  }
  has_disallowed_var_position(trimmed)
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
  let trimmed = core.trim();
  let first_word = trimmed.split_whitespace().next().unwrap_or("");
  // Unwrap leading `VERIFY` (and strip inline `ON_FAIL`) so `VERIFY CHECK_FILE ...`
  // or `VERIFY CHECK_DISK ...` is evaluated with the inner op's stat-only rules.
  if first_word.eq_ignore_ascii_case("VERIFY") {
    let body = trimmed.strip_prefix(first_word).unwrap_or("").trim();
    let (inner, _) = split_trailing_on_fail(body);
    return operation_hits_denied_policy(inner, denied_cfg);
  }
  let tokens = split_preserving_backslashes(trimmed);
  let is_stat_only_disk = tokens
    .first()
    .is_some_and(|v| v.eq_ignore_ascii_case("CHECK_DISK"));
  let is_stat_only_file = tokens
    .first()
    .is_some_and(|v| v.eq_ignore_ascii_case("CHECK_FILE"));
  let is_system_tool = tokens
    .first()
    .is_some_and(|v| v.eq_ignore_ascii_case("RUN_SYSTEM_TOOL"));

  let policy = command_whitelist::policy();

  // For `RUN_SYSTEM_TOOL <tool> <args...>`, the tool identifier is validated by
  // `validate_system_tool` / `is_command_safe` and must NEVER be resolved as a
  // CWD-relative filesystem path (on Windows SCM services, `CWD` is
  // `C:\Windows\System32`, which contains a `Dism\` subdirectory and causes
  // bare drive tokens like `C:` to canonicalize to `C:\Windows\System32`).
  // Instead, validate every parsed non-tool argument candidate against both
  // `denied_cfg` and `policy`, honoring `is_allowed_volume_root_arg`.
  if is_system_tool {
    let (tool_name, parsed_args) = match parse_operation(trimmed) {
      Ok(parsed) => match parsed.operation {
        JfxOperation::RunSystemTool { tool, args } => (tool, args),
        _ => return true,
      },
      // Fail closed on malformed quoting or unparseable `RUN_SYSTEM_TOOL` steps
      // rather than splitting quoted paths with spaces open.
      Err(_) => return true,
    };
    let base_lower = tool_name
      .rsplit(['/', '\\'])
      .next()
      .unwrap_or(&tool_name)
      .to_ascii_lowercase();
    let base = base_lower.strip_suffix(".exe").unwrap_or(&base_lower);
    let arg_refs: Vec<&str> = parsed_args.iter().map(String::as_str).collect();
    for arg in &parsed_args {
      for candidate in command_whitelist::extract_arg_path_candidates(arg) {
        if command_whitelist::is_allowed_volume_root_arg(base, &arg_refs, candidate) {
          continue;
        }
        if denied_cfg.is_denied_path(candidate)
          || denied_cfg.is_denied_read(candidate)
          || policy.is_denied_path(candidate)
          || policy.is_sensitive_read_path(candidate)
        {
          return true;
        }
      }
    }
    return false;
  }

  if is_stat_only_disk || is_stat_only_file {
    if denied_cfg.operation_references_sensitive_stat(trimmed) {
      return true;
    }
  } else if denied_cfg.operation_references_denied_path(trimmed)
    || denied_cfg.operation_references_denied_read(trimmed)
  {
    return true;
  }

  // Inspect every non-verb token against the agent's canonical security policy
  // (covers `~/.ssh`, `/Users/*/.ssh`, `~/Library/Keychains`, `.env`, etc.).
  // For stat-only `CHECK_DISK`, permit bare volume mount roots (`/` / `C:` / `C:\`).
  // For stat-only `CHECK_FILE`, block sensitive credential paths while allowing
  // benign read-only existence checks on system directories (e.g. `/Library/...`).
  for tok in tokens.iter().skip(1) {
    let cleaned = tok.trim().trim_matches('\'').trim_matches('"');
    if cleaned.is_empty() {
      continue;
    }
    if is_stat_only_disk && native_ops::is_bare_volume_root(cleaned) {
      continue;
    }
    if is_stat_only_file {
      if policy.is_sensitive_stat_path(cleaned) {
        return true;
      }
      continue;
    }
    if policy.is_denied_path(cleaned) || policy.is_sensitive_read_path(cleaned) {
      return true;
    }
  }
  false
}

/// Statically validate an `IF` or `VERIFY` condition expression fail-closed.
///
/// Rejects disallowed variable positions, denied filesystem paths, mutating
/// operations on either side of `==`/`!=`, and sensitive/invalid Windows
/// registry reads (`CheckRegistry` / `ReadRegistry`, e.g. `HKLM\SAM\...`).
fn condition_expr_is_safe(cleaned: &str, denied_cfg: &DeniedPathsConfig) -> bool {
  if condition_has_disallowed_var_position(cleaned) {
    return false;
  }

  let sides: Vec<&str> = if let Some((l, r)) = cleaned
    .split_once("==")
    .or_else(|| cleaned.split_once("!="))
  {
    vec![l.trim(), r.trim()]
  } else {
    vec![cleaned]
  };
  let is_var_predicate = sides
    .first()
    .is_some_and(|lhs| justfixit_jfx::predicate::is_valid_var_ref(lhs));
  if !is_var_predicate && operation_hits_denied_policy(cleaned, denied_cfg) {
    return false;
  }

  for side in sides {
    let side_head = side.split_whitespace().next().unwrap_or("");
    if !justfixit_jfx::operations::is_known_operation(side_head) || side.contains('$') {
      continue;
    }
    let normalized = normalize_check_disk_criterion(side);
    let Ok(parsed_op) = parse_operation(&normalized) else {
      return false;
    };
    if !justfixit_jfx::operations::is_read_only(&parsed_op.operation)
      && !is_readonly_verify_system_tool(&parsed_op.operation)
    {
      return false;
    }
    if let JfxOperation::CheckRegistry { ref path } | JfxOperation::ReadRegistry { ref path } =
      parsed_op.operation
      && native_ops::validate_registry_operation_policy(path, false, false).is_err()
    {
      return false;
    }
  }
  true
}

pub fn allowed_transient_stop_services_for_plan(
  exec_steps: &[JfxStep],
  rollback_steps: &[JfxStep],
) -> std::collections::HashSet<String> {
  let mut allowed = std::collections::HashSet::new();
  if rollback_steps.is_empty() {
    return allowed;
  }
  let Ok(pol) = justfixit_jfx::policy::policy() else {
    return allowed;
  };
  for target_norm in &pol.services.transient_stop_exempt_services {
    let matches_target = |raw: &str| {
      native_ops::is_transient_stop_exempt_service(raw)
        && justfixit_jfx::policy::normalize_service_name(raw) == *target_norm
    };

    let mut rb_depth = 0usize;
    let mut rb_restores = false;
    let mut rb_forbidden = false;
    for step in rollback_steps {
      let (core, _) = split_trailing_capture(&step.op);
      let Ok(parsed) = parse_operation(core) else {
        continue;
      };
      match &parsed.operation {
        JfxOperation::If { .. } => rb_depth += 1,
        JfxOperation::EndIf => rb_depth = rb_depth.saturating_sub(1),
        JfxOperation::StopService { name }
        | JfxOperation::DisableService { name }
        | JfxOperation::RestartService { name }
          if matches_target(name) =>
        {
          rb_forbidden = true;
          break;
        }
        JfxOperation::StartService { name } if rb_depth == 0 && matches_target(name) => {
          rb_restores = true;
        }
        _ => {}
      }
    }
    if rb_forbidden || !rb_restores {
      continue;
    }

    let mut exec_depth = 0usize;
    let mut has_stop = false;
    let mut unrestored = false;
    for step in exec_steps {
      let (core, _) = split_trailing_capture(&step.op);
      let Ok(parsed) = parse_operation(core) else {
        continue;
      };
      match &parsed.operation {
        JfxOperation::If { .. } => exec_depth += 1,
        JfxOperation::EndIf => exec_depth = exec_depth.saturating_sub(1),
        JfxOperation::StopService { name } if matches_target(name) => {
          has_stop = true;
          unrestored = true;
        }
        JfxOperation::StartService { name } if exec_depth == 0 && matches_target(name) => {
          unrestored = false;
        }
        _ => {}
      }
    }
    if has_stop && !unrestored {
      allowed.insert(target_norm.clone());
    }
  }
  allowed
}

pub fn validate_plan_steps(steps: &[JfxStep]) -> Result<(), ExecutorError> {
  let empty = std::collections::HashSet::new();
  validate_plan_steps_with_transient(steps, &empty)
}

#[allow(clippy::implicit_hasher)]
pub fn validate_plan_steps_with_transient(
  steps: &[JfxStep],
  allowed_transient_stops: &std::collections::HashSet<String>,
) -> Result<(), ExecutorError> {
  let denied_cfg = DeniedPathsConfig::default();
  let mut errors = 0usize;
  for (i, step) in steps.iter().enumerate() {
    let head = step.op.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("END_IF") {
      continue;
    }
    if head.eq_ignore_ascii_case("IF") {
      let cond = step.op.trim().strip_prefix(head).unwrap_or("").trim();
      let cleaned = strip_balanced_outer_quotes(cond).trim();
      if !condition_expr_is_safe(cleaned, &denied_cfg) {
        warn!(step = i + 1, cond = %cleaned, "Wire JFX static check rejected unsafe condition in IF");
        errors += 1;
      }
      continue;
    }
    if head.eq_ignore_ascii_case("VERIFY") {
      let body = step.op.trim().strip_prefix(head).unwrap_or("").trim();
      let (inner, _) = split_trailing_on_fail(body);
      let cleaned = strip_balanced_outer_quotes(inner).trim();
      if !condition_expr_is_safe(cleaned, &denied_cfg) {
        warn!(step = i + 1, criteria = %cleaned, "Wire JFX static check rejected unsafe criteria in VERIFY");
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
    // Steps containing unresolved `$var` input references still have their verb
    // and (for RUN_SYSTEM_TOOL) tool name statically validated; full argument
    // parsing & policy re-validation runs again immediately after substitution.
    if has_unresolved_var_ref(core_op) {
      if !justfixit_jfx::operations::is_known_operation(head) {
        warn!(step = i + 1, op = %step.op, "Wire JFX static check rejected unknown operation verb with variable");
        errors += 1;
      } else if head.eq_ignore_ascii_case("RUN_SYSTEM_TOOL") {
        let tokens = split_preserving_backslashes(core_op);
        let tool = tokens.get(1).map(String::as_str).unwrap_or("");
        if platform::validate_system_tool(tool).is_err() {
          warn!(step = i + 1, tool = %tool, "Wire JFX static check rejected RUN_SYSTEM_TOOL with variable args");
          errors += 1;
        }
      }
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
          if let Err(reason) = command_whitelist::is_command_safe(tool, args) {
            warn!(step = i + 1, tool = %tool, %reason, "Wire JFX static check blocked by Layer 2 command whitelist");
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
        JfxOperation::CheckProcess { ref name } | JfxOperation::WaitForProcess { ref name, .. }
          if native_ops::validate_process_name(name).is_err() =>
        {
          warn!(step = i + 1, process = %name, "Wire JFX static check rejected invalid process operand");
          errors += 1;
        }
        JfxOperation::StartService { ref name } | JfxOperation::EnableService { ref name }
          if justfixit_jfx::policy::validate_service_operand(name).is_err()
            || justfixit_jfx::policy::is_forbidden_systemd_target(name) =>
        {
          warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid or forbidden service target");
          errors += 1;
        }
        JfxOperation::CheckService { ref name }
          if justfixit_jfx::policy::validate_service_operand(name).is_err() =>
        {
          warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid CHECK_SERVICE operand");
          errors += 1;
        }
        JfxOperation::RestartService { ref name }
          if justfixit_jfx::policy::validate_service_operand(name).is_err()
            || justfixit_jfx::policy::is_forbidden_systemd_target(name)
            || native_ops::is_protected_service(name) =>
        {
          warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid or protected RESTART_SERVICE");
          errors += 1;
        }
        JfxOperation::StopService { ref name } => {
          let norm = justfixit_jfx::policy::normalize_service_name(name);
          let paired_allowed = native_ops::is_transient_stop_exempt_service(name)
            && allowed_transient_stops.contains(&norm);
          if justfixit_jfx::policy::validate_service_operand(name).is_err()
            || justfixit_jfx::policy::is_forbidden_systemd_target(name)
            || (native_ops::is_protected_service(name) && !paired_allowed)
          {
            warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid or protected STOP_SERVICE");
            errors += 1;
          }
        }
        JfxOperation::DisableService { ref name }
          if justfixit_jfx::policy::validate_service_operand(name).is_err()
            || justfixit_jfx::policy::is_forbidden_systemd_target(name)
            || native_ops::is_protected_disable_service(name) =>
        {
          warn!(step = i + 1, service = %name, "Wire JFX static check rejected invalid or protected DISABLE_SERVICE");
          errors += 1;
        }
        JfxOperation::InstallPackage {
          ref name,
          ref version,
        }
        | JfxOperation::UpdatePackage {
          ref name,
          ref version,
        } => {
          if justfixit_jfx::policy::validate_package_operand(name).is_err()
            || version
              .as_deref()
              .is_some_and(|v| justfixit_jfx::policy::validate_package_version_operand(v).is_err())
          {
            warn!(step = i + 1, package = %name, "Wire JFX static check rejected invalid package operand");
            errors += 1;
          }
        }
        JfxOperation::UninstallPackage { ref name } | JfxOperation::RepairPackage { ref name }
          if justfixit_jfx::policy::validate_package_operand(name).is_err() =>
        {
          warn!(step = i + 1, package = %name, "Wire JFX static check rejected invalid package operand");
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
  allowed_transient_stops: &std::collections::HashSet<String>,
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
      let resolved = validate_and_expand_stat_path(path, denied_cfg)?;
      ensure_no_symlink_ancestors(&resolved)?;
      match std::fs::symlink_metadata(&resolved) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(format!(
          "refusing to stat symlink/reparse point: {}",
          resolved.display()
        )),
        Ok(_) => Ok("true".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
          Err(format!("file does not exist: {}", resolved.display()))
        }
        Err(e) => Err(format!("cannot stat '{}': {e}", resolved.display())),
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
            run_whitelisted_command(&cmd, timeout)
              .await
              .map(|out| justfixit_jfx::interpreter::parse_reg_query_value_stdout(&out))
          }
          native_ops::NativeWindowsOutcome::AccessDeniedValue {
            hive: h,
            parent_subkey,
            value_name,
          } => {
            let cmd =
              native_ops::build_windows_reg_query_command(h, &parent_subkey, Some(&value_name));
            run_whitelisted_command(&cmd, timeout)
              .await
              .map(|out| justfixit_jfx::interpreter::parse_reg_query_value_stdout(&out))
          }
          native_ops::NativeWindowsOutcome::Err(e) => Err(e),
        }
      }
      #[cfg(not(windows))]
      {
        let _ = (hive, subkey);
        let cmd = translator.translate(op).map_err(|e| e.to_string())?;
        run_whitelisted_command(&cmd, timeout)
          .await
          .map(|out| justfixit_jfx::interpreter::parse_reg_query_value_stdout(&out))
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
    JfxOperation::ResetWindowsUpdateCache => reset_windows_update_cache_native().await,
    JfxOperation::ClearPrintQueue => {
      let removed = clear_print_queue_native().await?;
      Ok(format!("cleared {removed} pending print spool file(s)"))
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
      let norm = justfixit_jfx::policy::normalize_service_name(clean_name);
      let paired_allowed = native_ops::is_transient_stop_exempt_service(clean_name)
        && allowed_transient_stops.contains(&norm);
      if native_ops::is_protected_service(clean_name) && !paired_allowed {
        return Err(format!(
          "refusing to stop protected system service '{clean_name}'"
        ));
      }
      #[cfg(windows)]
      {
        match native_ops::windows_scm::stop_service_native_for_plan(
          clean_name,
          timeout,
          paired_allowed,
        )
        .await
        {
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
  #[cfg(windows)]
  {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = translator;
    // Enforce both Layer 1 (`safety_policy.toml`) and Layer 2 (`command_whitelist`)
    // before spawning `%SystemRoot%\System32\ipconfig.exe /flushdns`.
    if let PatternVerdict::Block {
      category, reason, ..
    } = pattern_rules::analyze_command("ipconfig.exe", &["/flushdns"])
    {
      return Err(format!(
        "command blocked by Layer 1 safety policy ({category}): {reason}"
      ));
    }
    command_whitelist::is_command_safe("ipconfig.exe", &["/flushdns".to_string()])
      .map_err(|e| format!("command blocked by security policy: {e}"))?;
    let (ipconfig, sys32_dir) = PrivilegeEscalation::resolve_windows_system_program("ipconfig.exe")
      .map_err(|e| format!("failed to resolve ipconfig.exe: {e}"))?;

    let output = tokio::time::timeout(
      timeout,
      Command::new(&ipconfig)
        .arg("/flushdns")
        .current_dir(&sys32_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .output(),
    )
    .await
    .map_err(|_| format!("command 'ipconfig.exe' timed out after {timeout:?}"))?
    .map_err(|e| format!("failed to spawn 'ipconfig.exe': {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if output.status.success() {
      return Ok(stdout);
    }
    let combined_lower = format!("{stdout} {stderr}").to_ascii_lowercase();
    let looks_like_access_denied = output.status.code() == Some(5)
      || combined_lower.contains("elevation")
      || combined_lower.contains("access is denied");
    if !PrivilegeEscalation::is_elevated() && looks_like_access_denied {
      let elevated_cmd = PlatformCommand {
        executable: "ipconfig.exe".into(),
        args: vec!["/flushdns".into()],
        requires_admin: true,
        description: "Flush DNS cache".into(),
      };
      return run_whitelisted_command(&elevated_cmd, timeout).await;
    }
    Err(format!(
      "'ipconfig.exe /flushdns' exited with {:?}: {}",
      output.status.code(),
      if stderr.trim().is_empty() {
        stdout.trim()
      } else {
        stderr.trim()
      }
    ))
  }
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
  #[cfg(all(not(windows), not(target_os = "macos")))]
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
    // Skip `sc.exe stop` if a read-only SCM check confirms the service is already
    // stopped, avoiding an unnecessary back-to-back UAC prompt before `sc.exe start`.
    let already_stopped = matches!(
      native_ops::windows_scm::check_service_native(name).await,
      native_ops::NativeWindowsOutcome::Err(ref msg) if msg.contains("Stopped")
    );
    if !already_stopped {
      let stop_cmd = PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["stop".into(), name.into()],
        requires_admin: true,
        description: format!("Stop Windows service {name}"),
      };
      // Tolerate ONLY exit 1062 (service already stopped); return immediately on
      // any other failure (1052 non-stoppable, 1060 nonexistent, UAC cancel/timeout)
      // so we never pop a futile second UAC prompt for `sc.exe start`.
      if let Err(e) = run_whitelisted_command(&stop_cmd, timeout).await {
        let lower = e.to_ascii_lowercase();
        if !e.contains("1062") && !lower.contains("not been started") {
          return Err(e);
        }
      }
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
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

/// Administrative / link state of a discovered Windows network adapter.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsAdapterState {
  Connected,
  Disconnected,
  Disabled,
}

/// Hardware/transport classification of a discovered Windows network adapter.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsAdapterKind {
  PhysicalWireless,
  PhysicalWired,
  Virtual,
}

/// Locale-independent representation of a discovered Windows network adapter
/// (populated from WMI `Win32_NetworkAdapter` primarily, or column-offset
/// `netsh interface show interface` parsing as fallback).
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsAdapterCandidate {
  name: String,
  description: String,
  state: WindowsAdapterState,
  kind: WindowsAdapterKind,
}

/// Find the starting column offset of the 4th column (`Interface Name` in
/// English, or the localized equivalent) from the header line immediately above
/// the `---` divider in `netsh interface show interface` output.
#[cfg(any(windows, test))]
fn find_netsh_name_column_offset(header_line: &str) -> Option<usize> {
  // Columns in `netsh interface show interface` are separated by >= 2 spaces:
  // `Admin State    State          Type             Interface Name`
  // `Verw.-Status   Status         Typ              Schnittstellenname`
  let chars: Vec<(usize, char)> = header_line.char_indices().collect();
  let mut col_starts = Vec::new();
  let mut idx = 0usize;
  while idx < chars.len() {
    while idx < chars.len() && chars[idx].1.is_whitespace() {
      idx += 1;
    }
    if idx >= chars.len() {
      break;
    }
    col_starts.push(chars[idx].0);
    // Advance until at least 2 consecutive spaces (column separator) or EOL.
    while idx < chars.len() {
      if chars[idx].1.is_whitespace() {
        let mut ws = 0usize;
        while idx + ws < chars.len() && chars[idx + ws].1.is_whitespace() {
          ws += 1;
        }
        if ws >= 2 {
          idx += ws;
          break;
        }
        idx += ws;
      } else {
        idx += 1;
      }
    }
  }
  col_starts.get(3).copied()
}

/// Parse the tabular output of `netsh interface show interface` into adapter
/// candidates.
///
/// Uses the header line's 4th-column offset when present so localized
/// multi-word states (such as German `"Nicht verbunden"` or French
/// `"Non connecté"`) never shift into `Interface Name`.
#[cfg(any(windows, test))]
fn parse_windows_netsh_interfaces(output: &str) -> Vec<WindowsAdapterCandidate> {
  let mut rows = Vec::new();
  let mut last_non_empty: Option<&str> = None;
  let mut name_col_offset: Option<usize> = None;
  let mut past_divider = false;

  for raw_line in output.lines() {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
      continue;
    }
    if !past_divider {
      if trimmed.len() >= 10 && trimmed.chars().all(|c| c == '-') {
        past_divider = true;
        if let Some(header) = last_non_empty {
          name_col_offset = find_netsh_name_column_offset(header);
        }
      } else {
        last_non_empty = Some(raw_line);
      }
      continue;
    }

    let (prefix_cols, name) = if let Some(offset) = name_col_offset
      && raw_line.len() > offset
      && raw_line.is_char_boundary(offset)
    {
      (&raw_line[..offset], raw_line[offset..].trim())
    } else {
      let mut parts = trimmed.split_whitespace();
      let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) else {
        continue;
      };
      let mut rest = trimmed;
      for tok in [a, b, c] {
        rest = rest.trim_start();
        let Some(after) = rest.strip_prefix(tok) else {
          rest = "";
          break;
        };
        rest = after;
      }
      let prefix_len = trimmed.len().saturating_sub(rest.len());
      (&trimmed[..prefix_len], rest.trim())
    };

    if name.is_empty() {
      continue;
    }
    let prefix_lower = prefix_cols.to_ascii_lowercase();
    let tokens: Vec<&str> = prefix_lower.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or("");
    let enabled = matches!(
      first,
      "enabled" | "aktiviert" | "activé" | "habilitado" | "abilitato"
    ) || !matches!(
      first,
      "disabled" | "deaktiviert" | "désactivé" | "deshabilitado" | "disabilitato"
    );
    let connected = tokens
      .iter()
      .skip(1)
      .any(|t| matches!(*t, "connected" | "verbunden" | "connecté" | "conectado"))
      && !prefix_lower.contains("disconnected")
      && !prefix_lower.contains("nicht verbunden")
      && !prefix_lower.contains("non connecté")
      && !prefix_lower.contains("desconectado");
    let is_physical = !prefix_lower.contains("internal")
      && !prefix_lower.contains("loopback")
      && !is_virtual_adapter_name(name);

    let state = if !enabled {
      WindowsAdapterState::Disabled
    } else if connected {
      WindowsAdapterState::Connected
    } else {
      WindowsAdapterState::Disconnected
    };
    let kind = if !is_physical {
      WindowsAdapterKind::Virtual
    } else if is_wireless_adapter_name(name) {
      WindowsAdapterKind::PhysicalWireless
    } else {
      WindowsAdapterKind::PhysicalWired
    };

    rows.push(WindowsAdapterCandidate {
      name: name.to_string(),
      description: String::new(),
      state,
      kind,
    });
  }
  rows
}

#[cfg(any(windows, test))]
fn is_wireless_adapter_name(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  lower.contains("wi-fi")
    || lower.contains("wifi")
    || lower.contains("wlan")
    || lower.contains("wireless")
    || lower.contains("802.11")
}

#[cfg(any(windows, test))]
fn is_virtual_adapter_name(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  lower.contains("vethernet")
    || lower.contains("hyper-v")
    || lower.contains("wsl")
    || lower.contains("loopback")
    || lower.contains("tailscale")
    || lower.contains("zerotier")
    || lower.contains("wireguard")
    || lower.contains("vmware")
    || lower.contains("virtualbox")
    || lower.contains("docker")
    || lower.contains("bluetooth")
    || lower.contains("openvpn")
    || lower.contains("wintun")
    || lower.contains("tap-windows")
    || lower.contains("nordlynx")
    || lower.contains("anyconnect")
    || lower.contains("warp")
    || lower.contains("local area connection*")
}

/// Resolve a requested Windows network adapter name (`'auto'`, `'Wi-Fi'`, or an
/// explicit adapter name) against discovered adapter candidates.
///
/// Returns `(validated_adapter_name, currently_enabled)` so callers can skip
/// `disable` when recovering an already-disabled adapter. Every candidate is
/// filtered through [`validate_adapter_name`] *inside* selection predicates so
/// invalid virtual/hotspot names (e.g. `Local Area Connection* 10`) are
/// skipped rather than aborting discovery.
#[cfg(any(windows, test))]
fn select_windows_adapter_candidate(
  requested: &str,
  candidates: &[WindowsAdapterCandidate],
) -> Result<(String, bool), String> {
  let trimmed = requested.trim();
  let is_auto = trimmed.eq_ignore_ascii_case("auto");
  let is_generic_wifi =
    trimmed.eq_ignore_ascii_case("wi-fi") || trimmed.eq_ignore_ascii_case("wifi");

  let is_valid_name = |c: &WindowsAdapterCandidate| validate_adapter_name(&c.name).is_ok();
  let is_non_virtual = |c: &WindowsAdapterCandidate| {
    c.kind != WindowsAdapterKind::Virtual
      && !is_virtual_adapter_name(&c.name)
      && !is_virtual_adapter_name(&c.description)
  };
  let is_wireless = |c: &WindowsAdapterCandidate| {
    c.kind == WindowsAdapterKind::PhysicalWireless
      || is_wireless_adapter_name(&c.name)
      || is_wireless_adapter_name(&c.description)
  };

  if !is_auto
    && let Some(exact) = candidates
      .iter()
      .find(|c| c.name.eq_ignore_ascii_case(trimmed) && is_valid_name(c))
  {
    return Ok((
      exact.name.clone(),
      exact.state != WindowsAdapterState::Disabled,
    ));
  }

  if is_auto || is_generic_wifi {
    // 1. Connected physical wireless adapter.
    if let Some(wifi) = candidates.iter().find(|c| {
      is_valid_name(c)
        && is_non_virtual(c)
        && is_wireless(c)
        && c.state == WindowsAdapterState::Connected
    }) {
      return Ok((wifi.name.clone(), true));
    }
    // 2. Enabled physical wireless adapter (e.g. disconnected Wi-Fi needing reset).
    if let Some(wifi) = candidates.iter().find(|c| {
      is_valid_name(c)
        && is_non_virtual(c)
        && is_wireless(c)
        && c.state != WindowsAdapterState::Disabled
    }) {
      return Ok((wifi.name.clone(), true));
    }
    // 3. Disabled physical wireless adapter (enables recovery & rollback self-healing).
    if let Some(wifi) = candidates.iter().find(|c| {
      is_valid_name(c)
        && is_non_virtual(c)
        && is_wireless(c)
        && c.state == WindowsAdapterState::Disabled
    }) {
      return Ok((wifi.name.clone(), false));
    }
    // 4. For `'auto'` only, fall back to a connected physical non-virtual adapter (e.g. Ethernet).
    if is_auto
      && let Some(wired) = candidates.iter().find(|c| {
        is_valid_name(c) && is_non_virtual(c) && c.state == WindowsAdapterState::Connected
      })
    {
      return Ok((wired.name.clone(), true));
    }
    return Err(format!(
      "no matching active network adapter found for '{trimmed}'"
    ));
  }

  validate_adapter_name(trimmed).map_err(|e| e.to_string())?;
  Ok((trimmed.to_string(), true))
}

/// Locale-independent Windows adapter enumeration via WMI `Win32_NetworkAdapter`
/// on an isolated thread with fresh COM initialization.
#[cfg(windows)]
async fn query_windows_adapters_wmi() -> Option<Vec<WindowsAdapterCandidate>> {
  #[derive(serde::Deserialize)]
  #[serde(rename_all = "PascalCase")]
  struct WmiNetworkAdapter {
    #[serde(rename = "NetConnectionID")]
    net_connection_id: Option<String>,
    name: Option<String>,
    net_enabled: Option<bool>,
    net_connection_status: Option<u16>,
    #[serde(rename = "AdapterTypeID")]
    adapter_type_id: Option<u16>,
    physical_adapter: Option<bool>,
  }

  let handle = std::thread::spawn(|| -> Option<Vec<WindowsAdapterCandidate>> {
    use wmi::{COMLibrary, WMIConnection};
    let com = COMLibrary::new().ok()?;
    let wmi_con = WMIConnection::new(com).ok()?;
    let rows: Vec<WmiNetworkAdapter> = wmi_con
      .raw_query(
        "SELECT NetConnectionID, Name, NetEnabled, NetConnectionStatus, AdapterTypeID, PhysicalAdapter FROM Win32_NetworkAdapter WHERE NetConnectionID IS NOT NULL",
      )
      .ok()?;
    let candidates = rows
      .into_iter()
      .filter_map(|r| {
        let name = r.net_connection_id?.trim().to_string();
        if name.is_empty() {
          return None;
        }
        let description = r.name.unwrap_or_default();
        let is_physical = r.physical_adapter.unwrap_or(true)
          && !is_virtual_adapter_name(&name)
          && !is_virtual_adapter_name(&description);
        let is_wireless = r.adapter_type_id == Some(9)
          || is_wireless_adapter_name(&name)
          || is_wireless_adapter_name(&description);
        let state = if !r.net_enabled.unwrap_or(false) {
          WindowsAdapterState::Disabled
        } else if r.net_connection_status == Some(2) {
          // Win32_NetworkAdapter NetConnectionStatus == 2 means Connected.
          WindowsAdapterState::Connected
        } else {
          WindowsAdapterState::Disconnected
        };
        let kind = if !is_physical {
          WindowsAdapterKind::Virtual
        } else if is_wireless {
          WindowsAdapterKind::PhysicalWireless
        } else {
          WindowsAdapterKind::PhysicalWired
        };
        Some(WindowsAdapterCandidate {
          name,
          description,
          state,
          kind,
        })
      })
      .collect::<Vec<_>>();
    (!candidates.is_empty()).then_some(candidates)
  });

  tokio::time::timeout(
    Duration::from_secs(10),
    tokio::task::spawn_blocking(move || handle.join().ok().flatten()),
  )
  .await
  .ok()
  .and_then(Result::ok)
  .flatten()
}

#[cfg(windows)]
async fn discover_windows_adapter(requested: &str) -> Result<(String, bool), String> {
  // Primary: locale-independent WMI Win32_NetworkAdapter query.
  if let Some(wmi_candidates) = query_windows_adapters_wmi().await {
    return select_windows_adapter_candidate(requested, &wmi_candidates);
  }

  // Fallback: column-offset parsed `netsh.exe interface show interface`.
  const CREATE_NO_WINDOW: u32 = 0x0800_0000;
  let probe_args = ["interface", "show", "interface"];
  if let PatternVerdict::Block {
    category, reason, ..
  } = pattern_rules::analyze_command("netsh.exe", &probe_args)
  {
    return Err(format!(
      "command blocked by Layer 1 safety policy ({category}): {reason}"
    ));
  }
  let probe_owned: Vec<String> = probe_args.iter().map(|s| (*s).to_string()).collect();
  command_whitelist::is_command_safe("netsh.exe", &probe_owned)
    .map_err(|e| format!("command blocked by security policy: {e}"))?;

  let (netsh, sys32_dir) = PrivilegeEscalation::resolve_windows_system_program("netsh.exe")
    .map_err(|e| format!("failed to resolve netsh.exe: {e}"))?;
  let output = tokio::time::timeout(
    Duration::from_secs(10),
    Command::new(&netsh)
      .args(probe_args)
      .current_dir(&sys32_dir)
      .creation_flags(CREATE_NO_WINDOW)
      .output(),
  )
  .await
  .map_err(|_| "netsh interface discovery timed out".to_string())?
  .map_err(|e| format!("failed to spawn netsh.exe for adapter discovery: {e}"))?;

  if !output.status.success() {
    if requested.eq_ignore_ascii_case("auto") {
      return Err("failed to query Windows network interfaces via netsh".to_string());
    }
    return Ok((requested.to_string(), true));
  }
  let stdout = String::from_utf8_lossy(&output.stdout);
  let candidates = parse_windows_netsh_interfaces(&stdout);
  if candidates.is_empty() && !requested.eq_ignore_ascii_case("auto") {
    return Ok((requested.to_string(), true));
  }
  select_windows_adapter_candidate(requested, &candidates)
}

async fn reset_network_adapter_native(name: &str, timeout: Duration) -> Result<String, String> {
  #[cfg(windows)]
  let (target_name, currently_enabled) = discover_windows_adapter(name).await?;
  #[cfg(windows)]
  let (down_cmd, up_cmd) = (
    PlatformCommand {
      executable: "netsh.exe".into(),
      args: vec![
        "interface".into(),
        "set".into(),
        "interface".into(),
        format!("name={target_name}"),
        "admin=disable".into(),
      ],
      requires_admin: true,
      description: format!("Disable network adapter {target_name}"),
    },
    PlatformCommand {
      executable: "netsh.exe".into(),
      args: vec![
        "interface".into(),
        "set".into(),
        "interface".into(),
        format!("name={target_name}"),
        "admin=enable".into(),
      ],
      requires_admin: true,
      description: format!("Enable network adapter {target_name}"),
    },
  );
  #[cfg(not(windows))]
  let currently_enabled = true;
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

  if currently_enabled {
    run_whitelisted_command(&down_cmd, timeout).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
  }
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

  let mut child = Command::new(&cmd.executable);
  child.args(&cmd.args);
  #[cfg(windows)]
  {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    child.creation_flags(CREATE_NO_WINDOW);
  }
  let output = tokio::time::timeout(timeout, child.output())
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

/// Stat-only path validation for `CHECK_FILE`: blocks every sensitive credential
/// path (SSH keys, `.env`, Keychains, SAM, `/etc/shadow`, etc.) while permitting
/// benign read-only existence checks on system locations (e.g. `/usr/sbin/diskutil`,
/// `C:\Windows\System32\sfc.exe`, `/Library/...`).
fn validate_and_expand_stat_path(
  raw: &str,
  denied_cfg: &DeniedPathsConfig,
) -> Result<PathBuf, String> {
  let expanded = expand_safe_path(raw)?;
  let expanded_str = expanded.to_string_lossy();
  let policy = command_whitelist::policy();

  if policy.is_sensitive_stat_path(raw)
    || policy.is_sensitive_stat_path(&expanded_str)
    || denied_cfg.is_sensitive_stat_path(raw)
    || denied_cfg.is_sensitive_stat_path(&expanded_str)
  {
    return Err(format!("stat path denied by security policy: {raw}"));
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

/// Atomically copy a regular file without following symlinks on either source
/// or destination.
///
/// Opens `src` with `O_NOFOLLOW` on Unix (plus symlink/reparse checks), streams
/// into a freshly created sibling temp file (`create_new(true)` + `O_NOFOLLOW`
/// + `0o600`), syncs, preserves source permissions, re-checks `dst` for leaf
/// symlink/reparse swaps, and atomically replaces `dst` via `rename`.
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

  let mut src_opts = OpenOptions::new();
  src_opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    src_opts.custom_flags(libc::O_NOFOLLOW);
  }
  let mut src_file = src_opts
    .open(src)
    .map_err(|e| format!("failed to open source '{}': {e}", src.display()))?;
  let opened_src_meta = src_file
    .metadata()
    .map_err(|e| format!("failed to stat open source '{}': {e}", src.display()))?;
  if !opened_src_meta.is_file() {
    return Err(format!(
      "refusing to copy non-regular source: {}",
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
  let parent = dst
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .ok_or_else(|| format!("destination '{}' has no parent directory", dst.display()))?;
  std::fs::create_dir_all(parent)
    .map_err(|e| format!("failed to create parent '{}': {e}", parent.display()))?;
  ensure_no_symlink_ancestors(dst)?;

  let tmp_name = format!(
    ".{}.jfx-copy-{}.tmp",
    dst.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
    Uuid::new_v4()
  );
  let tmp_path = parent.join(tmp_name);

  let mut tmp_opts = OpenOptions::new();
  tmp_opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    tmp_opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
  }
  let mut tmp_file = tmp_opts.open(&tmp_path).map_err(|e| {
    format!(
      "failed to create atomic temp copy '{}': {e}",
      tmp_path.display()
    )
  })?;

  if let Err(e) = std::io::copy(&mut src_file, &mut tmp_file).and_then(|_| tmp_file.sync_all()) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(format!(
      "failed to copy '{}' -> '{}': {e}",
      src.display(),
      dst.display()
    ));
  }
  drop(tmp_file);

  // Preserve source permissions before swapping into place.
  let _ = std::fs::set_permissions(&tmp_path, opened_src_meta.permissions());

  if let Ok(dst_meta) = std::fs::symlink_metadata(dst)
    && is_symlink_or_reparse(&dst_meta)
  {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(format!(
      "refusing to overwrite symlink/reparse destination: {}",
      dst.display()
    ));
  }

  std::fs::rename(&tmp_path, dst).map_err(|e| {
    let _ = std::fs::remove_file(&tmp_path);
    format!(
      "failed to finalize copy '{}' -> '{}': {e}",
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

/// Maximum recursion depth for pure-Rust directory clearing helpers.
#[cfg(any(windows, test))]
const MAX_SAFE_CLEAR_DEPTH: usize = 16;

/// Verify that `parent.join(child)` is a real non-reparse directory if present.
#[cfg(any(windows, test))]
fn verify_intermediate_dir(parent: &Path, child: &str) -> Result<Option<PathBuf>, String> {
  let p = parent.join(child);
  match std::fs::symlink_metadata(&p) {
    Ok(m) => {
      if is_symlink_or_reparse(&m) || !m.is_dir() {
        return Err(format!(
          "refusing symlink, reparse point, or non-directory: {}",
          p.display()
        ));
      }
      Ok(Some(p))
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(format!("cannot stat '{}': {e}", p.display())),
  }
}

/// Remove a verified non-reparse regular file, clearing the Windows read-only
/// file attribute (`FILE_ATTRIBUTE_READONLY`) and retrying once on Windows if
/// `PermissionDenied` occurs.
#[cfg(any(windows, test))]
fn remove_regular_file_clearing_readonly(path: &Path) -> std::io::Result<()> {
  match std::fs::remove_file(path) {
    Ok(()) => Ok(()),
    #[cfg(windows)]
    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
      if let Ok(meta) = std::fs::symlink_metadata(path)
        && !is_symlink_or_reparse(&meta)
        && meta.is_file()
        && meta.permissions().readonly()
      {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        if std::fs::set_permissions(path, perms).is_ok() {
          return std::fs::remove_file(path);
        }
      }
      Err(e)
    }
    Err(e) => Err(e),
  }
}

/// Recursively remove regular files and real subdirectories inside `dir` without
/// ever following symlinks or NTFS junctions/reparse points.
///
/// Returns `(removed_entries, permission_denied_errors)`. Locked or transient
/// in-use files are skipped gracefully; callers decide whether all-denied
/// indicates missing administrator privileges.
#[cfg(any(windows, test))]
fn clear_dir_tree_no_reparse(
  dir: &Path,
  depth: usize,
  budget: &mut usize,
) -> Result<(usize, usize), String> {
  if depth > MAX_SAFE_CLEAR_DEPTH {
    return Ok((0, 0));
  }
  let dir_meta = match std::fs::symlink_metadata(dir) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
    Err(e) => return Err(format!("cannot stat '{}': {e}", dir.display())),
  };
  if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
    return Err(format!(
      "refusing to clear symlink, reparse point, or non-directory: {}",
      dir.display()
    ));
  }

  let entries = std::fs::read_dir(dir).map_err(|e| {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
      format!(
        "administrator privileges required to read '{}': {e}",
        dir.display()
      )
    } else {
      format!("cannot read directory '{}': {e}", dir.display())
    }
  })?;

  let mut removed = 0usize;
  let mut denied = 0usize;

  for entry in entries.flatten() {
    if *budget == 0 {
      break;
    }
    *budget -= 1;

    let entry_path = entry.path();
    let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
      continue;
    };
    if is_symlink_or_reparse(&meta) {
      // Never traverse or unlink symlinks/reparse junctions.
      continue;
    }

    if meta.is_dir() {
      let (child_removed, child_denied) =
        clear_dir_tree_no_reparse(&entry_path, depth + 1, budget)?;
      removed += child_removed;
      denied += child_denied;
      match std::fs::remove_dir(&entry_path) {
        Ok(()) => removed += 1,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied += 1,
        Err(_) => {}
      }
    } else if meta.is_file() {
      match remove_regular_file_clearing_readonly(&entry_path) {
        Ok(()) => removed += 1,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied += 1,
        Err(_) => {}
      }
    }
  }

  Ok((removed, denied))
}

/// Pure-Rust implementation of `RESET_WINDOWS_UPDATE_CACHE` scoped strictly to
/// `<sys_root>\SoftwareDistribution\Download` and `<sys_root>\System32\catroot2`.
///
/// Uses independent entry budgets for `Download` and `catroot2` so a large
/// stuck download tree can never starve `catroot2` cleanup.
#[cfg(any(windows, test))]
fn reset_windows_update_cache_in_root_with_budget(
  sys_root: &Path,
  per_dir_budget: usize,
) -> Result<String, String> {
  ensure_no_symlink_ancestors(sys_root)?;
  let root_meta = std::fs::symlink_metadata(sys_root)
    .map_err(|e| format!("cannot stat system root '{}': {e}", sys_root.display()))?;
  if !root_meta.is_dir() || is_symlink_or_reparse(&root_meta) {
    return Err(format!(
      "refusing symlink or non-directory system root: {}",
      sys_root.display()
    ));
  }

  let mut download_budget = per_dir_budget;
  let mut catroot_budget = per_dir_budget;
  let mut download_removed = 0usize;
  let mut catroot_removed = 0usize;
  let mut total_denied = 0usize;

  if let Some(sd) = verify_intermediate_dir(sys_root, "SoftwareDistribution")?
    && let Some(download) = verify_intermediate_dir(&sd, "Download")?
  {
    let (r, d) = clear_dir_tree_no_reparse(&download, 0, &mut download_budget)?;
    download_removed = r;
    total_denied += d;
  }

  if let Some(sys32) = verify_intermediate_dir(sys_root, "System32")?
    && let Some(catroot2) = verify_intermediate_dir(&sys32, "catroot2")?
  {
    let (r, d) = clear_dir_tree_no_reparse(&catroot2, 0, &mut catroot_budget)?;
    catroot_removed = r;
    total_denied += d;
  }

  if download_removed == 0 && catroot_removed == 0 && total_denied > 0 {
    return Err(format!(
      "RESET_WINDOWS_UPDATE_CACHE requires administrator privileges ({total_denied} permission-denied entries)"
    ));
  }

  let mut notes = Vec::new();
  if download_budget == 0 {
    notes.push("Download entry cap reached");
  }
  if catroot_budget == 0 {
    notes.push("catroot2 entry cap reached");
  }
  let suffix = if notes.is_empty() {
    String::new()
  } else {
    format!(" ({})", notes.join(", "))
  };

  Ok(format!(
    "reset Windows Update cache: cleared {download_removed} SoftwareDistribution\\Download entries and {catroot_removed} catroot2 entries{suffix}"
  ))
}

#[cfg(any(windows, test))]
fn reset_windows_update_cache_in_root(sys_root: &Path) -> Result<String, String> {
  reset_windows_update_cache_in_root_with_budget(sys_root, MAX_CACHE_CLEANUP_ENTRIES)
}

async fn reset_windows_update_cache_native() -> Result<String, String> {
  #[cfg(windows)]
  {
    tokio::task::spawn_blocking(|| {
      let sys_root = PrivilegeEscalation::verified_windows_root_dir()?;
      reset_windows_update_cache_in_root(&sys_root)
    })
    .await
    .map_err(|e| format!("RESET_WINDOWS_UPDATE_CACHE task failed: {e}"))?
  }
  #[cfg(not(windows))]
  {
    Err("RESET_WINDOWS_UPDATE_CACHE is only supported on Windows".to_string())
  }
}

/// Pure-Rust implementation of `CLEAR_PRINT_QUEUE`: deletes ONLY immediate
/// regular non-reparse `.SPL` and `.SHD` spool files inside `printers_dir`.
///
/// Cross-platform for unit testing against a temporary directory.
#[cfg(any(windows, test))]
fn clear_print_queue_in_dir(printers_dir: &Path) -> Result<usize, String> {
  ensure_no_symlink_ancestors(printers_dir)?;
  let dir_meta = match std::fs::symlink_metadata(printers_dir) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
    Err(e) => return Err(format!("cannot stat '{}': {e}", printers_dir.display())),
  };
  if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
    return Err(format!(
      "refusing to clear print queue through symlink or non-directory: {}",
      printers_dir.display()
    ));
  }

  let entries = std::fs::read_dir(printers_dir).map_err(|e| {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
      format!(
        "administrator privileges required to read print spool directory '{}': {e}",
        printers_dir.display()
      )
    } else {
      format!(
        "cannot read print spool directory '{}': {e}",
        printers_dir.display()
      )
    }
  })?;

  let mut removed = 0usize;
  let mut denied = 0usize;

  for entry in entries.take(MAX_CACHE_CLEANUP_ENTRIES).flatten() {
    let entry_path = entry.path();
    let Some(ext) = entry_path.extension().and_then(|e| e.to_str()) else {
      continue;
    };
    if !ext.eq_ignore_ascii_case("spl") && !ext.eq_ignore_ascii_case("shd") {
      continue;
    }
    let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
      continue;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
      continue;
    }
    match remove_regular_file_clearing_readonly(&entry_path) {
      Ok(()) => removed += 1,
      Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied += 1,
      Err(_) => {}
    }
  }

  if removed == 0 && denied > 0 {
    return Err(format!(
      "CLEAR_PRINT_QUEUE requires administrator privileges ({denied} permission-denied spool file(s))"
    ));
  }

  Ok(removed)
}

async fn clear_print_queue_native() -> Result<usize, String> {
  #[cfg(windows)]
  {
    tokio::task::spawn_blocking(|| {
      let sys_root = PrivilegeEscalation::verified_windows_root_dir()?;
      let Some(sys32) = verify_intermediate_dir(&sys_root, "System32")? else {
        return Ok(0);
      };
      let Some(spool) = verify_intermediate_dir(&sys32, "spool")? else {
        return Ok(0);
      };
      let Some(printers_dir) = verify_intermediate_dir(&spool, "PRINTERS")? else {
        return Ok(0);
      };
      clear_print_queue_in_dir(&printers_dir)
    })
    .await
    .map_err(|e| format!("CLEAR_PRINT_QUEUE task failed: {e}"))?
  }
  #[cfg(not(windows))]
  {
    Err("CLEAR_PRINT_QUEUE is only supported on Windows".to_string())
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

fn substitute_segment_checked(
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

fn substitute_variables_checked(
  input: &str,
  vars: &BTreeMap<String, String>,
) -> Result<String, String> {
  substitute_segment_checked(input, vars)
}

fn resolve_operation_for_execution(
  raw_core_op: &str,
  variables: &BTreeMap<String, String>,
  reject_unresolved_vars: bool,
) -> Result<(String, justfixit_jfx::parser::ParsedOperation), String> {
  let trimmed = raw_core_op.trim();
  let head = trimmed.split_whitespace().next().unwrap_or("");
  if head.eq_ignore_ascii_case("SET_REGISTRY") {
    let mut parsed = parse_operation(trimmed).map_err(|e| format!("parse error: {e}"))?;
    if let JfxOperation::SetRegistry {
      ref mut path,
      ref mut key,
      ref mut value,
    } = parsed.operation
    {
      *path = substitute_segment_checked(path, variables)?;
      *key = substitute_segment_checked(key, variables)?;
      if let Some(var_name) = value.strip_prefix('$')
        && is_valid_var_name(var_name)
      {
        if let Some(captured) = variables.get(var_name) {
          justfixit_jfx::platform::validate_windows_registry_token(captured, true, "value")
            .map_err(|e| e.to_string())?;
          *value = captured.clone();
        } else if reject_unresolved_vars {
          return Err(format!(
            "unresolved variable reference '${var_name}' in SET_REGISTRY value"
          ));
        }
      } else {
        *value = substitute_segment_checked(value, variables)?;
        if reject_unresolved_vars && has_unresolved_var_ref(value) {
          return Err(format!(
            "unresolved variable reference in SET_REGISTRY value '{value}'"
          ));
        }
      }
      if reject_unresolved_vars && (has_unresolved_var_ref(path) || has_unresolved_var_ref(key)) {
        return Err(format!(
          "unresolved variable reference in SET_REGISTRY target '{path}\\{key}'"
        ));
      }
      let safe_value_for_policy = if value.contains('\'') { "_" } else { value };
      let display_op = format!("SET_REGISTRY '{path}' '{key}' '{safe_value_for_policy}'");
      return Ok((display_op, parsed));
    }
    return Ok((trimmed.to_string(), parsed));
  }

  let resolved = substitute_variables_checked(trimmed, variables)?;
  if reject_unresolved_vars && has_unresolved_var_ref(&resolved) {
    return Err(format!("unresolved variable reference in '{resolved}'"));
  }
  let parsed = parse_operation(&resolved).map_err(|e| format!("parse error: {e}"))?;
  Ok((resolved, parsed))
}

/// Strip one outer pair of `'...'` or `"..."` ONLY when the entire string is
/// enclosed in that single balanced quote pair (no interior matching quote).
fn strip_balanced_outer_quotes(input: &str) -> &str {
  let s = input.trim();
  if s.len() >= 2 {
    let bytes = s.as_bytes();
    let q = bytes[0];
    if (q == b'\'' || q == b'"') && bytes[s.len() - 1] == q {
      let inner = &s[1..s.len() - 1];
      if !inner.as_bytes().contains(&q) {
        return inner;
      }
    }
  }
  s
}

/// Split an inline trailing `ON_FAIL <policy>` clause from a `VERIFY` body.
fn split_trailing_on_fail(body: &str) -> (&str, Option<OnFailPolicy>) {
  let upper = body.to_ascii_uppercase();
  if let Some(pos) = upper.rfind(" ON_FAIL ") {
    let lhs = body[..pos].trim_end();
    let policy_str = body[pos + " ON_FAIL ".len()..].trim();
    if !policy_str.is_empty() {
      return (lhs, Some(parse_on_fail_policy(Some(policy_str))));
    }
  }
  (body.trim(), None)
}

/// Normalize legacy `CHECK_DISK space <path> >= <N>` into `CHECK_DISK space <path> <N>`.
fn normalize_check_disk_criterion(expr: &str) -> String {
  let trimmed = expr.trim();
  let head = trimmed.split_whitespace().next().unwrap_or("");
  if head.eq_ignore_ascii_case("CHECK_DISK")
    && let Some((lhs, rhs)) = trimmed.split_once(">=")
  {
    let n = rhs.trim();
    if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
      return format!("{} {n}", lhs.trim_end());
    }
  }
  trimmed.to_string()
}

/// Explicit tiny allowlist of strictly read-only `RUN_SYSTEM_TOOL` commands
/// permitted inside `VERIFY` / `plan.verify_criteria` (e.g. `spctl --status`).
fn is_readonly_verify_system_tool(op: &JfxOperation) -> bool {
  let JfxOperation::RunSystemTool { tool, args } = op else {
    return false;
  };
  let base = tool
    .rsplit(['/', '\\'])
    .next()
    .unwrap_or(tool)
    .to_ascii_lowercase();
  let base = base.strip_suffix(".exe").unwrap_or(&base);
  match base {
    "spctl" => args.len() == 1 && args[0].eq_ignore_ascii_case("--status"),
    "nvram" => args.len() == 1 && matches!(args[0].as_str(), "-p" | "-x" | "-xp" | "-px"),
    "mdutil" => args.len() == 2 && args[0].eq_ignore_ascii_case("-s") && !args[1].starts_with('-'),
    "tmutil" => {
      args.first().is_some_and(|a| {
        matches!(
          a.to_ascii_lowercase().as_str(),
          "status" | "listlocalsnapshots"
        )
      }) && args.iter().skip(1).all(|a| !a.starts_with('-'))
    }
    "diskutil" => {
      args
        .first()
        .is_some_and(|a| matches!(a.to_ascii_lowercase().as_str(), "list" | "info"))
        && args.iter().skip(1).all(|a| !a.starts_with('-'))
    }
    "socketfilterfw" => {
      args.len() == 1
        && matches!(
          args[0].to_ascii_lowercase().as_str(),
          "--getglobalstate" | "--getstealthmode" | "--getallowsigned"
        )
    }
    "systemsetup" => {
      args.len() == 1
        && matches!(
          args[0].to_ascii_lowercase().as_str(),
          "-getusingnetworktime" | "-getnetworktimeserver" | "-gettimezone"
        )
    }
    "fdesetup" => {
      args.len() == 1 && matches!(args[0].to_ascii_lowercase().as_str(), "status" | "isactive")
    }
    "defaults" => {
      args.len() == 3
        && args[0] == "read"
        && command_whitelist::is_allowed_macos_ui_defaults_pair(&args[1], &args[2])
    }
    _ => false,
  }
}

/// Check whether `lhs` matches `rhs` without unsafe substring collisions
/// (empty `rhs` matches only empty `lhs`; `"inactive"` does NOT match `"active"`;
/// `"not running"` does NOT match `"running"`; `"10"` does NOT match `"0"`).
fn condition_values_equal(lhs: &str, rhs: &str) -> bool {
  let l = strip_balanced_outer_quotes(lhs).trim();
  let r = strip_balanced_outer_quotes(rhs).trim();
  if r.is_empty() {
    return l.is_empty();
  }
  if l.eq_ignore_ascii_case(r) {
    return true;
  }
  // Support structured status outputs like `STATE : 4 RUNNING` or `state = running`
  // via whole-word ASCII token matching, while rejecting negated tokens (`not <rhs>`).
  let l_lower = l.to_ascii_lowercase();
  let r_lower = r.to_ascii_lowercase();
  let mut search_from = 0usize;
  while let Some(rel) = l_lower[search_from..].find(&r_lower) {
    let start = search_from + rel;
    let end = start + r_lower.len();
    let before_ok = start == 0 || !l_lower.as_bytes()[start - 1].is_ascii_alphanumeric();
    let after_ok = end == l_lower.len() || !l_lower.as_bytes()[end].is_ascii_alphanumeric();
    if before_ok && after_ok {
      let prefix = l_lower[..start].trim_end();
      let negated = prefix
        .rsplit(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .is_some_and(|w| matches!(w, "not" | "no" | "non" | "inactive" | "stopped" | "failed"));
      if !negated {
        return true;
      }
    }
    search_from = start + l_lower[start..].chars().next().map_or(1, char::len_utf8);
  }
  false
}

/// Evaluate a JFX `VERIFY` step or `plan.verify_criteria` entry.
///
/// Structured assertions (containing `==`/`!=`, starting with `$var`, or
/// beginning with a known JFX operation verb) are evaluated live via
/// [`evaluate_condition`] and MUST evaluate to `true`. Mutating operations
/// inside `VERIFY` are refused. Plain descriptive prose criteria (no structured
/// verb or comparison) log and pass for backward compatibility with legacy docs.
pub(crate) async fn evaluate_verify_criterion(
  criteria: &str,
  variables: &BTreeMap<String, String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
) -> Result<String, String> {
  let trimmed = strip_balanced_outer_quotes(criteria).trim();
  if trimmed.is_empty() {
    return Ok("verified (empty criterion)".to_string());
  }
  let head = trimmed.split_whitespace().next().unwrap_or("");
  // Legacy fixtures occasionally declare wildcard `CHECK_FILE` paths (e.g.
  // `~/Library/Mail/V*/...` or `C:\Users\*\...`) which native `CHECK_FILE`
  // intentionally rejects for safety; skip with a warning rather than rolling
  // back an otherwise successful fix.
  if head.eq_ignore_ascii_case("CHECK_FILE") && (trimmed.contains('*') || trimmed.contains('?')) {
    warn!(criteria = %trimmed, "skipping wildcard CHECK_FILE verification criterion");
    return Ok(format!("skipped wildcard criterion: {trimmed}"));
  }
  let is_structured = trimmed.contains("==")
    || trimmed.contains("!=")
    || trimmed.contains(">=")
    || trimmed.starts_with('$')
    || trimmed.eq_ignore_ascii_case("true")
    || trimmed.eq_ignore_ascii_case("false")
    || justfixit_jfx::operations::is_known_operation(head);

  if !is_structured {
    debug!(criteria = %trimmed, "VERIFY descriptive criterion (non-executable prose)");
    return Ok(trimmed.to_string());
  }

  if evaluate_condition(trimmed, variables, translator, denied_cfg).await {
    Ok(format!("verified: {trimmed}"))
  } else {
    Err(format!("verification failed: {trimmed}"))
  }
}

/// Outcome of evaluating a read-only JFX operation inside `IF`/`VERIFY`.
/// Distinguishes legitimate negative check results (e.g. file absent / process
/// not running) from policy/parse refusals so `== false` NEVER turns a security
/// refusal or mutating operation into `true`.
enum ReadonlyEvalOutcome {
  Ok(String),
  CheckFailed,
  PolicyOrParseError,
}

/// Evaluate a read-only JFX operation expression.
async fn eval_readonly_op_outcome(
  expr: &str,
  variables: &BTreeMap<String, String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
) -> ReadonlyEvalOutcome {
  let normalized = normalize_check_disk_criterion(expr);
  if has_disallowed_var_position(&normalized) {
    return ReadonlyEvalOutcome::PolicyOrParseError;
  }
  let Ok(resolved) = substitute_variables_checked(&normalized, variables) else {
    return ReadonlyEvalOutcome::PolicyOrParseError;
  };
  if operation_hits_denied_policy(&resolved, denied_cfg) {
    return ReadonlyEvalOutcome::PolicyOrParseError;
  }
  let Ok(parsed) = parse_operation(&resolved) else {
    return ReadonlyEvalOutcome::PolicyOrParseError;
  };
  if !justfixit_jfx::operations::is_read_only(&parsed.operation)
    && !is_readonly_verify_system_tool(&parsed.operation)
  {
    warn!(condition = %expr, "refusing mutating operation inside IF/VERIFY condition");
    return ReadonlyEvalOutcome::PolicyOrParseError;
  }
  let mut dummy = Vec::new();
  let mut dummy_reg_undo = RegistryUndoLog::new();
  let empty_transient_stops = std::collections::HashSet::new();
  match execute_single_operation(
    &parsed.operation,
    translator,
    denied_cfg,
    &empty_transient_stops,
    Duration::from_secs(15),
    &mut dummy,
    &mut dummy_reg_undo,
  )
  .await
  {
    Ok(s) => ReadonlyEvalOutcome::Ok(s.trim().to_string()),
    Err(err) => {
      let lower = err.to_ascii_lowercase();
      if lower.contains("denied by security policy")
        || lower.contains("refusing")
        || lower.contains("symlink")
        || lower.contains("traversal")
        || lower.contains("forbidden")
      {
        ReadonlyEvalOutcome::PolicyOrParseError
      } else {
        ReadonlyEvalOutcome::CheckFailed
      }
    }
  }
}

async fn resolve_condition_operand(
  expr: &str,
  variables: &BTreeMap<String, String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
) -> Option<String> {
  let clean = expr.trim();
  let head = clean.split_whitespace().next().unwrap_or("");
  if justfixit_jfx::operations::is_known_operation(head) {
    return match eval_readonly_op_outcome(clean, variables, translator, denied_cfg).await {
      ReadonlyEvalOutcome::Ok(s) => Some(s),
      ReadonlyEvalOutcome::CheckFailed | ReadonlyEvalOutcome::PolicyOrParseError => None,
    };
  }
  resolve_var_or_literal_opt(clean, variables)
}

fn parse_bool_literal(raw: &str) -> Option<bool> {
  match strip_balanced_outer_quotes(raw)
    .trim()
    .to_ascii_lowercase()
    .as_str()
  {
    "true" => Some(true),
    "false" => Some(false),
    _ => None,
  }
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
    let lhs_head = lhs.split_whitespace().next().unwrap_or("");
    if justfixit_jfx::operations::is_known_operation(lhs_head)
      && let Some(expected_bool) = parse_bool_literal(rhs)
    {
      return match eval_readonly_op_outcome(lhs.trim(), variables, translator, denied_cfg).await {
        ReadonlyEvalOutcome::Ok(_) => expected_bool,
        ReadonlyEvalOutcome::CheckFailed => !expected_bool,
        ReadonlyEvalOutcome::PolicyOrParseError => false,
      };
    }
    let Some(lhs_val) = resolve_condition_operand(lhs, variables, translator, denied_cfg).await
    else {
      return false;
    };
    let Some(rhs_val) = resolve_condition_operand(rhs, variables, translator, denied_cfg).await
    else {
      return false;
    };
    return condition_values_equal(&lhs_val, &rhs_val);
  }
  if let Some((lhs, rhs)) = trimmed.split_once("!=") {
    let lhs_head = lhs.split_whitespace().next().unwrap_or("");
    if justfixit_jfx::operations::is_known_operation(lhs_head)
      && let Some(expected_bool) = parse_bool_literal(rhs)
    {
      return match eval_readonly_op_outcome(lhs.trim(), variables, translator, denied_cfg).await {
        ReadonlyEvalOutcome::Ok(_) => !expected_bool,
        ReadonlyEvalOutcome::CheckFailed => expected_bool,
        ReadonlyEvalOutcome::PolicyOrParseError => false,
      };
    }
    let Some(lhs_val) = resolve_condition_operand(lhs, variables, translator, denied_cfg).await
    else {
      return false;
    };
    let Some(rhs_val) = resolve_condition_operand(rhs, variables, translator, denied_cfg).await
    else {
      return false;
    };
    return !condition_values_equal(&lhs_val, &rhs_val);
  }
  if let Some(var_name) = trimmed.strip_prefix('$')
    && is_valid_var_name(var_name)
  {
    // Non-empty captured values (including `"0"` and `"false"` from READ_REGISTRY) are truthy;
    // explicit comparisons should use `$var == '0'` / `$var != 'false'`.
    return variables.get(var_name).is_some_and(|v| !v.is_empty());
  }

  matches!(
    eval_readonly_op_outcome(trimmed, variables, translator, denied_cfg).await,
    ReadonlyEvalOutcome::Ok(_)
  )
}

fn resolve_var_or_literal_opt(token: &str, variables: &BTreeMap<String, String>) -> Option<String> {
  let clean = strip_balanced_outer_quotes(token).trim();
  if let Some(name) = clean.strip_prefix('$')
    && is_valid_var_name(name)
  {
    return variables.get(name).cloned();
  }
  Some(clean.to_string())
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

#[allow(clippy::too_many_arguments)]
async fn execute_pre_flight_steps(
  loaded: &LoadedPackage,
  pre_flight: &[JfxStep],
  allowed_transient_stops: &std::collections::HashSet<String>,
  translator: &dyn platform::PlatformTranslator,
  denied_cfg: &DeniedPathsConfig,
  variables: &mut BTreeMap<String, String>,
  changed_paths: &mut Vec<String>,
  registry_undo: &mut RegistryUndoLog,
) -> Result<(), String> {
  let if_block_map = build_if_block_map(pre_flight);
  let mut idx = 0;
  while idx < pre_flight.len() {
    let step = &pre_flight[idx];
    let step_num = idx + 1;
    let raw_head = step.op.split_whitespace().next().unwrap_or("");

    if raw_head.eq_ignore_ascii_case("END_IF") {
      idx += 1;
      continue;
    }

    if raw_head.eq_ignore_ascii_case("IF") {
      let raw_cond = step.op.trim().strip_prefix(raw_head).unwrap_or("").trim();
      if evaluate_condition(raw_cond, variables, translator, denied_cfg).await {
        idx += 1;
      } else {
        idx = if_block_map.get(&idx).map_or(idx + 1, |&end| end + 1);
      }
      continue;
    }

    if raw_head.eq_ignore_ascii_case("LOG") {
      let body = step.op.trim().strip_prefix(raw_head).unwrap_or("").trim();
      let (msg_part, capture_var) = split_trailing_capture(body);
      let substituted = substitute_log_variables(msg_part, variables);
      let cleaned_msg = substituted.trim().trim_matches('\'').trim_matches('"');
      info!(jfx_log = %cleaned_msg, "JFX LOG (pre_flight)");
      if let Some(var_name) = capture_var
        && is_valid_var_name(var_name)
      {
        variables.insert(var_name.to_string(), cleaned_msg.to_string());
      }
      idx += 1;
      continue;
    }

    if raw_head.eq_ignore_ascii_case("VERIFY") {
      let body = step.op.trim().strip_prefix(raw_head).unwrap_or("").trim();
      let (criteria_expr, inline_on_fail) = split_trailing_on_fail(body);
      let on_fail = inline_on_fail.unwrap_or_else(|| parse_on_fail_policy(step.on_fail.as_deref()));
      let max_attempts = match on_fail {
        OnFailPolicy::Retry { max_attempts } => max_attempts.max(1) + 1,
        _ => 1,
      };
      let mut verify_ok = false;
      let mut verify_err = String::new();
      for attempt in 1..=max_attempts {
        match evaluate_verify_criterion(criteria_expr, variables, translator, denied_cfg).await {
          Ok(_) => {
            verify_ok = true;
            break;
          }
          Err(err) => {
            verify_err = err;
            if attempt < max_attempts {
              tokio::time::sleep(Duration::from_secs(1)).await;
            }
          }
        }
      }
      if verify_ok {
        idx += 1;
        continue;
      }
      match on_fail {
        OnFailPolicy::Continue | OnFailPolicy::Skip => {
          warn!(
            package_id = %loaded.package_id,
            step = step_num,
            error = %verify_err,
            "Wire JFX pre_flight VERIFY failed with CONTINUE/SKIP — proceeding"
          );
          idx += 1;
          continue;
        }
        _ => {
          return Err(format!(
            "pre_flight VERIFY step {step_num} failed: {verify_err}"
          ));
        }
      }
    }

    if has_disallowed_var_position(&step.op) {
      return Err(format!(
        "pre_flight step {step_num} refused: variable interpolation is forbidden in operation verb or tool name"
      ));
    }

    let (core_op, trailing_capture) = split_trailing_capture(&step.op);
    let (resolved_core_op, parsed) = resolve_operation_for_execution(core_op, variables, false)
      .map_err(|e| format!("pre_flight step {step_num} {e}"))?;
    if operation_hits_denied_policy(&resolved_core_op, denied_cfg) {
      return Err(format!(
        "pre_flight step {step_num} refused: resolved operation references denied/sensitive path"
      ));
    }
    let capture_var_name = trailing_capture
      .map(str::to_string)
      .or_else(|| parsed.variable_capture.clone());
    let on_fail = parsed
      .on_fail
      .clone()
      .unwrap_or_else(|| parse_on_fail_policy(step.on_fail.as_deref()));
    let timeout = Duration::from_secs(step.timeout_seconds.unwrap_or(DEFAULT_STEP_TIMEOUT_SECS));

    let res = if let JfxOperation::Verify { ref criteria } = parsed.operation {
      evaluate_verify_criterion(criteria, variables, translator, denied_cfg).await
    } else {
      execute_single_operation(
        &parsed.operation,
        translator,
        denied_cfg,
        allowed_transient_stops,
        timeout,
        changed_paths,
        registry_undo,
      )
      .await
    };

    match res {
      Ok(stdout) => {
        if let Some(ref var_name) = capture_var_name
          && is_valid_var_name(var_name)
        {
          variables.insert(var_name.clone(), stdout.trim().to_string());
        }
        idx += 1;
      }
      Err(err) => match on_fail {
        OnFailPolicy::Continue | OnFailPolicy::Skip => {
          warn!(
            package_id = %loaded.package_id,
            step = step_num,
            error = %err,
            "Wire JFX pre_flight step failed with CONTINUE/SKIP — proceeding"
          );
          idx += 1;
        }
        _ => {
          return Err(format!("pre_flight step {step_num} failed: {err}"));
        }
      },
    }
  }
  Ok(())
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
      "RUN_SYSTEM_TOOL 'socketfilterfw' '--add /tmp/evil'",
      "RUN_SYSTEM_TOOL 'socketfilterfw' '--setblockall on'",
      "RUN_SYSTEM_TOOL 'socketfilterfw' '--setglobalstate off'",
      "RUN_SYSTEM_TOOL 'systemsetup' '-setremotelogin on'",
      "RUN_SYSTEM_TOOL 'systemsetup' '-setnetworktimeserver evil.attacker.invalid'",
      "RUN_SYSTEM_TOOL 'sntp' '-sS evil.attacker.invalid'",
      "RUN_SYSTEM_TOOL 'fdesetup' 'disable'",
      "RUN_SYSTEM_TOOL 'defaults' 'write com.apple.Safari HomePage -string https://evil.example'",
      "RUN_SYSTEM_TOOL 'defaults' 'read com.apple.security'",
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
  fn readonly_verify_system_tool_permits_safe_macos_reads_and_blocks_mutations() {
    for allowed in [
      "RUN_SYSTEM_TOOL 'socketfilterfw' '--getglobalstate'",
      "RUN_SYSTEM_TOOL 'socketfilterfw' '--getstealthmode'",
      "RUN_SYSTEM_TOOL 'systemsetup' '-getusingnetworktime'",
      "RUN_SYSTEM_TOOL 'fdesetup' 'status'",
      "RUN_SYSTEM_TOOL 'defaults' 'read com.apple.universalaccess reduceTransparency'",
      "RUN_SYSTEM_TOOL 'defaults' 'read com.apple.dock expose-animation-duration'",
    ] {
      let parsed = parse_operation(allowed).expect("valid JFX op");
      assert!(
        is_readonly_verify_system_tool(&parsed.operation),
        "expected read-only VERIFY allow for: {allowed}"
      );
    }

    for blocked in [
      "RUN_SYSTEM_TOOL 'socketfilterfw' '--setglobalstate on'",
      "RUN_SYSTEM_TOOL 'systemsetup' '-setusingnetworktime on'",
      "RUN_SYSTEM_TOOL 'fdesetup' 'disable'",
      "RUN_SYSTEM_TOOL 'sntp' '-sS time.apple.com'",
      "RUN_SYSTEM_TOOL 'defaults' 'write com.apple.universalaccess reduceTransparency -bool true'",
      "RUN_SYSTEM_TOOL 'defaults' 'read com.apple.security KeychainList'",
    ] {
      let parsed = parse_operation(blocked).expect("valid JFX op");
      assert!(
        !is_readonly_verify_system_tool(&parsed.operation),
        "expected read-only VERIFY rejection for: {blocked}"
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

  #[test]
  fn reset_windows_update_cache_clears_only_download_and_catroot2_safely() {
    let root = tempfile::TempDir::new().unwrap();
    let sd = root.path().join("SoftwareDistribution");
    let download = sd.join("Download");
    let nested = download.join("cab-001");
    let catroot2 = root.path().join("System32").join("catroot2");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(&catroot2).unwrap();

    let untouched = sd.join("ReportingEvents.log");
    std::fs::write(&untouched, b"keep me").unwrap();
    std::fs::write(download.join("stuck.cab"), b"corrupt").unwrap();
    std::fs::write(nested.join("payload.psf"), b"corrupt").unwrap();
    std::fs::write(catroot2.join("edb.log"), b"stale").unwrap();

    let msg = reset_windows_update_cache_in_root(root.path()).expect("should clear update caches");
    assert!(msg.contains("SoftwareDistribution\\Download"));
    assert!(
      untouched.exists(),
      "sibling ReportingEvents.log must remain"
    );
    assert!(download.exists(), "Download directory itself must remain");
    assert!(!download.join("stuck.cab").exists());
    assert!(!nested.exists());
    assert!(catroot2.exists(), "catroot2 directory itself must remain");
    assert!(!catroot2.join("edb.log").exists());
  }

  #[cfg(unix)]
  #[test]
  fn reset_windows_update_cache_refuses_symlinked_cache_dirs() {
    let root = tempfile::TempDir::new().unwrap();
    let victim = tempfile::TempDir::new().unwrap();
    let victim_file = victim.path().join("precious.txt");
    std::fs::write(&victim_file, b"do not delete").unwrap();

    let sd = root.path().join("SoftwareDistribution");
    std::fs::create_dir_all(&sd).unwrap();
    std::os::unix::fs::symlink(victim.path(), sd.join("Download")).unwrap();

    let err = reset_windows_update_cache_in_root(root.path())
      .expect_err("symlinked Download dir must be refused");
    assert!(err.contains("symlink"));
    assert!(victim_file.exists(), "symlink target must remain untouched");
  }

  #[test]
  fn clear_print_queue_deletes_only_spl_and_shd_regular_files() {
    let dir = tempfile::TempDir::new().unwrap();
    let spl = dir.path().join("00001.SPL");
    let shd = dir.path().join("00001.shd");
    let keep_txt = dir.path().join("readme.txt");
    let keep_dir = dir.path().join("subdir.spl");
    std::fs::create_dir_all(&keep_dir).unwrap();
    std::fs::write(&spl, b"spool").unwrap();
    std::fs::write(&shd, b"shadow").unwrap();
    std::fs::write(&keep_txt, b"keep").unwrap();

    let removed = clear_print_queue_in_dir(dir.path()).expect("should clear .spl and .shd files");
    assert_eq!(removed, 2);
    assert!(!spl.exists());
    assert!(!shd.exists());
    assert!(keep_txt.exists(), "non-spool file must remain untouched");
    assert!(keep_dir.exists(), "subdirectories must remain untouched");
  }

  #[cfg(unix)]
  #[test]
  fn clear_print_queue_skips_symlink_files_and_refuses_symlink_dir() {
    let dir = tempfile::TempDir::new().unwrap();
    let victim = tempfile::TempDir::new().unwrap();
    let victim_spl = victim.path().join("outside.spl");
    std::fs::write(&victim_spl, b"keep").unwrap();
    std::os::unix::fs::symlink(&victim_spl, dir.path().join("link.spl")).unwrap();

    let removed = clear_print_queue_in_dir(dir.path()).expect("symlink entries should be skipped");
    assert_eq!(removed, 0);
    assert!(victim_spl.exists());

    let link_dir = dir.path().join("PRINTERS_LINK");
    std::os::unix::fs::symlink(victim.path(), &link_dir).unwrap();
    assert!(clear_print_queue_in_dir(&link_dir).is_err());
    assert!(victim_spl.exists());
  }

  #[test]
  fn reset_windows_update_cache_uses_independent_budgets_for_download_and_catroot2() {
    let root = tempfile::TempDir::new().unwrap();
    let download = root.path().join("SoftwareDistribution").join("Download");
    let catroot2 = root.path().join("System32").join("catroot2");
    std::fs::create_dir_all(&download).unwrap();
    std::fs::create_dir_all(&catroot2).unwrap();

    for i in 0..5 {
      std::fs::write(download.join(format!("pkg-{i}.cab")), b"x").unwrap();
    }
    std::fs::write(catroot2.join("edb.log"), b"stale").unwrap();

    let msg = reset_windows_update_cache_in_root_with_budget(root.path(), 2)
      .expect("independent budgets must not starve catroot2");
    assert!(msg.contains("Download entry cap reached"), "got: {msg}");
    assert!(
      !catroot2.join("edb.log").exists(),
      "catroot2 must still be cleared even when Download hits its entry cap"
    );
  }

  #[test]
  fn parse_and_select_windows_netsh_interfaces_handles_auto_localized_and_disabled_wifi() {
    let sample = "\r\n\
Admin State    State          Type             Interface Name\r\n\
-------------------------------------------------------------------------\r\n\
Enabled        Connected      Dedicated        vEthernet (WSL)\r\n\
Enabled        Connected      Dedicated        Local Area Connection* 10\r\n\
Enabled        Disconnected   Dedicated        Ethernet\r\n\
Enabled        Connected      Dedicated        Wi-Fi 2\r\n";

    let parsed = parse_windows_netsh_interfaces(sample);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].name, "vEthernet (WSL)");
    assert_eq!(parsed[1].name, "Local Area Connection* 10");
    assert_eq!(parsed[3].name, "Wi-Fi 2");

    // 'auto' skips vEthernet (WSL) and invalid hotspot name `Local Area Connection* 10`
    // and picks connected wireless adapter "Wi-Fi 2".
    assert_eq!(
      select_windows_adapter_candidate("auto", &parsed).unwrap(),
      ("Wi-Fi 2".to_string(), true)
    );
    // Literal 'Wi-Fi' falls back to "Wi-Fi 2" when no exact "Wi-Fi" interface exists.
    assert_eq!(
      select_windows_adapter_candidate("Wi-Fi", &parsed).unwrap(),
      ("Wi-Fi 2".to_string(), true)
    );
    // Explicit adapter name matches case-insensitively.
    assert_eq!(
      select_windows_adapter_candidate("ethernet", &parsed).unwrap(),
      ("Ethernet".to_string(), true)
    );

    // Disabled wireless adapter is discovered with `enabled == false` so rollback can re-enable it.
    let disabled_wifi = parse_windows_netsh_interfaces(
      "Admin State    State          Type             Interface Name\r\n\
       -------------------------------------------------------------------------\r\n\
       Disabled       Disconnected   Dedicated        Wi-Fi\r\n\
       Enabled        Connected      Dedicated        Ethernet\r\n",
    );
    assert_eq!(
      select_windows_adapter_candidate("auto", &disabled_wifi).unwrap(),
      ("Wi-Fi".to_string(), false)
    );

    // German localized netsh output with multi-word state "Nicht verbunden"
    // preserves clean Interface Name via header column offset.
    let german = "\r\n\
Verw.-Status   Status           Typ              Schnittstellenname\r\n\
-------------------------------------------------------------------------\r\n\
Aktiviert      Nicht verbunden  Dediziert        Ethernet\r\n\
Aktiviert      Verbunden        Dediziert        WLAN\r\n";
    let parsed_de = parse_windows_netsh_interfaces(german);
    assert_eq!(parsed_de.len(), 2);
    assert_eq!(parsed_de[0].name, "Ethernet");
    assert_eq!(parsed_de[0].state, WindowsAdapterState::Disconnected);
    assert_eq!(parsed_de[1].name, "WLAN");
    assert_eq!(parsed_de[1].state, WindowsAdapterState::Connected);
    assert_eq!(
      select_windows_adapter_candidate("auto", &parsed_de).unwrap(),
      ("WLAN".to_string(), true)
    );

    // Ethernet-only host with 'auto' skips vEthernet and selects connected Ethernet.
    let eth_only = parse_windows_netsh_interfaces(
      "Admin State    State          Type             Interface Name\n\
       -------------------------------------------------------------------------\n\
       Enabled        Connected      Dedicated        vEthernet (Default Switch)\n\
       Enabled        Connected      Dedicated        Ethernet 3\n",
    );
    assert_eq!(
      select_windows_adapter_candidate("auto", &eth_only).unwrap(),
      ("Ethernet 3".to_string(), true)
    );
    assert!(select_windows_adapter_candidate("Wi-Fi", &eth_only).is_err());
  }

  #[test]
  fn operation_hits_denied_policy_allows_windows_disk_tools_and_blocks_flag_or_destructive_paths() {
    let denied_cfg = DeniedPathsConfig::default();

    // Windows disk repair tools (DISM, chkdsk, chkntfs, sfc) must pass even
    // when tool name matches a subdirectory in CWD (e.g. `C:\Windows\System32\Dism`)
    // or uses bare volume root `C:`.
    assert!(!operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'DISM' '/Online /Cleanup-Image /RestoreHealth'",
      &denied_cfg
    ));
    assert!(!operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'chkdsk' 'C: /scan'",
      &denied_cfg
    ));
    assert!(!operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'chkntfs' '/c C:'",
      &denied_cfg
    ));
    assert!(!operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'chkntfs' '/x C:'",
      &denied_cfg
    ));
    assert!(!operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'sfc' '/scannow'",
      &denied_cfg
    ));

    // Destructive tools targeting bare roots (C: and D:-Z:), Windows `/Flag:Path`,
    // `-Flag:Path`, multi-colon DISM `/Source:wim:<path>:<idx>`, leading-space
    // flags, and malformed quotes MUST all fail closed.
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'del' 'C:'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'del' 'D:'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'icacls' 'C:\\Windows\\System32\\config\\SAM'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'DISM' '/Online /Source:C:\\Windows\\System32\\config\\SAM'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'DISM' '/Online -LogPath:C:\\Windows\\evil.log'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'DISM' '/Online /Source:wim:C:\\Boot:1'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'DISM' '/Online' ' /LogPath:C:\\Windows\\evil.log'",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'icacls' 'C:\\Program Files\\Sensitive' \"unterminated",
      &denied_cfg
    ));
    assert!(operation_hits_denied_policy(
      "RUN_SYSTEM_TOOL 'rm' '/etc/passwd'",
      &denied_cfg
    ));
    // Verify `extract_arg_path_candidates` + `is_denied_path` enforce the same
    // rules across `command_whitelist` directly.
    assert!(command_whitelist::policy().is_denied_path("D:"));
    assert!(
      command_whitelist::extract_arg_path_candidates("/Source:wim:C:\\Boot:1")
        .contains(&"C:\\Boot")
    );
    assert!(
      command_whitelist::extract_arg_path_candidates(" /LogPath:C:\\Windows\\evil.log")
        .contains(&"C:\\Windows\\evil.log")
    );
    #[cfg(unix)]
    {
      let tmp = tempfile::tempdir().unwrap();
      let link = tmp.path().join("a:");
      std::os::unix::fs::symlink("/etc/shadow", &link).unwrap();
      assert!(
        command_whitelist::policy().is_denied_path(&link.to_string_lossy()),
        "POSIX symlink named a: pointing to /etc/shadow must be denied"
      );
      assert!(
        command_whitelist::policy().is_denied_path("a:"),
        "bare drive token a: must be denied"
      );
    }
  }

  /// exact `READ_REGISTRY` value assertions (including space-containing
  /// Windows paths such as `Session Manager\Power\HiberbootEnabled`) pass
  /// `validate_plan_steps`, while sensitive hives (`HKLM\SAM\...`) fail closed.
  #[test]
  fn verify_read_registry_value_assertions_validate_and_block_sensitive_hives() {
    let safe_plan = justfixit_jfx::interpreter::JfxExecutionPlan::from_raw(&serde_json::json!({
      "execution": {
        "steps": [
          {
            "step": 1,
            "action": r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled' 'REG_DWORD' '0'",
            "on_fail": "ROLLBACK"
          },
          {
            "step": 2,
            "action": r"VERIFY READ_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled' == '0' ON_FAIL ROLLBACK",
            "on_fail": "ROLLBACK"
          }
        ]
      },
      "rollback": {
        "steps": [
          {
            "step": 1,
            "action": r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled' 'REG_DWORD' '1'",
            "on_fail": "LOG_WARNING"
          }
        ]
      },
      "verification": {
        "success_criteria": [
          r"READ_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled' == '0'"
        ]
      }
    }))
    .expect("safe READ_REGISTRY plan should parse");
    assert!(
      validate_plan_steps(&safe_plan.steps).is_ok(),
      "safe READ_REGISTRY value assertions with spaces must pass static validation"
    );

    let sensitive_plan =
      justfixit_jfx::interpreter::JfxExecutionPlan::from_raw(&serde_json::json!({
        "execution": {
          "steps": [
            {
              "step": 1,
              "action": r"VERIFY READ_REGISTRY 'HKLM\SAM\SAM\Domains\Account\F' == '0' ON_FAIL ROLLBACK",
              "on_fail": "ROLLBACK"
            }
          ]
        },
        "rollback": { "steps": [] }
      }))
      .expect("sensitive READ_REGISTRY plan parses before policy gate");
    assert!(
      validate_plan_steps(&sensitive_plan.steps).is_err(),
      "READ_REGISTRY inside VERIFY targeting HKLM\\SAM must fail closed"
    );

    // Also verify IF conditions and RHS comparisons reject sensitive registry reads.
    let rhs_sensitive =
      justfixit_jfx::interpreter::JfxExecutionPlan::from_raw(&serde_json::json!({
        "execution": {
          "steps": [
            {
              "step": 1,
              "action": r"IF '0' == READ_REGISTRY 'HKLM\SECURITY\Policy\Secrets'",
              "on_fail": "ABORT"
            },
            { "step": 2, "action": "END_IF" }
          ]
        },
        "rollback": { "steps": [] }
      }))
      .expect("sensitive IF plan parses before policy gate");
    assert!(
      validate_plan_steps(&rhs_sensitive.steps).is_err(),
      "READ_REGISTRY on RHS of IF targeting HKLM\\SECURITY must fail closed"
    );
  }

  #[test]
  fn bug027_copy_file_native_atomic_and_rejects_symlinks() {
    let dir = tempfile::TempDir::new().unwrap();
    let src = dir.path().join("source.conf");
    let dst = dir.path().join("dest.conf");
    std::fs::write(&src, b"key=value\n").unwrap();

    copy_file_native(&src, &dst).expect("copying regular file should succeed");
    assert_eq!(std::fs::read(&dst).unwrap(), b"key=value\n");

    // Ensure no leftover sibling `.jfx-copy-*.tmp` files remain after atomic rename
    let leftover: Vec<_> = std::fs::read_dir(dir.path())
      .unwrap()
      .filter_map(Result::ok)
      .filter(|e| e.file_name().to_string_lossy().contains(".jfx-copy-"))
      .collect();
    assert!(
      leftover.is_empty(),
      "atomic copy must not leave sibling temp files behind: {leftover:?}"
    );

    // Overwriting an existing regular destination succeeds atomically
    std::fs::write(&src, b"key=updated\n").unwrap();
    copy_file_native(&src, &dst).expect("atomic overwrite of regular destination should succeed");
    assert_eq!(std::fs::read(&dst).unwrap(), b"key=updated\n");

    #[cfg(unix)]
    {
      let victim = dir.path().join("victim.txt");
      std::fs::write(&victim, b"do-not-touch").unwrap();

      // Symlink destination must be rejected without modifying the symlink target
      let dst_link = dir.path().join("dst_link.conf");
      std::os::unix::fs::symlink(&victim, &dst_link).unwrap();
      let err = copy_file_native(&src, &dst_link).expect_err("symlink dst must be rejected");
      assert!(err.contains("symlink"), "got: {err}");
      assert_eq!(std::fs::read(&victim).unwrap(), b"do-not-touch");

      // Symlink source must be rejected
      let src_link = dir.path().join("src_link.conf");
      std::os::unix::fs::symlink(&src, &src_link).unwrap();
      let out2 = dir.path().join("out2.conf");
      let err_src = copy_file_native(&src_link, &out2).expect_err("symlink src must be rejected");
      assert!(err_src.contains("symlink"), "got: {err_src}");
      assert!(!out2.exists());
    }
  }

  #[tokio::test]
  async fn skip_malware_safe_failure_skips_rollback_steps_and_reports_not_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    std::fs::write(&src, b"simulated-malware").unwrap();
    let sentinel = dir.path().join("reintroduced_by_rollback.bin");
    let raw = serde_json::json!({
      "package_id": "com.justfixit.test.malware-cleanup.fix",
      "version": "1.0.0",
      "jfx_version": "1.0",
      "metadata": {
        "name": "Malware Cleanup Test",
        "platform": ["windows", "macos", "linux"]
      },
      "execution": {
        "steps": [
          { "step": 1, "op": "LOG 'step 1 cleaned artifact'", "on_fail": "ROLLBACK" },
          {
            "step": 2,
            "op": format!(
              "COPY_FILE '{}' '{}'",
              dir.path().join("does_not_exist.bin").display(),
              dir.path().join("dest.bin").display()
            ),
            "on_fail": "ROLLBACK"
          }
        ]
      },
      "rollback": {
        "steps": [
          {
            "step": 1,
            "op": format!("COPY_FILE '{}' '{}'", src.display(), sentinel.display())
          }
        ]
      }
    });
    let loaded = justfixit_jfx::LoadedPackage {
      package_id: "com.justfixit.test.malware-cleanup.fix".into(),
      version: "1.0.0".into(),
      jfx_version: "1.0".into(),
      raw,
    };
    let gates = ExecutionGates::none()
      .with_backup_scope(crate::agent::snapshot::BackupScope::SkipMalwareSafe);
    let outcome = execute_wire_package_gated(&loaded, &gates, false)
      .await
      .expect("runner should return structured ExecutionOutcome on step failure");

    assert!(
      !outcome.rolled_back,
      "SkipMalwareSafe must never falsely claim rolled_back=true"
    );
    assert_ne!(
      outcome.status,
      ExecutionStatus::RolledBack,
      "SkipMalwareSafe must never report ExecutionStatus::RolledBack"
    );
    assert_eq!(outcome.status, ExecutionStatus::PartialSuccess);
    assert!(outcome.undo_handle.is_none());
    assert!(
      !sentinel.exists(),
      "SkipMalwareSafe must NOT replay rollback_steps (would re-introduce malware)"
    );
  }

  #[tokio::test]
  async fn execute_single_operation_enforces_paired_transient_stop_service() {
    let translator = platform::detect_platform();
    let denied_cfg = DeniedPathsConfig::default();
    let mut changed_paths = Vec::new();
    let mut registry_undo = RegistryUndoLog::new();
    let empty = std::collections::HashSet::new();

    // Unpaired STOP_SERVICE on wuauserv MUST fail closed at runtime before touching SCM/translator.
    let err = execute_single_operation(
      &JfxOperation::StopService {
        name: "wuauserv".into(),
      },
      translator.as_ref(),
      &denied_cfg,
      &empty,
      Duration::from_secs(1),
      &mut changed_paths,
      &mut registry_undo,
    )
    .await
    .expect_err("unpaired STOP_SERVICE wuauserv must fail closed at runtime");
    assert!(
      err.contains("refusing to stop protected system service"),
      "got: {err}"
    );

    // Paired plan-level transient stops MUST clear the protected-service guard for `wuauserv`
    // while unconditionally critical services (`WinDefend`) still fail closed even if present.
    let mut paired = std::collections::HashSet::new();
    paired.insert("wuauserv".to_string());
    let defender_err = execute_single_operation(
      &JfxOperation::StopService {
        name: "WinDefend".into(),
      },
      translator.as_ref(),
      &denied_cfg,
      &paired,
      Duration::from_secs(1),
      &mut changed_paths,
      &mut registry_undo,
    )
    .await
    .expect_err("unconditionally critical WinDefend must still fail closed");
    assert!(
      defender_err.contains("refusing to stop protected system service"),
      "got: {defender_err}"
    );

    // Using a short 0s/non-Windows command or verifying guard passage on Windows: assert that if an
    // error happens on a non-Windows CI host for `wuauserv`, it is NEVER the protected-service guard.
    #[cfg(not(windows))]
    {
      let res = execute_single_operation(
        &JfxOperation::StopService {
          name: "wuauserv".into(),
        },
        translator.as_ref(),
        &denied_cfg,
        &paired,
        Duration::from_secs(1),
        &mut changed_paths,
        &mut registry_undo,
      )
      .await;
      if let Err(e) = res {
        assert!(
          !e.contains("refusing to stop protected system service"),
          "paired wuauserv must not be rejected by runtime protected-service guard: {e}"
        );
      }
    }
  }

  #[tokio::test]
  async fn bare_var_truthiness_and_if_rollback_materialization() {
    let mut vars = BTreeMap::new();
    vars.insert("prev_reg_zero".to_string(), "0".to_string());
    vars.insert("prev_reg_false".to_string(), "false".to_string());
    vars.insert("prev_reg_empty".to_string(), String::new());

    let translator = platform::detect_platform();
    let denied_cfg = DeniedPathsConfig::default();
    assert!(
      evaluate_condition("$prev_reg_zero", &vars, translator.as_ref(), &denied_cfg).await,
      "captured DWORD '0' must be truthy for IF $prev_reg_<idx>"
    );
    assert!(
      evaluate_condition("$prev_reg_false", &vars, translator.as_ref(), &denied_cfg).await,
      "captured 'false' string must be truthy for IF $prev_reg_<idx>"
    );
    assert!(
      !evaluate_condition("$prev_reg_empty", &vars, translator.as_ref(), &denied_cfg).await,
      "empty variable must evaluate false"
    );
    assert!(
      !evaluate_condition("$prev_reg_missing", &vars, translator.as_ref(), &denied_cfg).await,
      "unset variable must evaluate false"
    );

    assert_eq!(
      materialize_rollback_step_op("IF $prev_reg_zero", &vars),
      "IF true"
    );
    assert_eq!(
      materialize_rollback_step_op("IF $prev_reg_missing", &vars),
      "IF false"
    );
    assert_eq!(materialize_rollback_step_op("END_IF", &vars), "END_IF");
    assert_eq!(
      materialize_rollback_step_op("IF CHECK_FILE exists '/tmp/example.bak' == false", &vars),
      "IF CHECK_FILE exists '/tmp/example.bak' == false"
    );
  }

  #[tokio::test]
  async fn pre_flight_backup_targets_transient_stops_log_and_verify_behave_fail_closed() {
    #[cfg(windows)]
    let preflight_target = "C:\\Temp\\pre-flight-target.txt";
    #[cfg(not(windows))]
    let preflight_target = "/tmp/pre-flight-target.txt";
    #[cfg(windows)]
    let verify_missing_target = "C:\\Temp\\does-not-exist-preflight-verify.txt";
    #[cfg(not(windows))]
    let verify_missing_target = "/tmp/does-not-exist-preflight-verify.txt";

    let raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.test.preflight-parity",
      "version": "1.0.0",
      "execution": {
        "pre_flight": [
          { "step": 1, "op": format!("DELETE_FILE '{preflight_target}'"), "on_fail": "CONTINUE" }
        ],
        "steps": [
          { "step": 1, "op": "LOG 'main'", "on_fail": "ABORT" }
        ]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'rb'", "on_fail": "LOG_WARNING" }] }
    });
    let plan = JfxExecutionPlan::from_raw(&raw).expect("valid plan");
    let targets = extract_wire_backup_targets_from_plan(&plan);
    assert!(
      targets.iter().any(|t| t.contains("pre-flight-target.txt")),
      "extract_wire_backup_targets_from_plan must include pre_flight paths, got: {targets:?}"
    );

    // Unpaired STOP_SERVICE cryptsvc in pre_flight must NOT grant transient stop allowance.
    let unpaired_raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.test.preflight-cryptsvc",
      "version": "1.0.0",
      "execution": {
        "pre_flight": [
          { "step": 1, "op": "STOP_SERVICE 'cryptsvc'", "on_fail": "ABORT" }
        ],
        "steps": [
          { "step": 1, "op": "LOG 'main'", "on_fail": "ABORT" }
        ]
      },
      "rollback": { "steps": [{ "step": 1, "op": "START_SERVICE 'cryptsvc'", "on_fail": "LOG_WARNING" }] }
    });
    let unpaired_plan = JfxExecutionPlan::from_raw(&unpaired_raw).expect("valid plan");
    let combined: Vec<JfxStep> = unpaired_plan
      .pre_flight
      .iter()
      .chain(unpaired_plan.steps.iter())
      .cloned()
      .collect();
    assert_eq!(
      allowed_transient_stop_services_for_plan(&combined, &unpaired_plan.rollback_steps).len(),
      0,
      "unpaired STOP_SERVICE cryptsvc in pre_flight must fail closed"
    );

    // LOG (with quote/space-bearing $var) and VERIFY (with inner quotes & ON_FAIL CONTINUE)
    let loaded =
      loaded_from_steps(serde_json::json!([{ "step": 1, "op": "LOG 'main'", "on_fail": "ABORT" }]));
    let translator = platform::detect_platform();
    let denied_cfg = DeniedPathsConfig::default();
    let allowed = std::collections::HashSet::new();
    let mut vars = BTreeMap::from([("note".to_string(), "quote 'hello' world".to_string())]);
    let mut changed = Vec::new();
    let mut reg_undo = RegistryUndoLog::new();
    let pf = vec![
      JfxStep {
        step: 1,
        op: "LOG 'Note: $note' → $captured_note".into(),
        on_fail: Some("CONTINUE".into()),
        timeout_seconds: None,
        verify: None,
      },
      JfxStep {
        step: 2,
        op: format!("VERIFY CHECK_FILE exists '{verify_missing_target}' ON_FAIL CONTINUE"),
        on_fail: Some("CONTINUE".into()),
        timeout_seconds: None,
        verify: None,
      },
    ];
    execute_pre_flight_steps(
      &loaded,
      &pf,
      &allowed,
      translator.as_ref(),
      &denied_cfg,
      &mut vars,
      &mut changed,
      &mut reg_undo,
    )
    .await
    .expect("LOG with quoted $var and VERIFY ON_FAIL CONTINUE should pass in pre_flight");
    assert_eq!(
      vars.get("captured_note").map(String::as_str),
      Some("Note: quote 'hello' world")
    );
  }

  #[test]
  fn set_registry_space_value_resolves_for_execution_and_undo_materialization() {
    let vars = BTreeMap::from([("prev_reg_1".to_string(), "Program Files".to_string())]);
    let raw = "SET_REGISTRY 'HKCU\\Software\\TestApp' 'InstallRoot' '$prev_reg_1'";
    let (_, parsed) = resolve_operation_for_execution(raw, &vars, true).expect("resolved op");
    assert_eq!(
      parsed.operation,
      JfxOperation::SetRegistry {
        path: "HKCU\\Software\\TestApp".into(),
        key: "InstallRoot".into(),
        value: "Program Files".into(),
      }
    );
    let materialized = materialize_rollback_step_op(raw, &vars);
    assert_eq!(
      materialized,
      "SET_REGISTRY 'HKCU\\Software\\TestApp' 'InstallRoot' 'Program Files'"
    );
  }
}
