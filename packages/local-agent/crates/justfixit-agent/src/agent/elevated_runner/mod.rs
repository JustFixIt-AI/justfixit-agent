//! Phase 1A/1B: Elevated Signed-Package Execution & Split-Transaction Orchestration.
//!
//! Eliminates per-step UAC / `osascript` prompt fatigue on multi-step system
//! repairs while unlocking real Windows 11 WMI VSS Shadow Copies and macOS APFS
//! local snapshots during elevated execution:
//!
//! - **Split-privilege safety (`planner`):** Packages that touch per-user
//!   profile paths (`%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%USERNAME%`,
//!   `HKCU`, `~`, `$HOME`, `/Users/...`, browser/temp caches, or macOS Homebrew)
//!   stay inside the unprivileged user agent so elevated execution never mutates
//!   `systemprofile`, `/var/root`, or `HKEY_USERS\.DEFAULT`. Mixed packages run
//!   through `plan_split_transactions` with exact single-`SystemBatch` slicing.
//! - **Zero-TOCTOU pinned I/O (`pinned_io`):** Uses `openat`/`O_NOFOLLOW`/`fstat`
//!   on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` on
//!   Windows for `--execute-signed-package` staging files.
//! - **Fail-closed kill switches (`kill_switch`):** Enforces BOTH machine-wide
//!   and caller-identity kill switches (`ProfileList` on Windows, `getpwuid_r`
//!   on Unix) with zero unauthenticated override over IPC.
//! - **Zero-prompt preference & anti-recursion:** Prefers the Phase 1B
//!   privileged helper service (`helper_ipc`) before falling back to Phase 1A
//!   one-shot `--execute-signed-package`, and executes elevated children with
//!   `allow_elevation_delegation = false` so recursion is impossible.

mod kill_switch;
mod pinned_io;
mod planner;
#[cfg(test)]
mod tests;

use std::path::Path;
#[cfg(any(windows, target_os = "macos"))]
use std::path::PathBuf;

use justfixit_jfx::LoadedPackage;
use justfixit_jfx::interpreter::JfxExecutionPlan;
use subtle::ConstantTimeEq;
use tracing::{info, warn};
#[cfg(any(windows, target_os = "macos"))]
use uuid::Uuid;

use crate::ExecutionOutcome;
use crate::agent::executor::{ConsentGate, ExecutionGates, ExecutorError};
use crate::agent::jfx_runner;
#[cfg(any(windows, target_os = "macos"))]
use crate::fix::privilege::PrivilegeError;
use crate::fix::privilege::PrivilegeEscalation;

use kill_switch::check_elevated_kill_switches;
pub(crate) use kill_switch::check_helper_kill_switches;
#[cfg(unix)]
pub(crate) use pinned_io::unix_pinned;
#[cfg(windows)]
use pinned_io::windows_pinned;
use pinned_io::{read_regular_file_bounded, write_new_file_strict};
pub use planner::{
  ElevationProfile, TransactionSegment, analyze_elevation_profile, plan_split_transactions,
  validate_and_slice_signed_plan,
};

/// Maximum signed JFX package size (2 MiB) accepted by the elevated child.
const MAX_SIGNED_PACKAGE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum serialized `ExecutionOutcome` JSON size (4 MiB) read back from the
/// elevated child.
#[cfg(any(windows, target_os = "macos"))]
const MAX_RESULT_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Shared verified execution core used by BOTH Phase 1A (`--execute-signed-package`)
/// and Phase 1B (`helper_ipc` privileged helper service).
pub(crate) async fn execute_signed_package_bytes_with_key(
  bytes: &[u8],
  expected_content_hash: &str,
  step_indices: Option<&[usize]>,
  trusted_pubkey_hex: &str,
  undo_ctx: jfx_runner::UndoContext,
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<ExecutionOutcome, String> {
  if !PrivilegeEscalation::is_valid_sha256_content_hash(expected_content_hash) {
    return Err("invalid --expected-content-hash format".into());
  }
  if bytes.len() as u64 > MAX_SIGNED_PACKAGE_BYTES {
    return Err(format!(
      "signed JFX package exceeds maximum size ({MAX_SIGNED_PACKAGE_BYTES} bytes)"
    ));
  }

  #[cfg(unix)]
  let home_ks = check_helper_kill_switches(caller_uid)?;
  #[cfg(windows)]
  let home_ks = check_helper_kill_switches(caller_sid)?;
  #[cfg(not(any(unix, windows)))]
  let home_ks = check_helper_kill_switches()?;

  let loaded = justfixit_jfx::load_verified(bytes, trusted_pubkey_hex)
    .map_err(|e| format!("Ed25519 signature verification failed: {e}"))?;

  // Constant-time content_hash binding defeats package-substitution TOCTOU.
  let recomputed_hash = justfixit_jfx::recompute_content_hash(&loaded.raw)
    .map_err(|e| format!("failed to recompute canonical content_hash: {e}"))?;
  if !bool::from(
    recomputed_hash
      .as_bytes()
      .ct_eq(expected_content_hash.as_bytes()),
  ) {
    return Err(
      "signed package content_hash does not match --expected-content-hash (package substitution blocked)"
        .into(),
    );
  }

  let full_plan = JfxExecutionPlan::from_raw(&loaded.raw)
    .map_err(|e| format!("failed to parse execution plan: {e}"))?;

  let exec_plan = match step_indices {
    Some(indices) => validate_and_slice_signed_plan(&full_plan, indices)?,
    None => {
      let profile = analyze_elevation_profile(&full_plan);
      if !profile.is_pure_system_elevatable() {
        return Err(format!(
          "refusing elevated execution: package '{}' is not pure-system elevatable ({profile:?})",
          loaded.package_id
        ));
      }
      full_plan
    }
  };

  let gates = ExecutionGates::new(Some(home_ks), ConsentGate::NotRequired);

  info!(
    package_id = %loaded.package_id,
    version = %loaded.version,
    elevated = PrivilegeEscalation::is_process_elevated(),
    sliced = step_indices.is_some(),
    "executing verified signed JFX package in privileged runner"
  );

  // `allow_elevation_delegation = false` guarantees zero recursive re-elevation.
  jfx_runner::execute_wire_package_plan_with_undo_context(
    &loaded, &exec_plan, &gates, false, false, undo_ctx,
  )
  .await
  .map_err(|e| format!("signed package execution failed: {e}"))
}

/// Elevated child entrypoint:
/// `--execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <json> [--steps <csv>]`.
pub async fn execute_signed_package_file(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_file_with_steps(pkg_path, expected_content_hash, result_out, None).await
}

/// Elevated child entrypoint with optional 1-based pure-system `step_indices` slice.
pub async fn execute_signed_package_file_with_steps(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  step_indices: Option<&[usize]>,
) -> Result<ExecutionOutcome, String> {
  let trusted_key = justfixit_jfx::trust::resolve_trusted_key()
    .ok_or_else(|| "no trusted Ed25519 signing key configured; refusing execution".to_string())?;
  execute_signed_package_file_with_key(
    pkg_path,
    expected_content_hash,
    result_out,
    step_indices,
    &trusted_key,
  )
  .await
}

/// Dev/test-only entrypoint parameterized by `trusted_pubkey_hex` so integration
/// tests can verify full Ed25519 sign -> verify -> hash-bind -> profile-check ->
/// execute round-trips without mutating process-wide environment variables.
/// Compiled out of release builds.
#[cfg(any(test, feature = "dev"))]
#[doc(hidden)]
pub async fn execute_signed_package_file_with_key_for_test(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  trusted_pubkey_hex: &str,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_file_with_key(
    pkg_path,
    expected_content_hash,
    result_out,
    None,
    trusted_pubkey_hex,
  )
  .await
}

/// Inner implementation parameterized by `trusted_pubkey_hex` and optional `step_indices`.
async fn execute_signed_package_file_with_key(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  step_indices: Option<&[usize]>,
  trusted_pubkey_hex: &str,
) -> Result<ExecutionOutcome, String> {
  if !PrivilegeEscalation::is_valid_sha256_content_hash(expected_content_hash) {
    return Err("invalid --expected-content-hash format".into());
  }

  // 1. Pre-validate `result_out` BEFORE reading/executing anything so an invalid
  //    or pre-existing output path never causes OS mutations before failing.
  #[cfg(unix)]
  let staging_owner_uid = unix_pinned::prevalidate_result_out(result_out)?;
  #[cfg(windows)]
  windows_pinned::prevalidate_result_out(result_out)?;

  // 2. Enforce machine-wide + invoking-user + current-user kill switches fail-closed
  //    BEFORE reading the staged package.
  #[cfg(unix)]
  let _ = check_elevated_kill_switches(staging_owner_uid)?;
  #[cfg(not(unix))]
  let _ = check_elevated_kill_switches()?;

  // 3. Read bounded regular non-reparse package file and execute through shared verified core.
  let bytes = read_regular_file_bounded(pkg_path, MAX_SIGNED_PACKAGE_BYTES, "signed JFX package")?;
  #[cfg(unix)]
  let outcome = execute_signed_package_bytes_with_key(
    &bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkey_hex,
    jfx_runner::UndoContext::default(),
    Some(staging_owner_uid),
  )
  .await?;
  #[cfg(windows)]
  let outcome = execute_signed_package_bytes_with_key(
    &bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkey_hex,
    jfx_runner::UndoContext::default(),
    None,
  )
  .await?;
  #[cfg(not(any(unix, windows)))]
  let outcome = execute_signed_package_bytes_with_key(
    &bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkey_hex,
    jfx_runner::UndoContext::default(),
  )
  .await?;

  let serialized = serde_json::to_vec_pretty(&outcome)
    .map_err(|e| format!("failed to serialize ExecutionOutcome: {e}"))?;
  write_new_file_strict(result_out, &serialized, "result output")?;

  Ok(outcome)
}

/// RAII cleanup guard for per-invocation elevated staging directories.
#[cfg(any(windows, target_os = "macos"))]
struct StagingDirGuard(PathBuf);

#[cfg(any(windows, target_os = "macos"))]
impl Drop for StagingDirGuard {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

#[cfg(any(windows, target_os = "macos"))]
fn create_private_staging_dir() -> Result<StagingDirGuard, String> {
  let root = dirs::data_local_dir()
    .or_else(dirs::home_dir)
    .ok_or_else(|| "cannot locate local app data directory for elevated staging".to_string())?;
  let base = root.join("JustFixIt").join("elevated-runs");

  // Validate existing ancestors BEFORE creating directories so we never
  // create a directory through a pre-existing symlink or NTFS junction.
  #[cfg(unix)]
  {
    let mut existing = root.as_path();
    while !existing.exists() {
      let Some(parent) = existing.parent() else {
        break;
      };
      existing = parent;
    }
    let _ = unix_pinned::open_pinned_dir_no_symlink(existing, "elevated staging root")?;
  }
  #[cfg(windows)]
  {
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(&root) {
      return Err(format!(
        "refusing elevated staging root with symlink/reparse ancestor: {}",
        root.display()
      ));
    }
  }

  crate::comms::ipc_server::ensure_private_dir_for_elevation(&base).map_err(|e| {
    format!(
      "failed to secure elevated staging root '{}': {e}",
      base.display()
    )
  })?;

  // Re-verify `base` itself has zero symlinks/reparse points after creation.
  #[cfg(unix)]
  let _ = unix_pinned::open_pinned_dir_no_symlink(&base, "elevated staging root")?;
  #[cfg(windows)]
  if !PrivilegeEscalation::verify_non_reparse_directory_chain(&base) {
    return Err(format!(
      "refusing symlink/reparse elevated staging root '{}'",
      base.display()
    ));
  }

  let run_dir = base.join(format!("run-{}", Uuid::new_v4()));
  #[cfg(unix)]
  {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
      .mode(0o700)
      .create(&run_dir)
      .map_err(|e| format!("failed to create staging dir '{}': {e}", run_dir.display()))?;
  }
  #[cfg(not(unix))]
  {
    std::fs::create_dir(&run_dir)
      .map_err(|e| format!("failed to create staging dir '{}': {e}", run_dir.display()))?;
  }
  // Construct the RAII guard immediately so any subsequent error cleans up `run_dir`.
  #[cfg_attr(not(unix), allow(unused_mut))]
  let mut guard = StagingDirGuard(run_dir);
  crate::comms::ipc_server::ensure_private_dir_for_elevation(&guard.0)
    .map_err(|e| format!("failed to apply private ACL to staging dir: {e}"))?;

  #[cfg(unix)]
  if let Ok(canon) = std::fs::canonicalize(&guard.0) {
    guard.0 = canon;
  }
  #[cfg(not(unix))]
  if !PrivilegeEscalation::verify_non_reparse_directory_chain(&guard.0) {
    return Err(format!(
      "refusing staging dir with reparse ancestor: {}",
      guard.0.display()
    ));
  }

  Ok(guard)
}

/// Verify that `loaded` is production-signed under the compiled-in trust anchor
/// and within `MAX_SIGNED_PACKAGE_BYTES`, returning `(pkg_bytes, expected_hash)`.
fn prepare_verified_delegation_payload(loaded: &LoadedPackage) -> Option<(Vec<u8>, String)> {
  // In dev/debug builds on macOS, `osascript` strips user environment
  // variables (including `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`), so only
  // delegate when the package verifies under the compiled-in trust anchor.
  let trusted_key = {
    #[cfg(all(target_os = "macos", any(debug_assertions, test)))]
    {
      let resolved = justfixit_jfx::trust::resolve_trusted_key()?;
      let default_key = justfixit_jfx::trust::default_trusted_key_hex();
      if resolved != default_key {
        return None;
      }
      resolved
    }
    #[cfg(not(all(target_os = "macos", any(debug_assertions, test))))]
    {
      justfixit_jfx::trust::resolve_trusted_key()?
    }
  };

  let pkg_bytes = serde_json::to_vec_pretty(&loaded.raw).ok()?;
  if pkg_bytes.len() as u64 > MAX_SIGNED_PACKAGE_BYTES {
    warn!(
      package_id = %loaded.package_id,
      bytes = pkg_bytes.len(),
      "signed package exceeds elevated delegation size budget; staying in-process"
    );
    return None;
  }
  if justfixit_jfx::load_verified(&pkg_bytes, &trusted_key).is_err() {
    return None;
  }
  let expected_hash = justfixit_jfx::recompute_content_hash(&loaded.raw).ok()?;
  if !PrivilegeEscalation::is_valid_sha256_content_hash(&expected_hash) {
    return None;
  }
  Some((pkg_bytes, expected_hash))
}

/// Phase 1A fallback: stage verified `pkg_bytes` in a private non-reparse dir
/// and run ONE elevated `--execute-signed-package` invocation (optionally
/// scoped to `step_indices` via `--steps`).
#[cfg(any(windows, target_os = "macos"))]
async fn delegate_via_one_shot_child(
  package_id: &str,
  pkg_bytes: &[u8],
  expected_hash: String,
  step_indices: Option<&[usize]>,
) -> Option<Result<ExecutionOutcome, ExecutorError>> {
  let staging = match create_private_staging_dir() {
    Ok(s) => s,
    Err(e) => {
      warn!(error = %e, "elevated staging dir setup failed; falling back to in-process execution");
      return None;
    }
  };

  let pkg_path = staging.0.join("package.jfx");
  let result_out = staging.0.join("result.json");
  if let Err(e) = write_new_file_strict(&pkg_path, pkg_bytes, "staged signed package") {
    warn!(error = %e, "failed to stage signed package for one-shot elevation");
    return Some(Err(ExecutorError::StepFailed {
      step: 0,
      message: e,
    }));
  }

  let mut args = vec![
    "--execute-signed-package".to_string(),
    pkg_path.to_string_lossy().into_owned(),
    "--expected-content-hash".to_string(),
    expected_hash,
    "--result-out".to_string(),
    result_out.to_string_lossy().into_owned(),
  ];
  if let Some(steps) = step_indices {
    let csv = steps
      .iter()
      .map(usize::to_string)
      .collect::<Vec<_>>()
      .join(",");
    args.push("--steps".to_string());
    args.push(csv);
  }

  match PrivilegeEscalation::execute_self_elevated(
    &args,
    &format!("Run certified repair {package_id}"),
  )
  .await
  {
    Ok(_) => match read_regular_file_bounded(&result_out, MAX_RESULT_JSON_BYTES, "result output")
      .and_then(|bytes| {
        serde_json::from_slice::<ExecutionOutcome>(&bytes)
          .map_err(|e| format!("invalid ExecutionOutcome JSON from elevated child: {e}"))
      }) {
      Ok(outcome) => Some(Ok(outcome)),
      Err(e) => Some(Err(ExecutorError::StepFailed {
        step: 0,
        message: e,
      })),
    },
    Err(PrivilegeError::UserCancelled) => Some(Err(ExecutorError::StepFailed {
      step: 0,
      message: "user cancelled admin authorization".to_string(),
    })),
    Err(e) => {
      if let Ok(bytes) =
        read_regular_file_bounded(&result_out, MAX_RESULT_JSON_BYTES, "result output")
        && let Ok(outcome) = serde_json::from_slice::<ExecutionOutcome>(&bytes)
      {
        return Some(Ok(outcome));
      }
      Some(Err(ExecutorError::StepFailed {
        step: 0,
        message: format!("elevated signed-package runner failed: {e}"),
      }))
    }
  }
}

/// Attempt to delegate a pure-system, production-signed Wire JFX package:
/// 1. **Phase 1B Privileged Helper** (`\\.\pipe\justfixit-helper-system` /
///    `/var/run/justfixit/helper.sock`) — **0 prompts** when installed.
/// 2. **Phase 1A One-Shot Elevated Child** (`--execute-signed-package`) —
///    **1 prompt** total on portable installs with trusted install dir.
///
/// Returns `None` when delegation is not applicable so the caller proceeds
/// normally in-process.
pub async fn try_delegate_elevated_execution(
  loaded: &LoadedPackage,
  plan: &JfxExecutionPlan,
) -> Option<Result<ExecutionOutcome, ExecutorError>> {
  if PrivilegeEscalation::is_process_elevated() {
    return None;
  }
  if std::env::var("JUSTFIXIT_DISABLE_ELEVATED_DELEGATION")
    .ok()
    .as_deref()
    .map(str::trim)
    == Some("1")
  {
    return None;
  }

  let profile = analyze_elevation_profile(plan);
  if !profile.is_pure_system_elevatable() {
    return None;
  }

  let (pkg_bytes, expected_hash) = prepare_verified_delegation_payload(loaded)?;

  // 1. Phase 1B: Try the installed Privileged Helper first (0 UAC / 0 macOS prompts).
  if let Some(helper) = crate::agent::helper_ipc::HelperClient::system()
    && helper.is_available().await
  {
    let pkg_json = String::from_utf8(pkg_bytes).ok()?;
    info!(
      package_id = %loaded.package_id,
      admin_steps = profile.admin_steps,
      "delegating pure-system signed JFX package to installed privileged helper (0 prompts)"
    );
    return Some(
      helper
        .execute_signed_package(pkg_json, expected_hash, None)
        .await
        .map_err(|message| ExecutorError::StepFailed { step: 0, message }),
    );
  }

  // 2. Phase 1A fallback: one-shot elevated child (Windows / macOS only).
  #[cfg(not(any(windows, target_os = "macos")))]
  {
    let _ = (pkg_bytes, expected_hash);
    None
  }
  #[cfg(any(windows, target_os = "macos"))]
  {
    let current_exe = std::env::current_exe().ok()?;
    if !PrivilegeEscalation::is_trusted_self_elevation_exe(&current_exe) {
      if PrivilegeEscalation::is_agent_self_executable(&current_exe) {
        warn!(
          exe = %current_exe.display(),
          "agent install directory is not admin/root-protected; falling back to in-process per-step elevation"
        );
      }
      return None;
    }

    info!(
      package_id = %loaded.package_id,
      admin_steps = profile.admin_steps,
      "delegating pure-system signed JFX package to single elevated child process"
    );
    delegate_via_one_shot_child(&loaded.package_id, &pkg_bytes, expected_hash, None).await
  }
}

/// Roll back all previously completed split-transaction segments in reverse
/// order. Returns `true` iff every segment with an undo handle rolled back cleanly.
async fn rollback_completed_segments(
  completed: &[String],
  helper: Option<&crate::agent::helper_ipc::HelperClient>,
) -> bool {
  let mut all_ok = true;
  let user_base = dirs::home_dir().map(|h| h.join(".justfixit"));
  for handle in completed.iter().rev() {
    if let Some(sys_handle) = handle.strip_prefix(crate::agent::helper_ipc::SYS_UNDO_PREFIX) {
      if let Some(h) = helper {
        if let Err(e) = h.rollback_by_handle(sys_handle.to_string()).await {
          warn!(handle = %handle, error = %e, "split-transaction rollback failed for system segment");
          all_ok = false;
        }
      } else {
        warn!(handle = %handle, "split-transaction rollback cannot reach system helper");
        all_ok = false;
      }
    } else if let Some(ref base) = user_base {
      let use_snap = !crate::fix::file_undo::system_snapshots_disabled();
      let record = crate::fix::file_undo::lookup(base, handle);
      let snap_id = record
        .as_ref()
        .and_then(|r| r.system_snapshot.clone())
        .unwrap_or_else(|| handle.clone());
      // Derive filesystem-only paths from the authoritative UndoRecord, stripping
      // synthetic `registry:` entries that VSS restore rejects.
      let fs_paths: Vec<String> = record
        .as_ref()
        .map(|r| {
          r.changed_paths
            .iter()
            .filter(|p| !p.starts_with("registry:"))
            .cloned()
            .collect()
        })
        .unwrap_or_default();
      let has_file_backup = record.as_ref().is_some_and(|r| !r.session_path.is_empty());
      let res = crate::fix::file_undo::manual_undo_with_steps(
        base,
        handle,
        use_snap,
        || async {
          if record.is_some() && fs_paths.is_empty() && !has_file_backup {
            return Ok(());
          }
          crate::platform::rollback_snapshot(&snap_id, &fs_paths)
            .await
            .map_err(|e| e.to_string())
        },
        |steps| async move { crate::agent::jfx_runner::execute_rollback_step_ops(&steps).await },
      )
      .await;
      if let Err(e) = res {
        warn!(handle = %handle, error = %e, "split-transaction rollback failed for user segment");
        all_ok = false;
      }
    } else {
      all_ok = false;
    }
  }
  all_ok
}

/// Phase 1B mixed user-profile + system split-transaction orchestrator.
///
/// Runs `UserLocal` segments in the unprivileged user agent session (so
/// `%APPDATA%`/`%TEMP%`/`HKCU`/`~/Library` target the customer's profile) and
/// batches the single `SystemBatch` segment into ONE Privileged Helper request
/// (**0 prompts**) or ONE Phase 1A `--execute-signed-package --steps` child
/// (**1 prompt**), then evaluates `plan.verify_criteria`. On any mid-fix or
/// post-verify failure, rolls back all previously completed segments in reverse
/// order.
///
/// Returns `None` if the package is not safely splittable or neither the
/// privileged helper nor trusted self-elevation is available.
pub async fn try_execute_split_transactions(
  loaded: &LoadedPackage,
  plan: &JfxExecutionPlan,
  gates: &ExecutionGates,
) -> Option<Result<ExecutionOutcome, ExecutorError>> {
  if PrivilegeEscalation::is_process_elevated() {
    return None;
  }
  if std::env::var("JUSTFIXIT_DISABLE_ELEVATED_DELEGATION")
    .ok()
    .as_deref()
    .map(str::trim)
    == Some("1")
  {
    return None;
  }

  let segments = plan_split_transactions(plan)?;
  let (pkg_bytes, expected_hash) = prepare_verified_delegation_payload(loaded)?;

  let helper = crate::agent::helper_ipc::HelperClient::system();
  let helper_ready = match &helper {
    Some(h) => h.is_available().await,
    None => false,
  };

  #[cfg(any(windows, target_os = "macos"))]
  let can_one_shot = std::env::current_exe()
    .ok()
    .is_some_and(|p| PrivilegeEscalation::is_trusted_self_elevation_exe(&p));
  #[cfg(not(any(windows, target_os = "macos")))]
  let can_one_shot = false;

  if !helper_ready && !can_one_shot {
    return None;
  }

  info!(
    package_id = %loaded.package_id,
    segments = segments.len(),
    via_helper = helper_ready,
    "executing mixed user+system signed JFX package via split transactions"
  );

  let started_at = chrono::Utc::now();
  let steps_total = plan.steps.len() as u32;
  let mut steps_completed = 0u32;
  let mut all_changed_paths: Vec<String> = Vec::new();
  let mut completed_undo_handles: Vec<String> = Vec::new();
  let mut first_health_before = None;
  let mut last_health_after = None;
  let mut last_pkg_uuid = None;

  for segment in segments {
    let seg_res: Result<ExecutionOutcome, ExecutorError> = match segment {
      TransactionSegment::UserLocal(indices) => {
        let local_steps: Vec<_> = indices.iter().map(|&i| plan.steps[i - 1].clone()).collect();
        let local_plan = JfxExecutionPlan {
          package_id: plan.package_id.clone(),
          steps: local_steps,
          rollback_steps: Vec::new(),
          verify_criteria: Vec::new(),
        };
        Box::pin(jfx_runner::execute_wire_package_plan_inner(
          loaded,
          &local_plan,
          gates,
          false,
          false,
        ))
        .await
      }
      TransactionSegment::SystemBatch(indices) => {
        if helper_ready && let Some(ref h) = helper {
          let Ok(pkg_json) = String::from_utf8(pkg_bytes.clone()) else {
            return Some(Err(ExecutorError::StepFailed {
              step: 0,
              message: "signed package payload is not valid UTF-8".into(),
            }));
          };
          h.execute_signed_package(pkg_json, expected_hash.clone(), Some(indices))
            .await
            .map_err(|message| ExecutorError::StepFailed { step: 0, message })
        } else {
          #[cfg(any(windows, target_os = "macos"))]
          {
            match delegate_via_one_shot_child(
              &loaded.package_id,
              &pkg_bytes,
              expected_hash.clone(),
              Some(&indices),
            )
            .await
            {
              Some(res) => res,
              None => Err(ExecutorError::StepFailed {
                step: 0,
                message: "elevated batch staging failed during split-transaction execution".into(),
              }),
            }
          }
          #[cfg(not(any(windows, target_os = "macos")))]
          {
            let _ = indices;
            Err(ExecutorError::StepFailed {
              step: 0,
              message: "privileged helper unavailable during split-transaction execution".into(),
            })
          }
        }
      }
    };

    match seg_res {
      Ok(mut out) => {
        if first_health_before.is_none() {
          first_health_before = Some(out.health_before);
        }
        last_health_after = Some(out.health_after);
        last_pkg_uuid = Some(out.package_id);
        steps_completed = steps_completed.saturating_add(out.steps_completed);
        all_changed_paths.append(&mut out.changed_paths);
        if out.status != crate::ExecutionStatus::Success {
          let prior_rb_ok = rollback_completed_segments(
            &completed_undo_handles,
            helper_ready.then_some(helper.as_ref()).flatten(),
          )
          .await;
          let full_rolled_back = out.rolled_back && prior_rb_ok;
          let final_status = if full_rolled_back {
            crate::ExecutionStatus::RolledBack
          } else if steps_completed > 0 {
            crate::ExecutionStatus::PartialSuccess
          } else {
            crate::ExecutionStatus::Failed
          };
          return Some(Ok(ExecutionOutcome {
            package_id: out.package_id,
            started_at,
            completed_at: chrono::Utc::now(),
            status: final_status,
            steps_completed,
            steps_total,
            error: out.error,
            health_before: first_health_before.unwrap_or(out.health_before),
            health_after: out.health_after,
            rolled_back: full_rolled_back,
            changed_paths: all_changed_paths,
            undo_handle: None,
          }));
        }
        if let Some(h) = out.undo_handle {
          completed_undo_handles.push(h);
        }
      }
      Err(err) => {
        let _ = rollback_completed_segments(
          &completed_undo_handles,
          helper_ready.then_some(helper.as_ref()).flatten(),
        )
        .await;
        return Some(Err(err));
      }
    }
  }

  // Evaluate the full package's `verify_criteria` after all segments finish;
  // roll back all completed segments if post-fix verification fails.
  if !plan.verify_criteria.is_empty()
    && let Err(verify_err) = jfx_runner::evaluate_plan_verify_criteria(&plan.verify_criteria).await
  {
    warn!(
      package_id = %loaded.package_id,
      error = %verify_err,
      "split-transaction post-fix verification failed; rolling back completed segments"
    );
    let rb_ok = rollback_completed_segments(
      &completed_undo_handles,
      helper_ready.then_some(helper.as_ref()).flatten(),
    )
    .await;
    let health_before = first_health_before.unwrap_or_default();
    let health_after = last_health_after.unwrap_or(health_before);
    return Some(Ok(ExecutionOutcome {
      package_id: last_pkg_uuid.unwrap_or_else(uuid::Uuid::new_v4),
      started_at,
      completed_at: chrono::Utc::now(),
      status: if rb_ok {
        crate::ExecutionStatus::RolledBack
      } else {
        crate::ExecutionStatus::PartialSuccess
      },
      steps_completed,
      steps_total,
      error: Some(format!("post-fix verification failed: {verify_err}")),
      health_before,
      health_after,
      rolled_back: rb_ok,
      changed_paths: all_changed_paths,
      undo_handle: None,
    }));
  }

  let health_before = first_health_before.unwrap_or_default();
  let health_after = last_health_after.unwrap_or(health_before);
  let primary_undo = if completed_undo_handles.len() > 1 {
    let user_base = dirs::home_dir().map(|h| h.join(".justfixit"));
    match user_base.and_then(|base| {
      crate::fix::file_undo::register_composite(
        &base,
        completed_undo_handles.clone(),
        all_changed_paths.clone(),
      )
      .ok()
    }) {
      Some(composite_handle) => Some(composite_handle),
      None => completed_undo_handles
        .iter()
        .find(|h| h.starts_with(crate::agent::helper_ipc::SYS_UNDO_PREFIX))
        .cloned()
        .or_else(|| completed_undo_handles.pop()),
    }
  } else {
    completed_undo_handles.pop()
  };
  Some(Ok(ExecutionOutcome {
    package_id: last_pkg_uuid.unwrap_or_else(uuid::Uuid::new_v4),
    started_at,
    completed_at: chrono::Utc::now(),
    status: crate::ExecutionStatus::Success,
    steps_completed,
    steps_total,
    error: None,
    health_before,
    health_after,
    rolled_back: false,
    changed_paths: all_changed_paths,
    undo_handle: primary_undo,
  }))
}
