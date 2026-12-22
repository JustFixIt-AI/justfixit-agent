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
pub mod os_auth;
mod pinned_io;
mod planner;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use justfixit_jfx::LoadedPackage;
use justfixit_jfx::interpreter::JfxExecutionPlan;
use subtle::ConstantTimeEq;
use tracing::{info, warn};
#[cfg(any(windows, target_os = "macos"))]
use uuid::Uuid;

use crate::ExecutionOutcome;
use crate::agent::executor::{
  ConsentGate, ElevatedConsentBinding, ExecutionGates, ExecutorError, LocalBackgroundConsentState,
};
use crate::agent::helper_ipc::{
  ElevatedConsentMode, ElevatedConsentProof, MAX_CONSENT_GRANT_FILE_BYTES,
};
use crate::agent::jfx_runner;
#[cfg(any(windows, target_os = "macos"))]
use crate::fix::privilege::PrivilegeError;
use crate::fix::privilege::PrivilegeEscalation;

use kill_switch::check_elevated_kill_switches;
pub(crate) use kill_switch::check_helper_kill_switches;
#[cfg(windows)]
pub(crate) use kill_switch::resolve_windows_profile_dir_for_sid;
pub use os_auth::{
  OsAuthOutcome, OsAuthPrompter, SystemOsAuthPrompter, is_destructive_or_tier3_elevated,
  is_loaded_package_tier1_auto,
};
#[cfg(unix)]
pub(crate) use pinned_io::unix_pinned;
#[cfg(windows)]
use pinned_io::windows_pinned;
pub(crate) use pinned_io::{
  PinnedAccessPolicy, consume_pinned_private_file, read_caller_owned_regular_file_bounded,
  write_new_file_strict,
};
use pinned_io::{read_regular_file_bounded, validate_absolute_path_syntax};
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

/// Directory name under the caller's `.justfixit` base directory holding
/// single-use `0600` consent grant receipts for helper IPC execution.
pub const CONSENT_GRANTS_SUBDIR: &str = "consent-grants";

/// Return `<base_dir>/consent-grants` for consent receipt files.
#[must_use]
pub fn consent_grants_dir(base_dir: &Path) -> PathBuf {
  base_dir.join(CONSENT_GRANTS_SUBDIR)
}

/// Resolve the OS-canonical `uid:<u32>` / `sid:<SID>` identity for the current
/// unprivileged caller when minting [`ElevatedConsentProof`] payloads.
pub(crate) fn canonical_caller_id_current() -> Result<String, ExecutorError> {
  #[cfg(unix)]
  {
    #[allow(unsafe_code)]
    // SAFETY: `getuid` is a thread-safe POSIX syscall with no preconditions.
    let uid = unsafe { libc::getuid() };
    Ok(format!("uid:{uid}"))
  }
  #[cfg(windows)]
  {
    let sid = PrivilegeEscalation::current_user_sid().map_err(|_| ExecutorError::ConsentInvalid)?;
    Ok(format!("sid:{sid}"))
  }
  #[cfg(not(any(unix, windows)))]
  {
    Err(ExecutorError::ConsentInvalid)
  }
}

fn canonical_caller_id_for_runner(
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<String, String> {
  #[cfg(unix)]
  {
    let uid = caller_uid.unwrap_or_else(|| {
      #[allow(unsafe_code)]
      // SAFETY: `getuid` is a thread-safe POSIX syscall with no preconditions.
      unsafe {
        libc::getuid()
      }
    });
    Ok(format!("uid:{uid}"))
  }
  #[cfg(windows)]
  {
    if let Some(sid) = caller_sid {
      if sid.trim().is_empty() {
        return Err("caller SID is empty".into());
      }
      return Ok(format!("sid:{sid}"));
    }
    let sid = PrivilegeEscalation::current_user_sid()?;
    Ok(format!("sid:{sid}"))
  }
  #[cfg(not(any(unix, windows)))]
  {
    Err("unsupported platform for caller identity verification".into())
  }
}

/// Ensure `<base_dir>/consent-grants` exists as a private non-symlinked `0700`
/// directory and persist a caller-owned `0600` single-use receipt file
/// (`<base_dir>/consent-grants/<nonce>.json`).
pub fn write_consent_grant_receipt(
  base_dir: &Path,
  proof: &ElevatedConsentProof,
) -> Result<PathBuf, String> {
  validate_absolute_path_syntax(base_dir, "consent grants base_dir")?;
  if !ElevatedConsentProof::is_valid_consent_nonce(&proof.consent_id) {
    return Err("cannot persist consent receipt with invalid consent_id nonce".into());
  }

  let grants_dir = consent_grants_dir(base_dir);
  #[cfg(unix)]
  {
    let mut existing = base_dir;
    while !existing.exists() {
      let Some(parent) = existing.parent() else {
        break;
      };
      existing = parent;
    }
    let _ = unix_pinned::open_pinned_dir_no_symlink(existing, "consent grants base ancestor")?;
  }
  #[cfg(windows)]
  {
    let mut existing = base_dir;
    while !existing.exists() {
      let Some(parent) = existing.parent() else {
        break;
      };
      existing = parent;
    }
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(existing) {
      return Err(format!(
        "refusing consent grants base_dir with reparse ancestor: {}",
        base_dir.display()
      ));
    }
  }

  crate::comms::ipc_server::ensure_private_dir_for_elevation(base_dir).map_err(|e| {
    format!(
      "failed securing consent base dir '{}': {e}",
      base_dir.display()
    )
  })?;
  crate::comms::ipc_server::ensure_private_dir_for_elevation(&grants_dir).map_err(|e| {
    format!(
      "failed securing consent grants dir '{}': {e}",
      grants_dir.display()
    )
  })?;
  #[cfg(windows)]
  if !PrivilegeEscalation::verify_non_reparse_directory_chain(&grants_dir) {
    return Err(format!(
      "refusing consent grants dir with reparse component: {}",
      grants_dir.display()
    ));
  }

  let receipt_path = grants_dir.join(format!("{}.json", proof.consent_id));
  let bytes = serde_json::to_vec_pretty(proof)
    .map_err(|e| format!("failed serializing consent grant receipt: {e}"))?;
  write_new_file_strict(&receipt_path, &bytes, "consent grant receipt")?;
  Ok(receipt_path)
}

/// Consume and verify the caller-owned `0600` receipt file matching
/// `expected_proof` under `<base_dir>/consent-grants/<nonce>.json`, atomically
/// unlinking it so it can never be replayed.
pub(crate) fn consume_consent_grant_receipt(
  base_dir: &Path,
  expected_proof: &ElevatedConsentProof,
  #[cfg(unix)] expected_owner_uid: Option<libc::uid_t>,
  #[cfg(windows)] expected_owner_sid: Option<&str>,
) -> Result<(), String> {
  if !ElevatedConsentProof::is_valid_consent_nonce(&expected_proof.consent_id) {
    return Err("consent_proof contains invalid consent_id nonce".into());
  }
  let receipt_path =
    consent_grants_dir(base_dir).join(format!("{}.json", expected_proof.consent_id));
  let raw = consume_pinned_private_file(
    &receipt_path,
    #[cfg(unix)]
    expected_owner_uid,
    #[cfg(windows)]
    expected_owner_sid,
    MAX_CONSENT_GRANT_FILE_BYTES,
    "consent grant receipt",
  )?;
  let persisted: ElevatedConsentProof =
    serde_json::from_slice(&raw).map_err(|e| format!("invalid consent grant receipt JSON: {e}"))?;
  if persisted != *expected_proof {
    return Err("consent grant receipt on disk does not match IPC ElevatedConsentProof".into());
  }
  Ok(())
}

/// Read the caller's local `background_auto_fix_enabled` state from their own
/// pinned non-symlinked `.justfixit/settings.json` file.
pub(crate) fn read_caller_background_consent_for_runner(
  base_dir_override: Option<&Path>,
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Option<LocalBackgroundConsentState> {
  let base_dir = if let Some(dir) = base_dir_override {
    dir.to_path_buf()
  } else {
    #[cfg(unix)]
    {
      let uid = caller_uid.unwrap_or_else(|| {
        #[allow(unsafe_code)]
        // SAFETY: `getuid` is a thread-safe POSIX syscall with no preconditions.
        unsafe {
          libc::getuid()
        }
      });
      unix_pinned::home_dir_for_uid(uid)?.join(".justfixit")
    }
    #[cfg(windows)]
    {
      let profile = if let Some(sid) = caller_sid {
        resolve_windows_profile_dir_for_sid(sid).ok().flatten()
      } else {
        dirs::home_dir()
      }?;
      profile.join(".justfixit")
    }
    #[cfg(not(any(unix, windows)))]
    {
      dirs::home_dir()?.join(".justfixit")
    }
  };

  let settings_path = base_dir.join("settings.json");
  let bytes = match read_caller_owned_regular_file_bounded(
    &settings_path,
    #[cfg(unix)]
    caller_uid,
    #[cfg(windows)]
    caller_sid,
    PinnedAccessPolicy::NoGroupWorldWrite,
    64 * 1024,
    "caller background auto-fix settings.json",
  ) {
    Ok(b) => b,
    Err(err) => {
      warn!(
        path = %settings_path.display(),
        error = %err,
        "unable to verify caller settings.json for BackgroundTier1 consent"
      );
      return None;
    }
  };
  crate::agent::parse_local_background_consent_bytes(&bytes)
}

/// Shared verified execution core used by BOTH Phase 1A (`--execute-signed-package`)
/// and Phase 1B (`helper_ipc` privileged helper service), verifying `bytes`
/// against one or more trusted Ed25519 keys (primary + validated rotation keys)
/// and enforcing mandatory [`ElevatedConsentProof`] binding + Decision D3 OS auth.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn execute_signed_package_bytes_with_keys(
  bytes: &[u8],
  expected_content_hash: &str,
  step_indices: Option<&[usize]>,
  trusted_pubkeys: &[String],
  undo_ctx: jfx_runner::UndoContext,
  consent_proof: &ElevatedConsentProof,
  local_auto_fix_opt_in: Option<LocalBackgroundConsentState>,
  os_auth_prompter: &dyn OsAuthPrompter,
  require_os_auth_for_tier3: bool,
  now_unix: i64,
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_bytes_with_keys_and_scope(
    bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkeys,
    undo_ctx,
    None,
    consent_proof,
    local_auto_fix_opt_in,
    os_auth_prompter,
    require_os_auth_for_tier3,
    now_unix,
    #[cfg(unix)]
    caller_uid,
    #[cfg(windows)]
    caller_sid,
  )
  .await
}

/// Backward-compatible single-key wrapper for tests & callers passing `&str` + optional `BackupScope`.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn execute_signed_package_bytes_with_key_and_scope(
  bytes: &[u8],
  expected_content_hash: &str,
  step_indices: Option<&[usize]>,
  trusted_pubkey_hex: &str,
  undo_ctx: jfx_runner::UndoContext,
  backup_scope: Option<crate::agent::snapshot::BackupScope>,
  consent_proof: &ElevatedConsentProof,
  local_auto_fix_opt_in: Option<LocalBackgroundConsentState>,
  os_auth_prompter: &dyn OsAuthPrompter,
  require_os_auth_for_tier3: bool,
  now_unix: i64,
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_bytes_with_keys_and_scope(
    bytes,
    expected_content_hash,
    step_indices,
    &[trusted_pubkey_hex.to_string()],
    undo_ctx,
    backup_scope,
    consent_proof,
    local_auto_fix_opt_in,
    os_auth_prompter,
    require_os_auth_for_tier3,
    now_unix,
    #[cfg(unix)]
    caller_uid,
    #[cfg(windows)]
    caller_sid,
  )
  .await
}

/// Shared verified execution core honoring multi-key trust rotation,
/// optional explicit [`crate::agent::snapshot::BackupScope`], mandatory
/// [`ElevatedConsentProof`] binding, and Decision D3 OS-native authorization.
///
/// Security invariants:
/// - Rejects any missing, malformed, expired, or mismatched [`ElevatedConsentProof`]
///   fail-closed before side effects.
/// - Always classifies the verified signed package's own metadata via
///   [`crate::agent::snapshot::recommend_backup_scope_for_loaded_package`] first.
/// - When `pkg_rec.malware_risk` is `true`, **refuses** `Some(FullMachine)` and
///   `Some(TargetedFiles)` fail-closed so an unprivileged IPC caller or local
///   malware process can never force the `root`/`LocalSystem` helper to take a
///   VSS/APFS snapshot or file archive preserving malware.
/// - Enforces local kill switch AND remote catalog revocations across EVERY
///   resolved base dir (machine-wide + invoking caller profile + euid home + process home).
/// - Requires OS-native authorization via `os_auth_prompter` whenever
///   `require_os_auth_for_tier3` is true and [`is_destructive_or_tier3_elevated`] holds.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_signed_package_bytes_with_keys_and_scope(
  bytes: &[u8],
  expected_content_hash: &str,
  step_indices: Option<&[usize]>,
  trusted_pubkeys: &[String],
  undo_ctx: jfx_runner::UndoContext,
  backup_scope: Option<crate::agent::snapshot::BackupScope>,
  consent_proof: &ElevatedConsentProof,
  local_auto_fix_opt_in: Option<LocalBackgroundConsentState>,
  os_auth_prompter: &dyn OsAuthPrompter,
  require_os_auth_for_tier3: bool,
  now_unix: i64,
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<ExecutionOutcome, String> {
  let (v2_keys, policy) = crate::cache::resolve_hybrid_v2_trust_config();
  execute_signed_package_bytes_with_policy(
    bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkeys,
    &v2_keys,
    policy,
    undo_ctx,
    backup_scope,
    consent_proof,
    local_auto_fix_opt_in,
    os_auth_prompter,
    require_os_auth_for_tier3,
    now_unix,
    #[cfg(unix)]
    caller_uid,
    #[cfg(windows)]
    caller_sid,
  )
  .await
}

/// Policy-aware privileged execution core enforcing
/// [`justfixit_jfx::SignatureVerificationPolicy`] (`ADR-019`)
/// across both legacy Ed25519 and Hybrid v2 (`ML-DSA-87 + ECDSA P-384`) packages,
/// mandatory [`ElevatedConsentProof`] binding, and Decision D3 OS-native confirmation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_signed_package_bytes_with_policy(
  bytes: &[u8],
  expected_content_hash: &str,
  step_indices: Option<&[usize]>,
  v1_trusted_pubkeys: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
  undo_ctx: jfx_runner::UndoContext,
  backup_scope: Option<crate::agent::snapshot::BackupScope>,
  consent_proof: &ElevatedConsentProof,
  local_auto_fix_opt_in: Option<LocalBackgroundConsentState>,
  os_auth_prompter: &dyn OsAuthPrompter,
  require_os_auth_for_tier3: bool,
  now_unix: i64,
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

  let expected_caller_id = canonical_caller_id_for_runner(
    #[cfg(unix)]
    caller_uid,
    #[cfg(windows)]
    caller_sid,
  )?;

  // Pre-verify proof envelope, OS caller identity, content hash binding, and
  // step slice BEFORE kill-switch/signature work or any OS prompt.
  consent_proof.validate_envelope(now_unix)?;
  if !bool::from(
    consent_proof
      .caller_id
      .as_bytes()
      .ct_eq(expected_caller_id.as_bytes()),
  ) {
    return Err(format!(
      "consent_proof caller_id '{}' does not match OS-verified caller '{expected_caller_id}'",
      consent_proof.caller_id
    ));
  }
  if !bool::from(
    consent_proof
      .expected_content_hash
      .as_bytes()
      .ct_eq(expected_content_hash.as_bytes()),
  ) {
    return Err(
      "consent_proof expected_content_hash does not match requested expected_content_hash".into(),
    );
  }
  if consent_proof.step_indices.as_deref() != step_indices {
    return Err("consent_proof step_indices does not match requested step slice".into());
  }

  #[cfg(unix)]
  let ks_ctx = check_helper_kill_switches(caller_uid)?;
  #[cfg(windows)]
  let ks_ctx = check_helper_kill_switches(caller_sid)?;
  #[cfg(not(any(unix, windows)))]
  let ks_ctx = check_helper_kill_switches()?;

  let loaded =
    crate::cache::load_verified_with_policy(bytes, v1_trusted_pubkeys, v2_trusted_keys, policy)
      .map_err(|e| format!("signature verification failed: {e}"))?;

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

  // Always classify the verified signed JFX package's own metadata FIRST.
  // Never let an unprivileged IPC caller or CLI flag force a
  // privileged `root`/`LocalSystem` runner to take a VSS/APFS snapshot or
  // local file archive of a malware/security remediation package.
  let pkg_rec = crate::agent::snapshot::recommend_backup_scope_for_loaded_package(
    &loaded, "", "", "", true, false,
  );
  let resolved_scope = match backup_scope {
    None => pkg_rec.recommended_scope,
    Some(requested) => {
      if pkg_rec.malware_risk && requested != crate::agent::snapshot::BackupScope::SkipMalwareSafe {
        return Err(format!(
          "refusing backup_scope '{}' for malware/security remediation package '{}': privileged execution requires 'skip_malware_safe'",
          requested, loaded.package_id
        ));
      }
      requested
    }
  };

  let is_tier1_auto_package = is_loaded_package_tier1_auto(&loaded, &exec_plan);
  let consent_binding = ElevatedConsentBinding {
    proof: consent_proof.clone(),
    expected_caller_id: expected_caller_id.clone(),
    expected_package_id: loaded.package_id.clone(),
    expected_content_hash: recomputed_hash,
    expected_step_indices: step_indices.map(<[usize]>::to_vec),
    expected_backup_scope: resolved_scope,
    is_tier1_auto_package,
    local_auto_fix_opt_in,
    now_unix,
  };
  consent_binding.verify_detailed()?;

  // Enforce Decision D3 OS-native authorization prompt for destructive or
  // Tier-3+ elevated operations AFTER verifying all proof bindings and kill switches.
  if require_os_auth_for_tier3 && is_destructive_or_tier3_elevated(&loaded, &exec_plan) {
    let reason = "Tier-3 or destructive elevated operation requires OS authorization";
    match os_auth_prompter
      .prompt_for_elevation(&loaded.package_id, &expected_caller_id, reason)
      .await
    {
      Ok(OsAuthOutcome::Authorized) => {}
      Ok(OsAuthOutcome::Denied) => {
        return Err(format!(
          "OS-native authorization declined for elevated execution of '{}'",
          loaded.package_id
        ));
      }
      Err(err) => {
        return Err(format!(
          "OS-native authorization failed for elevated execution of '{}': {err}",
          loaded.package_id
        ));
      }
    }
  }

  // Enforce local kill switch, remote catalog revocations across EVERY
  // resolved base dir (machine-wide + invoking caller profile + euid home + process home),
  // bound ElevatedConsentProof, AND the verified backup scope.
  let mut gates = ExecutionGates::new(
    Some(ks_ctx.home_ks),
    ConsentGate::elevated_binding(consent_binding),
  )
  .with_backup_scope(resolved_scope);
  for base_dir in ks_ctx.catalog_base_dirs {
    gates = gates.with_catalog_revocation_check(base_dir);
  }

  info!(
    package_id = %loaded.package_id,
    version = %loaded.version,
    elevated = PrivilegeEscalation::is_process_elevated(),
    sliced = step_indices.is_some(),
    backup_scope = %resolved_scope,
    consent_id = %consent_proof.consent_id,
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
/// `--execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <json> --consent-grant-file <grant.json> [--steps <csv>]`.
pub async fn execute_signed_package_file(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  consent_grant_file: &Path,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_file_with_steps(
    pkg_path,
    expected_content_hash,
    result_out,
    consent_grant_file,
    None,
  )
  .await
}

/// Elevated child entrypoint with optional 1-based pure-system `step_indices` slice.
pub async fn execute_signed_package_file_with_steps(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  consent_grant_file: &Path,
  step_indices: Option<&[usize]>,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_file_with_steps_and_scope(
    pkg_path,
    expected_content_hash,
    result_out,
    consent_grant_file,
    step_indices,
    None,
  )
  .await
}

/// Elevated child entrypoint with optional `step_indices` slice, mandatory
/// pinned `consent_grant_file`, and optional [`crate::agent::snapshot::BackupScope`]
/// (`None` derives the scope from the verified signed package's own metadata
/// via `recommend_backup_scope`), verifying against primary + validated rotation keys.
pub async fn execute_signed_package_file_with_steps_and_scope(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  consent_grant_file: &Path,
  step_indices: Option<&[usize]>,
  backup_scope: Option<crate::agent::snapshot::BackupScope>,
) -> Result<ExecutionOutcome, String> {
  let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
  if trusted_keys.is_empty() {
    return Err("no trusted Ed25519 signing key configured; refusing execution".to_string());
  }
  execute_signed_package_file_with_keys_and_scope(
    pkg_path,
    expected_content_hash,
    result_out,
    consent_grant_file,
    step_indices,
    &trusted_keys,
    backup_scope,
    &SystemOsAuthPrompter,
    None,
  )
  .await
}

/// Dev/test-only entrypoint parameterized by `trusted_pubkey_hex` so integration
/// tests can verify full Ed25519 sign -> verify -> hash-bind -> consent-grant ->
/// profile-check -> execute round-trips without mutating process-wide environment variables.
/// Compiled out of release builds.
#[cfg(any(test, feature = "dev"))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn execute_signed_package_file_with_key_for_test(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  consent_grant_file: &Path,
  trusted_pubkey_hex: &str,
  os_auth_prompter: &dyn OsAuthPrompter,
  settings_base_dir_override: Option<&Path>,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_file_with_keys_and_scope(
    pkg_path,
    expected_content_hash,
    result_out,
    consent_grant_file,
    None,
    &[trusted_pubkey_hex.to_string()],
    None,
    os_auth_prompter,
    settings_base_dir_override,
  )
  .await
}

/// Backward-compatible single-key test helper parameterized by `trusted_pubkey_hex` and `backup_scope`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn execute_signed_package_file_with_key(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  consent_grant_file: &Path,
  step_indices: Option<&[usize]>,
  trusted_pubkey_hex: &str,
  backup_scope: Option<crate::agent::snapshot::BackupScope>,
  os_auth_prompter: &dyn OsAuthPrompter,
) -> Result<ExecutionOutcome, String> {
  execute_signed_package_file_with_keys_and_scope(
    pkg_path,
    expected_content_hash,
    result_out,
    consent_grant_file,
    step_indices,
    &[trusted_pubkey_hex.to_string()],
    backup_scope,
    os_auth_prompter,
    None,
  )
  .await
}

/// Inner implementation parameterized by `trusted_pubkeys`, mandatory
/// `consent_grant_file`, optional `step_indices`, optional
/// [`crate::agent::snapshot::BackupScope`], and injectable `OsAuthPrompter`.
#[allow(clippy::too_many_arguments)]
async fn execute_signed_package_file_with_keys_and_scope(
  pkg_path: &Path,
  expected_content_hash: &str,
  result_out: &Path,
  consent_grant_file: &Path,
  step_indices: Option<&[usize]>,
  trusted_pubkeys: &[String],
  backup_scope: Option<crate::agent::snapshot::BackupScope>,
  os_auth_prompter: &dyn OsAuthPrompter,
  settings_base_dir_override: Option<&Path>,
) -> Result<ExecutionOutcome, String> {
  if !PrivilegeEscalation::is_valid_sha256_content_hash(expected_content_hash) {
    return Err("invalid --expected-content-hash format".into());
  }

  // 1. Pre-validate `result_out` BEFORE reading/executing anything so an invalid
  //    or pre-existing output path never causes OS mutations before failing,
  //    and derive the invoking caller's identity from the validated staging dir.
  #[cfg(unix)]
  let staging_owner_uid = unix_pinned::prevalidate_result_out(result_out)?;
  #[cfg(windows)]
  let staging_owner_sid = windows_pinned::prevalidate_result_out(result_out)?;

  // 2. Enforce machine-wide + invoking-user + current-user kill switches fail-closed
  //    BEFORE reading any staged payload or consent grant file.
  #[cfg(unix)]
  let _ = check_elevated_kill_switches(staging_owner_uid)?;
  #[cfg(windows)]
  let _ = check_elevated_kill_switches(&staging_owner_sid)?;
  #[cfg(not(any(unix, windows)))]
  let _ = check_elevated_kill_switches()?;

  // 3. Enforce that `--consent-grant-file` lives in the exact same staging
  //    directory as `--result-out` before consuming it, so Phase 1A can never
  //    be abused to unlink arbitrary caller-owned `.json` files elsewhere.
  let out_parent = result_out
    .parent()
    .ok_or_else(|| "result_out must have a parent staging directory".to_string())?;
  let grant_parent = consent_grant_file
    .parent()
    .ok_or_else(|| "consent_grant_file must have a parent staging directory".to_string())?;
  let same_parent = match (out_parent.canonicalize(), grant_parent.canonicalize()) {
    (Ok(a), Ok(b)) => a == b,
    _ => out_parent == grant_parent,
  };
  if !same_parent {
    return Err("refusing --consent-grant-file outside the --result-out staging directory".into());
  }

  // Consume single-use caller-owned `0600` consent grant receipt via pinned
  // non-symlink I/O (atomically unlinking it before executing).
  let grant_bytes = consume_pinned_private_file(
    consent_grant_file,
    #[cfg(unix)]
    Some(staging_owner_uid),
    #[cfg(windows)]
    Some(staging_owner_sid.as_str()),
    MAX_CONSENT_GRANT_FILE_BYTES,
    "consent grant file",
  )?;
  let consent_proof: ElevatedConsentProof = serde_json::from_slice(&grant_bytes)
    .map_err(|e| format!("invalid consent grant file JSON: {e}"))?;

  let local_auto_fix_opt_in = if matches!(
    consent_proof.mode,
    ElevatedConsentMode::BackgroundTier1 { .. }
  ) {
    read_caller_background_consent_for_runner(
      settings_base_dir_override,
      #[cfg(unix)]
      Some(staging_owner_uid),
      #[cfg(windows)]
      Some(staging_owner_sid.as_str()),
    )
  } else {
    None
  };

  // When already elevated through Phase 1A (`execute_self_elevated`), the OS
  // native UAC / `osascript` authorization prompt already ran at child spawn.
  // When running unelevated (e.g. unit tests / unprompted spawn), enforce OS auth
  // via `os_auth_prompter` for Tier-3/destructive packages.
  let require_os_auth_for_tier3 = !PrivilegeEscalation::is_process_elevated();
  let now_unix = chrono::Utc::now().timestamp();

  // 4. Read bounded regular non-reparse package file and execute through shared verified core.
  let bytes = read_regular_file_bounded(pkg_path, MAX_SIGNED_PACKAGE_BYTES, "signed JFX package")?;
  #[cfg(unix)]
  let outcome = execute_signed_package_bytes_with_keys_and_scope(
    &bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkeys,
    jfx_runner::UndoContext::default(),
    backup_scope,
    &consent_proof,
    local_auto_fix_opt_in,
    os_auth_prompter,
    require_os_auth_for_tier3,
    now_unix,
    Some(staging_owner_uid),
  )
  .await?;
  #[cfg(windows)]
  let outcome = execute_signed_package_bytes_with_keys_and_scope(
    &bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkeys,
    jfx_runner::UndoContext::default(),
    backup_scope,
    &consent_proof,
    local_auto_fix_opt_in,
    os_auth_prompter,
    require_os_auth_for_tier3,
    now_unix,
    Some(staging_owner_sid.as_str()),
  )
  .await?;
  #[cfg(not(any(unix, windows)))]
  let outcome = execute_signed_package_bytes_with_keys_and_scope(
    &bytes,
    expected_content_hash,
    step_indices,
    trusted_pubkeys,
    jfx_runner::UndoContext::default(),
    backup_scope,
    &consent_proof,
    local_auto_fix_opt_in,
    os_auth_prompter,
    require_os_auth_for_tier3,
    now_unix,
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
    let mut existing = root.as_path();
    while !existing.exists() {
      let Some(parent) = existing.parent() else {
        break;
      };
      existing = parent;
    }
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(existing) {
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
/// (or a validated system `CatalogPolicyConfig.rotation_public_keys` entry)
/// and within `MAX_SIGNED_PACKAGE_BYTES`, returning `(pkg_bytes, expected_hash)`.
fn prepare_verified_delegation_payload(loaded: &LoadedPackage) -> Option<(Vec<u8>, String)> {
  // In dev/debug builds on macOS, `osascript` strips user environment
  // variables (including `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`), so only
  // delegate when the package verifies under the compiled-in trust anchor or
  // admin-owned system policy rotation keys (loaded from disk).
  let trusted_keys = {
    #[cfg(all(target_os = "macos", any(debug_assertions, test)))]
    {
      let resolved = justfixit_jfx::trust::resolve_trusted_key()?;
      let default_key = justfixit_jfx::trust::default_trusted_key_hex();
      if resolved != default_key {
        return None;
      }
      crate::cache::resolve_all_trusted_jfx_keys()
    }
    #[cfg(not(all(target_os = "macos", any(debug_assertions, test))))]
    {
      crate::cache::resolve_all_trusted_jfx_keys()
    }
  };
  let (v2_keys, policy) = crate::cache::resolve_hybrid_v2_trust_config();
  if trusted_keys.is_empty() && v2_keys.is_empty() {
    return None;
  }

  let pkg_bytes = serde_json::to_vec_pretty(&loaded.raw).ok()?;
  if pkg_bytes.len() as u64 > MAX_SIGNED_PACKAGE_BYTES {
    warn!(
      package_id = %loaded.package_id,
      bytes = pkg_bytes.len(),
      "signed package exceeds elevated delegation size budget; staying in-process"
    );
    return None;
  }
  if crate::cache::load_verified_with_policy(&pkg_bytes, &trusted_keys, &v2_keys, policy).is_err() {
    return None;
  }
  let expected_hash = justfixit_jfx::recompute_content_hash(&loaded.raw).ok()?;
  if !PrivilegeEscalation::is_valid_sha256_content_hash(&expected_hash) {
    return None;
  }
  Some((pkg_bytes, expected_hash))
}

fn consent_proof_for_gates(
  gates: &ExecutionGates,
  loaded: &LoadedPackage,
  plan: &JfxExecutionPlan,
  expected_hash: String,
  step_indices: Option<Vec<usize>>,
) -> Result<ElevatedConsentProof, ExecutorError> {
  match gates.consent() {
    ConsentGate::Token { expected, provided } => {
      if expected.is_empty()
        || provided.is_empty()
        || expected.len() != provided.len()
        || !bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
      {
        return Err(ExecutorError::ConsentInvalid);
      }
      let caller_id = canonical_caller_id_current()?;
      Ok(ElevatedConsentProof::mint_interactive(
        caller_id,
        loaded.package_id.clone(),
        expected_hash,
        step_indices,
        gates.backup_scope(),
        format!("jfx:{}", loaded.package_id),
        ElevatedConsentProof::sha384_hex(provided),
      ))
    }
    ConsentGate::BackgroundTier1 {
      policy_version,
      consent_at,
    } => {
      if !is_loaded_package_tier1_auto(loaded, plan)
        || policy_version.trim().is_empty()
        || chrono::DateTime::parse_from_rfc3339(consent_at.trim()).is_err()
      {
        return Err(ExecutorError::ConsentInvalid);
      }
      let caller_id = canonical_caller_id_current()?;
      Ok(ElevatedConsentProof::mint_background_tier1(
        caller_id,
        loaded.package_id.clone(),
        expected_hash,
        step_indices,
        gates.backup_scope(),
        policy_version.clone(),
        consent_at.clone(),
      ))
    }
    ConsentGate::DryRunPreview | ConsentGate::ElevatedBinding(_) => {
      Err(ExecutorError::ConsentInvalid)
    }
  }
}

/// Phase 1A fallback: stage verified `pkg_bytes` and single-use `consent_proof`
/// in a private non-reparse dir and run ONE elevated `--execute-signed-package`
/// invocation (optionally scoped to `step_indices` via `--steps`).
#[cfg(any(windows, target_os = "macos"))]
async fn delegate_via_one_shot_child(
  package_id: &str,
  pkg_bytes: &[u8],
  expected_hash: String,
  step_indices: Option<&[usize]>,
  backup_scope: crate::agent::snapshot::BackupScope,
  consent_proof: &ElevatedConsentProof,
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
  let grant_path = staging.0.join("consent-grant.json");
  if let Err(e) = write_new_file_strict(&pkg_path, pkg_bytes, "staged signed package") {
    warn!(error = %e, "failed to stage signed package for one-shot elevation");
    return Some(Err(ExecutorError::StepFailed {
      step: 0,
      message: e,
    }));
  }
  let grant_bytes = match serde_json::to_vec_pretty(consent_proof) {
    Ok(b) => b,
    Err(e) => {
      return Some(Err(ExecutorError::StepFailed {
        step: 0,
        message: format!("failed serializing consent grant proof: {e}"),
      }));
    }
  };
  if let Err(e) = write_new_file_strict(&grant_path, &grant_bytes, "staged consent grant") {
    warn!(error = %e, "failed to stage consent grant for one-shot elevation");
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
    "--consent-grant-file".to_string(),
    grant_path.to_string_lossy().into_owned(),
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
  args.push("--backup-scope".to_string());
  args.push(backup_scope.as_str().to_string());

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

async fn execute_via_helper_with_receipt(
  helper: &crate::agent::helper_ipc::HelperClient,
  pkg_json: String,
  expected_hash: String,
  step_indices: Option<Vec<usize>>,
  backup_scope: crate::agent::snapshot::BackupScope,
  consent_proof: ElevatedConsentProof,
) -> Result<ExecutionOutcome, String> {
  let base_dir = dirs::home_dir()
    .map(|h| h.join(".justfixit"))
    .ok_or_else(|| "cannot resolve user home directory for consent grant receipt".to_string())?;
  let receipt_path = write_consent_grant_receipt(&base_dir, &consent_proof)?;
  let res = helper
    .execute_signed_package_with_scope(
      pkg_json,
      expected_hash,
      step_indices,
      backup_scope,
      consent_proof,
    )
    .await;
  if res.is_err() {
    let _ = std::fs::remove_file(&receipt_path);
  }
  res
}

/// Attempt to delegate a pure-system, production-signed Wire JFX package:
/// 1. **Phase 1B Privileged Helper** (`\\.\pipe\justfixit-helper-system` /
///    `/var/run/justfixit/helper.sock`) — **0 prompts** for Tier-1/non-destructive
///    fixes when installed (on macOS, Tier-3/destructive fixes also pop a single
///    OS-native SecurityAgent prompt inside the helper).
/// 2. **Phase 1A One-Shot Elevated Child** (`--execute-signed-package`) —
///    **1 prompt** total on portable installs (and for Tier-3/destructive on Windows
///    where Session-0 `LocalSystem` helper cannot show interactive UAC).
///
/// Returns `None` when delegation is not applicable so the caller proceeds
/// normally in-process.
pub async fn try_delegate_elevated_execution(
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

  let profile = analyze_elevation_profile(plan);
  if !profile.is_pure_system_elevatable() {
    return None;
  }

  let (pkg_bytes, expected_hash) = prepare_verified_delegation_payload(loaded)?;
  let backup_scope = gates.backup_scope();
  let consent_proof =
    match consent_proof_for_gates(gates, loaded, plan, expected_hash.clone(), None) {
      Ok(p) => p,
      Err(e) => return Some(Err(e)),
    };

  let destructive_or_tier3 = is_destructive_or_tier3_elevated(loaded, plan);
  // Decision D3: Privileged background helpers (macOS LaunchDaemon running as root
  // outside the user session, Windows Session-0 LocalSystem, and Linux
  // NoNewPrivileges systemd) must never run Tier-3/destructive fixes silently.
  // Route Tier-3/destructive fixes on Windows and macOS to Phase 1A (single
  // native UAC / SecurityAgent Touch ID prompt) and on Linux to per-step pkexec.
  let allow_helper_ipc = !destructive_or_tier3;

  // 1. Phase 1B: Try the installed Privileged Helper first.
  // Never delegate non-FullMachine scopes to a pre-backup_scope helper, and
  // never delegate to a legacy helper lacking `requires_consent_proof`.
  if allow_helper_ipc
    && let Some(helper) = crate::agent::helper_ipc::HelperClient::system()
    && let Some((supports_scope, requires_consent)) = helper.probe_capabilities().await
  {
    if requires_consent
      && (backup_scope == crate::agent::snapshot::BackupScope::FullMachine || supports_scope)
    {
      let pkg_json = String::from_utf8(pkg_bytes).ok()?;
      info!(
        package_id = %loaded.package_id,
        admin_steps = profile.admin_steps,
        backup_scope = %backup_scope,
        destructive_or_tier3,
        "delegating pure-system signed JFX package to installed privileged helper"
      );
      return Some(
        execute_via_helper_with_receipt(
          &helper,
          pkg_json,
          expected_hash,
          None,
          backup_scope,
          consent_proof,
        )
        .await
        .map_err(|message| ExecutorError::StepFailed { step: 0, message }),
      );
    }
    warn!(
      package_id = %loaded.package_id,
      backup_scope = %backup_scope,
      requires_consent,
      supports_scope,
      "installed privileged helper lacks required consent_proof or backup_scope support; bypassing helper"
    );
  }

  // 2. Phase 1A fallback: one-shot elevated child (Windows / macOS only).
  #[cfg(not(any(windows, target_os = "macos")))]
  {
    let _ = (pkg_bytes, expected_hash, backup_scope, consent_proof);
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
      backup_scope = %backup_scope,
      "delegating pure-system signed JFX package to single elevated child process"
    );
    delegate_via_one_shot_child(
      &loaded.package_id,
      &pkg_bytes,
      expected_hash,
      None,
      backup_scope,
      &consent_proof,
    )
    .await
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

  let any_system_destructive_or_tier3 = segments.iter().any(|seg| match seg {
    TransactionSegment::SystemBatch(indices) => {
      let Ok(sliced) = validate_and_slice_signed_plan(plan, indices) else {
        return true;
      };
      is_destructive_or_tier3_elevated(loaded, &sliced)
    }
    TransactionSegment::UserLocal(_) => false,
  });
  let allow_helper_ipc = !any_system_destructive_or_tier3;

  let helper = crate::agent::helper_ipc::HelperClient::system();
  let helper_ready = if allow_helper_ipc {
    match &helper {
      Some(h) => match h.probe_capabilities().await {
        Some((true, true)) => true,
        Some((false, true))
          if gates.backup_scope() == crate::agent::snapshot::BackupScope::FullMachine =>
        {
          true
        }
        Some((supports_scope, requires_consent)) => {
          warn!(
            package_id = %loaded.package_id,
            backup_scope = %gates.backup_scope(),
            supports_scope,
            requires_consent,
            "installed privileged helper lacks required consent_proof or backup_scope support; skipping helper for split transaction"
          );
          false
        }
        None => false,
      },
      None => false,
    }
  } else {
    false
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
          pre_flight: Vec::new(),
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
        let sliced_plan = match validate_and_slice_signed_plan(plan, &indices) {
          Ok(p) => p,
          Err(message) => {
            return Some(Err(ExecutorError::StepFailed { step: 0, message }));
          }
        };
        let seg_proof = match consent_proof_for_gates(
          gates,
          loaded,
          &sliced_plan,
          expected_hash.clone(),
          Some(indices.clone()),
        ) {
          Ok(p) => p,
          Err(e) => return Some(Err(e)),
        };

        if helper_ready && let Some(ref h) = helper {
          let Ok(pkg_json) = String::from_utf8(pkg_bytes.clone()) else {
            return Some(Err(ExecutorError::StepFailed {
              step: 0,
              message: "signed package payload is not valid UTF-8".into(),
            }));
          };
          execute_via_helper_with_receipt(
            h,
            pkg_json,
            expected_hash.clone(),
            Some(indices),
            gates.backup_scope(),
            seg_proof,
          )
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
              gates.backup_scope(),
              &seg_proof,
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
            let _ = (indices, seg_proof);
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
          let full_rolled_back =
            if gates.backup_scope() == crate::agent::snapshot::BackupScope::SkipMalwareSafe {
              // Malware-safe mode intentionally skips backups and rollback so
              // partially removed threats are never restored, and never falsely
              // reports `ExecutionStatus::RolledBack`.
              false
            } else {
              let prior_rb_ok = rollback_completed_segments(
                &completed_undo_handles,
                helper_ready.then_some(helper.as_ref()).flatten(),
              )
              .await;
              out.rolled_back && prior_rb_ok
            };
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
        if gates.backup_scope() != crate::agent::snapshot::BackupScope::SkipMalwareSafe {
          let _ = rollback_completed_segments(
            &completed_undo_handles,
            helper_ready.then_some(helper.as_ref()).flatten(),
          )
          .await;
        }
        return Some(Err(err));
      }
    }
  }

  // Evaluate the full package's `verify_criteria` after all segments finish;
  // roll back all completed segments if post-fix verification fails (unless
  // malware-safe mode intentionally skipped backups).
  if !plan.verify_criteria.is_empty()
    && let Err(verify_err) = jfx_runner::evaluate_plan_verify_criteria(&plan.verify_criteria).await
  {
    warn!(
      package_id = %loaded.package_id,
      error = %verify_err,
      backup_scope = %gates.backup_scope(),
      "split-transaction post-fix verification failed"
    );
    let rb_ok = if gates.backup_scope() == crate::agent::snapshot::BackupScope::SkipMalwareSafe {
      false
    } else {
      rollback_completed_segments(
        &completed_undo_handles,
        helper_ready.then_some(helper.as_ref()).flatten(),
      )
      .await
    };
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
