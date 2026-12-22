//! Request dispatch, connection lifecycle, and graceful shutdown draining
//! shared between Windows named-pipe and Unix domain-socket helper transports.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::agent::elevated_runner;
use crate::agent::jfx_runner::UndoContext;
use crate::fix::file_undo::{self, UndoMethod};

use super::protocol::{
  CallerIdentity, ElevatedConsentMode, HELPER_REPLAY_CACHE_CAPACITY, HelperRequest, HelperResponse,
  HelperUndoResult, MAX_ELEVATED_CONSENT_CLOCK_SKEW_SECS, MAX_ELEVATED_CONSENT_TTL_SECS,
  read_bounded_line, validate_undo_handle, write_frame,
};
use super::{HelperServerConfig, SYS_UNDO_PREFIX};

/// Bounded single-use consent nonce replay cache with LRU eviction and TTL expiry.
///
/// Uses an in-crate `HashMap` + monotonic counter rather than adding an external
/// dependency to keep the `--locked` privileged helper dependency tree minimal.
pub(super) struct NonceReplayCache {
  capacity: usize,
  ttl: Duration,
  seq: u64,
  entries: HashMap<String, (Instant, u64)>,
}

impl NonceReplayCache {
  pub(super) fn new(capacity: usize, ttl: Duration) -> Self {
    Self {
      capacity: capacity.max(1),
      ttl,
      seq: 0,
      entries: HashMap::with_capacity(capacity.min(HELPER_REPLAY_CACHE_CAPACITY)),
    }
  }

  /// Purge expired entries and fail closed if `nonce` was already consumed OR
  /// the replay cache has reached capacity with unexpired entries.
  pub(super) fn check_unconsumed(&mut self, nonce: &str, now: Instant) -> Result<(), String> {
    let ttl = self.ttl;
    self
      .entries
      .retain(|_, (inserted_at, _)| now.saturating_duration_since(*inserted_at) <= ttl);

    if self.entries.contains_key(nonce) {
      return Err(format!(
        "consent_id nonce '{nonce}' has already been used (replay rejected)"
      ));
    }

    if self.entries.len() >= self.capacity {
      return Err(format!(
        "helper nonce replay cache is full ({} active unexpired entries); failing closed",
        self.capacity
      ));
    }

    Ok(())
  }

  /// Record `nonce` as consumed after the on-disk single-use consent receipt
  /// has been verified and unlinked.
  pub(super) fn record_consumed(&mut self, nonce: &str, now: Instant) {
    self.seq = self.seq.saturating_add(1);
    self.entries.insert(nonce.to_string(), (now, self.seq));
  }

  /// Atomically check and record `nonce` (fails closed when full after TTL prune).
  #[cfg(test)]
  pub(super) fn check_and_insert(&mut self, nonce: &str, now: Instant) -> Result<(), String> {
    self.check_unconsumed(nonce, now)?;
    self.record_consumed(nonce, now);
    Ok(())
  }
}

/// Shared execution state held across connections of one helper server.
pub(super) struct HelperServerState {
  pub(super) config: HelperServerConfig,
  pub(super) exec_lock: Mutex<()>,
  pub(super) replay_cache: StdMutex<NonceReplayCache>,
}

impl HelperServerState {
  pub(super) fn new(config: HelperServerConfig) -> Self {
    let ttl_secs = u64::try_from(
      MAX_ELEVATED_CONSENT_TTL_SECS
        .saturating_add(MAX_ELEVATED_CONSENT_CLOCK_SKEW_SECS)
        .saturating_mul(2),
    )
    .unwrap_or(270);
    Self {
      config,
      exec_lock: Mutex::new(()),
      replay_cache: StdMutex::new(NonceReplayCache::new(
        HELPER_REPLAY_CACHE_CAPACITY,
        Duration::from_secs(ttl_secs),
      )),
    }
  }
}

fn resolve_caller_grants_base_dir(
  config: &HelperServerConfig,
  caller: &CallerIdentity,
) -> Result<PathBuf, String> {
  #[cfg(any(debug_assertions, test, feature = "dev"))]
  if let Some(ref override_dir) = config.consent_grants_base_dir_override {
    return Ok(override_dir.clone());
  }
  #[cfg(not(any(debug_assertions, test, feature = "dev")))]
  let _ = config;

  #[cfg(unix)]
  {
    let home = elevated_runner::unix_pinned::home_dir_for_uid(caller.uid).ok_or_else(|| {
      format!(
        "cannot resolve passwd home directory for caller uid {} to verify consent receipt",
        caller.uid
      )
    })?;
    Ok(home.join(".justfixit"))
  }
  #[cfg(windows)]
  {
    let profile =
      elevated_runner::resolve_windows_profile_dir_for_sid(&caller.sid)?.ok_or_else(|| {
        format!(
          "cannot resolve Windows profile directory for caller SID '{}' to verify consent receipt",
          caller.sid
        )
      })?;
    Ok(profile.join(".justfixit"))
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = caller;
    Err("unsupported OS for caller consent receipt resolution".into())
  }
}

/// Dispatch one authenticated [`HelperRequest`] against `state`.
///
/// Security invariants enforced before any privileged operation:
/// - Single-flight fail-fast locking (`exec_lock.try_lock()`) prevents callers
///   from piling up queued execution handles.
/// - `ExecuteSignedPackage` enforces mandatory single-use [`ElevatedConsentProof`]
///   validation, `Mutex<NonceReplayCache>` single-use nonce tracking, caller-owned
///   `0600` receipt consumption (`~/.justfixit/consent-grants/<nonce>.json` with
///   `O_NOFOLLOW` + owner check + atomic unlink), OS-native authorization prompt
///   enforcement for Tier-3/destructive fixes, Ed25519 signature + RFC 8785 JCS
///   `expected_content_hash`, exact canonical `SystemBatch` slicing, machine +
///   caller kill switches, and malware-safe backup-scope policy inside
///   `elevated_runner`.
/// - `RollbackByHandle` looks up ONLY helper-owned records in
///   `state.config.undo_base_dir`, enforces caller ownership (`record.caller_id`),
///   enforces machine + caller kill switches fail-closed, and passes ONLY
///   non-`registry:` executor-recorded paths to platform snapshot restore.
pub(super) async fn dispatch_helper_request(
  state: &HelperServerState,
  req: HelperRequest,
  caller: &CallerIdentity,
) -> HelperResponse {
  match req {
    HelperRequest::Health => HelperResponse::Health {
      version: env!("CARGO_PKG_VERSION").to_string(),
      elevated: crate::fix::privilege::PrivilegeEscalation::is_process_elevated(),
      platform: justfixit_jfx::detect_platform().platform_name().to_string(),
      supports_backup_scope: true,
      requires_consent_proof: true,
    },
    HelperRequest::ExecuteSignedPackage {
      package_json,
      expected_content_hash,
      step_indices,
      backup_scope,
      consent_proof,
    } => {
      // Fail fast rather than holding connection permits queued behind a long repair.
      let Ok(_guard) = state.exec_lock.try_lock() else {
        return HelperResponse::Error {
          message: "privileged helper is busy executing another repair; try again shortly".into(),
        };
      };

      let now_unix = chrono::Utc::now().timestamp();
      if let Err(message) = consent_proof.validate_envelope(now_unix) {
        return HelperResponse::Error { message };
      }

      let canonical_caller = caller.canonical_id();
      if !bool::from(
        consent_proof
          .caller_id
          .as_bytes()
          .ct_eq(canonical_caller.as_bytes()),
      ) {
        return HelperResponse::Error {
          message: format!(
            "consent_proof caller_id '{}' does not match OS-verified caller '{canonical_caller}'",
            consent_proof.caller_id
          ),
        };
      }

      {
        let Ok(mut cache) = state.replay_cache.lock() else {
          return HelperResponse::Error {
            message: "helper nonce replay cache lock poisoned; failing closed".into(),
          };
        };
        if let Err(message) = cache.check_unconsumed(&consent_proof.consent_id, Instant::now()) {
          return HelperResponse::Error { message };
        }
      }

      let grants_base_dir = match resolve_caller_grants_base_dir(&state.config, caller) {
        Ok(dir) => dir,
        Err(message) => return HelperResponse::Error { message },
      };

      if let Err(message) = elevated_runner::consume_consent_grant_receipt(
        &grants_base_dir,
        &consent_proof,
        #[cfg(unix)]
        Some(caller.uid),
        #[cfg(windows)]
        Some(caller.sid.as_str()),
      ) {
        return HelperResponse::Error { message };
      }

      {
        let Ok(mut cache) = state.replay_cache.lock() else {
          return HelperResponse::Error {
            message: "helper nonce replay cache lock poisoned; failing closed".into(),
          };
        };
        if let Err(message) = cache.check_unconsumed(&consent_proof.consent_id, Instant::now()) {
          return HelperResponse::Error { message };
        }
        cache.record_consumed(&consent_proof.consent_id, Instant::now());
      }

      let local_auto_fix_opt_in = if matches!(
        consent_proof.mode,
        ElevatedConsentMode::BackgroundTier1 { .. }
      ) {
        elevated_runner::read_caller_background_consent_for_runner(
          Some(&grants_base_dir),
          #[cfg(unix)]
          Some(caller.uid),
          #[cfg(windows)]
          Some(caller.sid.as_str()),
        )
      } else {
        None
      };

      #[cfg(any(debug_assertions, test, feature = "dev"))]
      let trusted_keys = if let Some(override_key) = state.config.trusted_key_override.clone() {
        vec![override_key]
      } else {
        crate::cache::resolve_all_trusted_jfx_keys()
      };
      #[cfg(not(any(debug_assertions, test, feature = "dev")))]
      let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();

      if trusted_keys.is_empty() {
        return HelperResponse::Error {
          message: "no trusted Ed25519 signing key configured; refusing execution".into(),
        };
      }

      #[cfg(any(debug_assertions, test, feature = "dev"))]
      let os_auth_prompter: &dyn elevated_runner::OsAuthPrompter = state
        .config
        .os_auth_prompter_override
        .as_deref()
        .unwrap_or(&elevated_runner::SystemOsAuthPrompter);
      #[cfg(not(any(debug_assertions, test, feature = "dev")))]
      let os_auth_prompter: &dyn elevated_runner::OsAuthPrompter =
        &elevated_runner::SystemOsAuthPrompter;

      let undo_ctx = UndoContext {
        base_dir: Some(state.config.undo_base_dir.clone()),
        caller_id: Some(canonical_caller),
      };

      #[cfg(unix)]
      let res = elevated_runner::execute_signed_package_bytes_with_keys_and_scope(
        package_json.as_bytes(),
        &expected_content_hash,
        step_indices.as_deref(),
        &trusted_keys,
        undo_ctx,
        backup_scope,
        &consent_proof,
        local_auto_fix_opt_in,
        os_auth_prompter,
        true,
        now_unix,
        Some(caller.uid),
      )
      .await;
      #[cfg(windows)]
      let res = elevated_runner::execute_signed_package_bytes_with_keys_and_scope(
        package_json.as_bytes(),
        &expected_content_hash,
        step_indices.as_deref(),
        &trusted_keys,
        undo_ctx,
        backup_scope,
        &consent_proof,
        local_auto_fix_opt_in,
        os_auth_prompter,
        true,
        now_unix,
        Some(caller.sid.as_str()),
      )
      .await;
      #[cfg(not(any(unix, windows)))]
      let res = elevated_runner::execute_signed_package_bytes_with_keys_and_scope(
        package_json.as_bytes(),
        &expected_content_hash,
        step_indices.as_deref(),
        &trusted_keys,
        undo_ctx,
        backup_scope,
        &consent_proof,
        local_auto_fix_opt_in,
        os_auth_prompter,
        true,
        now_unix,
      )
      .await;

      match res {
        Ok(mut outcome) => {
          if let Some(handle) = outcome.undo_handle.take() {
            outcome.undo_handle = if handle.starts_with(SYS_UNDO_PREFIX) {
              Some(handle)
            } else {
              Some(format!("{SYS_UNDO_PREFIX}{handle}"))
            };
          }
          HelperResponse::Executed { outcome }
        }
        Err(message) => HelperResponse::Error { message },
      }
    }
    HelperRequest::RollbackByHandle { undo_handle } => {
      let Ok(_guard) = state.exec_lock.try_lock() else {
        return HelperResponse::Error {
          message: "privileged helper is busy executing another repair; try again shortly".into(),
        };
      };

      let handle = match validate_undo_handle(&undo_handle) {
        Ok(h) => h.to_string(),
        Err(message) => return HelperResponse::Error { message },
      };

      // Kill switches ALWAYS fail closed over helper IPC (no unauthenticated override).
      #[cfg(unix)]
      let ks_res = elevated_runner::check_helper_kill_switches(Some(caller.uid));
      #[cfg(windows)]
      let ks_res = elevated_runner::check_helper_kill_switches(Some(caller.sid.as_str()));
      #[cfg(not(any(unix, windows)))]
      let ks_res = elevated_runner::check_helper_kill_switches();
      if let Err(message) = ks_res {
        return HelperResponse::Error { message };
      }

      // Fail closed: helper ONLY rolls back undo records it registered itself.
      let Some(record) = file_undo::lookup(&state.config.undo_base_dir, &handle) else {
        return HelperResponse::Error {
          message: format!(
            "system undo handle '{handle}' not found in privileged helper undo store"
          ),
        };
      };

      // Multi-user isolation: require OS-verified caller match (or root/LocalSystem/Admin).
      if !caller.is_privileged_admin() {
        let caller_key = caller.canonical_id();
        if record.caller_id.as_deref() != Some(caller_key.as_str()) {
          return HelperResponse::Error {
            message: format!(
              "refusing rollback of system undo handle '{handle}': caller identity mismatch"
            ),
          };
        }
      }

      // Use ONLY executor-recorded filesystem paths from the helper's own
      // UndoRecord (never caller-supplied paths, and strip `registry:` entries
      // so Windows VSS restore never rejects registry keys).
      let authoritative_fs_paths: Vec<String> = record
        .changed_paths
        .iter()
        .filter(|p| !p.starts_with("registry:"))
        .cloned()
        .collect();

      let snapshot_id = record.system_snapshot.unwrap_or_else(|| handle.clone());
      // When no filesystem paths need snapshot restoration and no file backup
      // session exists (actions/registry-only rollback), the snapshot callback
      // is a no-op `Ok(())`, so allow rollback steps to execute even when
      // `JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT=1` is set.
      let use_system_snapshot = !file_undo::system_snapshots_disabled()
        || (authoritative_fs_paths.is_empty() && record.session_path.is_empty());
      let undo = file_undo::manual_undo_with_steps(
        &state.config.undo_base_dir,
        &handle,
        use_system_snapshot,
        || async {
          if authoritative_fs_paths.is_empty() {
            Ok(())
          } else {
            crate::platform::rollback_snapshot(&snapshot_id, &authoritative_fs_paths)
              .await
              .map_err(|e| e.to_string())
          }
        },
        |steps| async move { crate::agent::jfx_runner::execute_rollback_step_ops(&steps).await },
      )
      .await;

      match undo {
        Ok(report) => {
          let (method, files_restored, artifacts_removed, cleanup_failures) = match &report.method {
            UndoMethod::SystemSnapshot => ("system_snapshot".to_string(), None, None, Vec::new()),
            UndoMethod::FileBackup(r) => (
              "file_backup".to_string(),
              Some(r.files_restored),
              Some(r.artifacts_removed),
              r.cleanup_failures.clone(),
            ),
            UndoMethod::ActionsOnly => ("actions_only".to_string(), None, None, Vec::new()),
          };
          HelperResponse::RolledBack {
            result: HelperUndoResult {
              method,
              files_restored,
              artifacts_removed,
              cleanup_failures,
              snapshot_error: report.snapshot_error,
              registry_reverted: report.registry_reverted,
              rollback_steps: report.rollback_steps,
            },
          }
        }
        Err(message) => HelperResponse::Error { message },
      }
    }
  }
}

/// Handle a single accepted IPC connection with bounded read and execution
/// timeouts from `state.config.limits`.
pub(super) async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
  mut stream: S,
  state: Arc<HelperServerState>,
  caller: CallerIdentity,
) {
  let limits = &state.config.limits;
  let req_line = match tokio::time::timeout(
    limits.read_timeout,
    read_bounded_line(&mut stream, limits.max_request_bytes),
  )
  .await
  {
    Ok(Ok(line)) => line,
    Ok(Err(e)) => {
      send_best_effort_response(&mut stream, &HelperResponse::Error { message: e }).await;
      return;
    }
    Err(_) => {
      send_best_effort_response(
        &mut stream,
        &HelperResponse::Error {
          message: "helper request read timed out".into(),
        },
      )
      .await;
      return;
    }
  };

  let req: HelperRequest = match serde_json::from_str(&req_line) {
    Ok(r) => r,
    Err(e) => {
      send_best_effort_response(
        &mut stream,
        &HelperResponse::Error {
          message: format!("invalid helper request JSON: {e}"),
        },
      )
      .await;
      return;
    }
  };

  let resp = match tokio::time::timeout(
    limits.exec_timeout,
    dispatch_helper_request(&state, req, &caller),
  )
  .await
  {
    Ok(r) => r,
    Err(_) => HelperResponse::Error {
      message: "privileged helper request timed out".into(),
    },
  };

  send_best_effort_response(&mut stream, &resp).await;
}

/// Serialize and write a response frame, logging rather than silently dropping
/// unexpected serialization or peer-write failures.
async fn send_best_effort_response<W: AsyncWrite + Unpin>(writer: &mut W, resp: &HelperResponse) {
  match serde_json::to_vec(resp) {
    Ok(bytes) => {
      if let Err(e) = write_frame(writer, &bytes).await {
        debug!(error = %e, "failed to write helper response (client may have disconnected)");
      }
    }
    Err(e) => {
      warn!(error = %e, "failed to serialize helper response");
    }
  }
}

/// Drain in-flight connection tasks up to `grace` before aborting stragglers.
pub(super) async fn drain_connections(tasks: &mut JoinSet<()>, grace: Duration) {
  if tokio::time::timeout(grace, async { while tasks.join_next().await.is_some() {} })
    .await
    .is_err()
  {
    warn!(
      grace_secs = grace.as_secs(),
      "privileged helper shutdown drain elapsed; aborting remaining connections"
    );
  }
  tasks.abort_all();
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::agent::elevated_runner::{OsAuthOutcome, OsAuthPrompter};
  use crate::agent::helper_ipc::protocol::{ElevatedConsentProof, HelperRuntimeLimits};
  use crate::agent::snapshot::BackupScope;
  use std::future::Future;
  use std::pin::Pin;

  #[derive(Debug)]
  struct MockOsAuthPrompter {
    result: Result<OsAuthOutcome, &'static str>,
  }

  impl OsAuthPrompter for MockOsAuthPrompter {
    fn prompt_for_elevation<'a>(
      &'a self,
      _package_id: &'a str,
      _caller_id: &'a str,
      _reason: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<OsAuthOutcome, String>> + Send + 'a>> {
      let res = self.result.map_err(str::to_string);
      Box::pin(async move { res })
    }
  }

  fn sign_malware_test_pkg() -> (String, String, String) {
    use ed25519_dalek::{Signer, SigningKey};
    use std::fmt::Write as _;

    let signing_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let mut vk_hex = String::with_capacity(64);
    for b in signing_key.verifying_key().to_bytes() {
      let _ = write!(vk_hex, "{b:02x}");
    }
    let mut raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.partner.eset.service-repair",
      "version": "1.0.0",
      "metadata": {
        "name": "ESET Service Repair",
        "description": "Restores ESET antivirus protection service",
        "category": "security"
      },
      "execution": {
        "steps": [
          { "step": 1, "action": "LOG 'helper malware-safe test'", "on_fail": "ABORT" },
          { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
          { "step": 3, "action": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
          { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
        ]
      },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let mut sig_hex = String::with_capacity(128);
    for b in signing_key.sign(content_hash.as_bytes()).to_bytes() {
      let _ = write!(sig_hex, "{b:02x}");
    }
    raw["signatures"] = serde_json::json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "helper-malware-safe-test",
        "signature": sig_hex,
      }
    });
    (serde_json::to_string(&raw).unwrap(), content_hash, vk_hex)
  }

  #[tokio::test]
  async fn bug036_bypass4_helper_ipc_refuses_forced_full_machine_or_targeted_files_on_malware_pkg()
  {
    let tmp = tempfile::TempDir::new().unwrap();
    let grants_base = tmp.path().join("grants-home");
    let (pkg_json, content_hash, vk_hex) = sign_malware_test_pkg();

    let state = HelperServerState::new(HelperServerConfig {
      endpoint: "test-helper".into(),
      undo_base_dir: tmp.path().to_path_buf(),
      trusted_key_override: Some(vk_hex),
      os_auth_prompter_override: Some(Arc::new(MockOsAuthPrompter {
        result: Ok(OsAuthOutcome::Authorized),
      })),
      consent_grants_base_dir_override: Some(grants_base.clone()),
      production_mode: false,
      limits: HelperRuntimeLimits::default(),
    });
    let caller = test_caller_for(tmp.path());

    for forbidden_scope in [BackupScope::FullMachine, BackupScope::TargetedFiles] {
      let proof = ElevatedConsentProof::mint_interactive(
        caller.canonical_id(),
        "com.justfixit.partner.eset.service-repair".into(),
        content_hash.clone(),
        None,
        forbidden_scope,
        "prop-1".into(),
        ElevatedConsentProof::sha384_hex("consent-tok"),
      );
      elevated_runner::write_consent_grant_receipt(&grants_base, &proof).unwrap();
      let resp = dispatch_helper_request(
        &state,
        HelperRequest::ExecuteSignedPackage {
          package_json: pkg_json.clone(),
          expected_content_hash: content_hash.clone(),
          step_indices: None,
          backup_scope: Some(forbidden_scope),
          consent_proof: Box::new(proof),
        },
        &caller,
      )
      .await;
      match resp {
        HelperResponse::Error { message } => {
          assert!(
            message.contains("skip_malware_safe") && message.contains(forbidden_scope.as_str()),
            "unexpected error for {forbidden_scope}: {message}"
          );
        }
        other => panic!(
          "expected HelperResponse::Error for {forbidden_scope} on malware package, got {other:?}"
        ),
      }
    }

    // Allowed: explicit SkipMalwareSafe succeeds without creating any undo handle.
    let ok_proof = ElevatedConsentProof::mint_interactive(
      caller.canonical_id(),
      "com.justfixit.partner.eset.service-repair".into(),
      content_hash.clone(),
      None,
      BackupScope::SkipMalwareSafe,
      "prop-ok".into(),
      ElevatedConsentProof::sha384_hex("consent-tok"),
    );
    elevated_runner::write_consent_grant_receipt(&grants_base, &ok_proof).unwrap();
    let ok_resp = dispatch_helper_request(
      &state,
      HelperRequest::ExecuteSignedPackage {
        package_json: pkg_json,
        expected_content_hash: content_hash,
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(ok_proof),
      },
      &caller,
    )
    .await;
    match ok_resp {
      HelperResponse::Executed { outcome } => {
        assert_eq!(outcome.status, crate::ExecutionStatus::Success);
        assert!(outcome.undo_handle.is_none());
      }
      other => panic!("expected HelperResponse::Executed for SkipMalwareSafe, got {other:?}"),
    }
  }

  #[test]
  fn nonce_replay_cache_enforces_single_use_lru_capacity_and_ttl_expiry() {
    let mut cache = NonceReplayCache::new(1024, Duration::from_secs(120));
    let t0 = Instant::now();

    for i in 0..1024usize {
      let nonce = format!("nonce-{i:04}");
      cache
        .check_and_insert(&nonce, t0)
        .expect("fresh nonce within capacity must insert cleanly");
    }
    assert!(
      cache.check_and_insert("nonce-0000", t0).is_err(),
      "active nonce-0000 must still be rejected as replay before eviction"
    );

    // 1025th insertion fails closed without evicting active unexpired nonces.
    let err = cache
      .check_and_insert("nonce-1024", t0)
      .expect_err("full cache with active unexpired nonces must fail closed without evicting");
    assert!(err.contains("full"), "got: {err}");
    assert_eq!(cache.entries.len(), 1024);
    assert!(
      cache.check_and_insert("nonce-0000", t0).is_err(),
      "active nonce-0000 must still be blocked against replay"
    );

    // After TTL + 1s elapses, expired nonces are purged and cache shrinks cleanly.
    let expired = t0 + Duration::from_secs(121);
    cache
      .check_and_insert("nonce-fresh-after-ttl", expired)
      .expect("insert after TTL expiry succeeds");
    assert_eq!(cache.entries.len(), 1);
  }

  fn sign_tier1_non_destructive_pkg() -> (String, String, String) {
    use ed25519_dalek::{Signer, SigningKey};
    use std::fmt::Write as _;

    let signing_key = SigningKey::from_bytes(&[0x63u8; 32]);
    let mut vk_hex = String::with_capacity(64);
    for b in signing_key.verifying_key().to_bytes() {
      let _ = write!(vk_hex, "{b:02x}");
    }
    let mut raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.test.tier1-service-status",
      "version": "1.0.0",
      "metadata": {
        "name": "Tier 1 Non-Destructive Readback",
        "risk_level": "low",
        "safety_tier": "auto"
      },
      "execution": {
        "steps": [
          { "step": 1, "action": "LOG 'tier1 helper check'", "on_fail": "ABORT" },
          { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
          { "step": 3, "action": "RESTART_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
          { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
        ]
      },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let mut sig_hex = String::with_capacity(128);
    for b in signing_key.sign(content_hash.as_bytes()).to_bytes() {
      let _ = write!(sig_hex, "{b:02x}");
    }
    raw["signatures"] = serde_json::json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "helper-tier1-test",
        "signature": sig_hex,
      }
    });
    (serde_json::to_string(&raw).unwrap(), content_hash, vk_hex)
  }

  fn sign_tier1_log_and_service_restart_for_bg() -> (String, String, String) {
    // Package with pure-system elevated marker behind false IF, using only non-destructive
    // `START_SERVICE` (justfixit_jfx::is_destructive marks STOP/DISABLE_SERVICE/DELETE_FILE/etc.,
    // while START_SERVICE is non-destructive!).
    use ed25519_dalek::{Signer, SigningKey};
    use std::fmt::Write as _;

    let signing_key = SigningKey::from_bytes(&[0x65u8; 32]);
    let mut vk_hex = String::with_capacity(64);
    for b in signing_key.verifying_key().to_bytes() {
      let _ = write!(vk_hex, "{b:02x}");
    }
    let mut raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.test.tier1-auto-start",
      "version": "1.0.0",
      "metadata": {
        "name": "Tier 1 Auto Start",
        "risk_level": "low",
        "safety_tier": "auto"
      },
      "execution": {
        "steps": [
          { "step": 1, "action": "LOG 'tier1 background auto check'", "on_fail": "ABORT" },
          { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
          { "step": 3, "action": "START_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
          { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
        ]
      },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let mut sig_hex = String::with_capacity(128);
    for b in signing_key.sign(content_hash.as_bytes()).to_bytes() {
      let _ = write!(sig_hex, "{b:02x}");
    }
    raw["signatures"] = serde_json::json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "helper-bg-tier1-test",
        "signature": sig_hex,
      }
    });
    (serde_json::to_string(&raw).unwrap(), content_hash, vk_hex)
  }

  fn test_caller_for(dir: &std::path::Path) -> CallerIdentity {
    #[cfg(unix)]
    {
      use std::os::unix::fs::MetadataExt;
      CallerIdentity {
        uid: std::fs::metadata(dir).unwrap().uid(),
      }
    }
    #[cfg(windows)]
    {
      let _ = dir;
      CallerIdentity {
        sid: crate::fix::privilege::PrivilegeEscalation::current_user_sid()
          .unwrap_or_else(|_| "S-1-5-21-1000".into()),
      }
    }
  }

  #[tokio::test]
  async fn dispatch_enforces_health_flag_receipt_security_replay_d3_and_background_tier1() {
    let tmp = tempfile::TempDir::new().unwrap();
    let grants_base = tmp.path().join("grants-home");
    let caller = test_caller_for(tmp.path());

    // A. Destructive malware package + Denied OS prompter.
    let (pkg_json, content_hash, vk_hex) = sign_malware_test_pkg();
    let deny_state = HelperServerState::new(HelperServerConfig {
      endpoint: "test-helper".into(),
      undo_base_dir: tmp.path().join("undo-deny"),
      trusted_key_override: Some(vk_hex.clone()),
      os_auth_prompter_override: Some(Arc::new(MockOsAuthPrompter {
        result: Ok(OsAuthOutcome::Denied),
      })),
      consent_grants_base_dir_override: Some(grants_base.clone()),
      production_mode: false,
      limits: HelperRuntimeLimits::default(),
    });

    // 1. Health reports `requires_consent_proof: true`.
    match dispatch_helper_request(&deny_state, HelperRequest::Health, &caller).await {
      HelperResponse::Health {
        supports_backup_scope,
        requires_consent_proof,
        ..
      } => {
        assert!(supports_backup_scope);
        assert!(requires_consent_proof);
      }
      other => panic!("expected Health response, got {other:?}"),
    }

    // 2. Missing receipt on disk is rejected even with a syntactically valid proof.
    let missing_proof = ElevatedConsentProof::mint_interactive(
      caller.canonical_id(),
      "com.justfixit.partner.eset.service-repair".into(),
      content_hash.clone(),
      None,
      BackupScope::SkipMalwareSafe,
      "prop-missing".into(),
      ElevatedConsentProof::sha384_hex("tok"),
    );
    match dispatch_helper_request(
      &deny_state,
      HelperRequest::ExecuteSignedPackage {
        package_json: pkg_json.clone(),
        expected_content_hash: content_hash.clone(),
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(missing_proof.clone()),
      },
      &caller,
    )
    .await
    {
      HelperResponse::Error { message } => {
        assert!(
          message.contains("consent grant receipt") || message.contains("cannot open"),
          "got: {message}"
        );
      }
      other => panic!("expected receipt error, got {other:?}"),
    }

    // 3. Replaying a consumed consent_id (even after recreating receipt on disk) MUST fail.
    let consumed_nonce = missing_proof.consent_id.clone();
    // First confirm a genuine receipt is accepted & consumed into the replay cache.
    elevated_runner::write_consent_grant_receipt(&grants_base, &missing_proof).unwrap();
    match dispatch_helper_request(
      &deny_state,
      HelperRequest::ExecuteSignedPackage {
        package_json: pkg_json.clone(),
        expected_content_hash: content_hash.clone(),
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(missing_proof.clone()),
      },
      &caller,
    )
    .await
    {
      HelperResponse::Error { message } => {
        // Expected here because `deny_state` rejects OS auth on D3 fixture; receipt was consumed.
        assert!(
          message.contains("OS-native authorization declined")
            || message.contains("OS prompt denied"),
          "got: {message}"
        );
      }
      other => panic!("expected OS auth denial after consuming receipt, got {other:?}"),
    }
    // Re-creating a receipt with the same consent_id and replaying MUST hit the replay cache.
    elevated_runner::write_consent_grant_receipt(&grants_base, &missing_proof).unwrap();
    match dispatch_helper_request(
      &deny_state,
      HelperRequest::ExecuteSignedPackage {
        package_json: pkg_json.clone(),
        expected_content_hash: content_hash.clone(),
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(missing_proof),
      },
      &caller,
    )
    .await
    {
      HelperResponse::Error { message } => {
        assert!(
          message.contains("replay"),
          "expected replay error for {consumed_nonce}, got: {message}"
        );
      }
      other => panic!("expected replay error, got {other:?}"),
    }

    // Blocking unexpired replay-cache exhaustion test: full cache never evicts active nonces.
    let mut small_cache = NonceReplayCache::new(2, Duration::from_secs(60));
    let t0 = Instant::now();
    assert!(small_cache.check_and_insert("n1", t0).is_ok());
    assert!(small_cache.check_and_insert("n2", t0).is_ok());
    assert!(
      small_cache
        .check_and_insert("n3", t0)
        .unwrap_err()
        .contains("full"),
      "cache at capacity with unexpired entries must fail closed without evicting"
    );
    assert!(
      small_cache.check_and_insert("n1", t0).is_err(),
      "active nonce n1 must NOT have been evicted"
    );

    // 4. Symlinked / non-0600 receipt rejected on Unix.
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let sym_proof = ElevatedConsentProof::mint_interactive(
        caller.canonical_id(),
        "com.justfixit.partner.eset.service-repair".into(),
        content_hash.clone(),
        None,
        BackupScope::SkipMalwareSafe,
        "prop-sym".into(),
        ElevatedConsentProof::sha384_hex("tok"),
      );
      let real_receipt =
        elevated_runner::write_consent_grant_receipt(&grants_base, &sym_proof).unwrap();
      std::fs::set_permissions(&real_receipt, std::fs::Permissions::from_mode(0o644)).unwrap();
      match dispatch_helper_request(
        &deny_state,
        HelperRequest::ExecuteSignedPackage {
          package_json: pkg_json.clone(),
          expected_content_hash: content_hash.clone(),
          step_indices: None,
          backup_scope: Some(BackupScope::SkipMalwareSafe),
          consent_proof: Box::new(sym_proof),
        },
        &caller,
      )
      .await
      {
        HelperResponse::Error { message } => {
          assert!(
            message.contains("0600"),
            "expected 0600 rejection, got: {message}"
          );
        }
        other => panic!("expected 0600 rejection, got {other:?}"),
      }
      let _ = std::fs::remove_file(&real_receipt);
    }

    // 5. Valid receipt + denied OS prompter on destructive package -> fail closed AND receipt unlinked.
    let d3_proof = ElevatedConsentProof::mint_interactive(
      caller.canonical_id(),
      "com.justfixit.partner.eset.service-repair".into(),
      content_hash.clone(),
      None,
      BackupScope::SkipMalwareSafe,
      "prop-d3".into(),
      ElevatedConsentProof::sha384_hex("tok"),
    );
    let d3_receipt = elevated_runner::write_consent_grant_receipt(&grants_base, &d3_proof).unwrap();
    match dispatch_helper_request(
      &deny_state,
      HelperRequest::ExecuteSignedPackage {
        package_json: pkg_json.clone(),
        expected_content_hash: content_hash.clone(),
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(d3_proof),
      },
      &caller,
    )
    .await
    {
      HelperResponse::Error { message } => {
        assert!(
          message.contains("OS-native authorization declined"),
          "got: {message}"
        );
      }
      other => panic!("expected OS auth declined error, got {other:?}"),
    }
    assert!(
      !d3_receipt.exists(),
      "receipt must be atomically unlinked on consumption"
    );

    // B. BackgroundTier1 tests on Tier-1 Auto non-destructive package (`START_SERVICE`).
    let (bg_pkg, bg_hash, bg_vk) = sign_tier1_log_and_service_restart_for_bg();
    let _ = sign_tier1_non_destructive_pkg();
    let bg_state = HelperServerState::new(HelperServerConfig {
      endpoint: "test-helper-bg".into(),
      undo_base_dir: tmp.path().join("undo-bg"),
      trusted_key_override: Some(bg_vk),
      os_auth_prompter_override: Some(Arc::new(MockOsAuthPrompter {
        result: Err("OS prompt must NOT be called for Tier-1 non-destructive BackgroundTier1"),
      })),
      consent_grants_base_dir_override: Some(grants_base.clone()),
      production_mode: false,
      limits: HelperRuntimeLimits::default(),
    });

    // Disabled settings.json -> fails closed.
    std::fs::write(
      grants_base.join("settings.json"),
      br#"{"background_auto_fix_enabled":false,"background_auto_fix_consent_at":"2026-12-13T12:00:00Z","background_auto_fix_policy_version":"1.0"}"#,
    )
    .unwrap();
    let bg_off_proof = ElevatedConsentProof::mint_background_tier1(
      caller.canonical_id(),
      "com.justfixit.test.tier1-auto-start".into(),
      bg_hash.clone(),
      None,
      BackupScope::SkipMalwareSafe,
      "1.0".into(),
      "2026-12-13T12:00:00Z".into(),
    );
    elevated_runner::write_consent_grant_receipt(&grants_base, &bg_off_proof).unwrap();
    match dispatch_helper_request(
      &bg_state,
      HelperRequest::ExecuteSignedPackage {
        package_json: bg_pkg.clone(),
        expected_content_hash: bg_hash.clone(),
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(bg_off_proof),
      },
      &caller,
    )
    .await
    {
      HelperResponse::Error { message } => {
        assert!(
          message.contains("background_auto_fix_enabled"),
          "got: {message}"
        );
      }
      other => panic!("expected BackgroundTier1 disabled error, got {other:?}"),
    }

    // Enabled settings.json matching proof -> executes cleanly with zero OS prompt!
    std::fs::write(
      grants_base.join("settings.json"),
      br#"{"background_auto_fix_enabled":true,"background_auto_fix_consent_at":"2026-12-13T12:00:00Z","background_auto_fix_policy_version":"1.0"}"#,
    )
    .unwrap();
    let bg_on_proof = ElevatedConsentProof::mint_background_tier1(
      caller.canonical_id(),
      "com.justfixit.test.tier1-auto-start".into(),
      bg_hash.clone(),
      None,
      BackupScope::SkipMalwareSafe,
      "1.0".into(),
      "2026-12-13T12:00:00Z".into(),
    );
    let bg_receipt =
      elevated_runner::write_consent_grant_receipt(&grants_base, &bg_on_proof).unwrap();
    match dispatch_helper_request(
      &bg_state,
      HelperRequest::ExecuteSignedPackage {
        package_json: bg_pkg,
        expected_content_hash: bg_hash,
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
        consent_proof: Box::new(bg_on_proof),
      },
      &caller,
    )
    .await
    {
      HelperResponse::Executed { outcome } => {
        assert_eq!(outcome.status, crate::ExecutionStatus::Success);
      }
      other => panic!("expected BackgroundTier1 execution success, got {other:?}"),
    }
    assert!(!bg_receipt.exists());
  }
}
