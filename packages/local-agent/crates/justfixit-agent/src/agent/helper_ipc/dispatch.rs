//! Request dispatch, connection lifecycle, and graceful shutdown draining
//! shared between Windows named-pipe and Unix domain-socket helper transports.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::agent::elevated_runner;
use crate::agent::jfx_runner::UndoContext;
use crate::fix::file_undo::{self, UndoMethod};

use super::protocol::{
  CallerIdentity, HelperRequest, HelperResponse, HelperUndoResult, read_bounded_line,
  validate_undo_handle, write_frame,
};
use super::{HelperServerConfig, SYS_UNDO_PREFIX};

/// Shared execution state held across connections of one helper server.
pub(super) struct HelperServerState {
  pub(super) config: HelperServerConfig,
  pub(super) exec_lock: Mutex<()>,
}

/// Dispatch one authenticated [`HelperRequest`] against `state`.
///
/// Security invariants enforced before any privileged operation:
/// - Single-flight fail-fast locking (`exec_lock.try_lock()`) prevents callers
///   from piling up queued execution handles.
/// - `ExecuteSignedPackage` re-verifies the Ed25519 signature, RFC 8785 JCS
///   `expected_content_hash`, exact canonical `SystemBatch` slicing, machine +
///   caller kill switches, and malware-safe backup-scope policy (refusing
///   caller-forced `FullMachine`/`TargetedFiles` on malware/security packages,
///   `BUG-036`) inside `elevated_runner`.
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
    },
    HelperRequest::ExecuteSignedPackage {
      package_json,
      expected_content_hash,
      step_indices,
      backup_scope,
    } => {
      // Fail fast rather than holding connection permits queued behind a long repair.
      let Ok(_guard) = state.exec_lock.try_lock() else {
        return HelperResponse::Error {
          message: "privileged helper is busy executing another repair; try again shortly".into(),
        };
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

      let undo_ctx = UndoContext {
        base_dir: Some(state.config.undo_base_dir.clone()),
        caller_id: Some(caller.canonical_id()),
      };

      #[cfg(unix)]
      let res = elevated_runner::execute_signed_package_bytes_with_keys_and_scope(
        package_json.as_bytes(),
        &expected_content_hash,
        step_indices.as_deref(),
        &trusted_keys,
        undo_ctx,
        backup_scope,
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
  use crate::agent::helper_ipc::protocol::HelperRuntimeLimits;
  use crate::agent::snapshot::BackupScope;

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
        "signer": "helper-bug036-test",
        "signature": sig_hex,
      }
    });
    (serde_json::to_string(&raw).unwrap(), content_hash, vk_hex)
  }

  #[tokio::test]
  async fn bug036_bypass4_helper_ipc_refuses_forced_full_machine_or_targeted_files_on_malware_pkg()
  {
    let tmp = tempfile::TempDir::new().unwrap();
    let (pkg_json, content_hash, vk_hex) = sign_malware_test_pkg();

    let state = HelperServerState {
      config: HelperServerConfig {
        endpoint: "test-helper".into(),
        undo_base_dir: tmp.path().to_path_buf(),
        trusted_key_override: Some(vk_hex),
        production_mode: false,
        limits: HelperRuntimeLimits::default(),
      },
      exec_lock: Mutex::new(()),
    };
    #[cfg(unix)]
    let caller = {
      use std::os::unix::fs::MetadataExt;
      // Use the current process UID (via the freshly created TempDir owner) so `/etc/passwd`
      // home-directory resolution succeeds on both macOS (UID 501) and Linux CI runners (UID 1001)
      // without requiring `unsafe` FFI.
      CallerIdentity {
        uid: std::fs::metadata(tmp.path()).unwrap().uid(),
      }
    };
    #[cfg(windows)]
    let caller = CallerIdentity {
      sid: "S-1-5-21-1000".into(),
    };

    for forbidden_scope in [BackupScope::FullMachine, BackupScope::TargetedFiles] {
      let resp = dispatch_helper_request(
        &state,
        HelperRequest::ExecuteSignedPackage {
          package_json: pkg_json.clone(),
          expected_content_hash: content_hash.clone(),
          step_indices: None,
          backup_scope: Some(forbidden_scope),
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
    let ok_resp = dispatch_helper_request(
      &state,
      HelperRequest::ExecuteSignedPackage {
        package_json: pkg_json,
        expected_content_hash: content_hash,
        step_indices: None,
        backup_scope: Some(BackupScope::SkipMalwareSafe),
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
}
