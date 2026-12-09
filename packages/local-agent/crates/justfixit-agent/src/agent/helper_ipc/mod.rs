//! Phase 1B: Signed-Package-Only Privileged Helper IPC (`--helper-service` / Windows SCM).
//!
//! Enables **zero-prompt** certified system repairs and system-level Undo when the
//! privileged helper service is installed (`JustFixItAgent` LocalSystem service on
//! Windows, or `ai.justfixit.helper` root `LaunchDaemon` / `systemd` unit on
//! macOS/Linux), while maintaining a strict zero-trust elevation boundary:
//!
//! - **Zero arbitrary shell or path execution:** Every execution request carries
//!   an inline Ed25519-signed JFX payload (no cross-account file TOCTOU) and its
//!   expected RFC 8785 JCS `sha256:<64-hex>` content hash.
//! - **Anti-cherry-picking enforcement:** Pure-system packages run atomically
//!   (`step_indices = None`). Mixed packages accept ONLY the exact single
//!   `TransactionSegment::SystemBatch` computed by `plan_split_transactions`.
//! - **Caller-bound helper-owned rollback:** `RollbackByHandle` accepts ONLY
//!   `undo_handle`, enforces caller ownership (`record.caller_id`) and machine +
//!   caller kill switches fail-closed, and restores strictly from the helper's
//!   own persisted `UndoRecord.changed_paths` (filtering out `registry:` entries
//!   before invoking snapshot rollback).
//! - **Why custom newline-JSON framing instead of an RPC crate:** The privileged
//!   helper runs as `LocalSystem`/`root` and intentionally exposes exactly three
//!   request variants (`Health`, `ExecuteSignedPackage`, `RollbackByHandle`) over
//!   OS-authenticated local pipes/sockets (`tokio`), avoiding the reflection,
//!   streaming, and HTTP parser attack surface of full gRPC/JSON-RPC frameworks.

mod dispatch;
mod protocol;
#[cfg(unix)]
mod unix_transport;
#[cfg(windows)]
mod windows_transport;

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::watch;

use crate::ExecutionOutcome;

pub use protocol::{
  HelperRequest, HelperResponse, HelperRuntimeLimits, HelperUndoResult, validate_undo_handle,
};

/// Prefix applied to `undo_handle` values created by the privileged helper so
/// the per-user agent routes `rollback_fix` back to the privileged helper.
pub const SYS_UNDO_PREFIX: &str = "sys:";

/// Production Windows named-pipe endpoint served by `JustFixItAgent` LocalSystem service.
#[cfg(windows)]
pub const WINDOWS_HELPER_PIPE: &str = r"\\.\pipe\justfixit-helper-system";

/// Production macOS Unix domain socket endpoint served by `ai.justfixit.helper`.
///
/// On macOS, `/var` is a standard firmlink normalized to `/private/var` by
/// `unix_pinned::open_pinned_dir_no_symlink`.
#[cfg(target_os = "macos")]
pub const UNIX_HELPER_SOCKET: &str = "/var/run/justfixit/helper.sock";

/// Production Linux Unix domain socket endpoint served by `ai.justfixit.helper`.
///
/// Uses canonical `/run` rather than FHS symlink `/var/run` so `O_NOFOLLOW`
/// directory pinning succeeds cleanly on systemd Linux distributions.
#[cfg(all(unix, not(target_os = "macos")))]
pub const UNIX_HELPER_SOCKET: &str = "/run/justfixit/helper.sock";

/// Configuration for running a privileged helper server instance.
#[derive(Debug, Clone)]
pub struct HelperServerConfig {
  /// Windows named pipe path (`\\.\pipe\...`) or Unix socket file path.
  pub endpoint: String,
  /// Directory storing helper-owned `undo/` records (OS system data directory in production).
  pub undo_base_dir: PathBuf,
  /// Optional explicit trusted Ed25519 public key hex — strictly dev/test only
  /// so release builds always enforce the compiled-in trust anchor.
  #[cfg(any(debug_assertions, test, feature = "dev"))]
  pub trusted_key_override: Option<String>,
  /// Whether this is the production multi-user system endpoint (`AU` + Medium-IL
  /// pipe DACL/SACL or `0o666` Unix socket) vs. a private single-user test endpoint.
  pub production_mode: bool,
  /// Validated size limits, concurrency caps, and timeouts.
  pub limits: HelperRuntimeLimits,
}

impl HelperServerConfig {
  /// Build the default production configuration for the installed system helper.
  ///
  /// # Errors
  /// Returns an error on unsupported operating systems or if the OS system data
  /// directory cannot be resolved authoritatively.
  pub fn production() -> Result<Self, String> {
    #[cfg(windows)]
    let endpoint = WINDOWS_HELPER_PIPE.to_string();
    #[cfg(unix)]
    let endpoint = UNIX_HELPER_SOCKET.to_string();
    #[cfg(not(any(unix, windows)))]
    return Err("privileged helper service is unsupported on this OS".into());

    let undo_base_dir = default_helper_undo_base_dir()?;
    let config = Self {
      endpoint,
      undo_base_dir,
      #[cfg(any(debug_assertions, test, feature = "dev"))]
      trusted_key_override: None,
      production_mode: true,
      limits: HelperRuntimeLimits::default(),
    };
    config.validate()?;
    Ok(config)
  }

  /// Validate endpoint, undo directory, and runtime limits fail-closed.
  ///
  /// # Errors
  /// Returns a descriptive error if `endpoint` is empty, `undo_base_dir` is
  /// empty, or [`HelperRuntimeLimits::validate`] fails.
  pub fn validate(&self) -> Result<(), String> {
    if self.endpoint.trim().is_empty() {
      return Err("helper endpoint must not be empty".into());
    }
    if self.undo_base_dir.as_os_str().is_empty() {
      return Err("helper undo_base_dir must not be empty".into());
    }
    self.limits.validate()
  }
}

/// Resolve the privileged helper's authoritative OS system state directory.
///
/// Never uses `dirs::home_dir()` / `systemprofile` / mutable `$HOME`:
/// - **Windows:** `%ProgramData%\JustFixIt` (verified via `FOLDERID_ProgramData`)
/// - **macOS:** `/Library/Application Support/JustFixIt`
/// - **Linux:** `/var/lib/justfixit`
///
/// # Errors
/// Returns an error if the OS is unsupported or `FOLDERID_ProgramData` cannot
/// be queried on Windows.
pub fn default_helper_undo_base_dir() -> Result<PathBuf, String> {
  #[cfg(windows)]
  {
    let pd = crate::fix::privilege::PrivilegeEscalation::verified_windows_program_data_dir()?;
    Ok(pd.join("JustFixIt"))
  }
  #[cfg(target_os = "macos")]
  {
    Ok(PathBuf::from("/Library/Application Support/JustFixIt"))
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    Ok(PathBuf::from("/var/lib/justfixit"))
  }
  #[cfg(not(any(unix, windows)))]
  {
    Err("privileged helper undo store unsupported on this OS".into())
  }
}

/// Run the production system privileged helper server until `shutdown` fires.
///
/// # Errors
/// Returns an error if production configuration, directory hardening, or
/// transport binding fails.
pub async fn run_system_helper_server(shutdown: watch::Receiver<bool>) -> Result<(), String> {
  let config = HelperServerConfig::production()?;
  run_helper_server(config, shutdown).await
}

/// Run a privileged helper server with an explicit [`HelperServerConfig`].
///
/// Validates `config` fail-closed before binding any transport. In
/// `production_mode`, ensures both `config.undo_base_dir` and
/// `config.undo_base_dir/undo` exist with owner-only private permissions /
/// non-reparse ACLs so standalone `--helper-service` launches share the same
/// undo-store protection as Windows SCM mode.
///
/// # Errors
/// Returns an error if configuration validation, directory hardening, or
/// listener setup fails.
pub async fn run_helper_server(
  config: HelperServerConfig,
  shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
  config.validate()?;

  if config.production_mode {
    crate::comms::ipc_server::ensure_private_dir(&config.undo_base_dir).map_err(|e| {
      format!(
        "failed to harden helper undo base dir '{}': {e}",
        config.undo_base_dir.display()
      )
    })?;
    let undo_sub = config.undo_base_dir.join("undo");
    crate::comms::ipc_server::ensure_private_dir(&undo_sub).map_err(|e| {
      format!(
        "failed to harden helper undo store dir '{}': {e}",
        undo_sub.display()
      )
    })?;
  }

  #[cfg(windows)]
  {
    windows_transport::run_server(config, shutdown).await
  }
  #[cfg(unix)]
  {
    unix_transport::run_server(config, shutdown).await
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (config, shutdown);
    Err("privileged helper server is unsupported on this OS".into())
  }
}

/// Return the canonical `uid:<uid>` / `sid:<sid>` caller ID for the current
/// process in dev/test builds so integration tests can seed caller-owned undo
/// records without duplicating OS credential lookups.
#[cfg(any(debug_assertions, test, feature = "dev"))]
pub fn current_caller_canonical_id_for_test() -> Result<String, String> {
  #[cfg(unix)]
  {
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    let uid = unsafe { libc::geteuid() };
    Ok(format!("uid:{uid}"))
  }
  #[cfg(windows)]
  {
    let sid = crate::comms::ipc_server::current_user_sid_string_for_helper()
      .map_err(|e| format!("failed to resolve current Windows SID: {e}"))?;
    Ok(format!("sid:{sid}"))
  }
  #[cfg(not(any(unix, windows)))]
  {
    Ok("unknown".to_string())
  }
}

/// Client for communicating with the local signed-package-only privileged helper.
#[derive(Debug, Clone)]
pub struct HelperClient {
  endpoint: String,
  allow_current_user_owner: bool,
  limits: HelperRuntimeLimits,
}

impl HelperClient {
  /// Construct a production client targeting the OS system helper endpoint
  /// (`\\.\pipe\justfixit-helper-system` on Windows, `/var/run/justfixit/helper.sock`
  /// on macOS, or `/run/justfixit/helper.sock` on Linux).
  ///
  /// Returns `None` on unsupported operating systems.
  pub fn system() -> Option<Self> {
    #[cfg(windows)]
    {
      Some(Self {
        endpoint: WINDOWS_HELPER_PIPE.to_string(),
        allow_current_user_owner: false,
        limits: HelperRuntimeLimits::default(),
      })
    }
    #[cfg(unix)]
    {
      Some(Self {
        endpoint: UNIX_HELPER_SOCKET.to_string(),
        allow_current_user_owner: false,
        limits: HelperRuntimeLimits::default(),
      })
    }
    #[cfg(not(any(unix, windows)))]
    {
      None
    }
  }

  /// Construct a test/dev client targeting an explicit local endpoint owned by
  /// the current user. Compiled out in release builds without feature `"dev"`.
  #[cfg(any(debug_assertions, test, feature = "dev"))]
  pub fn for_test_endpoint(endpoint: impl Into<String>) -> Self {
    Self {
      endpoint: endpoint.into(),
      allow_current_user_owner: true,
      limits: HelperRuntimeLimits::default(),
    }
  }

  /// Construct a test/dev client with explicit validated [`HelperRuntimeLimits`].
  ///
  /// # Errors
  /// Returns an error if `limits.validate()` fails.
  #[cfg(any(debug_assertions, test, feature = "dev"))]
  pub fn for_test_endpoint_with_limits(
    endpoint: impl Into<String>,
    limits: HelperRuntimeLimits,
  ) -> Result<Self, String> {
    limits.validate()?;
    Ok(Self {
      endpoint: endpoint.into(),
      allow_current_user_owner: true,
      limits,
    })
  }

  /// Send a single [`HelperRequest`] with bounded timeout and OS peer-owner
  /// verification.
  ///
  /// # Errors
  /// Returns an error if the helper is unavailable, fails owner/peer-cred
  /// verification, times out, or returns an invalid frame.
  pub async fn send(
    &self,
    req: &HelperRequest,
    timeout: Duration,
  ) -> Result<HelperResponse, String> {
    #[cfg(windows)]
    {
      windows_transport::send_request(
        &self.endpoint,
        req,
        self.allow_current_user_owner,
        timeout,
        &self.limits,
      )
      .await
    }
    #[cfg(unix)]
    {
      unix_transport::send_request(
        &self.endpoint,
        req,
        self.allow_current_user_owner,
        timeout,
        &self.limits,
      )
      .await
    }
    #[cfg(not(any(unix, windows)))]
    {
      let _ = (req, timeout);
      Err("privileged helper client unsupported on this OS".into())
    }
  }

  /// Fast health probe verifying the helper is reachable, owner-verified, and
  /// responsive within `limits.connect_timeout`.
  pub async fn is_available(&self) -> bool {
    self.probe_backup_scope_support().await.is_some()
  }

  /// Probe helper liveness and whether it enforces `backup_scope` (`FEAT-011`).
  ///
  /// Returns `None` if the helper is unavailable, `Some(true)` if the helper
  /// supports `backup_scope`, and `Some(false)` if an older pre-`FEAT-011`
  /// helper daemon is installed (in which case callers MUST NOT delegate
  /// `SkipMalwareSafe` or `TargetedFiles` to it).
  pub async fn probe_backup_scope_support(&self) -> Option<bool> {
    match self
      .send(&HelperRequest::Health, self.limits.connect_timeout)
      .await
    {
      Ok(HelperResponse::Health {
        supports_backup_scope,
        ..
      }) => Some(supports_backup_scope),
      _ => None,
    }
  }

  /// Submit a signed JFX package (or exact canonical pure-system step batch)
  /// for elevated execution using [`crate::agent::snapshot::BackupScope::FullMachine`].
  ///
  /// # Errors
  /// Returns an error if transport, signature/hash verification, split-batch
  /// policy, kill switch, or execution fails.
  pub async fn execute_signed_package(
    &self,
    package_json: String,
    expected_content_hash: String,
    step_indices: Option<Vec<usize>>,
  ) -> Result<ExecutionOutcome, String> {
    self
      .execute_signed_package_with_scope(
        package_json,
        expected_content_hash,
        step_indices,
        crate::agent::snapshot::BackupScope::FullMachine,
      )
      .await
  }

  /// Submit a signed JFX package (or exact canonical pure-system step batch)
  /// for elevated execution with an explicit [`crate::agent::snapshot::BackupScope`].
  ///
  /// # Errors
  /// Returns an error if transport, signature/hash verification, split-batch
  /// policy, kill switch, or execution fails.
  pub async fn execute_signed_package_with_scope(
    &self,
    package_json: String,
    expected_content_hash: String,
    step_indices: Option<Vec<usize>>,
    backup_scope: crate::agent::snapshot::BackupScope,
  ) -> Result<ExecutionOutcome, String> {
    match self
      .send(
        &HelperRequest::ExecuteSignedPackage {
          package_json,
          expected_content_hash,
          step_indices,
          backup_scope: Some(backup_scope),
        },
        self.limits.exec_timeout,
      )
      .await?
    {
      HelperResponse::Executed { outcome } => Ok(outcome),
      HelperResponse::Error { message } => Err(message),
      other => Err(format!("unexpected helper response: {other:?}")),
    }
  }

  /// Request system-level rollback of a helper-owned `sys:<handle>` undo record.
  ///
  /// # Errors
  /// Returns an error if transport fails, the handle is unknown, caller
  /// ownership does not match, a kill switch is active, or rollback fails.
  pub async fn rollback_by_handle(&self, undo_handle: String) -> Result<HelperUndoResult, String> {
    match self
      .send(
        &HelperRequest::RollbackByHandle { undo_handle },
        self.limits.exec_timeout,
      )
      .await?
    {
      HelperResponse::RolledBack { result } => Ok(result),
      HelperResponse::Error { message } => Err(message),
      other => Err(format!("unexpected helper response: {other:?}")),
    }
  }
}

#[cfg(test)]
mod tests {
  use std::path::Path;

  #[test]
  fn linux_systemd_helper_unit_enforces_hardening_directives() {
    let unit_path =
      Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/justfixit-helper.service");
    let content = std::fs::read_to_string(&unit_path)
      .unwrap_or_else(|e| panic!("failed to read {}: {e}", unit_path.display()));

    let active_lines: Vec<&str> = content
      .lines()
      .map(str::trim)
      .filter(|line| !line.is_empty() && !line.starts_with('#'))
      .collect();

    for required in [
      "NoNewPrivileges=yes",
      "PrivateTmp=yes",
      "ProtectHome=read-only",
      "ProtectKernelModules=yes",
      "ProtectKernelLogs=yes",
      "ProtectClock=yes",
      "LockPersonality=yes",
      "RestrictSUIDSGID=yes",
      "StateDirectoryMode=0700",
      "UMask=0022",
    ] {
      assert!(
        active_lines.contains(&required),
        "justfixit-helper.service missing required hardening directive `{required}`"
      );
    }

    assert!(
      !active_lines.contains(&"NoNewPrivileges=no"),
      "justfixit-helper.service must not disable NoNewPrivileges"
    );
  }
}
