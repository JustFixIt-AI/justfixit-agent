//! Wire protocol types, validated runtime limits, bounded framing, and
//! per-caller concurrency tracking for the Phase 1B privileged helper IPC.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ExecutionOutcome;

use super::SYS_UNDO_PREFIX;

/// Hard minimum and maximum security ceilings for [`HelperRuntimeLimits`].
///
/// Enforced by [`HelperRuntimeLimits::validate`] so even an explicit test or
/// operator configuration can never disable timeouts, allow unbounded memory
/// allocation, or exhaust host sockets/handles.
pub const MIN_FRAME_BYTES: usize = 1024;
pub const MAX_REQUEST_FRAME_CEILING: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_FRAME_CEILING: usize = 8 * 1024 * 1024;
pub const MAX_CONCURRENT_CONNECTIONS_CEILING: usize = 64;
pub const MIN_TIMEOUT_MS: u64 = 50;
pub const MAX_READ_TIMEOUT_SECS: u64 = 60;
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 60 * 60;
pub const MAX_SHUTDOWN_DRAIN_SECS: u64 = 60;

/// Maximum lifetime (seconds) permitted for a single-use [`ElevatedConsentProof`].
pub const MAX_ELEVATED_CONSENT_TTL_SECS: i64 = 120;

/// Maximum forward clock skew (seconds) permitted on `issued_at_unix`.
pub const MAX_ELEVATED_CONSENT_CLOCK_SKEW_SECS: i64 = 15;

/// Maximum byte size accepted when reading a caller-owned consent grant receipt file.
pub const MAX_CONSENT_GRANT_FILE_BYTES: u64 = 16 * 1024;

/// Bounded capacity of the helper-side single-use nonce replay LRU cache.
pub const HELPER_REPLAY_CACHE_CAPACITY: usize = 1024;

/// Validated operational limits and timeouts for the privileged helper server
/// and client.
///
/// Centralizes every size cap, concurrency limit, and timeout into one typed
/// configuration struct. [`HelperRuntimeLimits::validate`] fails closed if any
/// field is zero or exceeds hard security ceilings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperRuntimeLimits {
  /// Maximum accepted request frame size in bytes (default: 2 MiB + 32 KiB).
  pub max_request_bytes: usize,
  /// Maximum accepted response frame size in bytes (default: 4 MiB).
  pub max_response_bytes: usize,
  /// Maximum total concurrent connections across all callers (default: 16).
  pub max_concurrent_connections: usize,
  /// Maximum concurrent connections per OS caller identity (default: 4).
  pub max_per_caller_connections: usize,
  /// Bounded client connect and health-probe timeout (default: 2 s).
  pub connect_timeout: Duration,
  /// Bounded server request-line read timeout to defeat slowloris (default: 10 s).
  pub read_timeout: Duration,
  /// Bounded end-to-end execution/rollback timeout for long tools like `DISM`/`sfc` (default: 20 min).
  pub exec_timeout: Duration,
  /// Bounded grace period to drain active connections on shutdown (default: 10 s).
  pub shutdown_drain: Duration,
}

impl Default for HelperRuntimeLimits {
  fn default() -> Self {
    Self {
      max_request_bytes: 2 * 1024 * 1024 + 32 * 1024,
      max_response_bytes: 4 * 1024 * 1024,
      max_concurrent_connections: 16,
      max_per_caller_connections: 4,
      connect_timeout: Duration::from_secs(2),
      read_timeout: Duration::from_secs(10),
      exec_timeout: Duration::from_secs(20 * 60),
      shutdown_drain: Duration::from_secs(10),
    }
  }
}

impl HelperRuntimeLimits {
  /// Validate all configured limits and timeouts against hard security bounds.
  ///
  /// # Errors
  /// Returns a descriptive error string if any limit is zero, inconsistent
  /// (`max_per_caller_connections > max_concurrent_connections`), or outside
  /// its allowed safety ceiling.
  pub fn validate(&self) -> Result<(), String> {
    if self.max_request_bytes < MIN_FRAME_BYTES
      || self.max_request_bytes > MAX_REQUEST_FRAME_CEILING
    {
      return Err(format!(
        "max_request_bytes ({}) must be between {MIN_FRAME_BYTES} and {MAX_REQUEST_FRAME_CEILING}",
        self.max_request_bytes
      ));
    }
    if self.max_response_bytes < MIN_FRAME_BYTES
      || self.max_response_bytes > MAX_RESPONSE_FRAME_CEILING
    {
      return Err(format!(
        "max_response_bytes ({}) must be between {MIN_FRAME_BYTES} and {MAX_RESPONSE_FRAME_CEILING}",
        self.max_response_bytes
      ));
    }
    if self.max_concurrent_connections == 0
      || self.max_concurrent_connections > MAX_CONCURRENT_CONNECTIONS_CEILING
    {
      return Err(format!(
        "max_concurrent_connections ({}) must be between 1 and {MAX_CONCURRENT_CONNECTIONS_CEILING}",
        self.max_concurrent_connections
      ));
    }
    if self.max_per_caller_connections == 0
      || self.max_per_caller_connections > self.max_concurrent_connections
    {
      return Err(format!(
        "max_per_caller_connections ({}) must be between 1 and max_concurrent_connections ({})",
        self.max_per_caller_connections, self.max_concurrent_connections
      ));
    }
    let min_timeout = Duration::from_millis(MIN_TIMEOUT_MS);
    if self.connect_timeout < min_timeout || self.connect_timeout > Duration::from_secs(30) {
      return Err(format!(
        "connect_timeout ({:?}) must be between {MIN_TIMEOUT_MS}ms and 30s",
        self.connect_timeout
      ));
    }
    if self.read_timeout < min_timeout
      || self.read_timeout > Duration::from_secs(MAX_READ_TIMEOUT_SECS)
    {
      return Err(format!(
        "read_timeout ({:?}) must be between {MIN_TIMEOUT_MS}ms and {MAX_READ_TIMEOUT_SECS}s",
        self.read_timeout
      ));
    }
    if self.exec_timeout < min_timeout
      || self.exec_timeout > Duration::from_secs(MAX_EXEC_TIMEOUT_SECS)
    {
      return Err(format!(
        "exec_timeout ({:?}) must be between {MIN_TIMEOUT_MS}ms and {MAX_EXEC_TIMEOUT_SECS}s",
        self.exec_timeout
      ));
    }
    if self.shutdown_drain < min_timeout
      || self.shutdown_drain > Duration::from_secs(MAX_SHUTDOWN_DRAIN_SECS)
    {
      return Err(format!(
        "shutdown_drain ({:?}) must be between {MIN_TIMEOUT_MS}ms and {MAX_SHUTDOWN_DRAIN_SECS}s",
        self.shutdown_drain
      ));
    }
    Ok(())
  }
}

/// Consent provenance carried inside [`ElevatedConsentProof`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ElevatedConsentMode {
  /// Interactive user approval tied to a fix proposal and SHA-384 consent token digest.
  InteractiveUserConsent {
    proposal_id: String,
    consent_token_sha384: String,
  },
  /// Autonomous Tier-1 background auto-fix tied to local user opt-in settings metadata.
  BackgroundTier1 {
    policy_version: String,
    consent_at: String,
  },
}

/// Single-use, short-lived, caller- and package-bound consent proof required
/// for every Phase 1A (`--execute-signed-package`) and Phase 1B (`helper_ipc`)
/// elevated execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElevatedConsentProof {
  /// Single-use 128-bit CSPRNG hex or UUID v4 nonce.
  pub consent_id: String,
  /// Issuance timestamp (Unix epoch seconds).
  pub issued_at_unix: i64,
  /// Expiration timestamp (Unix epoch seconds); bounded to `<= issued_at_unix + 120s`.
  pub expires_at_unix: i64,
  /// OS-verified caller identity (`uid:<u32>` on Unix, `sid:<SID>` on Windows).
  pub caller_id: String,
  /// Verified target JFX package identifier.
  pub package_id: String,
  /// Verified RFC 8785 JCS `sha256:<64-lowercase-hex>` content hash.
  pub expected_content_hash: String,
  /// Canonical `SystemBatch` 1-based step indices (`None` for pure-system packages).
  #[serde(default)]
  pub step_indices: Option<Vec<usize>>,
  /// Bound backup scope policy.
  pub backup_scope: crate::agent::snapshot::BackupScope,
  /// Interactive or background Tier-1 consent provenance.
  pub mode: ElevatedConsentMode,
}

impl ElevatedConsentProof {
  /// Generate a fresh 128-bit CSPRNG hex nonce (32 lowercase hex characters).
  pub fn generate_consent_nonce() -> String {
    use rand::RngCore;
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
      let _ = write!(out, "{b:02x}");
    }
    out
  }

  /// Compute the lowercase hex SHA-384 digest (96 hex chars) of an interactive consent token.
  pub fn sha384_hex(token: &str) -> String {
    use sha2::{Digest, Sha384};
    use std::fmt::Write as _;

    let digest = Sha384::digest(token.as_bytes());
    let mut out = String::with_capacity(96);
    for b in digest {
      let _ = write!(out, "{b:02x}");
    }
    out
  }

  /// Return `true` iff `nonce` is a non-nil 128-bit hex or UUID string free of
  /// path separators, traversal sequences, or control characters.
  pub fn is_valid_consent_nonce(nonce: &str) -> bool {
    if nonce.len() < 32
      || nonce.len() > 36
      || !nonce.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
      return false;
    }
    uuid::Uuid::parse_str(nonce).is_ok_and(|u| !u.is_nil())
  }

  /// Return `true` iff `raw` is a 96-character lowercase hex SHA-384 digest.
  pub fn is_valid_sha384_hex(raw: &str) -> bool {
    raw.len() == 96
      && raw
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
  }

  /// Mint a short-lived interactive elevated consent proof bound to `caller_id`,
  /// `package_id`, `expected_content_hash`, `step_indices`, `backup_scope`,
  /// `proposal_id`, and `consent_token_sha384`.
  #[allow(clippy::too_many_arguments)]
  pub fn mint_interactive(
    caller_id: String,
    package_id: String,
    expected_content_hash: String,
    step_indices: Option<Vec<usize>>,
    backup_scope: crate::agent::snapshot::BackupScope,
    proposal_id: String,
    consent_token_sha384: String,
  ) -> Self {
    let now = chrono::Utc::now().timestamp();
    Self {
      consent_id: Self::generate_consent_nonce(),
      issued_at_unix: now,
      expires_at_unix: now.saturating_add(MAX_ELEVATED_CONSENT_TTL_SECS),
      caller_id,
      package_id,
      expected_content_hash,
      step_indices,
      backup_scope,
      mode: ElevatedConsentMode::InteractiveUserConsent {
        proposal_id,
        consent_token_sha384,
      },
    }
  }

  /// Mint a short-lived background Tier-1 elevated consent proof bound to
  /// local user opt-in settings metadata.
  pub fn mint_background_tier1(
    caller_id: String,
    package_id: String,
    expected_content_hash: String,
    step_indices: Option<Vec<usize>>,
    backup_scope: crate::agent::snapshot::BackupScope,
    policy_version: String,
    consent_at: String,
  ) -> Self {
    let now = chrono::Utc::now().timestamp();
    Self {
      consent_id: Self::generate_consent_nonce(),
      issued_at_unix: now,
      expires_at_unix: now.saturating_add(MAX_ELEVATED_CONSENT_TTL_SECS),
      caller_id,
      package_id,
      expected_content_hash,
      step_indices,
      backup_scope,
      mode: ElevatedConsentMode::BackgroundTier1 {
        policy_version,
        consent_at,
      },
    }
  }

  /// Validate structural invariants, nonce syntax, short TTL, clock-skew
  /// bounds, and expiration against `now_unix`.
  pub fn validate_envelope(&self, now_unix: i64) -> Result<(), String> {
    if !Self::is_valid_consent_nonce(&self.consent_id) {
      return Err("invalid or missing consent_id nonce in ElevatedConsentProof".into());
    }
    if self.issued_at_unix <= 0 || self.expires_at_unix <= self.issued_at_unix {
      return Err("invalid consent proof timestamps".into());
    }
    let ttl = self.expires_at_unix.saturating_sub(self.issued_at_unix);
    if ttl > MAX_ELEVATED_CONSENT_TTL_SECS {
      return Err(format!(
        "consent proof TTL ({ttl}s) exceeds maximum allowed ({MAX_ELEVATED_CONSENT_TTL_SECS}s)"
      ));
    }
    if self.issued_at_unix > now_unix.saturating_add(MAX_ELEVATED_CONSENT_CLOCK_SKEW_SECS) {
      return Err("consent proof issued_at_unix exceeds allowed clock skew".into());
    }
    if now_unix > self.expires_at_unix {
      return Err("consent proof has expired".into());
    }
    if self.caller_id.trim().is_empty() || self.caller_id.chars().any(char::is_control) {
      return Err("consent proof caller_id is empty or invalid".into());
    }
    if self.package_id.trim().is_empty() || self.package_id.chars().any(char::is_control) {
      return Err("consent proof package_id is empty or invalid".into());
    }
    if !crate::fix::privilege::PrivilegeEscalation::is_valid_sha256_content_hash(
      &self.expected_content_hash,
    ) {
      return Err("consent proof expected_content_hash is malformed".into());
    }
    match &self.mode {
      ElevatedConsentMode::InteractiveUserConsent {
        proposal_id,
        consent_token_sha384,
      } => {
        if proposal_id.trim().is_empty()
          || proposal_id.len() > 256
          || proposal_id.chars().any(char::is_control)
        {
          return Err("consent proof proposal_id is empty or invalid".into());
        }
        if !Self::is_valid_sha384_hex(consent_token_sha384) {
          return Err("consent proof consent_token_sha384 must be 96 lowercase hex chars".into());
        }
      }
      ElevatedConsentMode::BackgroundTier1 {
        policy_version,
        consent_at,
      } => {
        if policy_version.trim().is_empty()
          || policy_version.len() > 128
          || policy_version.chars().any(char::is_control)
        {
          return Err("consent proof policy_version is empty or invalid".into());
        }
        if chrono::DateTime::parse_from_rfc3339(consent_at.trim()).is_err() {
          return Err("consent proof consent_at must be valid RFC-3339".into());
        }
      }
    }
    Ok(())
  }
}

/// Requests accepted by the signed-package-only privileged helper.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
  /// Liveness and capability probe.
  Health,
  /// Execute a verified Ed25519-signed JFX package (or an exact
  /// `plan_split_transactions` pure-system step batch for mixed packages).
  ExecuteSignedPackage {
    /// Complete inline UTF-8 JFX JSON package carrying an Ed25519 signature.
    package_json: String,
    /// Expected RFC 8785 JCS `sha256:<64-lowercase-hex>` content hash.
    expected_content_hash: String,
    /// Optional 1-based step indices matching the single canonical
    /// `TransactionSegment::SystemBatch` of a mixed package. Must be `None` for
    /// pure-system packages.
    #[serde(default)]
    step_indices: Option<Vec<usize>>,
    /// Explicit backup scope requested by the user/agent (`targeted_files`,
    /// `full_machine`, or `skip_malware_safe`). Defaults to `None` when omitted
    /// by older callers (which falls back to `FullMachine`).
    #[serde(default)]
    backup_scope: Option<crate::agent::snapshot::BackupScope>,
    /// Mandatory single-use, caller- and package-bound consent proof.
    consent_proof: Box<ElevatedConsentProof>,
  },
  /// Roll back a previously recorded helper-owned undo handle.
  ///
  /// Never accepts caller-supplied `changed_paths` or emergency kill-switch
  /// overrides; both are resolved exclusively from helper-owned state.
  RollbackByHandle {
    /// Helper-registered undo handle (with or without leading `sys:` prefix).
    undo_handle: String,
  },
}

/// Structured Undo result returned by [`HelperRequest::RollbackByHandle`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperUndoResult {
  /// Restoration strategy applied (`system_snapshot`, `file_backup`, or `actions_only`).
  pub method: String,
  /// Number of files restored when `file_backup` was used.
  pub files_restored: Option<usize>,
  /// Number of fix-created artifacts removed when `file_backup` was used.
  pub artifacts_removed: Option<usize>,
  /// Non-fatal cleanup failures recorded while removing fix artifacts.
  pub cleanup_failures: Vec<String>,
  /// Non-fatal snapshot error when fallback restoration succeeded.
  pub snapshot_error: Option<String>,
  /// Number of Windows registry mutations reverted from the helper undo log.
  pub registry_reverted: usize,
  /// Human-readable status entries for executed JFX rollback steps.
  pub rollback_steps: Vec<String>,
}

/// Responses returned by the signed-package-only privileged helper.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HelperResponse {
  /// Liveness response reporting agent crate version, elevation state, OS,
  /// and whether this helper enforces `ExecuteSignedPackage.backup_scope`.
  Health {
    version: String,
    elevated: bool,
    platform: String,
    /// `true` on helpers that honor `backup_scope`. Legacy helpers
    /// omit this field, which deserializes to `false` so clients never
    /// downgrade `skip_malware_safe`/`targeted_files` to a legacy helper.
    #[serde(default)]
    supports_backup_scope: bool,
    /// `true` on helpers that enforce mandatory [`ElevatedConsentProof`] binding
    /// and single-use replay protection.
    #[serde(default)]
    requires_consent_proof: bool,
  },
  /// Signed JFX execution completed; payload carries the resulting outcome.
  Executed { outcome: ExecutionOutcome },
  /// System-level undo completed for a helper-owned handle.
  RolledBack { result: HelperUndoResult },
  /// Request was rejected fail-closed or encountered a fatal error.
  Error { message: String },
}

/// OS-verified caller identity for a single helper connection.
#[derive(Debug, Clone)]
pub(super) struct CallerIdentity {
  #[cfg(unix)]
  pub(super) uid: libc::uid_t,
  #[cfg(windows)]
  pub(super) sid: String,
}

impl CallerIdentity {
  /// Stable string key persisted in `UndoRecord.caller_id` and used for
  /// per-caller connection limiting.
  pub(super) fn canonical_id(&self) -> String {
    #[cfg(unix)]
    {
      format!("uid:{}", self.uid)
    }
    #[cfg(windows)]
    {
      format!("sid:{}", self.sid)
    }
    #[cfg(not(any(unix, windows)))]
    {
      "unknown".to_string()
    }
  }

  /// Whether the caller is already root (`uid 0`) or Windows `LocalSystem` /
  /// `BUILTIN\Administrators`.
  pub(super) fn is_privileged_admin(&self) -> bool {
    #[cfg(unix)]
    {
      self.uid == 0
    }
    #[cfg(windows)]
    {
      self.sid == "S-1-5-18" || self.sid == "S-1-5-32-544"
    }
    #[cfg(not(any(unix, windows)))]
    {
      false
    }
  }
}

/// Validate a rollback handle identifier (`1..=128` ASCII `[A-Za-z0-9._:{}-]`, no `..`).
///
/// Strips an optional leading [`SYS_UNDO_PREFIX`] (`"sys:"`) and returns the
/// bare handle slice suitable for lookup in the helper's undo store (note that
/// `file_undo::record_path` SHA-256 hashes the handle before creating any path
/// on disk, and Windows WMI `Win32_ShadowCopy::Create` returns braced GUIDs
/// such as `{bc718ef5-da70-49fd-bce2-c650f9676422}`).
///
/// # Errors
/// Returns an error if the stripped handle is empty, longer than 128 bytes,
/// contains `".."`, or contains path separators / non-allowlisted characters.
pub fn validate_undo_handle(handle: &str) -> Result<&str, String> {
  let stripped = handle.strip_prefix(SYS_UNDO_PREFIX).unwrap_or(handle);
  if stripped.is_empty() || stripped.len() > 128 {
    return Err("invalid undo handle length".into());
  }
  if stripped.contains("..")
    || !stripped
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'{' | b'}'))
  {
    return Err("invalid characters in undo handle".into());
  }
  Ok(stripped)
}

/// Read a single newline-delimited UTF-8 frame up to `max_bytes` without
/// unbounded memory allocation.
pub(super) async fn read_bounded_line<R: AsyncRead + Unpin>(
  reader: &mut R,
  max_bytes: usize,
) -> Result<String, String> {
  let mut buf = Vec::with_capacity(4096.min(max_bytes));
  let mut chunk = [0u8; 4096];
  loop {
    let n = reader
      .read(&mut chunk)
      .await
      .map_err(|e| format!("IPC read failed: {e}"))?;
    if n == 0 {
      if buf.is_empty() {
        return Err("connection closed before request was received".into());
      }
      break;
    }
    if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
      if buf.len().saturating_add(nl_pos) > max_bytes {
        return Err(format!(
          "IPC message exceeds maximum size ({max_bytes} bytes)"
        ));
      }
      buf.extend_from_slice(&chunk[..nl_pos]);
      break;
    }
    if buf.len().saturating_add(n) > max_bytes {
      return Err(format!(
        "IPC message exceeds maximum size ({max_bytes} bytes)"
      ));
    }
    buf.extend_from_slice(&chunk[..n]);
  }
  if buf.last() == Some(&b'\r') {
    buf.pop();
  }
  String::from_utf8(buf).map_err(|e| format!("IPC message is not valid UTF-8: {e}"))
}

/// Write a single JSON payload terminated by `\n` and flush immediately.
pub(super) async fn write_frame<W: AsyncWrite + Unpin>(
  writer: &mut W,
  payload: &[u8],
) -> Result<(), String> {
  writer
    .write_all(payload)
    .await
    .map_err(|e| format!("IPC write failed: {e}"))?;
  writer
    .write_all(b"\n")
    .await
    .map_err(|e| format!("IPC write newline failed: {e}"))?;
  writer
    .flush()
    .await
    .map_err(|e| format!("IPC flush failed: {e}"))
}

/// Per-caller active-connection tracker with RAII slot release on drop.
pub(super) struct PerCallerLimiter {
  max_per_caller: usize,
  counts: StdMutex<HashMap<String, usize>>,
}

pub(super) struct CallerSlotGuard {
  limiter: Arc<PerCallerLimiter>,
  key: String,
}

impl Drop for CallerSlotGuard {
  fn drop(&mut self) {
    if let Ok(mut map) = self.limiter.counts.lock() {
      if let Some(count) = map.get_mut(&self.key) {
        if *count <= 1 {
          map.remove(&self.key);
        } else {
          *count -= 1;
        }
      }
    }
  }
}

impl PerCallerLimiter {
  /// Create a per-caller limiter capped at `max_per_caller` concurrent slots.
  pub(super) fn new(max_per_caller: usize) -> Self {
    Self {
      max_per_caller,
      counts: StdMutex::new(HashMap::new()),
    }
  }

  /// Attempt to acquire a connection slot for `key`, returning `None` if the
  /// caller is already at `max_per_caller` or if the mutex is poisoned.
  pub(super) fn try_acquire(self: &Arc<Self>, key: String) -> Option<CallerSlotGuard> {
    let mut map = self.counts.lock().ok()?;
    let entry = map.entry(key.clone()).or_insert(0);
    if *entry >= self.max_per_caller {
      return None;
    }
    *entry += 1;
    Some(CallerSlotGuard {
      limiter: Arc::clone(self),
      key,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn validate_undo_handle_accepts_allowlisted_and_windows_vss_guid_and_rejects_traversal() {
    assert_eq!(
      validate_undo_handle("sys:undo-123_abc.1").unwrap(),
      "undo-123_abc.1"
    );
    assert_eq!(
      validate_undo_handle("sys:{bc718ef5-da70-49fd-bce2-c650f9676422}").unwrap(),
      "{bc718ef5-da70-49fd-bce2-c650f9676422}"
    );
    assert_eq!(
      validate_undo_handle("plain_handle-1").unwrap(),
      "plain_handle-1"
    );
    assert!(validate_undo_handle("").is_err());
    assert!(validate_undo_handle("sys:").is_err());
    assert!(validate_undo_handle("../escape").is_err());
    assert!(validate_undo_handle("a/b").is_err());
    assert!(validate_undo_handle("a\\b").is_err());
    assert!(validate_undo_handle("sys:{guid}/../x").is_err());
    assert!(validate_undo_handle(&"a".repeat(129)).is_err());
  }

  #[test]
  fn runtime_limits_default_validates_and_rejects_out_of_bounds() {
    assert!(HelperRuntimeLimits::default().validate().is_ok());

    let zero_req = HelperRuntimeLimits {
      max_request_bytes: 0,
      ..HelperRuntimeLimits::default()
    };
    assert!(zero_req.validate().is_err());

    let huge_req = HelperRuntimeLimits {
      max_request_bytes: MAX_REQUEST_FRAME_CEILING + 1,
      ..HelperRuntimeLimits::default()
    };
    assert!(huge_req.validate().is_err());

    let inverted_caps = HelperRuntimeLimits {
      max_concurrent_connections: 2,
      max_per_caller_connections: 3,
      ..HelperRuntimeLimits::default()
    };
    assert!(inverted_caps.validate().is_err());

    let zero_timeout = HelperRuntimeLimits {
      read_timeout: Duration::from_millis(0),
      ..HelperRuntimeLimits::default()
    };
    assert!(zero_timeout.validate().is_err());

    let huge_read_timeout = HelperRuntimeLimits {
      read_timeout: Duration::from_secs(MAX_READ_TIMEOUT_SECS + 1),
      ..HelperRuntimeLimits::default()
    };
    assert!(huge_read_timeout.validate().is_err());
  }

  #[test]
  fn per_caller_limiter_enforces_cap_and_releases_slot_on_drop() {
    let limiter = Arc::new(PerCallerLimiter::new(2));
    let g1 = limiter.try_acquire("uid:501".into()).expect("slot 1");
    let g2 = limiter.try_acquire("uid:501".into()).expect("slot 2");
    assert!(
      limiter.try_acquire("uid:501".into()).is_none(),
      "third concurrent slot for same caller must be rejected"
    );
    let _other = limiter
      .try_acquire("uid:502".into())
      .expect("independent caller must not be starved");
    drop(g1);
    let _g3 = limiter
      .try_acquire("uid:501".into())
      .expect("dropping guard must release slot");
    drop(g2);
  }

  #[tokio::test]
  async fn read_bounded_line_rejects_empty_and_oversized_frames() {
    let mut empty: &[u8] = b"";
    assert!(read_bounded_line(&mut empty, 1024).await.is_err());

    let oversized = format!("{}\n", "x".repeat(2048));
    let mut reader = oversized.as_bytes();
    let err = read_bounded_line(&mut reader, 1024)
      .await
      .expect_err("frame exceeding max_bytes must fail closed");
    assert!(err.contains("exceeds maximum size"), "got: {err}");

    let mut valid: &[u8] = b"{\"op\":\"health\"}\r\n";
    let line = read_bounded_line(&mut valid, 1024)
      .await
      .expect("valid CRLF frame must succeed");
    assert_eq!(line, "{\"op\":\"health\"}");
  }

  #[test]
  fn legacy_health_response_defaults_capabilities_to_false_and_rejects_bad_scope_or_missing_proof()
  {
    let legacy_json =
      r#"{"status":"health","version":"0.1.5","elevated":true,"platform":"windows"}"#;
    let parsed: HelperResponse = serde_json::from_str(legacy_json).expect("legacy health parses");
    match parsed {
      HelperResponse::Health {
        supports_backup_scope,
        requires_consent_proof,
        ..
      } => {
        assert!(
          !supports_backup_scope,
          "legacy helper omitting supports_backup_scope must deserialize as false"
        );
        assert!(
          !requires_consent_proof,
          "legacy helper omitting requires_consent_proof must deserialize as false"
        );
      }
      other => panic!("expected Health, got {other:?}"),
    }

    let modern_json = r#"{"status":"health","version":"0.1.5","elevated":true,"platform":"windows","supports_backup_scope":true,"requires_consent_proof":true}"#;
    let parsed_modern: HelperResponse =
      serde_json::from_str(modern_json).expect("modern health parses");
    match parsed_modern {
      HelperResponse::Health {
        supports_backup_scope,
        requires_consent_proof,
        ..
      } => {
        assert!(supports_backup_scope);
        assert!(requires_consent_proof);
      }
      other => panic!("expected Health, got {other:?}"),
    }

    let bad_req = r#"{"op":"execute_signed_package","package_json":"{}","expected_content_hash":"sha256:00","backup_scope":"not_a_real_scope"}"#;
    assert!(
      serde_json::from_str::<HelperRequest>(bad_req).is_err(),
      "unknown backup_scope must fail deserialization fail-closed"
    );

    let missing_proof_req =
      r#"{"op":"execute_signed_package","package_json":"{}","expected_content_hash":"sha256:00"}"#;
    assert!(
      serde_json::from_str::<HelperRequest>(missing_proof_req).is_err(),
      "ExecuteSignedPackage without consent_proof must fail deserialization fail-closed"
    );
  }
}
