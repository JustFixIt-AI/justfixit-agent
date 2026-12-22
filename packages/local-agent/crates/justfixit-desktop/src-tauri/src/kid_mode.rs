//! Rust-authoritative Kid Mode enforcement, PIN storage, lockout persistence,
//! and 10-minute memory-only parent unlock session management.
//!
//! Security & privacy invariants:
//! - Authoritative state lives on disk in `0600` `~/.justfixit/kid_mode.json`
//!   (never in WebView `localStorage`), read/written atomically with symlink and
//!   foreign-ownership refusal (`O_NOFOLLOW` / reparse-point checks).
//! - Missing `kid_mode.json` means Kid Mode is disabled (`enabled: false`).
//!   Any tampered, symlinked, foreign-owned, or malformed `kid_mode.json` fails
//!   closed (`enabled: true`, `locked: true`).
//! - Parent PINs for new enrollments require 6 to 12 non-whitespace, non-control
//!   characters and are hashed with Argon2id (`19,456` KiB, `t = 2`, `p = 1`)
//!   keyed with a 32-byte CSPRNG pepper stored in the OS keychain (with a
//!   documented `0600` private-file fallback when the OS keychain feature is
//!   disabled or unavailable, and an in-memory store for deterministic tests).
//! - Parent unlock sessions exist strictly in process memory for 10 minutes
//!   (`PARENT_UNLOCK_TTL_MS`), auto-relock on timeout or explicit lock, and are
//!   NEVER persisted to disk (process restart always resumes locked).
//! - Failed unlock attempts persist an exponential lockout schedule across
//!   restarts: `3 -> 30s`, `4 -> 2m`, `5 -> 10m`, `6+ -> 30m`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Filename for persisted Kid Mode state under `~/.justfixit/`.
pub const KID_MODE_FILE_NAME: &str = "kid_mode.json";
/// Filename for the fallback `0600` pepper file when OS keychain is disabled/unavailable.
pub const KID_MODE_PEPPER_FILE_NAME: &str = "kid_mode.pepper";
/// Optional restrictive environment variable forcing Kid Mode locked.
pub const KID_MODE_ENV: &str = "JUSTFIXIT_KID_MODE";

#[cfg(feature = "keychain")]
const KID_MODE_KEYCHAIN_SERVICE: &str = "ai.justfixit.kid-mode";
#[cfg(feature = "keychain")]
const KID_MODE_KEYCHAIN_ACCOUNT: &str = "pin-pepper-v1";

/// Minimum allowed PIN length in characters for new enrollments.
pub const MIN_PIN_LEN: usize = 6;
/// Maximum allowed PIN length in characters for new enrollments.
pub const MAX_PIN_LEN: usize = 12;
/// Maximum UTF-8 byte length accepted for PIN validation.
const MAX_PIN_BYTES: usize = 48;
/// Memory-only parent unlock session duration (10 minutes).
pub const PARENT_UNLOCK_TTL_MS: u64 = 10 * 60 * 1000;
/// COPPA anonymized local activity retention window (30 days).
pub const ACTIVITY_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Maximum stored anonymized activity entries.
pub const MAX_ACTIVITY_ENTRIES: usize = 50;
/// Maximum permitted `kid_mode.json` size (128 KiB).
const MAX_KID_MODE_FILE_BYTES: u64 = 128 * 1024;
/// Maximum permitted fallback pepper file size (256 bytes).
const MAX_PEPPER_FILE_BYTES: u64 = 256;

/// OWASP-aligned Argon2id parameters for interactive PIN verification.
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Clock abstraction enabling deterministic tests of 10-minute unlock expiry and
/// multi-minute exponential lockouts without wall-clock sleeps.
pub trait Clock: std::fmt::Debug + Send + Sync {
  /// Current Unix timestamp in milliseconds (persisted for cross-restart lockouts).
  fn now_unix_ms(&self) -> u64;
  /// Monotonic milliseconds since an arbitrary epoch (used for 10m in-memory unlock TTL).
  fn now_monotonic_ms(&self) -> u64;
}

/// Production wall + monotonic clock.
#[derive(Debug)]
pub struct SystemClock {
  boot: Instant,
}

impl SystemClock {
  /// Construct a [`SystemClock`] anchored at the current instant.
  pub fn new() -> Self {
    Self {
      boot: Instant::now(),
    }
  }
}

impl Default for SystemClock {
  fn default() -> Self {
    Self::new()
  }
}

impl Clock for SystemClock {
  fn now_unix_ms(&self) -> u64 {
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
      .unwrap_or(0)
  }

  fn now_monotonic_ms(&self) -> u64 {
    u64::try_from(self.boot.elapsed().as_millis()).unwrap_or(u64::MAX)
  }
}

/// Storage abstraction for the 32-byte cryptographic pepper mixed into Argon2id
/// PIN hashing.
///
/// Production builds use [`OsPepperStore`] (OS keychain via `keyring`, with a
/// documented `0600` non-symlink fallback file when the `keychain` feature is
/// disabled or the host keychain is unavailable). Tests use
/// [`InMemoryPepperStore`] so unit tests never trigger host keychain prompts.
pub trait PepperStore: std::fmt::Debug + Send + Sync {
  /// Return the existing 32-byte pepper, or generate and persist a fresh CSPRNG pepper.
  fn get_or_create_pepper(&self) -> Result<Zeroizing<[u8; 32]>, String>;
  /// Return the existing 32-byte pepper if present, without creating one.
  fn get_pepper(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String>;
  /// Delete any persisted pepper (used when Kid Mode is disabled).
  fn delete_pepper(&self) -> Result<(), String>;
}

/// In-memory pepper store for deterministic tests without OS keychain side effects.
#[derive(Debug, Default)]
pub struct InMemoryPepperStore {
  pepper: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl InMemoryPepperStore {
  /// Create an empty in-memory pepper store.
  pub fn new() -> Self {
    Self::default()
  }
}

impl PepperStore for InMemoryPepperStore {
  fn get_or_create_pepper(&self) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut guard = self
      .pepper
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(ref existing) = *guard {
      return Ok(Zeroizing::new(**existing));
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    *guard = Some(Zeroizing::new(*bytes));
    Ok(bytes)
  }

  fn get_pepper(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    let guard = self
      .pepper
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(guard.as_ref().map(|p| Zeroizing::new(**p)))
  }

  fn delete_pepper(&self) -> Result<(), String> {
    let mut guard = self
      .pepper
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = None;
    Ok(())
  }
}

/// OS keychain pepper store with documented `0600` private-file fallback.
///
/// Fallback rationale:
/// - Builds compiled with `--no-default-features` omit `keyring`.
/// - Headless Linux environments without D-Bus Secret Service or ad-hoc-signed
///   development builds may return keychain unavailability errors.
///
/// Whenever the OS keychain write + read-back succeeds, the pepper is kept
/// exclusively in the OS keychain and any legacy fallback file is removed.
#[derive(Debug)]
pub struct OsPepperStore {
  fallback_path: PathBuf,
  lock: Mutex<()>,
}

impl OsPepperStore {
  /// Create an [`OsPepperStore`] with the given `0600` fallback file path.
  pub fn new(fallback_path: PathBuf) -> Self {
    Self {
      fallback_path,
      lock: Mutex::new(()),
    }
  }

  fn decode_hex_pepper(raw: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut bytes = hex::decode(raw.trim()).map_err(|_| "corrupt Kid Mode pepper".to_string())?;
    let arr: [u8; 32] = match bytes.as_slice().try_into() {
      Ok(a) => a,
      Err(_) => {
        bytes.zeroize();
        return Err("Kid Mode pepper has invalid length".to_string());
      }
    };
    bytes.zeroize();
    Ok(Zeroizing::new(arr))
  }

  fn read_fallback_pepper(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    match crate::logging::read_private_string(&self.fallback_path, MAX_PEPPER_FILE_BYTES) {
      Ok(mut raw) => {
        let res = Self::decode_hex_pepper(&raw);
        raw.zeroize();
        res.map(Some)
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
      Err(e) => Err(format!("failed to read Kid Mode pepper fallback: {e}")),
    }
  }

  fn write_fallback_pepper(&self, pepper: &[u8; 32]) -> Result<(), String> {
    let mut encoded = hex::encode(pepper);
    let res = crate::logging::write_private_atomic(&self.fallback_path, encoded.as_bytes())
      .map_err(|e| format!("failed to persist Kid Mode pepper fallback: {e}"));
    encoded.zeroize();
    res
  }

  fn remove_fallback_pepper(&self) -> Result<(), String> {
    match std::fs::symlink_metadata(&self.fallback_path) {
      Ok(meta) => {
        if is_symlink_or_reparse(&meta) {
          return Err("refusing to remove symlink at Kid Mode pepper path".to_string());
        }
        std::fs::remove_file(&self.fallback_path)
          .map_err(|e| format!("failed to remove Kid Mode pepper fallback: {e}"))?;
        Ok(())
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
      Err(e) => Err(format!(
        "failed to inspect Kid Mode pepper fallback path: {e}"
      )),
    }
  }
}

impl PepperStore for OsPepperStore {
  fn get_or_create_pepper(&self) -> Result<Zeroizing<[u8; 32]>, String> {
    let _guard = self
      .lock
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(existing) = self.get_pepper_locked()? {
      return Ok(existing);
    }

    let mut fresh = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *fresh);

    #[cfg(feature = "keychain")]
    {
      if let Ok(entry) = keyring::Entry::new(KID_MODE_KEYCHAIN_SERVICE, KID_MODE_KEYCHAIN_ACCOUNT) {
        let mut encoded = hex::encode(*fresh);
        let stored = entry.set_password(&encoded).is_ok()
          && entry.get_password().is_ok_and(|mut rb| {
            let eq = rb == encoded;
            rb.zeroize();
            eq
          });
        encoded.zeroize();
        if stored {
          let _ = self.remove_fallback_pepper();
          return Ok(fresh);
        }
      }
      log::warn!(
        "[kid_mode] OS keychain unavailable; storing Kid Mode pepper in private 0600 fallback"
      );
    }

    self.write_fallback_pepper(&fresh)?;
    Ok(fresh)
  }

  fn get_pepper(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    let _guard = self
      .lock
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    self.get_pepper_locked()
  }

  fn delete_pepper(&self) -> Result<(), String> {
    let _guard = self
      .lock
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);

    #[cfg(feature = "keychain")]
    {
      if let Ok(entry) = keyring::Entry::new(KID_MODE_KEYCHAIN_SERVICE, KID_MODE_KEYCHAIN_ACCOUNT) {
        let _ = entry.delete_credential();
      }
    }

    self.remove_fallback_pepper()
  }
}

impl OsPepperStore {
  fn get_pepper_locked(&self) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    #[cfg(feature = "keychain")]
    {
      match keyring::Entry::new(KID_MODE_KEYCHAIN_SERVICE, KID_MODE_KEYCHAIN_ACCOUNT) {
        Ok(entry) => match entry.get_password() {
          Ok(mut hex_val) => {
            let res = Self::decode_hex_pepper(&hex_val);
            hex_val.zeroize();
            return res.map(Some);
          }
          Err(keyring::Error::NoEntry) => {}
          Err(e) => {
            log::warn!("[kid_mode] OS keychain read unavailable ({e}); checking private fallback");
          }
        },
        Err(e) => {
          log::warn!("[kid_mode] OS keychain init unavailable ({e}); checking private fallback");
        }
      }
    }

    self.read_fallback_pepper()
  }
}

/// Anonymized local Kid Mode diagnostic/repair activity entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct KidActivityEntry {
  /// Sanitized activity summary (filesystem paths stripped, max 120 chars).
  pub title: String,
  /// Unix timestamp in milliseconds when the activity occurred.
  pub timestamp: u64,
  /// Whether the operation succeeded.
  pub success: bool,
}

/// On-disk Kid Mode configuration and lockout state (`~/.justfixit/kid_mode.json`).
///
/// Security invariant: NEVER contains any unlocked-session flag or deadline.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
struct KidModeDiskState {
  #[serde(default = "default_version")]
  version: u32,
  #[serde(default)]
  enabled: bool,
  #[serde(default)]
  pin_hash: Option<String>,
  #[serde(default)]
  failed_attempts: u32,
  #[serde(default)]
  locked_until_unix_ms: u64,
  #[serde(default)]
  parent_email: Option<String>,
  #[serde(default)]
  activity: Vec<KidActivityEntry>,
}

impl std::fmt::Debug for KidModeDiskState {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("KidModeDiskState")
      .field("version", &self.version)
      .field("enabled", &self.enabled)
      .field("pin_hash", &self.pin_hash.as_ref().map(|_| "[REDACTED]"))
      .field("failed_attempts", &self.failed_attempts)
      .field("locked_until_unix_ms", &self.locked_until_unix_ms)
      .field(
        "parent_email_present",
        &self.parent_email.as_ref().is_some_and(|e| !e.is_empty()),
      )
      .field("activity_count", &self.activity.len())
      .finish()
  }
}

fn default_version() -> u32 {
  1
}

impl Default for KidModeDiskState {
  fn default() -> Self {
    Self {
      version: 1,
      enabled: false,
      pin_hash: None,
      failed_attempts: 0,
      locked_until_unix_ms: 0,
      parent_email: None,
      activity: Vec::new(),
    }
  }
}

/// Public Kid Mode status snapshot returned to the desktop frontend via Tauri IPC.
///
/// Never includes `pin_hash`, pepper, or filesystem paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct KidModeStatus {
  /// True when Kid Mode is enrolled/enabled on this computer.
  pub enabled: bool,
  /// True when Kid Mode is enabled and currently locked (no active parent unlock).
  pub locked: bool,
  /// True when Kid Mode is enabled and a 10-minute parent unlock session is active.
  pub unlocked: bool,
  /// True when a parental PIN hash is configured.
  pub has_pin: bool,
  /// Consecutive failed PIN attempts since the last successful unlock.
  pub failed_attempts: u32,
  /// Remaining lockout time in milliseconds (`0` when not locked out).
  pub lockout_remaining_ms: u64,
  /// Remaining time on the 10-minute parent unlock session in milliseconds (`0` when locked).
  pub unlock_remaining_ms: u64,
  /// Optional local-only parent email (never transmitted off-device).
  pub parent_email: Option<String>,
}

/// Exponential lockout duration in milliseconds for `failures` consecutive wrong PINs:
/// - `< 3`: `0`
/// - `3`: `30s` (`30_000` ms)
/// - `4`: `2m` (`120_000` ms)
/// - `5`: `10m` (`600_000` ms)
/// - `6+`: `30m` (`1_800_000` ms)
pub fn compute_lockout_duration_ms(failures: u32) -> u64 {
  match failures {
    0..=2 => 0,
    3 => 30_000,
    4 => 2 * 60_000,
    5 => 10 * 60_000,
    _ => 30 * 60_000,
  }
}

/// Format remaining lockout duration for user-facing error text.
pub fn format_lockout_duration(remaining_ms: u64) -> String {
  let secs = remaining_ms.div_ceil(1000).max(1);
  if secs < 60 {
    format!("{secs}s")
  } else {
    let mins = secs.div_ceil(60);
    format!("{mins}m")
  }
}

/// Validate a new parental PIN: 6 to 12 characters with no whitespace or control chars.
pub fn validate_pin(pin: &str) -> Result<(), String> {
  if pin.len() > MAX_PIN_BYTES {
    return Err(format!(
      "Parent PIN must be {MIN_PIN_LEN} to {MAX_PIN_LEN} characters."
    ));
  }
  if pin.chars().any(|c| c.is_whitespace() || c.is_control()) {
    return Err("Parent PIN must not contain spaces or control characters.".to_string());
  }
  let char_count = pin.chars().count();
  if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&char_count) {
    return Err(format!(
      "Parent PIN must be {MIN_PIN_LEN} to {MAX_PIN_LEN} characters."
    ));
  }
  Ok(())
}

/// Strip accidental filesystem paths from Kid Mode activity summaries so stored
/// local history remains strictly anonymized.
pub fn sanitize_activity_title(raw: &str) -> String {
  let mut tokens = Vec::new();
  for word in raw.split_whitespace() {
    let is_windows_path = word.len() >= 3
      && word.as_bytes()[0].is_ascii_alphabetic()
      && word.as_bytes()[1] == b':'
      && (word.as_bytes()[2] == b'\\' || word.as_bytes()[2] == b'/');
    let is_unix_sensitive_path = word.starts_with("/Users/")
      || word.starts_with("/home/")
      || word.starts_with("/var/")
      || word.starts_with("/tmp/")
      || word.starts_with("/Applications/")
      || word.starts_with("/Library/");
    if is_windows_path || is_unix_sensitive_path {
      tokens.push("[path]");
    } else {
      tokens.push(word);
    }
  }
  let joined = tokens.join(" ");
  if joined.is_empty() {
    return "Minecraft check".to_string();
  }
  joined.chars().take(120).collect()
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      return true;
    }
  }
  false
}

/// Check whether `path` and its parent directory are free of symlinks / Windows
/// reparse points. Returns `Ok(false)` when `path` does not exist yet.
fn check_no_symlinks_on_path(path: &Path) -> Result<bool, String> {
  if let Some(parent) = path.parent() {
    match std::fs::symlink_metadata(parent) {
      Ok(meta) => {
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
          return Err("refusing symlink or non-directory parent for Kid Mode state".to_string());
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => return Err(format!("failed to inspect Kid Mode directory: {e}")),
    }
  }
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err("refusing symlink or non-regular file for Kid Mode state".to_string());
      }
      Ok(true)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
    Err(e) => Err(format!("failed to inspect Kid Mode state file: {e}")),
  }
}

/// Read persisted Kid Mode state from `path`, failing closed on symlinks,
/// foreign ownership, oversized files, or malformed JSON.
fn read_disk_state(path: &Path) -> Result<KidModeDiskState, String> {
  if !check_no_symlinks_on_path(path)? {
    return Ok(KidModeDiskState::default());
  }
  let raw = crate::logging::read_private_string(path, MAX_KID_MODE_FILE_BYTES)
    .map_err(|e| format!("failed to read Kid Mode state: {e}"))?;
  serde_json::from_str::<KidModeDiskState>(&raw)
    .map_err(|e| format!("corrupt Kid Mode state (failing closed): {e}"))
}

fn write_disk_state(path: &Path, state: &KidModeDiskState) -> Result<(), String> {
  check_no_symlinks_on_path(path)?;
  let json = serde_json::to_string_pretty(state)
    .map_err(|e| format!("failed to serialize Kid Mode state: {e}"))?;
  crate::logging::write_private_atomic(path, json.as_bytes())
    .map_err(|e| format!("failed to write Kid Mode state: {e}"))
}

/// Default path `~/.justfixit/kid_mode.json`.
pub fn default_kid_mode_path() -> Result<PathBuf, String> {
  let home = dirs::home_dir().ok_or_else(|| "Unable to resolve home directory".to_string())?;
  Ok(home.join(".justfixit").join(KID_MODE_FILE_NAME))
}

/// Default fallback pepper path `~/.justfixit/kid_mode.pepper`.
pub fn default_pepper_path() -> Result<PathBuf, String> {
  let home = dirs::home_dir().ok_or_else(|| "Unable to resolve home directory".to_string())?;
  Ok(home.join(".justfixit").join(KID_MODE_PEPPER_FILE_NAME))
}

/// Parse truthy environment flag (`1`, `true`, `yes`, `on` — case-insensitive).
pub fn parse_kid_mode_env(raw: Option<&str>) -> bool {
  raw.is_some_and(|v| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "1" | "true" | "yes" | "on"
    )
  })
}

/// Fail-closed check of whether Kid Mode is enabled on disk at `path`.
///
/// Returns `false` ONLY when `path` does not exist or parses cleanly with
/// `enabled: false`. Any symlink, permission error, or parse failure fails closed
/// (`true`).
pub fn is_kid_mode_enabled_at(path: &Path) -> bool {
  match read_disk_state(path) {
    Ok(state) => state.enabled,
    Err(_) => true,
  }
}

/// Returns `true` when Kid Mode is enabled on disk (`~/.justfixit/kid_mode.json`)
/// OR forced by `JUSTFIXIT_KID_MODE=1`. Fails closed on tamper/corruption.
pub fn is_kid_mode_enabled_on_disk() -> bool {
  if parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref()) {
    return true;
  }
  match default_kid_mode_path() {
    Ok(path) => is_kid_mode_enabled_at(&path),
    Err(_) => false,
  }
}

/// Return `true` if a Tauri IPC command name is permitted while Kid Mode is locked.
///
/// Strictly limited to:
/// - `get_health`
/// - `get_bootstrap_status`
/// - `frontend_ready` (`webview_guard::frontend_ready`)
/// - `kid_mode_*`
/// - `minecraft_*`
pub fn is_tauri_command_allowed_when_locked(command: &str) -> bool {
  matches!(
    command,
    "get_health" | "get_bootstrap_status" | "frontend_ready"
  ) || command.starts_with("kid_mode_")
    || command.starts_with("minecraft_")
}

/// Enforce the Kid Mode Tauri IPC allowlist against a known `locked` flag.
pub fn enforce_tauri_command_allowed_with_locked(
  command: &str,
  kid_mode_locked: bool,
) -> Result<(), String> {
  if kid_mode_locked && !is_tauri_command_allowed_when_locked(command) {
    return Err(format!(
      "Kid mode restriction: command '{command}' is blocked while Kid Mode is locked"
    ));
  }
  Ok(())
}

#[derive(Debug)]
struct ManagerInner {
  state_path: PathBuf,
  disk: KidModeDiskState,
  tamper_locked: bool,
  unlocked_until_mono_ms: Option<u64>,
}

/// Authoritative Rust Kid Mode manager.
///
/// Owns PIN verification (Argon2id + OS keychain pepper), persistent
/// exponential lockout, memory-only 10-minute parent unlock sessions, and
/// anonymized local Kid Mode activity storage.
pub struct KidModeManager {
  inner: Mutex<ManagerInner>,
  pepper_store: Arc<dyn PepperStore>,
  clock: Arc<dyn Clock>,
  argon2_m_cost_kib: u32,
  argon2_t_cost: u32,
  argon2_p_cost: u32,
  unlock_epoch: AtomicU64,
}

impl std::fmt::Debug for KidModeManager {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("KidModeManager")
      .field("argon2_m_cost_kib", &self.argon2_m_cost_kib)
      .field("argon2_t_cost", &self.argon2_t_cost)
      .field("argon2_p_cost", &self.argon2_p_cost)
      .finish_non_exhaustive()
  }
}

impl KidModeManager {
  /// Construct a [`KidModeManager`] using default `~/.justfixit/kid_mode.json`,
  /// [`OsPepperStore`], and [`SystemClock`].
  pub fn new() -> Result<Self, String> {
    let state_path = default_kid_mode_path()?;
    let pepper_path = default_pepper_path()?;
    Ok(Self::with_dependencies(
      state_path,
      Arc::new(OsPepperStore::new(pepper_path)),
      Arc::new(SystemClock::new()),
    ))
  }

  /// Construct a [`KidModeManager`] anchored in `justfixit_dir` using
  /// [`OsPepperStore`] and [`SystemClock`].
  pub fn in_dir(justfixit_dir: &Path) -> Self {
    Self::with_dependencies(
      justfixit_dir.join(KID_MODE_FILE_NAME),
      Arc::new(OsPepperStore::new(
        justfixit_dir.join(KID_MODE_PEPPER_FILE_NAME),
      )),
      Arc::new(SystemClock::new()),
    )
  }

  /// Construct a [`KidModeManager`] with explicit path, [`PepperStore`], and
  /// [`Clock`] for deterministic isolated testing.
  pub fn with_dependencies(
    state_path: PathBuf,
    pepper_store: Arc<dyn PepperStore>,
    clock: Arc<dyn Clock>,
  ) -> Self {
    let (disk, tamper_locked) = match read_disk_state(&state_path) {
      Ok(d) => (d, false),
      Err(e) => {
        log::error!("[kid_mode] fail-closed on Kid Mode state load: {e}");
        (
          KidModeDiskState {
            enabled: true,
            ..KidModeDiskState::default()
          },
          true,
        )
      }
    };
    Self {
      inner: Mutex::new(ManagerInner {
        state_path,
        disk,
        tamper_locked,
        // Security invariant: never restore an unlocked session across restarts.
        unlocked_until_mono_ms: None,
      }),
      pepper_store,
      clock,
      argon2_m_cost_kib: ARGON2_M_COST_KIB,
      argon2_t_cost: ARGON2_T_COST,
      argon2_p_cost: ARGON2_P_COST,
      unlock_epoch: AtomicU64::new(0),
    }
  }

  #[cfg(test)]
  pub(crate) fn with_test_argon2_params(
    mut self,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
  ) -> Self {
    self.argon2_m_cost_kib = m_cost_kib;
    self.argon2_t_cost = t_cost;
    self.argon2_p_cost = p_cost;
    self
  }

  fn argon2(&self) -> Result<Argon2<'static>, String> {
    let params = Params::new(
      self.argon2_m_cost_kib,
      self.argon2_t_cost,
      self.argon2_p_cost,
      Some(32),
    )
    .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
  }

  fn hash_pin(&self, pin: &str) -> Result<String, String> {
    validate_pin(pin)?;
    let pepper = self.pepper_store.get_or_create_pepper()?;
    let mut material = Zeroizing::new(Vec::with_capacity(pepper.len() + pin.len()));
    material.extend_from_slice(&*pepper);
    material.extend_from_slice(pin.as_bytes());

    let mut salt_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
      .map_err(|e| format!("failed to encode Argon2id salt: {e}"))?;
    let hash = self
      .argon2()?
      .hash_password(&material, &salt)
      .map_err(|e| format!("failed to hash Parent PIN: {e}"))?
      .to_string();
    Ok(hash)
  }

  fn verify_pin_hash(&self, pin: &str, stored_hash: &str) -> Result<bool, String> {
    let Some(pepper) = self.pepper_store.get_pepper()? else {
      return Ok(false);
    };
    let parsed =
      PasswordHash::new(stored_hash).map_err(|e| format!("corrupt Parent PIN hash: {e}"))?;
    let mut material = Zeroizing::new(Vec::with_capacity(pepper.len() + pin.len()));
    material.extend_from_slice(&*pepper);
    material.extend_from_slice(pin.as_bytes());
    Ok(self.argon2()?.verify_password(&material, &parsed).is_ok())
  }

  fn refresh_unlock_expiry_locked(&self, inner: &mut ManagerInner) -> bool {
    if !inner.disk.enabled || inner.tamper_locked {
      inner.unlocked_until_mono_ms = None;
      return false;
    }
    let now_mono = self.clock.now_monotonic_ms();
    match inner.unlocked_until_mono_ms {
      Some(deadline) if now_mono < deadline => false,
      Some(_) => {
        inner.unlocked_until_mono_ms = None;
        true
      }
      None => false,
    }
  }

  fn status_from_locked(&self, inner: &mut ManagerInner) -> KidModeStatus {
    self.refresh_unlock_expiry_locked(inner);
    let now_unix = self.clock.now_unix_ms();
    let now_mono = self.clock.now_monotonic_ms();
    let enabled = inner.disk.enabled
      || inner.tamper_locked
      || parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref());
    let unlock_remaining_ms = if enabled && !inner.tamper_locked {
      inner
        .unlocked_until_mono_ms
        .map(|deadline| deadline.saturating_sub(now_mono))
        .unwrap_or(0)
    } else {
      0
    };
    let unlocked = enabled && unlock_remaining_ms > 0;
    let locked = enabled && !unlocked;
    let lockout_remaining_ms = inner.disk.locked_until_unix_ms.saturating_sub(now_unix);
    KidModeStatus {
      enabled,
      locked,
      unlocked,
      has_pin: inner.disk.pin_hash.is_some(),
      failed_attempts: inner.disk.failed_attempts,
      lockout_remaining_ms,
      unlock_remaining_ms,
      parent_email: inner.disk.parent_email.clone(),
    }
  }

  fn prune_expired_activity(&self, inner: &mut ManagerInner) -> bool {
    let now_unix = self.clock.now_unix_ms();
    let cutoff = now_unix.saturating_sub(ACTIVITY_RETENTION_MS);
    let before = inner.disk.activity.len();
    inner.disk.activity.retain(|e| e.timestamp >= cutoff);
    inner.disk.activity.len() != before
  }

  /// Return current Kid Mode status (auto-expiring any elapsed 10m unlock session).
  pub fn status(&self) -> KidModeStatus {
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !inner.tamper_locked && self.prune_expired_activity(&mut inner) {
      let _ = write_disk_state(&inner.state_path, &inner.disk);
    }
    self.status_from_locked(&mut inner)
  }

  /// Return `true` when Kid Mode is enabled (locked or temporarily unlocked).
  pub fn is_enabled(&self) -> bool {
    self.status().enabled
  }

  /// Return `true` when Kid Mode is active and currently locked.
  pub fn is_locked(&self) -> bool {
    self.status().locked
  }

  /// Return the current monotonic unlock epoch (incremented on unlock/lock/disable).
  pub fn current_unlock_epoch(&self) -> u64 {
    self.unlock_epoch.load(Ordering::Acquire)
  }

  /// Check if an active unlock session just expired, returning `true` if it
  /// transitioned from unlocked to locked on this call.
  pub fn expire_unlock_if_elapsed(&self) -> bool {
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    let expired = self.refresh_unlock_expiry_locked(&mut inner);
    if expired {
      self.unlock_epoch.fetch_add(1, Ordering::AcqRel);
    }
    expired
  }

  /// Enforce the Tauri IPC command allowlist against current Kid Mode lock state.
  pub fn enforce_tauri_command_allowed(&self, command: &str) -> Result<(), String> {
    enforce_tauri_command_allowed_with_locked(command, self.is_locked())
  }

  fn is_locked_for_mutation(inner: &ManagerInner, env_forced: bool) -> bool {
    (inner.disk.enabled || env_forced) && inner.unlocked_until_mono_ms.is_none()
  }

  /// Enroll (or update when already unlocked) Kid Mode with a mandatory 6–12
  /// character PIN and optional local-only parent email. Starts in locked state.
  pub fn enroll(&self, pin: &str, parent_email: Option<&str>) -> Result<KidModeStatus, String> {
    let env_forced = parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref());
    self.enroll_with_env(pin, parent_email, env_forced)
  }

  fn enroll_with_env(
    &self,
    pin: &str,
    parent_email: Option<&str>,
    env_forced: bool,
  ) -> Result<KidModeStatus, String> {
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked {
      return Err("Kid Mode state file is invalid or tampered (failing closed).".to_string());
    }
    self.refresh_unlock_expiry_locked(&mut inner);
    if Self::is_locked_for_mutation(&inner, env_forced) {
      return Err(
        "Kid Mode is already active. Unlock Parent Controls before changing settings.".to_string(),
      );
    }

    let trimmed_pin = pin.trim();
    let pin_hash = self.hash_pin(trimmed_pin)?;
    let sanitized_email = parent_email
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(|s| s.chars().take(254).collect::<String>());

    inner.disk.version = 1;
    inner.disk.enabled = true;
    inner.disk.pin_hash = Some(pin_hash);
    inner.disk.failed_attempts = 0;
    inner.disk.locked_until_unix_ms = 0;
    if sanitized_email.is_some() {
      inner.disk.parent_email = sanitized_email;
    }
    inner.unlocked_until_mono_ms = None;
    self.unlock_epoch.fetch_add(1, Ordering::AcqRel);

    write_disk_state(&inner.state_path, &inner.disk)?;
    Ok(self.status_from_locked(&mut inner))
  }

  /// Change the parental PIN while Kid Mode is unlocked (or not yet enabled).
  pub fn set_pin(&self, pin: &str) -> Result<KidModeStatus, String> {
    let env_forced = parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref());
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked {
      return Err("Kid Mode state file is invalid or tampered (failing closed).".to_string());
    }
    self.refresh_unlock_expiry_locked(&mut inner);
    if Self::is_locked_for_mutation(&inner, env_forced) {
      return Err("Parent verification is required to change the Parent PIN.".to_string());
    }

    let trimmed_pin = pin.trim();
    let pin_hash = self.hash_pin(trimmed_pin)?;
    inner.disk.pin_hash = Some(pin_hash);
    inner.disk.failed_attempts = 0;
    inner.disk.locked_until_unix_ms = 0;
    write_disk_state(&inner.state_path, &inner.disk)?;
    Ok(self.status_from_locked(&mut inner))
  }

  /// Verify the parental PIN and open a 10-minute in-memory unlock session.
  ///
  /// Enforces persisted exponential lockout across restarts (`3 -> 30s`,
  /// `4 -> 2m`, `5 -> 10m`, `6+ -> 30m`).
  pub fn unlock(&self, pin: &str) -> Result<KidModeStatus, String> {
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked {
      return Err("Kid Mode state file is invalid or tampered (failing closed).".to_string());
    }
    if !inner.disk.enabled {
      return Err("Kid Mode is not enabled.".to_string());
    }

    let now_unix = self.clock.now_unix_ms();
    if inner.disk.locked_until_unix_ms > now_unix {
      let remaining = inner.disk.locked_until_unix_ms - now_unix;
      return Err(format!(
        "Too many incorrect attempts. Try again in {}.",
        format_lockout_duration(remaining)
      ));
    }

    let trimmed_pin = pin.trim();
    if trimmed_pin.is_empty() {
      return Err("Parent PIN is required.".to_string());
    }

    let Some(ref stored_hash) = inner.disk.pin_hash else {
      return Err("No Parent PIN is configured.".to_string());
    };

    let matched = if trimmed_pin.len() <= MAX_PIN_BYTES {
      self.verify_pin_hash(trimmed_pin, stored_hash)?
    } else {
      false
    };

    if !matched {
      inner.disk.failed_attempts = inner.disk.failed_attempts.saturating_add(1);
      let lockout_ms = compute_lockout_duration_ms(inner.disk.failed_attempts);
      inner.disk.locked_until_unix_ms = if lockout_ms > 0 {
        now_unix.saturating_add(lockout_ms)
      } else {
        0
      };
      write_disk_state(&inner.state_path, &inner.disk)?;
      if lockout_ms > 0 {
        return Err(format!(
          "Too many incorrect attempts. Locked for {}.",
          format_lockout_duration(lockout_ms)
        ));
      }
      return Err("Incorrect Parent PIN. Please try again.".to_string());
    }

    inner.disk.failed_attempts = 0;
    inner.disk.locked_until_unix_ms = 0;
    write_disk_state(&inner.state_path, &inner.disk)?;

    let now_mono = self.clock.now_monotonic_ms();
    inner.unlocked_until_mono_ms = Some(now_mono.saturating_add(PARENT_UNLOCK_TTL_MS));
    self.unlock_epoch.fetch_add(1, Ordering::AcqRel);
    Ok(self.status_from_locked(&mut inner))
  }

  /// Explicitly re-lock Parent Controls immediately.
  pub fn lock(&self) -> KidModeStatus {
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    inner.unlocked_until_mono_ms = None;
    self.unlock_epoch.fetch_add(1, Ordering::AcqRel);
    self.status_from_locked(&mut inner)
  }

  /// Disable Kid Mode completely and wipe persisted Kid Mode state + pepper.
  ///
  /// Fails closed unless an active in-memory parent unlock session is open.
  pub fn disable(&self) -> Result<KidModeStatus, String> {
    let env_forced = parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref());
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked {
      return Err("Kid Mode state file is invalid or tampered (failing closed).".to_string());
    }
    self.refresh_unlock_expiry_locked(&mut inner);
    if Self::is_locked_for_mutation(&inner, env_forced) {
      return Err("Parent verification is required to turn off Kid Mode.".to_string());
    }

    inner.disk = KidModeDiskState::default();
    inner.unlocked_until_mono_ms = None;
    self.unlock_epoch.fetch_add(1, Ordering::AcqRel);
    write_disk_state(&inner.state_path, &inner.disk)?;
    self.pepper_store.delete_pepper()?;
    Ok(self.status_from_locked(&mut inner))
  }

  /// Record an anonymized local-only Kid Mode activity entry when Kid Mode is enabled.
  pub fn record_activity(&self, title: &str, success: bool) -> Result<(), String> {
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked || !inner.disk.enabled {
      return Ok(());
    }
    self.prune_expired_activity(&mut inner);
    let entry = KidActivityEntry {
      title: sanitize_activity_title(title),
      timestamp: self.clock.now_unix_ms(),
      success,
    };
    inner.disk.activity.insert(0, entry);
    inner.disk.activity.truncate(MAX_ACTIVITY_ENTRIES);
    write_disk_state(&inner.state_path, &inner.disk)
  }

  /// Return anonymized local Kid Mode activity entries. Fails closed unless unlocked.
  pub fn get_activity(&self) -> Result<Vec<KidActivityEntry>, String> {
    let env_forced = parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref());
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked {
      return Err("Kid Mode state file is invalid or tampered (failing closed).".to_string());
    }
    self.refresh_unlock_expiry_locked(&mut inner);
    if Self::is_locked_for_mutation(&inner, env_forced) {
      return Err("Parent verification is required to view Kid Mode activity.".to_string());
    }
    if self.prune_expired_activity(&mut inner) {
      let _ = write_disk_state(&inner.state_path, &inner.disk);
    }
    Ok(inner.disk.activity.clone())
  }

  /// Delete locally stored Kid Mode activity history and optional parent email
  /// while preserving Kid Mode protection and the Parent PIN. Fails closed unless unlocked.
  pub fn delete_data(&self) -> Result<KidModeStatus, String> {
    let env_forced = parse_kid_mode_env(std::env::var(KID_MODE_ENV).ok().as_deref());
    let mut inner = self
      .inner
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inner.tamper_locked {
      return Err("Kid Mode state file is invalid or tampered (failing closed).".to_string());
    }
    self.refresh_unlock_expiry_locked(&mut inner);
    if Self::is_locked_for_mutation(&inner, env_forced) {
      return Err("Parent verification is required to delete Kid Mode data.".to_string());
    }
    inner.disk.activity.clear();
    inner.disk.parent_email = None;
    write_disk_state(&inner.state_path, &inner.disk)?;
    Ok(self.status_from_locked(&mut inner))
  }
}

/// Tauri managed state wrapping [`KidModeManager`].
#[derive(Debug, Clone)]
pub struct KidModeState(pub Arc<KidModeManager>);

impl KidModeState {
  /// Initialize [`KidModeState`] from `~/.justfixit/kid_mode.json`.
  pub fn new() -> Result<Self, String> {
    Ok(Self(Arc::new(KidModeManager::new()?)))
  }

  /// Initialize [`KidModeState`] anchored in `justfixit_dir`.
  pub fn in_dir(justfixit_dir: &Path) -> Self {
    Self(Arc::new(KidModeManager::in_dir(justfixit_dir)))
  }

  /// Enforce the Tauri command allowlist against the current Kid Mode state.
  pub fn enforce_tauri_command_allowed(&self, command: &str) -> Result<(), String> {
    self.0.enforce_tauri_command_allowed(command)
  }
}

async fn reconcile_agent_for_kid_mode_change(
  agent_state: &crate::commands::AgentState,
  auth_state: Option<&crate::auth::AuthState>,
  entering_kid_or_locked: bool,
) -> Result<(), String> {
  if entering_kid_or_locked {
    if let Some(auth) = auth_state {
      auth.bump_session_epoch();
    }
    crate::auth::clear_agent_auth_token(agent_state, "kid_mode_transition").await;
  }

  let mut proc = agent_state.process.lock().await;
  if !proc.is_running().await {
    agent_state.ipc.disconnect().await;
    return Ok(());
  }

  agent_state.ipc.disconnect().await;

  if !proc.owns_child() {
    if entering_kid_or_locked {
      return Err(
        "Kid Mode state was saved and cached auth tokens were cleared, but an externally started justfixit-agent process is still running. Please restart the external justfixit-agent with JUSTFIXIT_KID_MODE=1 and JUSTFIXIT_LOCAL_ONLY=1."
          .to_string(),
      );
    }
    return Ok(());
  }

  proc.restart().await?;
  if let Err(e) = agent_state.ipc.connect().await {
    log::warn!("[kid_mode] agent restarted after Kid Mode transition, reconnect deferred: {e}");
  }
  Ok(())
}

fn spawn_auto_relock_watcher(kid_state: Arc<KidModeManager>, epoch: u64, app: tauri::AppHandle) {
  use tauri::Manager;
  tauri::async_runtime::spawn(async move {
    tokio::time::sleep(Duration::from_millis(PARENT_UNLOCK_TTL_MS)).await;
    if kid_state.current_unlock_epoch() != epoch {
      return;
    }
    if kid_state.expire_unlock_if_elapsed() {
      log::info!("[kid_mode] 10-minute parent unlock session expired; re-locking Kid Mode");
      let agent_state = app.state::<crate::commands::AgentState>();
      let auth_state = app.state::<crate::auth::AuthState>();
      if let Err(e) =
        reconcile_agent_for_kid_mode_change(&agent_state, Some(&auth_state), true).await
      {
        log::warn!("[kid_mode] failed to restart agent on auto-relock: {e}");
      }
    }
  });
}

/// Return current authoritative Kid Mode status from Rust.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)] // tauri::State must be taken by value
pub async fn kid_mode_status(
  state: tauri::State<'_, KidModeState>,
) -> Result<KidModeStatus, String> {
  Ok(state.0.status())
}

/// Enroll in Kid Mode with a mandatory 6–12 character PIN and optional local parent email.
#[tauri::command]
pub async fn kid_mode_enroll(
  state: tauri::State<'_, KidModeState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
  auth_state: tauri::State<'_, crate::auth::AuthState>,
  pin: String,
  parent_email: Option<String>,
) -> Result<KidModeStatus, String> {
  let status = state.0.enroll(&pin, parent_email.as_deref())?;
  reconcile_agent_for_kid_mode_change(&agent_state, Some(&auth_state), true).await?;
  Ok(status)
}

/// Update the Parent PIN while Parent Controls are unlocked.
#[tauri::command]
pub async fn kid_mode_set_pin(
  state: tauri::State<'_, KidModeState>,
  pin: String,
) -> Result<KidModeStatus, String> {
  state.0.set_pin(&pin)
}

/// Verify the Parent PIN and open a memory-only 10-minute parent unlock session.
#[tauri::command]
pub async fn kid_mode_unlock(
  app: tauri::AppHandle,
  state: tauri::State<'_, KidModeState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
  pin: String,
) -> Result<KidModeStatus, String> {
  let status = state.0.unlock(&pin)?;
  let epoch = state.0.current_unlock_epoch();
  reconcile_agent_for_kid_mode_change(&agent_state, None, false).await?;
  spawn_auto_relock_watcher(state.0.clone(), epoch, app);
  Ok(status)
}

/// Explicitly lock Parent Controls back into Kid Mode.
#[tauri::command]
pub async fn kid_mode_lock(
  state: tauri::State<'_, KidModeState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
  auth_state: tauri::State<'_, crate::auth::AuthState>,
) -> Result<KidModeStatus, String> {
  let status = state.0.lock();
  reconcile_agent_for_kid_mode_change(&agent_state, Some(&auth_state), status.locked).await?;
  Ok(status)
}

/// Disable Kid Mode completely (requires active unlocked parent session).
#[tauri::command]
pub async fn kid_mode_disable(
  state: tauri::State<'_, KidModeState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
) -> Result<KidModeStatus, String> {
  let status = state.0.disable()?;
  reconcile_agent_for_kid_mode_change(&agent_state, None, false).await?;
  Ok(status)
}

/// Record an anonymized local Kid Mode activity entry.
#[tauri::command]
pub async fn kid_mode_record_activity(
  state: tauri::State<'_, KidModeState>,
  title: String,
  success: bool,
) -> Result<(), String> {
  state.0.record_activity(&title, success)
}

/// Read anonymized local Kid Mode activity entries (requires unlocked parent session).
#[tauri::command]
pub async fn kid_mode_get_activity(
  state: tauri::State<'_, KidModeState>,
) -> Result<Vec<KidActivityEntry>, String> {
  state.0.get_activity()
}

/// Delete local Kid Mode activity history and optional parent email (requires unlocked session).
#[tauri::command]
pub async fn kid_mode_delete_data(
  state: tauri::State<'_, KidModeState>,
) -> Result<KidModeStatus, String> {
  state.0.delete_data()
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::AtomicU64;

  #[derive(Debug)]
  struct MockClock {
    unix_ms: AtomicU64,
    mono_ms: AtomicU64,
  }

  impl MockClock {
    fn new(unix_ms: u64, mono_ms: u64) -> Self {
      Self {
        unix_ms: AtomicU64::new(unix_ms),
        mono_ms: AtomicU64::new(mono_ms),
      }
    }

    fn advance_ms(&self, delta_ms: u64) {
      self.unix_ms.fetch_add(delta_ms, Ordering::SeqCst);
      self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
  }

  impl Clock for MockClock {
    fn now_unix_ms(&self) -> u64 {
      self.unix_ms.load(Ordering::SeqCst)
    }

    fn now_monotonic_ms(&self) -> u64 {
      self.mono_ms.load(Ordering::SeqCst)
    }
  }

  fn test_manager(
    dir: &Path,
    pepper_store: Arc<dyn PepperStore>,
    clock: Arc<MockClock>,
  ) -> KidModeManager {
    KidModeManager::with_dependencies(dir.join("kid_mode.json"), pepper_store, clock)
      // Keep test hashing fast while still exercising real Argon2id + salt + pepper.
      .with_test_argon2_params(1024, 1, 1)
  }

  #[test]
  fn pin_length_and_character_floor_enforced() {
    for bad in [
      "",
      "1234",
      "12345",
      "1234567890123",
      "123 456",
      "12345\n",
      "abc\tdef",
    ] {
      assert!(
        validate_pin(bad).is_err(),
        "PIN '{bad:?}' must be rejected by 6-12 char floor"
      );
    }
    for good in ["123456", "123456789012", "p@rent99", "KidSafe2026!"] {
      assert!(
        validate_pin(good).is_ok(),
        "PIN '{good}' should be accepted"
      );
    }
  }

  #[test]
  fn enroll_hashes_with_argon2id_and_pepper_and_writes_0600_state() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(1_700_000_000_000, 1000));
    let pepper_store = Arc::new(InMemoryPepperStore::new());
    let mgr = test_manager(dir.path(), pepper_store, clock);

    // Reject <6 char PIN on enrollment.
    assert!(mgr.enroll("12345", None).is_err());
    assert!(!mgr.is_enabled());

    let status = mgr.enroll("849201", Some("parent@example.com")).unwrap();
    assert!(status.enabled);
    assert!(status.locked);
    assert!(!status.unlocked);
    assert!(status.has_pin);
    assert_eq!(status.parent_email.as_deref(), Some("parent@example.com"));

    let state_path = dir.path().join("kid_mode.json");
    let raw = std::fs::read_to_string(&state_path).unwrap();
    assert!(!raw.contains("849201"), "plaintext PIN must never hit disk");
    assert!(raw.contains("$argon2id$"), "must store Argon2id PHC hash");
    assert!(
      !raw.contains("unlocked"),
      "unlocked state must never be persisted on disk"
    );

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
      assert_eq!(mode, 0o600, "kid_mode.json must be 0600");
    }

    // Wrong pepper fails verification even with the right PIN.
    let wrong_pepper = Arc::new(InMemoryPepperStore::new());
    let _ = wrong_pepper.get_or_create_pepper().unwrap();
    let mgr_wrong_pepper = test_manager(
      dir.path(),
      wrong_pepper,
      Arc::new(MockClock::new(1_700_000_000_000, 1000)),
    );
    assert!(mgr_wrong_pepper.unlock("849201").is_err());

    // Correct pepper unlocks cleanly.
    let unlocked = mgr.unlock("849201").unwrap();
    assert!(unlocked.unlocked);
    assert!(!unlocked.locked);
    assert_eq!(unlocked.unlock_remaining_ms, PARENT_UNLOCK_TTL_MS);
  }

  #[test]
  fn exponential_lockout_persists_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(1_700_000_000_000, 1000));
    let pepper_store = Arc::new(InMemoryPepperStore::new());
    let mgr = test_manager(dir.path(), pepper_store.clone(), clock.clone());
    mgr.enroll("parent99", None).unwrap();

    // Attempts 1 & 2: fail without lockout.
    assert!(mgr.unlock("wrong1").is_err());
    assert_eq!(mgr.status().lockout_remaining_ms, 0);
    assert!(mgr.unlock("wrong2").is_err());
    assert_eq!(mgr.status().lockout_remaining_ms, 0);

    // Attempt 3: 30s lockout.
    assert!(mgr.unlock("wrong3").is_err());
    assert_eq!(mgr.status().failed_attempts, 3);
    assert_eq!(mgr.status().lockout_remaining_ms, 30_000);

    // Correct PIN MUST fail while locked out.
    assert!(mgr.unlock("parent99").is_err());

    // Simulate process restart while lockout is active: lockout persists.
    let restarted = test_manager(dir.path(), pepper_store, clock.clone());
    assert!(restarted.is_locked());
    assert_eq!(restarted.status().failed_attempts, 3);
    assert_eq!(restarted.status().lockout_remaining_ms, 30_000);
    assert!(restarted.unlock("parent99").is_err());

    // Advance 30s, then fail attempt 4 -> 2m (120s).
    clock.advance_ms(30_000);
    assert!(restarted.unlock("wrong4").is_err());
    assert_eq!(restarted.status().failed_attempts, 4);
    assert_eq!(restarted.status().lockout_remaining_ms, 120_000);

    // Advance 2m, then fail attempt 5 -> 10m (600s).
    clock.advance_ms(120_000);
    assert!(restarted.unlock("wrong5").is_err());
    assert_eq!(restarted.status().failed_attempts, 5);
    assert_eq!(restarted.status().lockout_remaining_ms, 600_000);

    // Advance 10m, then fail attempt 6 -> 30m (1800s).
    clock.advance_ms(600_000);
    assert!(restarted.unlock("wrong6").is_err());
    assert_eq!(restarted.status().failed_attempts, 6);
    assert_eq!(restarted.status().lockout_remaining_ms, 1_800_000);

    // Attempt 7 after 30m -> still 30m.
    clock.advance_ms(1_800_000);
    assert!(restarted.unlock("wrong7").is_err());
    assert_eq!(restarted.status().failed_attempts, 7);
    assert_eq!(restarted.status().lockout_remaining_ms, 1_800_000);

    // After lockout expires, correct PIN clears failures & unlocks.
    clock.advance_ms(1_800_000);
    let ok = restarted.unlock("parent99").unwrap();
    assert!(ok.unlocked);
    assert_eq!(ok.failed_attempts, 0);
    assert_eq!(ok.lockout_remaining_ms, 0);
  }

  #[test]
  fn parent_unlock_is_memory_only_and_expires_after_10_minutes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(1_700_000_000_000, 10_000));
    let pepper_store = Arc::new(InMemoryPepperStore::new());
    let mgr = test_manager(dir.path(), pepper_store.clone(), clock.clone());
    mgr.enroll("123456", None).unwrap();

    assert!(mgr.is_locked());
    mgr.unlock("123456").unwrap();
    assert!(!mgr.is_locked());
    assert!(mgr.status().unlocked);

    // Restarting while unlocked MUST come back locked.
    let restarted = test_manager(dir.path(), pepper_store, clock.clone());
    assert!(restarted.is_locked());
    assert!(!restarted.status().unlocked);

    // Advance 9m59s on original manager: still unlocked.
    clock.advance_ms(PARENT_UNLOCK_TTL_MS - 1000);
    assert!(!mgr.is_locked());
    assert_eq!(mgr.status().unlock_remaining_ms, 1000);

    // Advance past 10m: auto-relocks cleanly.
    clock.advance_ms(1000);
    assert!(mgr.is_locked());
    assert!(!mgr.status().unlocked);
    assert_eq!(mgr.status().unlock_remaining_ms, 0);
  }

  #[test]
  fn locked_kid_mode_refuses_mutations_disable_and_re_enroll() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(1_700_000_000_000, 1000));
    let pepper_store = Arc::new(InMemoryPepperStore::new());
    let mgr = test_manager(dir.path(), pepper_store, clock);
    mgr.enroll("secret12", None).unwrap();

    assert!(mgr.enroll("999999", None).is_err());
    assert!(mgr.set_pin("999999").is_err());
    assert!(mgr.disable().is_err());
    assert!(mgr.get_activity().is_err());
    assert!(mgr.delete_data().is_err());

    // Unlock allows disable.
    mgr.unlock("secret12").unwrap();
    let disabled = mgr.disable().unwrap();
    assert!(!disabled.enabled);
    assert!(!disabled.locked);
    assert!(!disabled.has_pin);
  }

  #[cfg(unix)]
  #[test]
  fn symlink_or_corrupt_kid_mode_file_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("outside.json");
    std::fs::write(&target, r#"{"enabled":false}"#).unwrap();
    let link = dir.path().join("kid_mode.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    assert!(
      is_kid_mode_enabled_at(&link),
      "symlinked kid_mode.json must fail closed"
    );
    let clock = Arc::new(MockClock::new(1_700_000_000_000, 1000));
    let mgr = test_manager(
      dir.path(),
      Arc::new(InMemoryPepperStore::new()),
      clock.clone(),
    );
    assert!(mgr.is_locked());
    assert!(mgr.unlock("123456").is_err());

    // Corrupt JSON also fails closed.
    let bad_dir = tempfile::tempdir().unwrap();
    let bad_file = bad_dir.path().join("kid_mode.json");
    std::fs::write(&bad_file, b"{corrupt").unwrap();
    assert!(is_kid_mode_enabled_at(&bad_file));
    let bad_mgr = test_manager(bad_dir.path(), Arc::new(InMemoryPepperStore::new()), clock);
    assert!(bad_mgr.is_locked());
  }

  #[test]
  fn os_pepper_store_fallback_creates_0600_file_and_cleans_up_on_delete() {
    let dir = tempfile::tempdir().unwrap();
    let pepper_path = dir.path().join("kid_mode.pepper");
    let store = OsPepperStore::new(pepper_path.clone());
    // Exercise private fallback file write/read/delete directly (avoids host keychain prompts).
    let sample = [0x42u8; 32];
    store.write_fallback_pepper(&sample).unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(&pepper_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
      assert_eq!(mode, 0o600);
    }
    let loaded = store.read_fallback_pepper().unwrap().unwrap();
    assert_eq!(*loaded, sample);
    store.remove_fallback_pepper().unwrap();
    assert!(!pepper_path.exists());
  }

  #[test]
  fn tauri_command_gate_allowlist_and_fail_closed_denylist() {
    let allowed = [
      "get_health",
      "get_bootstrap_status",
      "frontend_ready",
      "kid_mode_status",
      "kid_mode_enroll",
      "kid_mode_unlock",
      "kid_mode_lock",
      "kid_mode_disable",
      "kid_mode_set_pin",
      "kid_mode_record_activity",
      "kid_mode_get_activity",
      "kid_mode_delete_data",
      "minecraft_detect_instances",
      "minecraft_scan",
      "minecraft_check_problems",
      "minecraft_check_mods",
      "minecraft_fix",
    ];
    for cmd in allowed {
      assert!(
        enforce_tauri_command_allowed_with_locked(cmd, true).is_ok(),
        "allowed command '{cmd}' was unexpectedly blocked"
      );
    }

    let blocked = [
      "diagnose",
      "scan_category",
      "get_fix_history",
      "propose_fix",
      "approve_and_execute_fix",
      "get_knowledge_status",
      "discover_and_fix",
      "check_for_updates",
      "refresh_catalog",
      "rollback_fix",
      "request_minecraft_consent",
      "get_model_status",
      "download_model",
      "start_bootstrap",
      "get_manifest",
      "start_oauth",
      "get_stored_token",
      "refresh_auth_token",
      "clear_stored_token",
      "get_current_user",
      "get_device_name",
      "get_billing_info",
      "open_billing_portal",
      "open_pricing_page",
      "save_consent",
      "get_consent",
      "record_fix_outcome",
      "get_permission_status",
      "open_system_settings",
      "privacy_cleaner_propose",
      "privacy_cleaner_execute",
      "privacy_cleaner_vault_summary",
      "privacy_cleaner_list_vault_entries",
      "privacy_cleaner_restore",
      "get_remote_config",
      "get_egress_flags",
      "get_settings",
      "update_settings",
      "telemetry_enabled",
    ];
    for cmd in blocked {
      assert!(
        enforce_tauri_command_allowed_with_locked(cmd, true).is_err(),
        "blocked command '{cmd}' must fail closed when Kid Mode is locked"
      );
      assert!(
        enforce_tauri_command_allowed_with_locked(cmd, false).is_ok(),
        "command '{cmd}' must be allowed when Kid Mode is unlocked/off"
      );
    }
  }

  #[test]
  fn env_forced_kid_mode_forbids_self_enrollment_when_not_enrolled() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(1_700_000_000_000, 1_000));
    let mgr = test_manager(dir.path(), Arc::new(InMemoryPepperStore::new()), clock);
    assert!(
      mgr.enroll_with_env("111111", None, true).is_err(),
      "JUSTFIXIT_KID_MODE=1 must block unauthenticated self-enrollment when no disk PIN is configured"
    );
    assert!(mgr.enroll_with_env("111111", None, false).is_ok());
  }
}
