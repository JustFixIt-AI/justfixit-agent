//! Trust-anchor resolution — the single source of truth for the trusted
//! Ed25519 public key that gates every JFX package (pick-list #6, Phases 1–3
//! of docs/plans/2026-07-02-trust-anchor-provisioning.md).
//!
//! Precedence: **env override (debug/test only) > verified signed remote
//! rotation > compiled-in default > fail-closed.** The anchor is a
//! build/release-time constant for a given channel, not user config: it ships
//! with the app so a fresh install can verify certified fixes with zero manual
//! setup, is overridable by [`TRUSTED_KEY_ENV_VAR`] for dev/test, and by a
//! [`SignedKeyRotation`] payload endorsed by the outgoing compiled-in anchor
//! for zero-downtime key rotation.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Environment variable that overrides the compiled-in trust anchor
/// (dev/test). Highest precedence.
pub const TRUSTED_KEY_ENV_VAR: &str = "JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX";

/// Current schema version for signed remote key-rotation payloads.
pub const KEY_ROTATION_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted negative clock skew when validating `issued_at_unix` (5 minutes).
const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Domain separation prefix for Ed25519 trust-anchor rotation endorsements.
const ROTATION_DOMAIN_PREFIX: &str = "justfixit-trust-rotation-v1";

/// Signed remote key-rotation payload (Phase 3 of trust-anchor provisioning).
///
/// Endorses `new_public_key_hex` with an Ed25519 signature made by the
/// **outgoing compiled-in trust anchor** over [`SignedKeyRotation::canonical_signing_bytes`].
/// A compromised CDN cannot forge a rotation because it lacks the outgoing
/// private signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKeyRotation {
  pub version: u32,
  pub new_public_key_hex: String,
  pub issued_at_unix: i64,
  pub expires_at_unix: i64,
  pub signature_hex: String,
}

impl SignedKeyRotation {
  /// Canonical domain-separated bytes signed by the outgoing trust anchor.
  pub fn canonical_signing_bytes(&self) -> Vec<u8> {
    format!(
      "{ROTATION_DOMAIN_PREFIX}\n{}\n{}\n{}\n{}",
      self.version,
      self.new_public_key_hex.trim().to_ascii_lowercase(),
      self.issued_at_unix,
      self.expires_at_unix,
    )
    .into_bytes()
  }
}

/// Maximum permitted file size for persisted `trust-key-rotation.json` (16 KiB).
const MAX_ROTATION_FILE_BYTES: u64 = 16 * 1024;

/// Typed failure reasons for Phase 3 remote key-rotation verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRotationError {
  #[error("unsupported key rotation schema version {0} (expected {KEY_ROTATION_SCHEMA_VERSION})")]
  UnsupportedVersion(u32),
  #[error("invalid new public key hex (expected 64 hex chars representing an Ed25519 public key)")]
  InvalidNewPublicKey,
  #[error("invalid outgoing trust anchor public key hex")]
  InvalidAnchorKey,
  #[error("new public key rejected by release policy (demo or placeholder key)")]
  DemoOrPlaceholderKeyRejected,
  #[error("invalid rotation validity window (issued_at >= expires_at)")]
  InvalidValidityWindow,
  #[error("key rotation payload is not yet valid (issued_at in future beyond clock skew)")]
  NotYetValid,
  #[error("key rotation payload has expired")]
  Expired,
  #[error("invalid Ed25519 signature encoding")]
  InvalidSignatureEncoding,
  #[error("key rotation signature verification failed under outgoing trust anchor")]
  SignatureVerificationFailed,
  #[error("failed to read key rotation file")]
  Io,
  #[error("invalid or unsafe key rotation payload file (symlink, oversized, or malformed JSON)")]
  InvalidPayload,
  #[error("key rotation payload rejected: older issued_at_unix than currently active rotation")]
  RollbackRejected,
}

#[derive(Debug, Clone)]
struct ActiveRotatedKey {
  public_key_hex: String,
  issued_at_unix: u64,
  expires_at_unix: i64,
}

static ROTATED_TRUST_ANCHOR: OnceLock<RwLock<Option<ActiveRotatedKey>>> = OnceLock::new();

fn rotated_slot() -> &'static RwLock<Option<ActiveRotatedKey>> {
  ROTATED_TRUST_ANCHOR.get_or_init(|| RwLock::new(None))
}

fn current_unix_secs() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn decode_ed25519_key(key_hex: &str) -> Option<VerifyingKey> {
  let trimmed = key_hex.trim();
  if !is_valid_hex_64(trimmed) {
    return None;
  }
  let bytes = hex::decode(trimmed).ok()?;
  let arr: [u8; 32] = bytes.try_into().ok()?;
  VerifyingKey::from_bytes(&arr).ok()
}

/// Verify a [`SignedKeyRotation`] against an explicit outgoing anchor key and
/// timestamp `now_unix`, returning the normalized lowercase 64-char hex new key.
pub fn verify_key_rotation_with_anchor(
  rotation: &SignedKeyRotation,
  outgoing_anchor_hex: &str,
  now_unix: i64,
  enforce_prod_policy: bool,
) -> Result<String, KeyRotationError> {
  if rotation.version != KEY_ROTATION_SCHEMA_VERSION {
    return Err(KeyRotationError::UnsupportedVersion(rotation.version));
  }

  let new_key_norm = rotation.new_public_key_hex.trim().to_ascii_lowercase();
  if decode_ed25519_key(&new_key_norm).is_none() {
    return Err(KeyRotationError::InvalidNewPublicKey);
  }
  if enforce_prod_policy && is_demo_or_placeholder_key(&new_key_norm) {
    return Err(KeyRotationError::DemoOrPlaceholderKeyRejected);
  }

  if rotation.issued_at_unix < 0 || rotation.issued_at_unix >= rotation.expires_at_unix {
    return Err(KeyRotationError::InvalidValidityWindow);
  }
  if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < rotation.issued_at_unix {
    return Err(KeyRotationError::NotYetValid);
  }
  if now_unix >= rotation.expires_at_unix {
    return Err(KeyRotationError::Expired);
  }

  let anchor = decode_ed25519_key(outgoing_anchor_hex).ok_or(KeyRotationError::InvalidAnchorKey)?;
  let sig_bytes = hex::decode(rotation.signature_hex.trim())
    .map_err(|_| KeyRotationError::InvalidSignatureEncoding)?;
  let sig_arr: [u8; 64] = sig_bytes
    .try_into()
    .map_err(|_| KeyRotationError::InvalidSignatureEncoding)?;
  let signature = Signature::from_bytes(&sig_arr);

  let message = rotation.canonical_signing_bytes();
  anchor
    .verify_strict(&message, &signature)
    .map_err(|_| KeyRotationError::SignatureVerificationFailed)?;

  Ok(new_key_norm)
}

/// Verify `rotation` against the compiled-in outgoing trust anchor at the
/// current wall-clock time without modifying global state.
pub fn verify_signed_key_rotation(
  rotation: &SignedKeyRotation,
) -> Result<String, KeyRotationError> {
  verify_key_rotation_with_anchor(
    rotation,
    default_trusted_key_hex(),
    current_unix_secs(),
    !demo_keys_permitted(),
  )
}

/// Verify `rotation` against the compiled-in outgoing trust anchor and, if
/// valid, install it as the active process-wide rotated JFX trust anchor.
pub fn install_signed_key_rotation(
  rotation: &SignedKeyRotation,
) -> Result<String, KeyRotationError> {
  install_signed_key_rotation_at(rotation, default_trusted_key_hex(), current_unix_secs())
}

/// Testable entry point for installing a verified key rotation with an explicit
/// anchor and wall-clock timestamp.
///
/// Enforces monotonic `issued_at_unix` so an older unexpired rotation can never
/// downgrade or overwrite a newer active rotation.
pub fn install_signed_key_rotation_at(
  rotation: &SignedKeyRotation,
  outgoing_anchor_hex: &str,
  now_unix: i64,
) -> Result<String, KeyRotationError> {
  let verified_key = verify_key_rotation_with_anchor(
    rotation,
    outgoing_anchor_hex,
    now_unix,
    !demo_keys_permitted(),
  )?;
  let new_issued_at =
    u64::try_from(rotation.issued_at_unix).map_err(|_| KeyRotationError::InvalidValidityWindow)?;
  let mut guard = rotated_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  if let Some(current) = guard.as_ref()
    && new_issued_at < current.issued_at_unix
  {
    return Err(KeyRotationError::RollbackRejected);
  }
  *guard = Some(ActiveRotatedKey {
    public_key_hex: verified_key.clone(),
    issued_at_unix: new_issued_at,
    expires_at_unix: rotation.expires_at_unix,
  });
  drop(guard);
  Ok(verified_key)
}

/// Load and install a persisted Phase 3 signed key-rotation JSON file.
///
/// Verifies the payload's Ed25519 signature under the compiled-in outgoing
/// trust anchor before activating it. Returns `Ok(None)` if the file does not
/// exist.
pub fn load_and_install_rotation_file(
  path: &std::path::Path,
) -> Result<Option<String>, KeyRotationError> {
  load_and_install_rotation_file_at(path, default_trusted_key_hex(), current_unix_secs())
}

/// Testable entry point for [`load_and_install_rotation_file`].
///
/// Opens directly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix and reads
/// via bounded `.take(MAX_ROTATION_FILE_BYTES + 1)` to eliminate symlink/size
/// TOCTOU races. Only `ErrorKind::NotFound` maps to `Ok(None)`;
/// all other I/O or JSON parse errors fail closed with [`KeyRotationError::Io`]
/// or [`KeyRotationError::InvalidPayload`].
pub fn load_and_install_rotation_file_at(
  path: &std::path::Path,
  outgoing_anchor_hex: &str,
  now_unix: i64,
) -> Result<Option<String>, KeyRotationError> {
  use std::io::Read;

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
  }
  #[cfg(not(unix))]
  {
    let meta = match std::fs::symlink_metadata(path) {
      Ok(m) => m,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(_) => return Err(KeyRotationError::Io),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
      return Err(KeyRotationError::InvalidPayload);
    }
  }

  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    #[cfg(unix)]
    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
      return Err(KeyRotationError::InvalidPayload);
    }
    Err(_) => return Err(KeyRotationError::Io),
  };

  let fd_meta = file.metadata().map_err(|_| KeyRotationError::Io)?;
  if !fd_meta.is_file() || fd_meta.len() > MAX_ROTATION_FILE_BYTES {
    return Err(KeyRotationError::InvalidPayload);
  }

  let mut buf = Vec::new();
  file
    .take(MAX_ROTATION_FILE_BYTES.saturating_add(1))
    .read_to_end(&mut buf)
    .map_err(|_| KeyRotationError::Io)?;
  if (buf.len() as u64) > MAX_ROTATION_FILE_BYTES {
    return Err(KeyRotationError::InvalidPayload);
  }
  let raw = String::from_utf8(buf).map_err(|_| KeyRotationError::InvalidPayload)?;
  let rotation: SignedKeyRotation =
    serde_json::from_str(&raw).map_err(|_| KeyRotationError::InvalidPayload)?;
  let key = install_signed_key_rotation_at(&rotation, outgoing_anchor_hex, now_unix)?;
  Ok(Some(key))
}

/// Clear any active rotated key (falls back to compiled-in default).
pub fn clear_rotated_key() {
  let mut guard = rotated_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  *guard = None;
}

fn active_rotated_key(now_unix: i64) -> Option<String> {
  let active = rotated_slot()
    .read()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
    .clone()?;
  if now_unix >= active.expires_at_unix {
    return None;
  }
  Some(active.public_key_hex)
}

/// Compiled-in channel trust anchor, raw (may carry surrounding whitespace —
/// use [`default_trusted_key_hex`] for the trimmed value).
///
/// `build.rs` resolves the production anchor (first of: env
/// `JUSTFIXIT_BUILD_TRUSTED_KEY`, env `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`, the
/// committed `config/trust/jfx-production-public-key.hex`) and exports it as
/// `JUSTFIXIT_RESOLVED_TRUSTED_KEY`. Without one, the committed demo anchor
/// (`fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex`) is
/// baked in so dev/test builds verify demo-signed packages out of the box —
/// and `build.rs` refuses to produce a RELEASE build in that state.
const DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW: &str = match option_env!("JUSTFIXIT_RESOLVED_TRUSTED_KEY")
{
  Some(key) => key,
  None => DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW,
};

/// The committed demo anchor. Never a valid trust root for a release build.
const DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW: &str =
  include_str!("../../../../../fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex");

/// The committed fixture dev public key (`fixtures/dev-trusted-pubkey.hex`).
/// Never a valid trust root for a release build (#189).
const DEV_FIXTURE_PUBLIC_KEY_HEX_RAW: &str =
  include_str!("../../../../../fixtures/dev-trusted-pubkey.hex");

/// Historical retired dev fixture public keys (always rejected in release builds
/// even after dev fixture key rotation).
const RETIRED_DEV_FIXTURE_PUBLIC_KEYS: &[&str] = &[
  "2e2995f974ae60c1ab0250e8ef8598aabd2c1293c7ed88ed8515c5a5fd092383",
  "72f8a0433dbc8c6603d87b3bc85fcc38fb1fba1dc76d9ab944ca77dc3a30dc00",
  "e15313af7da27bdb32b05cc11fb125c0c4380878541bacb942509b7e6791bfa5",
  "b3d3c0a91c008ea2ade8bd81844e89b58df69ba5e64c656d803c51b1eb1170a7",
  "23515ed0e6361dc8f30259d50ae6818534a6f1166f92fdb91b7d7db7b1a50c85",
  "68cdbbbb03cbfa106280766b1be667b65ba845d01c8a42b9901a34d00048f9f4",
];

/// Return `true` for keys that must never verify anything in a release build.
///
/// Matches the committed demo anchor, the committed `fixtures/dev-trusted-pubkey.hex`
/// key (plus any retired dev keys), and degenerate placeholders (a single repeated
/// hex digit such as all-zeros).
pub fn is_demo_or_placeholder_key(key_hex: &str) -> bool {
  let key = key_hex.trim().to_ascii_lowercase();
  if key == DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim().to_ascii_lowercase()
    || key == DEV_FIXTURE_PUBLIC_KEY_HEX_RAW.trim().to_ascii_lowercase()
    || RETIRED_DEV_FIXTURE_PUBLIC_KEYS.contains(&key.as_str())
  {
    return true;
  }
  let mut chars = key.chars();
  match chars.next() {
    Some(first) => chars.all(|c| c == first),
    None => true,
  }
}

/// Whether this binary may trust demo/placeholder keys: always in debug/test
/// builds; in release builds only when `build.rs` was given the explicit local
/// QA opt-in (`JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1`).
const fn demo_keys_permitted() -> bool {
  cfg!(debug_assertions) || cfg!(jfx_demo_anchor_allowed)
}

/// Apply the release-build demo-key policy to a resolved key.
fn enforce_release_policy(key: String) -> Option<String> {
  if !demo_keys_permitted() && is_demo_or_placeholder_key(&key) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
      tracing::warn!(
        "JFX trust anchor is the demo/placeholder key; release builds refuse it — \
         no certified fix will verify until a production key is configured"
      );
    });
    return None;
  }
  Some(key)
}

/// Length of `bytes` after dropping trailing `\n`/`\r` bytes (const-evaluable
/// — the fixture file, like most text files, ends with a trailing newline).
const fn trimmed_end_len(bytes: &[u8]) -> usize {
  let mut len = bytes.len();
  while len > 0 && (bytes[len - 1] == b'\n' || bytes[len - 1] == b'\r') {
    len -= 1;
  }
  len
}

/// Returns `true` iff `s`, after trimming a single trailing newline/carriage
/// return, is exactly 64 ASCII hex characters (a 32-byte Ed25519 public key
/// encoded as hex). Const-evaluable so it can gate a compile-time assertion
/// on [`DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW`] below.
const fn is_valid_hex_64(s: &str) -> bool {
  let bytes = s.as_bytes();
  let len = trimmed_end_len(bytes);
  if len != 64 {
    return false;
  }
  let mut i = 0;
  while i < len {
    if !bytes[i].is_ascii_hexdigit() {
      return false;
    }
    i += 1;
  }
  true
}

/// Compile-time guarantee: the compiled-in trust anchor (the key `build.rs`
/// resolved, or the demo fixture when it resolved none) is exactly a
/// 64-char hex string once a trailing newline is trimmed. A malformed value —
/// wrong length, non-hex characters, CI injecting garbage, a corrupted
/// fixture — fails `cargo build` outright instead of silently compiling into
/// a binary that fail-closed-rejects every JFX package for the whole channel.
const _: () = assert!(
  is_valid_hex_64(DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW),
  "compiled-in JFX trust anchor must be exactly 64 ASCII hex chars (32-byte \
   Ed25519 key, after trimming a trailing newline) — check \
   JUSTFIXIT_BUILD_TRUSTED_KEY[_FILE], config/trust/, or the demo fixture"
);

/// The compiled-in trust anchor, trimmed to the bare 64-char hex value.
pub fn default_trusted_key_hex() -> &'static str {
  DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW.trim()
}

/// Resolve the trusted Ed25519 public key (64-char hex) for JFX signature
/// verification.
///
/// Precedence:
/// - In debug/test builds: [`TRUSTED_KEY_ENV_VAR`] (trimmed, non-empty) →
///   verified non-expired Phase 3 [`SignedKeyRotation`] → compiled-in default.
/// - In release builds (#189): [`TRUSTED_KEY_ENV_VAR`] is ignored (logged at warn if set)
///   so an unprivileged local process cannot substitute an attacker-controlled Ed25519 key;
///   only a verified Phase 3 rotation endorsed by the outgoing anchor or the
///   compiled-in production trust anchor is honored.
///
/// Returns `None` only if every source is absent/blank or rejected by release policy.
///
/// This resolves the *key value* only — the algorithm (Ed25519) is fixed and
/// never selected from package data.
pub fn resolve_trusted_key() -> Option<String> {
  #[cfg(any(debug_assertions, test))]
  {
    if let Ok(value) = std::env::var(TRUSTED_KEY_ENV_VAR) {
      let value = value.trim();
      if !value.is_empty() {
        return enforce_release_policy(value.to_string());
      }
    }
  }
  #[cfg(not(any(debug_assertions, test)))]
  {
    if std::env::var_os(TRUSTED_KEY_ENV_VAR).is_some() {
      static WARNED_ENV: std::sync::Once = std::sync::Once::new();
      WARNED_ENV.call_once(|| {
        tracing::warn!(
          env_var = TRUSTED_KEY_ENV_VAR,
          "ignoring runtime JFX trust-anchor env override in release build"
        );
      });
    }
  }

  // Phase 3: consult verified non-expired signed remote key rotation endorsed
  // by the outgoing compiled-in anchor.
  if let Some(rotated) = active_rotated_key(current_unix_secs()) {
    if let Some(accepted) = enforce_release_policy(rotated) {
      return Some(accepted);
    }
  }

  let default = default_trusted_key_hex();
  if default.is_empty() {
    None
  } else {
    enforce_release_policy(default.to_string())
  }
}

#[cfg(test)]
// Locally allow `unsafe` (workspace denies it): `std::env::set_var`/`remove_var`
// are `unsafe` in edition 2024. Mutation is test-only and serialized by ENV_LOCK.
#[allow(unsafe_code)]
mod tests {
  use super::*;
  use std::sync::Mutex;

  /// Serializes the env-mutating tests in this module — `std::env::set_var` /
  /// `remove_var` are process-global and would otherwise race under the
  /// parallel test harness.
  static ENV_LOCK: Mutex<()> = Mutex::new(());

  fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
  }

  #[test]
  fn compiled_default_is_a_valid_32_byte_hex_key() {
    let key = default_trusted_key_hex();
    assert_eq!(key.len(), 64, "trust anchor must be 32-byte hex (64 chars)");
    assert!(
      key.chars().all(|c| c.is_ascii_hexdigit()),
      "trust anchor must be pure hex, got: {key}"
    );
  }

  #[test]
  fn resolver_returns_compiled_default_when_env_unset() {
    let _guard = lock_env();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(default_trusted_key_hex()),
      "with no env override the compiled-in default must win (fresh-install path)"
    );
  }

  #[test]
  fn resolver_env_override_wins_over_compiled_default() {
    let _guard = lock_env();
    let override_key = "ab".repeat(32);
    assert_ne!(override_key, default_trusted_key_hex());
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, format!("  {override_key}\n")) };
    let resolved = resolve_trusted_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolved.as_deref(),
      Some(override_key.as_str()),
      "env override must take precedence (and be trimmed)"
    );
  }

  #[test]
  fn resolver_blank_env_falls_back_to_compiled_default() {
    let _guard = lock_env();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, "   ") };
    let resolved = resolve_trusted_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolved.as_deref(),
      Some(default_trusted_key_hex()),
      "a blank env value counts as unset"
    );
  }

  #[test]
  fn compiled_default_matches_committed_demo_anchor_when_not_injected() {
    // When build.rs resolves no production key, the default must be
    // exactly the committed demo anchor (rotation = edit that one file).
    if option_env!("JUSTFIXIT_RESOLVED_TRUSTED_KEY").is_none() {
      let committed = include_str!(
        "../../../../../fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex"
      );
      assert_eq!(default_trusted_key_hex(), committed.trim());
    }
  }

  #[test]
  fn demo_and_placeholder_keys_are_recognised() {
    assert!(is_demo_or_placeholder_key(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW));
    assert!(is_demo_or_placeholder_key(
      &DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.to_uppercase()
    ));
    assert!(is_demo_or_placeholder_key(DEV_FIXTURE_PUBLIC_KEY_HEX_RAW));
    assert!(is_demo_or_placeholder_key(
      &DEV_FIXTURE_PUBLIC_KEY_HEX_RAW.to_uppercase()
    ));
    for retired in RETIRED_DEV_FIXTURE_PUBLIC_KEYS {
      assert!(is_demo_or_placeholder_key(retired));
      assert!(is_demo_or_placeholder_key(&retired.to_uppercase()));
    }
    assert!(is_demo_or_placeholder_key(&"0".repeat(64)));
    assert!(is_demo_or_placeholder_key(""));
    assert!(!is_demo_or_placeholder_key(&"ab".repeat(32)));
  }

  #[test]
  fn debug_builds_still_accept_the_demo_anchor() {
    // Tests run with debug_assertions; the release refusal is exercised by
    // build.rs (compile-time) and `enforce_release_policy` (runtime).
    assert!(demo_keys_permitted());
    assert_eq!(
      enforce_release_policy(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim().to_string()).as_deref(),
      Some(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim())
    );
  }

  fn sign_rotation(
    outgoing_secret: &ed25519_dalek::SigningKey,
    new_pubkey_hex: &str,
    issued_at_unix: i64,
    expires_at_unix: i64,
  ) -> SignedKeyRotation {
    use ed25519_dalek::Signer;
    let mut payload = SignedKeyRotation {
      version: KEY_ROTATION_SCHEMA_VERSION,
      new_public_key_hex: new_pubkey_hex.to_string(),
      issued_at_unix,
      expires_at_unix,
      signature_hex: String::new(),
    };
    let sig = outgoing_secret.sign(&payload.canonical_signing_bytes());
    payload.signature_hex = hex::encode(sig.to_bytes());
    payload
  }

  #[test]
  fn phase3_valid_signed_rotation_supersedes_compiled_default_and_respects_env() {
    let _guard = lock_env();
    clear_rotated_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());

    let now = current_unix_secs();
    let payload = sign_rotation(&outgoing, &next_hex, now - 60, now + 3600);
    let installed = install_signed_key_rotation_at(&payload, &outgoing_hex, now).unwrap();
    assert_eq!(installed, next_hex);

    // Rotated key wins over compiled default when env is unset
    assert_eq!(resolve_trusted_key().as_deref(), Some(next_hex.as_str()));

    // Env override (in debug/test) still takes highest precedence
    let env_key = "cd".repeat(32);
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, &env_key) };
    assert_eq!(resolve_trusted_key().as_deref(), Some(env_key.as_str()));
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };

    clear_rotated_key();
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(default_trusted_key_hex())
    );
  }

  #[test]
  fn phase3_rotation_rejects_forged_signature_and_rogue_self_signed_key() {
    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let rogue = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
    let rogue_hex = hex::encode(rogue.verifying_key().to_bytes());

    // Self-signed by attacker's rogue key instead of outgoing anchor -> MUST FAIL
    let self_signed = sign_rotation(&rogue, &rogue_hex, 1_700_000_000, 1_700_003_600);
    assert_eq!(
      verify_key_rotation_with_anchor(&self_signed, &outgoing_hex, 1_700_000_100, true),
      Err(KeyRotationError::SignatureVerificationFailed)
    );

    // Tampered expiry after signing -> MUST FAIL
    let mut tampered = sign_rotation(&outgoing, &rogue_hex, 1_700_000_000, 1_700_003_600);
    tampered.expires_at_unix += 86400;
    assert_eq!(
      verify_key_rotation_with_anchor(&tampered, &outgoing_hex, 1_700_000_100, true),
      Err(KeyRotationError::SignatureVerificationFailed)
    );
  }

  #[test]
  fn phase3_rotation_rejects_expired_future_and_demo_keys_in_prod_mode() {
    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x66u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());

    let expired = sign_rotation(&outgoing, &next_hex, 1_700_000_000, 1_700_001_000);
    assert_eq!(
      verify_key_rotation_with_anchor(&expired, &outgoing_hex, 1_700_001_001, true),
      Err(KeyRotationError::Expired)
    );

    let future = sign_rotation(&outgoing, &next_hex, 1_700_010_000, 1_700_020_000);
    assert_eq!(
      verify_key_rotation_with_anchor(&future, &outgoing_hex, 1_700_000_000, true),
      Err(KeyRotationError::NotYetValid)
    );

    let demo_rotation = sign_rotation(
      &outgoing,
      DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim(),
      1_700_000_000,
      1_700_003_600,
    );
    assert_eq!(
      verify_key_rotation_with_anchor(&demo_rotation, &outgoing_hex, 1_700_000_100, true),
      Err(KeyRotationError::DemoOrPlaceholderKeyRejected)
    );
  }

  #[test]
  fn phase3_rotation_file_roundtrip_verifies_and_installs() {
    let _guard = lock_env();
    clear_rotated_key();
    let dir = tempfile::tempdir().unwrap();
    let rot_path = dir.path().join("trust-key-rotation.json");

    // Missing file -> Ok(None)
    assert_eq!(
      load_and_install_rotation_file_at(&rot_path, default_trusted_key_hex(), 1_700_000_100)
        .unwrap(),
      None
    );

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x72u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());
    let now = current_unix_secs();
    let payload = sign_rotation(&outgoing, &next_hex, now - 60, now + 3600);
    std::fs::write(&rot_path, serde_json::to_string(&payload).unwrap()).unwrap();

    let installed = load_and_install_rotation_file_at(&rot_path, &outgoing_hex, now).unwrap();
    assert_eq!(installed.as_deref(), Some(next_hex.as_str()));
    clear_rotated_key();
  }

  #[test]
  fn phase3_rotation_rejects_older_issued_at_unix_rollback() {
    let _guard = lock_env();
    clear_rotated_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x81u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let key_v1 = ed25519_dalek::SigningKey::from_bytes(&[0x82u8; 32]);
    let key_v1_hex = hex::encode(key_v1.verifying_key().to_bytes());
    let key_v2 = ed25519_dalek::SigningKey::from_bytes(&[0x83u8; 32]);
    let key_v2_hex = hex::encode(key_v2.verifying_key().to_bytes());

    let now = current_unix_secs();
    let newer = sign_rotation(&outgoing, &key_v2_hex, now - 60, now + 7200);
    let older = sign_rotation(&outgoing, &key_v1_hex, now - 3600, now + 7200);

    // Install newer rotation first
    assert_eq!(
      install_signed_key_rotation_at(&newer, &outgoing_hex, now).unwrap(),
      key_v2_hex
    );

    // Older unexpired rotation MUST be rejected (monotonic issued_at_unix)
    assert_eq!(
      install_signed_key_rotation_at(&older, &outgoing_hex, now),
      Err(KeyRotationError::RollbackRejected)
    );
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(key_v2_hex.as_str()),
      "active rotated key must remain key_v2 after rejected rollback"
    );

    // Same-timestamp re-install (idempotent reload) succeeds
    assert_eq!(
      install_signed_key_rotation_at(&newer, &outgoing_hex, now).unwrap(),
      key_v2_hex
    );

    clear_rotated_key();
  }

  #[cfg(unix)]
  #[test]
  fn phase3_rotation_file_rejects_symlink_and_oversized_payload() {
    use std::os::unix::fs::symlink;

    let _guard = lock_env();
    clear_rotated_key();
    let dir = tempfile::tempdir().unwrap();

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x91u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x92u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());
    let now = current_unix_secs();

    let real_file = dir.path().join("real.json");
    let payload = sign_rotation(&outgoing, &next_hex, now - 60, now + 3600);
    std::fs::write(&real_file, serde_json::to_string(&payload).unwrap()).unwrap();

    let link_file = dir.path().join("link.json");
    symlink(&real_file, &link_file).unwrap();
    assert_eq!(
      load_and_install_rotation_file_at(&link_file, &outgoing_hex, now),
      Err(KeyRotationError::InvalidPayload)
    );

    let big_file = dir.path().join("oversized.json");
    let oversized_len = usize::try_from(MAX_ROTATION_FILE_BYTES).unwrap() + 64;
    std::fs::write(&big_file, vec![b' '; oversized_len]).unwrap();
    assert_eq!(
      load_and_install_rotation_file_at(&big_file, &outgoing_hex, now),
      Err(KeyRotationError::InvalidPayload)
    );
    clear_rotated_key();
  }
}
