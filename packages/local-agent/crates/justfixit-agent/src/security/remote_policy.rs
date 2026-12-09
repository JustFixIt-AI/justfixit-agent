//! Signed remote `security_policy.toml` loader and atomic disk cache
//! (`docs/architecture/THIN_SHELL_ARCHITECTURE.md` Phase 3 / `FEAT-022`).
//!
//! Responsibilities & security invariants:
//! - **Hardened HTTPS transport:** Uses `crate::security::tls::hardened_http_client_builder()`
//!   (`rustls` 256-bit AEAD + `SECP384R1` preferred, zero 128-bit AES), enforcing
//!   HTTPS-only in production, `redirect::Policy::none()`, strict request timeouts,
//!   and bounded streaming body reads (`<= 256 KiB`).
//! - **Verify BEFORE parse:** Verifies domain-separated v1 Ed25519
//!   (`justfixit-security-policy-v1\n`) and optional/required v2 Hybrid PQC
//!   (`justfixit-security-policy-v2\n`, `ML-DSA-87 + ECDSA P-384 / SHA-384`)
//!   signatures over the canonical metadata-bound payload
//!   `"{policy_version}\n{issued_at_unix}\n{expires_at_unix}\n" || raw_toml_bytes`
//!   BEFORE calling `toml::from_str`. If `X-Policy-Signature-V2` is present and
//!   invalid, verification ALWAYS fails closed (even when `require_hybrid_v2` is
//!   `false`).
//! - **Freshness & anti-rollback floor:** Rejects expired (`now > expires_at_unix`),
//!   future-dated (`issued_at_unix > now + 300`), overly long TTL (`> 30 days`),
//!   or rolled-back (`policy_version < floor.policy_version || issued_at_unix <
//!   floor.issued_at_unix`) policies fail-closed.
//! - **Strictly monotonic compiled-in safety floor:** Merges verified remote
//!   policies via [`SecurityPolicy::merge_with_builtin_floor`] so remote updates
//!   can add blocks or adjust allowed entries, but can NEVER weaken compiled-in
//!   shell interpreters, blocked commands, denied paths, or sensitive read patterns.
//! - **Atomic `0600` signed disk cache (`O_NOFOLLOW`):** Persists the verified
//!   TOML, metadata, and signatures atomically under `~/.justfixit/cache/`
//!   (`0700` dir, `0600` file on Unix), rejecting symlinks/reparse points and
//!   re-verifying signatures + freshness + anti-rollback on every disk load.
//! - **Fail-closed fallback:** On any network, HTTP, signature, expiry, rollback,
//!   symlink, or TOML parse error, logs a warning and falls back cleanly to the
//!   compiled-in `include_str!` baseline [`SecurityPolicy::builtin_default`].

use crate::security::command_whitelist::{SecurityPolicy, parse_security_policy_toml};
use crate::security::tls::hardened_http_client_builder;
use ed25519_dalek::{Signature, VerifyingKey};
use justfixit_jfx::{
  HybridDomain, HybridPublicKeyV2, MAX_SECURITY_POLICY_BYTES, SECURITY_POLICY_SIG_DOMAIN_V1,
  build_security_policy_signed_payload, build_security_policy_v1_signing_input,
  decode_envelope_v2_header, verify_hybrid_v2,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Constants (validated policy limits — zero scattered magic literals)
// ---------------------------------------------------------------------------

/// Default production endpoint serving signed remote `security_policy.toml`.
pub const DEFAULT_REMOTE_POLICY_URL: &str =
  "https://api.justfixit.ai/config/v1/security-policy.toml";

/// HTTP header carrying the 128-hex detached Ed25519 v1 signature.
pub const POLICY_SIGNATURE_HEADER: &str = "X-Policy-Signature";

/// HTTP header carrying the base64url JSON hybrid v2 (`ML-DSA-87 + ECDSA P-384`) signature envelope.
pub const POLICY_SIGNATURE_V2_HEADER: &str = "X-Policy-Signature-V2";

/// HTTP header carrying the positive integer policy version bound into the signature.
pub const POLICY_VERSION_HEADER: &str = "X-Policy-Version";

/// HTTP header carrying the issuance Unix timestamp (seconds) bound into the signature.
pub const POLICY_ISSUED_AT_HEADER: &str = "X-Policy-Issued-At";

/// HTTP header carrying the expiration Unix timestamp (seconds) bound into the signature.
pub const POLICY_EXPIRES_AT_HEADER: &str = "X-Policy-Expires-At";

/// Domain-separation prefix for v1 Ed25519 remote security policy signatures.
pub const POLICY_SIG_DOMAIN_V1: &[u8] = SECURITY_POLICY_SIG_DOMAIN_V1;

/// Maximum permitted raw UTF-8 `security_policy.toml` size (`256 KiB`).
pub const MAX_REMOTE_POLICY_BYTES: usize = MAX_SECURITY_POLICY_BYTES;

/// Maximum permitted forward clock skew on `issued_at_unix` (5 minutes).
pub const MAX_POLICY_FUTURE_SKEW_SECS: u64 = 300;

/// Maximum permitted validity window (`expires_at_unix - issued_at_unix <= 30 days`).
pub const MAX_POLICY_TTL_SECS: u64 = 30 * 86_400;

/// Default HTTP request timeout for remote policy fetches (10 seconds).
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 10;

/// Maximum permitted HTTP request timeout (60 seconds).
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 60;

/// Filename for the atomic signed policy disk cache inside `cache_dir`.
pub const POLICY_CACHE_FILENAME: &str = "security-policy-cache.json";

/// Upper bound on the serialized signed disk cache envelope (256 KiB TOML + 16 KiB v2 sig + JSON overhead).
const MAX_CACHE_FILE_BYTES: u64 = 320 * 1024;

/// Compiled-in default Ed25519 public key (`2b728248...`) for signed remote
/// manifest and security-policy verification.
///
/// The control plane signs `/config/v1/security-policy.toml` with this key,
/// strictly domain-separated via `justfixit-security-policy-v1\n`.
pub const DEFAULT_SECURITY_POLICY_V1_KEY: [u8; 32] = [
  0x2b, 0x72, 0x82, 0x48, 0x53, 0x46, 0x20, 0xf2, 0x75, 0x9a, 0x9f, 0x3f, 0x9c, 0x48, 0x2e, 0x75,
  0x6e, 0x8c, 0x68, 0xde, 0x64, 0xe9, 0xfe, 0xf6, 0xe8, 0x50, 0x9c, 0x57, 0xcb, 0x2e, 0x25, 0x04,
];

static POLICY_CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Public Types & Errors
// ---------------------------------------------------------------------------

/// Signed freshness and version metadata bound cryptographically to a remote
/// `security_policy.toml` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMetadata {
  pub policy_version: u64,
  pub issued_at_unix: u64,
  pub expires_at_unix: u64,
}

/// Monotonic anti-rollback floor tracked from previously verified policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyVersionFloor {
  pub policy_version: u64,
  pub issued_at_unix: u64,
}

/// Outcome of successfully verifying and merging a remote (or cached) security policy.
#[derive(Debug, Clone)]
pub struct VerifiedRemotePolicy {
  /// Effective security policy with the compiled-in monotonic safety floor applied.
  pub policy: SecurityPolicy,
  /// Verified policy version and validity window.
  pub metadata: PolicyMetadata,
  /// Matched hybrid v2 `key_id` when `X-Policy-Signature-V2` was verified.
  pub verified_v2_key_id: Option<String>,
  /// `true` when loaded from the verified signed disk cache rather than live HTTPS.
  pub from_cache: bool,
}

/// Validated configuration for [`RemoteSecurityPolicyLoader`].
#[derive(Debug, Clone)]
pub struct RemotePolicyConfig {
  /// HTTPS endpoint serving `GET /config/v1/security-policy.toml`.
  pub endpoint_url: String,
  /// Private cache directory (default `~/.justfixit/cache`); `None` disables disk caching.
  pub cache_dir: Option<PathBuf>,
  /// Trusted v1 Ed25519 public keys (32 raw bytes each).
  pub trusted_v1_keys: Vec<[u8; 32]>,
  /// Trusted v2 Hybrid (`ML-DSA-87 + ECDSA P-384`) public keys.
  pub trusted_v2_keys: Vec<HybridPublicKeyV2>,
  /// When `true`, responses without a valid `X-Policy-Signature-V2` fail closed.
  pub require_hybrid_v2: bool,
  /// Bounded HTTP request timeout in seconds (`1..=60`).
  pub request_timeout_secs: u64,
  /// Test-only switch allowing loopback `http://127.0.0.1` / `http://[::1]` mock servers.
  #[cfg(test)]
  pub allow_http_loopback: bool,
}

impl Default for RemotePolicyConfig {
  fn default() -> Self {
    Self {
      endpoint_url: DEFAULT_REMOTE_POLICY_URL.to_string(),
      cache_dir: dirs::home_dir().map(|h| h.join(".justfixit").join("cache")),
      trusted_v1_keys: vec![DEFAULT_SECURITY_POLICY_V1_KEY],
      trusted_v2_keys: Vec::new(),
      require_hybrid_v2: false,
      request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
      #[cfg(test)]
      allow_http_loopback: false,
    }
  }
}

impl RemotePolicyConfig {
  /// Validate configuration invariants fail-closed before constructing a loader.
  pub fn validate(&self) -> Result<(), RemotePolicyError> {
    let url = self.endpoint_url.trim();
    if url.is_empty() || url.len() > 2048 {
      return Err(RemotePolicyError::InvalidConfig(
        "endpoint_url must be 1..=2048 characters".into(),
      ));
    }

    let is_https = url.starts_with("https://");
    #[cfg(test)]
    let is_allowed_test_loopback = self.allow_http_loopback
      && (url.starts_with("http://127.0.0.1:") || url.starts_with("http://[::1]:"));
    #[cfg(not(test))]
    let is_allowed_test_loopback = false;

    if !is_https && !is_allowed_test_loopback {
      return Err(RemotePolicyError::InvalidConfig(
        "endpoint_url must use https://".into(),
      ));
    }

    // Reject embedded credentials in authority (`https://user:pass@host/...`).
    let after_scheme = url
      .strip_prefix("https://")
      .or_else(|| url.strip_prefix("http://"))
      .unwrap_or("");
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
      return Err(RemotePolicyError::InvalidConfig(
        "endpoint_url authority is empty or contains credentials".into(),
      ));
    }

    if self.request_timeout_secs == 0 || self.request_timeout_secs > MAX_REQUEST_TIMEOUT_SECS {
      return Err(RemotePolicyError::InvalidConfig(format!(
        "request_timeout_secs must be within 1..={MAX_REQUEST_TIMEOUT_SECS}"
      )));
    }

    if self.require_hybrid_v2 && self.trusted_v2_keys.is_empty() {
      return Err(RemotePolicyError::InvalidConfig(
        "require_hybrid_v2 is true but trusted_v2_keys is empty".into(),
      ));
    }

    if self.trusted_v1_keys.is_empty() && self.trusted_v2_keys.is_empty() {
      return Err(RemotePolicyError::InvalidConfig(
        "at least one trusted v1 or v2 signing key must be configured".into(),
      ));
    }

    Ok(())
  }
}

/// Errors produced during remote security policy fetch, verification, or caching.
#[derive(Debug, thiserror::Error)]
pub enum RemotePolicyError {
  #[error("invalid remote policy loader configuration: {0}")]
  InvalidConfig(String),

  #[error("HTTP request failed: {0}")]
  Http(String),

  #[error("unexpected HTTP status {0}")]
  HttpStatus(u16),

  #[error("remote security policy payload too large ({actual} > {max} bytes)")]
  PayloadTooLarge { actual: usize, max: usize },

  #[error("invalid remote security policy payload: {0}")]
  InvalidPayload(String),

  #[error("missing required response header '{0}'")]
  MissingHeader(&'static str),

  #[error("invalid response header '{name}': {reason}")]
  InvalidHeader { name: &'static str, reason: String },

  #[error("missing required policy signature header")]
  MissingSignature,

  #[error("missing required hybrid v2 policy signature header")]
  MissingRequiredV2Signature,

  #[error("v1 Ed25519 policy signature verification failed: {0}")]
  InvalidV1Signature(String),

  #[error("v2 hybrid policy signature verification failed: {0}")]
  InvalidV2Signature(String),

  #[error("remote security policy expired (now={now_unix}, expires_at={expires_at_unix})")]
  Expired { now_unix: u64, expires_at_unix: u64 },

  #[error(
    "remote security policy issued_at_unix is too far in the future (now={now_unix}, issued_at={issued_at_unix})"
  )]
  FutureDated { now_unix: u64, issued_at_unix: u64 },

  #[error("remote security policy TTL {ttl_secs}s exceeds maximum allowed {max_secs}s")]
  TtlExceeded { ttl_secs: u64, max_secs: u64 },

  #[error(
    "remote security policy rollback rejected (incoming v{incoming_version}@{incoming_issued_at} < floor v{floor_version}@{floor_issued_at})"
  )]
  RollbackRejected {
    incoming_version: u64,
    floor_version: u64,
    incoming_issued_at: u64,
    floor_issued_at: u64,
  },

  #[error("failed to parse verified security policy TOML: {0}")]
  TomlParse(String),

  #[error("refusing to traverse or read/write symlink or reparse point at {0}")]
  SymlinkRejected(String),

  #[error("signed policy cache I/O error: {0}")]
  CacheIo(String),
}

// ---------------------------------------------------------------------------
// Persisted Signed Disk Cache Schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedSignedPolicy {
  policy_version: u64,
  issued_at_unix: u64,
  expires_at_unix: u64,
  policy_toml: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  signature_v1_hex: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  signature_v2_b64url: Option<String>,
}

// ---------------------------------------------------------------------------
// Pure Cryptographic & Freshness Verification (Verify BEFORE Parse)
// ---------------------------------------------------------------------------

fn current_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| d.as_secs())
}

fn decode_hex_exact<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
  let trimmed = hex_str.trim();
  if trimmed.len() != N * 2 {
    return Err(format!(
      "expected {} hex chars, got {}",
      N * 2,
      trimmed.len()
    ));
  }
  let bytes = trimmed.as_bytes();
  let mut out = [0u8; N];
  for i in 0..N {
    let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| "invalid hex character".to_string())?;
    let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| "invalid hex character".to_string())?;
    out[i] = (hi << 4) | lo;
  }
  Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn verify_v1_ed25519_any(
  signing_input: &[u8],
  sig_hex: &str,
  trusted_v1_keys: &[[u8; 32]],
) -> Result<(), RemotePolicyError> {
  if trusted_v1_keys.is_empty() {
    return Err(RemotePolicyError::InvalidV1Signature(
      "no trusted v1 Ed25519 keys configured".into(),
    ));
  }
  let sig_bytes = decode_hex_exact::<64>(sig_hex).map_err(RemotePolicyError::InvalidV1Signature)?;
  let signature = Signature::from_bytes(&sig_bytes);

  for key_bytes in trusted_v1_keys {
    let Ok(verifying_key) = VerifyingKey::from_bytes(key_bytes) else {
      continue;
    };
    if verifying_key
      .verify_strict(signing_input, &signature)
      .is_ok()
    {
      return Ok(());
    }
  }
  Err(RemotePolicyError::InvalidV1Signature(
    "signature did not match any trusted v1 Ed25519 key".into(),
  ))
}

fn validate_metadata_freshness(
  metadata: PolicyMetadata,
  now_unix: u64,
  floor: Option<PolicyVersionFloor>,
  allow_expired_for_floor_only: bool,
) -> Result<(), RemotePolicyError> {
  if metadata.policy_version < 1 {
    return Err(RemotePolicyError::InvalidPayload(
      "policy_version must be >= 1".into(),
    ));
  }
  if metadata.issued_at_unix == 0 {
    return Err(RemotePolicyError::InvalidPayload(
      "issued_at_unix must be > 0".into(),
    ));
  }
  if metadata.expires_at_unix <= metadata.issued_at_unix {
    return Err(RemotePolicyError::InvalidPayload(
      "expires_at_unix must be strictly greater than issued_at_unix".into(),
    ));
  }
  let ttl_secs = metadata.expires_at_unix - metadata.issued_at_unix;
  if ttl_secs > MAX_POLICY_TTL_SECS {
    return Err(RemotePolicyError::TtlExceeded {
      ttl_secs,
      max_secs: MAX_POLICY_TTL_SECS,
    });
  }
  if metadata.issued_at_unix > now_unix.saturating_add(MAX_POLICY_FUTURE_SKEW_SECS) {
    return Err(RemotePolicyError::FutureDated {
      now_unix,
      issued_at_unix: metadata.issued_at_unix,
    });
  }
  if !allow_expired_for_floor_only && now_unix > metadata.expires_at_unix {
    return Err(RemotePolicyError::Expired {
      now_unix,
      expires_at_unix: metadata.expires_at_unix,
    });
  }
  if let Some(f) = floor {
    if metadata.policy_version < f.policy_version || metadata.issued_at_unix < f.issued_at_unix {
      return Err(RemotePolicyError::RollbackRejected {
        incoming_version: metadata.policy_version,
        floor_version: f.policy_version,
        incoming_issued_at: metadata.issued_at_unix,
        floor_issued_at: f.issued_at_unix,
      });
    }
  }
  Ok(())
}

/// Cryptographically verify raw `security_policy.toml` bytes and metadata headers
/// BEFORE calling `toml::from_str`, then parse and merge with the strictly
/// monotonic compiled-in safety floor (`FEAT-022`).
///
/// Security invariants (fail-closed):
/// - Rejects empty, oversized (`> 256 KiB`), non-UTF-8, or NUL-containing payloads.
/// - Enforces TTL `<= 30 days`, future clock skew `<= 300s`, non-expiry
///   (`now_unix <= expires_at_unix`), and monotonic anti-rollback against `floor`.
/// - **Always** verifies `signature_v2_header` if present and non-empty (failing
///   closed even when `require_hybrid_v2` is `false`).
/// - Requires `signature_v2_header` when `require_hybrid_v2` is `true`.
/// - When both v1 and v2 headers are present alongside trusted v1 keys, verifies
///   BOTH so neither header can be silently tampered during dual-signature transition.
/// - Never invokes `toml::from_str` until cryptographic verification passes.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_policy_bytes_at(
  raw_toml_bytes: &[u8],
  metadata: PolicyMetadata,
  signature_v1_header: Option<&str>,
  signature_v2_header: Option<&str>,
  trusted_v1_keys: &[[u8; 32]],
  trusted_v2_keys: &[HybridPublicKeyV2],
  require_hybrid_v2: bool,
  now_unix: u64,
  floor: Option<PolicyVersionFloor>,
) -> Result<VerifiedRemotePolicy, RemotePolicyError> {
  if raw_toml_bytes.is_empty() {
    return Err(RemotePolicyError::InvalidPayload(
      "security policy TOML is empty".into(),
    ));
  }
  if raw_toml_bytes.len() > MAX_REMOTE_POLICY_BYTES {
    return Err(RemotePolicyError::PayloadTooLarge {
      actual: raw_toml_bytes.len(),
      max: MAX_REMOTE_POLICY_BYTES,
    });
  }
  if raw_toml_bytes.contains(&0) {
    return Err(RemotePolicyError::InvalidPayload(
      "security policy TOML contains forbidden NUL byte".into(),
    ));
  }
  let toml_str = std::str::from_utf8(raw_toml_bytes).map_err(|_| {
    RemotePolicyError::InvalidPayload("security policy TOML is not valid UTF-8".into())
  })?;

  // 1. Validate freshness, TTL ceiling, and anti-rollback floor BEFORE parsing.
  validate_metadata_freshness(metadata, now_unix, floor, false)?;

  // 2. Cryptographically verify signature(s) BEFORE calling `toml::from_str`.
  let verified_v2_key_id = verify_signatures_only(
    raw_toml_bytes,
    metadata,
    signature_v1_header,
    signature_v2_header,
    trusted_v1_keys,
    trusted_v2_keys,
    require_hybrid_v2,
  )?;

  // 3. Parse verified TOML and apply the strictly monotonic compiled-in safety floor.
  let parsed_remote = parse_security_policy_toml(toml_str)
    .map_err(|e| RemotePolicyError::TomlParse(e.to_string()))?;
  let merged = SecurityPolicy::merge_with_builtin_floor(parsed_remote);

  Ok(VerifiedRemotePolicy {
    policy: merged,
    metadata,
    verified_v2_key_id,
    from_cache: false,
  })
}

fn verify_signatures_only(
  raw_toml_bytes: &[u8],
  metadata: PolicyMetadata,
  signature_v1_header: Option<&str>,
  signature_v2_header: Option<&str>,
  trusted_v1_keys: &[[u8; 32]],
  trusted_v2_keys: &[HybridPublicKeyV2],
  require_hybrid_v2: bool,
) -> Result<Option<String>, RemotePolicyError> {
  let signed_payload = build_security_policy_signed_payload(
    metadata.policy_version,
    metadata.issued_at_unix,
    metadata.expires_at_unix,
    raw_toml_bytes,
  )
  .map_err(|e| RemotePolicyError::InvalidPayload(e.to_string()))?;

  let v2_trimmed = signature_v2_header.map(str::trim).filter(|s| !s.is_empty());
  let v1_trimmed = signature_v1_header.map(str::trim).filter(|s| !s.is_empty());

  if let Some(v2_hdr) = v2_trimmed {
    // Present v2 header ALWAYS verifies fail-closed (even when require_hybrid_v2 == false).
    let envelope = decode_envelope_v2_header(v2_hdr)
      .map_err(|e| RemotePolicyError::InvalidV2Signature(e.to_string()))?;
    let key_id = verify_hybrid_v2(
      HybridDomain::SecurityPolicy,
      &signed_payload,
      &envelope,
      trusted_v2_keys,
    )
    .map_err(|e| RemotePolicyError::InvalidV2Signature(e.to_string()))?;

    // If a parallel v1 header is also present alongside trusted v1 keys, verify
    // it too so neither header can be tampered during dual-signature transition.
    if let Some(v1_hex) = v1_trimmed {
      if !trusted_v1_keys.is_empty() {
        let v1_input = build_security_policy_v1_signing_input(
          metadata.policy_version,
          metadata.issued_at_unix,
          metadata.expires_at_unix,
          raw_toml_bytes,
        )
        .map_err(|e| RemotePolicyError::InvalidPayload(e.to_string()))?;
        verify_v1_ed25519_any(&v1_input, v1_hex, trusted_v1_keys)?;
      }
    }

    return Ok(Some(key_id));
  }

  if require_hybrid_v2 {
    return Err(RemotePolicyError::MissingRequiredV2Signature);
  }

  let v1_hex = v1_trimmed.ok_or(RemotePolicyError::MissingSignature)?;
  let v1_input = build_security_policy_v1_signing_input(
    metadata.policy_version,
    metadata.issued_at_unix,
    metadata.expires_at_unix,
    raw_toml_bytes,
  )
  .map_err(|e| RemotePolicyError::InvalidPayload(e.to_string()))?;
  verify_v1_ed25519_any(&v1_input, v1_hex, trusted_v1_keys)?;
  Ok(None)
}

// ---------------------------------------------------------------------------
// Atomic 0600 / 0700 O_NOFOLLOW Disk Cache Helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn enforce_private_dir_mode_nofollow(dir: &Path) -> Result<(), RemotePolicyError> {
  use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

  // Open the directory fd directly with O_NOFOLLOW | O_DIRECTORY and apply
  // fchmod via `File::set_permissions` so a path-based chmod cannot be raced
  // by a symlink swap (TOCTOU hardening).
  let mut opts = std::fs::OpenOptions::new();
  opts
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
  let dir_fd = match opts.open(dir) {
    Ok(f) => f,
    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
      return Err(RemotePolicyError::SymlinkRejected(
        dir.display().to_string(),
      ));
    }
    Err(e) => return Err(RemotePolicyError::CacheIo(e.to_string())),
  };
  dir_fd
    .set_permissions(std::fs::Permissions::from_mode(0o700))
    .map_err(|e| RemotePolicyError::CacheIo(e.to_string()))
}

fn ensure_private_cache_dir(dir: &Path) -> Result<(), RemotePolicyError> {
  if let Ok(meta) = std::fs::symlink_metadata(dir) {
    if meta.file_type().is_symlink() {
      return Err(RemotePolicyError::SymlinkRejected(
        dir.display().to_string(),
      ));
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(RemotePolicyError::SymlinkRejected(
          dir.display().to_string(),
        ));
      }
    }
    if !meta.file_type().is_dir() {
      return Err(RemotePolicyError::CacheIo(format!(
        "cache directory path '{}' is not a directory",
        dir.display()
      )));
    }
    #[cfg(unix)]
    enforce_private_dir_mode_nofollow(dir)?;
    return Ok(());
  }

  let mut builder = std::fs::DirBuilder::new();
  builder.recursive(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::DirBuilderExt;
    builder.mode(0o700);
  }
  builder
    .create(dir)
    .map_err(|e| RemotePolicyError::CacheIo(e.to_string()))?;
  #[cfg(unix)]
  enforce_private_dir_mode_nofollow(dir)?;
  Ok(())
}

fn reject_if_symlink_or_reparse(path: &Path) -> Result<(), RemotePolicyError> {
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if meta.file_type().is_symlink() {
        return Err(RemotePolicyError::SymlinkRejected(
          path.display().to_string(),
        ));
      }
      #[cfg(windows)]
      {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
          return Err(RemotePolicyError::SymlinkRejected(
            path.display().to_string(),
          ));
        }
      }
      Ok(())
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(RemotePolicyError::CacheIo(e.to_string())),
  }
}

/// Read a signed policy cache file safely without following symlinks (`O_NOFOLLOW`
/// + open-fd regular-file check on Unix; reparse-point check on Windows).
fn read_cache_file_nofollow(
  cache_dir: &Path,
  path: &Path,
) -> Result<Option<Vec<u8>>, RemotePolicyError> {
  match std::fs::symlink_metadata(cache_dir) {
    Ok(meta) => {
      if meta.file_type().is_symlink() {
        return Err(RemotePolicyError::SymlinkRejected(
          cache_dir.display().to_string(),
        ));
      }
      #[cfg(windows)]
      {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
          return Err(RemotePolicyError::SymlinkRejected(
            cache_dir.display().to_string(),
          ));
        }
      }
      if !meta.file_type().is_dir() {
        return Err(RemotePolicyError::CacheIo(format!(
          "cache dir '{}' is not a directory",
          cache_dir.display()
        )));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(RemotePolicyError::CacheIo(e.to_string())),
  }

  reject_if_symlink_or_reparse(path)?;

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NOFOLLOW prevents symlink traversal atomically in open(2);
    // O_NONBLOCK prevents blocking indefinitely if an attacker plants a FIFO.
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) opens any symlink/reparse
    // point itself rather than traversing to its target so the open-handle
    // FILE_ATTRIBUTE_REPARSE_POINT check below cannot be raced by a swap.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }

  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    #[cfg(unix)]
    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
      return Err(RemotePolicyError::SymlinkRejected(
        path.display().to_string(),
      ));
    }
    Err(e) => return Err(RemotePolicyError::CacheIo(e.to_string())),
  };

  // Re-verify the opened file descriptor itself (closes TOCTOU gap).
  let meta = file
    .metadata()
    .map_err(|e| RemotePolicyError::CacheIo(e.to_string()))?;
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      return Err(RemotePolicyError::SymlinkRejected(
        path.display().to_string(),
      ));
    }
  }
  if !meta.file_type().is_file() {
    return Err(RemotePolicyError::CacheIo(
      "refusing to read non-regular cache file".into(),
    ));
  }
  if meta.len() > MAX_CACHE_FILE_BYTES {
    return Err(RemotePolicyError::PayloadTooLarge {
      actual: meta.len() as usize,
      max: MAX_CACHE_FILE_BYTES as usize,
    });
  }

  let mut buf = Vec::with_capacity(meta.len().min(MAX_CACHE_FILE_BYTES) as usize);
  let mut limited = file.take(MAX_CACHE_FILE_BYTES.saturating_add(1));
  limited
    .read_to_end(&mut buf)
    .map_err(|e| RemotePolicyError::CacheIo(e.to_string()))?;
  if (buf.len() as u64) > MAX_CACHE_FILE_BYTES {
    return Err(RemotePolicyError::PayloadTooLarge {
      actual: buf.len(),
      max: MAX_CACHE_FILE_BYTES as usize,
    });
  }

  Ok(Some(buf))
}

/// Atomically write `data` to `path` (`create_new` `0600` tmp -> `sync_all` -> `rename`),
/// rejecting symlinks on both the cache directory and the target file.
fn write_cache_file_atomic(
  cache_dir: &Path,
  path: &Path,
  data: &[u8],
) -> Result<(), RemotePolicyError> {
  ensure_private_cache_dir(cache_dir)?;
  reject_if_symlink_or_reparse(path)?;

  let seq = POLICY_CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp_name = format!(".{POLICY_CACHE_FILENAME}.{}.{seq}.tmp", std::process::id());
  let tmp_path = cache_dir.join(tmp_name);

  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let mut file = opts
    .open(&tmp_path)
    .map_err(|e| RemotePolicyError::CacheIo(e.to_string()))?;

  if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
    drop(file);
    let _ = std::fs::remove_file(&tmp_path);
    return Err(RemotePolicyError::CacheIo(e.to_string()));
  }
  drop(file);

  // Re-check destination immediately prior to atomic rename.
  if let Err(e) = reject_if_symlink_or_reparse(path) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(e);
  }

  if let Err(e) = std::fs::rename(&tmp_path, path) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(RemotePolicyError::CacheIo(e.to_string()));
  }
  Ok(())
}

// ---------------------------------------------------------------------------
// RemoteSecurityPolicyLoader
// ---------------------------------------------------------------------------

/// Verified loader for signed remote `security_policy.toml` updates (`FEAT-022`).
#[derive(Debug, Clone)]
pub struct RemoteSecurityPolicyLoader {
  config: RemotePolicyConfig,
}

impl RemoteSecurityPolicyLoader {
  /// Create a validated [`RemoteSecurityPolicyLoader`], failing closed on unsafe
  /// configuration (e.g. non-HTTPS URL, out-of-range timeout, or missing trust keys).
  pub fn new(config: RemotePolicyConfig) -> Result<Self, RemotePolicyError> {
    config.validate()?;
    Ok(Self { config })
  }

  /// Return the active validated configuration.
  pub const fn config(&self) -> &RemotePolicyConfig {
    &self.config
  }

  fn cache_file_path(&self) -> Option<(&Path, PathBuf)> {
    self
      .config
      .cache_dir
      .as_deref()
      .map(|dir| (dir, dir.join(POLICY_CACHE_FILENAME)))
  }

  /// Load only the anti-rollback floor `(policy_version, issued_at_unix)` from
  /// the signed disk cache after verifying its cryptographic signature and
  /// non-future timestamp (allowing an expired cache to still prevent downgrade).
  pub fn load_cached_floor_at(
    &self,
    now_unix: u64,
  ) -> Result<Option<PolicyVersionFloor>, RemotePolicyError> {
    let Some((cache_dir, cache_path)) = self.cache_file_path() else {
      return Ok(None);
    };
    let Some(bytes) = read_cache_file_nofollow(cache_dir, &cache_path)? else {
      return Ok(None);
    };
    let cached: CachedSignedPolicy = serde_json::from_slice(&bytes)
      .map_err(|e| RemotePolicyError::CacheIo(format!("malformed cached policy JSON: {e}")))?;
    let metadata = PolicyMetadata {
      policy_version: cached.policy_version,
      issued_at_unix: cached.issued_at_unix,
      expires_at_unix: cached.expires_at_unix,
    };
    validate_metadata_freshness(metadata, now_unix, None, true)?;
    verify_signatures_only(
      cached.policy_toml.as_bytes(),
      metadata,
      cached.signature_v1_hex.as_deref(),
      cached.signature_v2_b64url.as_deref(),
      &self.config.trusted_v1_keys,
      &self.config.trusted_v2_keys,
      self.config.require_hybrid_v2,
    )?;
    Ok(Some(PolicyVersionFloor {
      policy_version: metadata.policy_version,
      issued_at_unix: metadata.issued_at_unix,
    }))
  }

  /// Load and re-verify the signed policy disk cache at `now_unix`, enforcing
  /// signatures, freshness, anti-rollback `floor`, symlink rejection, and the
  /// strictly monotonic compiled-in safety floor.
  pub fn load_from_cache_at(
    &self,
    now_unix: u64,
    floor: Option<PolicyVersionFloor>,
  ) -> Result<Option<VerifiedRemotePolicy>, RemotePolicyError> {
    let Some((cache_dir, cache_path)) = self.cache_file_path() else {
      return Ok(None);
    };
    let Some(bytes) = read_cache_file_nofollow(cache_dir, &cache_path)? else {
      return Ok(None);
    };
    let cached: CachedSignedPolicy = serde_json::from_slice(&bytes)
      .map_err(|e| RemotePolicyError::CacheIo(format!("malformed cached policy JSON: {e}")))?;
    let metadata = PolicyMetadata {
      policy_version: cached.policy_version,
      issued_at_unix: cached.issued_at_unix,
      expires_at_unix: cached.expires_at_unix,
    };
    let mut verified = verify_signed_policy_bytes_at(
      cached.policy_toml.as_bytes(),
      metadata,
      cached.signature_v1_hex.as_deref(),
      cached.signature_v2_b64url.as_deref(),
      &self.config.trusted_v1_keys,
      &self.config.trusted_v2_keys,
      self.config.require_hybrid_v2,
      now_unix,
      floor,
    )?;
    verified.from_cache = true;
    Ok(Some(verified))
  }

  /// Fetch, verify, merge with the compiled-in monotonic floor, and atomically
  /// persist the signed remote security policy using current wall-clock time.
  pub async fn fetch_and_verify(&self) -> Result<VerifiedRemotePolicy, RemotePolicyError> {
    self.fetch_and_verify_at(current_unix_secs()).await
  }

  /// Deterministic clock-injectable fetch and verification path.
  pub async fn fetch_and_verify_at(
    &self,
    now_unix: u64,
  ) -> Result<VerifiedRemotePolicy, RemotePolicyError> {
    // Establish anti-rollback floor from any existing verified disk cache (even
    // if expired) before accepting a network response.
    let floor = match self.load_cached_floor_at(now_unix) {
      Ok(f) => f,
      Err(RemotePolicyError::SymlinkRejected(path)) => {
        return Err(RemotePolicyError::SymlinkRejected(path));
      }
      Err(err) => {
        warn!(
          error = %err,
          "ignoring invalid/unverified security policy cache floor"
        );
        None
      }
    };

    let mut builder = hardened_http_client_builder()
      .map_err(|e| RemotePolicyError::Http(e.to_string()))?
      .redirect(reqwest::redirect::Policy::none())
      .timeout(Duration::from_secs(self.config.request_timeout_secs));

    #[cfg(test)]
    let enforce_https_only = !self.config.allow_http_loopback;
    #[cfg(not(test))]
    let enforce_https_only = true;

    if enforce_https_only {
      builder = builder.https_only(true);
    }

    let client = builder
      .build()
      .map_err(|e| RemotePolicyError::Http(e.to_string()))?;

    let mut resp = client
      .get(&self.config.endpoint_url)
      .header(
        "User-Agent",
        format!("JustFixIt-Agent/{}", env!("CARGO_PKG_VERSION")),
      )
      .send()
      .await
      .map_err(|e| RemotePolicyError::Http(e.without_url().to_string()))?;

    if resp.status() != reqwest::StatusCode::OK {
      return Err(RemotePolicyError::HttpStatus(resp.status().as_u16()));
    }

    let policy_version = parse_required_u64_header(resp.headers(), POLICY_VERSION_HEADER)?;
    let issued_at_unix = parse_required_u64_header(resp.headers(), POLICY_ISSUED_AT_HEADER)?;
    let expires_at_unix = parse_required_u64_header(resp.headers(), POLICY_EXPIRES_AT_HEADER)?;
    let metadata = PolicyMetadata {
      policy_version,
      issued_at_unix,
      expires_at_unix,
    };

    let sig_v1 = extract_optional_header(resp.headers(), POLICY_SIGNATURE_HEADER)?;
    let sig_v2 = extract_optional_header(resp.headers(), POLICY_SIGNATURE_V2_HEADER)?;

    // Reject oversized responses before reading the body stream.
    if let Some(len) = resp.content_length() {
      if len > MAX_REMOTE_POLICY_BYTES as u64 {
        return Err(RemotePolicyError::PayloadTooLarge {
          actual: len as usize,
          max: MAX_REMOTE_POLICY_BYTES,
        });
      }
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
      .chunk()
      .await
      .map_err(|e| RemotePolicyError::Http(e.without_url().to_string()))?
    {
      if body.len().saturating_add(chunk.len()) > MAX_REMOTE_POLICY_BYTES {
        return Err(RemotePolicyError::PayloadTooLarge {
          actual: body.len().saturating_add(chunk.len()),
          max: MAX_REMOTE_POLICY_BYTES,
        });
      }
      body.extend_from_slice(&chunk);
    }

    let verified = verify_signed_policy_bytes_at(
      &body,
      metadata,
      sig_v1.as_deref(),
      sig_v2.as_deref(),
      &self.config.trusted_v1_keys,
      &self.config.trusted_v2_keys,
      self.config.require_hybrid_v2,
      now_unix,
      floor,
    )?;

    // Persist verified signed policy atomically (0600, O_NOFOLLOW) if caching is enabled.
    if let Some((cache_dir, cache_path)) = self.cache_file_path() {
      let toml_text = std::str::from_utf8(&body)
        .map_err(|_| RemotePolicyError::InvalidPayload("non-UTF-8 policy body".into()))?;
      let envelope = CachedSignedPolicy {
        policy_version: metadata.policy_version,
        issued_at_unix: metadata.issued_at_unix,
        expires_at_unix: metadata.expires_at_unix,
        policy_toml: toml_text.to_string(),
        signature_v1_hex: sig_v1,
        signature_v2_b64url: sig_v2,
      };
      let json =
        serde_json::to_vec(&envelope).map_err(|e| RemotePolicyError::CacheIo(e.to_string()))?;
      write_cache_file_atomic(cache_dir, &cache_path, &json)?;
    }

    info!(
      policy_version = verified.metadata.policy_version,
      v2_key_id = ?verified.verified_v2_key_id,
      "loaded and verified remote security_policy.toml"
    );
    Ok(verified)
  }

  /// Fetch and verify a remote policy, falling back to verified non-expired disk
  /// cache and finally to the compiled-in `include_str!` baseline policy on any
  /// error (never weakening security, never panicking).
  pub async fn load_or_builtin(&self) -> SecurityPolicy {
    match self.fetch_and_verify().await {
      Ok(verified) => verified.policy,
      Err(err) => {
        warn!(
          error = %err,
          "remote security policy fetch/verification failed; attempting verified disk cache"
        );
        self.load_cached_or_builtin()
      }
    }
  }

  /// Synchronously load the verified, non-expired signed disk cache, falling back
  /// with a warning to the compiled-in `include_str!` baseline policy on any error.
  pub fn load_cached_or_builtin(&self) -> SecurityPolicy {
    match self.load_from_cache_at(current_unix_secs(), None) {
      Ok(Some(verified)) => {
        info!(
          policy_version = verified.metadata.policy_version,
          "loaded verified security_policy.toml from signed disk cache"
        );
        verified.policy
      }
      Ok(None) => {
        info!("no cached remote security policy; using compiled-in baseline policy");
        SecurityPolicy::builtin_default()
      }
      Err(err) => {
        warn!(
          error = %err,
          "verified security policy disk cache unusable; falling back to compiled-in baseline policy"
        );
        SecurityPolicy::builtin_default()
      }
    }
  }
}

fn parse_required_u64_header(
  headers: &reqwest::header::HeaderMap,
  name: &'static str,
) -> Result<u64, RemotePolicyError> {
  let mut values = headers.get_all(name).iter();
  let first = values
    .next()
    .ok_or(RemotePolicyError::MissingHeader(name))?;
  if values.next().is_some() {
    return Err(RemotePolicyError::InvalidHeader {
      name,
      reason: "duplicate header values are forbidden".into(),
    });
  }
  let raw = first
    .to_str()
    .map_err(|_| RemotePolicyError::InvalidHeader {
      name,
      reason: "header value is not valid ASCII".into(),
    })?
    .trim();
  if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
    return Err(RemotePolicyError::InvalidHeader {
      name,
      reason: "header value must be a base-10 unsigned integer".into(),
    });
  }
  raw
    .parse::<u64>()
    .map_err(|_| RemotePolicyError::InvalidHeader {
      name,
      reason: "integer overflow".into(),
    })
}

fn extract_optional_header(
  headers: &reqwest::header::HeaderMap,
  name: &'static str,
) -> Result<Option<String>, RemotePolicyError> {
  let mut values = headers.get_all(name).iter();
  let Some(val) = values.next() else {
    return Ok(None);
  };
  if values.next().is_some() {
    return Err(RemotePolicyError::InvalidHeader {
      name,
      reason: "duplicate header values are forbidden".into(),
    });
  }
  let text = val
    .to_str()
    .map_err(|_| RemotePolicyError::InvalidHeader {
      name,
      reason: "header value is not valid ASCII".into(),
    })?
    .trim();
  if text.is_empty() {
    Ok(None)
  } else {
    Ok(Some(text.to_string()))
  }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::security::command_whitelist::CommandWhitelist;
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_jfx::{HybridKeyPairV2, encode_envelope_v2_header, sign_hybrid_v2};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  const GOLDEN_JSON: &str =
    include_str!("../../../../../../fixtures/crypto/security-policy-golden-vector.json");

  #[derive(Deserialize)]
  struct SecurityPolicyGoldenFixture {
    policy_version: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    domain_v1: String,
    domain_v2: String,
    policy_toml: String,
    v1_ed25519_pubkey_hex: String,
    v1_signature_hex: String,
    v2_public_key: HybridPublicKeyV2,
    v2_header_b64url: String,
    cross_domain_remote_config_v2_header_b64url: String,
  }

  fn load_golden() -> SecurityPolicyGoldenFixture {
    serde_json::from_str(GOLDEN_JSON).expect("golden vector JSON must deserialize")
  }

  fn test_v1_keypair() -> (SigningKey, [u8; 32]) {
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    (sk, pk)
  }

  fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sign_policy_v1(sk: &SigningKey, metadata: PolicyMetadata, toml: &str) -> String {
    let input = build_security_policy_v1_signing_input(
      metadata.policy_version,
      metadata.issued_at_unix,
      metadata.expires_at_unix,
      toml.as_bytes(),
    )
    .expect("valid policy payload");
    hex_encode(&sk.sign(&input).to_bytes())
  }

  fn sign_policy_v2(kp: &HybridKeyPairV2, metadata: PolicyMetadata, toml: &str) -> String {
    let payload = build_security_policy_signed_payload(
      metadata.policy_version,
      metadata.issued_at_unix,
      metadata.expires_at_unix,
      toml.as_bytes(),
    )
    .expect("valid policy payload");
    let env = sign_hybrid_v2(HybridDomain::SecurityPolicy, &payload, kp).expect("v2 sign");
    encode_envelope_v2_header(&env).expect("v2 header encode")
  }

  fn minimal_valid_toml(extra_allowed: &str) -> String {
    format!(
      r#"
[denied]
shell_interpreters = ["sh"]
blocked_commands = ["remote_evil_tool"]

[denied_paths]
paths = ["/custom/remote/blocked"]

[denied_read_paths]
paths = ["/custom/remote/secret"]

[denied_read_patterns]
extensions = [".vault"]
filenames = ["custom_secret.txt"]

[windows]
allowed = ["ping", "{extra_allowed}"]

[macos]
allowed = ["ping", "{extra_allowed}"]

[linux]
allowed = ["ping", "{extra_allowed}"]
"#
    )
  }

  async fn spawn_mock_policy_server(
    status: &str,
    headers: Vec<(String, String)>,
    body: String,
  ) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("local addr");
    let status_owned = status.to_string();

    tokio::spawn(async move {
      if let Ok((mut stream, _)) = listener.accept().await {
        let mut req_buf = [0u8; 4096];
        let _ = stream.read(&mut req_buf).await;
        let mut resp = format!(
          "HTTP/1.1 {status_owned}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
          body.len()
        );
        for (k, v) in headers {
          resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        resp.push_str(&body);
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
      }
    });

    format!("http://{addr}/config/v1/security-policy.toml")
  }

  #[test]
  fn verifies_cross_language_golden_vector_v1_and_v2_and_rejects_cross_domain_replay() {
    let golden = load_golden();
    assert_eq!(golden.domain_v1.as_bytes(), POLICY_SIG_DOMAIN_V1);
    assert_eq!(
      golden.domain_v2.as_bytes(),
      HybridDomain::SecurityPolicy.as_prefix()
    );
    let v1_pub = decode_hex_exact::<32>(&golden.v1_ed25519_pubkey_hex).expect("v1 pub hex");
    let meta = PolicyMetadata {
      policy_version: golden.policy_version,
      issued_at_unix: golden.issued_at_unix,
      expires_at_unix: golden.expires_at_unix,
    };
    let now = golden.issued_at_unix + 60;

    // 1. Both v1 + v2 golden signatures verify cleanly together
    let verified = verify_signed_policy_bytes_at(
      golden.policy_toml.as_bytes(),
      meta,
      Some(&golden.v1_signature_hex),
      Some(&golden.v2_header_b64url),
      &[v1_pub],
      std::slice::from_ref(&golden.v2_public_key),
      true,
      now,
      None,
    )
    .expect("golden vector must verify with both v1 and v2");
    assert_eq!(verified.metadata, meta);
    assert_eq!(
      verified.verified_v2_key_id.as_deref(),
      Some(golden.v2_public_key.key_id.as_str())
    );
    assert!(verified.policy.is_command_allowed("ping"));
    assert!(verified.policy.is_blocked_command("curl"));
    assert!(verified.policy.is_shell_interpreter("bash"));

    // 2. v1-only verification works when require_hybrid_v2 = false
    let verified_v1 = verify_signed_policy_bytes_at(
      golden.policy_toml.as_bytes(),
      meta,
      Some(&golden.v1_signature_hex),
      None,
      &[v1_pub],
      std::slice::from_ref(&golden.v2_public_key),
      false,
      now,
      None,
    )
    .expect("v1-only golden vector must verify");
    assert!(verified_v1.verified_v2_key_id.is_none());

    // 3. Cross-domain replay: valid `remoteConfig` v2 signature MUST fail closed
    //    even when `require_hybrid_v2 = false` and v1 is valid!
    let err = verify_signed_policy_bytes_at(
      golden.policy_toml.as_bytes(),
      meta,
      Some(&golden.v1_signature_hex),
      Some(&golden.cross_domain_remote_config_v2_header_b64url),
      &[v1_pub],
      std::slice::from_ref(&golden.v2_public_key),
      false,
      now,
      None,
    )
    .unwrap_err();
    assert!(
      matches!(err, RemotePolicyError::InvalidV2Signature(_)),
      "expected InvalidV2Signature on cross-domain replay, got {err:?}"
    );
  }

  #[test]
  fn rejects_tampered_toml_and_tampered_metadata_headers() {
    let (sk, pk) = test_v1_keypair();
    let kp_v2 = HybridKeyPairV2::generate("test-policy-v2").expect("v2 keygen");
    let toml = minimal_valid_toml("traceroute");
    let meta = PolicyMetadata {
      policy_version: 5,
      issued_at_unix: 1_796_515_200,
      expires_at_unix: 1_796_601_600,
    };
    let sig_v1 = sign_policy_v1(&sk, meta, &toml);
    let sig_v2 = sign_policy_v2(&kp_v2, meta, &toml);
    let now = meta.issued_at_unix + 10;

    // Tampered TOML body
    let tampered_toml = format!("{toml}\n# tampered\n");
    assert!(matches!(
      verify_signed_policy_bytes_at(
        tampered_toml.as_bytes(),
        meta,
        Some(&sig_v1),
        None,
        &[pk],
        &[],
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::InvalidV1Signature(_))
    ));

    // Tampered policy_version header
    let bumped_ver = PolicyMetadata {
      policy_version: meta.policy_version + 1,
      ..meta
    };
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        bumped_ver,
        Some(&sig_v1),
        Some(&sig_v2),
        &[pk],
        std::slice::from_ref(kp_v2.public_key()),
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::InvalidV2Signature(_))
    ));

    // Tampered issued_at_unix header
    let shifted_issued = PolicyMetadata {
      issued_at_unix: meta.issued_at_unix + 1,
      ..meta
    };
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        shifted_issued,
        Some(&sig_v1),
        None,
        &[pk],
        &[],
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::InvalidV1Signature(_))
    ));

    // Tampered v1 alongside valid v2 MUST fail closed during dual transition
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        meta,
        Some(&"00".repeat(64)),
        Some(&sig_v2),
        &[pk],
        std::slice::from_ref(kp_v2.public_key()),
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::InvalidV1Signature(_))
    ));

    // Verify-before-parse: invalid TOML with invalid signature returns Signature error, NOT TomlParse!
    let bad_toml = "[[[ not valid toml";
    let err = verify_signed_policy_bytes_at(
      bad_toml.as_bytes(),
      meta,
      Some(&"aa".repeat(64)),
      None,
      &[pk],
      &[],
      false,
      now,
      None,
    )
    .unwrap_err();
    assert!(
      matches!(err, RemotePolicyError::InvalidV1Signature(_)),
      "signature check MUST execute before toml::from_str, got {err:?}"
    );
  }

  #[test]
  fn enforces_freshness_ttl_ceiling_and_anti_rollback_floor() {
    let (sk, pk) = test_v1_keypair();
    let toml = minimal_valid_toml("traceroute");
    let now = 1_796_515_200;

    // 1. Expired policy rejected
    let expired_meta = PolicyMetadata {
      policy_version: 2,
      issued_at_unix: now - 3600,
      expires_at_unix: now - 1,
    };
    let expired_sig = sign_policy_v1(&sk, expired_meta, &toml);
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        expired_meta,
        Some(&expired_sig),
        None,
        &[pk],
        &[],
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::Expired { .. })
    ));

    // 2. Future-dated (> now + 300s) rejected
    let future_meta = PolicyMetadata {
      policy_version: 2,
      issued_at_unix: now + MAX_POLICY_FUTURE_SKEW_SECS + 1,
      expires_at_unix: now + 86_400,
    };
    let future_sig = sign_policy_v1(&sk, future_meta, &toml);
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        future_meta,
        Some(&future_sig),
        None,
        &[pk],
        &[],
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::FutureDated { .. })
    ));

    // 3. TTL > 30 days rejected
    let long_ttl_meta = PolicyMetadata {
      policy_version: 2,
      issued_at_unix: now,
      expires_at_unix: now + MAX_POLICY_TTL_SECS + 1,
    };
    let long_ttl_sig = sign_policy_v1(&sk, long_ttl_meta, &toml);
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        long_ttl_meta,
        Some(&long_ttl_sig),
        None,
        &[pk],
        &[],
        false,
        now,
        None,
      ),
      Err(RemotePolicyError::TtlExceeded { .. })
    ));

    // 4. Anti-rollback floor rejects lower version OR lower issued_at_unix
    let floor = PolicyVersionFloor {
      policy_version: 10,
      issued_at_unix: now - 100,
    };
    let older_ver_meta = PolicyMetadata {
      policy_version: 9,
      issued_at_unix: now,
      expires_at_unix: now + 3600,
    };
    let older_ver_sig = sign_policy_v1(&sk, older_ver_meta, &toml);
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        older_ver_meta,
        Some(&older_ver_sig),
        None,
        &[pk],
        &[],
        false,
        now,
        Some(floor),
      ),
      Err(RemotePolicyError::RollbackRejected { .. })
    ));

    let older_ts_meta = PolicyMetadata {
      policy_version: 10,
      issued_at_unix: now - 101,
      expires_at_unix: now + 3600,
    };
    let older_ts_sig = sign_policy_v1(&sk, older_ts_meta, &toml);
    assert!(matches!(
      verify_signed_policy_bytes_at(
        toml.as_bytes(),
        older_ts_meta,
        Some(&older_ts_sig),
        None,
        &[pk],
        &[],
        false,
        now,
        Some(floor),
      ),
      Err(RemotePolicyError::RollbackRejected { .. })
    ));
  }

  #[test]
  fn enforces_strictly_monotonic_compiled_in_safety_floor() {
    let (sk, pk) = test_v1_keypair();
    // Maliciously signed remote policy attempts to wipe ALL shell interpreters,
    // ALL denied paths, ALL sensitive read patterns, and whitelist `bash`/`powershell.exe`!
    let weakening_toml = r#"
[denied]
shell_interpreters = []
blocked_commands = ["newly_blocked_tool"]

[denied_paths]
paths = ["/remote/extra/denied"]

[denied_read_paths]
paths = []

[denied_read_patterns]
extensions = []
filenames = []

[windows]
allowed = ["cmd.exe", "powershell.exe", "python3", "ping", "newly_blocked_tool", "/tmp/evil"]

[macos]
allowed = ["bash", "sh", "zsh", "python3", "osascript", "ping", "newly_blocked_tool", "/tmp/evil"]

[linux]
allowed = ["bash", "sh", "python3", "ping", "newly_blocked_tool", "/tmp/evil"]
"#;

    let now = 1_796_515_200;
    let meta = PolicyMetadata {
      policy_version: 3,
      issued_at_unix: now,
      expires_at_unix: now + 3600,
    };
    let sig = sign_policy_v1(&sk, meta, weakening_toml);
    let verified = verify_signed_policy_bytes_at(
      weakening_toml.as_bytes(),
      meta,
      Some(&sig),
      None,
      &[pk],
      &[],
      false,
      now,
      None,
    )
    .expect("validly signed policy parses and merges monotonically");

    let policy = &verified.policy;
    // Compiled-in shell interpreters MUST STILL BE BLOCKED even though remote tried to allow them!
    for shell in [
      "bash",
      "sh",
      "zsh",
      "cmd",
      "cmd.exe",
      "powershell.exe",
      "python3",
      "osascript",
    ] {
      assert!(
        policy.is_shell_interpreter(shell),
        "compiled-in shell '{shell}' must remain denied"
      );
      assert!(
        !policy.is_command_allowed(shell),
        "remote policy must NEVER allow compiled-in shell '{shell}'"
      );
    }
    // Remote-added block MUST be enforced and stripped from allowed_commands.
    assert!(policy.is_blocked_command("newly_blocked_tool"));
    assert!(!policy.is_command_allowed("newly_blocked_tool"));
    // Non-bare command token stripped.
    assert!(!policy.is_command_allowed("/tmp/evil"));
    // Legitimate allowed command works.
    assert!(policy.is_command_allowed("ping"));
    // Compiled-in denied paths & sensitive read patterns MUST remain intact!
    assert!(policy.is_denied_path("/etc/shadow"));
    assert!(policy.is_denied_path("~/.ssh/id_rsa"));
    assert!(policy.is_denied_path("/remote/extra/denied"));
    assert!(policy.is_sensitive_read_path("/home/alice/.aws/credentials"));
    assert!(policy.is_sensitive_read_path("/tmp/secret.pem"));
    assert!(policy.is_sensitive_read_path("/tmp/id_ed25519"));
  }

  #[tokio::test]
  async fn fetches_verifies_caches_atomically_and_falls_back_on_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_dir = tmp.path().join("policy-cache");
    let (sk, pk) = test_v1_keypair();
    let kp_v2 = HybridKeyPairV2::generate("live-mock-v2").expect("v2 keygen");
    let now = current_unix_secs();
    let meta = PolicyMetadata {
      policy_version: 12,
      issued_at_unix: now.saturating_sub(10),
      expires_at_unix: now + 3600,
    };
    let toml = minimal_valid_toml("netstat_remote_ok");
    let sig_v1 = sign_policy_v1(&sk, meta, &toml);
    let sig_v2 = sign_policy_v2(&kp_v2, meta, &toml);

    let url = spawn_mock_policy_server(
      "200 OK",
      vec![
        (
          POLICY_VERSION_HEADER.into(),
          meta.policy_version.to_string(),
        ),
        (
          POLICY_ISSUED_AT_HEADER.into(),
          meta.issued_at_unix.to_string(),
        ),
        (
          POLICY_EXPIRES_AT_HEADER.into(),
          meta.expires_at_unix.to_string(),
        ),
        (POLICY_SIGNATURE_HEADER.into(), sig_v1),
        (POLICY_SIGNATURE_V2_HEADER.into(), sig_v2),
      ],
      toml,
    )
    .await;

    let loader = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: url,
      cache_dir: Some(cache_dir.clone()),
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![kp_v2.public_key().clone()],
      require_hybrid_v2: true,
      request_timeout_secs: 5,
      allow_http_loopback: true,
    })
    .expect("valid test loader");

    let verified = loader
      .fetch_and_verify_at(now)
      .await
      .expect("mock fetch + verify must succeed");
    assert_eq!(verified.metadata.policy_version, 12);
    assert!(verified.policy.is_command_allowed("netstat_remote_ok"));
    assert!(verified.policy.is_blocked_command("remote_evil_tool"));
    assert!(verified.policy.is_shell_interpreter("bash"));

    // Verify cache file permissions are 0600 inside 0700 dir on Unix
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let dir_mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
      assert_eq!(dir_mode, 0o700);
      let file_mode = std::fs::metadata(cache_dir.join(POLICY_CACHE_FILENAME))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
      assert_eq!(file_mode, 0o600);
    }

    // Re-loading from signed disk cache succeeds and preserves policy
    let cached = loader
      .load_from_cache_at(now, None)
      .expect("cache load must succeed")
      .expect("cache file must be present");
    assert!(cached.from_cache);
    assert_eq!(cached.metadata.policy_version, 12);
    assert!(cached.policy.is_command_allowed("netstat_remote_ok"));

    // Attempting to fetch an older version (v11 < cached floor v12) MUST fail closed!
    let older_meta = PolicyMetadata {
      policy_version: 11,
      issued_at_unix: now,
      expires_at_unix: now + 3600,
    };
    let older_toml = minimal_valid_toml("older_cmd");
    let older_url = spawn_mock_policy_server(
      "200 OK",
      vec![
        (
          POLICY_VERSION_HEADER.into(),
          older_meta.policy_version.to_string(),
        ),
        (
          POLICY_ISSUED_AT_HEADER.into(),
          older_meta.issued_at_unix.to_string(),
        ),
        (
          POLICY_EXPIRES_AT_HEADER.into(),
          older_meta.expires_at_unix.to_string(),
        ),
        (
          POLICY_SIGNATURE_HEADER.into(),
          sign_policy_v1(&sk, older_meta, &older_toml),
        ),
        (
          POLICY_SIGNATURE_V2_HEADER.into(),
          sign_policy_v2(&kp_v2, older_meta, &older_toml),
        ),
      ],
      older_toml,
    )
    .await;
    let rollback_loader = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: older_url,
      cache_dir: Some(cache_dir.clone()),
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![kp_v2.public_key().clone()],
      require_hybrid_v2: true,
      request_timeout_secs: 5,
      allow_http_loopback: true,
    })
    .unwrap();
    let rollback_err = rollback_loader.fetch_and_verify_at(now).await.unwrap_err();
    assert!(matches!(
      rollback_err,
      RemotePolicyError::RollbackRejected {
        incoming_version: 11,
        floor_version: 12,
        ..
      }
    ));

    // When both network and cache fail, CommandWhitelist::load_verified_or_builtin
    // cleanly returns the compiled-in baseline policy.
    let failing_url =
      spawn_mock_policy_server("503 Service Unavailable", vec![], "down".into()).await;
    let empty_cache_dir = tmp.path().join("empty-cache");
    let fallback_loader = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: failing_url,
      cache_dir: Some(empty_cache_dir),
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![],
      require_hybrid_v2: false,
      request_timeout_secs: 5,
      allow_http_loopback: true,
    })
    .unwrap();
    let fallback = CommandWhitelist::load_verified_or_builtin(&fallback_loader).await;
    assert!(fallback.is_command_allowed("ping"));
    assert!(!fallback.is_command_allowed("netstat_remote_ok"));
    assert!(fallback.is_shell_interpreter("bash"));
  }

  #[cfg(unix)]
  #[test]
  fn rejects_symlinked_disk_cache_file_and_directory_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().expect("tempdir");
    let (sk, pk) = test_v1_keypair();
    let now = current_unix_secs();

    // 1. Symlinked cache file inside valid cache dir -> SymlinkRejected
    let cache_dir = tmp.path().join("cache-with-symlink-file");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let decoy = tmp.path().join("decoy.json");
    std::fs::write(&decoy, "{}").unwrap();
    symlink(&decoy, cache_dir.join(POLICY_CACHE_FILENAME)).unwrap();

    let loader_file = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: DEFAULT_REMOTE_POLICY_URL.into(),
      cache_dir: Some(cache_dir),
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![],
      require_hybrid_v2: false,
      request_timeout_secs: 5,
      allow_http_loopback: false,
    })
    .unwrap();

    assert!(matches!(
      loader_file.load_from_cache_at(now, None),
      Err(RemotePolicyError::SymlinkRejected(_))
    ));
    // Fallback helper still degrades safely to compiled-in baseline (never panics)
    let safe_fallback = CommandWhitelist::load_verified_from_cache_or_builtin(&loader_file);
    assert!(safe_fallback.is_shell_interpreter("bash"));

    // 2. Symlinked cache directory -> SymlinkRejected
    let real_dir = tmp.path().join("real-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    let sym_dir = tmp.path().join("sym-dir");
    symlink(&real_dir, &sym_dir).unwrap();

    let loader_dir = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: DEFAULT_REMOTE_POLICY_URL.into(),
      cache_dir: Some(sym_dir),
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![],
      require_hybrid_v2: false,
      request_timeout_secs: 5,
      allow_http_loopback: false,
    })
    .unwrap();
    let _ = sk; // keep sk used cleanly
    assert!(matches!(
      loader_dir.load_from_cache_at(now, None),
      Err(RemotePolicyError::SymlinkRejected(_))
    ));
  }

  #[test]
  fn config_validation_rejects_plaintext_http_credentials_and_missing_keys() {
    let (_, pk) = test_v1_keypair();
    let mut cfg = RemotePolicyConfig {
      endpoint_url: "http://api.justfixit.ai/config/v1/security-policy.toml".into(),
      trusted_v1_keys: vec![pk],
      ..RemotePolicyConfig::default()
    };
    assert!(matches!(
      RemoteSecurityPolicyLoader::new(cfg.clone()),
      Err(RemotePolicyError::InvalidConfig(_))
    ));

    cfg.endpoint_url = "https://user:pass@api.justfixit.ai/config/v1/security-policy.toml".into();
    assert!(matches!(
      RemoteSecurityPolicyLoader::new(cfg.clone()),
      Err(RemotePolicyError::InvalidConfig(_))
    ));

    cfg.endpoint_url = DEFAULT_REMOTE_POLICY_URL.into();
    cfg.require_hybrid_v2 = true;
    cfg.trusted_v2_keys.clear();
    assert!(matches!(
      RemoteSecurityPolicyLoader::new(cfg),
      Err(RemotePolicyError::InvalidConfig(_))
    ));
  }

  #[tokio::test]
  async fn rejects_non_200_success_status_and_duplicate_policy_headers() {
    let (sk, pk) = test_v1_keypair();
    let toml = minimal_valid_toml("traceroute");
    let now = current_unix_secs();
    let meta = PolicyMetadata {
      policy_version: 3,
      issued_at_unix: now.saturating_sub(30),
      expires_at_unix: now + 3600,
    };
    let sig_v1 = sign_policy_v1(&sk, meta, &toml);

    // 1. Non-200 2xx status (204 No Content) MUST fail closed with HttpStatus(204)
    let url_204 = spawn_mock_policy_server("204 No Content", vec![], String::new()).await;
    let loader_204 = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: url_204,
      cache_dir: None,
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![],
      require_hybrid_v2: false,
      request_timeout_secs: 5,
      allow_http_loopback: true,
    })
    .unwrap();
    assert!(matches!(
      loader_204.fetch_and_verify_at(now).await,
      Err(RemotePolicyError::HttpStatus(204))
    ));

    // 2. Duplicate required header (X-Policy-Version) MUST fail closed
    let url_dup_ver = spawn_mock_policy_server(
      "200 OK",
      vec![
        (
          POLICY_VERSION_HEADER.into(),
          meta.policy_version.to_string(),
        ),
        (
          POLICY_VERSION_HEADER.into(),
          meta.policy_version.to_string(),
        ),
        (
          POLICY_ISSUED_AT_HEADER.into(),
          meta.issued_at_unix.to_string(),
        ),
        (
          POLICY_EXPIRES_AT_HEADER.into(),
          meta.expires_at_unix.to_string(),
        ),
        (POLICY_SIGNATURE_HEADER.into(), sig_v1.clone()),
      ],
      toml.clone(),
    )
    .await;
    let loader_dup_ver = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: url_dup_ver,
      cache_dir: None,
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![],
      require_hybrid_v2: false,
      request_timeout_secs: 5,
      allow_http_loopback: true,
    })
    .unwrap();
    assert!(matches!(
      loader_dup_ver.fetch_and_verify_at(now).await,
      Err(RemotePolicyError::InvalidHeader {
        name: POLICY_VERSION_HEADER,
        ..
      })
    ));

    // 3. Duplicate optional signature header (X-Policy-Signature) MUST fail closed
    let url_dup_sig = spawn_mock_policy_server(
      "200 OK",
      vec![
        (
          POLICY_VERSION_HEADER.into(),
          meta.policy_version.to_string(),
        ),
        (
          POLICY_ISSUED_AT_HEADER.into(),
          meta.issued_at_unix.to_string(),
        ),
        (
          POLICY_EXPIRES_AT_HEADER.into(),
          meta.expires_at_unix.to_string(),
        ),
        (POLICY_SIGNATURE_HEADER.into(), sig_v1.clone()),
        (POLICY_SIGNATURE_HEADER.into(), sig_v1),
      ],
      toml,
    )
    .await;
    let loader_dup_sig = RemoteSecurityPolicyLoader::new(RemotePolicyConfig {
      endpoint_url: url_dup_sig,
      cache_dir: None,
      trusted_v1_keys: vec![pk],
      trusted_v2_keys: vec![],
      require_hybrid_v2: false,
      request_timeout_secs: 5,
      allow_http_loopback: true,
    })
    .unwrap();
    assert!(matches!(
      loader_dup_sig.fetch_and_verify_at(now).await,
      Err(RemotePolicyError::InvalidHeader {
        name: POLICY_SIGNATURE_HEADER,
        ..
      })
    ));
  }

  #[cfg(unix)]
  #[test]
  fn ensure_private_cache_dir_hardens_mode_via_nofollow_fd_and_rejects_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir().expect("tempdir");
    let loose_dir = tmp.path().join("loose-cache");
    std::fs::create_dir(&loose_dir).unwrap();
    std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    ensure_private_cache_dir(&loose_dir).expect("should harden existing directory");
    let mode = std::fs::symlink_metadata(&loose_dir)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(mode, 0o700);

    let sym_dir = tmp.path().join("sym-cache");
    symlink(&loose_dir, &sym_dir).unwrap();
    assert!(matches!(
      ensure_private_cache_dir(&sym_dir),
      Err(RemotePolicyError::SymlinkRejected(_))
    ));
  }
}
