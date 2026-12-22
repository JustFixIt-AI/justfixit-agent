//! Signed revocation list verification and monotonic enforcement for JFX packages.
//!
//! Security invariants (fail-closed):
//! - Embeds `config/trust/revocations.json` at compile time as an immutable
//!   minimum revocation floor that can never be weakened or cleared at runtime.
//! - Verifies remote/cached revocation manifests (`<base_dir>/cache/revocations.json`)
//!   with symlink/reparse-point refusal (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`),
//!   a strict `<= 1 MiB` size ceiling, and domain-separated signatures:
//!   - v1 Ed25519: `justfixit-revocations-v1\n || raw_json_bytes`
//!   - v2 Hybrid PQC (`ML-DSA-87 + ECDSA P-384`): `HybridDomain::Revocations`
//!     (`justfixit-revocations-v2\n || raw_json_bytes`)
//! - Enforces monotonic `sequence` anti-rollback and `expires_at` freshness on
//!   remote updates, and merges revocations via monotonic strengthened union:
//!   `compiled_floor ∪ persisted_revocations ∪ catalog.kill_switch.revoked_packages`.
//! - Matches both `(package_id, version)` (with empty `versions` revoking all
//!   versions) AND `content_hash` / `content_hash_sha384` (case-insensitive).

use crate::hybrid_v2::{
  HybridDomain, HybridPublicKeyV2, REVOCATIONS_SIG_DOMAIN_V1, SignatureVerificationPolicy,
  parse_envelope_v2_json, verify_hybrid_v2,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read as _;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

/// Current schema version for canonical `revocations.json` manifests.
pub const REVOCATIONS_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted byte size (`1 MiB`) for a persisted/remote `revocations.json` file.
pub const MAX_REVOCATIONS_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum permitted byte size (`512 B`) for a detached v1 `revocations.json.sig` file.
const MAX_REVOCATIONS_V1_SIG_BYTES: u64 = 512;

/// Maximum permitted byte size (`16 KiB`) for a detached v2 `revocations.json.sig.v2` file.
const MAX_REVOCATIONS_V2_SIG_BYTES: u64 = crate::hybrid_v2::MAX_ENVELOPE_V2_HEADER_BYTES as u64;

const EMBEDDED_REVOCATIONS_JSON: &str =
  include_str!("../../../../../config/trust/revocations.json");

/// A single package revocation entry in `revocations.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedPackageEntry {
  pub package_id: String,
  /// Empty list revokes ALL versions of `package_id`; non-empty revokes only
  /// the listed versions.
  #[serde(default)]
  pub versions: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub content_hash: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub content_hash_sha384: Option<String>,
  #[serde(default)]
  pub reason: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub revoked_at: Option<String>,
}

/// Canonical signed revocation manifest (`config/trust/revocations.json` and
/// `<base_dir>/cache/revocations.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationManifest {
  pub schema_version: u32,
  pub sequence: u64,
  #[serde(default)]
  pub issued_at: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<String>,
  #[serde(default)]
  pub revoked_content_hashes: Vec<String>,
  #[serde(default)]
  pub revoked_packages: Vec<RevokedPackageEntry>,
}

/// Lightweight kill-switch revocation descriptor mirrored from `catalog.json`
/// (`kill_switch.revoked_packages`) for monotonic union without crate cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchRevokedPackage {
  pub package_id: String,
  #[serde(default)]
  pub versions: Vec<String>,
  #[serde(default)]
  pub reason: String,
}

/// Details of a revocation hit for a JFX package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationCheckMatch {
  pub package_id: String,
  pub version: String,
  pub reason: String,
}

/// Errors returned while loading, verifying, or merging revocation manifests.
#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON parse error: {0}")]
  Json(#[from] serde_json::Error),

  #[error(
    "unsupported revocation manifest schema_version {0} (expected {REVOCATIONS_SCHEMA_VERSION})"
  )]
  UnsupportedSchemaVersion(u32),

  #[error("invalid revocation manifest: {0}")]
  InvalidManifest(String),

  #[error("revocation file exceeds maximum size ({max_bytes} bytes)")]
  FileTooLarge { max_bytes: u64 },

  #[error("refusing symlink or non-regular revocation file: {0}")]
  UnsafeFile(String),

  #[error("revocation manifest signature rejected: {0}")]
  SignatureRejected(String),

  #[error("revocation manifest expired at {0}")]
  Expired(String),

  #[error(
    "revocation manifest rollback rejected: sequence {received} < last accepted {last_accepted}"
  )]
  RollbackRejected { received: u64, last_accepted: u64 },
}

static BUILTIN_REVOCATION_MANIFEST: OnceLock<Result<RevocationManifest, String>> = OnceLock::new();
static RUNTIME_REVOCATION_MANIFEST: OnceLock<RwLock<Option<RevocationManifest>>> = OnceLock::new();

fn runtime_slot() -> &'static RwLock<Option<RevocationManifest>> {
  RUNTIME_REVOCATION_MANIFEST.get_or_init(|| RwLock::new(None))
}

/// Return the immutable compiled-in minimum revocation floor embedded from
/// `config/trust/revocations.json`.
pub fn builtin_revocation_manifest() -> Result<&'static RevocationManifest, RevocationError> {
  let cached = BUILTIN_REVOCATION_MANIFEST.get_or_init(|| {
    let manifest: RevocationManifest = serde_json::from_str(EMBEDDED_REVOCATIONS_JSON)
      .map_err(|e| format!("failed to parse embedded revocations.json: {e}"))?;
    manifest
      .validate()
      .map_err(|e| format!("invalid embedded revocations.json: {e}"))?;
    Ok(manifest)
  });
  match cached {
    Ok(m) => Ok(m),
    Err(msg) => Err(RevocationError::InvalidManifest(msg.clone())),
  }
}

/// Parse and strictly validate a raw JSON `RevocationManifest`.
pub fn parse_revocation_manifest(raw: &[u8]) -> Result<RevocationManifest, RevocationError> {
  if raw.len() as u64 > MAX_REVOCATIONS_FILE_BYTES {
    return Err(RevocationError::FileTooLarge {
      max_bytes: MAX_REVOCATIONS_FILE_BYTES,
    });
  }
  let manifest: RevocationManifest = serde_json::from_slice(raw)?;
  manifest.validate()?;
  Ok(manifest)
}

impl RevocationManifest {
  /// Validate structural invariants of this revocation manifest fail-closed.
  pub fn validate(&self) -> Result<(), RevocationError> {
    if self.schema_version != REVOCATIONS_SCHEMA_VERSION {
      return Err(RevocationError::UnsupportedSchemaVersion(
        self.schema_version,
      ));
    }
    if self.sequence == 0 {
      return Err(RevocationError::InvalidManifest(
        "sequence must be a positive integer >= 1".into(),
      ));
    }
    if let Some(exp) = &self.expires_at {
      parse_rfc3339_unix_secs(exp).ok_or_else(|| {
        RevocationError::InvalidManifest(format!("invalid RFC 3339 expires_at '{exp}'"))
      })?;
    }
    for (idx, h) in self.revoked_content_hashes.iter().enumerate() {
      let trimmed = h.trim();
      if trimmed.is_empty() || (!trimmed.starts_with("sha256:") && !trimmed.starts_with("sha384:"))
      {
        return Err(RevocationError::InvalidManifest(format!(
          "revoked_content_hashes[{idx}] must be sha256:<hex> or sha384:<hex>"
        )));
      }
    }
    for (idx, entry) in self.revoked_packages.iter().enumerate() {
      if entry.package_id.trim().is_empty() {
        return Err(RevocationError::InvalidManifest(format!(
          "revoked_packages[{idx}].package_id must be non-empty"
        )));
      }
      for ver in &entry.versions {
        if ver.trim().is_empty() {
          return Err(RevocationError::InvalidManifest(format!(
            "revoked_packages[{idx}].versions must not contain empty strings"
          )));
        }
      }
    }
    Ok(())
  }

  /// Check whether a manifest's `expires_at` deadline has passed at `now_unix`.
  pub fn check_freshness(&self, now_unix: i64) -> Result<(), RevocationError> {
    if let Some(exp) = &self.expires_at {
      let exp_unix = parse_rfc3339_unix_secs(exp).ok_or_else(|| {
        RevocationError::InvalidManifest(format!("invalid RFC 3339 expires_at '{exp}'"))
      })?;
      if now_unix > exp_unix {
        return Err(RevocationError::Expired(exp.clone()));
      }
    }
    Ok(())
  }

  /// Check whether `(package_id, version)` or `content_hash` / `content_hash_sha384`
  /// is revoked by this manifest.
  ///
  /// Matches either:
  /// - `content_hash` or `content_hash_sha384` present in `revoked_content_hashes`
  ///   or on any `revoked_packages` entry (case-insensitive), OR
  /// - `package_id` matching an entry in `revoked_packages` whose `versions` is
  ///   empty (all versions) or contains `version`.
  pub fn check_package(
    &self,
    package_id: &str,
    version: &str,
    content_hash: Option<&str>,
    content_hash_sha384: Option<&str>,
  ) -> Option<RevocationCheckMatch> {
    let norm_sha256 = content_hash
      .map(|s| s.trim().to_ascii_lowercase())
      .filter(|s| !s.is_empty());
    let norm_sha384 = content_hash_sha384
      .map(|s| s.trim().to_ascii_lowercase())
      .filter(|s| !s.is_empty());

    // 1. Check `revoked_packages` entries by exact hash match or (package_id, version).
    for entry in &self.revoked_packages {
      let reason = if entry.reason.trim().is_empty() {
        "package is on the signed revocation list".to_string()
      } else {
        entry.reason.clone()
      };

      if let Some(ref h256) = norm_sha256
        && entry
          .content_hash
          .as_deref()
          .is_some_and(|eh| eh.trim().eq_ignore_ascii_case(h256))
      {
        return Some(RevocationCheckMatch {
          package_id: if package_id.is_empty() {
            entry.package_id.clone()
          } else {
            package_id.to_string()
          },
          version: version.to_string(),
          reason,
        });
      }

      if let Some(ref h384) = norm_sha384
        && entry
          .content_hash_sha384
          .as_deref()
          .is_some_and(|eh| eh.trim().eq_ignore_ascii_case(h384))
      {
        return Some(RevocationCheckMatch {
          package_id: if package_id.is_empty() {
            entry.package_id.clone()
          } else {
            package_id.to_string()
          },
          version: version.to_string(),
          reason,
        });
      }

      if entry.package_id == package_id
        && (entry.versions.is_empty() || entry.versions.iter().any(|v| v == version))
      {
        return Some(RevocationCheckMatch {
          package_id: package_id.to_string(),
          version: version.to_string(),
          reason,
        });
      }
    }

    // 2. Check top-level `revoked_content_hashes`.
    for revoked_hash in &self.revoked_content_hashes {
      if norm_sha256
        .as_deref()
        .is_some_and(|h| revoked_hash.trim().eq_ignore_ascii_case(h))
        || norm_sha384
          .as_deref()
          .is_some_and(|h| revoked_hash.trim().eq_ignore_ascii_case(h))
      {
        return Some(RevocationCheckMatch {
          package_id: package_id.to_string(),
          version: version.to_string(),
          reason: "content hash is on the signed revocation list".to_string(),
        });
      }
    }

    None
  }

  /// Return a monotonically strengthened union of `self` and `incoming`
  /// without enforcing sequence ordering (used when merging the immutable
  /// compiled-in floor with an arbitrary remote/persisted manifest or kill switch).
  ///
  /// Never removes hashes or package revocations from `self`, and preserves
  /// all-versions (`versions: []`) dominance.
  #[must_use]
  pub fn merge_strengthened(&self, incoming: &Self) -> Self {
    let mut hash_set: HashSet<String> = HashSet::new();
    let mut merged_hashes = Vec::new();
    for h in self
      .revoked_content_hashes
      .iter()
      .chain(incoming.revoked_content_hashes.iter())
    {
      let norm = h.trim().to_ascii_lowercase();
      if !norm.is_empty() && hash_set.insert(norm.clone()) {
        merged_hashes.push(norm);
      }
    }
    for entry in self
      .revoked_packages
      .iter()
      .chain(incoming.revoked_packages.iter())
    {
      for h in [&entry.content_hash, &entry.content_hash_sha384]
        .into_iter()
        .flatten()
      {
        let norm = h.trim().to_ascii_lowercase();
        if !norm.is_empty() && hash_set.insert(norm.clone()) {
          merged_hashes.push(norm);
        }
      }
    }
    merged_hashes.sort();

    let mut merged_packages = self.revoked_packages.clone();
    for inc in &incoming.revoked_packages {
      // Collect any hashes from `inc` into `merged_hashes` above; also merge
      // package/version scope per `package_id` without ever narrowing existing scope.
      if let Some(existing) = merged_packages
        .iter_mut()
        .find(|e| e.package_id == inc.package_id)
      {
        if existing.versions.is_empty() {
          if existing.reason.is_empty() && !inc.reason.is_empty() {
            existing.reason.clone_from(&inc.reason);
          }
        } else if inc.versions.is_empty() {
          existing.versions.clear();
          if !inc.reason.is_empty() {
            existing.reason.clone_from(&inc.reason);
          }
        } else {
          for v in &inc.versions {
            if !existing.versions.iter().any(|cur| cur == v) {
              existing.versions.push(v.clone());
            }
          }
        }
        if existing.content_hash.is_none() {
          existing.content_hash.clone_from(&inc.content_hash);
        }
        if existing.content_hash_sha384.is_none() {
          existing
            .content_hash_sha384
            .clone_from(&inc.content_hash_sha384);
        }
      } else {
        merged_packages.push(inc.clone());
      }
    }
    merged_packages.sort_by(|a, b| a.package_id.cmp(&b.package_id));

    let expires_at = match (&self.expires_at, &incoming.expires_at) {
      (Some(a), Some(b)) => {
        let ta = parse_rfc3339_unix_secs(a).unwrap_or(0);
        let tb = parse_rfc3339_unix_secs(b).unwrap_or(0);
        if tb >= ta {
          Some(b.clone())
        } else {
          Some(a.clone())
        }
      }
      (Some(a), None) => Some(a.clone()),
      (None, Some(b)) => Some(b.clone()),
      (None, None) => None,
    };

    Self {
      schema_version: REVOCATIONS_SCHEMA_VERSION,
      sequence: self.sequence.max(incoming.sequence),
      issued_at: if incoming.sequence >= self.sequence && !incoming.issued_at.is_empty() {
        incoming.issued_at.clone()
      } else {
        self.issued_at.clone()
      },
      expires_at,
      revoked_content_hashes: merged_hashes,
      revoked_packages: merged_packages,
    }
  }

  /// Monotonically merge `incoming` into `self`, rejecting sequence rollbacks
  /// (`incoming.sequence < self.sequence`).
  pub fn merge_monotonic(&self, incoming: &Self) -> Result<Self, RevocationError> {
    if incoming.sequence < self.sequence {
      return Err(RevocationError::RollbackRejected {
        received: incoming.sequence,
        last_accepted: self.sequence,
      });
    }
    Ok(self.merge_strengthened(incoming))
  }

  /// Return a monotonically strengthened union of `self` and `catalog.kill_switch.revoked_packages`.
  #[must_use]
  pub fn merge_kill_switch_packages(
    &self,
    kill_switch_packages: &[KillSwitchRevokedPackage],
  ) -> Self {
    if kill_switch_packages.is_empty() {
      return self.clone();
    }
    let synthetic = Self {
      schema_version: REVOCATIONS_SCHEMA_VERSION,
      sequence: self.sequence,
      issued_at: self.issued_at.clone(),
      expires_at: self.expires_at.clone(),
      revoked_content_hashes: Vec::new(),
      revoked_packages: kill_switch_packages
        .iter()
        .map(|k| RevokedPackageEntry {
          package_id: k.package_id.clone(),
          versions: k.versions.clone(),
          content_hash: None,
          content_hash_sha384: None,
          reason: if k.reason.is_empty() {
            "revoked by signed catalog kill switch".to_string()
          } else {
            k.reason.clone()
          },
          revoked_at: None,
        })
        .collect(),
    };
    self.merge_strengthened(&synthetic)
  }
}

/// Verify a detached v1 Ed25519 signature over `justfixit-revocations-v1\n || payload_bytes`.
///
/// Accepts either 64 raw signature bytes or 128-char hex text (with optional whitespace).
/// Returns the matching trusted public key hex string on success.
pub fn verify_revocations_v1(
  payload_bytes: &[u8],
  sig_bytes: &[u8],
  trusted_pubkeys_hex: &[String],
) -> Result<String, RevocationError> {
  if trusted_pubkeys_hex.is_empty() {
    return Err(RevocationError::SignatureRejected(
      "no trusted Ed25519 public keys configured".into(),
    ));
  }
  let signature = parse_detached_ed25519_sig(sig_bytes)?;

  let mut signed_input = Vec::with_capacity(
    REVOCATIONS_SIG_DOMAIN_V1
      .len()
      .saturating_add(payload_bytes.len()),
  );
  signed_input.extend_from_slice(REVOCATIONS_SIG_DOMAIN_V1);
  signed_input.extend_from_slice(payload_bytes);

  let mut any_valid_key = false;
  for pk_hex in trusted_pubkeys_hex {
    let Some(pk_bytes) = decode_hex_fixed::<32>(pk_hex.trim()) else {
      continue;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
      continue;
    };
    any_valid_key = true;
    if verifying_key
      .verify_strict(&signed_input, &signature)
      .is_ok()
    {
      return Ok(pk_hex.trim().to_ascii_lowercase());
    }
  }

  if !any_valid_key {
    return Err(RevocationError::SignatureRejected(
      "no syntactically valid Ed25519 public key configured".into(),
    ));
  }
  Err(RevocationError::SignatureRejected(
    "Ed25519 revocations signature verification failed against all trusted keys".into(),
  ))
}

/// Verify a detached hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) signature
/// over `justfixit-revocations-v2\n || payload_bytes`.
pub fn verify_revocations_v2(
  payload_bytes: &[u8],
  sig_v2_json: &[u8],
  trusted_keys: &[HybridPublicKeyV2],
) -> Result<String, RevocationError> {
  let envelope = parse_envelope_v2_json(sig_v2_json)
    .map_err(|e| RevocationError::SignatureRejected(e.to_string()))?;
  verify_hybrid_v2(
    HybridDomain::Revocations,
    payload_bytes,
    &envelope,
    trusted_keys,
  )
  .map_err(|e| RevocationError::SignatureRejected(e.to_string()))
}

/// Verify detached `revocations.json` signatures (`.sig` and/or `.sig.v2`) under
/// an explicit [`SignatureVerificationPolicy`].
///
/// Anti-downgrade invariant: under `DualTransition`, whenever `sig_v2_json` is
/// present (and `require_v2_when_present || !v2_trusted_keys.is_empty()`),
/// hybrid v2 verification MUST pass and never falls back to v1.
pub fn verify_revocations_with_policy(
  payload_bytes: &[u8],
  sig_v1_bytes: Option<&[u8]>,
  sig_v2_json: Option<&[u8]>,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[HybridPublicKeyV2],
  policy: SignatureVerificationPolicy,
) -> Result<String, RevocationError> {
  match policy {
    SignatureVerificationPolicy::HybridV2Required => {
      let v2_json = sig_v2_json.ok_or_else(|| {
        RevocationError::SignatureRejected(
          "missing required revocations.json.sig.v2 under HybridV2Required policy".into(),
        )
      })?;
      verify_revocations_v2(payload_bytes, v2_json, v2_trusted_keys)
    }
    SignatureVerificationPolicy::DualTransition {
      require_v2_when_present,
    } => {
      if let Some(v2_json) = sig_v2_json
        && (require_v2_when_present || !v2_trusted_keys.is_empty())
      {
        return verify_revocations_v2(payload_bytes, v2_json, v2_trusted_keys);
      }
      let v1_sig = sig_v1_bytes
        .ok_or_else(|| RevocationError::SignatureRejected("missing revocations.json.sig".into()))?;
      verify_revocations_v1(payload_bytes, v1_sig, v1_trusted_pubkeys_hex)
    }
  }
}

/// Read an optional regular non-symlink file with strict size bounds and `O_NOFOLLOW`.
///
/// Returns `Ok(None)` ONLY when the target file genuinely does not exist (`NotFound`).
/// Rejects symlinks / Windows reparse points (both parent directory and target file),
/// non-regular files (FIFOs/sockets/directories), and files exceeding `max_bytes`.
fn read_bounded_regular_file_if_present(
  dir: &Path,
  path: &Path,
  max_bytes: u64,
) -> Result<Option<Vec<u8>>, RevocationError> {
  #[cfg(windows)]
  const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

  match std::fs::symlink_metadata(dir) {
    Ok(meta) => {
      #[cfg(windows)]
      let is_reparse = {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
      };
      #[cfg(not(windows))]
      let is_reparse = false;
      if meta.file_type().is_symlink() || is_reparse || !meta.file_type().is_dir() {
        return Err(RevocationError::UnsafeFile(dir.display().to_string()));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(RevocationError::Io(e)),
  }

  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      #[cfg(windows)]
      let is_reparse = {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
      };
      #[cfg(not(windows))]
      let is_reparse = false;
      if meta.file_type().is_symlink() || is_reparse || !meta.file_type().is_file() {
        return Err(RevocationError::UnsafeFile(path.display().to_string()));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(RevocationError::Io(e)),
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }

  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    #[cfg(unix)]
    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
      return Err(RevocationError::UnsafeFile(path.display().to_string()));
    }
    Err(e) => return Err(RevocationError::Io(e)),
  };

  let fd_meta = file.metadata()?;
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    if (fd_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      return Err(RevocationError::UnsafeFile(path.display().to_string()));
    }
  }
  if !fd_meta.is_file() {
    return Err(RevocationError::UnsafeFile(path.display().to_string()));
  }
  if fd_meta.len() > max_bytes {
    return Err(RevocationError::FileTooLarge { max_bytes });
  }

  let mut buf = Vec::new();
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)?;
  if (buf.len() as u64) > max_bytes {
    return Err(RevocationError::FileTooLarge { max_bytes });
  }
  Ok(Some(buf))
}

/// Load and cryptographically verify `<cache_dir>/revocations.json`.
///
/// Enforces `.sig` / `.sig.v2` verification, `O_NOFOLLOW`/symlink checks,
/// `<= 1 MiB` bound, optional monotonic `min_sequence` anti-rollback, optional
/// `now_unix` expiration, and monotonic strengthened union with the immutable
/// compiled-in floor.
///
/// If `<cache_dir>/revocations.json` does not exist, returns the compiled-in
/// minimum revocation floor. If `<cache_dir>/revocations.json` exists, it MUST
/// carry a valid signature and parse cleanly (fail-closed).
pub fn load_verified_revocations_from_cache_dir(
  cache_dir: &Path,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[HybridPublicKeyV2],
  policy: SignatureVerificationPolicy,
  min_sequence: Option<u64>,
  now_unix: Option<i64>,
) -> Result<RevocationManifest, RevocationError> {
  let floor = builtin_revocation_manifest()?;
  let json_path = cache_dir.join("revocations.json");
  let Some(payload) =
    read_bounded_regular_file_if_present(cache_dir, &json_path, MAX_REVOCATIONS_FILE_BYTES)?
  else {
    return Ok(floor.clone());
  };

  let sig_v1 = read_bounded_regular_file_if_present(
    cache_dir,
    &cache_dir.join("revocations.json.sig"),
    MAX_REVOCATIONS_V1_SIG_BYTES,
  )?;
  let sig_v2 = read_bounded_regular_file_if_present(
    cache_dir,
    &cache_dir.join("revocations.json.sig.v2"),
    MAX_REVOCATIONS_V2_SIG_BYTES,
  )?;

  verify_revocations_with_policy(
    &payload,
    sig_v1.as_deref(),
    sig_v2.as_deref(),
    v1_trusted_pubkeys_hex,
    v2_trusted_keys,
    policy,
  )?;

  let remote = parse_revocation_manifest(&payload)?;
  if let Some(min_seq) = min_sequence
    && remote.sequence < min_seq
  {
    return Err(RevocationError::RollbackRejected {
      received: remote.sequence,
      last_accepted: min_seq,
    });
  }
  if let Some(now) = now_unix {
    remote.check_freshness(now)?;
  }

  Ok(floor.merge_strengthened(&remote))
}

/// Convenience wrapper loading `<base_dir>/cache/revocations.json`.
pub fn load_verified_revocations_from_base_dir(
  base_dir: &Path,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[HybridPublicKeyV2],
  policy: SignatureVerificationPolicy,
  min_sequence: Option<u64>,
  now_unix: Option<i64>,
) -> Result<RevocationManifest, RevocationError> {
  load_verified_revocations_from_cache_dir(
    &base_dir.join("cache"),
    v1_trusted_pubkeys_hex,
    v2_trusted_keys,
    policy,
    min_sequence,
    now_unix,
  )
}

/// Install or monotonically upgrade the process-wide runtime revocation manifest.
///
/// Enforces:
/// 1. `manifest` passes structural validation.
/// 2. `manifest.sequence` is non-decreasing relative to any previously installed
///    manifest (`RollbackRejected` on rollback).
/// 3. Monotonic strengthened union: `compiled_floor ∪ previous_runtime ∪ manifest`.
pub fn install_verified_revocation_manifest(
  manifest: &RevocationManifest,
) -> Result<u64, RevocationError> {
  manifest.validate()?;
  let floor = builtin_revocation_manifest()?;
  let mut guard = runtime_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  let merged = if let Some(current) = guard.as_ref() {
    current.merge_monotonic(manifest)?
  } else {
    floor.merge_strengthened(manifest)
  };
  let seq = merged.sequence;
  *guard = Some(floor.merge_strengthened(&merged));
  drop(guard);
  Ok(seq)
}

/// Monotonically merge `catalog.kill_switch.revoked_packages` into the process-wide
/// runtime revocation floor without weakening existing revocations.
pub fn install_catalog_kill_switch_revocations(
  kill_switch_packages: &[KillSwitchRevokedPackage],
) -> Result<(), RevocationError> {
  if kill_switch_packages.is_empty() {
    return Ok(());
  }
  let floor = builtin_revocation_manifest()?;
  let mut guard = runtime_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  let base = guard.as_ref().unwrap_or(floor);
  let merged = floor.merge_strengthened(&base.merge_kill_switch_packages(kill_switch_packages));
  *guard = Some(merged);
  drop(guard);
  Ok(())
}

/// Clear any runtime-installed revocations (reverts to the immutable compiled-in floor).
#[cfg(test)]
pub fn clear_installed_revocations() {
  let mut guard = runtime_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  *guard = None;
}

/// Return the effective revocation manifest (`compiled_floor ∪ runtime_installed`).
pub fn effective_revocation_manifest() -> Result<RevocationManifest, RevocationError> {
  let floor = builtin_revocation_manifest()?;
  let guard = runtime_slot()
    .read()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  match guard.as_ref() {
    Some(installed) => Ok(floor.merge_strengthened(installed)),
    None => Ok(floor.clone()),
  }
}

/// Check `(package_id, version)` and optional hashes against the effective
/// revocation manifest (`compiled_floor ∪ runtime_installed`).
pub fn check_effective_package_revocation(
  package_id: &str,
  version: &str,
  content_hash: Option<&str>,
  content_hash_sha384: Option<&str>,
) -> Result<Option<RevocationCheckMatch>, RevocationError> {
  let floor = builtin_revocation_manifest()?;
  if let Some(hit) = floor.check_package(package_id, version, content_hash, content_hash_sha384) {
    return Ok(Some(hit));
  }
  let guard = runtime_slot()
    .read()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  let hit = guard.as_ref().and_then(|installed| {
    installed.check_package(package_id, version, content_hash, content_hash_sha384)
  });
  drop(guard);
  Ok(hit)
}

/// Check a raw parsed JFX JSON document against a specific [`RevocationManifest`].
pub fn check_package_value_revocation(
  manifest: &RevocationManifest,
  raw: &serde_json::Value,
) -> Option<RevocationCheckMatch> {
  let package_id = raw
    .get("package_id")
    .and_then(|v| v.as_str())
    .unwrap_or_default();
  let version = raw
    .get("version")
    .and_then(|v| v.as_str())
    .unwrap_or_default();
  let sigs = raw.get("signatures").and_then(|v| v.as_object());
  let declared_sha256 = sigs
    .and_then(|s| s.get("content_hash"))
    .and_then(|v| v.as_str());
  let declared_sha384 = sigs
    .and_then(|s| s.get("content_hash_sha384"))
    .and_then(|v| v.as_str());
  if let Some(hit) = manifest.check_package(package_id, version, declared_sha256, declared_sha384) {
    return Some(hit);
  }
  let recomputed_sha256 = crate::canonical::recompute_content_hash(raw).ok();
  let recomputed_sha384 = crate::canonical::recompute_content_hash_sha384(raw).ok();
  if recomputed_sha256.as_deref() != declared_sha256
    || recomputed_sha384.as_deref() != declared_sha384
  {
    return manifest.check_package(
      package_id,
      version,
      recomputed_sha256.as_deref(),
      recomputed_sha384.as_deref(),
    );
  }
  None
}

/// Check a raw parsed JFX JSON document against the effective revocation manifest.
pub fn check_effective_package_value_revocation(
  raw: &serde_json::Value,
) -> Result<Option<RevocationCheckMatch>, RevocationError> {
  let package_id = raw
    .get("package_id")
    .and_then(|v| v.as_str())
    .unwrap_or_default();
  let version = raw
    .get("version")
    .and_then(|v| v.as_str())
    .unwrap_or_default();
  let sigs = raw.get("signatures").and_then(|v| v.as_object());
  let declared_sha256 = sigs
    .and_then(|s| s.get("content_hash"))
    .and_then(|v| v.as_str());
  let declared_sha384 = sigs
    .and_then(|s| s.get("content_hash_sha384"))
    .and_then(|v| v.as_str());
  if let Some(hit) =
    check_effective_package_revocation(package_id, version, declared_sha256, declared_sha384)?
  {
    return Ok(Some(hit));
  }
  let recomputed_sha256 = crate::canonical::recompute_content_hash(raw).ok();
  let recomputed_sha384 = crate::canonical::recompute_content_hash_sha384(raw).ok();
  if recomputed_sha256.as_deref() != declared_sha256
    || recomputed_sha384.as_deref() != declared_sha384
  {
    return check_effective_package_revocation(
      package_id,
      version,
      recomputed_sha256.as_deref(),
      recomputed_sha384.as_deref(),
    );
  }
  Ok(None)
}

fn parse_detached_ed25519_sig(sig_bytes: &[u8]) -> Result<Signature, RevocationError> {
  if sig_bytes.len() == 64 {
    let arr: [u8; 64] = sig_bytes
      .try_into()
      .map_err(|_| RevocationError::SignatureRejected("invalid 64-byte signature".into()))?;
    return Ok(Signature::from_bytes(&arr));
  }
  if let Ok(text) = std::str::from_utf8(sig_bytes) {
    let trimmed = text.trim();
    if let Some(arr) = decode_hex_fixed::<64>(trimmed) {
      return Ok(Signature::from_bytes(&arr));
    }
  }
  Err(RevocationError::SignatureRejected(format!(
    "expected 64 raw bytes or 128 hex chars, got {} bytes",
    sig_bytes.len()
  )))
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
  if s.len() != N * 2 || !s.is_ascii() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
    return None;
  }
  let mut out = [0u8; N];
  for (i, byte) in out.iter_mut().enumerate() {
    *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
  }
  Some(out)
}

/// Zero-dependency RFC 3339 timestamp parser (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`)
/// returning Unix seconds since 1970-01-01T00:00:00Z.
fn parse_rfc3339_unix_secs(raw: &str) -> Option<i64> {
  let s = raw.trim();
  let (date_part, rest) = s.split_once(['T', 't'])?;
  let mut date_parts = date_part.split('-');
  let year: i64 = date_parts.next()?.parse().ok()?;
  let month: u32 = date_parts.next()?.parse().ok()?;
  let day: u32 = date_parts.next()?.parse().ok()?;
  if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
    return None;
  }
  if day > days_in_month(year, month) {
    return None;
  }

  let (time_and_frac, tz_offset_secs) = if let Some(prefix) = rest.strip_suffix(['Z', 'z']) {
    (prefix, 0i64)
  } else {
    let idx = rest.rfind(['+', '-'])?;
    let (prefix, tz) = rest.split_at(idx);
    let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
    let (hh_s, mm_s) = tz[1..].split_once(':')?;
    if hh_s.len() != 2 || mm_s.len() != 2 {
      return None;
    }
    let hh: i64 = hh_s.parse().ok()?;
    let mm: i64 = mm_s.parse().ok()?;
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) {
      return None;
    }
    (prefix, sign * (hh * 3600 + mm * 60))
  };

  let time_part = time_and_frac.split('.').next()?;
  let mut time_parts = time_part.split(':');
  let hour: i64 = time_parts.next()?.parse().ok()?;
  let min: i64 = time_parts.next()?.parse().ok()?;
  let sec: i64 = time_parts.next()?.parse().ok()?;
  if time_parts.next().is_some()
    || !(0..=23).contains(&hour)
    || !(0..=59).contains(&min)
    || !(0..=60).contains(&sec)
  {
    return None;
  }

  let days = days_from_civil(year, month, day);
  let utc_secs = days * 86_400 + hour * 3_600 + min * 60 + sec - tz_offset_secs;
  Some(utc_secs)
}

const fn is_leap_year(year: i64) -> bool {
  (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
  match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 => {
      if is_leap_year(year) {
        29
      } else {
        28
      }
    }
    _ => 0,
  }
}

/// Howard Hinnant's civil-from-days inverse (`1970-01-01` -> `0`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let m = i64::from(month);
  let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::hybrid_v2::{HybridKeyPairV2, sign_hybrid_v2};
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;

  fn hex_encode(bytes: &[u8]) -> String {
    bytes
      .iter()
      .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
      })
  }

  fn sign_v1_revocations(payload: &[u8], key: &SigningKey) -> Vec<u8> {
    let mut input = Vec::with_capacity(REVOCATIONS_SIG_DOMAIN_V1.len() + payload.len());
    input.extend_from_slice(REVOCATIONS_SIG_DOMAIN_V1);
    input.extend_from_slice(payload);
    format!("{}\n", hex_encode(&key.sign(&input).to_bytes())).into_bytes()
  }

  #[test]
  fn embedded_revocations_manifest_is_valid_and_has_all_22_quarantined_entries() {
    let floor = builtin_revocation_manifest().expect("embedded revocations must parse");
    assert_eq!(floor.schema_version, 1);
    assert!(floor.sequence >= 1);
    assert_eq!(floor.revoked_packages.len(), 22);
    assert_eq!(floor.revoked_content_hashes.len(), 22);

    // Spot check known quarantined package by both (id, version) and content_hash.
    let hit_id = floor
      .check_package(
        "com.justfixit.macos.network.fix-slow-internet",
        "1.0.0",
        None,
        None,
      )
      .expect("must match by (package_id, version)");
    assert!(hit_id.reason.contains("Quarantined"));

    let hit_hash = floor
      .check_package(
        "com.unrelated.renamed",
        "9.9.9",
        Some("sha256:e29de3f337ea4148abb98b3174c3408dac3af8fa259381d8e657b2b1b6bab7bf"),
        None,
      )
      .expect("must match by content_hash even if package_id/version renamed");
    assert_ne!(hit_hash.reason, "");

    // Newer non-revoked version of a version-scoped package is not blocked by version match.
    assert!(
      floor
        .check_package(
          "com.justfixit.macos.network.fix-slow-internet",
          "2.0.0",
          Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
          None,
        )
        .is_none()
    );
  }

  #[test]
  fn verify_revocations_v1_and_v2_enforce_domain_separation_and_policy() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex_encode(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("rev-v2-test").unwrap();

    let payload = br#"{"schema_version":1,"sequence":2,"issued_at":"2026-12-13T00:00:00Z","expires_at":"2027-12-13T00:00:00Z","revoked_content_hashes":[],"revoked_packages":[]}"#;
    let v1_sig = sign_v1_revocations(payload, &v1_key);
    let v2_env = sign_hybrid_v2(HybridDomain::Revocations, payload, &v2_key).unwrap();
    let v2_sig = serde_json::to_vec(&v2_env).unwrap();

    // v1 & v2 verify with matching domains
    assert!(verify_revocations_v1(payload, &v1_sig, std::slice::from_ref(&v1_pub)).is_ok());
    assert!(
      verify_revocations_v2(payload, &v2_sig, std::slice::from_ref(v2_key.public_key())).is_ok()
    );

    // Cross-domain rejection: catalog domain signature must NOT verify as revocations
    let mut wrong_v1_input = Vec::from(b"justfixit-catalog-v1\n".as_slice());
    wrong_v1_input.extend_from_slice(payload);
    let wrong_v1_sig = format!("{}\n", hex_encode(&v1_key.sign(&wrong_v1_input).to_bytes()));
    assert!(
      verify_revocations_v1(
        payload,
        wrong_v1_sig.as_bytes(),
        std::slice::from_ref(&v1_pub)
      )
      .is_err()
    );

    let wrong_v2_env = sign_hybrid_v2(HybridDomain::Catalog, payload, &v2_key).unwrap();
    let wrong_v2_sig = serde_json::to_vec(&wrong_v2_env).unwrap();
    assert!(
      verify_revocations_v2(
        payload,
        &wrong_v2_sig,
        std::slice::from_ref(v2_key.public_key())
      )
      .is_err()
    );

    // Anti-downgrade: DualTransition rejects bad v2 even if v1 is valid
    let err = verify_revocations_with_policy(
      payload,
      Some(&v1_sig),
      Some(&wrong_v2_sig),
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    )
    .unwrap_err();
    assert!(matches!(err, RevocationError::SignatureRejected(_)));

    // HybridV2Required rejects v1-only
    let err_v2_req = verify_revocations_with_policy(
      payload,
      Some(&v1_sig),
      None,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
    )
    .unwrap_err();
    assert!(matches!(err_v2_req, RevocationError::SignatureRejected(_)));
  }

  #[test]
  fn load_verified_revocations_from_cache_dir_enforces_sig_bounds_symlink_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex_encode(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("rev-cache-v2").unwrap();
    let policy = SignatureVerificationPolicy::HybridV2Required;

    // 1. Missing revocations.json -> returns compiled-in floor cleanly.
    let missing_res = load_verified_revocations_from_cache_dir(
      &cache_dir,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      policy,
      None,
      Some(1_797_200_000),
    )
    .unwrap();
    assert_eq!(missing_res.revoked_packages.len(), 22);

    // 2. Present revocations.json WITHOUT signature fails closed.
    let remote = serde_json::json!({
      "schema_version": 1,
      "sequence": 5,
      "issued_at": "2026-12-13T00:00:00Z",
      "expires_at": "2027-12-13T00:00:00Z",
      "revoked_content_hashes": ["sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"],
      "revoked_packages": [{
        "package_id": "com.example.remote-bad",
        "versions": ["1.2.3"],
        "reason": "remote emergency revocation"
      }]
    });
    let remote_bytes = serde_json::to_vec(&remote).unwrap();
    std::fs::write(cache_dir.join("revocations.json"), &remote_bytes).unwrap();
    assert!(matches!(
      load_verified_revocations_from_cache_dir(
        &cache_dir,
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        policy,
        None,
        Some(1_797_200_000),
      ),
      Err(RevocationError::SignatureRejected(_))
    ));

    // 3. Valid v2 signature -> returns monotonic union (22 compiled-in + 1 remote = 23).
    let sig_v2 = sign_hybrid_v2(HybridDomain::Revocations, &remote_bytes, &v2_key).unwrap();
    std::fs::write(
      cache_dir.join("revocations.json.sig"),
      sign_v1_revocations(&remote_bytes, &v1_key),
    )
    .unwrap();
    std::fs::write(
      cache_dir.join("revocations.json.sig.v2"),
      serde_json::to_vec(&sig_v2).unwrap(),
    )
    .unwrap();

    let merged = load_verified_revocations_from_cache_dir(
      &cache_dir,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      policy,
      Some(5),
      Some(1_797_200_000),
    )
    .unwrap();
    assert_eq!(merged.sequence, 5);
    assert_eq!(merged.revoked_packages.len(), 23);
    assert!(
      merged
        .check_package("com.example.remote-bad", "1.2.3", None, None)
        .is_some()
    );
    // Compiled-in floor is preserved even though remote JSON did not repeat it.
    assert!(
      merged
        .check_package(
          "com.justfixit.macos.security.check-sip",
          "1.0.0",
          None,
          None
        )
        .is_some()
    );

    // 4. Rollback sequence (< min_sequence 6) fails closed.
    assert!(matches!(
      load_verified_revocations_from_cache_dir(
        &cache_dir,
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        policy,
        Some(6),
        Some(1_797_200_000),
      ),
      Err(RevocationError::RollbackRejected {
        received: 5,
        last_accepted: 6
      })
    ));

    // 5. Expired manifest fails closed.
    assert!(matches!(
      load_verified_revocations_from_cache_dir(
        &cache_dir,
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        policy,
        Some(5),
        Some(1_893_456_000), // 2030-01-01 > 2027-12-13
      ),
      Err(RevocationError::Expired(_))
    ));

    // 6. Symlinked revocations.json fails closed.
    #[cfg(unix)]
    {
      let link_target = tmp.path().join("target.json");
      std::fs::write(&link_target, &remote_bytes).unwrap();
      std::fs::remove_file(cache_dir.join("revocations.json")).unwrap();
      std::os::unix::fs::symlink(&link_target, cache_dir.join("revocations.json")).unwrap();
      assert!(matches!(
        load_verified_revocations_from_cache_dir(
          &cache_dir,
          std::slice::from_ref(&v1_pub),
          std::slice::from_ref(v2_key.public_key()),
          policy,
          None,
          None,
        ),
        Err(RevocationError::UnsafeFile(_))
      ));
    }
  }

  #[test]
  fn monotonic_union_with_kill_switch_and_rollback_protection() {
    let floor = builtin_revocation_manifest().unwrap();
    let ks_merged = floor.merge_kill_switch_packages(&[
      KillSwitchRevokedPackage {
        package_id: "com.acme.killswitch".into(),
        versions: vec!["1.0.0".into()],
        reason: "emergency kill switch".into(),
      },
      // Narrower entry for an existing floor package must NOT weaken floor versions/hash.
      KillSwitchRevokedPackage {
        package_id: "com.justfixit.macos.security.check-sip".into(),
        versions: vec!["9.9.9".into()],
        reason: "attempt to narrow".into(),
      },
    ]);

    assert!(
      ks_merged
        .check_package("com.acme.killswitch", "1.0.0", None, None)
        .is_some()
    );
    assert!(
      ks_merged
        .check_package(
          "com.justfixit.macos.security.check-sip",
          "1.0.0",
          None,
          None
        )
        .is_some()
    );
    assert!(
      ks_merged
        .check_package(
          "com.justfixit.macos.security.check-sip",
          "9.9.9",
          None,
          None
        )
        .is_some()
    );

    // merge_monotonic rejects lower sequence
    let seq10 = RevocationManifest {
      schema_version: 1,
      sequence: 10,
      issued_at: "2026-12-13T00:00:00Z".into(),
      expires_at: None,
      revoked_content_hashes: Vec::new(),
      revoked_packages: Vec::new(),
    };
    let seq9 = RevocationManifest {
      sequence: 9,
      ..seq10.clone()
    };
    assert!(matches!(
      seq10.merge_monotonic(&seq9),
      Err(RevocationError::RollbackRejected {
        received: 9,
        last_accepted: 10
      })
    ));
  }

  #[test]
  fn check_package_value_revocation_recomputes_canonical_hashes_for_v2_only_packages() {
    let body = serde_json::json!({
      "package_id": "com.example.renamed.v2",
      "version": "2.0.0",
      "jfx_version": "1.0"
    });
    let expected_sha256 = crate::canonical::recompute_content_hash(&body).unwrap();
    let manifest = RevocationManifest {
      schema_version: 1,
      sequence: 1,
      issued_at: "2026-12-13T00:00:00Z".into(),
      expires_at: None,
      revoked_content_hashes: vec![expected_sha256],
      revoked_packages: Vec::new(),
    };

    // v2-only package omits `signatures.content_hash` -> recomputed canonical SHA-256 still triggers revocation.
    let mut v2_only = body;
    v2_only.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "content_hash_sha384": crate::canonical::recompute_content_hash_sha384(&serde_json::json!({
          "package_id": "com.example.renamed.v2",
          "version": "2.0.0",
          "jfx_version": "1.0"
        })).unwrap(),
      }),
    );
    let hit = check_package_value_revocation(&manifest, &v2_only);
    assert!(
      hit.is_some(),
      "v2-only package must match recomputed SHA-256 revocation"
    );
  }
}
