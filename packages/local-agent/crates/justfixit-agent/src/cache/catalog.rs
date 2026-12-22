//! Catalog index for JFX packages — load, save, verify detached Ed25519
//! signatures, and query `catalog.json` (ADR-018).

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::HashMap;
use std::path::Path;

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON error: {0}")]
  Json(#[from] serde_json::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogSecurityError {
  #[error("no trusted Ed25519 public keys configured")]
  NoTrustedKeys,

  #[error("invalid catalog signature format: {0}")]
  InvalidSignatureFormat(String),

  #[error("catalog Ed25519 signature verification failed against all trusted keys")]
  InvalidSignature,

  #[error("catalog rollback rejected: sequence {received} < last accepted {last_accepted}")]
  RollbackRejected { received: u64, last_accepted: u64 },

  #[error("catalog sequence {sequence} is quarantined after repeated boot failures")]
  QuarantinedSequence { sequence: u64 },

  #[error("catalog expired at {expires_at}")]
  CatalogExpired { expires_at: String },

  #[error("invalid expires_at timestamp: {0}")]
  InvalidExpiration(String),
}

// ---------------------------------------------------------------------------
// Resilience metadata types (ADR-018)
// ---------------------------------------------------------------------------

/// Staged rollout ring hierarchy (`Canary` < `EarlyAccess` < `Production`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RolloutRing {
  Canary = 0,
  EarlyAccess = 1,
  #[default]
  Production = 2,
}

impl RolloutRing {
  pub fn parse(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "canary" => Some(Self::Canary),
      "early_access" | "early-access" | "beta" => Some(Self::EarlyAccess),
      "production" | "prod" | "stable" => Some(Self::Production),
      _ => None,
    }
  }
}

/// Staged canary/ring rollout policy embedded in `catalog.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutPolicy {
  #[serde(default)]
  pub ring: RolloutRing,
  /// Percentage (`0..=100`) of eligible devices in the target ring that should
  /// accept this catalog generation.
  #[serde(default = "default_rollout_percentage")]
  pub percentage: u8,
  /// Advisory minimum soak window (hours) before promoting to the next ring.
  #[serde(default)]
  pub min_soak_hours: u32,
}

fn default_rollout_percentage() -> u8 {
  100
}

impl Default for RolloutPolicy {
  fn default() -> Self {
    Self {
      ring: RolloutRing::Production,
      percentage: 100,
      min_soak_hours: 0,
    }
  }
}

/// A revoked package entry inside `catalog.json`'s signed kill switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedPackage {
  pub package_id: String,
  /// Empty list revokes ALL versions of `package_id`; non-empty revokes only
  /// the listed exact versions.
  #[serde(default)]
  pub versions: Vec<String>,
  #[serde(default)]
  pub reason: String,
}

/// Remote emergency kill switch & revocation list embedded in `catalog.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitch {
  /// Global emergency brake halting automatic/background fix execution.
  #[serde(default)]
  pub halt_all_auto_fixes: bool,
  /// Freezes new package downloads while still persisting revocations and
  /// keeping the Last-Known-Good generation intact.
  #[serde(default)]
  pub halt_catalog_sync: bool,
  /// Packages revoked from sync, cache, index, and execution.
  #[serde(default)]
  pub revoked_packages: Vec<RevokedPackage>,
  /// Signature pack IDs revoked from active loading.
  #[serde(default)]
  pub revoked_signature_packs: Vec<String>,
}

impl KillSwitch {
  /// Returns the revocation reason if `(package_id, version)` is revoked.
  pub fn revocation_reason(&self, package_id: &str, version: &str) -> Option<&str> {
    for entry in &self.revoked_packages {
      if entry.package_id == package_id
        && (entry.versions.is_empty() || entry.versions.iter().any(|v| v == version))
      {
        return Some(if entry.reason.is_empty() {
          "revoked by signed catalog kill switch"
        } else {
          entry.reason.as_str()
        });
      }
    }
    None
  }

  /// Returns `true` if `(package_id, version)` is revoked.
  pub fn is_package_revoked(&self, package_id: &str, version: &str) -> bool {
    self.revocation_reason(package_id, version).is_some()
  }

  /// Returns `true` if `pack_id` (optionally scoped to `version`) is revoked
  /// by `revoked_signature_packs` (matching either exact `pack_id` for all
  /// versions or `pack_id@version`).
  pub fn is_signature_pack_version_revoked(&self, pack_id: &str, version: Option<&str>) -> bool {
    self.revoked_signature_packs.iter().any(|entry| {
      let trimmed = entry.trim();
      if trimmed == pack_id {
        return true;
      }
      if let Some(ver) = version
        && let Some((rev_id, rev_ver)) = trimmed.split_once('@')
      {
        return rev_id == pack_id && rev_ver == ver;
      }
      false
    })
  }

  /// Returns `true` if `pack_id` is revoked across all versions.
  pub fn is_signature_pack_revoked(&self, pack_id: &str) -> bool {
    self.is_signature_pack_version_revoked(pack_id, None)
  }

  /// Return a monotonically strengthened union of `self` and `incoming`.
  ///
  /// Used on equal-sequence catalog refreshes (`catalog.sequence <= last_verified_sequence`)
  /// so a replayed or co-sequenced catalog can add new emergency halts or revocations
  /// without ever clearing or weakening a persisted kill switch.
  pub fn merge_strengthened(&self, incoming: &Self) -> Self {
    let mut merged_packages = self.revoked_packages.clone();
    for inc in &incoming.revoked_packages {
      if let Some(existing) = merged_packages
        .iter_mut()
        .find(|entry| entry.package_id == inc.package_id)
      {
        if existing.versions.is_empty() {
          // Existing entry already revokes all versions; never narrow it.
          if existing.reason.is_empty() && !inc.reason.is_empty() {
            existing.reason.clone_from(&inc.reason);
          }
        } else if inc.versions.is_empty() {
          // Incoming all-versions revocation dominates specific-version entries.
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
      } else {
        merged_packages.push(inc.clone());
      }
    }

    let mut merged_packs = self.revoked_signature_packs.clone();
    for pack_id in &incoming.revoked_signature_packs {
      if !merged_packs.iter().any(|id| id == pack_id) {
        merged_packs.push(pack_id.clone());
      }
    }

    Self {
      halt_all_auto_fixes: self.halt_all_auto_fixes || incoming.halt_all_auto_fixes,
      halt_catalog_sync: self.halt_catalog_sync || incoming.halt_catalog_sync,
      revoked_packages: merged_packages,
      revoked_signature_packs: merged_packs,
    }
  }
}

/// Metadata for a signed, compressed detection/annoyware signature pack
/// (`.jfxsig.gz`) advertised in `catalog.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePackEntry {
  pub version: String,
  /// `sha256:<hex>` of the raw compressed `.jfxsig.gz` bytes.
  pub hash: String,
  pub size_bytes: u64,
  /// Wire format identifier (currently `"jfxsig-v1"`).
  #[serde(default = "default_signature_pack_format")]
  pub format: String,
  #[serde(default = "default_min_agent")]
  pub min_agent: String,
  #[serde(default)]
  pub ring: RolloutRing,
}

fn default_signature_pack_format() -> String {
  "jfxsig-v1".to_string()
}

fn default_min_agent() -> String {
  "0.1.0".to_string()
}

// ---------------------------------------------------------------------------
// Core Catalog Data Types
// ---------------------------------------------------------------------------

/// Top-level catalog index, mirroring `catalog.json` on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
  pub version: u32,
  pub updated_at: String,
  /// Monotonically increasing anti-rollback sequence number (ADR-018).
  #[serde(default)]
  pub sequence: u64,
  /// Optional RFC 3339 freshness deadline (TUF freeze-attack defense).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<String>,
  /// Signed remote kill switch and revocation list.
  #[serde(default)]
  pub kill_switch: KillSwitch,
  /// Staged canary/ring rollout policy.
  #[serde(default)]
  pub rollout: RolloutPolicy,
  /// Signed compressed detection/annoyware signature packs.
  #[serde(default, skip_serializing_if = "HashMap::is_empty")]
  pub signature_packs: HashMap<String, SignaturePackEntry>,
  pub packages: HashMap<String, CatalogEntry>,
}

/// Metadata for a single package in the catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
  pub latest: String,
  pub tier: u8,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub vendor: Option<String>,
  pub versions: HashMap<String, VersionEntry>,
}

/// Metadata for a single version of a package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionEntry {
  pub hash: String,
  pub size_kb: u32,
  pub platforms: Vec<String>,
  /// SRCH-04: CPU architectures this build targets (e.g. `x86_64`, `aarch64`).
  /// An empty set means "any architecture".
  #[serde(default)]
  pub arch: Vec<String>,
  pub min_agent: String,
}

// ---------------------------------------------------------------------------
// Detached Ed25519 Signature Verification (ADR-018)
// ---------------------------------------------------------------------------

/// Domain-separation prefix signed immediately ahead of raw `catalog.json` bytes
/// in v1 catalogs (`justfixit-catalog-v1\n || payload_bytes`) so catalog signatures
/// can never collide with signature packs or JFX packages under the shared Ed25519
/// root key.
pub const CATALOG_SIG_DOMAIN: &[u8] = b"justfixit-catalog-v1\n";

/// Domain-separation prefix signed immediately ahead of the raw 48-byte `SHA-384`
/// digest of `catalog.json` in v2 / self-hosted Cloud CE catalogs
/// (`justfixit-catalog-v2\n || SHA384(payload_bytes)`).
pub const CATALOG_SIG_DOMAIN_V2: &[u8] = b"justfixit-catalog-v2\n";

fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
  let clean = hex_str.trim();
  if clean.len() != N * 2 {
    return Err(format!("expected {} hex chars, got {}", N * 2, clean.len()));
  }
  let mut out = [0u8; N];
  for (i, chunk) in clean.as_bytes().chunks_exact(2).enumerate() {
    let hi = (chunk[0] as char)
      .to_digit(16)
      .ok_or_else(|| format!("invalid hex byte at offset {}", i * 2))?;
    let lo = (chunk[1] as char)
      .to_digit(16)
      .ok_or_else(|| format!("invalid hex byte at offset {}", i * 2 + 1))?;
    out[i] = ((hi << 4) | lo) as u8;
  }
  Ok(out)
}

/// Parse a detached Ed25519 signature file: supports either raw 64-byte binary
/// signatures (raw `openssl pkeyutl -sign -rawin` output) or 128-character
/// hex-encoded text with optional surrounding whitespace.
fn parse_detached_ed25519_sig(sig_bytes: &[u8]) -> Result<Signature, CatalogSecurityError> {
  if sig_bytes.len() == 64 {
    let arr: [u8; 64] = sig_bytes.try_into().expect("length checked to be 64");
    return Ok(Signature::from_bytes(&arr));
  }
  if let Ok(text) = std::str::from_utf8(sig_bytes) {
    let trimmed = text.trim();
    if trimmed.len() == 128 {
      let arr =
        decode_hex_fixed::<64>(trimmed).map_err(CatalogSecurityError::InvalidSignatureFormat)?;
      return Ok(Signature::from_bytes(&arr));
    }
  }
  Err(CatalogSecurityError::InvalidSignatureFormat(format!(
    "expected 64 raw bytes or 128 hex chars, got {} bytes",
    sig_bytes.len()
  )))
}

/// Verify `domain || payload_bytes` against a detached Ed25519 signature
/// (`sig_bytes`) using a key-rotation set of trusted 64-hex Ed25519 public keys.
///
/// Uses `VerifyingKey::verify_strict` to reject malleable/small-order signatures.
/// Returns the matching trusted public key hex string on success.
pub(crate) fn verify_domain_separated_signature(
  domain: &[u8],
  payload_bytes: &[u8],
  sig_bytes: &[u8],
  trusted_pubkeys_hex: &[String],
) -> Result<String, CatalogSecurityError> {
  if trusted_pubkeys_hex.is_empty() {
    return Err(CatalogSecurityError::NoTrustedKeys);
  }
  let signature = parse_detached_ed25519_sig(sig_bytes)?;

  let mut signed_payload = Vec::with_capacity(domain.len().saturating_add(payload_bytes.len()));
  signed_payload.extend_from_slice(domain);
  signed_payload.extend_from_slice(payload_bytes);

  let mut any_valid_key = false;
  for pk_hex in trusted_pubkeys_hex {
    let Ok(pk_bytes) = decode_hex_fixed::<32>(pk_hex) else {
      tracing::warn!(
        key_len = pk_hex.trim().len(),
        "ignoring malformed trusted Ed25519 public key hex entry"
      );
      continue;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
      tracing::warn!("ignoring invalid Ed25519 public key bytes in trusted key set");
      continue;
    };
    any_valid_key = true;
    if verifying_key
      .verify_strict(&signed_payload, &signature)
      .is_ok()
    {
      return Ok(pk_hex.trim().to_ascii_lowercase());
    }
  }

  if !any_valid_key {
    return Err(CatalogSecurityError::NoTrustedKeys);
  }
  Err(CatalogSecurityError::InvalidSignature)
}

/// Verify `catalog.json` bytes against a detached Ed25519 signature (`sig_bytes`)
/// using a key-rotation set of trusted 64-hex Ed25519 public keys.
///
/// Accepts BOTH explicit catalog domain-separated Ed25519 formats:
/// - v2 / Cloud CE: `CATALOG_SIG_DOMAIN_V2 || SHA384(payload_bytes)`
///   (`b"justfixit-catalog-v2\n"` + raw 48-byte SHA-384 digest)
/// - v1 (legacy official CDN): `CATALOG_SIG_DOMAIN || payload_bytes`
///   (`b"justfixit-catalog-v1\n"` + raw `catalog.json` bytes)
///
/// Uses `VerifyingKey::verify_strict` to reject malleable/small-order signatures
/// and fails closed on raw/undomained or cross-domain signatures (such as
/// `justfixit-sigpack-v1\n`, `justfixit-sigpack-v2\n`, or `justfixit-jfx-v2\n`).
/// Returns the matching trusted public key hex string on success.
pub fn verify_catalog_signature(
  payload_bytes: &[u8],
  sig_bytes: &[u8],
  trusted_pubkeys_hex: &[String],
) -> Result<String, CatalogSecurityError> {
  if trusted_pubkeys_hex.is_empty() {
    return Err(CatalogSecurityError::NoTrustedKeys);
  }
  let signature = parse_detached_ed25519_sig(sig_bytes)?;

  let sha384_digest = Sha384::digest(payload_bytes);
  let mut signed_v2 = Vec::with_capacity(CATALOG_SIG_DOMAIN_V2.len() + sha384_digest.len());
  signed_v2.extend_from_slice(CATALOG_SIG_DOMAIN_V2);
  signed_v2.extend_from_slice(&sha384_digest);

  let mut signed_v1 =
    Vec::with_capacity(CATALOG_SIG_DOMAIN.len().saturating_add(payload_bytes.len()));
  signed_v1.extend_from_slice(CATALOG_SIG_DOMAIN);
  signed_v1.extend_from_slice(payload_bytes);

  let mut any_valid_key = false;
  for pk_hex in trusted_pubkeys_hex {
    let Ok(pk_bytes) = decode_hex_fixed::<32>(pk_hex) else {
      tracing::warn!(
        key_len = pk_hex.trim().len(),
        "ignoring malformed trusted Ed25519 public key hex entry"
      );
      continue;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
      tracing::warn!("ignoring invalid Ed25519 public key bytes in trusted key set");
      continue;
    };
    any_valid_key = true;
    if verifying_key.verify_strict(&signed_v2, &signature).is_ok()
      || verifying_key.verify_strict(&signed_v1, &signature).is_ok()
    {
      return Ok(pk_hex.trim().to_ascii_lowercase());
    }
  }

  if !any_valid_key {
    return Err(CatalogSecurityError::NoTrustedKeys);
  }
  Err(CatalogSecurityError::InvalidSignature)
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

impl Catalog {
  /// Create an empty catalog with schema version 1.
  pub fn empty() -> Self {
    Self {
      version: 1,
      updated_at: chrono::Utc::now().to_rfc3339(),
      sequence: 0,
      expires_at: None,
      kill_switch: KillSwitch::default(),
      rollout: RolloutPolicy::default(),
      signature_packs: HashMap::new(),
      packages: HashMap::new(),
    }
  }

  /// Load a catalog from a JSON file on disk, refusing symlinks (including
  /// dangling symlinks) and capping file size to 16 MiB.
  ///
  /// Returns an empty catalog ONLY if the file truly does not exist (`NotFound`).
  pub fn load(path: &Path) -> Result<Self, CatalogError> {
    use std::io::Read;
    const MAX_CATALOG_FILE_BYTES: u64 = 16 * 1024 * 1024;

    match std::fs::symlink_metadata(path) {
      Ok(meta) => {
        if meta.file_type().is_symlink() {
          return Err(CatalogError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to load symlinked catalog at {}", path.display()),
          )));
        }
        if !meta.file_type().is_file() {
          return Err(CatalogError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("catalog path is not a regular file: {}", path.display()),
          )));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
      Err(e) => return Err(CatalogError::Io(e)),
    }

    let mut opts = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      opts.read(true).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::OpenOptionsExt;
      const FILE_GENERIC_READ: u32 = 0x0012_0089;
      const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
      opts
        .access_mode(FILE_GENERIC_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    {
      opts.read(true);
    }
    let file = match opts.open(path) {
      Ok(f) => f,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
      Err(e) => return Err(CatalogError::Io(e)),
    };
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(CatalogError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          format!(
            "refusing to load NTFS reparse-point catalog at {}",
            path.display()
          ),
        )));
      }
    }
    if !meta.is_file() {
      return Err(CatalogError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("catalog path is not a regular file: {}", path.display()),
      )));
    }
    if meta.len() > MAX_CATALOG_FILE_BYTES {
      return Err(CatalogError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("catalog file exceeds maximum size ({MAX_CATALOG_FILE_BYTES} bytes)"),
      )));
    }

    let mut buf = Vec::new();
    file
      .take(MAX_CATALOG_FILE_BYTES + 1)
      .read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_CATALOG_FILE_BYTES {
      return Err(CatalogError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("catalog file exceeds maximum size ({MAX_CATALOG_FILE_BYTES} bytes)"),
      )));
    }

    let catalog: Self = serde_json::from_slice(&buf)?;
    Ok(catalog)
  }

  /// Serialize and atomically write the catalog to a JSON file, refusing symlinks.
  pub fn save(&self, path: &Path) -> Result<(), CatalogError> {
    let json = serde_json::to_string_pretty(self)?;
    super::resilience::atomic_write_checked(path, json.as_bytes()).map_err(|e| match e {
      super::resilience::ResilienceError::Io(io_err) => CatalogError::Io(io_err),
      other => CatalogError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        other.to_string(),
      )),
    })?;
    Ok(())
  }

  /// Look up a package by its fully-qualified ID.
  pub fn get_package(&self, id: &str) -> Option<&CatalogEntry> {
    self.packages.get(id)
  }

  /// List all package IDs in the catalog.
  pub fn list_packages(&self) -> Vec<&str> {
    self.packages.keys().map(|s| s.as_str()).collect()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sample_catalog() -> Catalog {
    let mut versions = HashMap::new();
    versions.insert(
      "1.0.0".to_string(),
      VersionEntry {
        hash: "sha256:abc123".to_string(),
        size_kb: 12,
        platforms: vec!["windows".to_string()],
        arch: Vec::new(),
        min_agent: "0.1.0".to_string(),
      },
    );
    versions.insert(
      "1.1.0".to_string(),
      VersionEntry {
        hash: "sha256:def456".to_string(),
        size_kb: 14,
        platforms: vec!["windows".to_string()],
        arch: Vec::new(),
        min_agent: "0.1.0".to_string(),
      },
    );

    let mut packages = HashMap::new();
    packages.insert(
      "com.microsoft.windows-update.reset".to_string(),
      CatalogEntry {
        latest: "1.1.0".to_string(),
        tier: 1,
        vendor: Some("Microsoft Corporation".to_string()),
        versions,
      },
    );

    Catalog {
      version: 1,
      updated_at: "2026-03-19T14:30:00Z".to_string(),
      sequence: 42,
      expires_at: Some("2027-01-01T00:00:00Z".to_string()),
      kill_switch: KillSwitch::default(),
      rollout: RolloutPolicy::default(),
      signature_packs: HashMap::new(),
      packages,
    }
  }

  #[test]
  fn load_save_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catalog.json");

    let original = sample_catalog();
    original.save(&path).unwrap();

    let loaded = Catalog::load(&path).unwrap();
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.sequence, 42);
    assert_eq!(loaded.rollout.ring, RolloutRing::Production);
    assert_eq!(loaded.rollout.percentage, 100);
    assert_eq!(loaded.packages.len(), 1);

    let entry = loaded
      .get_package("com.microsoft.windows-update.reset")
      .unwrap();
    assert_eq!(entry.latest, "1.1.0");
    assert_eq!(entry.tier, 1);
    assert_eq!(entry.vendor.as_deref(), Some("Microsoft Corporation"));
    assert_eq!(entry.versions.len(), 2);
    assert_eq!(entry.versions["1.0.0"].hash, "sha256:abc123");
    assert_eq!(entry.versions["1.1.0"].size_kb, 14);
  }

  #[test]
  fn legacy_v1_catalog_deserializes_with_safe_resilience_defaults() {
    let raw = r#"{"version":1,"updated_at":"2026-03-19T14:30:00Z","packages":{}}"#;
    let catalog: Catalog = serde_json::from_str(raw).unwrap();
    assert_eq!(catalog.sequence, 0);
    assert!(catalog.expires_at.is_none());
    assert!(!catalog.kill_switch.halt_all_auto_fixes);
    assert!(!catalog.kill_switch.halt_catalog_sync);
    assert!(catalog.kill_switch.revoked_packages.is_empty());
    assert_eq!(catalog.rollout.ring, RolloutRing::Production);
    assert_eq!(catalog.rollout.percentage, 100);
    assert!(catalog.signature_packs.is_empty());
  }

  fn sign_with_domain(key: &SigningKey, domain: &[u8], payload: &[u8]) -> [u8; 64] {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    key.sign(&msg).to_bytes()
  }

  #[test]
  fn verify_catalog_signature_accepts_hex_and_raw_and_key_rotation() {
    let primary = SigningKey::generate(&mut OsRng);
    let rotated = SigningKey::generate(&mut OsRng);
    let pk_primary = hex(&primary.verifying_key().to_bytes());
    let pk_rotated = hex(&rotated.verifying_key().to_bytes());

    let payload =
      br#"{"version":1,"sequence":7,"updated_at":"2026-12-05T00:00:00Z","packages":{}}"#;
    let sig_raw = sign_with_domain(&rotated, CATALOG_SIG_DOMAIN, payload);
    let sig_hex = format!("{}\n", hex(&sig_raw));

    // Hex signature verified against rotated key in key set
    let matched = verify_catalog_signature(
      payload,
      sig_hex.as_bytes(),
      &[pk_primary.clone(), pk_rotated.clone()],
    )
    .unwrap();
    assert_eq!(matched, pk_rotated);

    // Raw 64-byte signature also verifies
    let matched_raw =
      verify_catalog_signature(payload, &sig_raw, std::slice::from_ref(&pk_rotated)).unwrap();
    assert_eq!(matched_raw, pk_rotated);

    // Tampered payload rejected
    let err =
      verify_catalog_signature(b"{}", sig_hex.as_bytes(), std::slice::from_ref(&pk_rotated))
        .unwrap_err();
    assert!(matches!(err, CatalogSecurityError::InvalidSignature));

    // Untrusted key rejected
    let err_key = verify_catalog_signature(payload, &sig_raw, &[pk_primary]).unwrap_err();
    assert!(matches!(err_key, CatalogSecurityError::InvalidSignature));

    // Empty key set fails closed
    let err_empty = verify_catalog_signature(payload, &sig_raw, &[]).unwrap_err();
    assert!(matches!(err_empty, CatalogSecurityError::NoTrustedKeys));
  }

  #[test]
  fn verify_catalog_signature_rejects_raw_and_cross_domain_signatures() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let payload =
      br#"{"version":1,"sequence":9,"updated_at":"2026-12-06T00:00:00Z","packages":{}}"#;

    // Raw-bytes signature without domain prefix MUST fail closed
    let raw_sig = key.sign(payload).to_bytes();
    assert!(matches!(
      verify_catalog_signature(payload, &raw_sig, std::slice::from_ref(&pk)),
      Err(CatalogSecurityError::InvalidSignature)
    ));

    // Signature created under the signature-pack domain MUST fail closed for catalogs
    let wrong_domain_sig =
      sign_with_domain(&key, super::super::resilience::SIGPACK_SIG_DOMAIN, payload);
    assert!(matches!(
      verify_catalog_signature(payload, &wrong_domain_sig, std::slice::from_ref(&pk)),
      Err(CatalogSecurityError::InvalidSignature)
    ));

    // Cross-domain v2 SHA-384 signatures (`justfixit-jfx-v2\n`, `justfixit-sigpack-v2\n`)
    // and undomained raw SHA-384 digest signatures MUST fail closed for catalogs.
    let digest = Sha384::digest(payload);
    let raw_digest_sig = key.sign(&digest).to_bytes();
    assert!(matches!(
      verify_catalog_signature(payload, &raw_digest_sig, std::slice::from_ref(&pk)),
      Err(CatalogSecurityError::InvalidSignature)
    ));
    let jfx_v2_sig = sign_with_domain(&key, b"justfixit-jfx-v2\n", &digest);
    assert!(matches!(
      verify_catalog_signature(payload, &jfx_v2_sig, std::slice::from_ref(&pk)),
      Err(CatalogSecurityError::InvalidSignature)
    ));
    let sigpack_v2_sig = sign_with_domain(&key, b"justfixit-sigpack-v2\n", &digest);
    assert!(matches!(
      verify_catalog_signature(payload, &sigpack_v2_sig, std::slice::from_ref(&pk)),
      Err(CatalogSecurityError::InvalidSignature)
    ));
  }

  #[test]
  fn verify_catalog_signature_accepts_cloud_ce_v2_sha384_domain_format() {
    // Deterministic keypair and exact Cloud CE signing scheme:
    // `justfixit-catalog-v2\n || SHA384(catalog_bytes)`.
    let key = SigningKey::from_bytes(&[0x7au8; 32]);
    let pk = hex(&key.verifying_key().to_bytes());
    let payload = br#"{"version":2,"digest_alg":"sha384","sequence":1,"updated_at":"2026-12-12T00:00:00.000Z","expires_at":"2027-01-11T00:00:00.000Z","packages":{}}
"#;

    let digest = Sha384::digest(payload);
    let sig_raw = sign_with_domain(&key, CATALOG_SIG_DOMAIN_V2, &digest);
    let sig_hex = format!("{}\n", hex(&sig_raw));

    // Golden cross-compatibility vector produced by `@justfixit/cloud-ce`
    // `signArtifactBytes(payload, privPem, "catalog")` for seed `[0x7a; 32]`:
    assert_eq!(
      pk,
      "ba42458e83ba7926ba8b8f3e9ab9caaf0f1c4918dda8c551084f7aeb1065b74b"
    );
    assert_eq!(
      sig_hex.trim(),
      "3decaac0d47186e8d547fd998a9f68bd7c2312af23266ab1d224a7cb8343cca40d405a9d69af75c0dc90c06000e2a2ef3d6f1372cb0d31f124925f5b4ff20708"
    );

    // Hex-encoded detached signature verifies (matches `catalog.json.sig` from Cloud CE)
    let matched =
      verify_catalog_signature(payload, sig_hex.as_bytes(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(matched, pk);

    // Raw 64-byte detached signature also verifies
    let matched_raw =
      verify_catalog_signature(payload, &sig_raw, std::slice::from_ref(&pk)).unwrap();
    assert_eq!(matched_raw, pk);

    // Tampering a single byte invalidates the SHA-384 pre-hash signature
    let mut tampered = payload.to_vec();
    tampered[0] = b' ';
    assert!(matches!(
      verify_catalog_signature(&tampered, sig_hex.as_bytes(), std::slice::from_ref(&pk)),
      Err(CatalogSecurityError::InvalidSignature)
    ));
  }

  #[test]
  fn kill_switch_merge_strengthened_never_weakens_active_halts_or_revocations() {
    let existing = KillSwitch {
      halt_all_auto_fixes: true,
      halt_catalog_sync: true,
      revoked_packages: vec![
        RevokedPackage {
          package_id: "com.acme.all".into(),
          versions: vec![],
          reason: "critical".into(),
        },
        RevokedPackage {
          package_id: "com.acme.partial".into(),
          versions: vec!["1.0.0".into()],
          reason: "regression".into(),
        },
      ],
      revoked_signature_packs: vec!["pack-1".into()],
    };

    // An empty/relaxed incoming kill switch cannot clear anything
    let cleared = KillSwitch::default();
    let merged_relaxed = existing.merge_strengthened(&cleared);
    assert_eq!(merged_relaxed, existing);

    // An incoming kill switch can union additional versions, upgrade to all-versions, and add packs
    let stronger = KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![
        RevokedPackage {
          package_id: "com.acme.all".into(),
          versions: vec!["1.0.0".into()],
          reason: "narrower attempt".into(),
        },
        RevokedPackage {
          package_id: "com.acme.partial".into(),
          versions: vec!["1.1.0".into()],
          reason: "also broken".into(),
        },
        RevokedPackage {
          package_id: "com.acme.new".into(),
          versions: vec![],
          reason: "new recall".into(),
        },
      ],
      revoked_signature_packs: vec!["pack-1".into(), "pack-2".into()],
    };
    let merged = existing.merge_strengthened(&stronger);
    assert!(merged.halt_all_auto_fixes);
    assert!(merged.halt_catalog_sync);
    // All-versions revocation must NOT be narrowed to ["1.0.0"]
    assert!(merged.is_package_revoked("com.acme.all", "9.9.9"));
    // Specific versions are unioned
    assert!(merged.is_package_revoked("com.acme.partial", "1.0.0"));
    assert!(merged.is_package_revoked("com.acme.partial", "1.1.0"));
    assert!(!merged.is_package_revoked("com.acme.partial", "1.2.0"));
    // Newly added package & pack are present
    assert!(merged.is_package_revoked("com.acme.new", "0.1.0"));
    assert_eq!(merged.revoked_signature_packs, vec!["pack-1", "pack-2"]);
  }

  #[test]
  fn kill_switch_revocation_matching() {
    let ks = KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![
        RevokedPackage {
          package_id: "com.acme.all-bad".into(),
          versions: vec![],
          reason: "compromised".into(),
        },
        RevokedPackage {
          package_id: "com.acme.partial".into(),
          versions: vec!["1.2.0".into()],
          reason: "BSOD on Win11".into(),
        },
      ],
      revoked_signature_packs: vec!["pack-bad".into()],
    };

    assert_eq!(
      ks.revocation_reason("com.acme.all-bad", "0.9.0"),
      Some("compromised")
    );
    assert_eq!(
      ks.revocation_reason("com.acme.partial", "1.2.0"),
      Some("BSOD on Win11")
    );
    assert!(ks.revocation_reason("com.acme.partial", "1.2.1").is_none());
    assert!(ks.is_signature_pack_revoked("pack-bad"));
    assert!(!ks.is_signature_pack_revoked("pack-good"));
  }

  #[test]
  fn load_nonexistent_returns_empty() {
    let catalog = Catalog::load(Path::new("/nonexistent/catalog.json")).unwrap();
    assert_eq!(catalog.version, 1);
    assert!(catalog.packages.is_empty());
  }

  #[test]
  fn get_package_found() {
    let catalog = sample_catalog();
    let entry = catalog
      .get_package("com.microsoft.windows-update.reset")
      .unwrap();
    assert_eq!(entry.latest, "1.1.0");
  }

  #[test]
  fn get_package_not_found() {
    let catalog = sample_catalog();
    assert!(catalog.get_package("com.nonexistent.pkg").is_none());
  }

  #[test]
  fn list_packages() {
    let catalog = sample_catalog();
    let packages = catalog.list_packages();
    assert_eq!(packages.len(), 1);
    assert!(packages.contains(&"com.microsoft.windows-update.reset"));
  }

  #[test]
  fn empty_catalog() {
    let catalog = Catalog::empty();
    assert_eq!(catalog.version, 1);
    assert!(catalog.packages.is_empty());
    assert!(catalog.list_packages().is_empty());
  }

  #[test]
  fn save_creates_parent_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join("deep").join("catalog.json");

    let catalog = sample_catalog();
    catalog.save(&path).unwrap();

    assert!(path.exists());
    let loaded = Catalog::load(&path).unwrap();
    assert_eq!(loaded.packages.len(), 1);
  }

  #[test]
  fn version_entry_platforms() {
    let catalog = sample_catalog();
    let entry = catalog
      .get_package("com.microsoft.windows-update.reset")
      .unwrap();
    let v100 = &entry.versions["1.0.0"];
    assert_eq!(v100.platforms, vec!["windows"]);
    assert_eq!(v100.min_agent, "0.1.0");
  }
}
