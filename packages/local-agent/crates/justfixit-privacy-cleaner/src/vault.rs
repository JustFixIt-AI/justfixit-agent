//! AES-256-GCM encrypted quarantine vault with 30-day TTL janitor.
//!
//! Per §3.4 & OD-4 (`docs/plans/2026-05-25-privacy-cleaner.md`):
//! - Each quarantined file is encrypted with AES-256-GCM (`aes-gcm`) using a
//!   fresh random 96-bit nonce and its `vault_token` as associated data (AAD).
//! - The manifest (`manifest.enc`) is itself encrypted with the same key and
//!   maps `vault_token` → category + original path + `expires_at`.
//! - Optional Argon2id passphrase wrapping (`VaultKey::derive_with_passphrase`)
//!   is available as an opt-in advanced setting (off by default).
//! - `counts_only_summary()` exposes ONLY per-category counts and expiry
//!   metadata — never raw file names or paths.
//!
//! Security invariants:
//! - `QuarantineVault::open` rejects symlinks on `dir`/ancestors, verifies
//!   effective-UID ownership on Unix, and propagates `0o700` permission errors.
//! - `quarantine_file` and `quarantine_file_within` reject symlinks anywhere on
//!   the ancestor chain and cap reads at [`MAX_QUARANTINE_FILE_BYTES`] (256 MiB).
//! - `restore_file` and `restore_file_within` walk every existing ancestor
//!   BEFORE calling `create_dir_all` so a symlinked grandparent cannot redirect
//!   restored files outside the intended tree.

use crate::fs_guard::{
  PathGuardError, ensure_private_dir, is_symlink_or_reparse, read_regular_file_bounded,
  unlink_file_no_follow, verify_contained_no_symlinks, verify_no_symlinks_on_existing_ancestors,
};
use crate::types::ArtifactCategory;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default quarantine retention window (30 days, matches snapshot retention).
pub const DEFAULT_TTL_DAYS: i64 = 30;
/// Minimum allowed user-configured TTL (7 days).
pub const MIN_TTL_DAYS: i64 = 7;
/// Maximum allowed user-configured TTL (90 days).
pub const MAX_TTL_DAYS: i64 = 90;
/// Hard cap on any single file read into the quarantine vault (256 MiB).
pub const MAX_QUARANTINE_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Hard cap on encrypted manifest size (16 MiB).
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// AES-256-GCM framing overhead (12-byte nonce + 16-byte tag).
const AEAD_OVERHEAD_BYTES: u64 = 28;

const MANIFEST_FILE: &str = "manifest.enc";
const MANIFEST_AAD: &[u8] = b"justfixit-privacy-vault-manifest-v1";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
  #[error("io error: {0}")]
  Io(#[from] std::io::Error),
  #[error("encryption/decryption failed")]
  Crypto,
  #[error("key derivation failed: {0}")]
  Kdf(String),
  #[error("serialization error: {0}")]
  Serde(#[from] serde_json::Error),
  #[error("vault token not found: {0}")]
  NotFound(String),
  #[error("refusing to quarantine or restore symlink")]
  SymlinkRejected,
  #[error("path escapes authorized root directory")]
  OutsideRoot,
  #[error("refusing to access vault directory owned by another user")]
  OwnershipMismatch,
  #[error("file exceeds maximum quarantine size of {limit_bytes} bytes")]
  FileTooLarge { limit_bytes: u64 },
}

impl From<PathGuardError> for VaultError {
  fn from(err: PathGuardError) -> Self {
    match err {
      PathGuardError::SymlinkRejected => Self::SymlinkRejected,
      PathGuardError::OutsideRoot | PathGuardError::InvalidRoot => Self::OutsideRoot,
      PathGuardError::OwnershipMismatch => Self::OwnershipMismatch,
      PathGuardError::FileTooLarge { limit_bytes } => Self::FileTooLarge { limit_bytes },
      PathGuardError::NotRegularFile => Self::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "target is not a regular file",
      )),
      PathGuardError::Io(e) => Self::Io(e),
    }
  }
}

/// 256-bit symmetric master key for the quarantine vault, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; 32]);

impl std::fmt::Debug for VaultKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("VaultKey([REDACTED])")
  }
}

impl VaultKey {
  /// Construct from an existing 32-byte key (e.g. retrieved from OS Keychain / DPAPI).
  pub const fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(bytes)
  }

  /// Generate a fresh cryptographically secure random 256-bit key.
  pub fn generate() -> Self {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    Self(key)
  }

  /// Derive a wrapped 256-bit key from a base key + user passphrase using Argon2id
  /// (OD-4: optional "Stronger protection" mode, off by default).
  pub fn derive_with_passphrase(
    base_key: &Self,
    passphrase: &[u8],
    salt: &[u8; 16],
  ) -> Result<Self, VaultError> {
    let mut input = Vec::with_capacity(base_key.0.len() + passphrase.len());
    input.extend_from_slice(&base_key.0);
    input.extend_from_slice(passphrase);

    let mut derived = [0u8; 32];
    let res = Argon2::default().hash_password_into(&input, salt, &mut derived);
    input.zeroize();
    res.map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(Self(derived))
  }

  pub const fn as_bytes(&self) -> &[u8; 32] {
    &self.0
  }
}

/// Encrypted manifest record for a single quarantined file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
  pub token: String,
  pub category: ArtifactCategory,
  pub original_path: PathBuf,
  pub size_bytes: u64,
  pub quarantined_at: DateTime<Utc>,
  pub expires_at: DateTime<Utc>,
  pub snapshot_id: Option<String>,
}

/// Counts-only vault summary safe for default UI rendering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSummary {
  pub total_items: u64,
  pub counts_by_category: BTreeMap<ArtifactCategory, u64>,
  pub oldest_expiry: Option<DateTime<Utc>>,
}

/// Privacy-preserving metadata for a single non-expired quarantined entry.
///
/// Exposes only the opaque restore `token`, category, byte size, and
/// quarantine/expiry timestamps — never `original_path` or file names — so the
/// desktop UI can hydrate persistent Restore buttons across navigation and app
/// restarts without violating the counts-not-contents privacy invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryMeta {
  pub token: String,
  pub category: ArtifactCategory,
  pub size_bytes: u64,
  pub quarantined_at: DateTime<Utc>,
  pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultManifest {
  records: BTreeMap<String, QuarantineRecord>,
}

/// Encrypted on-disk quarantine vault.
#[derive(Debug)]
pub struct QuarantineVault {
  dir: PathBuf,
  key: VaultKey,
  ttl_days: i64,
}

impl QuarantineVault {
  /// Open (or create) a quarantine vault at `dir` with `key` and clamped TTL.
  ///
  /// Rejects symlinks anywhere on `dir` or its existing ancestors, enforces
  /// effective-UID ownership and `0o700` permissions on Unix, and propagates
  /// all permission errors fail-closed.
  pub fn open(dir: PathBuf, key: VaultKey, ttl_days: i64) -> Result<Self, VaultError> {
    ensure_private_dir(&dir)?;
    Ok(Self {
      dir,
      key,
      ttl_days: ttl_days.clamp(MIN_TTL_DAYS, MAX_TTL_DAYS),
    })
  }

  /// Move `source_path` into the encrypted vault and remove the plaintext original.
  ///
  /// Rejects symlinks anywhere along `source_path`'s ancestor chain and caps
  /// file size at [`MAX_QUARANTINE_FILE_BYTES`].
  pub fn quarantine_file(
    &self,
    source_path: &Path,
    category: ArtifactCategory,
    snapshot_id: Option<String>,
    now: DateTime<Utc>,
  ) -> Result<String, VaultError> {
    verify_no_symlinks_on_existing_ancestors(source_path)?;
    self.quarantine_file_impl(None, source_path, category, snapshot_id, now)
  }

  /// Move `source_path` contained strictly under `root` into the encrypted
  /// vault and remove the plaintext original without following any symlink.
  pub fn quarantine_file_within(
    &self,
    root: &Path,
    source_path: &Path,
    category: ArtifactCategory,
    snapshot_id: Option<String>,
    now: DateTime<Utc>,
  ) -> Result<String, VaultError> {
    verify_contained_no_symlinks(root, source_path)?;
    self.quarantine_file_impl(Some(root), source_path, category, snapshot_id, now)
  }

  fn quarantine_file_impl(
    &self,
    root: Option<&Path>,
    source_path: &Path,
    category: ArtifactCategory,
    snapshot_id: Option<String>,
    now: DateTime<Utc>,
  ) -> Result<String, VaultError> {
    let plaintext = read_regular_file_bounded(source_path, MAX_QUARANTINE_FILE_BYTES)?;
    let size_bytes = plaintext.len() as u64;
    let token = uuid::Uuid::new_v4().to_string();
    let ciphertext = encrypt_blob(&self.key, &plaintext, token.as_bytes())?;

    let enc_path = self.item_path(&token);
    write_private_file(&enc_path, &ciphertext)?;

    let mut manifest = self.load_manifest()?;
    manifest.records.insert(
      token.clone(),
      QuarantineRecord {
        token: token.clone(),
        category,
        original_path: source_path.to_path_buf(),
        size_bytes,
        quarantined_at: now,
        expires_at: now + Duration::days(self.ttl_days),
        snapshot_id,
      },
    );
    self.save_manifest(&manifest)?;

    // Only delete original after ciphertext + encrypted manifest are durably persisted.
    if let Some(root_dir) = root {
      unlink_file_no_follow(root_dir, source_path)?;
    } else if let Some(parent) = source_path.parent() {
      verify_no_symlinks_on_existing_ancestors(source_path)?;
      unlink_file_no_follow(parent, source_path)?;
    } else {
      return Err(VaultError::OutsideRoot);
    }

    Ok(token)
  }

  /// Decrypt and restore a quarantined item by `token` to its original path
  /// (or `override_dest` if supplied), removing it from the vault.
  ///
  /// Walks every existing ancestor component BEFORE creating parent
  /// directories so a symlinked grandparent cannot be followed.
  pub fn restore_file(
    &self,
    token: &str,
    override_dest: Option<&Path>,
  ) -> Result<PathBuf, VaultError> {
    self.restore_file_impl(None, token, override_dest)
  }

  /// Decrypt and restore a quarantined item by `token`, additionally enforcing
  /// canonical containment under `root` with zero symlinks on the entire chain.
  pub fn restore_file_within(
    &self,
    root: &Path,
    token: &str,
    override_dest: Option<&Path>,
  ) -> Result<PathBuf, VaultError> {
    self.restore_file_impl(Some(root), token, override_dest)
  }

  fn restore_file_impl(
    &self,
    root: Option<&Path>,
    token: &str,
    override_dest: Option<&Path>,
  ) -> Result<PathBuf, VaultError> {
    validate_token_segment(token)?;
    let mut manifest = self.load_manifest()?;
    let record = manifest
      .records
      .get(token)
      .cloned()
      .ok_or_else(|| VaultError::NotFound(token.to_string()))?;

    let enc_path = self.item_path(token);
    verify_contained_no_symlinks(&self.dir, &enc_path)?;
    let blob = read_regular_file_bounded(
      &enc_path,
      MAX_QUARANTINE_FILE_BYTES.saturating_add(AEAD_OVERHEAD_BYTES),
    )?;
    let plaintext = decrypt_blob(&self.key, &blob, token.as_bytes())?;

    let dest = override_dest.unwrap_or(&record.original_path);

    // Enforce full ancestor non-symlink (and canonical root containment when supplied)
    // BEFORE creating any missing parent directories.
    if let Some(root_dir) = root {
      verify_contained_no_symlinks(root_dir, dest)?;
    } else {
      verify_no_symlinks_on_existing_ancestors(dest)?;
    }

    if let Some(parent) = dest.parent()
      && !parent.as_os_str().is_empty()
    {
      std::fs::create_dir_all(parent)?;
      if let Some(root_dir) = root {
        verify_contained_no_symlinks(root_dir, dest)?;
      } else {
        verify_no_symlinks_on_existing_ancestors(dest)?;
      }
    }
    write_private_file(dest, &plaintext)?;

    let _ = unlink_file_no_follow(&self.dir, &enc_path);
    manifest.records.remove(token);
    self.save_manifest(&manifest)?;

    Ok(dest.to_path_buf())
  }

  /// Purge all quarantined items whose `expires_at <= now`. Returns purged count.
  pub fn purge_expired(&self, now: DateTime<Utc>) -> Result<usize, VaultError> {
    let mut manifest = self.load_manifest()?;
    let expired_tokens: Vec<String> = manifest
      .records
      .iter()
      .filter(|(_, r)| r.expires_at <= now)
      .map(|(k, _)| k.clone())
      .collect();

    for token in &expired_tokens {
      if validate_token_segment(token).is_ok() {
        let _ = unlink_file_no_follow(&self.dir, &self.item_path(token));
      }
      manifest.records.remove(token);
    }

    if !expired_tokens.is_empty() {
      self.save_manifest(&manifest)?;
    }
    Ok(expired_tokens.len())
  }

  /// Return counts-only summary safe to display without revealing file names.
  pub fn counts_only_summary(&self) -> Result<VaultSummary, VaultError> {
    let manifest = self.load_manifest()?;
    let mut summary = VaultSummary::default();
    for rec in manifest.records.values() {
      summary.total_items = summary.total_items.saturating_add(1);
      *summary.counts_by_category.entry(rec.category).or_insert(0) += 1;
      summary.oldest_expiry = match summary.oldest_expiry {
        Some(prev) => Some(prev.min(rec.expires_at)),
        None => Some(rec.expires_at),
      };
    }
    Ok(summary)
  }

  /// List persisted non-expired quarantine entries as opaque metadata
  /// (token, category, byte size, timestamps — zero file paths or names).
  ///
  /// Sorted newest-first (`quarantined_at` descending, then `token` ascending)
  /// so restore controls render deterministically across restarts.
  pub fn list_active_entries(&self, now: DateTime<Utc>) -> Result<Vec<VaultEntryMeta>, VaultError> {
    let manifest = self.load_manifest()?;
    let mut entries: Vec<VaultEntryMeta> = manifest
      .records
      .values()
      .filter(|rec| rec.expires_at > now)
      .map(|rec| VaultEntryMeta {
        token: rec.token.clone(),
        category: rec.category,
        size_bytes: rec.size_bytes,
        quarantined_at: rec.quarantined_at,
        expires_at: rec.expires_at,
      })
      .collect();
    entries.sort_by(|a, b| {
      b.quarantined_at
        .cmp(&a.quarantined_at)
        .then_with(|| a.token.cmp(&b.token))
    });
    Ok(entries)
  }

  fn item_path(&self, token: &str) -> PathBuf {
    self.dir.join(format!("{token}.enc"))
  }

  fn manifest_path(&self) -> PathBuf {
    self.dir.join(MANIFEST_FILE)
  }

  fn load_manifest(&self) -> Result<VaultManifest, VaultError> {
    let path = self.manifest_path();
    verify_contained_no_symlinks(&self.dir, &path)?;
    match std::fs::symlink_metadata(&path) {
      Ok(_) => {}
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(VaultManifest::default()),
      Err(e) => return Err(VaultError::Io(e)),
    }
    let blob = read_regular_file_bounded(&path, MAX_MANIFEST_BYTES)?;
    let plaintext = decrypt_blob(&self.key, &blob, MANIFEST_AAD)?;
    let manifest: VaultManifest = serde_json::from_slice(&plaintext)?;
    Ok(manifest)
  }

  fn save_manifest(&self, manifest: &VaultManifest) -> Result<(), VaultError> {
    let json = serde_json::to_vec(manifest)?;
    let blob = encrypt_blob(&self.key, &json, MANIFEST_AAD)?;
    let path = self.manifest_path();
    verify_contained_no_symlinks(&self.dir, &path)?;
    write_private_file(&path, &blob)
  }
}

fn validate_token_segment(token: &str) -> Result<(), VaultError> {
  if token.is_empty()
    || token == "."
    || token == ".."
    || token.contains('/')
    || token.contains('\\')
    || token.contains('\0')
  {
    return Err(VaultError::NotFound(token.to_string()));
  }
  Ok(())
}

fn encrypt_blob(key: &VaultKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
  let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| VaultError::Crypto)?;
  let mut nonce_bytes = [0u8; 12];
  rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(
      nonce,
      Payload {
        msg: plaintext,
        aad,
      },
    )
    .map_err(|_| VaultError::Crypto)?;

  let mut out = Vec::with_capacity(12 + ciphertext.len());
  out.extend_from_slice(&nonce_bytes);
  out.extend_from_slice(&ciphertext);
  Ok(out)
}

fn decrypt_blob(key: &VaultKey, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
  if blob.len() < 12 {
    return Err(VaultError::Crypto);
  }
  let (nonce_bytes, ciphertext) = blob.split_at(12);
  let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| VaultError::Crypto)?;
  let nonce = Nonce::from_slice(nonce_bytes);
  cipher
    .decrypt(
      nonce,
      Payload {
        msg: ciphertext,
        aad,
      },
    )
    .map_err(|_| VaultError::Crypto)
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), VaultError> {
  use std::io::Write;
  verify_no_symlinks_on_existing_ancestors(path)?;
  if let Ok(meta) = std::fs::symlink_metadata(path)
    && is_symlink_or_reparse(&meta)
  {
    return Err(VaultError::SymlinkRejected);
  }
  let parent = path.parent().unwrap_or_else(|| Path::new("."));
  let tmp_name = format!(".jfi-vault-{}.tmp", uuid::Uuid::new_v4());
  let tmp_path = parent.join(tmp_name);

  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  let mut file = opts.open(&tmp_path)?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
  }
  if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
    drop(file);
    let _ = std::fs::remove_file(&tmp_path);
    return Err(VaultError::Io(e));
  }
  drop(file);
  if let Err(e) = std::fs::rename(&tmp_path, path) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(VaultError::Io(e));
  }
  Ok(())
}

#[cfg(all(test, unix))]
mod tests {
  use super::*;
  use std::os::unix::fs::{PermissionsExt, symlink};

  #[test]
  fn vault_open_enforces_0700_and_rejects_symlink_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let _v = QuarantineVault::open(vault_dir.clone(), VaultKey::generate(), 30).unwrap();

    let mode = std::fs::symlink_metadata(&vault_dir)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(mode, 0o700);

    let link_vault = tmp.path().join("link-vault");
    symlink(&vault_dir, &link_vault).unwrap();
    assert!(matches!(
      QuarantineVault::open(link_vault, VaultKey::generate(), 30),
      Err(VaultError::SymlinkRejected)
    ));
  }

  #[test]
  fn vault_rejects_grandparent_symlink_on_quarantine_and_restore() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let vault = QuarantineVault::open(tmp.path().join("vault"), VaultKey::generate(), 30).unwrap();

    // Symlinked ancestor during quarantine_file_within
    let link_dir = tmp.path().join("link-dir");
    symlink(outside.path(), &link_dir).unwrap();
    let ext_file = outside.path().join("nested/payload.bin");
    std::fs::create_dir_all(ext_file.parent().unwrap()).unwrap();
    std::fs::write(&ext_file, b"external").unwrap();

    assert!(matches!(
      vault.quarantine_file_within(
        tmp.path(),
        &link_dir.join("nested/payload.bin"),
        ArtifactCategory::Downloads,
        None,
        Utc::now(),
      ),
      Err(VaultError::SymlinkRejected)
    ));
    assert!(ext_file.exists(), "external file must remain untouched");

    // Quarantine a legitimate file, then attempt restore through a symlinked grandparent
    let legit = tmp.path().join("Downloads/ok.txt");
    std::fs::create_dir_all(legit.parent().unwrap()).unwrap();
    std::fs::write(&legit, b"legit-bytes").unwrap();
    let token = vault
      .quarantine_file_within(
        tmp.path(),
        &legit,
        ArtifactCategory::Downloads,
        None,
        Utc::now(),
      )
      .unwrap();

    let gp_dest = link_dir.join("not-yet-created/deep/restored.txt");
    assert!(matches!(
      vault.restore_file(&token, Some(&gp_dest)),
      Err(VaultError::SymlinkRejected)
    ));
    assert!(
      !outside.path().join("not-yet-created").exists(),
      "create_dir_all must NEVER run through a symlinked grandparent"
    );
  }

  #[test]
  fn list_active_entries_persists_across_reopen_filters_expired_and_omits_paths() {
    use crate::types::contains_path_like_pattern;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let key = VaultKey::generate();
    let t0 = Utc::now();

    let f_old = tmp.path().join("Downloads/secret-tax-return-2026.pdf");
    let f_new = tmp.path().join("Downloads/private-photo-vacation.jpg");
    std::fs::create_dir_all(f_old.parent().unwrap()).unwrap();
    std::fs::write(&f_old, b"old-secret").unwrap();
    std::fs::write(&f_new, b"new-secret-bytes").unwrap();

    let (tok_old, tok_new) = {
      let vault = QuarantineVault::open(vault_dir.clone(), key.clone(), 7).unwrap();
      let tok_old = vault
        .quarantine_file_within(
          tmp.path(),
          &f_old,
          ArtifactCategory::Downloads,
          Some("snap-1".into()),
          t0 - Duration::days(10),
        )
        .unwrap();
      let tok_new = vault
        .quarantine_file_within(
          tmp.path(),
          &f_new,
          ArtifactCategory::Screenshots,
          Some("snap-2".into()),
          t0,
        )
        .unwrap();
      (tok_old, tok_new)
    };

    // Reopen fresh vault instance to prove persistence across restarts
    let reopened = QuarantineVault::open(vault_dir, key, 7).unwrap();
    let active = reopened.list_active_entries(t0).unwrap();
    assert_eq!(
      active.len(),
      1,
      "expired entry must be excluded from active entries"
    );
    assert_eq!(active[0].token, tok_new);
    assert_ne!(active[0].token, tok_old);
    assert_eq!(active[0].category, ArtifactCategory::Screenshots);
    assert_eq!(active[0].size_bytes, b"new-secret-bytes".len() as u64);

    let serialized = serde_json::to_string(&active).unwrap();
    assert!(
      !serialized.contains("private-photo-vacation") && !serialized.contains("Downloads"),
      "VaultEntryMeta must never serialize file names or paths: {serialized}"
    );
    assert!(!contains_path_like_pattern(&serialized));
  }
}
