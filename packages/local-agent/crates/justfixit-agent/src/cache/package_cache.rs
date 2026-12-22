//! High-level JFX package cache — load, save, and list cached packages.
//!
//! Implements the on-disk layout from `docs/architecture/PACKAGE_STORAGE_LAYOUT.md`:
//! ```text
//! cache/{tier_dir}/{domain_prefix}/{package_name}/{version}.jfx
//! ```

use super::catalog::{Catalog, CatalogEntry, CatalogError, VersionEntry};
use super::version::{VersionError, resolve_version_for_platform};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CacheError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("catalog error: {0}")]
  Catalog(#[from] CatalogError),

  #[error("version error: {0}")]
  Version(#[from] VersionError),

  #[error("package not found in catalog: {0}")]
  PackageNotFound(String),

  #[error("package file not cached: {0}")]
  FileNotCached(String),

  #[error("invalid package ID: {0}")]
  InvalidPackageId(String),

  #[error("invalid tier: {0}")]
  InvalidTier(u8),

  #[error("package {package_id}@{version} is revoked by kill switch: {reason}")]
  PackageRevoked {
    package_id: String,
    version: String,
    reason: String,
  },

  #[error("kill switch state unreadable or tampered (failing closed): {0}")]
  KillSwitchUnavailable(String),
}

// ---------------------------------------------------------------------------
// PackageCache
// ---------------------------------------------------------------------------

pub struct PackageCache {
  cache_dir: PathBuf,
  /// Global kill-switch directory (`<base_dir>/cache`). Kept separate from
  /// `cache_dir` so revocations in `<base_dir>/cache/kill_switch.json` remain
  /// enforced across A/B generation slot promotions and LKG rollbacks.
  kill_switch_dir: PathBuf,
  catalog: Catalog,
}

const MAX_CACHED_PACKAGE_BYTES: u64 = 16 * 1024 * 1024;
static CACHE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Verify that `root` and every ancestor directory component up to `target`
/// exist without traversing symlinks (#196).
fn verify_no_symlink_ancestors(root: &Path, target: &Path) -> Result<(), CacheError> {
  if let Ok(meta) = std::fs::symlink_metadata(root) {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
      return Err(CacheError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to use symlink or non-directory cache root",
      )));
    }
  }
  let rel = target.strip_prefix(root).map_err(|_| {
    CacheError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "cached package path escapes cache root",
    ))
  })?;
  let mut cur = root.to_path_buf();
  for comp in rel.components() {
    match comp {
      std::path::Component::Normal(seg) => {
        cur.push(seg);
        let meta = match std::fs::symlink_metadata(&cur) {
          Ok(m) => m,
          Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CacheError::FileNotCached(target.display().to_string()));
          }
          Err(e) => return Err(CacheError::Io(e)),
        };
        if meta.file_type().is_symlink() {
          return Err(CacheError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to traverse symlink in package cache",
          )));
        }
      }
      _ => {
        return Err(CacheError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          "invalid non-normal component in cache path",
        )));
      }
    }
  }
  Ok(())
}

/// Create each directory segment under `root` one by one, refusing symlinks at
/// every level (#196).
fn ensure_safe_dir_chain(root: &Path, parent: &Path) -> Result<(), CacheError> {
  if let Ok(meta) = std::fs::symlink_metadata(root) {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
      return Err(CacheError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to write into symlink cache root",
      )));
    }
  } else {
    std::fs::create_dir_all(root)?;
  }
  let rel = parent.strip_prefix(root).map_err(|_| {
    CacheError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "target directory escapes cache root",
    ))
  })?;
  let mut cur = root.to_path_buf();
  for comp in rel.components() {
    let std::path::Component::Normal(seg) = comp else {
      return Err(CacheError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "invalid non-normal component in cache directory chain",
      )));
    };
    cur.push(seg);
    match std::fs::symlink_metadata(&cur) {
      Ok(meta) => {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
          return Err(CacheError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to traverse symlink or non-directory in package cache",
          )));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        std::fs::create_dir(&cur)?;
      }
      Err(e) => return Err(CacheError::Io(e)),
    }
  }
  Ok(())
}

fn read_regular_file_bounded(root: &Path, path: &Path) -> Result<Vec<u8>, CacheError> {
  use std::io::Read;
  verify_no_symlink_ancestors(root, path)?;

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Err(CacheError::FileNotCached(path.display().to_string()));
    }
    Err(e) => return Err(CacheError::Io(e)),
  };
  let meta = file.metadata()?;
  if !meta.file_type().is_file() {
    return Err(CacheError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to read non-regular cached package",
    )));
  }
  if meta.len() > MAX_CACHED_PACKAGE_BYTES {
    return Err(CacheError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "cached package exceeds maximum size",
    )));
  }

  let mut buf = Vec::with_capacity(meta.len().min(MAX_CACHED_PACKAGE_BYTES) as usize);
  let mut limited = file.take(MAX_CACHED_PACKAGE_BYTES + 1);
  limited.read_to_end(&mut buf)?;
  if (buf.len() as u64) > MAX_CACHED_PACKAGE_BYTES {
    return Err(CacheError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "cached package exceeded maximum size while reading",
    )));
  }
  Ok(buf)
}

impl PackageCache {
  /// Open or create a package cache at `base_dir/cache/`.
  ///
  /// Creates the tier directories if they don't exist and loads the
  /// catalog from `base_dir/cache/catalog.json`.
  pub fn new(base_dir: &Path) -> Result<Self, CacheError> {
    let cache_dir = base_dir.join("cache");
    Self::new_in_dir(&cache_dir, &cache_dir)
  }

  /// Open the active generation's package cache for `base_dir` (ADR-018 Phase 2):
  /// - When a signed A/B generation has been promoted (`active_sequence > 0`),
  ///   reads packages and `catalog.json` from `<base_dir>/generations/<active_slot>/cache/`.
  /// - Before the first promoted generation, falls back to `<base_dir>/cache/`.
  /// - Always evaluates kill-switch revocations against `<base_dir>/cache/kill_switch.json`
  ///   so emergency revocations survive LKG rollbacks.
  /// - Fails closed if `generations/state.json` is corrupt or symlinked.
  pub fn open_active(base_dir: &Path) -> Result<Self, CacheError> {
    let active_cache_dir = super::resilience::resolve_active_cache_dir(base_dir)
      .map_err(|e| CacheError::KillSwitchUnavailable(format!("generation store error: {e}")))?;
    let global_kill_switch_dir = base_dir.join("cache");
    Self::new_in_dir(&active_cache_dir, &global_kill_switch_dir)
  }

  /// Open or create a package cache rooted at an explicit `cache_dir` (such as
  /// an A/B staging or active slot's `cache/` directory) while reading
  /// `kill_switch.json` from `kill_switch_dir`.
  ///
  /// Refuses symlinks on `cache_dir`, tier directories, and `catalog.json`.
  pub fn new_in_dir(cache_dir: &Path, kill_switch_dir: &Path) -> Result<Self, CacheError> {
    super::resilience::ensure_safe_dir(cache_dir).map_err(|e| {
      CacheError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("unsafe cache directory: {e}"),
      ))
    })?;
    // Create tier directories safely without traversing symlinks
    for tier_name in &["vendor", "community", "experimental"] {
      let tier_dir = cache_dir.join(tier_name);
      super::resilience::ensure_safe_dir_under(cache_dir, &tier_dir).map_err(|e| {
        CacheError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          format!("unsafe cache tier directory: {e}"),
        ))
      })?;
    }

    let catalog_path = cache_dir.join("catalog.json");
    let catalog = Catalog::load(&catalog_path)?;

    Ok(Self {
      cache_dir: cache_dir.to_path_buf(),
      kill_switch_dir: kill_switch_dir.to_path_buf(),
      catalog,
    })
  }

  /// Returns the root cache directory path.
  pub fn cache_dir(&self) -> &Path {
    &self.cache_dir
  }

  /// Returns the directory where `kill_switch.json` is enforced.
  pub fn kill_switch_dir(&self) -> &Path {
    &self.kill_switch_dir
  }

  /// Returns a reference to the loaded catalog.
  pub fn catalog(&self) -> &Catalog {
    &self.catalog
  }

  /// Returns a mutable reference to the catalog.
  pub fn catalog_mut(&mut self) -> &mut Catalog {
    &mut self.catalog
  }

  /// Map a trust tier number to its directory name.
  pub fn tier_dir(tier: u8) -> Result<&'static str, CacheError> {
    match tier {
      1 => Ok("vendor"),
      2 => Ok("community"),
      3 => Ok("experimental"),
      _ => Err(CacheError::InvalidTier(tier)),
    }
  }

  /// Compute the on-disk path for a package version file.
  ///
  /// Package IDs use reverse-domain notation. The first two dot-separated
  /// segments form the vendor/domain directory; the rest form the package
  /// directory.
  ///
  /// Example: `com.microsoft.windows-update.reset` at tier 1, version `1.0.0`
  /// -> `cache/vendor/com.microsoft/windows-update.reset/1.0.0.jfx`
  pub fn package_path(&self, id: &str, version: &str, tier: u8) -> Result<PathBuf, CacheError> {
    let tier_name = Self::tier_dir(tier)?;
    let (domain_prefix, package_name) = split_package_id(id)?;
    validate_package_version(version)?;

    Ok(
      self
        .cache_dir
        .join(tier_name)
        .join(domain_prefix)
        .join(package_name)
        .join(format!("{version}.jfx")),
    )
  }

  /// Load a JFX package file by its catalog ID, optionally constrained to
  /// a specific version. Returns the raw file bytes.
  ///
  /// If `version` is `None`, resolves to the latest version in the catalog.
  pub fn load_by_id(&self, id: &str, version: Option<&str>) -> Result<Vec<u8>, CacheError> {
    let entry = self
      .catalog
      .get_package(id)
      .ok_or_else(|| CacheError::PackageNotFound(id.to_string()))?;

    // SRCH-04: resolve to the version targeting THIS agent's OS + arch.
    let resolved =
      resolve_version_for_platform(entry, version, current_platform(), current_arch())?;

    // ADR-018: fail-closed runtime revocation check against the persisted
    // signed kill switch AND compiled-in/effective revocation list before
    // returning cached bytes. Any unreadable, corrupt, or symlinked
    // kill_switch.json MUST block execution (P0-3).
    match justfixit_jfx::check_effective_package_revocation(id, &resolved, None, None) {
      Ok(Some(hit)) => {
        return Err(CacheError::PackageRevoked {
          package_id: hit.package_id,
          version: hit.version,
          reason: hit.reason,
        });
      }
      Ok(None) => {}
      Err(e) => {
        return Err(CacheError::KillSwitchUnavailable(e.to_string()));
      }
    }
    match super::resilience::load_kill_switch(&self.kill_switch_dir) {
      Ok(ks) => {
        if let Some(reason) = ks.revocation_reason(id, &resolved) {
          return Err(CacheError::PackageRevoked {
            package_id: id.to_string(),
            version: resolved,
            reason: reason.to_string(),
          });
        }
      }
      Err(e) => {
        return Err(CacheError::KillSwitchUnavailable(e.to_string()));
      }
    }

    let path = self.package_path(id, &resolved, entry.tier)?;

    read_regular_file_bounded(&self.cache_dir, &path)
  }

  /// Remove one or all cached versions of a package (e.g. when revoked by the
  /// signed remote kill switch — ADR-018). Validates every ancestor directory
  /// against symlinks, propagates deletion errors, and persists the updated
  /// `catalog.json` whenever either catalog metadata or on-disk files change.
  pub fn remove_package(&mut self, id: &str, version: Option<&str>) -> Result<usize, CacheError> {
    let mut removed = 0usize;
    let mut catalog_changed = false;

    if let Some(entry) = self.catalog.packages.get_mut(id) {
      let tier = entry.tier;
      let target_versions: Vec<String> = match version {
        Some(v) => entry
          .versions
          .keys()
          .filter(|k| k.as_str() == v)
          .cloned()
          .collect(),
        None => entry.versions.keys().cloned().collect(),
      };

      for ver in &target_versions {
        let path = Self::package_path_in(&self.cache_dir, id, ver, tier)?;
        match verify_no_symlink_ancestors(&self.cache_dir, &path) {
          Ok(()) => {
            std::fs::remove_file(&path)?;
            removed += 1;
          }
          Err(CacheError::FileNotCached(_)) => {}
          Err(e) => return Err(e),
        }
        if entry.versions.remove(ver).is_some() {
          catalog_changed = true;
        }
      }

      if entry.versions.is_empty() {
        self.catalog.packages.remove(id);
        catalog_changed = true;
      } else if !entry.versions.contains_key(&entry.latest) {
        if let Some(best) = entry
          .versions
          .keys()
          .max_by(|a, b| {
            if is_newer(a, b) {
              std::cmp::Ordering::Greater
            } else if is_newer(b, a) {
              std::cmp::Ordering::Less
            } else {
              std::cmp::Ordering::Equal
            }
          })
          .cloned()
        {
          entry.latest = best;
          catalog_changed = true;
        }
      }
    }

    // Also scan all tier dirs on disk in case a revoked file existed on disk
    // without a matching catalog.json entry (with strict symlink ancestor checks).
    if let Ok((domain_prefix, package_name)) = split_package_id(id) {
      for tier in [1u8, 2u8, 3u8] {
        let tier_name = Self::tier_dir(tier)?;
        let pkg_dir = self
          .cache_dir
          .join(tier_name)
          .join(&domain_prefix)
          .join(&package_name);
        match verify_no_symlink_ancestors(&self.cache_dir, &pkg_dir) {
          Ok(()) => {}
          Err(CacheError::FileNotCached(_)) => continue,
          Err(e) => return Err(e),
        }
        match version {
          Some(v) => {
            validate_package_version(v)?;
            let path = pkg_dir.join(format!("{v}.jfx"));
            match verify_no_symlink_ancestors(&self.cache_dir, &path) {
              Ok(()) => {
                let meta = std::fs::symlink_metadata(&path)?;
                if !meta.file_type().is_file() {
                  return Err(CacheError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to remove non-regular file in package cache",
                  )));
                }
                std::fs::remove_file(&path)?;
                removed += 1;
              }
              Err(CacheError::FileNotCached(_)) => {}
              Err(e) => return Err(e),
            }
          }
          None => {
            for item in std::fs::read_dir(&pkg_dir)? {
              let item = item?;
              let p = item.path();
              if p.extension().and_then(|e| e.to_str()) == Some("jfx") {
                let meta = std::fs::symlink_metadata(&p)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                  return Err(CacheError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to remove symlink or non-regular file in package cache",
                  )));
                }
                std::fs::remove_file(&p)?;
                removed += 1;
              }
            }
          }
        }
      }
    }

    if catalog_changed || removed > 0 {
      let catalog_path = self.cache_dir.join("catalog.json");
      self.catalog.save(&catalog_path)?;
    }
    Ok(removed)
  }

  fn package_path_in(
    cache_dir: &Path,
    id: &str,
    version: &str,
    tier: u8,
  ) -> Result<PathBuf, CacheError> {
    let tier_name = Self::tier_dir(tier)?;
    let (domain_prefix, package_name) = split_package_id(id)?;
    validate_package_version(version)?;
    Ok(
      cache_dir
        .join(tier_name)
        .join(domain_prefix)
        .join(package_name)
        .join(format!("{version}.jfx")),
    )
  }

  /// Safely read a cached package file at `path` under `self.cache_dir`
  /// without following symlinks and bounded to `MAX_CACHED_PACKAGE_BYTES` (#196).
  pub(crate) fn read_cached_file_if_present(&self, path: &Path) -> Option<Vec<u8>> {
    read_regular_file_bounded(&self.cache_dir, path).ok()
  }

  /// Save a JFX package to the cache. Creates the directory hierarchy and
  /// updates the catalog entry.
  ///
  /// `platforms`/`arch` are the catalog-advertised target sets and MUST be
  /// persisted verbatim (empty slice = "any"). Stamping the local machine's
  /// `current_platform()`/`current_arch()` here would make
  /// `resolve_version_for_platform` match by construction and defeat the
  /// SRCH-04 platform/arch guard for synced packages (e.g. a Windows-only
  /// build would become resolvable/executable on macOS).
  pub fn save_package(
    &mut self,
    id: &str,
    version: &str,
    tier: u8,
    platforms: &[String],
    arch: &[String],
    data: &[u8],
  ) -> Result<(), CacheError> {
    let path = self.package_path(id, version, tier)?;

    if let Some(parent) = path.parent() {
      ensure_safe_dir_chain(&self.cache_dir, parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
      if meta.file_type().is_symlink() {
        return Err(CacheError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          "refusing to overwrite symlink in package cache",
        )));
      }
    }

    // Atomic write: unique create_new temp file (no pre-remove race) then rename.
    let seq = CACHE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = path.with_extension(format!("jfx.{}.{}.tmp", std::process::id(), seq));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      opts.mode(0o600);
    }
    let mut tmp = opts.open(&tmp_path)?;
    if let Err(e) = std::io::Write::write_all(&mut tmp, data).and_then(|()| tmp.sync_all()) {
      drop(tmp);
      let _ = std::fs::remove_file(&tmp_path);
      return Err(CacheError::Io(e));
    }
    drop(tmp);
    if let Err(e) = std::fs::rename(&tmp_path, &path) {
      let _ = std::fs::remove_file(&tmp_path);
      return Err(CacheError::Io(e));
    }

    // Update catalog entry
    let hash = format!("sha256:{}", hex_sha256(data));
    let size_kb = (data.len() as u32).saturating_add(1023) / 1024;

    let entry = self
      .catalog
      .packages
      .entry(id.to_string())
      .or_insert_with(|| CatalogEntry {
        latest: version.to_string(),
        tier,
        vendor: None,
        versions: HashMap::new(),
      });

    entry.versions.insert(
      version.to_string(),
      VersionEntry {
        hash,
        size_kb,
        platforms: platforms.to_vec(),
        arch: arch.to_vec(),
        min_agent: env!("CARGO_PKG_VERSION").to_string(),
      },
    );

    // Update latest if this version is newer
    if is_newer(version, &entry.latest) {
      entry.latest = version.to_string();
    }

    // Persist catalog
    let catalog_path = self.cache_dir.join("catalog.json");
    self.catalog.save(&catalog_path)?;

    Ok(())
  }

  /// List all cached (package_id, version) pairs by scanning the catalog
  /// and checking which files exist on disk.
  pub fn list_cached(&self) -> Result<Vec<(String, String)>, CacheError> {
    let mut result = Vec::new();

    for (id, entry) in &self.catalog.packages {
      for version in entry.versions.keys() {
        let path = self.package_path(id, version, entry.tier)?;
        if path.exists() {
          result.push((id.clone(), version.clone()));
        }
      }
    }

    result.sort();
    Ok(result)
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Validate a package ID and split reverse-domain notation into
/// `(domain_prefix, package_name)`.
///
/// Rejects path traversal (`..`), path separators (`/`, `\`), drive/colon chars,
/// control characters, leading/trailing/empty dot segments, and non-ASCII chars (#196).
pub(crate) fn split_package_id(id: &str) -> Result<(&str, &str), CacheError> {
  if id.is_empty() || id.len() > 128 {
    return Err(CacheError::InvalidPackageId(format!(
      "package ID must be 1..=128 characters: {id}"
    )));
  }
  if !id
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
  {
    return Err(CacheError::InvalidPackageId(format!(
      "package ID contains disallowed characters: {id}"
    )));
  }
  if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
    return Err(CacheError::InvalidPackageId(format!(
      "package ID contains invalid dot sequence: {id}"
    )));
  }

  let mut dots = 0;
  let mut split_pos = None;
  for (i, c) in id.char_indices() {
    if c == '.' {
      dots += 1;
      if dots == 2 {
        split_pos = Some(i);
        break;
      }
    }
  }

  let pos = split_pos.ok_or_else(|| {
    CacheError::InvalidPackageId(format!("need at least 3 dot-separated segments: {id}"))
  })?;

  let domain = &id[..pos];
  let rest = &id[pos + 1..];
  if domain.split('.').any(|s| s.is_empty()) || rest.split('.').any(|s| s.is_empty()) {
    return Err(CacheError::InvalidPackageId(format!(
      "empty segment in package ID: {id}"
    )));
  }
  Ok((domain, rest))
}

/// Validate a package version string before using it in URLs or filesystem paths (#196).
pub(crate) fn validate_package_version(version: &str) -> Result<(), CacheError> {
  if version.is_empty() || version.len() > 64 {
    return Err(CacheError::InvalidPackageId(format!(
      "version must be 1..=64 characters: {version}"
    )));
  }
  if version.starts_with('.') || version.contains("..") {
    return Err(CacheError::InvalidPackageId(format!(
      "version contains disallowed dot sequence: {version}"
    )));
  }
  if !version
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
  {
    return Err(CacheError::InvalidPackageId(format!(
      "version contains disallowed characters: {version}"
    )));
  }
  Ok(())
}

fn hex_sha256(data: &[u8]) -> String {
  use sha2::{Digest, Sha256};
  let hash = Sha256::digest(data);
  hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn current_platform() -> &'static str {
  if cfg!(target_os = "windows") {
    "windows"
  } else if cfg!(target_os = "macos") {
    "macos"
  } else {
    "linux"
  }
}

/// SRCH-04: the CPU architecture of the running agent, normalized to the
/// labels used in package catalog `arch` sets (`x86_64`, `aarch64`).
fn current_arch() -> &'static str {
  std::env::consts::ARCH
}

fn is_newer(candidate: &str, current: &str) -> bool {
  use super::version::parse_semver;
  let Ok(c) = parse_semver(candidate) else {
    return false;
  };
  let Ok(cur) = parse_semver(current) else {
    return true;
  };
  c > cur
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn split_package_id_valid() {
    let (domain, pkg) = split_package_id("com.microsoft.windows-update.reset").unwrap();
    assert_eq!(domain, "com.microsoft");
    assert_eq!(pkg, "windows-update.reset");
  }

  #[test]
  fn split_package_id_three_segments() {
    let (domain, pkg) = split_package_id("com.apple.repair").unwrap();
    assert_eq!(domain, "com.apple");
    assert_eq!(pkg, "repair");
  }

  #[test]
  fn split_package_id_too_few_segments() {
    assert!(split_package_id("com.microsoft").is_err());
    assert!(split_package_id("single").is_err());
  }

  #[test]
  fn tier_dir_mapping() {
    assert_eq!(PackageCache::tier_dir(1).unwrap(), "vendor");
    assert_eq!(PackageCache::tier_dir(2).unwrap(), "community");
    assert_eq!(PackageCache::tier_dir(3).unwrap(), "experimental");
    assert!(PackageCache::tier_dir(0).is_err());
    assert!(PackageCache::tier_dir(4).is_err());
  }

  #[test]
  fn new_creates_directories() {
    let dir = tempfile::tempdir().unwrap();
    let _cache = PackageCache::new(dir.path()).unwrap();

    assert!(dir.path().join("cache/vendor").is_dir());
    assert!(dir.path().join("cache/community").is_dir());
    assert!(dir.path().join("cache/experimental").is_dir());
  }

  #[test]
  fn package_path_construction() {
    let dir = tempfile::tempdir().unwrap();
    let cache = PackageCache::new(dir.path()).unwrap();

    let path = cache
      .package_path("com.microsoft.windows-update.reset", "1.0.0", 1)
      .unwrap();

    let expected = dir
      .path()
      .join("cache/vendor/com.microsoft/windows-update.reset/1.0.0.jfx");
    assert_eq!(path, expected);
  }

  #[test]
  fn package_path_community_tier() {
    let dir = tempfile::tempdir().unwrap();
    let cache = PackageCache::new(dir.path()).unwrap();

    let path = cache
      .package_path("org.fixers.chrome.cache-clear", "2.1.0", 2)
      .unwrap();

    let expected = dir
      .path()
      .join("cache/community/org.fixers/chrome.cache-clear/2.1.0.jfx");
    assert_eq!(path, expected);
  }

  #[test]
  fn save_then_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    let data = b"{\"test\": \"package\"}";
    cache
      .save_package("com.test.fix.alpha", "1.0.0", 1, &[], &[], data)
      .unwrap();

    let loaded = cache
      .load_by_id("com.test.fix.alpha", Some("1.0.0"))
      .unwrap();
    assert_eq!(loaded, data);
  }

  #[test]
  fn save_updates_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    cache
      .save_package("com.test.fix.beta", "1.0.0", 2, &[], &[], b"data")
      .unwrap();

    let entry = cache.catalog().get_package("com.test.fix.beta").unwrap();
    assert_eq!(entry.latest, "1.0.0");
    assert_eq!(entry.tier, 2);
    assert!(entry.versions.contains_key("1.0.0"));
    assert!(entry.versions["1.0.0"].hash.starts_with("sha256:"));
  }

  #[test]
  fn save_multiple_versions_updates_latest() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    cache
      .save_package("com.test.fix.gamma", "1.0.0", 1, &[], &[], b"v1")
      .unwrap();
    cache
      .save_package("com.test.fix.gamma", "1.1.0", 1, &[], &[], b"v1.1")
      .unwrap();

    let entry = cache.catalog().get_package("com.test.fix.gamma").unwrap();
    assert_eq!(entry.latest, "1.1.0");
    assert_eq!(entry.versions.len(), 2);
  }

  #[test]
  fn load_by_id_resolves_latest() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    cache
      .save_package("com.test.fix.delta", "1.0.0", 1, &[], &[], b"old")
      .unwrap();
    cache
      .save_package("com.test.fix.delta", "2.0.0", 1, &[], &[], b"new")
      .unwrap();

    let loaded = cache.load_by_id("com.test.fix.delta", None).unwrap();
    assert_eq!(loaded, b"new");
  }

  #[test]
  fn load_by_id_not_in_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let cache = PackageCache::new(dir.path()).unwrap();

    let result = cache.load_by_id("com.nonexistent.pkg", None);
    assert!(matches!(result, Err(CacheError::PackageNotFound(_))));
  }

  #[test]
  fn list_cached_returns_saved_packages() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    cache
      .save_package("com.test.fix.one", "1.0.0", 1, &[], &[], b"a")
      .unwrap();
    cache
      .save_package("com.test.fix.two", "2.0.0", 2, &[], &[], b"b")
      .unwrap();

    let cached = cache.list_cached().unwrap();
    assert_eq!(cached.len(), 2);
    assert!(cached.contains(&("com.test.fix.one".to_string(), "1.0.0".to_string())));
    assert!(cached.contains(&("com.test.fix.two".to_string(), "2.0.0".to_string())));
  }

  #[test]
  fn list_cached_empty_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache = PackageCache::new(dir.path()).unwrap();

    let cached = cache.list_cached().unwrap();
    assert!(cached.is_empty());
  }

  #[test]
  fn catalog_persists_across_instances() {
    let dir = tempfile::tempdir().unwrap();

    {
      let mut cache = PackageCache::new(dir.path()).unwrap();
      cache
        .save_package("com.test.fix.persist", "1.0.0", 1, &[], &[], b"data")
        .unwrap();
    }

    // New instance loads persisted catalog
    let cache = PackageCache::new(dir.path()).unwrap();
    let entry = cache.catalog().get_package("com.test.fix.persist").unwrap();
    assert_eq!(entry.latest, "1.0.0");
  }

  #[test]
  fn hex_sha256_deterministic() {
    let h1 = hex_sha256(b"hello");
    let h2 = hex_sha256(b"hello");
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64); // SHA-256 = 32 bytes = 64 hex chars
  }

  #[test]
  fn is_newer_comparison() {
    assert!(is_newer("2.0.0", "1.0.0"));
    assert!(is_newer("1.1.0", "1.0.0"));
    assert!(is_newer("1.0.1", "1.0.0"));
    assert!(!is_newer("1.0.0", "1.0.0"));
    assert!(!is_newer("0.9.0", "1.0.0"));
  }

  #[test]
  fn save_package_persists_catalog_platform_arch_not_local() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();
    cache
      .save_package(
        "com.test.fix.winonly",
        "1.0.0",
        1,
        &["windows".to_string()],
        &["x86_64".to_string()],
        b"data",
      )
      .unwrap();
    let entry = cache.catalog().get_package("com.test.fix.winonly").unwrap();
    let v = &entry.versions["1.0.0"];
    assert_eq!(v.platforms, vec!["windows".to_string()]);
    assert_eq!(v.arch, vec!["x86_64".to_string()]);
    assert!(matches!(
      resolve_version_for_platform(entry, None, "macos", "aarch64"),
      Err(VersionError::NoPlatformMatch { .. })
    ));
    assert_eq!(
      resolve_version_for_platform(entry, None, "windows", "x86_64").unwrap(),
      "1.0.0"
    );
  }

  #[test]
  fn rejects_traversal_in_package_id_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let cache = PackageCache::new(dir.path()).unwrap();
    assert!(
      cache
        .package_path("com.test.../../evil", "1.0.0", 1)
        .is_err()
    );
    assert!(cache.package_path("com.test.foo/bar", "1.0.0", 1).is_err());
    assert!(cache.package_path("com.test.foo", "../1.0.0", 1).is_err());
    assert!(
      cache
        .package_path("com.test.foo", "1.0.0/../../evil", 1)
        .is_err()
    );
    assert!(cache.package_path("com.test.foo", "..", 1).is_err());
  }

  #[test]
  fn load_by_id_fails_closed_on_revoked_and_corrupt_kill_switch() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();
    cache
      .save_package("com.test.fix.revoke", "1.0.0", 1, &[], &[], b"payload")
      .unwrap();

    // Active kill switch revoking 1.0.0 blocks load_by_id
    let ks = crate::cache::KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![crate::cache::RevokedPackage {
        package_id: "com.test.fix.revoke".into(),
        versions: vec!["1.0.0".into()],
        reason: "regression".into(),
      }],
      revoked_signature_packs: vec![],
    };
    crate::cache::save_kill_switch(cache.cache_dir(), &ks).unwrap();
    assert!(matches!(
      cache.load_by_id("com.test.fix.revoke", Some("1.0.0")),
      Err(CacheError::PackageRevoked { .. })
    ));

    // Corrupt kill_switch.json MUST fail closed (never silently load package)
    std::fs::write(cache.cache_dir().join("kill_switch.json"), b"{bad json").unwrap();
    assert!(matches!(
      cache.load_by_id("com.test.fix.revoke", Some("1.0.0")),
      Err(CacheError::KillSwitchUnavailable(_))
    ));
  }

  #[test]
  fn remove_package_prunes_versions_recomputes_latest_and_rejects_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();
    cache
      .save_package("com.test.fix.multi", "1.0.0", 1, &[], &[], b"v1")
      .unwrap();
    cache
      .save_package("com.test.fix.multi", "2.0.0", 1, &[], &[], b"v2")
      .unwrap();
    assert_eq!(
      cache
        .catalog()
        .get_package("com.test.fix.multi")
        .unwrap()
        .latest,
      "2.0.0"
    );

    // Removing 2.0.0 recomputes latest to 1.0.0
    assert_eq!(
      cache
        .remove_package("com.test.fix.multi", Some("2.0.0"))
        .unwrap(),
      1
    );
    let reopened = PackageCache::new(dir.path()).unwrap();
    assert_eq!(
      reopened
        .catalog()
        .get_package("com.test.fix.multi")
        .unwrap()
        .latest,
      "1.0.0"
    );

    // Removing all versions purges catalog entry completely
    assert_eq!(cache.remove_package("com.test.fix.multi", None).unwrap(), 1);
    let reopened2 = PackageCache::new(dir.path()).unwrap();
    assert!(
      reopened2
        .catalog()
        .get_package("com.test.fix.multi")
        .is_none()
    );

    // Symlinked ancestor directory under cache/vendor must be rejected
    #[cfg(unix)]
    {
      use std::os::unix::fs::symlink;
      let outside = tempfile::tempdir().unwrap();
      let victim = outside.path().join("1.0.0.jfx");
      std::fs::write(&victim, b"do not delete").unwrap();
      let link_dir = cache.cache_dir().join("vendor").join("com.evil");
      std::fs::create_dir_all(&link_dir).unwrap();
      symlink(outside.path(), link_dir.join("escape")).unwrap();
      assert!(cache.remove_package("com.evil.escape", None).is_err());
      assert!(
        victim.exists(),
        "symlink target outside cache must not be deleted"
      );
    }
  }
}
