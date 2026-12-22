//! Fix package resolution abstraction.
//!
//! Given a fix ID (from the routing decision), resolves to a full
//! `JfxPackage` ready for execution. Implementations may search a
//! local directory, query a remote repository, or return from cache.

use crate::JfxPackage;
use std::future::Future;
use std::pin::Pin;

/// A ranked fix candidate returned by `resolve_all()`.
///
/// Contains the fix package ID and a score (0.0-1.0) indicating the
/// expected success rate. Higher scores mean higher priority.
#[derive(Debug, Clone)]
pub struct FixCandidate {
  /// Fix package identifier (used with `resolve()` to load the full package).
  pub fix_id: String,
  /// Score indicating expected success rate (0.0-1.0). Higher is better.
  pub score: f32,
  /// Optional pre-classified safety tier. If set, used instead of computing
  /// via `classify_safety_tier()`. Enables tier-aware fix chain escalation (D-04).
  pub tier_override: Option<crate::safety::tier_classifier::SafetyTier>,
}

/// Abstraction over fix package resolution for testability.
///
/// Given a fix ID (from the routing decision), resolves to a full
/// `JfxPackage` ready for execution. Implementations may search a
/// local directory, query a remote repository, or return from cache.
pub trait FixResolver: Send + Sync {
  fn resolve<'a>(
    &'a self,
    fix_id: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<JfxPackage, String>> + Send + 'a>>;

  /// Resolve and Ed25519-verify a canonical Wire JFX 1.0 package directly
  /// under `trusted_key_hex` (RFC 8785 JCS + Ed25519).
  ///
  /// Default returns `None` for legacy/test resolvers that only produce domain
  /// [`JfxPackage`] values.
  fn resolve_wire<'a>(
    &'a self,
    fix_id: &'a str,
    trusted_key_hex: &'a str,
  ) -> Pin<Box<dyn Future<Output = Option<Result<justfixit_jfx::LoadedPackage, String>>> + Send + 'a>>
  {
    let _ = (fix_id, trusted_key_hex);
    Box::pin(async { None })
  }

  /// Resolve and Ed25519-verify a canonical Wire JFX 1.0 package against one or
  /// more trusted keys (primary + validated rotation keys).
  fn resolve_wire_with_keys<'a>(
    &'a self,
    fix_id: &'a str,
    trusted_keys: &'a [String],
  ) -> Pin<Box<dyn Future<Output = Option<Result<justfixit_jfx::LoadedPackage, String>>> + Send + 'a>>
  {
    Box::pin(async move {
      let mut last_err = None;
      for key in trusted_keys {
        match self.resolve_wire(fix_id, key).await {
          Some(Ok(pkg)) => return Some(Ok(pkg)),
          Some(Err(e)) => last_err = Some(e),
          None => return None,
        }
      }
      last_err.map(Err)
    })
  }

  /// Return multiple ranked fix candidates for the given symptoms and platform.
  ///
  /// Default implementation returns an empty vec (backward compatible).
  /// Implementations that can search a corpus or directory for multiple
  /// matches should override this to return all matching candidates
  /// sorted by score descending.
  fn resolve_all<'a>(
    &'a self,
    symptoms: &'a [String],
    platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Vec<FixCandidate>> + Send + 'a>> {
    let _ = (symptoms, platform);
    Box::pin(async { vec![] })
  }
}

/// Resolves fix packages from a local directory by scanning for .jfx files.
pub struct DirectoryFixResolver {
  directory: std::path::PathBuf,
}

impl DirectoryFixResolver {
  pub fn new(directory: std::path::PathBuf) -> Self {
    Self { directory }
  }
}

impl FixResolver for DirectoryFixResolver {
  fn resolve<'a>(
    &'a self,
    fix_id: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<JfxPackage, String>> + Send + 'a>> {
    Box::pin(async move {
      let path = self.directory.join(format!("{}.jfx", fix_id));
      if !path.exists() {
        return Err(format!(
          "fix package '{}' not found in {:?}",
          fix_id, self.directory
        ));
      }
      crate::agent::loader::load_package(&path).map_err(|e| e.to_string())
    })
  }
}

/// Resolves certified Wire JFX 1.0 packages from the nested [`PackageCache`]
/// directory layout (`{base_dir}/cache/{vendor|community|experimental}/{domain}/{pkg}/{ver}.jfx`).
///
/// NOTE: Pass the agent `base_dir` (e.g. `~/.justfixit`), NOT `base_dir/cache`,
/// because [`crate::cache::PackageCache::new`] appends `"cache"` internally.
pub struct CacheFixResolver {
  base_dir: std::path::PathBuf,
  self_hosted: Option<justfixit_jfx::SelfHostedCatalogConfig>,
}

impl CacheFixResolver {
  pub fn new(base_dir: std::path::PathBuf) -> Self {
    Self {
      base_dir,
      self_hosted: None,
    }
  }

  /// Construct a resolver explicitly pinned to a self-hosted catalog origin so
  /// it resolves from `<base_dir>/self-hosted/<16-hex>` without consulting
  /// global process environment variables.
  pub fn new_for_self_hosted(
    base_dir: std::path::PathBuf,
    self_hosted: justfixit_jfx::SelfHostedCatalogConfig,
  ) -> Self {
    Self {
      base_dir,
      self_hosted: Some(self_hosted),
    }
  }

  fn effective_base_dir(&self) -> Result<std::path::PathBuf, String> {
    if let Some(ref cfg) = self.self_hosted {
      return Ok(crate::cache::resolve_effective_catalog_base_dir_for(
        &self.base_dir,
        Some(cfg),
      ));
    }
    crate::cache::resolve_effective_catalog_base_dir(&self.base_dir)
  }
}

impl FixResolver for CacheFixResolver {
  fn resolve<'a>(
    &'a self,
    fix_id: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<JfxPackage, String>> + Send + 'a>> {
    Box::pin(async move {
      let effective_base = self.effective_base_dir()?;
      let cache =
        crate::cache::PackageCache::open_active(&effective_base).map_err(|e| e.to_string())?;
      let bytes = cache.load_by_id(fix_id, None).map_err(|e| e.to_string())?;
      serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    })
  }

  fn resolve_wire<'a>(
    &'a self,
    fix_id: &'a str,
    trusted_key_hex: &'a str,
  ) -> Pin<Box<dyn Future<Output = Option<Result<justfixit_jfx::LoadedPackage, String>>> + Send + 'a>>
  {
    Box::pin(async move {
      let effective_base = match self.effective_base_dir() {
        Ok(dir) => dir,
        Err(e) => {
          return Some(Err(format!(
            "failed to resolve active catalog base dir: {e}"
          )));
        }
      };
      let cache = match crate::cache::PackageCache::open_active(&effective_base) {
        Ok(c) => c,
        Err(e) => return Some(Err(format!("failed to open active package cache: {e}"))),
      };
      match crate::agent::fix_flow::load_cached_verified_package(&cache, fix_id, trusted_key_hex) {
        Ok(crate::agent::fix_flow::VerifiedPackage::Wire(loaded)) => Some(Ok(loaded)),
        Ok(crate::agent::fix_flow::VerifiedPackage::Legacy(_)) => None,
        Err(e) => Some(Err(e.to_string())),
      }
    })
  }

  fn resolve_wire_with_keys<'a>(
    &'a self,
    fix_id: &'a str,
    trusted_keys: &'a [String],
  ) -> Pin<Box<dyn Future<Output = Option<Result<justfixit_jfx::LoadedPackage, String>>> + Send + 'a>>
  {
    Box::pin(async move {
      let effective_base = match self.effective_base_dir() {
        Ok(dir) => dir,
        Err(e) => {
          return Some(Err(format!(
            "failed to resolve active catalog base dir: {e}"
          )));
        }
      };
      let cache = match crate::cache::PackageCache::open_active(&effective_base) {
        Ok(c) => c,
        Err(e) => return Some(Err(format!("failed to open active package cache: {e}"))),
      };
      match crate::agent::fix_flow::load_cached_verified_package_with_keys(
        &cache,
        fix_id,
        trusted_keys,
      ) {
        Ok(crate::agent::fix_flow::VerifiedPackage::Wire(loaded)) => Some(Ok(loaded)),
        Ok(crate::agent::fix_flow::VerifiedPackage::Legacy(_)) => None,
        Err(e) => Some(Err(e.to_string())),
      }
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn cache_fix_resolver_opens_base_dir_cache_without_double_nesting() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cache = crate::cache::PackageCache::new(tmp.path()).expect("init cache");
    let sample_bytes = br#"{"jfx_version":"1.0","package_id":"com.test.sample","version":"1.0.0"}"#;
    cache
      .save_package(
        "com.test.sample",
        "1.0.0",
        1,
        &["macos".to_string(), "windows".to_string()],
        &[],
        sample_bytes,
      )
      .expect("save sample package");

    let resolver = CacheFixResolver::new(tmp.path().to_path_buf());
    // Must NOT create ~/.justfixit/cache/cache/
    let _ = resolver.resolve("com.test.sample").await;
    assert!(
      !tmp.path().join("cache").join("cache").exists(),
      "CacheFixResolver must not create nested cache/cache directory"
    );
    // Verify it actually found the file (deserialization error on minimal JSON, NOT PackageNotFound)
    let err = resolver
      .resolve("com.test.sample")
      .await
      .expect_err("minimal JSON fails JfxPackage deserialize, proving file was found");
    assert!(
      !err.contains("not found") && !err.contains("PackageNotFound"),
      "expected file hit in base_dir/cache, got: {err}"
    );
  }
}
