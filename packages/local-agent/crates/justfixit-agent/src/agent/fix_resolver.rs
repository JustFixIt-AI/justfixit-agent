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
