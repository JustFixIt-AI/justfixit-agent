//! JFX package loader — reads JFX packages from disk.
//!
//! Loads JSON-serialized `JfxPackage` files and performs structural
//! validation before handing them to the executor.

use crate::JfxPackage;
use std::path::Path;
use tracing::info;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
  #[error("file not found: {0}")]
  NotFound(String),

  #[error("read error: {0}")]
  ReadFailed(String),

  #[error("invalid JSON: {0}")]
  InvalidJson(String),

  #[error("validation failed: {0}")]
  ValidationFailed(String),
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Load a JFX package from a JSON file on disk.
pub fn load_package(path: &Path) -> Result<JfxPackage, LoadError> {
  if !path.exists() {
    return Err(LoadError::NotFound(path.display().to_string()));
  }

  let contents = std::fs::read_to_string(path)
    .map_err(|e| LoadError::ReadFailed(format!("{}: {}", path.display(), e)))?;

  let pkg: JfxPackage = serde_json::from_str(&contents)
    .map_err(|e| LoadError::InvalidJson(format!("{}: {}", path.display(), e)))?;

  validate_structure(&pkg)?;

  info!(
      name = %pkg.name,
      version = %pkg.version,
      steps = pkg.steps.len(),
      path = %path.display(),
      "loaded JFX package from disk"
  );

  Ok(pkg)
}

/// Load all JFX packages from a directory (non-recursive).
///
/// Returns `(filename, package)` pairs. Skips files that fail to load
/// and logs a warning for each.
pub fn load_packages_from_dir(dir: &Path) -> Result<Vec<(String, JfxPackage)>, LoadError> {
  if !dir.is_dir() {
    return Err(LoadError::NotFound(format!(
      "not a directory: {}",
      dir.display()
    )));
  }

  let entries = std::fs::read_dir(dir)
    .map_err(|e| LoadError::ReadFailed(format!("{}: {}", dir.display(), e)))?;

  let mut packages = Vec::new();

  for entry in entries {
    let entry = match entry {
      Ok(e) => e,
      Err(e) => {
        tracing::warn!(error = %e, "failed to read directory entry");
        continue;
      }
    };

    let path = entry.path();
    if path.extension().is_some_and(|ext| ext == "json") {
      match load_package(&path) {
        Ok(pkg) => {
          let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
          packages.push((name, pkg));
        }
        Err(e) => {
          tracing::warn!(
              path = %path.display(),
              error = %e,
              "skipping invalid JFX file"
          );
        }
      }
    }
  }

  Ok(packages)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Basic structural validation: metadata present, steps non-empty,
/// rollback policy present.
fn validate_structure(pkg: &JfxPackage) -> Result<(), LoadError> {
  if pkg.name.is_empty() {
    return Err(LoadError::ValidationFailed("name is empty".into()));
  }

  if pkg.version.is_empty() {
    return Err(LoadError::ValidationFailed("version is empty".into()));
  }

  if pkg.steps.is_empty() {
    return Err(LoadError::ValidationFailed("no steps defined".into()));
  }

  if pkg.signature.is_empty() {
    return Err(LoadError::ValidationFailed("signature is empty".into()));
  }

  // Verify step ordering is sequential starting at 1
  for (i, step) in pkg.steps.iter().enumerate() {
    let expected_order = (i as u32) + 1;
    if step.order != expected_order {
      return Err(LoadError::ValidationFailed(format!(
        "step ordering gap: expected order {}, got {}",
        expected_order, step.order
      )));
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::*;

  fn sample_package() -> JfxPackage {
    JfxPackage {
      id: uuid::Uuid::new_v4(),
      name: "test-fix".into(),
      version: "1.0.0".into(),
      description: "A test fix".into(),
      author: "test".into(),
      tier: FixTier::Safe,
      signature: "deadbeef".repeat(8),
      prerequisites: vec![],
      steps: vec![FixStep {
        order: 1,
        description: "echo hello".into(),
        action: StepAction::Command {
          cmd: "echo".into(),
          args: vec!["hello".into()],
        },
        timeout_seconds: 10,
        on_fail: FailurePolicy::Abort,
      }],
      on_fail: FailurePolicy::Rollback,
      // SECURITY: Test-only hash. Real packages must have verified SHA-256.
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
    }
  }

  #[test]
  fn load_nonexistent_file() {
    let result = load_package(Path::new("/nonexistent/package.json"));
    assert!(matches!(result, Err(LoadError::NotFound(_))));
  }

  #[test]
  fn load_invalid_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.json");
    std::fs::write(&path, "not json at all").unwrap();

    let result = load_package(&path);
    assert!(matches!(result, Err(LoadError::InvalidJson(_))));
  }

  #[test]
  fn load_valid_package() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("good.json");
    let pkg = sample_package();
    let json = serde_json::to_string_pretty(&pkg).unwrap();
    std::fs::write(&path, json).unwrap();

    let loaded = load_package(&path).unwrap();
    assert_eq!(loaded.name, "test-fix");
    assert_eq!(loaded.version, "1.0.0");
    assert_eq!(loaded.steps.len(), 1);
  }

  #[test]
  fn validate_empty_name_rejected() {
    let mut pkg = sample_package();
    pkg.name = String::new();
    let result = validate_structure(&pkg);
    assert!(matches!(result, Err(LoadError::ValidationFailed(_))));
  }

  #[test]
  fn validate_empty_steps_rejected() {
    let mut pkg = sample_package();
    pkg.steps.clear();
    let result = validate_structure(&pkg);
    assert!(matches!(result, Err(LoadError::ValidationFailed(_))));
  }

  #[test]
  fn validate_empty_signature_rejected() {
    let mut pkg = sample_package();
    pkg.signature = String::new();
    let result = validate_structure(&pkg);
    assert!(matches!(result, Err(LoadError::ValidationFailed(_))));
  }

  #[test]
  fn validate_step_order_gap_rejected() {
    let mut pkg = sample_package();
    pkg.steps.push(FixStep {
      order: 5, // gap: should be 2
      description: "second step".into(),
      action: StepAction::Command {
        cmd: "echo".into(),
        args: vec!["world".into()],
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    });
    let result = validate_structure(&pkg);
    assert!(matches!(result, Err(LoadError::ValidationFailed(_))));
  }

  #[test]
  fn load_packages_from_dir_nonexistent() {
    let result = load_packages_from_dir(Path::new("/nonexistent/dir"));
    assert!(matches!(result, Err(LoadError::NotFound(_))));
  }

  #[test]
  fn load_packages_from_dir_mixed_files() {
    let dir = tempfile::tempdir().unwrap();

    // Write a valid package
    let pkg = sample_package();
    let json = serde_json::to_string_pretty(&pkg).unwrap();
    std::fs::write(dir.path().join("good.json"), json).unwrap();

    // Write an invalid json file
    std::fs::write(dir.path().join("bad.json"), "nope").unwrap();

    // Write a non-json file (should be skipped)
    std::fs::write(dir.path().join("readme.txt"), "hello").unwrap();

    let packages = load_packages_from_dir(dir.path()).unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].0, "good.json");
  }
}
