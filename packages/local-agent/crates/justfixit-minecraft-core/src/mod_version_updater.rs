//! Mod version compatibility checker and update planner.
//!
//! Identifies mods compiled for the wrong Minecraft version and builds
//! an update plan with dependency ordering. HTTP fetching is abstracted
//! through `ModRepository` trait for testability and WASM compatibility.

use crate::mod_scanner::{ModInfo, ModScanner};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LoaderType {
  Fabric,
  Forge,
  NeoForge,
  Quilt,
  Unknown,
}

impl LoaderType {
  pub fn parse(s: &str) -> Self {
    match s.to_lowercase().as_str() {
      "fabric" => Self::Fabric,
      "forge" => Self::Forge,
      "neoforge" => Self::NeoForge,
      "quilt" => Self::Quilt,
      _ => Self::Unknown,
    }
  }

  pub fn as_api_str(&self) -> &'static str {
    match self {
      Self::Fabric => "fabric",
      Self::Forge => "forge",
      Self::NeoForge => "neoforge",
      Self::Quilt => "quilt",
      Self::Unknown => "fabric",
    }
  }
}

impl std::fmt::Display for LoaderType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.as_api_str())
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionMismatch {
  pub mod_id: String,
  pub mod_name: String,
  pub current_version: String,
  pub supported_mc_versions: Vec<String>,
  pub target_mc_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModUpdate {
  pub mod_id: String,
  pub mod_name: String,
  pub old_version: String,
  pub new_version: String,
  pub download_url: String,
  pub sha512: String,
  pub file_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePlan {
  pub updates: Vec<ModUpdate>,
  pub incompatible: Vec<VersionMismatch>,
  pub manual_only: Vec<String>,
}

impl UpdatePlan {
  pub fn empty() -> Self {
    Self {
      updates: Vec::new(),
      incompatible: Vec::new(),
      manual_only: Vec::new(),
    }
  }

  pub fn has_work(&self) -> bool {
    !self.updates.is_empty() || !self.incompatible.is_empty() || !self.manual_only.is_empty()
  }
}

// ---------------------------------------------------------------------------
// Mod repository trait (abstracts HTTP for testability)
// ---------------------------------------------------------------------------

/// A version entry returned from a mod repository query.
#[derive(Debug, Clone)]
pub struct RepositoryVersion {
  pub version_number: String,
  pub game_versions: Vec<String>,
  pub loaders: Vec<String>,
  pub download_url: String,
  pub sha512: String,
  pub file_name: String,
}

/// Abstraction over mod repositories (Modrinth, CurseForge, etc.).
pub trait ModRepository {
  /// Fetch available versions for a mod filtered by MC version and loader.
  /// Returns versions sorted newest-first.
  fn get_versions(
    &self,
    mod_id: &str,
    mc_version: &str,
    loader: &str,
  ) -> Result<Vec<RepositoryVersion>, String>;
}

// ---------------------------------------------------------------------------
// Version checker
// ---------------------------------------------------------------------------

pub struct ModVersionChecker;

impl ModVersionChecker {
  pub fn new() -> Self {
    Self
  }

  /// Compare each mod's dependency on `minecraft` version against the
  /// actual MC version. Returns mismatches.
  pub fn check_mod_versions(&self, mods: &[ModInfo], mc_version: &str) -> Vec<VersionMismatch> {
    let mut mismatches = Vec::new();

    for m in mods {
      let mc_dep = m.dependencies.iter().find(|d| d.mod_id == "minecraft");
      let supported = match mc_dep {
        Some(dep) => match &dep.version_range {
          Some(range) => {
            if version_matches(mc_version, range) {
              continue;
            }
            extract_supported_versions(range)
          }
          None => continue,
        },
        None => continue,
      };

      debug!(
          mod_id = %m.id,
          target = %mc_version,
          supported = ?supported,
          "version mismatch detected"
      );

      mismatches.push(VersionMismatch {
        mod_id: m.id.clone(),
        mod_name: m.name.clone(),
        current_version: m.version.clone(),
        supported_mc_versions: supported,
        target_mc_version: mc_version.to_string(),
      });
    }

    mismatches
  }

  /// Query a mod repository for a compatible version of a mod.
  pub fn find_compatible_update(
    &self,
    mod_id: &str,
    mod_name: &str,
    old_version: &str,
    mc_version: &str,
    loader: LoaderType,
    repo: &dyn ModRepository,
  ) -> Option<ModUpdate> {
    let loader_str = loader.as_api_str();
    let versions = match repo.get_versions(mod_id, mc_version, loader_str) {
      Ok(v) => v,
      Err(e) => {
        warn!(mod_id = %mod_id, error = %e, "failed to query repository");
        return None;
      }
    };

    let compatible = versions.into_iter().find(|v| {
      v.game_versions.iter().any(|gv| gv == mc_version)
        && v.loaders.iter().any(|l| l.to_lowercase() == loader_str)
    });

    compatible.map(|v| {
      info!(
          mod_id = %mod_id,
          old = %old_version,
          new = %v.version_number,
          "found compatible update"
      );
      ModUpdate {
        mod_id: mod_id.to_string(),
        mod_name: mod_name.to_string(),
        old_version: old_version.to_string(),
        new_version: v.version_number,
        download_url: v.download_url,
        sha512: v.sha512,
        file_name: v.file_name,
      }
    })
  }

  /// Build a complete update plan from a list of version mismatches.
  /// Orders updates by dependency graph (dependencies first).
  pub fn plan_updates(
    &self,
    mismatches: &[VersionMismatch],
    mods: &[ModInfo],
    mc_version: &str,
    loader: LoaderType,
    repo: &dyn ModRepository,
  ) -> UpdatePlan {
    if mismatches.is_empty() {
      return UpdatePlan::empty();
    }

    let mut updates = Vec::new();
    let mut incompatible = Vec::new();
    let mut manual_only = Vec::new();

    for mismatch in mismatches {
      match repo.get_versions(&mismatch.mod_id, mc_version, loader.as_api_str()) {
        Ok(versions) if versions.is_empty() => {
          debug!(mod_id = %mismatch.mod_id, "no compatible version found");
          incompatible.push(mismatch.clone());
        }
        Ok(versions) => {
          let compatible = versions.into_iter().find(|v| {
            v.game_versions.iter().any(|gv| gv == mc_version)
              && v
                .loaders
                .iter()
                .any(|l| l.to_lowercase() == loader.as_api_str())
          });
          match compatible {
            Some(v) => {
              updates.push(ModUpdate {
                mod_id: mismatch.mod_id.clone(),
                mod_name: mismatch.mod_name.clone(),
                old_version: mismatch.current_version.clone(),
                new_version: v.version_number,
                download_url: v.download_url,
                sha512: v.sha512,
                file_name: v.file_name,
              });
            }
            None => {
              incompatible.push(mismatch.clone());
            }
          }
        }
        Err(e) => {
          if e.contains("CurseForge") || e.contains("not found") {
            manual_only.push(mismatch.mod_id.clone());
          } else {
            warn!(
                mod_id = %mismatch.mod_id,
                error = %e,
                "failed to query repository, marking incompatible"
            );
            incompatible.push(mismatch.clone());
          }
        }
      }
    }

    // Dependency-order the updates
    updates = Self::dependency_sort(updates, mods);

    UpdatePlan {
      updates,
      incompatible,
      manual_only,
    }
  }

  /// Sort updates so that dependencies come before dependents.
  fn dependency_sort(mut updates: Vec<ModUpdate>, mods: &[ModInfo]) -> Vec<ModUpdate> {
    if updates.len() <= 1 {
      return updates;
    }

    let dep_graph = ModScanner::build_dependency_graph(mods);
    let update_ids: HashSet<String> = updates.iter().map(|u| u.mod_id.clone()).collect();

    // Topological sort: mods with fewer update-internal deps come first
    updates.sort_by(|a, b| {
      let a_deps = count_update_deps(&a.mod_id, &dep_graph, &update_ids);
      let b_deps = count_update_deps(&b.mod_id, &dep_graph, &update_ids);
      a_deps.cmp(&b_deps)
    });

    updates
  }
}

impl Default for ModVersionChecker {
  fn default() -> Self {
    Self::new()
  }
}

/// Count how many of this mod's dependencies are also in the update set.
fn count_update_deps(
  mod_id: &str,
  dep_graph: &HashMap<String, Vec<crate::mod_scanner::Dependency>>,
  update_ids: &HashSet<String>,
) -> usize {
  dep_graph
    .get(mod_id)
    .map(|deps| {
      deps
        .iter()
        .filter(|d| update_ids.contains(&d.mod_id))
        .count()
    })
    .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Version matching helpers
// ---------------------------------------------------------------------------

/// Check whether a MC version satisfies a version range string.
/// Handles common patterns: `~1.21`, `>=1.20`, `[1.20,1.21)`, exact match, `*`.
fn version_matches(mc_version: &str, range: &str) -> bool {
  let range = range.trim();

  if range == "*" || range.is_empty() {
    return true;
  }

  // Exact match
  if range == mc_version {
    return true;
  }

  // Tilde: ~1.21 matches 1.21.x
  if let Some(prefix) = range.strip_prefix('~') {
    let prefix = prefix.trim();
    return mc_version == prefix || mc_version.starts_with(&format!("{prefix}."));
  }

  // Greater-than-or-equal: >=1.20
  if let Some(min) = range.strip_prefix(">=") {
    let min = min.trim();
    return version_cmp(mc_version, min) != std::cmp::Ordering::Less;
  }

  // Maven range: [1.20,1.21) or [1.20,)
  if range.starts_with('[') || range.starts_with('(') {
    return maven_range_matches(mc_version, range);
  }

  // Comma-separated list of versions
  if range.contains(',') && !range.starts_with('[') && !range.starts_with('(') {
    return range.split(',').any(|v| v.trim() == mc_version);
  }

  false
}

fn maven_range_matches(version: &str, range: &str) -> bool {
  let range = range.trim();
  let inclusive_lower = range.starts_with('[');
  let inclusive_upper = range.ends_with(']');

  // Strip ASCII delimiter brackets safely (avoid byte-index panics on non-ASCII
  // trailing characters, #198).
  let Some(inner) = range
    .strip_prefix(['[', '('])
    .and_then(|s| s.strip_suffix([']', ')']))
  else {
    return false;
  };
  if inner.is_empty() {
    return false;
  }
  let parts: Vec<&str> = inner.splitn(2, ',').collect();
  if parts.is_empty() {
    return false;
  }

  let lower = parts[0].trim();
  let upper = if parts.len() > 1 { parts[1].trim() } else { "" };

  // Check lower bound
  if !lower.is_empty() {
    let cmp = version_cmp(version, lower);
    if inclusive_lower {
      if cmp == std::cmp::Ordering::Less {
        return false;
      }
    } else if cmp != std::cmp::Ordering::Greater {
      return false;
    }
  }

  // Check upper bound
  if !upper.is_empty() {
    let cmp = version_cmp(version, upper);
    if inclusive_upper {
      if cmp == std::cmp::Ordering::Greater {
        return false;
      }
    } else if cmp != std::cmp::Ordering::Less {
      return false;
    }
  }

  true
}

/// Compare two version strings component-by-component.
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
  let a_parts: Vec<u64> = a.split('.').filter_map(|s| s.parse().ok()).collect();
  let b_parts: Vec<u64> = b.split('.').filter_map(|s| s.parse().ok()).collect();

  let max_len = a_parts.len().max(b_parts.len());
  for i in 0..max_len {
    let av = a_parts.get(i).copied().unwrap_or(0);
    let bv = b_parts.get(i).copied().unwrap_or(0);
    match av.cmp(&bv) {
      std::cmp::Ordering::Equal => continue,
      other => return other,
    }
  }
  std::cmp::Ordering::Equal
}

/// Extract human-readable supported versions from a range string.
fn extract_supported_versions(range: &str) -> Vec<String> {
  let range = range.trim();

  // If comma-separated (non-Maven), split
  if range.contains(',') && !range.starts_with('[') && !range.starts_with('(') {
    return range.split(',').map(|v| v.trim().to_string()).collect();
  }

  // Tilde
  if let Some(prefix) = range.strip_prefix('~') {
    return vec![format!("{}.*", prefix.trim())];
  }

  vec![range.to_string()]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mod_scanner::{Dependency, ModInfo};

  // Mock repository for testing
  struct MockRepo {
    versions: HashMap<String, Vec<RepositoryVersion>>,
    errors: HashMap<String, String>,
  }

  impl MockRepo {
    fn new() -> Self {
      Self {
        versions: HashMap::new(),
        errors: HashMap::new(),
      }
    }

    fn add_versions(&mut self, mod_id: &str, versions: Vec<RepositoryVersion>) {
      self.versions.insert(mod_id.to_string(), versions);
    }

    fn add_error(&mut self, mod_id: &str, error: &str) {
      self.errors.insert(mod_id.to_string(), error.to_string());
    }
  }

  impl ModRepository for MockRepo {
    fn get_versions(
      &self,
      mod_id: &str,
      _mc_version: &str,
      _loader: &str,
    ) -> Result<Vec<RepositoryVersion>, String> {
      if let Some(err) = self.errors.get(mod_id) {
        return Err(err.clone());
      }
      Ok(self.versions.get(mod_id).cloned().unwrap_or_default())
    }
  }

  fn make_mod(id: &str, version: &str, mc_range: &str) -> ModInfo {
    ModInfo {
      id: id.to_string(),
      name: id.to_string(),
      version: version.to_string(),
      loader: "fabric".to_string(),
      file_path: format!("{id}.jar"),
      dependencies: vec![Dependency {
        mod_id: "minecraft".to_string(),
        version_range: Some(mc_range.to_string()),
        required: true,
      }],
      breaks: vec![],
      conflicts: vec![],
    }
  }

  fn make_repo_version(ver: &str, mc: &str, loader: &str) -> RepositoryVersion {
    RepositoryVersion {
      version_number: ver.to_string(),
      game_versions: vec![mc.to_string()],
      loaders: vec![loader.to_string()],
      download_url: format!("https://cdn.modrinth.com/{ver}.jar"),
      sha512: "a".repeat(128),
      file_name: format!("mod-{ver}.jar"),
    }
  }

  // --- Version matching tests ---

  #[test]
  fn test_version_matches_exact() {
    assert!(version_matches("1.21.5", "1.21.5"));
    assert!(!version_matches("1.21.4", "1.21.5"));
  }

  #[test]
  fn test_version_matches_wildcard() {
    assert!(version_matches("1.21.5", "*"));
    assert!(version_matches("1.20.1", ""));
  }

  #[test]
  fn test_version_matches_tilde() {
    assert!(version_matches("1.21", "~1.21"));
    assert!(version_matches("1.21.5", "~1.21"));
    assert!(version_matches("1.21.0", "~1.21"));
    assert!(!version_matches("1.20.4", "~1.21"));
    assert!(!version_matches("1.22.0", "~1.21"));
  }

  #[test]
  fn test_version_matches_gte() {
    assert!(version_matches("1.21.5", ">=1.20"));
    assert!(version_matches("1.20", ">=1.20"));
    assert!(!version_matches("1.19.4", ">=1.20"));
  }

  #[test]
  fn test_version_matches_maven_range() {
    assert!(version_matches("1.20.1", "[1.20,1.21)"));
    assert!(version_matches("1.20", "[1.20,1.21)"));
    assert!(!version_matches("1.21", "[1.20,1.21)"));
    assert!(!version_matches("1.19.4", "[1.20,1.21)"));
    assert!(version_matches("1.21", "[1.20,1.21]"));
  }

  #[test]
  fn test_version_matches_open_upper_bound() {
    assert!(version_matches("1.20", "[1.20,)"));
    assert!(version_matches("1.99.0", "[1.20,)"));
    assert!(!version_matches("1.19.4", "[1.20,)"));
  }

  #[test]
  fn test_version_matches_malformed_unicode_maven_range_does_not_panic() {
    // Trailing multi-byte char previously panicked at `range.len() - 1` (#198).
    assert!(!version_matches("1.21.5", "[1.20,\u{2026}"));
    assert!(!version_matches("1.21.5", "[\u{1F600}"));
  }

  #[test]
  fn test_version_cmp() {
    assert_eq!(version_cmp("1.21.5", "1.21.5"), std::cmp::Ordering::Equal);
    assert_eq!(version_cmp("1.21.5", "1.21.4"), std::cmp::Ordering::Greater);
    assert_eq!(version_cmp("1.20", "1.21"), std::cmp::Ordering::Less);
    assert_eq!(version_cmp("1.21", "1.21.0"), std::cmp::Ordering::Equal);
  }

  // --- Check mod versions tests ---

  #[test]
  fn test_detects_version_mismatch() {
    let checker = ModVersionChecker::new();
    let mods = vec![make_mod("sodium", "0.5.0", "~1.20")];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");

    assert_eq!(mismatches.len(), 1);
    assert_eq!(mismatches[0].mod_id, "sodium");
    assert_eq!(mismatches[0].target_mc_version, "1.21.5");
  }

  #[test]
  fn test_no_mismatch_when_compatible() {
    let checker = ModVersionChecker::new();
    let mods = vec![make_mod("sodium", "0.6.0", "~1.21")];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");
    assert!(mismatches.is_empty());
  }

  #[test]
  fn test_all_mods_already_compatible() {
    let checker = ModVersionChecker::new();
    let mods = vec![
      make_mod("sodium", "0.6.0", "~1.21"),
      make_mod("iris", "1.7.0", ">=1.21"),
      make_mod("lithium", "0.12.0", "*"),
    ];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");
    assert!(mismatches.is_empty());
  }

  #[test]
  fn test_empty_mod_list() {
    let checker = ModVersionChecker::new();
    let mismatches = checker.check_mod_versions(&[], "1.21.5");
    assert!(mismatches.is_empty());
  }

  #[test]
  fn test_mod_without_minecraft_dep_skipped() {
    let checker = ModVersionChecker::new();
    let mods = vec![ModInfo {
      id: "lib-mod".to_string(),
      name: "Library Mod".to_string(),
      version: "1.0.0".to_string(),
      loader: "fabric".to_string(),
      file_path: "lib.jar".to_string(),
      dependencies: vec![Dependency {
        mod_id: "fabricloader".to_string(),
        version_range: Some(">=0.14".to_string()),
        required: true,
      }],
      breaks: vec![],
      conflicts: vec![],
    }];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");
    assert!(mismatches.is_empty());
  }

  // --- Find compatible update tests ---

  #[test]
  fn test_finds_compatible_update() {
    let checker = ModVersionChecker::new();
    let mut repo = MockRepo::new();
    repo.add_versions(
      "sodium",
      vec![make_repo_version("0.6.0", "1.21.5", "fabric")],
    );

    let update = checker.find_compatible_update(
      "sodium",
      "Sodium",
      "0.5.0",
      "1.21.5",
      LoaderType::Fabric,
      &repo,
    );

    assert!(update.is_some());
    let u = update.unwrap();
    assert_eq!(u.new_version, "0.6.0");
    assert_eq!(u.old_version, "0.5.0");
    assert_eq!(u.mod_id, "sodium");
  }

  #[test]
  fn test_no_update_available() {
    let checker = ModVersionChecker::new();
    let repo = MockRepo::new();

    let update = checker.find_compatible_update(
      "sodium",
      "Sodium",
      "0.5.0",
      "1.21.5",
      LoaderType::Fabric,
      &repo,
    );

    assert!(update.is_none());
  }

  #[test]
  fn test_respects_loader_type_filtering() {
    let checker = ModVersionChecker::new();
    let mut repo = MockRepo::new();
    repo.add_versions("jei", vec![make_repo_version("15.3.0", "1.21.5", "forge")]);

    // Asking for fabric, but only forge version exists
    let update =
      checker.find_compatible_update("jei", "JEI", "15.2.0", "1.21.5", LoaderType::Fabric, &repo);

    assert!(update.is_none());
  }

  #[test]
  fn test_handles_repo_error() {
    let checker = ModVersionChecker::new();
    let mut repo = MockRepo::new();
    repo.add_error("sodium", "connection timeout");

    let update = checker.find_compatible_update(
      "sodium",
      "Sodium",
      "0.5.0",
      "1.21.5",
      LoaderType::Fabric,
      &repo,
    );

    assert!(update.is_none());
  }

  // --- Plan updates tests ---

  #[test]
  fn test_plan_updates_with_available_update() {
    let checker = ModVersionChecker::new();
    let mods = vec![make_mod("sodium", "0.5.0", "~1.20")];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");

    let mut repo = MockRepo::new();
    repo.add_versions(
      "sodium",
      vec![make_repo_version("0.6.0", "1.21.5", "fabric")],
    );

    let plan = checker.plan_updates(&mismatches, &mods, "1.21.5", LoaderType::Fabric, &repo);

    assert_eq!(plan.updates.len(), 1);
    assert_eq!(plan.updates[0].new_version, "0.6.0");
    assert!(plan.incompatible.is_empty());
    assert!(plan.manual_only.is_empty());
  }

  #[test]
  fn test_plan_marks_incompatible_when_no_update() {
    let checker = ModVersionChecker::new();
    let mods = vec![make_mod("old-mod", "1.0.0", "~1.19")];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");

    let repo = MockRepo::new();
    let plan = checker.plan_updates(&mismatches, &mods, "1.21.5", LoaderType::Fabric, &repo);

    assert!(plan.updates.is_empty());
    assert_eq!(plan.incompatible.len(), 1);
    assert_eq!(plan.incompatible[0].mod_id, "old-mod");
  }

  #[test]
  fn test_plan_marks_curseforge_only() {
    let checker = ModVersionChecker::new();
    let mods = vec![make_mod("cf-mod", "2.0.0", "~1.20")];
    let mismatches = checker.check_mod_versions(&mods, "1.21.5");

    let mut repo = MockRepo::new();
    repo.add_error("cf-mod", "CurseForge API key required");

    let plan = checker.plan_updates(&mismatches, &mods, "1.21.5", LoaderType::Fabric, &repo);

    assert!(plan.updates.is_empty());
    assert!(plan.incompatible.is_empty());
    assert_eq!(plan.manual_only.len(), 1);
    assert_eq!(plan.manual_only[0], "cf-mod");
  }

  #[test]
  fn test_plan_dependency_ordering() {
    let checker = ModVersionChecker::new();

    let mods = vec![
      ModInfo {
        id: "iris".to_string(),
        name: "Iris".to_string(),
        version: "1.6.0".to_string(),
        loader: "fabric".to_string(),
        file_path: "iris.jar".to_string(),
        dependencies: vec![
          Dependency {
            mod_id: "minecraft".to_string(),
            version_range: Some("~1.20".to_string()),
            required: true,
          },
          Dependency {
            mod_id: "sodium".to_string(),
            version_range: Some(">=0.5".to_string()),
            required: true,
          },
        ],
        breaks: vec![],
        conflicts: vec![],
      },
      ModInfo {
        id: "sodium".to_string(),
        name: "Sodium".to_string(),
        version: "0.5.0".to_string(),
        loader: "fabric".to_string(),
        file_path: "sodium.jar".to_string(),
        dependencies: vec![Dependency {
          mod_id: "minecraft".to_string(),
          version_range: Some("~1.20".to_string()),
          required: true,
        }],
        breaks: vec![],
        conflicts: vec![],
      },
    ];

    let mismatches = checker.check_mod_versions(&mods, "1.21.5");
    assert_eq!(mismatches.len(), 2);

    let mut repo = MockRepo::new();
    repo.add_versions(
      "sodium",
      vec![make_repo_version("0.6.0", "1.21.5", "fabric")],
    );
    repo.add_versions("iris", vec![make_repo_version("1.7.0", "1.21.5", "fabric")]);

    let plan = checker.plan_updates(&mismatches, &mods, "1.21.5", LoaderType::Fabric, &repo);

    assert_eq!(plan.updates.len(), 2);
    // Sodium should come first (iris depends on sodium)
    assert_eq!(plan.updates[0].mod_id, "sodium");
    assert_eq!(plan.updates[1].mod_id, "iris");
  }

  #[test]
  fn test_plan_empty_mismatches() {
    let checker = ModVersionChecker::new();
    let repo = MockRepo::new();
    let plan = checker.plan_updates(&[], &[], "1.21.5", LoaderType::Fabric, &repo);
    assert!(!plan.has_work());
  }

  #[test]
  fn test_update_plan_empty() {
    let plan = UpdatePlan::empty();
    assert!(!plan.has_work());
    assert!(plan.updates.is_empty());
    assert!(plan.incompatible.is_empty());
    assert!(plan.manual_only.is_empty());
  }

  #[test]
  fn test_loader_type_from_str() {
    assert_eq!(LoaderType::parse("fabric"), LoaderType::Fabric);
    assert_eq!(LoaderType::parse("Forge"), LoaderType::Forge);
    assert_eq!(LoaderType::parse("NEOFORGE"), LoaderType::NeoForge);
    assert_eq!(LoaderType::parse("quilt"), LoaderType::Quilt);
    assert_eq!(LoaderType::parse("rift"), LoaderType::Unknown);
  }

  #[test]
  fn test_loader_type_display() {
    assert_eq!(LoaderType::Fabric.to_string(), "fabric");
    assert_eq!(LoaderType::Forge.to_string(), "forge");
    assert_eq!(LoaderType::NeoForge.to_string(), "neoforge");
  }

  #[test]
  fn test_extract_supported_versions_tilde() {
    let versions = extract_supported_versions("~1.21");
    assert_eq!(versions, vec!["1.21.*"]);
  }

  #[test]
  fn test_extract_supported_versions_range() {
    let versions = extract_supported_versions("[1.20,1.21)");
    assert_eq!(versions, vec!["[1.20,1.21)"]);
  }

  #[test]
  fn test_version_matches_comma_list() {
    assert!(version_matches("1.21.4", "1.21.4,1.21.5"));
    assert!(version_matches("1.21.5", "1.21.4,1.21.5"));
    assert!(!version_matches("1.21.3", "1.21.4,1.21.5"));
  }
}
