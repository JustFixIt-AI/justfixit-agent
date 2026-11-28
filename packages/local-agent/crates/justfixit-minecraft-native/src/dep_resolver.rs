//! Minecraft mod dependency resolution engine.
//!
//! Ties together the Modrinth API client, download verification, and mod
//! scanner to automatically resolve and install missing mod dependencies.
//! Handles transitive dependencies up to a configurable depth with circular
//! dependency detection.

use crate::modrinth_api::{
  ModrinthClient, ModrinthError, ModrinthFile, ModrinthProject, ModrinthVersion,
};
use crate::{NativeArchiveReader, NativeFileSystem};
use backon::{ExponentialBuilder, Retryable};
use justfixit_minecraft_core::download_verify::full_verify;
use justfixit_minecraft_core::file_backup::FileBackup;
use justfixit_minecraft_core::mod_scanner::ModScanner;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

const DEFAULT_MAX_DEPTH: u8 = 3;
const DEFAULT_MAX_DOWNLOADS: u8 = 10;
const DEFAULT_MAX_MOD_SIZE: u64 = 50 * 1024 * 1024; // 50MB

/// Runtime / loader-provided identifiers that are never downloadable mods.
/// Do NOT list downloadable Modrinth mods here (fabric-api, fabric-language-kotlin,
/// etc.) — QA defect #4 on !67.
const SYSTEM_DEPS: &[&str] = &[
  "minecraft",
  "java",
  "fabricloader",
  "fabric-loader",
  "forge",
  "neoforge",
  "fabric",
  "quilt_loader",
  "quilt-loader",
  "quilt",
];

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedDep {
  pub mod_id: String,
  pub project_name: String,
  pub version: String,
  pub file_path: PathBuf,
  pub sha512: String,
  pub source: ResolveSource,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ResolveSource {
  Modrinth,
  CurseForge, // Future use
  Manual,     // Future use
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionFailure {
  pub mod_id: String,
  pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionReport {
  pub resolved: Vec<ResolvedDep>,
  pub failed: Vec<ResolutionFailure>,
  pub backup_dir: Option<PathBuf>,
  pub transitive_deps_found: usize,
  pub partial_success: bool,
}

#[derive(Debug, Clone)]
pub struct DepResolverConfig {
  pub max_depth: u8,
  pub max_downloads: u8,
  pub max_mod_size: u64,
  pub dry_run: bool,
}

impl Default for DepResolverConfig {
  fn default() -> Self {
    Self {
      max_depth: DEFAULT_MAX_DEPTH,
      max_downloads: DEFAULT_MAX_DOWNLOADS,
      max_mod_size: DEFAULT_MAX_MOD_SIZE,
      dry_run: false,
    }
  }
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
  #[error("backup failed: {0}")]
  BackupFailed(String),
  #[error("modrinth API error: {0}")]
  ApiError(#[from] ModrinthError),
  #[error("I/O error: {0}")]
  IoError(#[from] std::io::Error),
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

pub struct DepResolver {
  client: ModrinthClient,
  config: DepResolverConfig,
}

fn is_safe_filename(name: &str) -> bool {
  crate::modrinth_api::is_safe_mod_filename(name)
}

fn is_retryable(e: &ModrinthError) -> bool {
  matches!(e, ModrinthError::HttpError(_) | ModrinthError::RateLimited)
}

impl DepResolver {
  pub fn new(config: DepResolverConfig) -> Result<Self, ModrinthError> {
    Ok(Self {
      client: ModrinthClient::new()?,
      config,
    })
  }

  pub fn with_client(client: ModrinthClient, config: DepResolverConfig) -> Self {
    Self { client, config }
  }

  pub async fn resolve_missing(
    &self,
    missing_ids: &[String],
    mc_version: &str,
    loader: &str,
    mods_dir: &Path,
  ) -> Result<ResolutionReport, ResolveError> {
    let mut resolved: Vec<ResolvedDep> = Vec::new();
    let mut failed: Vec<ResolutionFailure> = Vec::new();
    let mut transitive_deps_found: usize = 0;
    let mut downloads_count: u8 = 0;

    // Track in-progress IDs for circular dependency detection
    let mut in_progress: HashSet<String> = HashSet::new();

    // Build set of already-installed mod IDs
    let mut installed: HashSet<String> = HashSet::new();
    if mods_dir.is_dir() {
      let scanner = ModScanner::new();
      let native_fs = NativeFileSystem;
      let native_ar = NativeArchiveReader;
      if let Ok(existing_mods) =
        scanner.scan_directory(&mods_dir.display().to_string(), &native_fs, &native_ar)
      {
        for m in &existing_mods {
          installed.insert(m.id.clone());
        }
        debug!(
          count = existing_mods.len(),
          "scanned existing mods in directory"
        );
      }
    }

    // Create backup if not dry_run
    let mut backup: Option<FileBackup> = None;
    if !self.config.dry_run && mods_dir.is_dir() {
      let instance_root = mods_dir.parent().unwrap_or(mods_dir);
      let backup_fs = NativeFileSystem;
      match FileBackup::new(&instance_root.display().to_string(), &backup_fs) {
        Ok(mut b) => {
          if let Err(e) = b.backup_directory(&mods_dir.display().to_string(), &backup_fs) {
            warn!(error = %e, "failed to backup mods directory, continuing");
          }
          backup = Some(b);
        }
        Err(e) => {
          return Err(ResolveError::BackupFailed(e.to_string()));
        }
      }
    }

    // Work queue: (mod_id, depth)
    let mut queue: Vec<(String, u8)> = missing_ids
      .iter()
      .filter(|id| !is_system_dep(id))
      .map(|id| (id.clone(), 0))
      .collect();

    while let Some((mod_id, depth)) = queue.pop() {
      if installed.contains(&mod_id) || in_progress.contains(&mod_id) {
        debug!(mod_id = %mod_id, "skipping already installed or in-progress dep");
        continue;
      }

      if is_system_dep(&mod_id) {
        debug!(mod_id = %mod_id, "skipping system dependency");
        continue;
      }

      if downloads_count >= self.config.max_downloads {
        warn!(
          mod_id = %mod_id,
          limit = self.config.max_downloads,
          "max downloads limit reached, skipping remaining"
        );
        failed.push(ResolutionFailure {
          mod_id,
          reason: format!(
            "max downloads limit ({}) reached",
            self.config.max_downloads
          ),
        });
        continue;
      }

      in_progress.insert(mod_id.clone());

      // Prefer get_project: accepts both slug and Modrinth project id, so
      // transitive deps queued as project ids map to real slugs (defect #5).
      // Fall back to search with EXACT slug/project_id match only — never
      // title fuzzy / first-hit (defect #2: iris-flywheel-compat ≠ flywheel).
      let project = {
        let client = &self.client;
        let mid = &mod_id;
        let direct = (|| async { client.get_project(mid).await })
          .retry(
            ExponentialBuilder::default()
              .with_max_times(3)
              .with_min_delay(std::time::Duration::from_millis(500)),
          )
          .when(|e| is_retryable(e))
          .notify(|e, dur| {
            warn!(mod_id = %mid, error = %e, delay = ?dur, "retrying get_project");
          })
          .await;

        match direct {
          Ok(p) => p,
          Err(ModrinthError::NotFound) => {
            let search_result = (|| async { client.search_mod(mid, loader).await })
              .retry(
                ExponentialBuilder::default()
                  .with_max_times(3)
                  .with_min_delay(std::time::Duration::from_millis(500)),
              )
              .when(|e| is_retryable(e))
              .notify(|e, dur| {
                warn!(mod_id = %mid, error = %e, delay = ?dur, "retrying search");
              })
              .await;
            match search_result {
              Ok(results) => match find_best_project(&results, mid) {
                Some(p) => p.clone(),
                None => {
                  warn!(mod_id = %mod_id, "no exact project match on Modrinth");
                  failed.push(ResolutionFailure {
                    mod_id: mod_id.clone(),
                    reason: "no exact project match on Modrinth".to_string(),
                  });
                  in_progress.remove(&mod_id);
                  continue;
                }
              },
              Err(e) => {
                warn!(mod_id = %mod_id, error = %e, "Modrinth search failed after retries");
                failed.push(ResolutionFailure {
                  mod_id: mod_id.clone(),
                  reason: format!("Modrinth search failed: {e}"),
                });
                in_progress.remove(&mod_id);
                continue;
              }
            }
          }
          Err(e) => {
            warn!(mod_id = %mod_id, error = %e, "Modrinth get_project failed after retries");
            failed.push(ResolutionFailure {
              mod_id: mod_id.clone(),
              reason: format!("Modrinth get_project failed: {e}"),
            });
            in_progress.remove(&mod_id);
            continue;
          }
        }
      };

      // Only mods go into mods/. get_project returns any project type
      // (resourcepack, shader, datapack, plugin, modpack), so reject those
      // before any version lookup or download.
      if !is_mod_project(&project) {
        warn!(mod_id = %mod_id, project_type = %project.project_type, "Modrinth project is not a mod; not installing");
        failed.push(ResolutionFailure {
          mod_id: mod_id.clone(),
          reason: format!(
            "Modrinth project '{}' is a {}, not a mod",
            project.slug, project.project_type
          ),
        });
        in_progress.remove(&mod_id);
        continue;
      }

      // Canonical mod id is the Modrinth slug (not a project id).
      let project_slug = project.slug.clone();
      let project_title = project.title.clone();
      let canonical_mod_id = project_slug.clone();

      // Get versions filtered by MC version and loader (with exponential backoff retry)
      let versions = {
        let client = &self.client;
        let slug = &project_slug;
        let mid = &mod_id;
        let versions_result = (|| async { client.get_versions(slug, mc_version, loader).await })
          .retry(
            ExponentialBuilder::default()
              .with_max_times(3)
              .with_min_delay(std::time::Duration::from_millis(500)),
          )
          .when(|e| is_retryable(e))
          .notify(|e, dur| {
            warn!(mod_id = %mid, slug = %slug, error = %e, delay = ?dur, "retrying get_versions");
          })
          .await;

        match versions_result {
          Ok(v) => v,
          Err(e) => {
            warn!(mod_id = %mod_id, slug = %project_slug, error = %e, "failed to get versions after retries");
            failed.push(ResolutionFailure {
              mod_id: mod_id.clone(),
              reason: format!("failed to get versions: {e}"),
            });
            in_progress.remove(&mod_id);
            continue;
          }
        }
      };

      let version = match select_compatible_version(&versions, mc_version, loader) {
        Some(v) => v,
        None => {
          warn!(mod_id = %mod_id, slug = %project_slug, "no compatible version found");
          failed.push(ResolutionFailure {
            mod_id: canonical_mod_id.clone(),
            reason: format!(
              "no version found for MC {} with {} loader",
              mc_version, loader
            ),
          });
          in_progress.remove(&mod_id);
          continue;
        }
      };

      let version_number = version.version_number.clone();
      let version_deps = version.dependencies.clone();

      let file = match select_primary_file(version) {
        Some(f) => f,
        None => {
          warn!(mod_id = %mod_id, "version has no downloadable files");
          failed.push(ResolutionFailure {
            mod_id: mod_id.clone(),
            reason: "version has no downloadable files".to_string(),
          });
          in_progress.remove(&mod_id);
          continue;
        }
      };

      let file_url = file.url.clone();
      let file_name = file.filename.clone();
      let expected_sha512 = file.hashes.sha512.clone();

      if !is_safe_filename(&file_name) {
        warn!(mod_id = %mod_id, filename = %file_name, "unsafe filename from API");
        failed.push(ResolutionFailure {
          mod_id: mod_id.clone(),
          reason: format!("unsafe filename from API: {}", file_name),
        });
        in_progress.remove(&mod_id);
        continue;
      }

      let dest_path = mods_dir.join(&file_name);

      if self.config.dry_run {
        info!(mod_id = %mod_id, version = %version_number, "dry run: would download {}", file_name);
        resolved.push(ResolvedDep {
          mod_id: canonical_mod_id.clone(),
          project_name: project_title,
          version: version_number,
          file_path: dest_path,
          sha512: expected_sha512,
          source: ResolveSource::Modrinth,
        });
        downloads_count += 1;
        installed.insert(canonical_mod_id.clone());
        installed.insert(mod_id.clone());
      } else {
        // Download into a staging file and verify SHA-512 + JAR structure BEFORE
        // atomically promoting into `mods/` so unverified bytes never land at `dest_path` (#196).
        let staging_path = mods_dir.join(format!(
          ".jfx-dep-{}-{downloads_count}.jar.tmp",
          std::process::id()
        ));
        let expected_opt = (!expected_sha512.is_empty()).then_some(expected_sha512.as_str());
        match self
          .client
          .download_file_verified(&file_url, &staging_path, expected_opt)
          .await
        {
          Ok(bytes) => {
            debug!(mod_id = %mod_id, bytes = bytes, "downloaded mod file to staging");
          }
          Err(e) => {
            let _ = std::fs::remove_file(&staging_path);
            warn!(mod_id = %mod_id, error = %e, "download failed");
            failed.push(ResolutionFailure {
              mod_id: mod_id.clone(),
              reason: format!("download failed: {e}"),
            });
            in_progress.remove(&mod_id);
            continue;
          }
        }

        // Verify the staged download before moving into place
        let verify_fs = NativeFileSystem;
        let verify_ar = NativeArchiveReader;
        match full_verify(
          &staging_path.display().to_string(),
          &expected_sha512,
          self.config.max_mod_size,
          &verify_fs,
          &verify_ar,
        ) {
          Ok(verified) => {
            if let Err(e) = std::fs::rename(&staging_path, &dest_path) {
              let _ = std::fs::remove_file(&staging_path);
              warn!(mod_id = %mod_id, error = %e, "failed to move verified mod into place");
              failed.push(ResolutionFailure {
                mod_id: mod_id.clone(),
                reason: format!("install failed: {e}"),
              });
              in_progress.remove(&mod_id);
              continue;
            }
            info!(
              mod_id = %mod_id,
              version = %version_number,
              sha512 = %verified.sha512,
              "verified and installed mod"
            );
            resolved.push(ResolvedDep {
              mod_id: canonical_mod_id.clone(),
              project_name: project_title,
              version: version_number,
              file_path: dest_path,
              sha512: verified.sha512,
              source: ResolveSource::Modrinth,
            });
            downloads_count += 1;
            installed.insert(canonical_mod_id.clone());
            installed.insert(mod_id.clone());
          }
          Err(e) => {
            warn!(mod_id = %mod_id, error = %e, "verification failed, deleting staged file");
            if let Err(del_err) = std::fs::remove_file(&staging_path) {
              warn!(error = %del_err, "failed to delete bad staged download");
            }
            failed.push(ResolutionFailure {
              mod_id: mod_id.clone(),
              reason: format!("verification failed: {e}"),
            });
            in_progress.remove(&mod_id);
            continue;
          }
        }
      }

      // Queue transitive dependencies if within depth limit. Map Modrinth
      // project ids to slugs before queueing so ResolvedDep.mod_id is a real
      // mod id (QA defect #5).
      if depth < self.config.max_depth {
        for dep in &version_deps {
          if dep.dependency_type != "required" {
            continue;
          }
          let Some(dep_project_id) = &dep.project_id else {
            continue;
          };
          if is_system_dep(dep_project_id) {
            continue;
          }
          let dep_slug = match self.client.get_project(dep_project_id).await {
            Ok(p) => p.slug,
            Err(e) => {
              warn!(
                parent = %canonical_mod_id,
                dep = %dep_project_id,
                error = %e,
                "could not map transitive project id to slug; queueing raw id"
              );
              dep_project_id.clone()
            }
          };
          if installed.contains(&dep_slug)
            || in_progress.contains(&dep_slug)
            || is_system_dep(&dep_slug)
          {
            continue;
          }
          debug!(
            parent = %canonical_mod_id,
            dep = %dep_slug,
            project_id = %dep_project_id,
            depth = depth + 1,
            "queueing transitive dependency"
          );
          queue.push((dep_slug, depth + 1));
          transitive_deps_found += 1;
        }
      }

      in_progress.remove(&mod_id);
    }

    let backup_dir = backup.as_ref().map(|b| PathBuf::from(b.backup_dir()));
    let partial_success = !resolved.is_empty() && !failed.is_empty();

    Ok(ResolutionReport {
      resolved,
      failed,
      backup_dir,
      transitive_deps_found,
      partial_success,
    })
  }
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

fn is_system_dep(id: &str) -> bool {
  SYSTEM_DEPS.iter().any(|d| d.eq_ignore_ascii_case(id))
}

/// True when a Modrinth project may be installed into mods/. An empty
/// `project_type` (older API shapes / hermetic stubs) is accepted; any other
/// type than "mod" is rejected.
fn is_mod_project(p: &ModrinthProject) -> bool {
  p.project_type.is_empty() || p.project_type.eq_ignore_ascii_case("mod")
}

/// Exact slug or project_id match only. No title fuzzy match and no
/// first-result fallback (QA defect #2).
fn find_best_project<'a>(
  results: &'a [ModrinthProject],
  target_id: &str,
) -> Option<&'a ModrinthProject> {
  let target_lower = target_id.to_lowercase();
  results.iter().find(|p| {
    p.slug.to_lowercase() == target_lower
      || (!p.project_id.is_empty() && p.project_id.to_lowercase() == target_lower)
  })
}

fn select_compatible_version<'a>(
  versions: &'a [ModrinthVersion],
  mc_version: &str,
  loader: &str,
) -> Option<&'a ModrinthVersion> {
  versions.iter().find(|v| {
    if v.files.is_empty() {
      return false;
    }
    version_matches_facets(v, mc_version, loader)
  })
}

/// When the API (or a test stub) returns unfiltered versions, require the
/// declared game_version + loader to match. Empty facet lists mean "unknown /
/// stub" and are accepted so hermetic stubs keep working.
fn version_matches_facets(v: &ModrinthVersion, mc_version: &str, loader: &str) -> bool {
  let gv_ok = v.game_versions.is_empty() || v.game_versions.iter().any(|g| g == mc_version);
  let ld_ok = v.loaders.is_empty() || v.loaders.iter().any(|l| l.eq_ignore_ascii_case(loader));
  gv_ok && ld_ok
}

fn select_primary_file(version: &ModrinthVersion) -> Option<&ModrinthFile> {
  version
    .files
    .iter()
    .find(|f| f.primary)
    .or_else(|| version.files.first())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::modrinth_api::{ModrinthFile, ModrinthHashes, ModrinthProject, ModrinthVersion};

  // -----------------------------------------------------------------------
  // find_best_project tests
  // -----------------------------------------------------------------------

  #[test]
  fn is_mod_project_rejects_non_mods() {
    let mk = |t: &str| ModrinthProject {
      slug: "x".to_string(),
      title: String::new(),
      project_type: t.to_string(),
      project_id: String::new(),
    };
    assert!(is_mod_project(&mk("mod")));
    assert!(is_mod_project(&mk("")));
    for t in ["resourcepack", "shader", "datapack", "plugin", "modpack"] {
      assert!(!is_mod_project(&mk(t)), "{t} must be rejected");
    }
  }

  #[test]
  fn find_best_project_exact_slug() {
    let results = vec![
      ModrinthProject {
        slug: "other-mod".to_string(),
        title: "Other Mod".to_string(),
        project_type: "mod".to_string(),
        project_id: String::new(),
      },
      ModrinthProject {
        slug: "sodium".to_string(),
        title: "Sodium".to_string(),
        project_type: "mod".to_string(),
        project_id: String::new(),
      },
    ];

    let result = find_best_project(&results, "sodium");
    assert!(result.is_some());
    assert_eq!(result.unwrap().slug, "sodium");
  }

  #[test]
  fn find_best_project_rejects_title_only_fuzzy() {
    let results = vec![ModrinthProject {
      slug: "iris-shaders".to_string(),
      title: "Iris".to_string(),
      project_type: "mod".to_string(),
      project_id: String::new(),
    }];

    // Title match alone is not enough (defect #2).
    assert!(find_best_project(&results, "Iris").is_none());
  }

  #[test]
  fn find_best_project_rejects_first_result_fallback() {
    let results = vec![ModrinthProject {
      slug: "iris-flywheel-compat".to_string(),
      title: "Iris Flywheel Compat".to_string(),
      project_type: "mod".to_string(),
      project_id: "irisflw".to_string(),
    }];

    // Near-match must not install as flywheel (defect #2).
    assert!(find_best_project(&results, "flywheel").is_none());
  }

  #[test]
  fn find_best_project_matches_project_id() {
    let results = vec![ModrinthProject {
      slug: "cloth-config".to_string(),
      title: "Cloth Config API".to_string(),
      project_type: "mod".to_string(),
      project_id: "YL57xq9U".to_string(),
    }];

    let result = find_best_project(&results, "YL57xq9U");
    assert_eq!(result.unwrap().slug, "cloth-config");
  }

  #[test]
  fn find_best_project_empty_results() {
    let results: Vec<ModrinthProject> = vec![];
    let result = find_best_project(&results, "sodium");
    assert!(result.is_none());
  }

  #[test]
  fn find_best_project_case_insensitive() {
    let results = vec![ModrinthProject {
      slug: "Sodium".to_string(),
      title: "sodium".to_string(),
      project_type: "mod".to_string(),
      project_id: String::new(),
    }];

    let result = find_best_project(&results, "SODIUM");
    assert!(result.is_some());
    assert_eq!(result.unwrap().slug, "Sodium");
  }

  // -----------------------------------------------------------------------
  // select_version tests
  // -----------------------------------------------------------------------

  #[test]
  fn select_version_newest_with_files() {
    let versions = vec![
      ModrinthVersion {
        id: "v1".to_string(),
        version_number: "1.0.0".to_string(),
        game_versions: vec!["1.21.4".to_string()],
        loaders: vec!["fabric".to_string()],
        files: vec![ModrinthFile {
          url: "https://cdn.modrinth.com/v1.jar".to_string(),
          filename: "mod-1.0.0.jar".to_string(),
          hashes: ModrinthHashes {
            sha512: "abc".to_string(),
            sha1: "def".to_string(),
          },
          size: 1000,
          primary: true,
        }],
        dependencies: vec![],
      },
      ModrinthVersion {
        id: "v2".to_string(),
        version_number: "0.9.0".to_string(),
        game_versions: vec!["1.21.4".to_string()],
        loaders: vec!["fabric".to_string()],
        files: vec![ModrinthFile {
          url: "https://cdn.modrinth.com/v2.jar".to_string(),
          filename: "mod-0.9.0.jar".to_string(),
          hashes: ModrinthHashes {
            sha512: "xyz".to_string(),
            sha1: "123".to_string(),
          },
          size: 900,
          primary: true,
        }],
        dependencies: vec![],
      },
    ];

    let result = select_compatible_version(&versions, "1.21.4", "fabric");
    assert!(result.is_some());
    assert_eq!(result.unwrap().id, "v1");
  }

  #[test]
  fn select_version_skips_empty_files() {
    let versions = vec![
      ModrinthVersion {
        id: "v1".to_string(),
        version_number: "2.0.0".to_string(),
        game_versions: vec![],
        loaders: vec![],
        files: vec![],
        dependencies: vec![],
      },
      ModrinthVersion {
        id: "v2".to_string(),
        version_number: "1.0.0".to_string(),
        game_versions: vec![],
        loaders: vec![],
        files: vec![ModrinthFile {
          url: "https://cdn.modrinth.com/v2.jar".to_string(),
          filename: "mod.jar".to_string(),
          hashes: ModrinthHashes::default(),
          size: 500,
          primary: true,
        }],
        dependencies: vec![],
      },
    ];

    let result = select_compatible_version(&versions, "1.21.4", "fabric");
    assert!(result.is_some());
    assert_eq!(result.unwrap().id, "v2");
  }

  #[test]
  fn select_version_empty_list() {
    let versions: Vec<ModrinthVersion> = vec![];
    let result = select_compatible_version(&versions, "1.21.4", "fabric");
    assert!(result.is_none());
  }

  // -----------------------------------------------------------------------
  // select_primary_file tests
  // -----------------------------------------------------------------------

  #[test]
  fn select_primary_file_selects_primary() {
    let version = ModrinthVersion {
      id: "v1".to_string(),
      version_number: "1.0.0".to_string(),
      game_versions: vec![],
      loaders: vec![],
      files: vec![
        ModrinthFile {
          url: "https://cdn.modrinth.com/sources.jar".to_string(),
          filename: "mod-sources.jar".to_string(),
          hashes: ModrinthHashes::default(),
          size: 2000,
          primary: false,
        },
        ModrinthFile {
          url: "https://cdn.modrinth.com/mod.jar".to_string(),
          filename: "mod.jar".to_string(),
          hashes: ModrinthHashes::default(),
          size: 1000,
          primary: true,
        },
      ],
      dependencies: vec![],
    };

    let result = select_primary_file(&version);
    assert!(result.is_some());
    assert_eq!(result.unwrap().filename, "mod.jar");
  }

  #[test]
  fn select_primary_file_fallback_to_first() {
    let version = ModrinthVersion {
      id: "v1".to_string(),
      version_number: "1.0.0".to_string(),
      game_versions: vec![],
      loaders: vec![],
      files: vec![
        ModrinthFile {
          url: "https://cdn.modrinth.com/first.jar".to_string(),
          filename: "first.jar".to_string(),
          hashes: ModrinthHashes::default(),
          size: 500,
          primary: false,
        },
        ModrinthFile {
          url: "https://cdn.modrinth.com/second.jar".to_string(),
          filename: "second.jar".to_string(),
          hashes: ModrinthHashes::default(),
          size: 600,
          primary: false,
        },
      ],
      dependencies: vec![],
    };

    let result = select_primary_file(&version);
    assert!(result.is_some());
    assert_eq!(result.unwrap().filename, "first.jar");
  }

  // -----------------------------------------------------------------------
  // Config tests
  // -----------------------------------------------------------------------

  #[test]
  fn config_default_values() {
    let config = DepResolverConfig::default();
    assert_eq!(config.max_depth, 3);
    assert_eq!(config.max_downloads, 10);
    assert_eq!(config.max_mod_size, 50 * 1024 * 1024);
    assert!(!config.dry_run);
  }

  // -----------------------------------------------------------------------
  // is_system_dep tests
  // -----------------------------------------------------------------------

  #[test]
  fn system_deps_detected() {
    assert!(is_system_dep("minecraft"));
    assert!(is_system_dep("java"));
    assert!(is_system_dep("fabricloader"));
    assert!(is_system_dep("fabric-loader"));
    assert!(is_system_dep("forge"));
    assert!(is_system_dep("neoforge"));
    assert!(is_system_dep("fabric"));
    assert!(is_system_dep("quilt_loader"));
    assert!(is_system_dep("quilt"));
    // Downloadable Modrinth mods must NOT be system deps (defect #4).
    assert!(!is_system_dep("fabric-api"));
    assert!(!is_system_dep("fabric-language-kotlin"));
  }

  #[test]
  fn non_system_deps_not_detected() {
    assert!(!is_system_dep("sodium"));
    assert!(!is_system_dep("iris"));
    assert!(!is_system_dep("lithium"));
    assert!(!is_system_dep("create"));
    assert!(!is_system_dep("cloth-config"));
  }

  // -----------------------------------------------------------------------
  // ResolveSource serialization tests
  // -----------------------------------------------------------------------

  #[test]
  fn resolve_source_serialization() {
    let modrinth = ResolveSource::Modrinth;
    let json = serde_json::to_string(&modrinth).unwrap();
    assert_eq!(json, "\"Modrinth\"");

    let cursed = ResolveSource::CurseForge;
    let json = serde_json::to_string(&cursed).unwrap();
    assert_eq!(json, "\"CurseForge\"");

    let manual = ResolveSource::Manual;
    let json = serde_json::to_string(&manual).unwrap();
    assert_eq!(json, "\"Manual\"");

    let deserialized: ResolveSource = serde_json::from_str("\"Modrinth\"").unwrap();
    assert_eq!(deserialized, ResolveSource::Modrinth);
  }

  // -----------------------------------------------------------------------
  // ResolutionReport serialization tests
  // -----------------------------------------------------------------------

  #[test]
  fn resolution_report_empty_serializes() {
    let report = ResolutionReport {
      resolved: vec![],
      failed: vec![],
      backup_dir: None,
      transitive_deps_found: 0,
      partial_success: false,
    };

    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"resolved\":[]"));
    assert!(json.contains("\"failed\":[]"));
    assert!(json.contains("\"transitive_deps_found\":0"));
    assert!(json.contains("\"partial_success\":false"));
  }

  // -----------------------------------------------------------------------
  // Async resolver tests
  // -----------------------------------------------------------------------

  #[tokio::test]
  async fn resolve_empty_missing_ids() {
    let config = DepResolverConfig {
      dry_run: true,
      ..Default::default()
    };
    let resolver = DepResolver::new(config).unwrap();
    let tmp = tempfile::TempDir::new().unwrap();
    let mods_dir = tmp.path().join("mods");
    std::fs::create_dir(&mods_dir).unwrap();

    let result = resolver
      .resolve_missing(&[], "1.21.4", "fabric", &mods_dir)
      .await;
    assert!(result.is_ok());
    let report = result.unwrap();
    assert!(report.resolved.is_empty());
    assert!(report.failed.is_empty());
    assert_eq!(report.transitive_deps_found, 0);
    assert!(!report.partial_success);
  }

  #[tokio::test]
  async fn system_deps_filtered_from_queue() {
    let config = DepResolverConfig {
      dry_run: true,
      ..Default::default()
    };
    let resolver = DepResolver::new(config).unwrap();
    let tmp = tempfile::TempDir::new().unwrap();
    let mods_dir = tmp.path().join("mods");
    std::fs::create_dir(&mods_dir).unwrap();

    let missing = vec![
      "minecraft".to_string(),
      "java".to_string(),
      "fabricloader".to_string(),
    ];

    let result = resolver
      .resolve_missing(&missing, "1.21.4", "fabric", &mods_dir)
      .await;
    assert!(result.is_ok());
    let report = result.unwrap();
    // All system deps should be filtered out before any API calls
    assert!(report.resolved.is_empty());
    assert!(report.failed.is_empty());
  }

  #[tokio::test]
  async fn already_installed_skipped() {
    let config = DepResolverConfig {
      dry_run: true,
      ..Default::default()
    };
    let resolver = DepResolver::new(config).unwrap();
    let tmp = tempfile::TempDir::new().unwrap();
    let mods_dir = tmp.path().join("mods");
    std::fs::create_dir(&mods_dir).unwrap();

    // Create a fake fabric mod JAR so the scanner finds it as installed
    let jar_path = mods_dir.join("sodium-0.6.0.jar");
    let file = std::fs::File::create(&jar_path).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("fabric.mod.json", options).unwrap();
    zip
      .write_all(br#"{"id": "sodium", "version": "0.6.0", "name": "Sodium", "depends": {}}"#)
      .unwrap();
    zip.finish().unwrap();

    // Try to resolve "sodium" which is already installed
    let missing = vec!["sodium".to_string()];
    let result = resolver
      .resolve_missing(&missing, "1.21.4", "fabric", &mods_dir)
      .await;
    assert!(result.is_ok());
    let report = result.unwrap();
    assert!(report.resolved.is_empty());
    assert!(report.failed.is_empty());
  }

  // -----------------------------------------------------------------------
  // extract_missing_dep_id tests
  // -----------------------------------------------------------------------

  #[test]
  fn extract_missing_dep_id_parses_description() {
    let desc = "Mod 'iris' requires 'sodium' which is not installed";
    let result = extract_missing_dep_id(desc);
    assert_eq!(result, Some("sodium".to_string()));
  }

  #[test]
  fn extract_missing_dep_id_malformed() {
    let desc = "Something went wrong";
    let result = extract_missing_dep_id(desc);
    assert!(result.is_none());
  }

  #[test]
  fn extract_missing_dep_id_single_quote() {
    let desc = "Mod 'iris' is broken";
    let result = extract_missing_dep_id(desc);
    assert!(result.is_none());
  }

  // -----------------------------------------------------------------------
  // ResolveError display tests
  // -----------------------------------------------------------------------

  #[test]
  fn resolve_error_display() {
    let err = ResolveError::BackupFailed("disk full".to_string());
    assert_eq!(err.to_string(), "backup failed: disk full");

    let err = ResolveError::IoError(std::io::Error::new(
      std::io::ErrorKind::NotFound,
      "file not found",
    ));
    assert!(err.to_string().contains("I/O error"));
  }

  // -----------------------------------------------------------------------
  // ResolutionFailure tests
  // -----------------------------------------------------------------------

  #[test]
  fn resolution_failure_serializes() {
    let failure = ResolutionFailure {
      mod_id: "missing-mod".to_string(),
      reason: "not found on Modrinth".to_string(),
    };
    let json = serde_json::to_string(&failure).unwrap();
    assert!(json.contains("missing-mod"));
    assert!(json.contains("not found on Modrinth"));
  }

  // -----------------------------------------------------------------------
  // ResolvedDep tests
  // -----------------------------------------------------------------------

  #[test]
  fn resolved_dep_serializes() {
    let dep = ResolvedDep {
      mod_id: "sodium".to_string(),
      project_name: "Sodium".to_string(),
      version: "0.6.0".to_string(),
      file_path: PathBuf::from("/tmp/mods/sodium-0.6.0.jar"),
      sha512: "abc123".to_string(),
      source: ResolveSource::Modrinth,
    };
    let json = serde_json::to_string(&dep).unwrap();
    assert!(json.contains("\"sodium\""));
    assert!(json.contains("\"Sodium\""));
    assert!(json.contains("\"0.6.0\""));
    assert!(json.contains("Modrinth"));
  }

  // -----------------------------------------------------------------------
  // is_safe_filename tests (Fix 1: path traversal prevention)
  // -----------------------------------------------------------------------

  #[test]
  fn test_is_safe_filename_valid() {
    assert!(is_safe_filename("sodium-0.6.0.jar"));
    assert!(is_safe_filename("mod-file.jar"));
    assert!(is_safe_filename("iris-1.7.5+mc1.21.4.jar"));
    assert!(is_safe_filename("a.jar"));
  }

  #[test]
  fn test_is_safe_filename_rejects_path_traversal() {
    assert!(!is_safe_filename("../../etc/passwd"));
    assert!(!is_safe_filename("../malicious.jar"));
    assert!(!is_safe_filename("subdir/mod.jar"));
    assert!(!is_safe_filename("sub\\dir\\mod.jar"));
    assert!(!is_safe_filename(".."));
    assert!(!is_safe_filename("."));
    assert!(!is_safe_filename(""));
    assert!(!is_safe_filename("foo..bar/baz.jar"));
    assert!(!is_safe_filename("a"));
    assert!(!is_safe_filename("C:evil.jar"));
    assert!(!is_safe_filename("mod.jar:ads"));
    assert!(!is_safe_filename("CON.jar"));
    assert!(!is_safe_filename(".hidden.jar"));
    assert!(!is_safe_filename("mod.jar "));
  }

  #[test]
  fn test_unsafe_filename_rejected() {
    // Verify path traversal patterns are caught
    assert!(!is_safe_filename("../../etc/passwd"));
    assert!(!is_safe_filename("..\\..\\windows\\system32\\config.jar"));
    assert!(!is_safe_filename("/etc/shadow"));
    assert!(!is_safe_filename("C:\\Windows\\System32\\evil.jar"));
  }

  // -----------------------------------------------------------------------
  // is_retryable tests
  // -----------------------------------------------------------------------

  #[test]
  fn test_is_retryable() {
    assert!(is_retryable(&ModrinthError::HttpError(
      "timeout".to_string()
    )));
    assert!(is_retryable(&ModrinthError::RateLimited));
    assert!(!is_retryable(&ModrinthError::NotFound));
    assert!(!is_retryable(&ModrinthError::ParseError(
      "bad json".to_string()
    )));
  }

  use std::io::Write;
}

// ---------------------------------------------------------------------------
// Extraction helper (used by MinecraftRepair::resolve_dependencies)
// ---------------------------------------------------------------------------

pub fn extract_missing_dep_id(description: &str) -> Option<String> {
  let parts: Vec<&str> = description.split('\'').collect();
  if parts.len() >= 4 {
    Some(parts[3].to_string())
  } else {
    warn!(description = %description, "failed to extract dep ID from diagnostic description");
    None
  }
}
