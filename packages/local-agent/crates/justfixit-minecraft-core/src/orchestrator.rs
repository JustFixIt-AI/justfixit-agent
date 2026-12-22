//! Minecraft diagnostic orchestrator.
//!
//! Coordinates crash parsing, mod scanning, and memory tuning into a
//! unified diagnostic report. Uses I/O traits for WASM compatibility.

use crate::config_validator;
use crate::crash_parser::{self, CrashReport, FailureType};
use crate::launcher_version::normalize_launcher_version_id;
use crate::log_parser;
use crate::memory_tuner::MemoryTuner;
use crate::mod_scanner::{ModInfo, ModScanner};
use crate::mod_version_updater::ModVersionChecker;
use crate::{
  ArchiveReader, DiagnosticIssue, DiagnosticReport, FileSystem, IssueCategory, IssueSeverity,
  RepairSuggestion,
};
use tracing::{debug, info, warn};

pub struct MinecraftDiagnostics;

impl MinecraftDiagnostics {
  pub fn diagnose(
    instance_path: &str,
    system_ram_bytes: u64,
    fs: &dyn FileSystem,
    ar: &dyn ArchiveReader,
  ) -> DiagnosticReport {
    info!(path = %instance_path, "starting Minecraft diagnostic scan");

    let mut issues = Vec::new();
    let mut suggestions = Vec::new();
    let mut crash_reports_analyzed = 0;
    let mut mods_scanned = 0;
    let mut minecraft_version: Option<String> = None;
    let mut loader_type: Option<String> = None;
    let mut saw_unsupported_class_version = false;

    // 1. Parse crash reports
    let crash_dir = format!("{}/crash-reports", instance_path);
    if fs.is_directory(&crash_dir) {
      match crash_parser::parse_crash_directory(&crash_dir, fs) {
        Ok(reports) => {
          crash_reports_analyzed = reports.len();
          for report in &reports {
            if minecraft_version.is_none() {
              minecraft_version.clone_from(&report.minecraft_version);
            }
            if report.failure_type == FailureType::UnsupportedClassVersionError {
              saw_unsupported_class_version = true;
            }
            analyze_crash_report(report, &mut issues, &mut suggestions);
          }
        }
        Err(e) => {
          warn!(error = %e, "failed to parse crash reports");
        }
      }
    } else {
      debug!("no crash-reports directory found");
    }

    // 1a. Fall back to launcher_profiles.json for MC version and loader hint
    // when crash reports did not carry one.
    if minecraft_version.is_none()
      && let Some((ver, loader_hint)) = detect_from_launcher_profiles(instance_path, fs)
    {
      minecraft_version = Some(ver);
      if loader_type.is_none() {
        loader_type = loader_hint;
      }
    }

    // 1b. Read the game log.
    //
    // Crash reports only exist when the game RAN and then died. A game that
    // never starts is refused by the loader before any report is written, so
    // the crash directory is empty and — without this — the scan reports a
    // healthy instance. `latest.log` is where that refusal is recorded, which
    // makes it the only evidence for the more common complaint.
    let game_log = log_parser::read_latest_log(instance_path, fs);
    if let Some(ref log) = game_log {
      let log_issues = log_parser::analyze_game_log(log);
      if !log_issues.is_empty() {
        debug!(
          count = log_issues.len(),
          "startup refusals found in latest.log"
        );
      }
      issues.extend(log_issues);
    } else {
      debug!("no logs/latest.log found");
    }

    if saw_unsupported_class_version
      && !issues
        .iter()
        .any(|i| i.category == IssueCategory::JavaVersion)
    {
      issues.push(DiagnosticIssue {
        severity: IssueSeverity::Critical,
        category: IssueCategory::JavaVersion,
        description:
          "UnsupportedClassVersionError: installed Java runtime is older than this Minecraft version requires."
            .to_string(),
        affected_mods: Vec::new(),
      });
    }

    // 2. Scan mods
    let mods_dir = format!("{}/mods", instance_path);
    if fs.is_directory(&mods_dir) {
      let scanner = ModScanner::new();
      match scanner.scan_directory_with_corrupt(&mods_dir, fs, ar) {
        Ok((mods, corrupt_jars)) => {
          mods_scanned = mods.len();

          if !corrupt_jars.is_empty() {
            let names: Vec<String> = corrupt_jars.iter().map(|c| c.file_name.clone()).collect();
            issues.push(DiagnosticIssue {
              severity: IssueSeverity::Critical,
              category: IssueCategory::CrashDetected,
              description: format!(
                "Corrupt or truncated mod JAR(s) detected in mods/: {}",
                names.join(", ")
              ),
              affected_mods: names,
            });
          }

          let fabric_mods: Vec<&ModInfo> = mods.iter().filter(|m| m.loader == "fabric").collect();
          let forge_mods: Vec<&ModInfo> = mods
            .iter()
            .filter(|m| m.loader == "forge" || m.loader == "neoforge")
            .collect();

          if !fabric_mods.is_empty() && !forge_mods.is_empty() {
            let fabric_ids: Vec<String> = fabric_mods.iter().map(|m| m.id.clone()).collect();
            let forge_ids: Vec<String> = forge_mods.iter().map(|m| m.id.clone()).collect();

            issues.push(DiagnosticIssue {
              severity: IssueSeverity::Critical,
              category: IssueCategory::LoaderMismatch,
              description: format!(
                "Mixed mod loaders detected: {} Fabric mod(s) and {} Forge/NeoForge mod(s)",
                fabric_mods.len(),
                forge_mods.len()
              ),
              affected_mods: fabric_ids.into_iter().chain(forge_ids).collect(),
            });

            suggestions.push(RepairSuggestion {
                            priority: 1,
                            description: "Remove mods from the wrong loader. Check which loader your instance uses and remove incompatible mods.".to_string(),
                            automated: true,
                            category: IssueCategory::LoaderMismatch,
                        });
          }

          if fabric_mods.len() > forge_mods.len() {
            loader_type = Some("fabric".to_string());
          } else if !forge_mods.is_empty() {
            loader_type = Some("forge".to_string());
          }

          // Detect duplicate mod IDs directly from mods/ when not already emitted from latest.log.
          if !issues
            .iter()
            .any(|i| i.category == IssueCategory::ModConflict)
          {
            let mut id_counts: std::collections::BTreeMap<&str, usize> =
              std::collections::BTreeMap::new();
            for m in &mods {
              if !m.id.is_empty() && m.id != "unknown" {
                *id_counts.entry(m.id.as_str()).or_insert(0) += 1;
              }
            }
            let dup_ids: Vec<String> = id_counts
              .into_iter()
              .filter(|(_, count)| *count > 1)
              .map(|(id, _)| id.to_string())
              .collect();
            if !dup_ids.is_empty() {
              issues.push(DiagnosticIssue {
                severity: IssueSeverity::Critical,
                category: IssueCategory::ModConflict,
                description: format!("Duplicate mod(s) detected in mods/: {}", dup_ids.join(", ")),
                affected_mods: dup_ids,
              });
            }
          }

          // Detect MC-version mismatches directly from mod metadata when not already emitted from latest.log.
          if let Some(ref mc_ver) = minecraft_version
            && !issues
              .iter()
              .any(|i| i.category == IssueCategory::VersionIncompatibility)
          {
            let mismatches = ModVersionChecker::new().check_mod_versions(&mods, mc_ver);
            if !mismatches.is_empty() {
              let mod_ids: Vec<String> = mismatches.iter().map(|m| m.mod_id.clone()).collect();
              issues.push(DiagnosticIssue {
                severity: IssueSeverity::Critical,
                category: IssueCategory::VersionIncompatibility,
                description: format!(
                  "Incompatible mod version(s) for Minecraft {mc_ver}: {}",
                  mod_ids.join(", ")
                ),
                affected_mods: mod_ids,
              });
            }
          }

          check_dependencies(&mods, &mut issues, &mut suggestions);

          let tuner = MemoryTuner::new();
          let recommendation = tuner.recommend(mods_scanned, system_ram_bytes);

          if recommendation.xmx_mb > 2048 {
            suggestions.push(RepairSuggestion {
              priority: 3,
              description: format!(
                "Recommended memory: -Xmx{}M for {} mods (system has {}MB RAM)",
                recommendation.xmx_mb,
                mods_scanned,
                system_ram_bytes / (1024 * 1024)
              ),
              automated: true,
              category: IssueCategory::OutOfMemory,
            });
          }
        }
        Err(e) => {
          warn!(error = %e, "failed to scan mods directory");
        }
      }
    }

    // 3. Validate config/*.json and config/*.toml syntax directly
    for cfg in config_validator::validate_config_directory(instance_path, fs) {
      issues.push(DiagnosticIssue {
        severity: IssueSeverity::Critical,
        category: IssueCategory::CrashDetected,
        description: format!("Corrupt config file '{}': {}", cfg.relative_path, cfg.error),
        affected_mods: vec![cfg.relative_path],
      });
    }

    DiagnosticReport {
      instance_path: instance_path.to_string(),
      minecraft_version,
      loader_type,
      issues,
      suggestions,
      crash_reports_analyzed,
      mods_scanned,
    }
  }
}

fn detect_from_launcher_profiles(
  instance_path: &str,
  fs: &dyn FileSystem,
) -> Option<(String, Option<String>)> {
  let clean_root = instance_path.trim_end_matches(['/', '\\']);
  let profiles_path = format!("{clean_root}/launcher_profiles.json");
  let text = fs.read_file_text(&profiles_path)?;
  let json: serde_json::Value = serde_json::from_str(&text).ok()?;
  let profiles = json.get("profiles")?.as_object()?;
  let mut best_ver: Option<&str> = None;
  let mut best_time: Option<&str> = None;
  for profile in profiles.values() {
    let last_used = profile.get("lastUsed").and_then(|v| v.as_str());
    let Some(ver) = profile.get("lastVersionId").and_then(|v| v.as_str()) else {
      continue;
    };
    if best_time.is_none() || last_used > best_time {
      best_ver = Some(ver);
      best_time = last_used;
    }
  }
  let raw_ver = best_ver?;
  let (mc_ver, loader_hint) = normalize_launcher_version_id(raw_ver);
  if mc_ver.is_empty() {
    None
  } else {
    Some((mc_ver, loader_hint))
  }
}

fn analyze_crash_report(
  report: &CrashReport,
  issues: &mut Vec<DiagnosticIssue>,
  suggestions: &mut Vec<RepairSuggestion>,
) {
  issues.push(DiagnosticIssue {
    severity: IssueSeverity::Critical,
    category: IssueCategory::CrashDetected,
    description: format!(
      "Crash detected: {} — {}",
      report.failure_type,
      report
        .exception_message
        .as_deref()
        .unwrap_or("unknown cause")
    ),
    affected_mods: report.suspected_mods.clone(),
  });

  match report.failure_type {
    FailureType::OutOfMemoryError => {
      suggestions.push(RepairSuggestion {
                priority: 1,
                description: "Increase JVM memory allocation (-Xmx). Current allocation is insufficient for your mod count.".to_string(),
                automated: true,
                category: IssueCategory::OutOfMemory,
            });
    }
    FailureType::UnsupportedClassVersionError => {
      suggestions.push(RepairSuggestion {
        priority: 1,
        description: "Install or configure the correct Java version for your Minecraft version."
          .to_string(),
        automated: true,
        category: IssueCategory::JavaVersion,
      });
    }
    FailureType::MixinApplyError => {
      suggestions.push(RepairSuggestion {
        priority: 2,
        description: format!(
          "Mixin conflict detected. Suspected mods: {}. Try disabling one at a time.",
          report.suspected_mods.join(", ")
        ),
        automated: false,
        category: IssueCategory::MixinConflict,
      });
    }
    FailureType::ModLoadingException => {
      suggestions.push(RepairSuggestion {
        priority: 1,
        description:
          "Mod loading failed. Check for missing dependencies or version incompatibilities."
            .to_string(),
        automated: true,
        category: IssueCategory::MissingDependency,
      });
    }
    FailureType::NoClassDefFoundError => {
      suggestions.push(RepairSuggestion {
        priority: 2,
        description:
          "Missing class at runtime — likely a missing library mod or wrong mod version."
            .to_string(),
        automated: true,
        category: IssueCategory::MissingDependency,
      });
    }
    FailureType::Other => {
      suggestions.push(RepairSuggestion {
        priority: 3,
        description: "Unclassified crash. Review crash log for details.".to_string(),
        automated: false,
        category: IssueCategory::CrashDetected,
      });
    }
  }
}

/// Ids supplied by the game, the JVM or the mod loader itself. They are never
/// Modrinth mods, so a "missing" one is not something the dependency fix can
/// install.
///
/// `fabric-api` is deliberately NOT here (MR !67 QA Defect A, issue #1): it is
/// an ordinary Modrinth mod that the resolver installs, so a mod whose only
/// missing dependency is fabric-api must produce a finding. It used to be
/// listed here — a leftover of the old `SYSTEM_DEPS` behaviour that
/// `dep_resolver.rs` already dropped — which silently hid that finding.
const PLATFORM_DEPENDENCY_IDS: &[&str] =
  &["minecraft", "java", "fabricloader", "forge", "neoforge"];

/// The Fabric API mod's own id.
const FABRIC_API_ID: &str = "fabric-api";

/// Ids that match the Fabric API module pattern but are separate mods, NOT
/// bundled inside fabric-api (e.g. lucko's fabric-permissions-api).
const NOT_FABRIC_API_MODULES: &[&str] = &["fabric-permissions-api-v0"];

/// True when `id` is a module bundled inside (and re-exported by) Fabric API,
/// such as `fabric-rendering-v1`, `fabric-rendering-fluids-v1` or
/// `fabric-api-base` (MR !67 QA Defect B2).
///
/// Why a naming rule and not the jar's metadata: fabric-api ships its modules
/// as nested jars (`META-INF/jars/*.jar`), each with its own
/// `fabric.mod.json`. The top-level `fabric.mod.json` the scanner reads does
/// not list them under `provides`, so there is nothing to parse there, and
/// opening nested jars would be new scanner machinery. Every Fabric API module
/// is `fabric-<name>-v<N>` (plus the unversioned `fabric-api-base` and
/// `fabric-renderer-indigo`); a rule covers modules added in future fabric-api
/// releases without a list to keep in sync. `fabric` is the id fabric-api had
/// before it was renamed, and fabric-api still provides it.
fn is_fabric_api_module(id: &str) -> bool {
  if id == "fabric" || id == "fabric-api-base" || id == "fabric-renderer-indigo" {
    return true;
  }
  if NOT_FABRIC_API_MODULES.contains(&id) {
    return false;
  }
  let Some(rest) = id.strip_prefix("fabric-") else {
    return false;
  };
  match rest.rsplit_once("-v") {
    Some((name, ver)) => {
      !name.is_empty() && !ver.is_empty() && ver.chars().all(|c| c.is_ascii_digit())
    }
    None => false,
  }
}

fn check_dependencies(
  mods: &[ModInfo],
  issues: &mut Vec<DiagnosticIssue>,
  suggestions: &mut Vec<RepairSuggestion>,
) {
  let installed_ids: std::collections::HashSet<&str> = mods.iter().map(|m| m.id.as_str()).collect();
  let fabric_api_installed = installed_ids.contains(FABRIC_API_ID);

  for m in mods {
    // One finding per (mod, missing id): several fabric-api modules missing
    // from the same mod collapse into a single "requires 'fabric-api'".
    let mut reported: Vec<&str> = Vec::new();
    for dep in &m.dependencies {
      let id = dep.mod_id.as_str();
      if !dep.required || installed_ids.contains(id) || PLATFORM_DEPENDENCY_IDS.contains(&id) {
        continue;
      }
      // Defect B2: a fabric-api module is satisfied by an installed
      // fabric-api; without fabric-api, what is missing is fabric-api itself
      // (the module ids are not separate Modrinth projects).
      let missing = if is_fabric_api_module(id) {
        if fabric_api_installed {
          continue;
        }
        FABRIC_API_ID
      } else {
        id
      };
      if reported.contains(&missing) {
        continue;
      }
      reported.push(missing);

      issues.push(DiagnosticIssue {
        severity: IssueSeverity::Warning,
        category: IssueCategory::MissingDependency,
        description: format!(
          "Mod '{}' requires '{}' which is not installed",
          m.id, missing
        ),
        affected_mods: vec![m.id.clone()],
      });

      suggestions.push(RepairSuggestion {
        priority: 2,
        description: format!(
          "Install missing dependency '{}' for mod '{}'",
          missing, m.id
        ),
        automated: true,
        category: IssueCategory::MissingDependency,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::{NativeArchive, NativeFs};
  use tempfile::TempDir;

  /// Issue #1 follow-up: the missing-dependency description the scan writes
  /// must stay parseable, because the fix reads the required id back from it.
  #[test]
  fn missing_dependency_description_round_trips() {
    let description = format!(
      "Mod '{}' requires '{}' which is not installed",
      "create", "flywheel"
    );
    assert_eq!(
      crash_parser::extract_missing_dependencies(&description),
      vec!["flywheel"]
    );
  }

  fn fabric_mod(id: &str, deps: &[&str]) -> ModInfo {
    ModInfo {
      id: id.to_string(),
      name: id.to_string(),
      version: "1.0.0".to_string(),
      loader: "fabric".to_string(),
      file_path: format!("/mods/{id}.jar"),
      dependencies: deps
        .iter()
        .map(|d| crate::mod_scanner::Dependency {
          mod_id: (*d).to_string(),
          version_range: None,
          required: true,
        })
        .collect(),
      breaks: vec![],
      conflicts: vec![],
    }
  }

  fn missing_deps(mods: &[ModInfo]) -> Vec<String> {
    let (mut issues, mut suggestions) = (Vec::new(), Vec::new());
    check_dependencies(mods, &mut issues, &mut suggestions);
    issues
      .iter()
      .flat_map(|i| crash_parser::extract_missing_dependencies(&i.description))
      .collect()
  }

  /// MR !67 QA Defect A: a mod whose only missing dependency is fabric-api
  /// must produce a finding (fabric-api used to be skipped here).
  #[test]
  fn missing_fabric_api_is_a_finding() {
    let mods = [fabric_mod(
      "modmenu",
      &["fabricloader", "minecraft", "fabric-api"],
    )];
    assert_eq!(missing_deps(&mods), vec!["fabric-api"]);
  }

  /// Platform ids are still never findings.
  #[test]
  fn platform_ids_are_never_findings() {
    let mods = [fabric_mod(
      "x",
      &["minecraft", "java", "fabricloader", "forge", "neoforge"],
    )];
    assert!(missing_deps(&mods).is_empty());
  }

  /// MR !67 QA Defect B2: after fabric-api is installed, sodium's
  /// dependencies on modules bundled in fabric-api are satisfied.
  #[test]
  fn fabric_api_modules_are_satisfied_by_fabric_api() {
    let sodium = fabric_mod(
      "sodium",
      &[
        "fabricloader",
        "fabric-rendering-v1",
        "fabric-rendering-fluids-v1",
        "fabric-block-view-api-v2",
        "fabric-resource-loader-v0",
        "fabric-api-base",
      ],
    );
    let mods = [sodium.clone(), fabric_mod("fabric-api", &[])];
    assert!(missing_deps(&mods).is_empty(), "{:?}", missing_deps(&mods));

    // Without fabric-api the modules collapse into one fabric-api finding,
    // which the resolver can install (module ids are not Modrinth projects).
    assert_eq!(missing_deps(&[sodium]), vec!["fabric-api"]);
  }

  #[test]
  fn fabric_api_module_rule() {
    for id in [
      "fabric",
      "fabric-api-base",
      "fabric-rendering-v1",
      "fabric-rendering-fluids-v1",
      "fabric-renderer-indigo",
      "fabric-key-binding-api-v1",
      "fabric-convention-tags-v2",
    ] {
      assert!(is_fabric_api_module(id), "{id}");
    }
    for id in [
      "fabric-api",
      "fabricloader",
      "fabric-language-kotlin",
      "fabric-permissions-api-v0",
      "sodium",
      "fabric-",
      "fabric-v1",
      "fabric-foo-vx",
    ] {
      assert!(!is_fabric_api_module(id), "{id}");
    }
  }

  /// A real missing mod next to fabric-api modules is still reported.
  #[test]
  fn other_missing_mods_still_reported_with_fabric_api_present() {
    let mods = [
      fabric_mod("iris", &["sodium", "fabric-rendering-v1"]),
      fabric_mod("fabric-api", &[]),
    ];
    assert_eq!(missing_deps(&mods), vec!["sodium"]);
  }

  #[test]
  fn test_diagnostic_report_empty_instance() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();

    let report = MinecraftDiagnostics::diagnose(&path, 16 * 1024 * 1024 * 1024, &fs, &ar);

    assert_eq!(report.crash_reports_analyzed, 0);
    assert_eq!(report.mods_scanned, 0);
    assert!(report.issues.is_empty());
  }

  #[test]
  fn test_diagnostic_report_with_crash_dir() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).expect("create crash dir");

    let crash_content = r#"---- Minecraft Crash Report ----
// I blame Alarm Clock

Time: 2026-03-20 14:23:45
Description: Ticking entity

java.lang.OutOfMemoryError: Java heap space
    at net.minecraft.world.level.Level.tick(Level.java:123)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.21.10
    Java Version: 21.0.1, Oracle Corporation
    Memory: 1234567890 bytes / 2147483648 bytes up to 2147483648 bytes
    JVM Flags: 2 total; -Xmx2G -Xms2G
"#;
    std::fs::write(
      crash_dir.join("crash-2026-03-20_14.23.45-client.txt"),
      crash_content,
    )
    .expect("write crash file");

    let path = tmp.path().display().to_string();
    let report = MinecraftDiagnostics::diagnose(&path, 16 * 1024 * 1024 * 1024, &fs, &ar);

    assert_eq!(report.crash_reports_analyzed, 1);
    assert!(
      report
        .issues
        .iter()
        .any(|i| i.category == IssueCategory::CrashDetected)
    );
    assert!(
      report
        .suggestions
        .iter()
        .any(|s| s.category == IssueCategory::OutOfMemory)
    );
  }

  #[test]
  fn test_issue_category_display() {
    assert_eq!(IssueCategory::JavaVersion.to_string(), "Java Version");
    assert_eq!(IssueCategory::LoaderMismatch.to_string(), "Loader Mismatch");
    assert_eq!(IssueCategory::OutOfMemory.to_string(), "Out of Memory");
  }

  fn write_fabric_mod_jar(dir: &std::path::Path, filename: &str, json: &str) {
    use std::io::Write;
    let file = std::fs::File::create(dir.join(filename)).expect("create jar");
    let mut zip = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default();
    zip
      .start_file("fabric.mod.json", opts)
      .expect("start entry");
    zip.write_all(json.as_bytes()).expect("write json");
    zip.finish().expect("finish zip");
  }

  #[test]
  fn diagnoses_corrupt_jars_duplicates_version_mismatch_and_bad_config_without_logs() {
    let tmp = TempDir::new().expect("temp dir");
    let mods_dir = tmp.path().join("mods");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&mods_dir).expect("create mods dir");
    std::fs::create_dir_all(&config_dir).expect("create config dir");

    std::fs::write(
      tmp.path().join("launcher_profiles.json"),
      r#"{"profiles":{"p":{"lastUsed":"2026-10-17T10:00:00Z","lastVersionId":"fabric-loader-0.15.7-1.20.4"}}}"#,
    )
    .expect("write profiles");

    // 0-byte and truncated mod jars
    std::fs::write(mods_dir.join("empty.jar"), b"").expect("write 0-byte jar");
    std::fs::write(mods_dir.join("truncated.jar"), b"PK\x03\x04truncated").expect("write bad zip");

    // Duplicate sodium jars + outdated iris jar
    write_fabric_mod_jar(
      &mods_dir,
      "sodium-0.5.3.jar",
      r#"{"id":"sodium","version":"0.5.3","depends":{"minecraft":"~1.20.4"}}"#,
    );
    write_fabric_mod_jar(
      &mods_dir,
      "sodium-0.5.8.jar",
      r#"{"id":"sodium","version":"0.5.8","depends":{"minecraft":"~1.20.4"}}"#,
    );
    write_fabric_mod_jar(
      &mods_dir,
      "iris-1.6.4.jar",
      r#"{"id":"iris","version":"1.6.4","depends":{"minecraft":"~1.19.2"}}"#,
    );

    // Truncated JSON config + valid TOML config
    std::fs::write(config_dir.join("sodium-options.json"), "{\"quality\": {")
      .expect("write truncated json");
    std::fs::write(config_dir.join("cloth-config.toml"), "enabled = true\n")
      .expect("write valid toml");

    let fs = NativeFs;
    let ar = NativeArchive;
    let report = MinecraftDiagnostics::diagnose(
      &tmp.path().display().to_string(),
      16 * 1024 * 1024 * 1024,
      &fs,
      &ar,
    );

    assert_eq!(report.minecraft_version.as_deref(), Some("1.20.4"));
    assert!(
      report.issues.iter().any(|i| {
        i.category == IssueCategory::CrashDetected
          && i.description.contains("Corrupt or truncated mod JAR")
          && i.affected_mods.contains(&"empty.jar".to_string())
          && i.affected_mods.contains(&"truncated.jar".to_string())
      }),
      "expected corrupt mod jar issue: {:?}",
      report.issues
    );
    assert!(
      report
        .issues
        .iter()
        .any(|i| i.category == IssueCategory::ModConflict
          && i.affected_mods.contains(&"sodium".to_string())),
      "expected duplicate mod conflict: {:?}",
      report.issues
    );
    assert!(
      report.issues.iter().any(|i| {
        i.category == IssueCategory::VersionIncompatibility
          && i.affected_mods.contains(&"iris".to_string())
      }),
      "expected version incompatibility: {:?}",
      report.issues
    );
    assert!(
      report.issues.iter().any(|i| {
        i.category == IssueCategory::CrashDetected
          && i.description.contains("config/sodium-options.json")
      }),
      "expected corrupt config issue: {:?}",
      report.issues
    );
  }
}
