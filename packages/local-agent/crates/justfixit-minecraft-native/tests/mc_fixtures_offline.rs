//! Deterministic offline tests for Minecraft fixtures `MC-02`..`MC-07` and
//! backup/quarantine/processed-logs restoration. Zero network calls.

use justfixit_minecraft_core::IssueCategory;
use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;
use justfixit_minecraft_native::java_detector::JavaInstallation;
use justfixit_minecraft_native::repair::{
  JFX_VERSION_JAR_CORRUPT, PerPackageStatus, RepairOptions, apply_fixes_with_options,
  create_instance_backup, undo_fixes,
};
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR"))
    .ancestors()
    .nth(4)
    .expect("repo root")
    .to_path_buf()
}

fn copy_dir(src: &Path, dst: &Path) {
  std::fs::create_dir_all(dst).expect("create dst dir");
  for entry in std::fs::read_dir(src).expect("read src dir") {
    let entry = entry.expect("dir entry");
    let from = entry.path();
    let to = dst.join(entry.file_name());
    if from.is_dir() {
      copy_dir(&from, &to);
    } else {
      std::fs::copy(&from, &to).expect("copy file");
    }
  }
}

fn stage_fixture(case_id: &str) -> (TempDir, PathBuf, PathBuf) {
  let tmp = TempDir::new().expect("temp dir");
  let case_dir = repo_root().join("fixtures/minecraft-cases").join(case_id);
  let inst = tmp.path().join("instance");
  copy_dir(&case_dir.join("instance"), &inst);
  (tmp, inst, case_dir.join("sha256manifest.txt"))
}

fn sha256_hex(path: &Path) -> String {
  use std::fmt::Write;
  let bytes = std::fs::read(path).expect("read file");
  Sha256::digest(&bytes)
    .iter()
    .fold(String::with_capacity(64), |mut acc, b| {
      let _ = write!(acc, "{b:02x}");
      acc
    })
}

fn collect_instance_files(root: &Path) -> BTreeMap<String, String> {
  fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
      let entry = entry.expect("dir entry");
      let p = entry.path();
      let rel = p
        .strip_prefix(root)
        .expect("strip prefix")
        .to_string_lossy()
        .replace('\\', "/");
      if rel == ".justfixit-backups" {
        continue;
      }
      if p.is_dir() {
        walk(root, &p, out);
      } else {
        out.insert(rel, sha256_hex(&p));
      }
    }
  }
  let mut out = BTreeMap::new();
  walk(root, root, &mut out);
  out
}

fn assert_matches_manifest(inst: &Path, manifest_path: &Path) {
  let raw = std::fs::read_to_string(manifest_path).expect("read sha256manifest.txt");
  let mut expected = BTreeMap::new();
  for line in raw.lines() {
    let line = line.trim();
    if line.is_empty() {
      continue;
    }
    let (hash, rel) = line
      .split_once("  ")
      .unwrap_or_else(|| panic!("bad manifest line: {line}"));
    expected.insert(rel.to_string(), hash.to_string());
  }
  let actual = collect_instance_files(inst);
  assert_eq!(
    actual, expected,
    "instance tree does not match manifest byte-for-byte"
  );
}

fn diagnose(inst: &Path) -> justfixit_minecraft_core::DiagnosticReport {
  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  MinecraftDiagnostics::diagnose(
    &inst.display().to_string(),
    16 * 1024 * 1024 * 1024,
    &fs,
    &ar,
  )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc02_loader_mismatch_fixes_rescans_clean_and_undoes() {
  let (_tmp, inst, manifest) = stage_fixture("MC-02");
  let inst_str = inst.display().to_string();

  let report = diagnose(&inst);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::LoaderMismatch),
    "{:?}",
    report.issues
  );

  create_instance_backup(&inst_str).expect("backup");
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 0, "{:?}", outcome.per_package);
  assert!(outcome.packages_succeeded >= 1);
  assert!(
    inst
      .join("mods/.disabled/jei-forge-1.20.4-17.3.0.49.jar")
      .is_file()
  );

  let rescan = diagnose(&inst);
  assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

  let undo = undo_fixes(&inst_str).expect("undo");
  assert!(undo.verified_clean, "{undo:?}");
  assert_matches_manifest(&inst, &manifest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc03_version_incompatibility_quarantines_offline_rescans_clean_and_undoes() {
  let (_tmp, inst, manifest) = stage_fixture("MC-03");
  let inst_str = inst.display().to_string();

  let report = diagnose(&inst);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::VersionIncompatibility),
    "{:?}",
    report.issues
  );

  create_instance_backup(&inst_str).expect("backup");
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 0, "{:?}", outcome.per_package);
  assert!(outcome.packages_succeeded >= 1);
  assert!(!inst.join("mods/iris-1.6.4-1.19.2.jar").exists());
  assert!(
    inst
      .join("mods/.incompatible/iris-1.6.4-1.19.2.jar")
      .is_file()
  );

  let rescan = diagnose(&inst);
  assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

  let undo = undo_fixes(&inst_str).expect("undo");
  assert!(undo.verified_clean, "{undo:?}");
  assert_matches_manifest(&inst, &manifest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc04_duplicate_mods_deduplicates_rescans_clean_and_undoes() {
  let (_tmp, inst, manifest) = stage_fixture("MC-04");
  let inst_str = inst.display().to_string();

  let report = diagnose(&inst);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::ModConflict),
    "{:?}",
    report.issues
  );

  create_instance_backup(&inst_str).expect("backup");
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 0, "{:?}", outcome.per_package);
  assert!(inst.join("mods/sodium-0.5.8.jar").is_file());
  assert!(!inst.join("mods/sodium-0.5.3.jar").exists());
  assert!(inst.join("mods/.duplicates/sodium-0.5.3.jar").is_file());

  let rescan = diagnose(&inst);
  assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

  let undo = undo_fixes(&inst_str).expect("undo");
  assert!(undo.verified_clean, "{undo:?}");
  assert_matches_manifest(&inst, &manifest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc05_corrupt_mod_jars_quarantines_rescans_clean_and_undoes() {
  let (_tmp, inst, manifest) = stage_fixture("MC-05");
  let inst_str = inst.display().to_string();

  let report = diagnose(&inst);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::CrashDetected),
    "{:?}",
    report.issues
  );

  create_instance_backup(&inst_str).expect("backup");
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 0, "{:?}", outcome.per_package);
  assert!(inst.join("mods/sodium-0.5.8.jar").is_file());
  assert!(!inst.join("mods/entityculling-1.6.2.jar").exists());
  assert!(!inst.join("mods/ferritecore-6.0.1.jar").exists());
  assert!(inst.join("mods/.corrupt/entityculling-1.6.2.jar").is_file());
  assert!(inst.join("mods/.corrupt/ferritecore-6.0.1.jar").is_file());

  let rescan = diagnose(&inst);
  assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

  let undo = undo_fixes(&inst_str).expect("undo");
  assert!(undo.verified_clean, "{undo:?}");
  assert_matches_manifest(&inst, &manifest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc05_version_jar_corrupt_dry_run_matches_real_failure_when_version_jar_missing() {
  let tmp = TempDir::new().expect("temp dir");
  let inst = tmp.path().join("instance");
  std::fs::create_dir_all(inst.join("mods")).expect("create mods");
  std::fs::write(
    inst.join("launcher_profiles.json"),
    r#"{"profiles":{"p":{"lastUsed":"2026-10-17T10:00:00Z","lastVersionId":"1.20.4"}}}"#,
  )
  .expect("write profiles");
  let inst_str = inst.display().to_string();

  let report = justfixit_minecraft_core::DiagnosticReport {
    instance_path: inst_str.clone(),
    minecraft_version: Some("1.20.4".to_string()),
    loader_type: Some("fabric".to_string()),
    issues: vec![justfixit_minecraft_core::DiagnosticIssue {
      severity: justfixit_minecraft_core::IssueSeverity::Critical,
      category: IssueCategory::CrashDetected,
      description: "Crash detected: Other — java.util.zip.ZipException: zip END header not found"
        .to_string(),
      affected_mods: vec![],
    }],
    suggestions: vec![],
    crash_reports_analyzed: 1,
    mods_scanned: 0,
  };

  let dry = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      dry_run: true,
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;
  let real = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      dry_run: false,
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;

  let pkg_id = justfixit_minecraft_native::repair::parse_jfx_package(JFX_VERSION_JAR_CORRUPT)
    .expect("parse")
    .package_id;
  assert_eq!(dry.packages_failed, 1, "{:?}", dry.per_package);
  assert_eq!(real.packages_failed, 1, "{:?}", real.per_package);
  assert!(
    dry
      .per_package
      .iter()
      .any(|p| p.package_id == pkg_id && matches!(p.status, PerPackageStatus::Failed)),
    "{:?}",
    dry.per_package
  );
  assert!(
    real
      .per_package
      .iter()
      .any(|p| p.package_id == pkg_id && matches!(p.status, PerPackageStatus::Failed)),
    "{:?}",
    real.per_package
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc06_switches_to_mock_java21_and_undoes() {
  let (_tmp, inst, manifest) = stage_fixture("MC-06");
  let inst_str = inst.display().to_string();

  let java21_tmp = TempDir::new().expect("java21 tmp");
  let java21_bin_dir = java21_tmp.path().join("bin");
  std::fs::create_dir_all(&java21_bin_dir).expect("create bin");
  let java21_exe = if cfg!(windows) {
    java21_bin_dir.join("java.exe")
  } else {
    java21_bin_dir.join("java")
  };
  std::fs::write(&java21_exe, b"stub").expect("write stub java");
  let mock_installs = [JavaInstallation {
    path: java21_tmp.path().to_path_buf(),
    version: "21.0.5".to_string(),
    major_version: 21,
    vendor: Some("Eclipse Adoptium".to_string()),
    is_jdk: true,
  }];

  let report = diagnose(&inst);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::JavaVersion),
    "{:?}",
    report.issues
  );

  create_instance_backup(&inst_str).expect("backup");
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      java_installations_override: Some(&mock_installs),
      ..Default::default()
    },
  )
  .await;
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_succeeded, 1, "{:?}", outcome.per_package);

  let profiles_after =
    std::fs::read_to_string(inst.join("launcher_profiles.json")).expect("read profiles");
  assert!(
    profiles_after.contains(&java21_exe.display().to_string()),
    "expected javaDir updated to {}: {profiles_after}",
    java21_exe.display()
  );

  let rescan = diagnose(&inst);
  assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

  let undo = undo_fixes(&inst_str).expect("undo");
  assert!(undo.verified_clean, "{undo:?}");
  assert_matches_manifest(&inst, &manifest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc06_emits_skipped_manual_required_when_java21_absent() {
  let (_tmp, inst, manifest) = stage_fixture("MC-06");
  let inst_str = inst.display().to_string();

  let report = diagnose(&inst);
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      java_installations_override: Some(&[]),
      ..Default::default()
    },
  )
  .await;

  assert_eq!(outcome.packages_succeeded, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 1, "{:?}", outcome.per_package);
  assert!(
    outcome.changed_paths.is_empty(),
    "{:?}",
    outcome.changed_paths
  );

  let java_pkg = outcome
    .per_package
    .iter()
    .find(|p| p.package_id == "com.minecraft.java-version.fix")
    .expect("java-version package outcome");
  assert!(
    matches!(java_pkg.status, PerPackageStatus::SkippedManualRequired),
    "{java_pkg:?}"
  );
  assert!(
    java_pkg
      .error
      .as_deref()
      .unwrap_or("")
      .contains("requires Java 21"),
    "{java_pkg:?}"
  );

  // Nothing changed on disk and logs were not archived; rescan still reports JavaVersion.
  assert_matches_manifest(&inst, &manifest);
  let rescan = diagnose(&inst);
  assert!(
    rescan
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::JavaVersion),
    "{:?}",
    rescan.issues
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mc07_truncated_config_repairs_archives_logs_rescans_clean_and_undoes() {
  let (_tmp, inst, manifest) = stage_fixture("MC-07");
  let inst_str = inst.display().to_string();

  let report = diagnose(&inst);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == IssueCategory::CrashDetected),
    "{:?}",
    report.issues
  );

  create_instance_backup(&inst_str).expect("backup");
  let outcome = apply_fixes_with_options(
    &report,
    &inst_str,
    16 * 1024 * 1024 * 1024,
    RepairOptions {
      skip_deps: true,
      ..Default::default()
    },
  )
  .await;
  assert_eq!(outcome.packages_failed, 0, "{:?}", outcome.per_package);
  assert_eq!(outcome.packages_skipped, 0, "{:?}", outcome.per_package);
  assert!(!inst.join("config/sodium-options.json").exists());
  assert!(
    inst
      .join("config/sodium-options.json.corrupt-backup")
      .is_file()
  );
  assert!(inst.join("config/cloth-config.toml").is_file());
  assert!(
    inst
      .join(".justfixit-processed-logs/logs/latest.log")
      .is_file()
  );
  assert!(
    inst
      .join(".justfixit-processed-logs/crash-reports/crash-2026-10-17_10.07.00-client.txt")
      .is_file()
  );

  let rescan = diagnose(&inst);
  assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

  let undo = undo_fixes(&inst_str).expect("undo");
  assert!(undo.verified_clean, "{undo:?}");
  assert_matches_manifest(&inst, &manifest);
}
