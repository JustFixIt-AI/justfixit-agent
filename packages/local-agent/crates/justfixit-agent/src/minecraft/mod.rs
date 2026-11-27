//! Minecraft mod repair module for justfixit.AI.
//!
//! Provides autonomous diagnosis and repair of common Minecraft Java Edition
//! mod issues: crash log parsing, mod dependency scanning, Java version
//! detection, JVM memory tuning, and game instance discovery.
//!
//! This module is the first "gaming repair" vertical — designed as a viral
//! entry point for non-technical users (parents whose kids break Minecraft).

// Re-export everything from the WASM-compatible core crate
pub use justfixit_minecraft_core::crash_parser;
pub use justfixit_minecraft_core::download_verify;
pub use justfixit_minecraft_core::file_backup;
pub use justfixit_minecraft_core::memory_tuner;
pub use justfixit_minecraft_core::mod_scanner;
pub use justfixit_minecraft_core::orchestrator;
pub use justfixit_minecraft_core::{
  ArchiveHandle, ArchiveReader, DiagnosticIssue, DiagnosticReport, DirEntry, FileSystem,
  IssueCategory, IssueSeverity, RepairSuggestion,
};

#[cfg(feature = "wasm")]
pub mod wasm_runner;

// Re-export native I/O implementations and platform-specific modules
pub use justfixit_minecraft_native::dep_resolver;
pub use justfixit_minecraft_native::instance_detector;
pub use justfixit_minecraft_native::java_detector;
pub use justfixit_minecraft_native::modrinth_api;
pub use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};

use crate::minecraft::mod_scanner::ModScanner;
use crate::minecraft::orchestrator::MinecraftDiagnostics;
use std::path::Path;
use tracing::warn;

// ---------------------------------------------------------------------------
// MinecraftRepair — top-level coordinator wrapping the core
// ---------------------------------------------------------------------------

pub struct MinecraftRepair;

impl MinecraftRepair {
  pub fn new() -> Self {
    Self
  }

  /// Run a full diagnostic scan on a Minecraft instance directory.
  pub fn diagnose(&self, instance_path: &Path) -> DiagnosticReport {
    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let system_ram = sysinfo::System::new_all().total_memory();

    MinecraftDiagnostics::diagnose(&instance_path.display().to_string(), system_ram, &fs, &ar)
  }
}

impl MinecraftRepair {
  pub async fn resolve_dependencies(
    &self,
    report: &DiagnosticReport,
    mods_dir: &Path,
    config: dep_resolver::DepResolverConfig,
  ) -> Result<dep_resolver::ResolutionReport, dep_resolver::ResolveError> {
    let missing_ids: Vec<String> = report
      .issues
      .iter()
      .filter(|i| i.category == IssueCategory::MissingDependency)
      .filter_map(|i| dep_resolver::extract_missing_dep_id(&i.description))
      .collect();

    let mc_version = report.minecraft_version.as_deref().unwrap_or("1.21.4");
    let loader = match report.loader_type.as_deref() {
      Some(l) => l.to_string(),
      None => {
        let fs = NativeFileSystem;
        let ar = NativeArchiveReader;
        let scanner = ModScanner::new();
        match scanner.scan_directory(&mods_dir.display().to_string(), &fs, &ar) {
          Ok(mods) => {
            let fabric = mods.iter().filter(|m| m.loader == "fabric").count();
            let forge = mods
              .iter()
              .filter(|m| m.loader == "forge" || m.loader == "neoforge")
              .count();
            if forge > fabric {
              "forge".to_string()
            } else {
              "fabric".to_string()
            }
          }
          Err(_) => {
            warn!("could not infer loader type, defaulting to fabric");
            "fabric".to_string()
          }
        }
      }
    };

    let resolver = dep_resolver::DepResolver::new(config)?;
    resolver
      .resolve_missing(&missing_ids, mc_version, &loader, mods_dir)
      .await
  }
}

impl Default for MinecraftRepair {
  fn default() -> Self {
    Self::new()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;
  use tempfile::TempDir;

  #[test]
  fn test_diagnostic_report_empty_instance() {
    let tmp = TempDir::new().expect("create temp dir");
    let repair = MinecraftRepair::new();
    let report = repair.diagnose(tmp.path());

    assert_eq!(report.crash_reports_analyzed, 0);
    assert_eq!(report.mods_scanned, 0);
    assert!(report.issues.is_empty());
  }

  #[test]
  fn test_diagnostic_report_with_crash_dir() {
    let tmp = TempDir::new().expect("create temp dir");
    let crash_dir = tmp.path().join("crash-reports");
    fs::create_dir(&crash_dir).expect("create crash dir");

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
    fs::write(
      crash_dir.join("crash-2026-03-20_14.23.45-client.txt"),
      crash_content,
    )
    .expect("write crash file");

    let repair = MinecraftRepair::new();
    let report = repair.diagnose(tmp.path());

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
}
