//! Proactive crash monitoring logic.
//!
//! Provides event classification, debouncing, log-line fatal detection,
//! and post-launch health check state machine. The actual filesystem
//! watcher (`notify` crate) lives in the CLI crate — this module is
//! pure logic for WASM compatibility.

use crate::FileSystem;
use crate::crash_parser::{self, CrashReport, FailureType};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum CrashSeverity {
  Info,
  Warning,
  Critical,
}

impl std::fmt::Display for CrashSeverity {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Info => write!(f, "Info"),
      Self::Warning => write!(f, "Warning"),
      Self::Critical => write!(f, "Critical"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashEvent {
  pub timestamp_epoch_ms: u64,
  pub severity: CrashSeverity,
  pub file_path: String,
  pub source: CrashSource,
  pub crash_report: Option<CrashReport>,
  pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CrashSource {
  CrashReport,
  LatestLog,
}

impl std::fmt::Display for CrashSource {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::CrashReport => write!(f, "crash-report"),
      Self::LatestLog => write!(f, "latest.log"),
    }
  }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HealthStatus {
  Monitoring,
  Healthy,
  CrashedImmediately,
  CrashedDuringCheck,
}

impl std::fmt::Display for HealthStatus {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Monitoring => write!(f, "monitoring"),
      Self::Healthy => write!(f, "healthy"),
      Self::CrashedImmediately => write!(f, "crashed-immediately"),
      Self::CrashedDuringCheck => write!(f, "crashed-during-check"),
    }
  }
}

// ---------------------------------------------------------------------------
// Crash monitor state (pure, no async)
// ---------------------------------------------------------------------------

/// Pure-logic crash monitor state. Tracks known files for debouncing,
/// classifies crash events, and manages post-launch health check state.
pub struct CrashMonitorState {
  known_crash_files: HashSet<String>,
  known_log_errors: HashSet<String>,
  health_check_start_ms: Option<u64>,
  health_check_duration_ms: u64,
  crash_during_health_check: bool,
  events: Vec<CrashEvent>,
}

impl CrashMonitorState {
  pub fn new() -> Self {
    Self {
      known_crash_files: HashSet::new(),
      known_log_errors: HashSet::new(),
      health_check_start_ms: None,
      health_check_duration_ms: 60_000,
      crash_during_health_check: false,
      events: Vec::new(),
    }
  }

  pub fn with_health_check_duration_ms(mut self, duration_ms: u64) -> Self {
    self.health_check_duration_ms = duration_ms;
    self
  }

  /// Initialize known files from a crash-reports directory (call on startup
  /// to avoid alerting on pre-existing crashes).
  pub fn seed_known_files(&mut self, crash_dir: &str, fs: &dyn FileSystem) {
    if let Ok(entries) = fs.list_directory(crash_dir) {
      for entry in entries {
        if entry.is_file && (entry.name.ends_with(".txt") || entry.name.ends_with(".log")) {
          self.known_crash_files.insert(entry.path.clone());
          debug!(file = %entry.path, "seeded known crash file");
        }
      }
    }
    info!(
      count = self.known_crash_files.len(),
      "crash monitor seeded with existing files"
    );
  }

  /// Process a newly detected file in crash-reports/. Returns a CrashEvent
  /// if this is genuinely new (not a duplicate).
  pub fn process_crash_file(
    &mut self,
    file_path: &str,
    now_epoch_ms: u64,
    fs: &dyn FileSystem,
  ) -> Option<CrashEvent> {
    // Debounce: skip if already seen
    if self.known_crash_files.contains(file_path) {
      debug!(file = %file_path, "debounced: already known crash file");
      return None;
    }

    self.known_crash_files.insert(file_path.to_string());

    let crash_report = match crash_parser::parse_crash_file(file_path, fs) {
      Ok(report) => Some(report),
      Err(e) => {
        warn!(file = %file_path, error = %e, "failed to parse crash report");
        None
      }
    };

    let severity = classify_crash_severity(crash_report.as_ref());
    let summary = build_crash_summary(crash_report.as_ref(), file_path);

    let event = CrashEvent {
      timestamp_epoch_ms: now_epoch_ms,
      severity,
      file_path: file_path.to_string(),
      source: CrashSource::CrashReport,
      crash_report,
      summary,
    };

    info!(
        severity = %event.severity,
        file = %file_path,
        "new crash detected"
    );

    if self.health_check_start_ms.is_some() {
      self.crash_during_health_check = true;
    }

    self.events.push(event.clone());
    Some(event)
  }

  /// Check latest.log for new fatal/error lines. Returns events for
  /// genuinely new fatal errors.
  pub fn check_log_for_fatals(
    &mut self,
    log_path: &str,
    now_epoch_ms: u64,
    fs: &dyn FileSystem,
  ) -> Vec<CrashEvent> {
    let error_lines = crash_parser::parse_latest_log(log_path, fs);
    let mut events = Vec::new();

    for line in error_lines {
      if self.known_log_errors.contains(&line) {
        continue;
      }
      self.known_log_errors.insert(line.clone());

      let severity = if line.contains("FATAL") {
        CrashSeverity::Critical
      } else {
        CrashSeverity::Warning
      };

      let event = CrashEvent {
        timestamp_epoch_ms: now_epoch_ms,
        severity,
        file_path: log_path.to_string(),
        source: CrashSource::LatestLog,
        crash_report: None,
        summary: truncate_line(&line, 200),
      };

      debug!(severity = %severity, "log fatal detected");

      if self.health_check_start_ms.is_some() && severity == CrashSeverity::Critical {
        self.crash_during_health_check = true;
      }

      self.events.push(event.clone());
      events.push(event);
    }

    events
  }

  /// Start a post-launch health check window.
  pub fn start_health_check(&mut self, now_epoch_ms: u64) {
    self.health_check_start_ms = Some(now_epoch_ms);
    self.crash_during_health_check = false;
    info!("post-launch health check started");
  }

  /// Evaluate current health check status given the current time.
  pub fn health_check_status(&self, now_epoch_ms: u64) -> HealthStatus {
    let Some(start) = self.health_check_start_ms else {
      return HealthStatus::Monitoring;
    };

    let elapsed = now_epoch_ms.saturating_sub(start);

    if self.crash_during_health_check {
      if elapsed < 5_000 {
        return HealthStatus::CrashedImmediately;
      }
      return HealthStatus::CrashedDuringCheck;
    }

    if elapsed >= self.health_check_duration_ms {
      return HealthStatus::Healthy;
    }

    HealthStatus::Monitoring
  }

  /// End the health check window and return the final status.
  pub fn end_health_check(&mut self, now_epoch_ms: u64) -> HealthStatus {
    let status = self.health_check_status(now_epoch_ms);
    self.health_check_start_ms = None;
    status
  }

  pub fn events(&self) -> &[CrashEvent] {
    &self.events
  }

  pub fn clear_events(&mut self) {
    self.events.clear();
  }

  pub fn known_crash_file_count(&self) -> usize {
    self.known_crash_files.len()
  }

  /// Reset log error tracking (e.g., when game restarts and log rotates).
  pub fn reset_log_tracking(&mut self) {
    self.known_log_errors.clear();
  }
}

impl Default for CrashMonitorState {
  fn default() -> Self {
    Self::new()
  }
}

// ---------------------------------------------------------------------------
// Classification helpers
// ---------------------------------------------------------------------------

fn classify_crash_severity(report: Option<&CrashReport>) -> CrashSeverity {
  let Some(report) = report else {
    return CrashSeverity::Warning;
  };

  match report.failure_type {
    FailureType::OutOfMemoryError
    | FailureType::ModLoadingException
    | FailureType::UnsupportedClassVersionError => CrashSeverity::Critical,
    FailureType::MixinApplyError | FailureType::NoClassDefFoundError => CrashSeverity::Warning,
    FailureType::Other => CrashSeverity::Info,
  }
}

fn build_crash_summary(report: Option<&CrashReport>, file_path: &str) -> String {
  let Some(report) = report else {
    return format!("Unparseable crash report: {file_path}");
  };

  let failure = &report.failure_type;
  let mods = if report.suspected_mods.is_empty() {
    "no specific mod suspected".to_string()
  } else {
    format!("suspected: {}", report.suspected_mods.join(", "))
  };

  format!("{failure} — {mods}")
}

fn truncate_line(line: &str, max_len: usize) -> String {
  if line.chars().count() <= max_len {
    line.to_string()
  } else if max_len <= 3 {
    line.chars().take(max_len).collect()
  } else {
    let prefix: String = line.chars().take(max_len - 3).collect();
    format!("{prefix}...")
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::NativeFs;
  use tempfile::TempDir;

  const SAMPLE_CRASH: &str = r#"---- Minecraft Crash Report ----
// I'm sorry, Dave.

Time: 2026-03-25 14:00:00
Description: Ticking entity

java.lang.OutOfMemoryError: Java heap space
    at net.minecraft.world.level.Level.tick(Level.java:123)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.21.5
    Java Version: 21.0.2, Oracle Corporation
    Memory: 1000000000 bytes / 2147483648 bytes up to 2147483648 bytes
    JVM Flags: 2 total; -Xmx2G -Xms2G
"#;

  const MIXIN_CRASH: &str = r#"---- Minecraft Crash Report ----
// Uh oh.

Time: 2026-03-25 14:05:00
Description: Rendering entity

org.spongepowered.asm.mixin.throwables.MixinApplyError: Mixin apply for mod sodium failed
    at me.jellysquid.mods.sodium.client.render.SodiumWorldRenderer.render(SodiumWorldRenderer.java:112)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.21.5
    Java Version: 21.0.2, Oracle Corporation
    Memory: 2000000000 bytes / 4294967296 bytes up to 4294967296 bytes
    JVM Flags: 2 total; -Xmx4G -Xms4G
"#;

  fn write_crash_file(dir: &std::path::Path, name: &str, content: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, content).expect("write crash file");
    path.display().to_string()
  }

  #[test]
  fn test_detects_new_crash_file() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    let mut monitor = CrashMonitorState::new();
    let path = write_crash_file(
      &crash_dir,
      "crash-2026-03-25_14.00.00-client.txt",
      SAMPLE_CRASH,
    );

    let event = monitor.process_crash_file(&path, 1000, &fs);
    assert!(event.is_some());

    let event = event.unwrap();
    assert_eq!(event.severity, CrashSeverity::Critical);
    assert_eq!(event.source, CrashSource::CrashReport);
    assert!(event.crash_report.is_some());
  }

  #[test]
  fn test_parses_crash_on_detection() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    let mut monitor = CrashMonitorState::new();
    let path = write_crash_file(&crash_dir, "crash-oom.txt", SAMPLE_CRASH);

    let event = monitor.process_crash_file(&path, 1000, &fs).unwrap();
    let report = event.crash_report.unwrap();
    assert_eq!(report.failure_type, FailureType::OutOfMemoryError);
    assert_eq!(report.minecraft_version.as_deref(), Some("1.21.5"));
  }

  #[test]
  fn test_debounce_prevents_duplicate_alerts() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    let mut monitor = CrashMonitorState::new();
    let path = write_crash_file(&crash_dir, "crash-dup.txt", SAMPLE_CRASH);

    let first = monitor.process_crash_file(&path, 1000, &fs);
    assert!(first.is_some());

    let second = monitor.process_crash_file(&path, 2000, &fs);
    assert!(second.is_none());
  }

  #[test]
  fn test_handles_missing_crash_reports_dir() {
    let fs = NativeFs;
    let mut monitor = CrashMonitorState::new();
    monitor.seed_known_files("/nonexistent/crash-reports", &fs);
    assert_eq!(monitor.known_crash_file_count(), 0);
  }

  #[test]
  fn test_seed_and_process_lifecycle() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    // Pre-existing crash
    let existing = write_crash_file(&crash_dir, "crash-old.txt", SAMPLE_CRASH);

    let mut monitor = CrashMonitorState::new();
    monitor.seed_known_files(&crash_dir.display().to_string(), &fs);

    // Pre-existing file should be debounced
    let event = monitor.process_crash_file(&existing, 1000, &fs);
    assert!(event.is_none());

    // New file should trigger
    let new_path = write_crash_file(&crash_dir, "crash-new.txt", MIXIN_CRASH);
    let event = monitor.process_crash_file(&new_path, 2000, &fs);
    assert!(event.is_some());
  }

  #[test]
  fn test_post_launch_health_check_healthy() {
    let monitor = CrashMonitorState::new();
    // No health check started -> Monitoring
    assert_eq!(monitor.health_check_status(0), HealthStatus::Monitoring);
  }

  #[test]
  fn test_post_launch_health_check_timeout() {
    let mut monitor = CrashMonitorState::new();
    monitor.start_health_check(1000);

    // Still monitoring during the window
    assert_eq!(
      monitor.health_check_status(30_000),
      HealthStatus::Monitoring
    );

    // Healthy after 60 seconds
    assert_eq!(monitor.health_check_status(61_001), HealthStatus::Healthy);
  }

  #[test]
  fn test_post_launch_crash_immediately() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    let mut monitor = CrashMonitorState::new();
    monitor.start_health_check(1000);

    let path = write_crash_file(&crash_dir, "crash-immediate.txt", SAMPLE_CRASH);
    let _ = monitor.process_crash_file(&path, 3000, &fs); // 2 seconds after start

    assert_eq!(
      monitor.health_check_status(3000),
      HealthStatus::CrashedImmediately
    );
  }

  #[test]
  fn test_post_launch_crash_during_check() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    let mut monitor = CrashMonitorState::new();
    monitor.start_health_check(1000);

    let path = write_crash_file(&crash_dir, "crash-during.txt", SAMPLE_CRASH);
    let _ = monitor.process_crash_file(&path, 20_000, &fs); // 19 seconds after start

    assert_eq!(
      monitor.health_check_status(20_000),
      HealthStatus::CrashedDuringCheck
    );
  }

  #[test]
  fn test_multiple_crashes_in_quick_succession() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let crash_dir = tmp.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).unwrap();

    let mut monitor = CrashMonitorState::new();

    let path1 = write_crash_file(&crash_dir, "crash-1.txt", SAMPLE_CRASH);
    let path2 = write_crash_file(&crash_dir, "crash-2.txt", MIXIN_CRASH);
    let path3 = write_crash_file(&crash_dir, "crash-3.txt", SAMPLE_CRASH);

    let e1 = monitor.process_crash_file(&path1, 1000, &fs);
    let e2 = monitor.process_crash_file(&path2, 1001, &fs);
    let e3 = monitor.process_crash_file(&path3, 1002, &fs);

    assert!(e1.is_some());
    assert!(e2.is_some());
    assert!(e3.is_some());
    assert_eq!(monitor.events().len(), 3);
  }

  #[test]
  fn test_log_fatal_error_detection() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("latest.log");

    let log_content = "[14:23:45] [main/INFO]: Loading Minecraft 1.21.5\n\
                           [14:23:46] [main/ERROR]: Failed to load mod sodium\n\
                           [14:23:46] [main/FATAL]: Crash detected during mod loading\n\
                           [14:23:47] [main/INFO]: Shutting down\n";
    std::fs::write(&log_path, log_content).unwrap();

    let mut monitor = CrashMonitorState::new();
    let events = monitor.check_log_for_fatals(&log_path.display().to_string(), 1000, &fs);

    assert_eq!(events.len(), 2);
    assert_eq!(events[0].severity, CrashSeverity::Warning); // ERROR line
    assert_eq!(events[1].severity, CrashSeverity::Critical); // FATAL line
    assert_eq!(events[0].source, CrashSource::LatestLog);
  }

  #[test]
  fn test_log_fatal_debounce() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("latest.log");

    let log_content = "[14:23:46] [main/FATAL]: Crash detected\n";
    std::fs::write(&log_path, log_content).unwrap();

    let mut monitor = CrashMonitorState::new();
    let first = monitor.check_log_for_fatals(&log_path.display().to_string(), 1000, &fs);
    assert_eq!(first.len(), 1);

    let second = monitor.check_log_for_fatals(&log_path.display().to_string(), 2000, &fs);
    assert!(second.is_empty());
  }

  #[test]
  fn test_end_health_check() {
    let mut monitor = CrashMonitorState::new();
    monitor.start_health_check(1000);

    let status = monitor.end_health_check(70_000);
    assert_eq!(status, HealthStatus::Healthy);

    // After ending, status should be Monitoring
    assert_eq!(
      monitor.health_check_status(80_000),
      HealthStatus::Monitoring
    );
  }

  #[test]
  fn test_classify_crash_severity_oom() {
    let report = CrashReport {
      file_path: None,
      timestamp: None,
      description: None,
      minecraft_version: None,
      java_version: None,
      exception_type: None,
      exception_message: None,
      failure_type: FailureType::OutOfMemoryError,
      suspected_mods: vec![],
      missing_dependencies: vec![],
      loaded_mods: vec![],
      jvm_flags: vec![],
      memory_max_bytes: None,
      stack_trace: vec![],
    };
    assert_eq!(
      classify_crash_severity(Some(&report)),
      CrashSeverity::Critical
    );
  }

  #[test]
  fn test_classify_crash_severity_mixin() {
    let report = CrashReport {
      file_path: None,
      timestamp: None,
      description: None,
      minecraft_version: None,
      java_version: None,
      exception_type: None,
      exception_message: None,
      failure_type: FailureType::MixinApplyError,
      suspected_mods: vec![],
      missing_dependencies: vec![],
      loaded_mods: vec![],
      jvm_flags: vec![],
      memory_max_bytes: None,
      stack_trace: vec![],
    };
    assert_eq!(
      classify_crash_severity(Some(&report)),
      CrashSeverity::Warning
    );
  }

  #[test]
  fn test_classify_crash_severity_unknown() {
    assert_eq!(classify_crash_severity(None), CrashSeverity::Warning);
  }

  #[test]
  fn test_crash_severity_ordering() {
    assert!(CrashSeverity::Critical > CrashSeverity::Warning);
    assert!(CrashSeverity::Warning > CrashSeverity::Info);
  }

  #[test]
  fn test_crash_source_display() {
    assert_eq!(CrashSource::CrashReport.to_string(), "crash-report");
    assert_eq!(CrashSource::LatestLog.to_string(), "latest.log");
  }

  #[test]
  fn test_health_status_display() {
    assert_eq!(HealthStatus::Healthy.to_string(), "healthy");
    assert_eq!(
      HealthStatus::CrashedImmediately.to_string(),
      "crashed-immediately"
    );
  }

  #[test]
  fn test_reset_log_tracking() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("latest.log");

    let log_content = "[14:23:46] [main/FATAL]: Crash\n";
    std::fs::write(&log_path, log_content).unwrap();

    let mut monitor = CrashMonitorState::new();
    let first = monitor.check_log_for_fatals(&log_path.display().to_string(), 1000, &fs);
    assert_eq!(first.len(), 1);

    // After reset, same lines should be detected again
    monitor.reset_log_tracking();
    let second = monitor.check_log_for_fatals(&log_path.display().to_string(), 2000, &fs);
    assert_eq!(second.len(), 1);
  }

  #[test]
  fn test_truncate_line() {
    assert_eq!(truncate_line("short", 200), "short");
    let long = "x".repeat(300);
    let result = truncate_line(&long, 200);
    assert_eq!(result.len(), 200);
    assert!(result.ends_with("..."));
    // Multi-byte UTF-8 truncation must never panic on char boundaries (#198).
    let unicode = "\u{1F525}".repeat(80);
    let ures = truncate_line(&unicode, 10);
    assert_eq!(ures.chars().count(), 10);
    assert!(ures.ends_with("..."));
    assert_eq!(truncate_line("abcdef", 2), "ab");
  }

  #[test]
  fn test_custom_health_check_duration() {
    let mut monitor = CrashMonitorState::new().with_health_check_duration_ms(10_000);
    monitor.start_health_check(1000);
    assert_eq!(monitor.health_check_status(11_001), HealthStatus::Healthy);
    assert_eq!(monitor.health_check_status(5_000), HealthStatus::Monitoring);
  }
}
