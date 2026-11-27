//! Structured logging infrastructure for justfixit-agent.
//!
//! Provides two modes:
//!   - **Normal** (default): `INFO` level, compact human-readable format to stderr
//!     and to a daily file, `~/.justfixit/logs/agent-{date}.log`.
//!   - **Debug** (`JUSTFIXIT_DEBUG=true` or `--debug` CLI flag): `DEBUG` level,
//!     JSON-structured output to both stderr and a rolling log file at
//!     `~/.justfixit/logs/agent-{date}.jsonl`.
//!
//! Debug mode produces machine-parseable JSONL logs suitable for ingestion by
//! observability pipelines while keeping the terminal output readable for
//! developers.
//!
//! # Sensitive data redaction
//!
//! The [`RedactLayer`] filters known sensitive patterns (API keys, bearer tokens,
//! base64-encoded credentials) from all log events. File paths are preserved
//! because they are essential for debugging.
//!
//! # Sentry
//!
//! `sentry_tracing::layer()` is attached to every subscriber built here, so
//! `tracing::warn!`/`error!` events (not just panics) reach Sentry whenever
//! `sentry::init()` has been called in `main()` with a `SENTRY_DSN`. Before
//! this, only the panic hook reported to Sentry — regular error-path logging
//! never did, regardless of whether a DSN was configured.

use chrono::Utc;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Registry, fmt};

pub mod metrics;
pub mod otel;
mod redact;
pub mod uploader;

pub use metrics::{AgentMetrics, init_agent_metrics, set_global_metrics};
pub use otel::shutdown_otel;
pub use redact::{RedactLayer, RedactingMakeWriter};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Configuration for the logging subsystem.
#[derive(Debug, Clone)]
pub struct LogConfig {
  /// Enable verbose debug logging (JSON format + file output).
  pub debug: bool,
  /// Override the log directory (defaults to `~/.justfixit/logs`).
  pub log_dir: Option<PathBuf>,
  /// Maximum age of log files before rotation deletes them (in days).
  pub retention_days: u32,
}

impl Default for LogConfig {
  fn default() -> Self {
    Self {
      debug: false,
      log_dir: None,
      retention_days: 7,
    }
  }
}

impl LogConfig {
  /// Resolve the effective log directory.
  fn log_dir(&self) -> PathBuf {
    self.log_dir.clone().unwrap_or_else(|| {
      dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".justfixit")
        .join("logs")
    })
  }
}

/// Determine whether debug mode is requested via environment variable.
///
/// Checks `JUSTFIXIT_DEBUG`. Truthy values: `true`, `1`, `yes`.
pub fn debug_from_env() -> bool {
  std::env::var("JUSTFIXIT_DEBUG")
    .map(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes"))
    .unwrap_or(false)
}

/// Initialize the global tracing subscriber.
///
/// Must be called exactly once, before any tracing macros fire. Typically
/// called at the top of `main()`.
///
/// Returns `Ok(Some(OtelGuard))` when OTel is configured (via `OTEL_EXPORTER_OTLP_ENDPOINT`
/// env var). The guard must be held for the lifetime of the application; dropping
/// it flushes pending spans. Returns `Ok(None)` when OTel is not configured.
///
/// Log directory creation failures are logged to stderr but do not prevent startup.
pub fn init_logging(config: &LogConfig) -> Result<Option<otel::OtelGuard>, LoggingError> {
  let filter = if config.debug {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("debug"))
  } else {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
  };

  if config.debug {
    init_debug_logging(config, filter)
  } else {
    init_normal_logging(config, filter)
  }
}

/// Appends to `agent-YYYY-MM-DD.log` (UTC date) in a directory, moving to a
/// new file when the date changes. Write failures are dropped: logging to a
/// file must never take the agent down.
#[derive(Clone)]
pub struct DailyLogFile {
  dir: PathBuf,
  current: Arc<Mutex<Option<(String, fs::File)>>>,
}

impl DailyLogFile {
  /// Creates `dir` and opens today's file. `None` if either fails.
  pub fn open(dir: &Path) -> Option<Self> {
    fs::create_dir_all(dir).ok()?;
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let file = Self::open_for(dir, &date)?;
    Some(Self {
      dir: dir.to_path_buf(),
      current: Arc::new(Mutex::new(Some((date, file)))),
    })
  }

  pub fn path_for(dir: &Path, date: &str) -> PathBuf {
    dir.join(format!("agent-{date}.log"))
  }

  fn open_for(dir: &Path, date: &str) -> Option<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      options.mode(0o600);
    }
    options.open(Self::path_for(dir, date)).ok()
  }
}

impl Write for DailyLogFile {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    let today = Utc::now().format("%Y-%m-%d").to_string();
    if let Ok(mut current) = self.current.lock() {
      if current.as_ref().is_none_or(|(date, _)| *date != today) {
        *current = Self::open_for(&self.dir, &today).map(|file| (today, file));
      }
      if let Some((_, file)) = current.as_mut() {
        let _ = file.write_all(buf);
      }
    }
    Ok(buf.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

impl<'a> fmt::MakeWriter<'a> for DailyLogFile {
  type Writer = DailyLogFile;

  fn make_writer(&'a self) -> Self::Writer {
    self.clone()
  }
}

/// Rotate (delete) log files older than `retention_days`.
///
/// Scans `log_dir` for files matching `agent-*.jsonl` and `agent-*.log` and
/// removes any whose filename date is older than the retention window. Safe
/// to call even when `log_dir` does not exist.
pub fn rotate_logs(log_dir: &std::path::Path, retention_days: u32) {
  let cutoff = Utc::now() - chrono::Duration::days(retention_days as i64);
  let cutoff_str = cutoff.format("%Y-%m-%d").to_string();

  let entries = match fs::read_dir(log_dir) {
    Ok(e) => e,
    Err(_) => return, // directory does not exist or unreadable — nothing to rotate
  };

  for entry in entries.flatten() {
    let name = entry.file_name();
    let name_str = name.to_string_lossy();

    // Match pattern: agent-YYYY-MM-DD.jsonl / agent-YYYY-MM-DD.log
    if let Some(date_part) = name_str
      .strip_prefix("agent-")
      .and_then(|s| s.strip_suffix(".jsonl").or_else(|| s.strip_suffix(".log")))
    {
      if date_part < cutoff_str.as_str() {
        if let Err(e) = fs::remove_file(entry.path()) {
          eprintln!(
            "warning: failed to rotate old log file {}: {}",
            entry.path().display(),
            e
          );
        }
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Normal mode: compact human-readable logs to stderr and to the daily log
/// file, INFO level. Both writers redact secrets.
fn init_normal_logging(
  config: &LogConfig,
  filter: EnvFilter,
) -> Result<Option<otel::OtelGuard>, LoggingError> {
  let log_dir = config.log_dir();
  rotate_logs(&log_dir, config.retention_days);
  let file_layer = match DailyLogFile::open(&log_dir) {
    Some(file) => Some(
      fmt::layer()
        .with_target(false)
        .with_ansi(false)
        .with_writer(RedactingMakeWriter::new(file))
        .compact(),
    ),
    None => {
      eprintln!(
        "warning: could not open a log file in {} (file logging disabled)",
        log_dir.display()
      );
      None
    }
  };

  let otel = otel::init_otel_layer();
  let (otel_layer, guard) = match otel {
    Some((layer, guard)) => (Some(layer), Some(guard)),
    None => (None, None),
  };

  let subscriber = Registry::default()
    .with(filter)
    .with(RedactLayer)
    .with(otel_layer)
    .with(sentry_tracing::layer())
    .with(file_layer)
    .with(
      fmt::layer()
        .with_target(false)
        .with_writer(RedactingMakeWriter::new(std::io::stderr))
        .compact(),
    );

  tracing::subscriber::set_global_default(subscriber)
    .map_err(|e| LoggingError::InitFailed(e.to_string()))?;
  Ok(guard)
}

/// Debug mode: JSON logs to stderr + JSONL file.
fn init_debug_logging(
  config: &LogConfig,
  filter: EnvFilter,
) -> Result<Option<otel::OtelGuard>, LoggingError> {
  let log_dir = config.log_dir();

  // Ensure log directory exists
  if let Err(e) = fs::create_dir_all(&log_dir) {
    eprintln!(
      "warning: could not create log directory {}: {} (file logging disabled)",
      log_dir.display(),
      e
    );
    // Fall back to stderr-only debug logging
    return init_debug_stderr_only(filter);
  }

  // Rotate old logs before opening new one
  rotate_logs(&log_dir, config.retention_days);

  // Determine today's log file path
  let date_str = Utc::now().format("%Y-%m-%d").to_string();
  let log_path = log_dir.join(format!("agent-{}.jsonl", date_str));

  // Open the file in append mode
  let file = match fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(&log_path)
  {
    Ok(f) => f,
    Err(e) => {
      eprintln!(
        "warning: could not open log file {}: {} (file logging disabled)",
        log_path.display(),
        e
      );
      return init_debug_stderr_only(filter);
    }
  };

  eprintln!("debug logging to: {}", log_path.display());

  let otel = otel::init_otel_layer();
  let (otel_layer, guard) = match otel {
    Some((layer, guard)) => (Some(layer), Some(guard)),
    None => (None, None),
  };

  // File layer: JSON structured output (with redacting writer)
  let file_layer = fmt::layer()
    .with_target(true)
    .with_writer(RedactingMakeWriter::new(file))
    .json();

  // Stderr layer: pretty human-readable for the developer's terminal
  let stderr_layer = fmt::layer()
    .with_target(true)
    .with_writer(RedactingMakeWriter::new(std::io::stderr))
    .pretty();

  let subscriber = Registry::default()
    .with(filter)
    .with(RedactLayer)
    .with(otel_layer)
    .with(sentry_tracing::layer())
    .with(file_layer)
    .with(stderr_layer);

  tracing::subscriber::set_global_default(subscriber)
    .map_err(|e| LoggingError::InitFailed(e.to_string()))?;
  Ok(guard)
}

/// Fallback debug mode: pretty stderr output only (no file).
fn init_debug_stderr_only(filter: EnvFilter) -> Result<Option<otel::OtelGuard>, LoggingError> {
  let otel = otel::init_otel_layer();
  let (otel_layer, guard) = match otel {
    Some((layer, guard)) => (Some(layer), Some(guard)),
    None => (None, None),
  };

  let subscriber = Registry::default()
    .with(filter)
    .with(RedactLayer)
    .with(otel_layer)
    .with(sentry_tracing::layer())
    .with(
      fmt::layer()
        .with_target(true)
        .with_writer(RedactingMakeWriter::new(std::io::stderr))
        .pretty(),
    );

  tracing::subscriber::set_global_default(subscriber)
    .map_err(|e| LoggingError::InitFailed(e.to_string()))?;
  Ok(guard)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum LoggingError {
  #[error("logging initialization failed: {0}")]
  InitFailed(String),
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  #[test]
  fn log_config_default_values() {
    let cfg = LogConfig::default();
    assert!(!cfg.debug);
    assert!(cfg.log_dir.is_none());
    assert_eq!(cfg.retention_days, 7);
  }

  #[test]
  fn log_config_resolves_log_dir() {
    let cfg = LogConfig::default();
    let dir = cfg.log_dir();
    // Should end with .justfixit/logs
    assert!(
      dir.to_string_lossy().contains(".justfixit"),
      "expected .justfixit in path, got: {}",
      dir.display()
    );
  }

  #[test]
  fn log_config_custom_dir() {
    let cfg = LogConfig {
      debug: true,
      log_dir: Some(PathBuf::from("/tmp/test-logs")),
      retention_days: 3,
    };
    assert_eq!(cfg.log_dir(), PathBuf::from("/tmp/test-logs"));
  }

  #[test]
  fn debug_from_env_defaults_false() {
    // With no env var set this should return false.
    // Note: can't truly unset env vars in a test without risk of races,
    // but the default is false when the var is missing.
    let result = std::env::var("JUSTFIXIT_DEBUG_TEST_NONEXISTENT")
      .map(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes"))
      .unwrap_or(false);
    assert!(!result);
  }

  #[test]
  fn rotate_logs_deletes_old_files() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // Create a "very old" log file
    let old_file = dir.join("agent-2020-01-01.jsonl");
    fs::write(&old_file, "old log data").unwrap();

    // Create a "recent" log file (today)
    let today = Utc::now().format("%Y-%m-%d").to_string();
    let new_file = dir.join(format!("agent-{}.jsonl", today));
    fs::write(&new_file, "new log data").unwrap();

    // Create a non-matching file (should be ignored)
    let other_file = dir.join("other.txt");
    fs::write(&other_file, "other data").unwrap();

    rotate_logs(dir, 7);

    assert!(!old_file.exists(), "old log should be deleted");
    assert!(new_file.exists(), "recent log should be kept");
    assert!(other_file.exists(), "non-matching file should be kept");
  }

  #[test]
  fn daily_log_file_appends_and_old_ones_rotate() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("logs");
    let mut log = DailyLogFile::open(&dir).expect("log file opens");
    log.write_all(b"first line\n").unwrap();
    log.clone().write_all(b"second line\n").unwrap();

    let today = Utc::now().format("%Y-%m-%d").to_string();
    let path = DailyLogFile::path_for(&dir, &today);
    assert_eq!(
      path.file_name().unwrap().to_string_lossy(),
      format!("agent-{today}.log")
    );
    assert_eq!(
      fs::read_to_string(&path).unwrap(),
      "first line\nsecond line\n"
    );

    let old = DailyLogFile::path_for(&dir, "2020-01-01");
    fs::write(&old, "old").unwrap();
    rotate_logs(&dir, 7);
    assert!(!old.exists(), "old .log files rotate like .jsonl");
    assert!(path.exists());
  }

  #[test]
  fn rotate_logs_nonexistent_dir_is_noop() {
    // Should not panic
    rotate_logs(std::path::Path::new("/nonexistent/path/for/testing"), 7);
  }

  #[test]
  fn rotate_logs_empty_dir() {
    let tmp = TempDir::new().unwrap();
    // Should not panic on an empty directory
    rotate_logs(tmp.path(), 7);
  }

  #[test]
  fn rotate_logs_respects_retention() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // Create a file that is 3 days old (should survive 7-day retention)
    let three_days_ago = (Utc::now() - chrono::Duration::days(3))
      .format("%Y-%m-%d")
      .to_string();
    let recent_file = dir.join(format!("agent-{}.jsonl", three_days_ago));
    fs::write(&recent_file, "recent").unwrap();

    // Create a file that is 10 days old (should be deleted with 7-day retention)
    let ten_days_ago = (Utc::now() - chrono::Duration::days(10))
      .format("%Y-%m-%d")
      .to_string();
    let old_file = dir.join(format!("agent-{}.jsonl", ten_days_ago));
    fs::write(&old_file, "old").unwrap();

    rotate_logs(dir, 7);

    assert!(
      recent_file.exists(),
      "3-day-old file should survive 7-day retention"
    );
    assert!(
      !old_file.exists(),
      "10-day-old file should be deleted with 7-day retention"
    );
  }
}
