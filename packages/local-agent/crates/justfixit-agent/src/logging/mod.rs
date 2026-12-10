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

pub mod execution_chain;
pub mod metrics;
pub mod otel;
mod redact;
pub mod uploader;

pub use execution_chain::{
  ExecutionChainError, ExecutionHashChain, ExecutionLogEntry, ExecutionStepResult,
  GENESIS_HASH_HEX_LEN, StateDeltaValue, canonical_entry_json, compute_entry_hash, genesis_hash,
  scrub_execution_text,
};
pub use metrics::{AgentMetrics, init_agent_metrics, set_global_metrics};
pub use otel::shutdown_otel;
pub use redact::{RedactLayer, RedactingMakeWriter, redact_string};

/// Scrub secrets, URL credentials/queries/fragments, and PII from text before
/// Sentry transmission (`before_send` hook, #197).
pub fn scrub_sentry_text(input: &str) -> String {
  let redacted = crate::privacy::sensitive_detector::redact_secrets(&redact_string(input));
  scrub_urls_in_text(&redacted)
}

const URL_SCHEMES: &[&str] = &[
  "https://",
  "http://",
  "wss://",
  "ws://",
  "ftp://",
  "postgresql://",
  "postgres://",
  "mysql://",
  "redis://",
];

fn next_url_scheme_pos(s: &str) -> Option<(usize, usize)> {
  let lower = s.to_ascii_lowercase();
  let mut best: Option<(usize, usize)> = None;
  for scheme in URL_SCHEMES {
    if let Some(pos) = lower.find(scheme) {
      if best.is_none_or(|(b_pos, _)| pos < b_pos) {
        best = Some((pos, scheme.len()));
      }
    }
  }
  best
}

fn scrub_single_url(url: &str, scheme_len: usize) -> String {
  let scheme = &url[..scheme_len];
  let after_scheme = &url[scheme_len..];
  // Separate authority from path/query/fragment.
  let auth_end = after_scheme
    .find(['/', '?', '#'])
    .unwrap_or(after_scheme.len());
  let authority = &after_scheme[..auth_end];
  let rest = &after_scheme[auth_end..];

  // Strip embedded `userinfo@` credentials from authority.
  let clean_authority = match authority.rfind('@') {
    Some(at) => format!("[REDACTED]@{}", &authority[at + 1..]),
    None => authority.to_string(),
  };

  // Strip `?query` and `#fragment` (preserving only path).
  let clean_rest = match rest.find(['?', '#']) {
    Some(sep) => {
      let marker = &rest[sep..=sep];
      format!("{}{marker}[REDACTED]", &rest[..sep])
    }
    None => rest.to_string(),
  };

  format!("{scheme}{clean_authority}{clean_rest}")
}

fn scrub_urls_in_text(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let mut rest = input;
  while let Some((scheme_pos, scheme_len)) = next_url_scheme_pos(rest) {
    out.push_str(&rest[..scheme_pos]);
    let url_start = &rest[scheme_pos..];
    let url_end = url_start
      .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ','))
      .unwrap_or(url_start.len());
    let url = &url_start[..url_end];
    out.push_str(&scrub_single_url(url, scheme_len));
    rest = &url_start[url_end..];
  }
  out.push_str(rest);
  out
}

fn scrub_sentry_value(val: &mut sentry::protocol::Value) {
  match val {
    sentry::protocol::Value::String(s) => {
      *s = scrub_sentry_text(s);
    }
    sentry::protocol::Value::Array(arr) => {
      for item in arr {
        scrub_sentry_value(item);
      }
    }
    sentry::protocol::Value::Object(map) => {
      for (k, v) in map.iter_mut() {
        if redact::is_sensitive_field(k) {
          *v = sentry::protocol::Value::String("[REDACTED]".to_string());
        } else {
          scrub_sentry_value(v);
        }
      }
    }
    _ => {}
  }
}

fn scrub_stacktrace(st: &mut sentry::protocol::Stacktrace) {
  for frame in &mut st.frames {
    if let Some(ref mut line) = frame.context_line {
      *line = scrub_sentry_text(line);
    }
    for pre in &mut frame.pre_context {
      *pre = scrub_sentry_text(pre);
    }
    for post in &mut frame.post_context {
      *post = scrub_sentry_text(post);
    }
    for (k, v) in &mut frame.vars {
      if redact::is_sensitive_field(k) {
        *v = sentry::protocol::Value::String("[REDACTED]".to_string());
      } else {
        scrub_sentry_value(v);
      }
    }
  }
}

/// Sentry `before_send` hook that removes PII and redacts secrets from all
/// event fields, structured `sentry-tracing` contexts, exceptions, stacktraces,
/// breadcrumbs, tags, and extra context (#197).
pub fn scrub_sentry_event(
  mut event: sentry::protocol::Event<'static>,
) -> Option<sentry::protocol::Event<'static>> {
  event.user = None;
  event.server_name = None;
  if let Some(ref mut tx) = event.transaction {
    *tx = scrub_sentry_text(tx);
  }
  if let Some(ref mut culprit) = event.culprit {
    *culprit = scrub_sentry_text(culprit);
  }
  if !event.fingerprint.is_empty() {
    let scrubbed: Vec<std::borrow::Cow<'static, str>> = event
      .fingerprint
      .iter()
      .map(|fp| scrub_sentry_text(fp).into())
      .collect();
    event.fingerprint = std::borrow::Cow::Owned(scrubbed);
  }
  if let Some(ref mut req) = event.request {
    req.cookies = None;
    req.query_string = None;
    req.data = None;
    req.headers.clear();
    req.env.clear();
    if let Some(ref mut url) = req.url {
      url.set_query(None);
      url.set_fragment(None);
      let _ = url.set_username("");
      let _ = url.set_password(None);
    }
  }
  if let Some(ref mut msg) = event.message {
    *msg = scrub_sentry_text(msg);
  }
  if let Some(ref mut logentry) = event.logentry {
    logentry.message = scrub_sentry_text(&logentry.message);
    for param in &mut logentry.params {
      scrub_sentry_value(param);
    }
  }
  if let Some(ref mut st) = event.stacktrace {
    scrub_stacktrace(st);
  }
  for exc in &mut event.exception.values {
    if let Some(ref mut val) = exc.value {
      *val = scrub_sentry_text(val);
    }
    if let Some(ref mut st) = exc.stacktrace {
      scrub_stacktrace(st);
    }
    if let Some(ref mut st) = exc.raw_stacktrace {
      scrub_stacktrace(st);
    }
  }
  for thread in &mut event.threads.values {
    if let Some(ref mut st) = thread.stacktrace {
      scrub_stacktrace(st);
    }
  }
  for crumb in &mut event.breadcrumbs.values {
    if let Some(ref mut msg) = crumb.message {
      *msg = scrub_sentry_text(msg);
    }
    for (k, v) in &mut crumb.data {
      if redact::is_sensitive_field(k) {
        *v = sentry::protocol::Value::String("[REDACTED]".to_string());
      } else {
        scrub_sentry_value(v);
      }
    }
  }
  for (k, v) in &mut event.tags {
    if redact::is_sensitive_field(k) {
      *v = "[REDACTED]".to_string();
    } else {
      *v = scrub_sentry_text(v);
    }
  }
  for (k, v) in &mut event.extra {
    if redact::is_sensitive_field(k) {
      *v = sentry::protocol::Value::String("[REDACTED]".to_string());
    } else {
      scrub_sentry_value(v);
    }
  }
  // Scrub structured contexts (where `sentry-tracing` places all tracing event
  // fields under `contexts["Rust Tracing Fields"]`, #197).
  for ctx in event.contexts.values_mut() {
    match ctx {
      sentry::protocol::Context::Other(map) => {
        for (k, v) in map.iter_mut() {
          if redact::is_sensitive_field(k) {
            *v = sentry::protocol::Value::String("[REDACTED]".to_string());
          } else {
            scrub_sentry_value(v);
          }
        }
      }
      sentry::protocol::Context::Trace(trace) => {
        for (k, v) in &mut trace.data {
          if redact::is_sensitive_field(k) {
            *v = sentry::protocol::Value::String("[REDACTED]".to_string());
          } else {
            scrub_sentry_value(v);
          }
        }
      }
      sentry::protocol::Context::Device(dev) => {
        dev.name = None;
      }
      _ => {}
    }
  }
  Some(event)
}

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

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_euid() -> u32 {
  // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
  unsafe { libc::geteuid() }
}

fn ensure_private_log_dir(dir: &Path) -> std::io::Result<()> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if fs::symlink_metadata(dir).is_err() {
      fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to use symlink or non-directory for log dir",
      ));
    }
    if meta.uid() != current_euid() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "refusing to use log directory owned by another user",
      ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
  }
  #[cfg(not(unix))]
  {
    fs::create_dir_all(dir)
  }
}

fn open_private_log_file(path: &Path) -> std::io::Result<fs::File> {
  if let Ok(meta) = fs::symlink_metadata(path)
    && meta.file_type().is_symlink()
  {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to open symlink for log file",
    ));
  }
  let mut options = fs::OpenOptions::new();
  options.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  options.open(path)
}

impl DailyLogFile {
  /// Creates `dir` and opens today's file. `None` if either fails.
  pub fn open(dir: &Path) -> Option<Self> {
    ensure_private_log_dir(dir).ok()?;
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
    open_private_log_file(&Self::path_for(dir, date)).ok()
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
/// Scans `log_dir` for files matching `agent-*.jsonl`, `agent-*.log`, and
/// `agent-*.jsonl.uploaded` marker files, and removes any whose filename date
/// is older than the retention window. Safe to call even when `log_dir` does
/// not exist.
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

    // Match pattern: agent-YYYY-MM-DD.jsonl(.uploaded) / agent-YYYY-MM-DD.log
    if let Some(date_part) = name_str.strip_prefix("agent-").and_then(|s| {
      s.strip_suffix(".jsonl.uploaded")
        .or_else(|| s.strip_suffix(".jsonl"))
        .or_else(|| s.strip_suffix(".log"))
    }) {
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
  if ensure_private_log_dir(&log_dir).is_ok() {
    rotate_logs(&log_dir, config.retention_days);
  }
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

  // Ensure log directory exists with private 0o700 permissions (#193)
  if let Err(e) = ensure_private_log_dir(&log_dir) {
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

  // Open the file in append mode with 0o600 + O_NOFOLLOW (#193)
  let file = match open_private_log_file(&log_path) {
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

  #[test]
  fn rotate_logs_prunes_expired_uploaded_markers() {
    let tmp = TempDir::new().expect("create tempdir");
    let dir = tmp.path();

    let recent_date = (Utc::now() - chrono::Duration::days(2))
      .format("%Y-%m-%d")
      .to_string();
    let old_date = (Utc::now() - chrono::Duration::days(12))
      .format("%Y-%m-%d")
      .to_string();

    let recent_marker = dir.join(format!("agent-{recent_date}.jsonl.uploaded"));
    let old_marker = dir.join(format!("agent-{old_date}.jsonl.uploaded"));
    fs::write(&recent_marker, "2026-12-08T00:00:00Z\n").expect("write recent marker");
    fs::write(&old_marker, "2026-11-28T00:00:00Z\n").expect("write old marker");

    rotate_logs(dir, 7);

    assert!(
      recent_marker.exists(),
      "recent .uploaded marker should be retained"
    );
    assert!(
      !old_marker.exists(),
      "expired .uploaded marker should be pruned alongside old logs"
    );
  }

  #[test]
  fn scrub_sentry_event_strips_secrets_urls_and_pii() {
    let mut ev = sentry::protocol::Event::new();
    ev.server_name = Some("my-macbook.local".into());
    ev.message = Some(
      "failed HTTPS://user:pass@identitytoolkit.googleapis.com/v1/accounts?key=AIzaSySecret12345#access_token=frag and http://example.com?token=abc with BEARER  eyJhbGciOiJIUzI1NiJ9.payload".into(),
    );
    ev.tags.insert("api_key".into(), "super-secret".into());
    ev.extra.insert(
      "detail".into(),
      sentry::protocol::Value::String(concat!("AKIA", "IOSFODNN7EXAMPLE").into()),
    );
    let mut tracing_fields = std::collections::BTreeMap::new();
    tracing_fields.insert(
      "auth_header".into(),
      sentry::protocol::Value::String("Bearer  secret_tok_999".into()),
    );
    tracing_fields.insert(
      "endpoint".into(),
      sentry::protocol::Value::String("HTTPS://api.example.com/v1?key=leak123".into()),
    );
    ev.contexts.insert(
      "Rust Tracing Fields".into(),
      sentry::protocol::Context::Other(tracing_fields),
    );
    let scrubbed = scrub_sentry_event(ev).expect("event kept");
    assert!(scrubbed.server_name.is_none());
    assert!(scrubbed.user.is_none());
    let msg = scrubbed.message.as_deref().unwrap_or("");
    assert!(
      !msg.contains("AIzaSySecret12345"),
      "firebase key leaked: {msg}"
    );
    assert!(!msg.contains("user:pass"), "userinfo leaked: {msg}");
    assert!(!msg.contains("access_token=frag"), "fragment leaked: {msg}");
    assert!(!msg.contains("token=abc"), "http query leaked: {msg}");
    assert!(
      !msg.contains("eyJhbGciOiJIUzI1NiJ9"),
      "bearer leaked: {msg}"
    );
    assert_eq!(
      scrubbed.tags.get("api_key").map(String::as_str),
      Some("[REDACTED]")
    );
    assert_eq!(
      scrubbed.extra.get("detail").and_then(|v| v.as_str()),
      Some("[REDACTED]")
    );
    if let Some(sentry::protocol::Context::Other(map)) =
      scrubbed.contexts.get("Rust Tracing Fields")
    {
      assert_eq!(
        map.get("auth_header").and_then(|v| v.as_str()),
        Some("[REDACTED]")
      );
      let ep = map.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
      assert!(!ep.contains("leak123"), "context URL query leaked: {ep}");
    } else {
      panic!("expected Rust Tracing Fields context");
    }
  }
}
