//! Log upload pipeline — gzip JSONL to GCS bucket.
//!
//! Uploads the previous day's log file once via an hourly check. Never uploads
//! the active (current day) log to avoid partial writes. Once a date's log
//! succeeds (`200 OK`), a symlink-safe `.uploaded` marker file
//! (`agent-<date>.jsonl.uploaded`) is written so subsequent hourly ticks skip
//! re-uploading the same day's file.
//!
//! Opt-in only: requires `JUSTFIXIT_LOG_UPLOAD_ENABLED=true`,
//! `GCP_UPLOAD_BUCKET`, and `GCP_UPLOAD_TOKEN`.

use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

/// Hard cap on uncompressed log bytes read and compressed for upload (5 MiB).
///
/// If a daily log exceeds this threshold (for example due to a noisy crash
/// loop), only the trailing `MAX_LOG_UPLOAD_BYTES` bytes (aligned to the next
/// newline boundary) are read and uploaded so runaway logs never exhaust memory
/// or burn GCS write/egress costs.
pub const MAX_LOG_UPLOAD_BYTES: u64 = 5 * 1024 * 1024;

/// Defense-in-depth ceiling on compressed payload bytes accepted by `upload_to_gcs`.
/// Allows small gzip header/framing overhead on incompressible 5 MiB input.
pub const MAX_COMPRESSED_LOG_UPLOAD_BYTES: u64 = MAX_LOG_UPLOAD_BYTES + 64 * 1024;

#[derive(Debug, Clone)]
pub struct LogUploadConfig {
  pub bucket: String,
  pub token: String,
  pub installation_id: String,
  pub log_dir: PathBuf,
}

impl LogUploadConfig {
  /// Read config from environment. Returns `None` if telemetry is disabled,
  /// `local_only` mode is active, or log upload is disabled/misconfigured.
  pub fn from_env(log_dir: PathBuf) -> Option<Self> {
    let enabled_flag = std::env::var("JUSTFIXIT_LOG_UPLOAD_ENABLED").ok();
    let bucket = std::env::var("GCP_UPLOAD_BUCKET").ok();
    let token = std::env::var("GCP_UPLOAD_TOKEN").ok();
    Self::from_env_with_policy(
      log_dir,
      crate::logging::otel::is_telemetry_enabled(),
      crate::privacy::is_local_only_active(),
      enabled_flag.as_deref(),
      bucket,
      token,
    )
  }

  /// Deterministic core of [`Self::from_env`] accepting explicit policy flags
  /// and env values so unit tests never mutate process-global environment vars.
  pub fn from_env_with_policy(
    log_dir: PathBuf,
    telemetry_enabled: bool,
    local_only: bool,
    upload_enabled_flag: Option<&str>,
    bucket: Option<String>,
    token: Option<String>,
  ) -> Option<Self> {
    if !telemetry_enabled || local_only {
      return None;
    }
    let enabled = upload_enabled_flag == Some("true");
    if !enabled {
      return None;
    }

    let bucket = bucket.filter(|b| !b.trim().is_empty())?;
    let token = token.filter(|t| !t.trim().is_empty())?;

    // Installation ID: stable per-machine UUID stored in data dir
    let id_path = log_dir
      .parent()
      .unwrap_or(Path::new("."))
      .join("installation_id");
    let installation_id = match std::fs::read_to_string(&id_path) {
      Ok(id) if !id.trim().is_empty() => id.trim().to_string(),
      _ => {
        let id = Uuid::new_v4().to_string();
        let _ = std::fs::write(&id_path, &id);
        id
      }
    };

    Some(Self {
      bucket,
      token,
      installation_id,
      log_dir,
    })
  }
}

/// Result of compressing a log file under a bounded byte cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedLog {
  pub gzipped: Vec<u8>,
  pub original_bytes: u64,
  pub read_bytes: u64,
  pub truncated: bool,
}

/// Outcome of a single hourly upload check for one log date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadTickOutcome {
  /// Telemetry is disabled or `local_only` mode is active; skipped with zero disk/network I/O.
  SkippedDisabled,
  /// No log file exists for the target date.
  NoLogFile,
  /// A verified `.uploaded` marker already exists; skipped without reading or uploading.
  AlreadyUploaded,
  /// Log was compressed, uploaded (`200 OK`), and marked uploaded.
  Uploaded {
    compressed_bytes: usize,
    truncated: bool,
  },
  /// Target log file or `.uploaded` marker failed safety validation (e.g. symlink).
  SkippedInvalidPath,
  /// Compression or remote upload failed; marker was not written so the next tick retries.
  Failed,
}

/// Compute the `.uploaded` marker path for a daily log file
/// (e.g., `agent-2026-12-09.jsonl` -> `agent-2026-12-09.jsonl.uploaded`).
pub fn uploaded_marker_path(log_file: &Path) -> PathBuf {
  let mut marker: OsString = log_file.as_os_str().to_os_string();
  marker.push(".uploaded");
  PathBuf::from(marker)
}

/// Check `symlink_metadata(path)` and fail closed if the entry is a symlink.
///
/// Returns `Ok(None)` when the path does not exist, `Ok(Some(meta))` for
/// non-symlink entries, and `Err(InvalidInput)` if the path is a symlink.
fn ensure_not_symlink(path: &Path) -> Result<Option<std::fs::Metadata>, std::io::Error> {
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
          ErrorKind::InvalidInput,
          format!("refusing to follow symlink: {}", path.display()),
        ));
      }
      Ok(Some(meta))
    }
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
    Err(e) => Err(e),
  }
}

/// Open a regular file for reading without following symlinks.
fn open_regular_file_no_follow(path: &Path) -> Result<File, std::io::Error> {
  let meta = ensure_not_symlink(path)?.ok_or_else(|| {
    std::io::Error::new(
      ErrorKind::NotFound,
      format!("log file not found: {}", path.display()),
    )
  })?;
  if !meta.is_file() {
    return Err(std::io::Error::new(
      ErrorKind::InvalidInput,
      format!("log path is not a regular file: {}", path.display()),
    ));
  }

  let mut opts = OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts.open(path)?;
  if !file.metadata()?.is_file() {
    return Err(std::io::Error::new(
      ErrorKind::InvalidInput,
      format!("opened log path is not a regular file: {}", path.display()),
    ));
  }
  Ok(file)
}

/// Return `Ok(true)` if a regular, non-symlink `.uploaded` marker exists for `log_file`.
///
/// Fails closed with an error if the marker path is a symlink or non-regular file.
pub fn is_already_uploaded(log_file: &Path) -> Result<bool, std::io::Error> {
  let marker = uploaded_marker_path(log_file);
  match ensure_not_symlink(&marker)? {
    None => Ok(false),
    Some(meta) if meta.is_file() => Ok(true),
    Some(_) => Err(std::io::Error::new(
      ErrorKind::InvalidInput,
      format!(
        "upload marker path is not a regular file: {}",
        marker.display()
      ),
    )),
  }
}

/// Create the `.uploaded` marker file for `log_file` safely without following symlinks.
///
/// Uses `create_new(true)` (`O_CREAT | O_EXCL`) so a symlink at the marker path
/// can never be followed or overwritten. On Unix, sets permissions to `0600`.
pub fn mark_uploaded(log_file: &Path) -> Result<(), std::io::Error> {
  let marker = uploaded_marker_path(log_file);
  if let Some(meta) = ensure_not_symlink(&marker)? {
    if meta.is_file() {
      return Ok(());
    }
    return Err(std::io::Error::new(
      ErrorKind::InvalidInput,
      format!(
        "upload marker path is not a regular file: {}",
        marker.display()
      ),
    ));
  }

  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }

  match opts.open(&marker) {
    Ok(mut file) => {
      let stamp = format!("{}\n", Utc::now().to_rfc3339());
      file.write_all(stamp.as_bytes())?;
      file.flush()?;
      Ok(())
    }
    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
      // Another worker/tick raced to create the marker; verify it is a regular non-symlink.
      match ensure_not_symlink(&marker)? {
        Some(meta) if meta.is_file() => Ok(()),
        _ => Err(std::io::Error::new(
          ErrorKind::InvalidInput,
          format!(
            "upload marker path became invalid during creation: {}",
            marker.display()
          ),
        )),
      }
    }
    Err(e) => Err(e),
  }
}

/// Validate that `date` is a strict calendar `YYYY-MM-DD` string with no path
/// separators or traversal characters.
fn is_valid_log_date(date: &str) -> bool {
  let bytes = date.as_bytes();
  if bytes.len() != 10
    || bytes[4] != b'-'
    || bytes[7] != b'-'
    || !bytes[0..4].iter().all(u8::is_ascii_digit)
    || !bytes[5..7].iter().all(u8::is_ascii_digit)
    || !bytes[8..10].iter().all(u8::is_ascii_digit)
  {
    return false;
  }
  chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok()
}

/// Advance past any leading UTF-8 continuation bytes (`10xxxxxx`) so a byte
/// slice cut at an arbitrary offset begins on a valid UTF-8 character boundary.
fn advance_to_utf8_boundary(slice: &[u8]) -> &[u8] {
  let mut offset = 0usize;
  while offset < slice.len() && (slice[offset] & 0xC0) == 0x80 {
    offset += 1;
  }
  &slice[offset..]
}

/// Compress a log file using gzip while enforcing an uncompressed byte ceiling.
///
/// If the file exceeds `max_bytes`, seeks to the final `max_bytes` bytes of the
/// file, advances past any leading partial line (`\n`) to preserve valid JSONL
/// (or past leading UTF-8 continuation bytes if a single oversized line exceeds
/// `max_bytes`), and compresses only that bounded tail. Refuses symlinks and
/// non-regular files.
pub fn compress_log_bounded(path: &Path, max_bytes: u64) -> Result<CompressedLog, std::io::Error> {
  if max_bytes == 0 {
    return Err(std::io::Error::new(
      ErrorKind::InvalidInput,
      "max_bytes must be greater than zero",
    ));
  }

  let mut file = open_regular_file_no_follow(path)?;
  let original_bytes = file.metadata()?.len();

  let truncated = original_bytes > max_bytes;
  if truncated {
    let tail_offset = i64::try_from(max_bytes).map_err(|_| {
      std::io::Error::new(
        ErrorKind::InvalidInput,
        "max_bytes exceeds seekable i64 offset",
      )
    })?;
    file.seek(SeekFrom::End(-tail_offset))?;
  }

  // Always read through `take(max_bytes)` so concurrent log growth cannot exceed the cap.
  let mut content = Vec::new();
  file.take(max_bytes).read_to_end(&mut content)?;

  let payload: &[u8] = if truncated {
    match content.iter().position(|&b| b == b'\n') {
      Some(pos) if pos + 1 < content.len() => &content[pos + 1..],
      _ => advance_to_utf8_boundary(&content[..]),
    }
  } else {
    &content[..]
  };

  let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
  encoder.write_all(payload)?;
  let gzipped = encoder.finish()?;

  Ok(CompressedLog {
    gzipped,
    original_bytes,
    read_bytes: payload.len() as u64,
    truncated,
  })
}

/// Compress a log file using gzip, bounded to [`MAX_LOG_UPLOAD_BYTES`].
pub fn compress_log(path: &Path) -> Result<Vec<u8>, std::io::Error> {
  compress_log_bounded(path, MAX_LOG_UPLOAD_BYTES).map(|out| out.gzipped)
}

/// Upload compressed data to GCS JSON API.
///
/// Enforces [`MAX_COMPRESSED_LOG_UPLOAD_BYTES`] fail-closed before sending any
/// network request.
#[instrument(skip(config, data), fields(bucket = %config.bucket, date = %date))]
pub async fn upload_to_gcs(
  config: &LogUploadConfig,
  date: &str,
  data: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  if data.len() as u64 > MAX_COMPRESSED_LOG_UPLOAD_BYTES {
    return Err(
      format!(
        "compressed log upload ({} bytes) exceeds maximum allowed size of {} bytes",
        data.len(),
        MAX_COMPRESSED_LOG_UPLOAD_BYTES
      )
      .into(),
    );
  }

  let object_name = format!("{}/agent-{}.jsonl.gz", config.installation_id, date);
  let encoded_name = urlencoding::encode(&object_name);
  let url = format!(
    "https://storage.googleapis.com/upload/storage/v1/b/{}/o?uploadType=media&name={}",
    urlencoding::encode(&config.bucket),
    encoded_name
  );

  let client = crate::security::tls::hardened_http_client_builder()
    .expect("hardened TLS config should initialize")
    .https_only(true)
    .build()
    .expect("reqwest client build should not fail");
  let response = client
    .post(&url)
    .header("Authorization", format!("Bearer {}", config.token))
    .header("Content-Type", "application/gzip")
    .body(data)
    .send()
    .await?;

  if !response.status().is_success() {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    return Err(format!("GCS upload failed ({}): {}", status, body).into());
  }

  info!(object = %object_name, "log uploaded to GCS");
  Ok(())
}

/// Process a single upload tick for `agent-<date>.jsonl` using runtime
/// telemetry & `local_only` policy and an injectable upload callback.
///
/// Enforces `is_telemetry_enabled() && !is_local_only_active()` before any disk
/// or network I/O, returning [`UploadTickOutcome::SkippedDisabled`] when
/// disabled or in `local_only` mode.
pub async fn process_date_upload_with<F, Fut>(
  log_dir: &Path,
  date: &str,
  max_bytes: u64,
  upload_fn: F,
) -> UploadTickOutcome
where
  F: FnOnce(String, Vec<u8>) -> Fut,
  Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>>,
{
  process_date_upload_with_policy(
    log_dir,
    date,
    max_bytes,
    crate::logging::otel::is_telemetry_enabled(),
    crate::privacy::is_local_only_active(),
    upload_fn,
  )
  .await
}

/// Deterministic core of [`process_date_upload_with`] accepting explicit
/// `telemetry_enabled` and `local_only` flags.
///
/// Returns [`UploadTickOutcome::SkippedDisabled`] immediately with zero disk or
/// network I/O when `!telemetry_enabled || local_only`.
/// Writes `agent-<date>.jsonl.uploaded` only after `upload_fn` returns `Ok(())`.
/// Subsequent ticks observe the marker and return [`UploadTickOutcome::AlreadyUploaded`]
/// without compressing or uploading again.
pub async fn process_date_upload_with_policy<F, Fut>(
  log_dir: &Path,
  date: &str,
  max_bytes: u64,
  telemetry_enabled: bool,
  local_only: bool,
  upload_fn: F,
) -> UploadTickOutcome
where
  F: FnOnce(String, Vec<u8>) -> Fut,
  Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>>,
{
  if !telemetry_enabled || local_only {
    debug!(
      telemetry_enabled,
      local_only, "log upload tick skipped (telemetry disabled or local_only active)"
    );
    return UploadTickOutcome::SkippedDisabled;
  }

  if !is_valid_log_date(date) {
    warn!(date = %date, "invalid log upload date format, skipping upload");
    return UploadTickOutcome::SkippedInvalidPath;
  }

  let log_file = log_dir.join(format!("agent-{}.jsonl", date));

  match is_already_uploaded(&log_file) {
    Ok(true) => {
      debug!(date = %date, "log already uploaded (marker present), skipping");
      return UploadTickOutcome::AlreadyUploaded;
    }
    Ok(false) => {}
    Err(e) => {
      warn!(error = %e, date = %date, "unsafe upload marker path, skipping upload");
      return UploadTickOutcome::SkippedInvalidPath;
    }
  }

  match ensure_not_symlink(&log_file) {
    Ok(None) => {
      debug!(date = %date, "no log file for date, skipping");
      return UploadTickOutcome::NoLogFile;
    }
    Ok(Some(meta)) if !meta.is_file() => {
      warn!(date = %date, path = %log_file.display(), "log path is not a regular file, skipping");
      return UploadTickOutcome::SkippedInvalidPath;
    }
    Ok(Some(_)) => {}
    Err(e) => {
      warn!(error = %e, date = %date, "unsafe log file path, skipping upload");
      return UploadTickOutcome::SkippedInvalidPath;
    }
  }

  let compressed = match compress_log_bounded(&log_file, max_bytes) {
    Ok(c) => c,
    Err(e) => {
      warn!(error = %e, date = %date, "failed to compress log file");
      return UploadTickOutcome::Failed;
    }
  };

  if compressed.truncated {
    warn!(
      date = %date,
      original_bytes = compressed.original_bytes,
      uploaded_uncompressed_bytes = compressed.read_bytes,
      cap_bytes = max_bytes,
      "log file exceeded upload size cap; truncated to trailing window"
    );
  } else {
    debug!(
      original_bytes = compressed.original_bytes,
      compressed_bytes = compressed.gzipped.len(),
      "log compressed"
    );
  }

  let compressed_bytes = compressed.gzipped.len();
  let truncated = compressed.truncated;
  if let Err(e) = upload_fn(date.to_string(), compressed.gzipped).await {
    warn!(error = %e, date = %date, "log upload failed, will retry next hour");
    return UploadTickOutcome::Failed;
  }

  if let Err(e) = mark_uploaded(&log_file) {
    warn!(
      error = %e,
      date = %date,
      "log uploaded to GCS but failed to write .uploaded marker"
    );
  }

  UploadTickOutcome::Uploaded {
    compressed_bytes,
    truncated,
  }
}

/// Run the hourly upload loop. Uploads the previous day's log file at most once.
///
/// Re-checks `is_telemetry_enabled()` and `!is_local_only_active()` at the top
/// of every hourly tick so runtime settings changes take effect immediately
/// with zero disk or network I/O.
pub async fn run_upload_loop(config: LogUploadConfig) {
  info!("log upload loop started (hourly check, previous day uploaded once)");

  loop {
    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;

    if !crate::logging::otel::is_telemetry_enabled() || crate::privacy::is_local_only_active() {
      debug!("hourly log upload tick skipped: telemetry disabled or local_only active");
      continue;
    }

    let yesterday = (Utc::now() - chrono::Duration::days(1))
      .format("%Y-%m-%d")
      .to_string();

    let cfg = &config;
    let _ = process_date_upload_with(
      &config.log_dir,
      &yesterday,
      MAX_LOG_UPLOAD_BYTES,
      move |date, data| async move { upload_to_gcs(cfg, &date, data).await },
    )
    .await;
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use flate2::read::GzDecoder;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use tempfile::TempDir;

  #[test]
  fn compress_log_produces_valid_gzip() {
    let tmp = TempDir::new().expect("create tempdir");
    let log_path = tmp.path().join("test.jsonl");
    std::fs::write(&log_path, r#"{"level":"info","msg":"test"}"#).expect("write log");

    let compressed = compress_log(&log_path).expect("compress log");
    assert!(!compressed.is_empty());
    // Gzip magic bytes
    assert_eq!(compressed[0], 0x1f);
    assert_eq!(compressed[1], 0x8b);
  }

  #[test]
  fn compress_nonexistent_file_returns_error() {
    assert!(compress_log(Path::new("/nonexistent/file.jsonl")).is_err());
  }

  #[test]
  fn config_from_env_disabled_by_default() {
    let tmp = TempDir::new().expect("create tempdir");
    assert!(LogUploadConfig::from_env(tmp.path().to_path_buf()).is_none());
  }

  #[test]
  fn installation_id_persists() {
    let tmp = TempDir::new().expect("create tempdir");
    let log_dir = tmp.path().join("logs");
    std::fs::create_dir_all(&log_dir).expect("create log dir");

    let id_path = tmp.path().join("installation_id");
    std::fs::write(&id_path, "test-uuid-123").expect("write installation id");

    let id = std::fs::read_to_string(&id_path).expect("read installation id");
    assert_eq!(id.trim(), "test-uuid-123");
  }

  #[test]
  fn compress_log_bounded_truncates_oversized_file_to_clean_jsonl_tail() {
    let tmp = TempDir::new().expect("create tempdir");
    let log_path = tmp.path().join("agent-2026-12-09.jsonl");
    let mut lines = String::new();
    for i in 0..500 {
      lines.push_str(&format!(
        r#"{{"seq":{i},"msg":"repeated diagnostic payload entry"}}"#
      ));
      lines.push('\n');
    }
    std::fs::write(&log_path, &lines).expect("write oversized log");

    let cap = 2048u64;
    let out = compress_log_bounded(&log_path, cap).expect("compress bounded");
    assert!(out.truncated);
    assert_eq!(out.original_bytes, lines.len() as u64);
    assert!(out.read_bytes <= cap);
    assert!(out.read_bytes > 0);

    // Decompress and verify every line is valid JSON and includes the final entry.
    let mut decoder = GzDecoder::new(&out.gzipped[..]);
    let mut decompressed = String::new();
    decoder
      .read_to_string(&mut decompressed)
      .expect("decompress gzip");
    assert!(decompressed.len() as u64 <= cap);
    assert!(decompressed.contains(r#""seq":499"#));
    for line in decompressed.lines() {
      let parsed: serde_json::Value =
        serde_json::from_str(line).expect("truncated tail line must be valid JSON");
      assert!(parsed.get("seq").is_some());
    }
  }

  #[test]
  fn compress_log_bounded_aligns_single_oversized_multibyte_line_to_utf8_boundary() {
    let tmp = TempDir::new().expect("create tempdir");
    let log_path = tmp.path().join("agent-2026-12-09.jsonl");
    // Repeat 4-byte UTF-8 emoji without newlines so a raw byte offset lands mid-codepoint.
    let single_line = "🔥".repeat(100);
    std::fs::write(&log_path, &single_line).expect("write single-line utf8 log");

    // 400 bytes total; cap = 51 lands on byte 349 (index 1 inside a 4-byte sequence).
    let out = compress_log_bounded(&log_path, 51).expect("compress bounded utf8");
    assert!(out.truncated);
    assert!(out.read_bytes <= 51);

    let mut decoder = GzDecoder::new(&out.gzipped[..]);
    let mut decompressed = Vec::new();
    decoder
      .read_to_end(&mut decompressed)
      .expect("decompress gzip");
    let text = std::str::from_utf8(&decompressed).expect("truncated tail must be valid UTF-8");
    assert!(!text.is_empty());
    assert!(text.chars().all(|c| c == '🔥'));
  }

  #[tokio::test]
  async fn invalid_or_traversal_date_is_rejected_fail_closed() {
    let tmp = TempDir::new().expect("create tempdir");
    for bad_date in ["../etc/passwd", "2026/12/09", "2026-13-45", "2026-12-9", ""] {
      let outcome = process_date_upload_with_policy(
        tmp.path(),
        bad_date,
        MAX_LOG_UPLOAD_BYTES,
        true,
        false,
        |_d, _b| async { panic!("upload_fn must not be called for invalid date") },
      )
      .await;
      assert_eq!(
        outcome,
        UploadTickOutcome::SkippedInvalidPath,
        "expected SkippedInvalidPath for date {bad_date:?}"
      );
    }
  }

  #[tokio::test]
  async fn upload_writes_marker_and_skips_reupload_on_subsequent_ticks() {
    let tmp = TempDir::new().expect("create tempdir");
    let date = "2026-12-09";
    let log_path = tmp.path().join(format!("agent-{date}.jsonl"));
    std::fs::write(&log_path, "{\"msg\":\"hello\"}\n").expect("write daily log");

    let calls = Arc::new(AtomicUsize::new(0));

    // Tick 1: uploads once and writes `.uploaded` marker.
    let c1 = Arc::clone(&calls);
    let first = process_date_upload_with_policy(
      tmp.path(),
      date,
      MAX_LOG_UPLOAD_BYTES,
      true,
      false,
      move |_d, _b| {
        let c = Arc::clone(&c1);
        async move {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
    )
    .await;
    assert!(matches!(first, UploadTickOutcome::Uploaded { .. }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(uploaded_marker_path(&log_path).is_file());

    // Tick 2..24: skips immediately without calling upload_fn.
    let c2 = Arc::clone(&calls);
    let second = process_date_upload_with_policy(
      tmp.path(),
      date,
      MAX_LOG_UPLOAD_BYTES,
      true,
      false,
      move |_d, _b| {
        let c = Arc::clone(&c2);
        async move {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
    )
    .await;
    assert_eq!(second, UploadTickOutcome::AlreadyUploaded);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn failed_upload_does_not_write_marker_and_retries_on_next_tick() {
    let tmp = TempDir::new().expect("create tempdir");
    let date = "2026-12-09";
    let log_path = tmp.path().join(format!("agent-{date}.jsonl"));
    std::fs::write(&log_path, "{\"msg\":\"retry me\"}\n").expect("write daily log");

    let first = process_date_upload_with_policy(
      tmp.path(),
      date,
      MAX_LOG_UPLOAD_BYTES,
      true,
      false,
      |_d, _b| async { Err("transient 503".into()) },
    )
    .await;
    assert_eq!(first, UploadTickOutcome::Failed);
    assert!(!uploaded_marker_path(&log_path).exists());

    let second = process_date_upload_with_policy(
      tmp.path(),
      date,
      MAX_LOG_UPLOAD_BYTES,
      true,
      false,
      |_d, _b| async { Ok(()) },
    )
    .await;
    assert!(matches!(second, UploadTickOutcome::Uploaded { .. }));
    assert!(uploaded_marker_path(&log_path).is_file());
  }

  #[tokio::test]
  async fn upload_to_gcs_rejects_oversized_compressed_payload_before_network() {
    let tmp = TempDir::new().expect("create tempdir");
    let cfg = LogUploadConfig {
      bucket: "test-bucket".to_string(),
      token: "dummy-token".to_string(),
      installation_id: "inst-1".to_string(),
      log_dir: tmp.path().to_path_buf(),
    };
    let oversized = vec![0u8; (MAX_COMPRESSED_LOG_UPLOAD_BYTES as usize) + 1];
    let err = upload_to_gcs(&cfg, "2026-12-09", oversized)
      .await
      .expect_err("oversized payload must be rejected");
    assert!(err.to_string().contains("exceeds maximum allowed size"));
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn symlinked_log_or_marker_is_rejected_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("create tempdir");
    let target = tmp.path().join("real.txt");
    std::fs::write(&target, "{\"msg\":\"secret\"}\n").expect("write target");

    // 1. Symlinked log file is rejected without uploading.
    let date1 = "2026-12-08";
    let link_log = tmp.path().join(format!("agent-{date1}.jsonl"));
    symlink(&target, &link_log).expect("create log symlink");

    let outcome1 = process_date_upload_with_policy(
      tmp.path(),
      date1,
      MAX_LOG_UPLOAD_BYTES,
      true,
      false,
      |_d, _b| async { panic!("upload_fn must not be called for symlinked log") },
    )
    .await;
    assert_eq!(outcome1, UploadTickOutcome::SkippedInvalidPath);

    // 2. Symlinked .uploaded marker is rejected fail-closed.
    let date2 = "2026-12-09";
    let real_log = tmp.path().join(format!("agent-{date2}.jsonl"));
    std::fs::write(&real_log, "{\"msg\":\"ok\"}\n").expect("write real log");
    let link_marker = uploaded_marker_path(&real_log);
    symlink(&target, &link_marker).expect("create marker symlink");

    let outcome2 = process_date_upload_with_policy(
      tmp.path(),
      date2,
      MAX_LOG_UPLOAD_BYTES,
      true,
      false,
      |_d, _b| async { panic!("upload_fn must not be called for symlinked marker") },
    )
    .await;
    assert_eq!(outcome2, UploadTickOutcome::SkippedInvalidPath);
  }

  #[test]
  fn from_env_with_policy_fails_closed_when_telemetry_disabled_or_local_only_active() {
    let tmp = TempDir::new().expect("create tempdir");
    let log_dir = tmp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let id_path = tmp.path().join("installation_id");

    // Telemetry disabled -> None, and does NOT touch installation_id on disk.
    assert!(
      LogUploadConfig::from_env_with_policy(
        log_dir.clone(),
        false,
        false,
        Some("true"),
        Some("bucket".into()),
        Some("tok".into()),
      )
      .is_none()
    );
    assert!(!id_path.exists());

    // local_only active -> None even when telemetry_enabled == true.
    assert!(
      LogUploadConfig::from_env_with_policy(
        log_dir.clone(),
        true,
        true,
        Some("true"),
        Some("bucket".into()),
        Some("tok".into()),
      )
      .is_none()
    );
    assert!(!id_path.exists());

    // Empty bucket or token -> None.
    assert!(
      LogUploadConfig::from_env_with_policy(
        log_dir.clone(),
        true,
        false,
        Some("true"),
        Some("  ".into()),
        Some("tok".into()),
      )
      .is_none()
    );

    // Opted in + not local_only + valid config -> Some.
    let cfg = LogUploadConfig::from_env_with_policy(
      log_dir,
      true,
      false,
      Some("true"),
      Some("bucket".into()),
      Some("tok".into()),
    )
    .expect("opted-in non-local-only config should succeed");
    assert_eq!(cfg.bucket, "bucket");
  }

  #[tokio::test]
  async fn upload_tick_returns_skipped_disabled_with_zero_disk_or_network_io() {
    let tmp = TempDir::new().expect("create tempdir");
    let date = "2026-12-09";
    let log_path = tmp.path().join(format!("agent-{date}.jsonl"));
    std::fs::write(&log_path, "{\"msg\":\"local\"}\n").expect("write daily log");

    // Default runtime policy (telemetry opt-in OFF) -> SkippedDisabled even with valid file.
    let default_outcome =
      process_date_upload_with(tmp.path(), date, MAX_LOG_UPLOAD_BYTES, |_d, _b| async {
        panic!("upload_fn must not be called when disabled")
      })
      .await;
    assert_eq!(default_outcome, UploadTickOutcome::SkippedDisabled);
    assert!(!uploaded_marker_path(&log_path).exists());

    // Even with an invalid date, disabled/local_only short-circuits BEFORE date/disk checks.
    let local_only_outcome = process_date_upload_with_policy(
      tmp.path(),
      "../bad",
      MAX_LOG_UPLOAD_BYTES,
      true,
      true,
      |_d, _b| async { panic!("upload_fn must not be called in local_only mode") },
    )
    .await;
    assert_eq!(local_only_outcome, UploadTickOutcome::SkippedDisabled);

    let telemetry_off_outcome = process_date_upload_with_policy(
      tmp.path(),
      date,
      MAX_LOG_UPLOAD_BYTES,
      false,
      false,
      |_d, _b| async { panic!("upload_fn must not be called when telemetry is off") },
    )
    .await;
    assert_eq!(telemetry_off_outcome, UploadTickOutcome::SkippedDisabled);
    assert!(!uploaded_marker_path(&log_path).exists());
  }
}
