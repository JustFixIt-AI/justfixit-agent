//! Privacy module.
//!
//! Provides data egress filtering, privacy manifest enforcement, secret
//! detection, and the unified runtime `local_only` zero-egress check.
//! Ensures no PII (hostname, MAC address, IP, full file paths, browser
//! notification origins/profiles) leaves the local agent when communicating
//! with the cloud API.

pub mod egress_filter;
pub mod manifest;
pub mod sensitive_detector;

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;
use tracing::warn;

/// Maximum bytes read from `~/.justfixit/settings.json` before failing closed.
pub const MAX_SETTINGS_JSON_BYTES: u64 = 64 * 1024;

/// Returns `true` for truthy boolean environment values (`1`, `true`, `yes`, `on`).
pub fn is_local_only_flag_truthy(raw: Option<&str>) -> bool {
  raw.is_some_and(|v| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "1" | "true" | "yes" | "on"
    )
  })
}

/// Returns `true` when `settings_json` parses as JSON containing `"local_only": true`.
pub fn settings_json_has_local_only(settings_json: Option<&str>) -> bool {
  settings_json
    .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    .and_then(|v| v.get("local_only").and_then(serde_json::Value::as_bool))
    == Some(true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SettingsReadStatus {
  Missing,
  Loaded(String),
  UnreadableOrInvalid,
}

fn read_settings_bounded_no_follow_status(path: &Path) -> SettingsReadStatus {
  let meta = match std::fs::symlink_metadata(path) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SettingsReadStatus::Missing,
    Err(e) => {
      warn!(path = %path.display(), error = %e, "failed to stat settings.json; failing closed");
      return SettingsReadStatus::UnreadableOrInvalid;
    }
  };
  if meta.file_type().is_symlink() || !meta.file_type().is_file() {
    warn!(path = %path.display(), "refusing symlink or non-regular settings.json; failing closed");
    return SettingsReadStatus::UnreadableOrInvalid;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      warn!(path = %path.display(), "refusing reparse-point settings.json; failing closed");
      return SettingsReadStatus::UnreadableOrInvalid;
    }
  }

  let mut opts = OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }
  let file: File = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SettingsReadStatus::Missing,
    Err(e) => {
      warn!(path = %path.display(), error = %e, "failed to open settings.json; failing closed");
      return SettingsReadStatus::UnreadableOrInvalid;
    }
  };

  let Ok(fd_meta) = file.metadata() else {
    warn!(path = %path.display(), "failed reading settings.json handle metadata; failing closed");
    return SettingsReadStatus::UnreadableOrInvalid;
  };
  if !fd_meta.file_type().is_file() {
    warn!(path = %path.display(), "opened settings.json is not a regular file; failing closed");
    return SettingsReadStatus::UnreadableOrInvalid;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (fd_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      warn!(path = %path.display(), "opened settings.json handle is a reparse point; failing closed");
      return SettingsReadStatus::UnreadableOrInvalid;
    }
  }
  if fd_meta.len() > MAX_SETTINGS_JSON_BYTES {
    warn!(
      path = %path.display(),
      bytes = fd_meta.len(),
      limit = MAX_SETTINGS_JSON_BYTES,
      "settings.json exceeds size limit; failing closed"
    );
    return SettingsReadStatus::UnreadableOrInvalid;
  }

  let mut buf = Vec::new();
  if let Err(e) = file.take(MAX_SETTINGS_JSON_BYTES + 1).read_to_end(&mut buf) {
    warn!(path = %path.display(), error = %e, "failed reading settings.json; failing closed");
    return SettingsReadStatus::UnreadableOrInvalid;
  }
  if buf.len() as u64 > MAX_SETTINGS_JSON_BYTES {
    warn!(
      path = %path.display(),
      limit = MAX_SETTINGS_JSON_BYTES,
      "settings.json grew past size limit while reading; failing closed"
    );
    return SettingsReadStatus::UnreadableOrInvalid;
  }
  match String::from_utf8(buf) {
    Ok(s) => SettingsReadStatus::Loaded(s),
    Err(e) => {
      warn!(path = %path.display(), error = %e, "settings.json is not valid UTF-8; failing closed");
      SettingsReadStatus::UnreadableOrInvalid
    }
  }
}

/// Read a local settings JSON file safely without following symlinks and
/// bounded to [`MAX_SETTINGS_JSON_BYTES`].
///
/// Returns `None` if the file is missing, a symlink/reparse point, non-regular,
/// oversized, or invalid UTF-8.
pub fn read_settings_bounded_no_follow(path: &Path) -> Option<String> {
  match read_settings_bounded_no_follow_status(path) {
    SettingsReadStatus::Loaded(s) => Some(s),
    SettingsReadStatus::Missing | SettingsReadStatus::UnreadableOrInvalid => None,
  }
}

/// Deterministic core of [`is_local_only_active`].
///
/// Returns `true` when `local_only_env` is truthy (`1`, `true`, `yes`, `on`),
/// when `settings_path` contains `"local_only": true`, OR fail-closed when an
/// existing `settings_path` is unreadable, a symlink/reparse point, oversized,
/// non-UTF-8, or malformed JSON. Missing `settings.json` returns `false`.
pub fn is_local_only_active_with(
  local_only_env: Option<&str>,
  settings_path: Option<&Path>,
) -> bool {
  if is_local_only_flag_truthy(local_only_env) {
    return true;
  }
  let Some(path) = settings_path else {
    return false;
  };
  match read_settings_bounded_no_follow_status(path) {
    SettingsReadStatus::Missing => false,
    SettingsReadStatus::UnreadableOrInvalid => true,
    SettingsReadStatus::Loaded(raw) => {
      let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        warn!(path = %path.display(), "malformed settings.json; failing closed to local_only");
        return true;
      };
      match val.get("local_only") {
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        None => false,
        Some(_) => {
          warn!(path = %path.display(), "non-boolean local_only in settings.json; failing closed");
          true
        }
      }
    }
  }
}

/// Unified runtime zero-egress `local_only` check.
///
/// Returns `true` when `JUSTFIXIT_LOCAL_ONLY` is truthy, when
/// `~/.justfixit/settings.json` contains `"local_only": true`, OR fail-closed
/// when an existing `settings.json` cannot be safely read and parsed.
pub fn is_local_only_active() -> bool {
  let local_only_env = std::env::var("JUSTFIXIT_LOCAL_ONLY").ok();
  let settings_path = dirs::home_dir().map(|h| h.join(".justfixit").join("settings.json"));
  is_local_only_active_with(local_only_env.as_deref(), settings_path.as_deref())
}

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  #[test]
  fn local_only_active_with_env_and_settings() {
    let dir = TempDir::new().unwrap();
    let settings = dir.path().join("settings.json");

    // Missing file and unset env -> false (fresh install defaults to hosted flow)
    assert!(!is_local_only_active_with(None, Some(&settings)));
    assert!(!is_local_only_active_with(Some("0"), Some(&settings)));

    // Truthy env activates local_only even with missing settings
    for val in ["1", "true", "TRUE", " yes ", "on"] {
      assert!(
        is_local_only_active_with(Some(val), Some(&settings)),
        "expected {val:?} to activate local_only"
      );
    }

    // Persisted local_only: true activates without env var
    std::fs::write(&settings, r#"{"local_only": true, "telemetry": true}"#).unwrap();
    assert!(is_local_only_active_with(None, Some(&settings)));
    assert!(is_local_only_active_with(Some("0"), Some(&settings)));

    // Persisted local_only: false or valid JSON without local_only -> false
    std::fs::write(&settings, r#"{"local_only": false}"#).unwrap();
    assert!(!is_local_only_active_with(None, Some(&settings)));
    std::fs::write(&settings, r#"{"telemetry": true}"#).unwrap();
    assert!(!is_local_only_active_with(None, Some(&settings)));

    // Existing malformed JSON or non-bool local_only -> fails CLOSED (true)
    std::fs::write(&settings, "not-json").unwrap();
    assert!(is_local_only_active_with(None, Some(&settings)));
    std::fs::write(&settings, r#"{"local_only": "invalid"}"#).unwrap();
    assert!(is_local_only_active_with(None, Some(&settings)));
  }

  #[test]
  fn read_settings_bounded_rejects_oversized_file_and_fails_closed() {
    let dir = TempDir::new().unwrap();
    let settings = dir.path().join("settings.json");
    let big = vec![b' '; (MAX_SETTINGS_JSON_BYTES as usize) + 16];
    std::fs::write(&settings, big).unwrap();
    assert!(read_settings_bounded_no_follow(&settings).is_none());
    assert!(is_local_only_active_with(None, Some(&settings)));
  }

  #[cfg(unix)]
  #[test]
  fn read_settings_bounded_rejects_symlink_and_fails_closed() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real.json");
    let link = dir.path().join("settings.json");
    std::fs::write(&target, r#"{"local_only": false}"#).unwrap();
    symlink(&target, &link).unwrap();

    assert!(read_settings_bounded_no_follow(&link).is_none());
    assert!(is_local_only_active_with(None, Some(&link)));
  }
}
