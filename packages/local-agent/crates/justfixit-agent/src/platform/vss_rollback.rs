//! Platform-neutral orchestration for VSS (Windows Volume Shadow Copy)
//! file-level rollback.
//!
//! FIX-G (`docs/audits/2026-06-06-W1-verification/05-local-agent-runtime-safety.md`,
//! defect #1): the Windows rollback dispatcher previously located the shadow
//! copy, logged a warning, and returned `Ok(())` **without** invoking
//! `vss::rollback_vss_snapshot` — and the cross-platform layer DROPPED
//! `changed_paths` (`platform/mod.rs:145` `let _ = changed_paths`). A Windows
//! user clicking "Undo" was told the system was restored while nothing was
//! reverted.
//!
//! The restore orchestration is extracted here as a generic function so it can
//! be unit-tested on a non-Windows host (the real `vss`/`vssadmin` code is
//! Windows-gated). The Windows dispatcher passes real resolver/restore
//! closures; tests pass mocks and assert the restore actually fires with the
//! resolved device object and the propagated `changed_paths`.

use super::PlatformError;

/// Minimal shadow-copy descriptor used by the resolver. Mirrors the fields of
/// `windows::vss::VssSnapshot` that rollback needs, but is platform-neutral so
/// this module (and its tests) compile everywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowCopyRef {
  pub shadow_copy_id: String,
  pub device_object: String,
  /// Drive letter volume the shadow copy originated from (e.g., `"C:"`), when known.
  pub originating_volume: Option<String>,
}

/// Validate a VSS shadow-copy ID: `{<alnum-or-hyphen>}` with no whitespace,
/// path separators, or shell metacharacters.
pub fn is_valid_shadow_id(platform_id: &str) -> bool {
  let Some(inner) = platform_id
    .strip_prefix('{')
    .and_then(|s| s.strip_suffix('}'))
  else {
    return false;
  };
  !inner.is_empty()
    && inner.len() <= 64
    && inner
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validate a Windows volume identifier for `vssadmin create shadow /for=<vol>`
/// (strictly `<ASCII letter>:` such as `C:`).
pub fn is_valid_vss_volume(volume: &str) -> bool {
  let b = volume.as_bytes();
  b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Validate a VSS shadow copy device object path:
/// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<digits>` (with optional trailing `\`).
pub fn is_valid_vss_device_object(device_object: &str) -> bool {
  const PREFIX: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy";
  let trimmed = device_object.strip_suffix('\\').unwrap_or(device_object);
  let Some(num) = trimmed.strip_prefix(PREFIX) else {
    return false;
  };
  !num.is_empty() && num.len() <= 10 && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_reserved_windows_device_name(seg: &str) -> bool {
  let stem = seg.split('.').next().unwrap_or(seg);
  let upper = stem.to_ascii_uppercase();
  matches!(
    upper.as_str(),
    "CON"
      | "PRN"
      | "AUX"
      | "NUL"
      | "COM1"
      | "COM2"
      | "COM3"
      | "COM4"
      | "COM5"
      | "COM6"
      | "COM7"
      | "COM8"
      | "COM9"
      | "LPT1"
      | "LPT2"
      | "LPT3"
      | "LPT4"
      | "LPT5"
      | "LPT6"
      | "LPT7"
      | "LPT8"
      | "LPT9"
  )
}

/// Validate a Windows target path to restore from a VSS shadow copy.
/// Must be a drive-rooted path (`<letter>:\...`) with no `..`, NUL/control
/// characters, UNC/device prefixes, ADS `:`, trailing dots/spaces, or Windows
/// reserved device names. When `expected_volume` is provided (e.g. `"C:"`),
/// requires the drive letter to match case-insensitively (#192).
pub fn validate_vss_restore_path_for_volume(
  path: &str,
  expected_volume: Option<&str>,
) -> Result<String, PlatformError> {
  if path.is_empty()
    || path.chars().any(|c| c.is_control())
    || path.starts_with(r"\\")
    || path.starts_with("//")
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "unsafe VSS restore path rejected: {path}"
    )));
  }
  let b = path.as_bytes();
  if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || (b[2] != b'\\' && b[2] != b'/') {
    return Err(PlatformError::SnapshotFailed(format!(
      "VSS restore path must be a drive-rooted absolute path: {path}"
    )));
  }
  if let Some(vol) = expected_volume
    && is_valid_vss_volume(vol)
  {
    let expected_drive = vol.as_bytes()[0].to_ascii_uppercase();
    let target_drive = b[0].to_ascii_uppercase();
    if target_drive != expected_drive {
      return Err(PlatformError::SnapshotFailed(format!(
        "VSS restore path volume mismatch (target {}: vs snapshot {}): {path}",
        target_drive as char, vol
      )));
    }
  }
  let rest = &path[3..];
  if rest.is_empty()
    || rest.split(['\\', '/']).any(|seg| {
      seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains(':')
        || seg.ends_with('.')
        || seg.ends_with(' ')
        || is_reserved_windows_device_name(seg)
    })
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "VSS restore path contains unsafe segments: {path}"
    )));
  }
  Ok(rest.replace('/', "\\"))
}

/// Validate a Windows target path to restore from a VSS shadow copy (volume-agnostic).
pub fn validate_vss_restore_path(path: &str) -> Result<String, PlatformError> {
  validate_vss_restore_path_for_volume(path, None)
}

/// Resolve a shadow copy by ID and perform a file-level restore of
/// `changed_paths`.
///
/// * `list_fn` lists the available shadow copies (real impl: `vssadmin list`).
/// * `restore_fn` copies the given paths back from the shadow copy (real impl:
///   `vss::rollback_vss_snapshot`). It MUST actually be invoked when a matching
///   shadow copy is found — that is the bug FIX-G closes.
///
/// Returns `Err` if the ID is malformed or the shadow copy isn't found, so the
/// caller can NOT report a false "restored" success.
pub async fn resolve_and_restore<L, LFut, R, RFut>(
  platform_id: &str,
  changed_paths: &[String],
  list_fn: L,
  restore_fn: R,
) -> Result<(), PlatformError>
where
  L: FnOnce() -> LFut,
  LFut: std::future::Future<Output = Result<Vec<ShadowCopyRef>, PlatformError>>,
  R: FnOnce(String, String, Vec<String>) -> RFut,
  RFut: std::future::Future<Output = Result<(), PlatformError>>,
{
  if !is_valid_shadow_id(platform_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid VSS shadow copy ID format: {platform_id}"
    )));
  }

  let snapshots = list_fn().await?;
  let snapshot = snapshots
    .into_iter()
    .find(|s| s.shadow_copy_id.eq_ignore_ascii_case(platform_id))
    .ok_or_else(|| {
      PlatformError::SnapshotFailed(format!(
        "shadow copy {platform_id} not found in vssadmin list"
      ))
    })?;

  let expected_vol = snapshot.originating_volume.as_deref();
  for path in changed_paths {
    validate_vss_restore_path_for_volume(path, expected_vol)?;
  }

  // FIX-G: actually invoke the restore (was previously skipped). The
  // changed_paths are propagated through — no longer dropped.
  restore_fn(
    snapshot.shadow_copy_id,
    snapshot.device_object,
    changed_paths.to_vec(),
  )
  .await
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::{Arc, Mutex};

  fn snaps() -> Vec<ShadowCopyRef> {
    vec![
      ShadowCopyRef {
        shadow_copy_id: "{aaaaaaaa-0000-0000-0000-000000000000}".into(),
        device_object: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1".into(),
        originating_volume: Some("C:".into()),
      },
      ShadowCopyRef {
        shadow_copy_id: "{bbbbbbbb-0000-0000-0000-000000000000}".into(),
        device_object: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2".into(),
        originating_volume: Some("C:".into()),
      },
    ]
  }

  #[tokio::test]
  async fn invokes_restore_with_resolved_device_and_paths() {
    // Records (shadow_id, device_object, paths) the restore closure received.
    #[allow(clippy::type_complexity)] // test helper: tuple is self-documenting in context
    let captured: Arc<Mutex<Option<(String, String, Vec<String>)>>> = Arc::new(Mutex::new(None));
    let cap = Arc::clone(&captured);

    let changed = vec![
      r"C:\Users\me\Documents\report.docx".to_string(),
      r"C:\app\config.ini".to_string(),
    ];

    let result = resolve_and_restore(
      "{bbbbbbbb-0000-0000-0000-000000000000}",
      &changed,
      || async { Ok(snaps()) },
      move |sid, dev, paths| {
        let cap = Arc::clone(&cap);
        async move {
          *cap.lock().unwrap() = Some((sid, dev, paths));
          Ok(())
        }
      },
    )
    .await;

    assert!(result.is_ok(), "rollback should succeed: {result:?}");
    let got = captured
      .lock()
      .unwrap()
      .clone()
      .expect("restore must be invoked");
    // FIX-G: restore actually fired with the resolved device object...
    assert_eq!(got.0, "{bbbbbbbb-0000-0000-0000-000000000000}");
    assert_eq!(got.1, r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2");
    // ...and the changed_paths were propagated (not dropped).
    assert_eq!(got.2, changed);
  }

  #[tokio::test]
  async fn missing_shadow_copy_errors_and_does_not_restore() {
    let invoked = Arc::new(Mutex::new(false));
    let inv = Arc::clone(&invoked);
    let result = resolve_and_restore(
      "{cccccccc-0000-0000-0000-000000000000}", // not in list
      &[r"C:\x".to_string()],
      || async { Ok(snaps()) },
      move |_s, _d, _p| {
        let inv = Arc::clone(&inv);
        async move {
          *inv.lock().unwrap() = true;
          Ok(())
        }
      },
    )
    .await;
    assert!(result.is_err(), "missing shadow copy must error");
    assert!(
      !*invoked.lock().unwrap(),
      "restore must NOT be invoked when shadow copy not found (no false success)"
    );
  }

  #[tokio::test]
  async fn invalid_id_format_errors() {
    let result = resolve_and_restore(
      "not-a-guid",
      &[],
      || async { Ok(snaps()) },
      |_s, _d, _p| async { Ok(()) },
    )
    .await;
    assert!(result.is_err());
  }

  #[test]
  fn id_validation() {
    assert!(is_valid_shadow_id("{abc}"));
    assert!(is_valid_shadow_id("{b1234567-89ab-cdef-0123-456789abcdef}"));
    assert!(!is_valid_shadow_id("abc"));
    assert!(!is_valid_shadow_id("{}"));
    assert!(!is_valid_shadow_id(""));
    assert!(!is_valid_shadow_id("{abc} & calc.exe"));
    assert!(!is_valid_shadow_id("{abc/../def}"));
  }

  #[test]
  fn vss_volume_device_and_path_validation() {
    assert!(is_valid_vss_volume("C:"));
    assert!(is_valid_vss_volume("d:"));
    assert!(!is_valid_vss_volume("C:\\"));
    assert!(!is_valid_vss_volume("C: & whoami"));
    assert!(!is_valid_vss_volume(""));

    assert!(is_valid_vss_device_object(
      r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1"
    ));
    assert!(is_valid_vss_device_object(
      r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy42\"
    ));
    assert!(!is_valid_vss_device_object(
      r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\..\evil"
    ));
    assert!(!is_valid_vss_device_object(r"\\attacker\share\"));

    assert_eq!(
      validate_vss_restore_path(r"C:\Users\me\Documents\report.docx").unwrap(),
      r"Users\me\Documents\report.docx"
    );
    assert!(validate_vss_restore_path_for_volume(r"C:\Users\me\a.txt", Some("C:")).is_ok());
    assert!(validate_vss_restore_path_for_volume(r"D:\Users\me\a.txt", Some("C:")).is_err());
    assert!(validate_vss_restore_path(r"C:\Users\..\Windows\System32\cmd.exe").is_err());
    assert!(validate_vss_restore_path(r"\\attacker\share\evil.dll").is_err());
    assert!(validate_vss_restore_path(r"C:\file.txt:ads").is_err());
    assert!(validate_vss_restore_path(r"C:\Users\me\foo.").is_err());
    assert!(validate_vss_restore_path(r"C:\Users\me\foo ").is_err());
    assert!(validate_vss_restore_path(r"C:\Users\me\CON").is_err());
    assert!(validate_vss_restore_path(r"C:\Users\me\nul.txt").is_err());
    assert!(validate_vss_restore_path("relative\\path.txt").is_err());
  }
}
