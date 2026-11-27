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
}

/// Validate a VSS shadow-copy ID: a GUID wrapped in braces, e.g. `{...}`.
pub fn is_valid_shadow_id(platform_id: &str) -> bool {
  platform_id.starts_with('{') && platform_id.ends_with('}') && platform_id.len() > 2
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
    .find(|s| s.shadow_copy_id == platform_id)
    .ok_or_else(|| {
      PlatformError::SnapshotFailed(format!(
        "shadow copy {platform_id} not found in vssadmin list"
      ))
    })?;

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
      },
      ShadowCopyRef {
        shadow_copy_id: "{bbbbbbbb-0000-0000-0000-000000000000}".into(),
        device_object: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2".into(),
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
    assert!(!is_valid_shadow_id("abc"));
    assert!(!is_valid_shadow_id("{}"));
    assert!(!is_valid_shadow_id(""));
  }
}
