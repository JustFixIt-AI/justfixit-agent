//! VSS (Volume Shadow Copy Service) snapshot management.
//!
//! Provides create, rollback, delete, and list operations for VSS shadow copies.
//! Uses `vssadmin` CLI under the hood. Rollback mounts the shadow copy device path
//! and copies files back to their original locations.

use super::PlatformError;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct VssSnapshot {
  pub shadow_copy_id: String,
  pub shadow_copy_volume: String,
  pub originating_volume: String,
  pub creation_time: Option<String>,
  pub device_object: String,
}

/// Create a VSS shadow copy for the given volume (e.g., "C:").
///
/// Runs `vssadmin create shadow /for=<volume>` and parses the output to
/// extract the shadow copy ID and device object path.
pub async fn create_vss_snapshot(volume: &str) -> Result<VssSnapshot, PlatformError> {
  info!(volume = %volume, "creating VSS shadow copy");

  let output = tokio::process::Command::new("vssadmin")
    .args(["create", "shadow", &format!("/for={volume}")])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(format!("vssadmin create failed: {e}")))?;

  if !output.status.success() {
    return Err(PlatformError::SnapshotFailed(format!(
      "vssadmin create shadow failed: {}",
      crate::platform::command_failure_detail(output.status.code(), &output.stdout, &output.stderr)
    )));
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  parse_vss_create_output(&stdout, volume)
}

/// Roll back files from a VSS shadow copy to their original locations.
///
/// Mounts the shadow copy via its device object path
/// (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{N}\`) and copies
/// each file in `target_paths` back from the shadow copy to its original path.
///
/// If `target_paths` is empty, this is a no-op with a warning (full-volume
/// restore is not supported via this method -- use Windows Recovery for that).
pub async fn rollback_vss_snapshot(
  shadow_id: &str,
  device_object: &str,
  target_paths: &[String],
) -> Result<(), PlatformError> {
  info!(shadow_id = %shadow_id, paths = target_paths.len(), "rolling back from VSS snapshot");

  if target_paths.is_empty() {
    warn!("rollback called with empty target_paths -- nothing to restore");
    return Ok(());
  }

  // The device_object looks like: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\
  // We append the relative path (minus drive letter) to access files in the shadow copy.
  for path in target_paths {
    let relative = strip_drive_letter(path);
    let shadow_path = format!("{device_object}{relative}");

    info!(
      source = %shadow_path,
      dest = %path,
      "restoring file from VSS shadow copy"
    );

    let result = tokio::process::Command::new("cmd")
      .args(["/C", "copy", "/Y", &shadow_path, path])
      .output()
      .await
      .map_err(|e| {
        PlatformError::SnapshotFailed(format!("failed to copy {shadow_path} -> {path}: {e}"))
      })?;

    if !result.status.success() {
      let stderr = String::from_utf8_lossy(&result.stderr);
      warn!(
        path = %path,
        stderr = %stderr,
        "failed to restore file from shadow copy -- continuing with remaining files"
      );
    }
  }

  Ok(())
}

/// Delete a VSS shadow copy by its ID.
pub async fn delete_vss_snapshot(shadow_id: &str) -> Result<(), PlatformError> {
  info!(shadow_id = %shadow_id, "deleting VSS shadow copy");

  let output = tokio::process::Command::new("vssadmin")
    .args([
      "delete",
      "shadows",
      &format!("/shadow={shadow_id}"),
      "/quiet",
    ])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(format!("vssadmin delete failed: {e}")))?;

  if !output.status.success() {
    return Err(PlatformError::SnapshotFailed(format!(
      "vssadmin delete shadows failed: {}",
      crate::platform::command_failure_detail(output.status.code(), &output.stdout, &output.stderr)
    )));
  }

  Ok(())
}

/// List all VSS shadow copies on the system.
pub async fn list_vss_snapshots() -> Result<Vec<VssSnapshot>, PlatformError> {
  let output = tokio::process::Command::new("vssadmin")
    .args(["list", "shadows"])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(format!("vssadmin list failed: {e}")))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    // "No items found that satisfy the query." is printed to STDOUT (not stderr)
    // with a NON-ZERO exit when no shadows exist — that is an empty list, not an
    // error. Check both streams (the banner keeps stdout non-empty, so the prior
    // `stdout.is_empty()` guard alone missed this and surfaced an empty-stderr error).
    if stderr.contains("No items found")
      || stdout.contains("No items found")
      || output.stdout.is_empty()
    {
      return Ok(vec![]);
    }
    return Err(PlatformError::SnapshotFailed(format!(
      "vssadmin list shadows failed: {}",
      crate::platform::command_failure_detail(output.status.code(), &output.stdout, &output.stderr)
    )));
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  Ok(parse_vss_list_output(&stdout))
}

// ---------------------------------------------------------------------------
// Parsing helpers (pub for testing)
// ---------------------------------------------------------------------------

/// Parse `vssadmin create shadow` output to extract the snapshot details.
///
/// Example output:
/// ```text
/// vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
/// (C) Copyright 2001-2013 Microsoft Corp.
///
/// Successfully created shadow copy for 'C:\'
///    Shadow Copy ID: {b1234567-89ab-cdef-0123-456789abcdef}
///    Shadow Copy Volume Name: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3
/// ```
pub fn parse_vss_create_output(output: &str, volume: &str) -> Result<VssSnapshot, PlatformError> {
  let shadow_copy_id = extract_field(output, "Shadow Copy ID:")
    .ok_or_else(|| PlatformError::SnapshotFailed("could not parse Shadow Copy ID".into()))?;

  let device_object = extract_field(output, "Shadow Copy Volume Name:").ok_or_else(|| {
    PlatformError::SnapshotFailed("could not parse Shadow Copy Volume Name".into())
  })?;

  Ok(VssSnapshot {
    shadow_copy_id,
    shadow_copy_volume: device_object.clone(),
    originating_volume: volume.to_string(),
    creation_time: None,
    device_object: format!("{device_object}\\"),
  })
}

/// Parse `vssadmin list shadows` output into a list of snapshots.
///
/// Example output:
/// ```text
/// Contents of shadow copy set ID: {abc-123}
///    Contained 1 shadow copies at creation time: 3/19/2026 2:15:30 PM
///       Shadow Copy ID: {def-456}
///          Shadow copy creation time: 3/19/2026 2:15:30 PM
///          Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1
///          Originating Machine: DESKTOP-ABC123
///          Service Machine: DESKTOP-ABC123
///          Provider: 'Microsoft Software Shadow Copy provider 1.0'
///          Type: ClientAccessible
///          Attributes: Persistent, Client-accessible, No auto release, No writers, Differential
/// ```
pub fn parse_vss_list_output(output: &str) -> Vec<VssSnapshot> {
  let mut snapshots = Vec::new();
  let mut current_id: Option<String> = None;
  let mut current_volume: Option<String> = None;
  let mut current_time: Option<String> = None;

  for line in output.lines() {
    let trimmed = line.trim();

    if let Some(id) = extract_inline_field(trimmed, "Shadow Copy ID:") {
      // Emit previous snapshot if we had one
      if let Some(prev_id) = current_id.take() {
        let vol = current_volume.take().unwrap_or_default();
        snapshots.push(VssSnapshot {
          shadow_copy_id: prev_id,
          shadow_copy_volume: vol.clone(),
          originating_volume: String::new(),
          creation_time: current_time.take(),
          device_object: format!("{vol}\\"),
        });
      }
      current_id = Some(id);
    } else if let Some(time) = extract_inline_field_ci(trimmed, "shadow copy creation time:") {
      current_time = Some(time);
    } else if let Some(vol) = extract_inline_field_ci(trimmed, "shadow copy volume:") {
      current_volume = Some(vol);
    }
  }

  // Emit last snapshot
  if let Some(id) = current_id {
    let vol = current_volume.unwrap_or_default();
    snapshots.push(VssSnapshot {
      shadow_copy_id: id,
      shadow_copy_volume: vol.clone(),
      originating_volume: String::new(),
      creation_time: current_time,
      device_object: format!("{vol}\\"),
    });
  }

  snapshots
}

/// Extract a field value from output given a prefix label.
fn extract_field(output: &str, label: &str) -> Option<String> {
  for line in output.lines() {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix(label) {
      let value = rest.trim();
      if !value.is_empty() {
        return Some(value.to_string());
      }
    }
  }
  None
}

/// Extract a field value from a single line given a prefix (case-sensitive).
fn extract_inline_field(line: &str, label: &str) -> Option<String> {
  line.strip_prefix(label).map(|rest| rest.trim().to_string())
}

/// Extract a field value from a single line given a prefix (case-insensitive).
fn extract_inline_field_ci(line: &str, label: &str) -> Option<String> {
  let lower = line.to_lowercase();
  if lower.starts_with(label) {
    Some(line[label.len()..].trim().to_string())
  } else {
    None
  }
}

/// Strip the drive letter prefix from a Windows path.
/// "C:\Windows\System32\file.txt" -> "\Windows\System32\file.txt"
fn strip_drive_letter(path: &str) -> &str {
  if path.len() >= 2 && path.as_bytes()[1] == b':' {
    &path[2..]
  } else {
    path
  }
}

// ---------------------------------------------------------------------------
// Elevated integration tests
//
// These tests exercise the REAL VSS round trip against the Windows volume and
// require:
//   1. Administrator elevation (vssadmin needs it).
//   2. The `JUSTFIXIT_VSS_ELEVATED_TEST=1` environment variable set.
//
// They are annotated `#[ignore]` so they are SKIPPED in a normal `cargo test`
// run.  The Windows CI lane (`build-windows.yml`) opts in explicitly:
//   cargo test -p justfixit-agent --lib vss -- --ignored
// with the env var set.  Developer boxes are safe unless they deliberately pass
// both `--ignored` AND the env var.
//
// Design choice (T-32-17): the CI path proves create + list + delete on the
// Microsoft-hosted `windows-latest` runner (elevated by default).  A full
// destructive volume rollback (`rollback_vss_snapshot` with real file paths)
// is validated on a dedicated Windows test host under the human checkpoint (Task 3)
// — running it on a shared hosted runner risks data loss on the CI volume.
// ---------------------------------------------------------------------------

#[cfg(all(windows, test))]
mod elevated_tests {
  use super::*;
  use std::env;

  /// Guard: bail early if the operator opt-in env var is not set.
  /// This prevents accidental elevated runs (e.g. `--ignored` on a dev box).
  fn require_elevated_opt_in() {
    assert!(
      env::var("JUSTFIXIT_VSS_ELEVATED_TEST").as_deref() == Ok("1"),
      "JUSTFIXIT_VSS_ELEVATED_TEST=1 must be set to run elevated VSS tests. \
       This test requires Administrator elevation and should only run in CI \
       (build-windows.yml) or on a dedicated Windows test session via WinRM."
    );
  }

  /// Full create → list → (rollback file-path exercise) → delete round trip.
  ///
  /// Proves:
  ///   - `create_vss_snapshot("C:")` succeeds and returns a non-empty shadow
  ///     copy ID.
  ///   - `list_vss_snapshots()` returns a snapshot whose `shadow_copy_id`
  ///     matches the one just created.
  ///   - `rollback_vss_snapshot` is reachable and handles an empty `target_paths`
  ///     (no-op with warning) without error — the destructive file-level restore
  ///     against real paths is performed on a Windows test host under the human checkpoint.
  ///   - `delete_vss_snapshot` removes the snapshot successfully (cleanup).
  ///
  /// To run this test in CI, see the "Verify Windows VSS create/rollback
  /// (elevated)" step in `.github/workflows/build-windows.yml`.
  /// To run on a Windows test host (WinRM, as a service account):
  ///   set JUSTFIXIT_VSS_ELEVATED_TEST=1
  ///   cargo test -p justfixit-agent --lib vss -- --ignored
  #[tokio::test]
  #[ignore = "requires Administrator elevation + JUSTFIXIT_VSS_ELEVATED_TEST=1; \
              run via build-windows.yml CI step or on a Windows test host via WinRM"]
  async fn elevated_create_list_rollback_roundtrip() {
    require_elevated_opt_in();

    // 1. Create a shadow copy of C:.
    let snap = create_vss_snapshot("C:")
      .await
      .expect("create_vss_snapshot should succeed with elevation");

    assert!(
      !snap.shadow_copy_id.is_empty(),
      "shadow_copy_id must be non-empty after create"
    );
    assert!(
      !snap.device_object.is_empty(),
      "device_object must be non-empty after create"
    );
    assert_eq!(snap.originating_volume, "C:");

    let created_id = snap.shadow_copy_id.clone();
    let device_object = snap.device_object.clone();

    // 2. List all snapshots and confirm the new one appears.
    let snapshots = list_vss_snapshots()
      .await
      .expect("list_vss_snapshots should succeed");

    let found = snapshots.iter().any(|s| s.shadow_copy_id == created_id);
    assert!(
      found,
      "newly created snapshot {created_id} must appear in list_vss_snapshots"
    );

    // 3. Exercise the rollback code path with an empty target_paths list.
    //    With no paths this is a deliberate no-op (warns but returns Ok(())).
    //    Full destructive file-level restore is validated on a Windows test host (Task 3
    //    checkpoint) — not on the shared hosted runner (T-32-17 mitigation).
    rollback_vss_snapshot(&created_id, &device_object, &[])
      .await
      .expect("rollback_vss_snapshot with empty paths must not error");

    // 4. Clean up — delete the shadow copy so the CI runner is not polluted.
    delete_vss_snapshot(&created_id)
      .await
      .expect("delete_vss_snapshot should succeed");

    // 5. Confirm it's gone from the list.
    let after = list_vss_snapshots()
      .await
      .expect("list_vss_snapshots after delete should succeed");
    let still_present = after.iter().any(|s| s.shadow_copy_id == created_id);
    assert!(
      !still_present,
      "deleted snapshot {created_id} must no longer appear in list_vss_snapshots"
    );
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_vss_create_output_extracts_fields() {
    let output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Successfully created shadow copy for 'C:\\'
   Shadow Copy ID: {b1234567-89ab-cdef-0123-456789abcdef}
   Shadow Copy Volume Name: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3
";
    let snap = parse_vss_create_output(output, "C:").unwrap();
    assert_eq!(
      snap.shadow_copy_id,
      "{b1234567-89ab-cdef-0123-456789abcdef}"
    );
    assert!(snap.device_object.contains("HarddiskVolumeShadowCopy3"));
    assert_eq!(snap.originating_volume, "C:");
  }

  #[test]
  fn parse_vss_create_output_missing_id() {
    let output = "vssadmin 1.1\nSome garbage output\n";
    let result = parse_vss_create_output(output, "C:");
    assert!(result.is_err());
  }

  #[test]
  fn parse_vss_list_output_multiple_snapshots() {
    let output = "\
Shadow Copy ID: {aaa-111}
   Shadow copy creation time: 3/18/2026 10:00:00 AM
   Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1

Shadow Copy ID: {bbb-222}
   Shadow copy creation time: 3/19/2026 2:15:30 PM
   Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy2
";
    let snapshots = parse_vss_list_output(output);
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0].shadow_copy_id, "{aaa-111}");
    assert_eq!(snapshots[1].shadow_copy_id, "{bbb-222}");
    assert!(
      snapshots[1]
        .creation_time
        .as_ref()
        .unwrap()
        .contains("2:15:30")
    );
  }

  #[test]
  fn parse_vss_list_output_empty() {
    assert!(parse_vss_list_output("").is_empty());
    assert!(parse_vss_list_output("No items found.").is_empty());
  }

  #[test]
  fn strip_drive_letter_works() {
    assert_eq!(
      strip_drive_letter("C:\\Windows\\System32"),
      "\\Windows\\System32"
    );
    assert_eq!(strip_drive_letter("D:\\data\\file.txt"), "\\data\\file.txt");
    assert_eq!(strip_drive_letter("\\no-drive"), "\\no-drive");
    assert_eq!(strip_drive_letter("relative"), "relative");
  }

  #[test]
  fn extract_field_finds_value() {
    let output = "   Shadow Copy ID: {test-id}\n   Other: value\n";
    assert_eq!(
      extract_field(output, "Shadow Copy ID:"),
      Some("{test-id}".into())
    );
  }

  #[test]
  fn extract_field_returns_none_when_missing() {
    let output = "No matching field here\n";
    assert_eq!(extract_field(output, "Shadow Copy ID:"), None);
  }
}
