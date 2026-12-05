//! VSS (Volume Shadow Copy Service) snapshot management.
//!
//! Provides create, rollback, delete, and list operations for VSS shadow copies.
//! Uses `vssadmin` CLI under the hood. Rollback mounts the shadow copy device path
//! and copies files back to their original locations.

use super::PlatformError;
use crate::platform::vss_rollback;
use std::path::Path;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct VssSnapshot {
  pub shadow_copy_id: String,
  pub shadow_copy_volume: String,
  pub originating_volume: String,
  pub creation_time: Option<String>,
  pub device_object: String,
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return true;
    }
  }
  false
}

/// Win32 `CREATE_NO_WINDOW` flag to avoid flashing console windows on VSS CLI probes.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Resolve `%SystemRoot%\System32\vssadmin.exe` instead of relying on `PATH` (#192).
pub(super) fn vssadmin_path() -> std::path::PathBuf {
  let root =
    std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
  std::path::PathBuf::from(root)
    .join("System32")
    .join("vssadmin.exe")
}

/// Create a Volume Shadow Copy via native COM WMI `Win32_ShadowCopy::Create`.
///
/// Required on Windows 10/11 client SKUs (Home/Pro/Enterprise client), where
/// `vssadmin.exe create shadow` is unsupported (`Invalid command`, exit code 2).
/// Works identically on Windows Server and returns `(shadow_id, device_object)`
/// directly from WMI (locale-independent, no extra subprocess).
#[allow(unsafe_code)]
fn create_vss_snapshot_wmi_blocking(volume: &str) -> Result<(String, String), PlatformError> {
  use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
  use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE,
  };
  use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
  use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
    WBEM_GENERIC_FLAG_TYPE, WbemLocator,
  };
  use windows::core::{BSTR, PCWSTR, VARIANT, w};

  struct ComGuard(bool);
  impl Drop for ComGuard {
    fn drop(&mut self) {
      if self.0 {
        // SAFETY: paired with a successful `CoInitializeEx` on this same thread.
        unsafe { CoUninitialize() };
      }
    }
  }

  let volume_root = format!("{volume}\\");

  // SAFETY: COM apartment initialization for this blocking worker thread.
  let init_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
  let should_uninit = if init_hr.is_ok() {
    true
  } else if init_hr == RPC_E_CHANGED_MODE {
    false
  } else {
    return Err(PlatformError::SnapshotFailed(format!(
      "COM initialization for WMI VSS failed: {init_hr}"
    )));
  };
  let _com_guard = ComGuard(should_uninit);

  // SAFETY: COM is initialized on this thread; `WbemLocator` is a standard in-proc server.
  let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
    .map_err(|e| {
      PlatformError::SnapshotFailed(format!("CoCreateInstance(WbemLocator) failed: {e}"))
    })?;

  let namespace = BSTR::from(r"ROOT\CIMV2");
  let empty = BSTR::new();
  // SAFETY: valid `IWbemLocator` and BSTR arguments; `WBEM_FLAG_CONNECT_USE_MAX_WAIT`
  // bounds connection wait if `Winmgmt` is wedged.
  let services: IWbemServices = unsafe {
    locator.ConnectServer(
      &namespace,
      &empty,
      &empty,
      &empty,
      WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
      &empty,
      None,
    )
  }
  .map_err(|e| PlatformError::SnapshotFailed(format!("WMI ConnectServer failed: {e}")))?;

  // SAFETY: sets impersonation level on the WMI proxy so VSS calls carry the elevated token.
  unsafe {
    CoSetProxyBlanket(
      &services,
      RPC_C_AUTHN_WINNT,
      RPC_C_AUTHZ_NONE,
      PCWSTR::null(),
      RPC_C_AUTHN_LEVEL_CALL,
      RPC_C_IMP_LEVEL_IMPERSONATE,
      None,
      EOAC_NONE,
    )
  }
  .map_err(|e| PlatformError::SnapshotFailed(format!("WMI CoSetProxyBlanket failed: {e}")))?;

  let class_name = BSTR::from("Win32_ShadowCopy");
  let mut class_obj: Option<IWbemClassObject> = None;
  // SAFETY: valid `IWbemServices` proxy and output pointer.
  unsafe {
    services.GetObject(
      &class_name,
      WBEM_GENERIC_FLAG_TYPE(0),
      None,
      Some(&mut class_obj),
      None,
    )
  }
  .map_err(|e| {
    PlatformError::SnapshotFailed(format!("WMI GetObject(Win32_ShadowCopy) failed: {e}"))
  })?;
  let class_obj = class_obj.ok_or_else(|| {
    PlatformError::SnapshotFailed("WMI Win32_ShadowCopy class object unavailable".into())
  })?;

  let mut in_sig: Option<IWbemClassObject> = None;
  // SAFETY: `w!("Create")` is a NUL-terminated UTF-16 literal; `in_sig` is a valid out pointer.
  unsafe { class_obj.GetMethod(w!("Create"), 0, &mut in_sig, std::ptr::null_mut()) }
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI GetMethod(Create) failed: {e}")))?;
  let in_sig = in_sig.ok_or_else(|| {
    PlatformError::SnapshotFailed("WMI Win32_ShadowCopy::Create input signature missing".into())
  })?;

  // SAFETY: valid `IWbemClassObject` method signature.
  let in_params = unsafe { in_sig.SpawnInstance(0) }
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI SpawnInstance failed: {e}")))?;

  let vol_var = VARIANT::from(volume_root.as_str());
  let ctx_var = VARIANT::from("ClientAccessible");
  // SAFETY: valid `VARIANT` pointers for the duration of `Put`.
  unsafe { in_params.Put(w!("Volume"), 0, &vol_var, 0) }
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI Put(Volume) failed: {e}")))?;
  unsafe { in_params.Put(w!("Context"), 0, &ctx_var, 0) }
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI Put(Context) failed: {e}")))?;

  let method_name = BSTR::from("Create");
  let mut out_params: Option<IWbemClassObject> = None;
  // SAFETY: executes static `Win32_ShadowCopy::Create` with validated input parameters.
  unsafe {
    services.ExecMethod(
      &class_name,
      &method_name,
      WBEM_GENERIC_FLAG_TYPE(0),
      None,
      &in_params,
      Some(&mut out_params),
      None,
    )
  }
  .map_err(|e| {
    PlatformError::SnapshotFailed(format!(
      "WMI ExecMethod(Win32_ShadowCopy::Create) failed: {e}"
    ))
  })?;
  let out_params = out_params.ok_or_else(|| {
    PlatformError::SnapshotFailed("WMI Win32_ShadowCopy::Create returned no output object".into())
  })?;

  let mut ret_var = VARIANT::default();
  // SAFETY: valid out `VARIANT` pointer.
  unsafe { out_params.Get(w!("ReturnValue"), 0, &mut ret_var, None, None) }
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI Get(ReturnValue) failed: {e}")))?;
  if ret_var.is_empty() {
    return Err(PlatformError::SnapshotFailed(
      "WMI Win32_ShadowCopy::Create returned empty ReturnValue".into(),
    ));
  }
  let ret_code = u32::try_from(&ret_var)
    .or_else(|_| i32::try_from(&ret_var).map(i32::cast_unsigned))
    .unwrap_or(u32::MAX);
  if ret_code != 0 {
    return Err(PlatformError::SnapshotFailed(format!(
      "WMI Win32_ShadowCopy::Create failed with return code {ret_code}"
    )));
  }

  let mut id_var = VARIANT::default();
  // SAFETY: valid out `VARIANT` pointer.
  unsafe { out_params.Get(w!("ShadowID"), 0, &mut id_var, None, None) }
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI Get(ShadowID) failed: {e}")))?;
  let shadow_id = BSTR::try_from(&id_var)
    .map(|b| b.to_string())
    .map_err(|e| PlatformError::SnapshotFailed(format!("WMI ShadowID not a string: {e}")))?;
  if !vss_rollback::is_valid_shadow_id(&shadow_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "WMI returned malformed VSS shadow copy ID: {shadow_id}"
    )));
  }

  // Query `DeviceObject` directly from WMI using the validated `{GUID}` object
  // path (locale-independent, avoiding reliance on English `vssadmin` labels).
  let mut device_object = String::new();
  let instance_path = BSTR::from(format!(r#"Win32_ShadowCopy.ID="{shadow_id}""#));
  let mut shadow_obj: Option<IWbemClassObject> = None;
  // SAFETY: `shadow_id` was validated strictly by `is_valid_shadow_id` (`{hex-guid}`).
  if unsafe {
    services.GetObject(
      &instance_path,
      WBEM_GENERIC_FLAG_TYPE(0),
      None,
      Some(&mut shadow_obj),
      None,
    )
  }
  .is_ok()
    && let Some(obj) = shadow_obj
  {
    let mut dev_var = VARIANT::default();
    if unsafe { obj.Get(w!("DeviceObject"), 0, &mut dev_var, None, None) }.is_ok()
      && let Ok(dev_bstr) = BSTR::try_from(&dev_var)
    {
      let candidate = dev_bstr.to_string();
      if vss_rollback::is_valid_vss_device_object(&candidate) {
        device_object = candidate;
      }
    }
  }

  Ok((shadow_id, device_object))
}

/// Create a VSS shadow copy for the given volume (e.g., "C:").
///
/// Fails fast when not running elevated (standard desktop users fall back to
/// per-file backups without spawning failing VSS processes). When elevated,
/// creates the shadow copy natively via COM WMI `Win32_ShadowCopy::Create`
/// (works on both Windows 10/11 client SKUs and Windows Server) and resolves
/// its device object directly from WMI (falling back to `vssadmin list shadows`
/// if needed, and to `vssadmin create shadow` only if WMI is unavailable on
/// Server Core).
pub async fn create_vss_snapshot(volume: &str) -> Result<VssSnapshot, PlatformError> {
  if !vss_rollback::is_valid_vss_volume(volume) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid Windows volume identifier: {volume}"
    )));
  }
  if !crate::fix::privilege::PrivilegeEscalation::is_elevated() {
    return Err(PlatformError::SnapshotFailed(
      "VSS shadow copy requires administrator privileges".into(),
    ));
  }
  info!(volume = %volume, "creating VSS shadow copy via WMI");

  let vol_owned = volume.to_string();
  let wmi_res = tokio::time::timeout(
    std::time::Duration::from_secs(60),
    tokio::task::spawn_blocking(move || create_vss_snapshot_wmi_blocking(&vol_owned)),
  )
  .await
  .map_err(|_| {
    PlatformError::SnapshotFailed("WMI Win32_ShadowCopy::Create timed out after 60s".into())
  })?
  .map_err(|e| PlatformError::SnapshotFailed(format!("WMI VSS task failed: {e}")))?;

  match wmi_res {
    Ok((shadow_id, wmi_device_object)) => {
      if let Ok(snaps) = list_vss_snapshots().await
        && let Some(mut found) = snaps
          .into_iter()
          .find(|s| s.shadow_copy_id.eq_ignore_ascii_case(&shadow_id))
      {
        if found.originating_volume.is_empty() {
          found.originating_volume = volume.to_string();
        }
        if found.device_object.is_empty() && !wmi_device_object.is_empty() {
          found.device_object = wmi_device_object;
        }
        return Ok(found);
      }
      Ok(VssSnapshot {
        shadow_copy_id: shadow_id,
        shadow_copy_volume: wmi_device_object.clone(),
        originating_volume: volume.to_string(),
        creation_time: None,
        device_object: wmi_device_object,
      })
    }
    Err(wmi_err) => {
      warn!(error = %wmi_err, "WMI Win32_ShadowCopy::Create failed; attempting vssadmin fallback");
      let mut cmd = tokio::process::Command::new(vssadmin_path());
      cmd
        .args(["create", "shadow", &format!("/for={volume}")])
        .creation_flags(CREATE_NO_WINDOW);
      let output = cmd
        .output()
        .await
        .map_err(|e| PlatformError::SnapshotFailed(format!("vssadmin create failed: {e}")))?;

      if !output.status.success() {
        return Err(PlatformError::SnapshotFailed(format!(
          "{wmi_err}; vssadmin fallback failed: {}",
          crate::platform::command_failure_detail(
            output.status.code(),
            &output.stdout,
            &output.stderr
          )
        )));
      }

      let stdout = String::from_utf8_lossy(&output.stdout);
      parse_vss_create_output(&stdout, volume)
    }
  }
}

/// Roll back files from a VSS shadow copy to their original locations using
/// native Rust file I/O (never `cmd.exe /C copy`).
///
/// Validates `shadow_id`, `device_object`, and every target path before copying,
/// refuses symlinks and Windows reparse points on source/destination/parents,
/// and returns `Err` if any target path fails to restore.
pub async fn rollback_vss_snapshot(
  shadow_id: &str,
  device_object: &str,
  target_paths: &[String],
) -> Result<(), PlatformError> {
  if !vss_rollback::is_valid_shadow_id(shadow_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid VSS shadow copy ID: {shadow_id}"
    )));
  }
  if !vss_rollback::is_valid_vss_device_object(device_object) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid VSS shadow copy device object: {device_object}"
    )));
  }
  info!(shadow_id = %shadow_id, paths = target_paths.len(), "rolling back from VSS snapshot");

  if target_paths.is_empty() {
    warn!("rollback called with empty target_paths -- nothing to restore");
    return Ok(());
  }

  let device_prefix = if device_object.ends_with('\\') {
    device_object.to_string()
  } else {
    format!("{device_object}\\")
  };

  let mut validated_pairs: Vec<(String, String, String)> = Vec::with_capacity(target_paths.len());
  let sec_policy = crate::security::command_whitelist::policy();
  for path in target_paths {
    let rel = vss_rollback::validate_vss_restore_path(path)?;
    if sec_policy.is_denied_path(path) {
      return Err(PlatformError::SnapshotFailed(format!(
        "VSS rollback refused denied path: {path}"
      )));
    }
    validated_pairs.push((device_prefix.clone(), rel, path.clone()));
  }

  let errors = tokio::task::spawn_blocking(move || {
    // Verify the shadow copy volume root itself is still mounted/accessible
    // before attempting any file restores.
    match std::fs::symlink_metadata(&device_prefix) {
      Ok(meta) if meta.file_type().is_dir() => {}
      Ok(_) => {
        return vec![format!(
          "VSS shadow copy volume '{device_prefix}' is not a directory"
        )];
      }
      Err(e) => {
        return vec![format!(
          "VSS shadow copy volume '{device_prefix}' is no longer accessible: {e}"
        )];
      }
    }

    let mut errs = Vec::new();
    for (dev_prefix, rel, dest_path) in validated_pairs {
      let shadow_path = format!("{dev_prefix}{rel}");
      if let Err(e) = copy_from_shadow_native(&dev_prefix, &rel, &dest_path) {
        warn!(source = %shadow_path, dest = %dest_path, error = %e, "failed to restore file from shadow copy");
        errs.push(format!("{dest_path}: {e}"));
      } else {
        info!(source = %shadow_path, dest = %dest_path, "restored file from VSS shadow copy");
      }
    }
    errs
  })
  .await
  .map_err(|e| PlatformError::SnapshotFailed(format!("VSS restore task failed: {e}")))?;

  if !errors.is_empty() {
    return Err(PlatformError::SnapshotFailed(format!(
      "VSS rollback failed for {} path(s): {}",
      errors.len(),
      errors.join("; ")
    )));
  }

  Ok(())
}

/// Copy a single regular file from a validated VSS shadow device path back to
/// its live path without following symlinks or reparse points on any ancestor
/// or leaf component of either the shadow source or destination (#192).
///
/// Fails closed if the path is absent from the shadow copy (never infers
/// "newly created" from `NotFound`, because Windows `FilesNotToSnapshot`
/// exclusions or cross-volume paths can also be absent from a shadow copy).
fn copy_from_shadow_native(
  device_prefix: &str,
  rel_path: &str,
  dest_path: &str,
) -> Result<(), String> {
  // Walk every intermediate component inside the shadow copy device path so a
  // pre-existing NTFS junction inside the snapshot cannot redirect reads onto
  // the live filesystem.
  let mut shadow_cursor = device_prefix.trim_end_matches('\\').to_string();
  let segments: Vec<&str> = rel_path.split('\\').filter(|s| !s.is_empty()).collect();
  if segments.is_empty() {
    return Err("empty shadow relative path".to_string());
  }
  for (idx, seg) in segments.iter().enumerate() {
    shadow_cursor.push('\\');
    shadow_cursor.push_str(seg);
    let meta = std::fs::symlink_metadata(&shadow_cursor)
      .map_err(|e| format!("stat shadow component {shadow_cursor}: {e}"))?;
    if is_symlink_or_reparse(&meta) {
      return Err(format!(
        "refusing to traverse symlink/reparse component in shadow copy: {shadow_cursor}"
      ));
    }
    if idx + 1 == segments.len() && !meta.file_type().is_file() {
      return Err(format!(
        "refusing to restore non-regular shadow entry: {shadow_cursor}"
      ));
    }
  }
  let shadow_path = shadow_cursor;

  let dest = Path::new(dest_path);
  // Check every destination parent for symlinks/reparse points; fail closed on
  // any non-NotFound stat error.
  let mut ancestor = dest.parent();
  while let Some(dir) = ancestor {
    if dir.as_os_str().is_empty() || dir.parent().is_none() {
      break;
    }
    match std::fs::symlink_metadata(dir) {
      Ok(m) => {
        if is_symlink_or_reparse(&m) {
          return Err(format!(
            "refusing to restore through symlink/reparse parent directory: {}",
            dir.display()
          ));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(format!(
          "failed to inspect destination parent {}: {e}",
          dir.display()
        ));
      }
    }
    ancestor = dir.parent();
  }

  match std::fs::symlink_metadata(dest) {
    Ok(dst_meta) => {
      if is_symlink_or_reparse(&dst_meta) {
        return Err(format!(
          "refusing to overwrite symlink/reparse destination: {dest_path}"
        ));
      }
      if dst_meta.file_type().is_dir() {
        return Err(format!(
          "refusing to overwrite directory with regular file: {dest_path}"
        ));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
          .map_err(|err| format!("create parent {}: {err}", parent.display()))?;
      }
    }
    Err(e) => return Err(format!("stat destination {dest_path}: {e}")),
  }

  std::fs::copy(&shadow_path, dest)
    .map(|_| ())
    .map_err(|e| format!("copy {shadow_path} -> {dest_path}: {e}"))
}

/// Delete a VSS shadow copy by its ID.
pub async fn delete_vss_snapshot(shadow_id: &str) -> Result<(), PlatformError> {
  if !vss_rollback::is_valid_shadow_id(shadow_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid VSS shadow copy ID: {shadow_id}"
    )));
  }
  info!(shadow_id = %shadow_id, "deleting VSS shadow copy");

  let output = tokio::process::Command::new(vssadmin_path())
    .args([
      "delete",
      "shadows",
      &format!("/shadow={shadow_id}"),
      "/quiet",
    ])
    .creation_flags(CREATE_NO_WINDOW)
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
  let output = tokio::process::Command::new(vssadmin_path())
    .args(["list", "shadows"])
    .creation_flags(CREATE_NO_WINDOW)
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
  let mut current_orig_vol: Option<String> = None;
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
          originating_volume: current_orig_vol.take().unwrap_or_default(),
          creation_time: current_time.take(),
          device_object: format!("{vol}\\"),
        });
      }
      current_id = Some(id);
    } else if let Some(time) = extract_inline_field_ci(trimmed, "shadow copy creation time:") {
      current_time = Some(time);
    } else if let Some(vol) = extract_inline_field_ci(trimmed, "shadow copy volume:") {
      current_volume = Some(vol);
    } else if let Some(orig) = extract_inline_field_ci(trimmed, "original volume:") {
      // Example: "Original Volume: (C:)\\?\Volume{...}\" -> "C:"
      if let Some(start) = orig.find('(')
        && let Some(end) = orig[start + 1..].find(')')
      {
        let candidate = &orig[start + 1..start + 1 + end];
        if vss_rollback::is_valid_vss_volume(candidate) {
          current_orig_vol = Some(candidate.to_ascii_uppercase());
        }
      }
    }
  }

  // Emit last snapshot
  if let Some(id) = current_id {
    let vol = current_volume.unwrap_or_default();
    snapshots.push(VssSnapshot {
      shadow_copy_id: id,
      shadow_copy_volume: vol.clone(),
      originating_volume: current_orig_vol.unwrap_or_default(),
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
#[cfg(test)]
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
