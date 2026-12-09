//! Windows-specific platform implementation.
//!
//! Provides:
//!   - Service management via `sc.exe` / `net` commands
//!   - VSS (Volume Shadow Copy) snapshot creation and rollback
//!   - WMI diagnostics (20+ WMI classes)
//!   - Windows service lifecycle (install, uninstall, run as service)
//!   - Registry access via `reg.exe`
//!
//! Compile-gated with `#[cfg(target_os = "windows")]` in parent `mod.rs`.

pub mod service;
pub mod vss;
pub mod wmi_diag;

use super::PlatformError;
use crate::{ServiceInfo, ServiceStatus};
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Service management
// ---------------------------------------------------------------------------

/// Win32 `CREATE_NO_WINDOW` flag to avoid flashing console windows on probes.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Resolve `%SystemRoot%\System32\<exe>` so Windows system utilities are never
/// resolved from an untrusted `PATH` or CWD entry.
pub(crate) fn system32_tool(exe: &str) -> std::path::PathBuf {
  let root =
    std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
  std::path::PathBuf::from(root).join("System32").join(exe)
}

/// List Windows services by querying `%SystemRoot%\System32\sc.exe query type=service state=all`.
pub fn list_services() -> Vec<ServiceInfo> {
  use std::os::windows::process::CommandExt as _;
  let output = std::process::Command::new(system32_tool("sc.exe"))
    .args(["query", "type=service", "state=all"])
    .creation_flags(CREATE_NO_WINDOW)
    .output();

  match output {
    Ok(o) if o.status.success() => {
      let text = String::from_utf8_lossy(&o.stdout);
      parse_sc_query_output(&text)
    }
    Ok(o) => {
      warn!(status = %o.status, "sc query failed");
      vec![]
    }
    Err(e) => {
      warn!(error = %e, "failed to run sc query");
      vec![]
    }
  }
}

/// Check if a Windows service is running.
pub fn is_service_running(name: &str) -> bool {
  use std::os::windows::process::CommandExt as _;
  let output = std::process::Command::new(system32_tool("sc.exe"))
    .args(["query", name])
    .creation_flags(CREATE_NO_WINDOW)
    .output();

  match output {
    Ok(o) if o.status.success() => {
      let text = String::from_utf8_lossy(&o.stdout);
      text.contains("RUNNING")
    }
    _ => false,
  }
}

/// Check if a Windows service has reached the `STOPPED` state (distinguishing
/// `STOPPED` from `STOP_PENDING` so `sc.exe start` does not race a stopping service).
fn is_service_stopped(name: &str) -> bool {
  use std::os::windows::process::CommandExt as _;
  let output = std::process::Command::new(system32_tool("sc.exe"))
    .args(["query", name])
    .creation_flags(CREATE_NO_WINDOW)
    .output();

  match output {
    Ok(o) if o.status.success() => {
      let text = String::from_utf8_lossy(&o.stdout);
      text.contains("STOPPED")
    }
    _ => true,
  }
}

/// Validate a Windows service name before invoking `sc.exe`.
fn validate_windows_service_name(name: &str) -> Result<(), PlatformError> {
  if name.is_empty()
    || name.len() > 256
    || name.starts_with('-')
    || name.starts_with('/')
    || !name
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '$'))
  {
    return Err(PlatformError::ServiceFailed(format!(
      "invalid Windows service name: '{name}'"
    )));
  }
  Ok(())
}

/// Restart a Windows service via elevated `sc.exe stop` / `sc.exe start`.
///
/// Uses [`crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin`]
/// so the restart executes directly when already elevated (LocalSystem service
/// or elevated desktop) and prompts UAC cleanly when unelevated.
pub async fn restart_service(name: &str) -> Result<(), PlatformError> {
  validate_windows_service_name(name)?;
  info!(service = %name, "restarting Windows service");

  let stop_args = vec!["stop".to_string(), name.to_string()];
  if let Err(e) = crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin(
    "sc.exe",
    &stop_args,
    &format!("Stop Windows service {name}"),
  )
  .await
  {
    if matches!(e, crate::fix::privilege::PrivilegeError::UserCancelled) {
      return Err(PlatformError::ServiceFailed(e.to_string()));
    }
    // Service may already be stopped (sc.exe exit code 1062); log and proceed to start.
    warn!(service = %name, error = %e, "sc.exe stop returned non-zero (service may already be stopped)");
  }

  // Give SCM up to 10 seconds to finish transitioning from STOP_PENDING -> STOPPED
  // before calling start (otherwise `sc.exe start` fails with Error 1056/1061).
  let name_owned = name.to_string();
  for _ in 0..20 {
    let check_name = name_owned.clone();
    let stopped = tokio::task::spawn_blocking(move || is_service_stopped(&check_name))
      .await
      .unwrap_or(false);
    if stopped {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
  }

  let start_args = vec!["start".to_string(), name.to_string()];
  crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin(
    "sc.exe",
    &start_args,
    &format!("Start Windows service {name}"),
  )
  .await
  .map_err(|e| PlatformError::ServiceFailed(format!("sc.exe start {name} failed: {e}")))?;

  Ok(())
}

// ---------------------------------------------------------------------------
// VSS Snapshots
// ---------------------------------------------------------------------------

/// Create a Volume Shadow Copy for `C:` via native WMI (`Win32_ShadowCopy::Create`,
/// compatible with Windows 10/11 client SKUs and Server) with `vssadmin` Server fallback.
pub async fn create_snapshot(description: &str) -> Result<String, PlatformError> {
  info!(description = %description, "creating VSS snapshot");
  let snap = vss::create_vss_snapshot("C:").await?;
  info!(shadow_id = %snap.shadow_copy_id, "VSS snapshot created");
  Ok(snap.shadow_copy_id)
}

/// Roll back files from a VSS shadow copy, restoring `changed_paths`.
///
/// FIX-G (`docs/audits/2026-06-06-W1-verification/05-local-agent-runtime-safety.md`,
/// defect #1): this previously located the shadow copy, logged a warning, and
/// returned `Ok(())` WITHOUT calling `vss::rollback_vss_snapshot` — reporting a
/// false "restored" success. It now resolves the shadow copy's device object
/// and actually invokes the VSS file-level restore for each changed path.
///
/// Orchestration is delegated to the platform-neutral
/// [`super::vss_rollback::resolve_and_restore`] (unit-tested on non-Windows).
pub async fn rollback_snapshot_paths(
  platform_id: &str,
  changed_paths: &[String],
) -> Result<(), PlatformError> {
  info!(
    shadow_id = %platform_id,
    paths = changed_paths.len(),
    "rolling back VSS snapshot (file-level restore)"
  );

  super::vss_rollback::resolve_and_restore(
    platform_id,
    changed_paths,
    || async {
      let snaps = vss::list_vss_snapshots().await?;
      Ok(
        snaps
          .into_iter()
          .map(|s| super::vss_rollback::ShadowCopyRef {
            shadow_copy_id: s.shadow_copy_id,
            device_object: s.device_object,
            originating_volume: (!s.originating_volume.is_empty()).then_some(s.originating_volume),
          })
          .collect(),
      )
    },
    |shadow_id, device_object, paths| async move {
      // FIX-G: actually invoke the real VSS restore (was skipped).
      vss::rollback_vss_snapshot(&shadow_id, &device_object, &paths).await
    },
  )
  .await
}

/// Back-compat shim: roll back with no specific paths.
///
/// VSS restore is file-level; with no `changed_paths` there is nothing to copy
/// back, so this resolves/validates the shadow copy and returns. Callers that
/// modified files MUST use [`rollback_snapshot_paths`].
pub async fn rollback_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  rollback_snapshot_paths(platform_id, &[]).await
}

/// Delete a VSS shadow copy.
pub async fn delete_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  if !super::vss_rollback::is_valid_shadow_id(platform_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid VSS shadow copy ID: {platform_id}"
    )));
  }
  info!(shadow_id = %platform_id, "deleting VSS snapshot");

  let output = tokio::process::Command::new(vss::vssadmin_path())
    .args([
      "delete",
      "shadows",
      &format!("/shadow={}", platform_id),
      "/quiet",
    ])
    .creation_flags(CREATE_NO_WINDOW)
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(e.to_string()))?;

  if !output.status.success() {
    return Err(PlatformError::SnapshotFailed(format!(
      "vssadmin delete failed: {}",
      super::command_failure_detail(output.status.code(), &output.stdout, &output.stderr)
    )));
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// Set a registry value via `%SystemRoot%\System32\reg.exe add`.
///
/// Validates `key` and `value_name` fail-closed via
/// [`super::validate_registry_key_and_value`] and automatically routes
/// machine-wide hive writes (`HKLM`, `HKCR`, `HKU`, `HKCC` and long forms)
/// through Windows UAC elevation when the current process is not already elevated.
pub async fn set_registry_value(
  key: &str,
  value_name: &str,
  value: &str,
) -> Result<(), PlatformError> {
  use std::os::windows::process::CommandExt as _;
  super::validate_registry_key_and_value(key, value_name)?;
  if value
    .chars()
    .any(|c| matches!(c, '\0' | '\r' | '\n') || c.is_control())
  {
    return Err(PlatformError::CommandFailed(
      "registry value contains forbidden control character".into(),
    ));
  }
  info!(key = %key, value_name = %value_name, "setting registry value");

  let needs_admin = super::windows_registry_key_requires_admin(key);

  if needs_admin && !crate::fix::privilege::PrivilegeEscalation::is_process_elevated() {
    let args = vec![
      "add".to_string(),
      key.to_string(),
      "/v".to_string(),
      value_name.to_string(),
      "/d".to_string(),
      value.to_string(),
      "/f".to_string(),
    ];
    crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin(
      "reg.exe",
      &args,
      &format!("Update Windows registry setting {value_name}"),
    )
    .await
    .map(|_| ())
    .map_err(|e| PlatformError::CommandFailed(format!("elevated reg add failed: {e}")))?;
    return Ok(());
  }

  let output = std::process::Command::new(system32_tool("reg.exe"))
    .args(["add", key, "/v", value_name, "/d", value, "/f"])
    .creation_flags(CREATE_NO_WINDOW)
    .output()
    .map_err(|e| PlatformError::CommandFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(PlatformError::CommandFailed(format!(
      "reg add failed: {}",
      stderr
    )));
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

fn parse_sc_query_output(output: &str) -> Vec<ServiceInfo> {
  let mut services = Vec::new();
  let mut current_name: Option<String> = None;
  let mut current_status = ServiceStatus::Unknown;

  for line in output.lines() {
    let line = line.trim();
    if let Some(name) = line.strip_prefix("SERVICE_NAME:") {
      // Emit previous service
      if let Some(name) = current_name.take() {
        services.push(ServiceInfo {
          name,
          status: current_status.clone(),
        });
      }
      current_name = Some(name.trim().to_string());
      current_status = ServiceStatus::Unknown;
    } else if line.contains("STATE") {
      if line.contains("RUNNING") {
        current_status = ServiceStatus::Running;
      } else if line.contains("STOPPED") {
        current_status = ServiceStatus::Stopped;
      }
    }
  }

  // Final service
  if let Some(name) = current_name {
    services.push(ServiceInfo {
      name,
      status: current_status,
    });
  }

  services
}
