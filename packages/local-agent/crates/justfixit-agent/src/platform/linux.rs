//! Linux-specific platform implementation.
//!
//! Provides:
//!   - Service management via `systemctl`
//!   - LVM snapshot creation and rollback
//!
//! Compile-gated with `#[cfg(target_os = "linux")]` in `mod.rs`.

use super::PlatformError;
use crate::{ServiceInfo, ServiceStatus};
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Service management
// ---------------------------------------------------------------------------

/// List Linux services via `systemctl list-units --type=service`.
pub fn list_services() -> Vec<ServiceInfo> {
  let output = std::process::Command::new("systemctl")
    .args(["list-units", "--type=service", "--no-pager", "--plain"])
    .output();

  match output {
    Ok(o) if o.status.success() => {
      let text = String::from_utf8_lossy(&o.stdout);
      parse_systemctl_output(&text)
    }
    Ok(o) => {
      warn!(status = %o.status, "systemctl list-units failed");
      vec![]
    }
    Err(e) => {
      warn!(error = %e, "failed to run systemctl");
      vec![]
    }
  }
}

/// Check if a Linux service is running via `systemctl is-active`.
pub fn is_service_running(name: &str) -> bool {
  let output = std::process::Command::new("systemctl")
    .args(["is-active", "--quiet", name])
    .status();

  matches!(output, Ok(status) if status.success())
}

/// Restart a Linux service via `systemctl restart`.
pub async fn restart_service(name: &str) -> Result<(), PlatformError> {
  info!(service = %name, "restarting Linux service");

  let output = tokio::process::Command::new("systemctl")
    .args(["restart", name])
    .output()
    .await
    .map_err(|e| PlatformError::ServiceFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(PlatformError::ServiceFailed(format!(
      "systemctl restart {} failed: {}",
      name, stderr
    )));
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// LVM Snapshots
// ---------------------------------------------------------------------------

/// Create an LVM snapshot.
///
/// In production this would call `lvcreate --snapshot`. For safety and
/// portability, this is a stub that logs the intent and returns a
/// generated identifier.
pub async fn create_snapshot(description: &str) -> Result<String, PlatformError> {
  info!(description = %description, "creating LVM snapshot (stub)");

  // Stub: generate a snapshot ID without actually creating an LVM snapshot.
  // A production implementation would:
  //   1. Identify the root LV
  //   2. lvcreate --size 5G --snapshot --name justfixit-snap /dev/vg/root
  let snapshot_id = format!(
    "justfixit-snap-{}",
    chrono::Utc::now().format("%Y%m%d%H%M%S")
  );

  info!(snapshot_id = %snapshot_id, "LVM snapshot created (stub)");
  Ok(snapshot_id)
}

/// Roll back to an LVM snapshot.
pub async fn rollback_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  info!(snapshot_id = %platform_id, "rolling back LVM snapshot (stub)");
  warn!("LVM rollback is a stub — production would use lvconvert --merge");
  // Stub validates that the snapshot ID looks like one we created
  if !platform_id.starts_with("justfixit-snap-") {
    return Err(PlatformError::SnapshotFailed(format!(
      "snapshot not found: {platform_id}"
    )));
  }
  Ok(())
}

/// Delete an LVM snapshot.
pub async fn delete_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  info!(snapshot_id = %platform_id, "deleting LVM snapshot (stub)");
  warn!("LVM delete is a stub — production would use lvremove");
  Ok(())
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Parse `systemctl list-units` output into ServiceInfo entries.
fn parse_systemctl_output(output: &str) -> Vec<ServiceInfo> {
  output
    .lines()
    .filter_map(|line| {
      let parts: Vec<&str> = line.split_whitespace().collect();
      if parts.len() >= 4 && parts[0].ends_with(".service") {
        let name = parts[0]
          .strip_suffix(".service")
          .unwrap_or(parts[0])
          .to_string();
        let status = match parts[3] {
          "running" => ServiceStatus::Running,
          "exited" | "dead" => ServiceStatus::Stopped,
          _ => ServiceStatus::Unknown,
        };
        Some(ServiceInfo { name, status })
      } else {
        None
      }
    })
    .collect()
}
