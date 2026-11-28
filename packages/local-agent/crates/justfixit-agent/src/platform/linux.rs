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

/// Create a system snapshot on Linux.
///
/// Linux LVM/Btrfs system snapshots are not yet implemented. Fail closed with
/// `PlatformError::Unsupported` so `RollbackPoint::create` falls back to real
/// file-level backups (`fix::file_undo`) rather than reporting a fake snapshot
/// that cannot actually restore files (#192).
pub async fn create_snapshot(description: &str) -> Result<String, PlatformError> {
  warn!(
    description = %description,
    "Linux system snapshots are not implemented — falling back to file-level backup"
  );
  Err(PlatformError::Unsupported)
}

/// Roll back to a system snapshot on Linux.
pub async fn rollback_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  warn!(
    snapshot_id = %platform_id,
    "Linux system snapshot rollback is not implemented"
  );
  Err(PlatformError::Unsupported)
}

/// Delete a system snapshot on Linux.
pub async fn delete_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  warn!(
    snapshot_id = %platform_id,
    "Linux system snapshot deletion is not implemented"
  );
  Err(PlatformError::Unsupported)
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
