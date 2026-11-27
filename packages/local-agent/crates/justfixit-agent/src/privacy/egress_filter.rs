//! Egress filter — sanitizes SystemState into a transmission-safe form.
//!
//! The key type is [`TransmittableSystemState`], which **structurally** cannot
//! contain PII fields (no hostname, no MAC address, no IP addresses, no full
//! file paths in process names). If someone forgets to sanitize before sending,
//! the code won't compile because `submit_diagnostics` requires this type.
//!
//! Transformation rules are driven by the privacy manifest config.

use crate::{CpuMetrics, MemoryMetrics, ServiceInfo, SystemState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Transmittable types — PII fields are structurally absent
// ---------------------------------------------------------------------------

/// System state safe to transmit to the cloud.
/// No hostname, no MAC addresses, no IP addresses, no full file paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableSystemState {
  pub id: Uuid,
  pub collected_at: DateTime<Utc>,
  pub os_info: TransmittableOsInfo,
  pub cpu: CpuMetrics,
  pub memory: MemoryMetrics,
  pub disks: Vec<TransmittableDiskMetrics>,
  pub network: Vec<TransmittableNetworkInfo>,
  pub processes: Vec<TransmittableProcessInfo>,
  pub services: Vec<ServiceInfo>,
}

/// OS info without hostname.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableOsInfo {
  pub name: String,
  pub version: String,
  pub arch: String,
  // hostname: intentionally absent — PII
}

/// Network interface without MAC or IP addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableNetworkInfo {
  pub name: String,
  pub is_up: bool,
  // mac_address: intentionally absent — PII
  // ip_addresses: intentionally absent — PII
}

/// Process info with path-stripped name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableProcessInfo {
  pub pid: u32,
  /// Process name with directory path stripped.
  /// `/usr/bin/firefox` → `firefox`, `C:\Program Files\app.exe` → `app.exe`
  pub name: String,
  pub cpu_usage: f32,
  pub memory_bytes: u64,
}

/// Disk metrics with redacted mount point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableDiskMetrics {
  pub name: String,
  /// Mount point with user-specific paths redacted.
  /// `/Users/alice/data` → `/[redacted]`, `D:\` → `D:\`
  pub mount_point: String,
  pub total_bytes: u64,
  pub available_bytes: u64,
  pub usage_percent: f32,
  pub fs_type: String,
}

// ---------------------------------------------------------------------------
// Sanitize function
// ---------------------------------------------------------------------------

/// Convert a raw SystemState into a TransmittableSystemState.
/// This is the single gateway for all data egress — call this before
/// sending anything to the cloud.
pub fn sanitize(state: &SystemState) -> TransmittableSystemState {
  TransmittableSystemState {
    id: state.id,
    collected_at: state.collected_at,
    os_info: TransmittableOsInfo {
      name: state.os_info.name.clone(),
      version: state.os_info.version.clone(),
      arch: state.os_info.arch.clone(),
    },
    cpu: state.cpu.clone(),
    memory: state.memory.clone(),
    disks: state
      .disks
      .iter()
      .map(|d| TransmittableDiskMetrics {
        name: d.name.clone(),
        mount_point: redact_mount_point(&d.mount_point),
        total_bytes: d.total_bytes,
        available_bytes: d.available_bytes,
        usage_percent: d.usage_percent,
        fs_type: d.fs_type.clone(),
      })
      .collect(),
    network: state
      .network
      .iter()
      .map(|n| TransmittableNetworkInfo {
        name: n.name.clone(),
        is_up: n.is_up,
      })
      .collect(),
    processes: state
      .processes
      .iter()
      .map(|p| TransmittableProcessInfo {
        pid: p.pid,
        name: redact_process_name(&p.name),
        cpu_usage: p.cpu_usage,
        memory_bytes: p.memory_bytes,
      })
      .collect(),
    services: state.services.clone(),
  }
}

// ---------------------------------------------------------------------------
// Redaction helpers
// ---------------------------------------------------------------------------

/// Strip directory path from a process name.
/// `/usr/bin/firefox` → `firefox`
/// `C:\Program Files\app.exe` → `app.exe`
/// `firefox` → `firefox` (already just a name)
pub fn redact_process_name(name: &str) -> String {
  name.rsplit(['/', '\\']).next().unwrap_or(name).to_string()
}

/// Redact mount point to remove user-specific path information.
/// `/Users/alice/data` → `/[redacted]`
/// `/` → `/`
/// `C:\` → `C:\`
/// `/home/user/media` → `/[redacted]`
pub fn redact_mount_point(mount: &str) -> String {
  // Keep root mount points as-is
  if mount == "/" || mount == "\\" {
    return mount.to_string();
  }

  // Windows drive letters: keep just the drive (C:\, D:\)
  if mount.len() >= 2 && mount.as_bytes()[1] == b':' {
    let drive = &mount[..2];
    if mount.len() <= 3 {
      return mount.to_string(); // "C:\" or "C:"
    }
    return format!("{}\\[redacted]", drive);
  }

  // Unix paths: keep only the first component
  if mount.starts_with('/') {
    let parts: Vec<&str> = mount.trim_start_matches('/').split('/').collect();
    if parts.len() <= 1 {
      return mount.to_string(); // e.g., "/boot"
    }
    return "/[redacted]".to_string();
  }

  // Fallback: redact entirely
  "[redacted]".to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::*;

  fn sample_system_state() -> SystemState {
    SystemState {
      id: Uuid::new_v4(),
      collected_at: Utc::now(),
      os_info: OsInfo {
        name: "macOS".into(),
        version: "14.2".into(),
        arch: "arm64".into(),
        hostname: "alices-macbook-pro.local".into(),
      },
      cpu: CpuMetrics {
        usage_percent: 25.0,
        core_count: 10,
        frequency_mhz: 3200,
      },
      memory: MemoryMetrics {
        total_bytes: 16_000_000_000,
        used_bytes: 8_000_000_000,
        available_bytes: 8_000_000_000,
        usage_percent: 50.0,
      },
      disks: vec![DiskMetrics {
        name: "Macintosh HD".into(),
        mount_point: "/Users/alice/data".into(),
        total_bytes: 500_000_000_000,
        available_bytes: 200_000_000_000,
        usage_percent: 60.0,
        fs_type: "apfs".into(),
      }],
      network: vec![NetworkInterface {
        name: "en0".into(),
        ip_addresses: vec!["192.168.1.100".into(), "fe80::1".into()],
        mac_address: "AA:BB:CC:DD:EE:FF".into(),
        is_up: true,
      }],
      processes: vec![ProcessInfo {
        pid: 1234,
        name: "/usr/bin/firefox".into(),
        cpu_usage: 5.0,
        memory_bytes: 500_000_000,
      }],
      services: vec![ServiceInfo {
        name: "com.apple.ftp-proxy".into(),
        status: ServiceStatus::Running,
      }],
    }
  }

  #[test]
  fn sanitize_removes_hostname() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("alices-macbook-pro"));
    assert!(!json.contains("hostname"));
  }

  #[test]
  fn sanitize_removes_mac_address() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("AA:BB:CC:DD:EE:FF"));
    assert!(!json.contains("mac_address"));
  }

  #[test]
  fn sanitize_removes_ip_addresses() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("192.168.1.100"));
    assert!(!json.contains("fe80::1"));
    assert!(!json.contains("ip_address"));
  }

  #[test]
  fn sanitize_strips_process_paths() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    assert_eq!(safe.processes[0].name, "firefox");
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("/usr/bin/firefox"));
  }

  #[test]
  fn sanitize_redacts_mount_points() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    assert_eq!(safe.disks[0].mount_point, "/[redacted]");
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("/Users/alice"));
  }

  #[test]
  fn sanitize_preserves_non_pii_fields() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    assert_eq!(safe.os_info.name, "macOS");
    assert_eq!(safe.os_info.version, "14.2");
    assert_eq!(safe.os_info.arch, "arm64");
    assert_eq!(safe.cpu.core_count, 10);
    assert_eq!(safe.memory.total_bytes, 16_000_000_000);
    assert_eq!(safe.services[0].name, "com.apple.ftp-proxy");
  }

  #[test]
  fn redact_process_name_unix() {
    assert_eq!(redact_process_name("/usr/bin/firefox"), "firefox");
    assert_eq!(redact_process_name("/sbin/launchd"), "launchd");
    assert_eq!(redact_process_name("firefox"), "firefox");
  }

  #[test]
  fn redact_process_name_windows() {
    assert_eq!(redact_process_name("C:\\Program Files\\app.exe"), "app.exe");
    assert_eq!(
      redact_process_name("C:\\Windows\\System32\\svchost.exe"),
      "svchost.exe"
    );
  }

  #[test]
  fn redact_mount_point_root() {
    assert_eq!(redact_mount_point("/"), "/");
    assert_eq!(redact_mount_point("C:\\"), "C:\\");
  }

  #[test]
  fn redact_mount_point_user_paths() {
    assert_eq!(redact_mount_point("/Users/alice/data"), "/[redacted]");
    assert_eq!(redact_mount_point("/home/user/media"), "/[redacted]");
    assert_eq!(redact_mount_point("D:\\Users\\data"), "D:\\[redacted]");
  }

  #[test]
  fn redact_mount_point_shallow() {
    assert_eq!(redact_mount_point("/boot"), "/boot");
  }

  #[test]
  fn no_hostname_mac_ip_regex_in_json() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();

    // No MAC address pattern (XX:XX:XX:XX:XX:XX)
    let mac_re = regex_lite::Regex::new(
      r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}",
    )
    .unwrap();
    assert!(!mac_re.is_match(&json), "JSON contains MAC address pattern");

    // No private IPv4 pattern
    assert!(!json.contains("192.168."));
    assert!(!json.contains("10.0."));
  }
}
