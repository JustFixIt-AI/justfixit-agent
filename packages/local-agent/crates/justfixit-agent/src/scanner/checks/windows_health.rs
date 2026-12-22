//! Windows system health check: disk/temp pressure, DNS resolution vs IP
//! connectivity, critical auto-start Windows services, runaway processes, and
//! best-effort WMI hardware diagnostics (PnP error devices with
//! `ConfigManagerErrorCode != 0` and GPU/video controller status != `OK`).
//!
//! Acquisition is Windows-only (reusing `platform::windows::wmi_diag`);
//! analysis is pure Rust and unit-tested on all OSes.

use crate::scanner::Issue;
use crate::scanner::checks::{CheckOutcome, is_nvidia_gpu_device};

/// Minimum free percentage on the Windows system drive before flagging pressure.
const LOW_DISK_FREE_PCT: f64 = 10.0;

/// Threshold (2 GiB) for `%TEMP%` bloat.
const TEMP_BLOAT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// CPU percentage threshold for runaway non-system process detection.
const RUNAWAY_CPU_PCT: f32 = 90.0;

/// Win32 Config Manager error code for a device intentionally disabled by the
/// user (`CM_PROB_DISABLED`). Excluded so configuration choices are never
/// reported as breakage.
const CM_PROB_DISABLED: u32 = 22;

/// Maximum evidence lines emitted per WMI device/GPU issue.
const MAX_WMI_EVIDENCE_ITEMS: usize = 5;

/// Bounded file count when sizing `%TEMP%` so a huge directory never stalls a scan.
#[cfg(windows)]
const MAX_TEMP_ENTRIES_SCANNED: usize = 20_000;

/// Platform-independent summary of a Windows PnP device reporting a non-zero
/// `ConfigManagerErrorCode` (populated via `platform::windows::wmi_diag::get_problem_devices`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDeviceProblem {
  /// Human-readable PnP device name (`Win32_PnPEntity.Name`).
  pub name: String,
  /// Optional PnP device instance ID (`Win32_PnPEntity.DeviceID`).
  pub device_id: Option<String>,
  /// Optional PnP setup class (e.g., `Display`, `Net`, `USB`).
  pub pnp_class: Option<String>,
  /// Optional kernel driver service name (e.g., `nvlddmkm`, `wvms_mp`).
  pub service: Option<String>,
  /// Win32 `ConfigManagerErrorCode` (`0` = healthy, `22` = disabled by user).
  pub error_code: u32,
}

/// Platform-independent summary of a GPU / video controller from
/// `Win32_VideoController` (populated via `platform::windows::wmi_diag::get_gpu_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuControllerStatus {
  /// Display adapter name (`Win32_VideoController.Name`).
  pub name: String,
  /// WMI operational status (`"OK"` when healthy; e.g. `"Error"`, `"Degraded"`).
  pub status: String,
  /// Installed driver version string if reported by WMI.
  pub driver_version: Option<String>,
}

/// Platform-independent summary of a Windows Wi-Fi network adapter and its IP
/// configuration (populated via WMI `Win32_NetworkAdapter` and
/// `Win32_NetworkAdapterConfiguration`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct WindowsWifiAdapterStatus {
  /// Adapter display name (`Win32_NetworkAdapter.Name`).
  pub name: String,
  /// `true` when `Win32_NetworkAdapter.PhysicalAdapter == Some(true)`.
  pub physical_adapter: bool,
  /// `true` when `Win32_NetworkAdapter.NetEnabled == Some(true)`.
  pub net_enabled: bool,
  /// WMI `Win32_NetworkAdapter.NetConnectionStatus` (`2` = Connected, `7` = Media
  /// disconnected, `0` = Disconnected, `5` = Hardware disabled, `11` = Invalid address).
  pub net_connection_status: Option<u16>,
  /// Assigned IPv4/IPv6 addresses from `Win32_NetworkAdapterConfiguration.IPAddress`.
  pub ip_addresses: Vec<String>,
  /// `true` when `Win32_NetworkAdapterConfiguration.IPEnabled == Some(true)`.
  pub ip_enabled: bool,
  /// `true` when `Win32_NetworkAdapterConfiguration.DHCPEnabled == Some(true)`.
  pub dhcp_enabled: bool,
}

/// Point-in-time Windows health observations collected natively.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct WindowsHealthSnapshot {
  /// Percentage of free space on the Windows system drive (`C:`), if queried.
  pub system_drive_free_pct: Option<f64>,
  /// Approximate size in bytes of `%TEMP%`.
  pub temp_dir_bytes: u64,
  /// `true` when raw IP TCP reachability works (`1.1.1.1:443` / `8.8.8.8:443`).
  pub raw_ip_reachable: bool,
  /// `true` when hostname DNS resolution (`www.google.com`) succeeded.
  pub dns_resolves: bool,
  /// `true` when the auto-start Windows `Dnscache` service was found stopped.
  pub dnscache_auto_stopped: bool,
  /// `true` when the auto-start Windows `Spooler` service was found stopped.
  pub spooler_auto_stopped: bool,
  /// `true` when the auto-start Windows `WinDefend` service was found stopped.
  pub defender_auto_stopped: bool,
  /// Non-system processes observed above [`RUNAWAY_CPU_PCT`]: `(name, cpu_pct)`.
  pub runaway_processes: Vec<(String, f32)>,
  /// PnP devices with `ConfigManagerErrorCode != 0` queried best-effort via WMI.
  pub problem_pnp_devices: Vec<PnpDeviceProblem>,
  /// Video controllers queried best-effort via WMI `Win32_VideoController`.
  pub gpu_controllers: Vec<GpuControllerStatus>,
  /// Physical/logical network adapter Wi-Fi states queried best-effort via WMI.
  pub wifi_adapters: Vec<WindowsWifiAdapterStatus>,
}

fn is_hyperv_vswitch_device(dev: &PnpDeviceProblem) -> bool {
  let n = dev.name.to_ascii_lowercase();
  let id = dev
    .device_id
    .as_deref()
    .unwrap_or_default()
    .to_ascii_lowercase();
  let svc = dev
    .service
    .as_deref()
    .unwrap_or_default()
    .to_ascii_lowercase();
  n.contains("hyper-v virtual switch")
    || id.contains("vms_vsmp")
    || svc.contains("wvms_mp")
    || svc.contains("vmsmp")
}

/// Pure analyzer for WMI `Win32_PnPEntity` problem devices (`ConfigManagerErrorCode != 0`).
///
/// Ignores `error_code == 0` (healthy) and `error_code == 22` (`CM_PROB_DISABLED`,
/// intentionally disabled in Device Manager). Maps NVIDIA display adapter faults
/// and Hyper-V virtual switch driver faults to their certified catalog packages
/// while reporting other broken PnP devices cleanly.
pub fn analyze_pnp_problem_devices(devices: &[PnpDeviceProblem]) -> Vec<Issue> {
  let mut nvidia_devices = Vec::new();
  let mut hyperv_devices = Vec::new();
  let mut other_devices = Vec::new();

  for dev in devices {
    if dev.error_code == 0 || dev.error_code == CM_PROB_DISABLED {
      continue;
    }
    if is_nvidia_gpu_device(
      &dev.name,
      dev.device_id.as_deref(),
      dev.pnp_class.as_deref(),
      dev.service.as_deref(),
    ) {
      nvidia_devices.push(dev);
    } else if is_hyperv_vswitch_device(dev) {
      hyperv_devices.push(dev);
    } else {
      other_devices.push(dev);
    }
  }

  let mut issues = Vec::new();

  if !nvidia_devices.is_empty() {
    let evidence: Vec<String> = nvidia_devices
      .iter()
      .take(MAX_WMI_EVIDENCE_ITEMS)
      .map(|d| format!("{} (ConfigManagerErrorCode={})", d.name, d.error_code))
      .collect();
    issues.push(Issue {
      id: "win-wmi-nvidia-pnp-error".into(),
      title: "NVIDIA GPU device reporting a driver error".into(),
      description: format!(
        "WMI detected {} NVIDIA display device(s) in an error state. Repairing the NVIDIA driver container and NVAPI stack can restore GPU acceleration.",
        nvidia_devices.len()
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.nvidia.driver.container-and-nvapi-repair".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  if !hyperv_devices.is_empty() {
    let evidence: Vec<String> = hyperv_devices
      .iter()
      .take(MAX_WMI_EVIDENCE_ITEMS)
      .map(|d| format!("{} (ConfigManagerErrorCode={})", d.name, d.error_code))
      .collect();
    issues.push(Issue {
      id: "win-wmi-hyperv-vswitch-error".into(),
      title: "Hyper-V virtual switch adapter reporting a driver error".into(),
      description: format!(
        "WMI detected {} Hyper-V virtual switch PnP adapter(s) in an error state.",
        hyperv_devices.len()
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: Some("com.microsoft.hyperv.vswitch-driver-repair".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  if !other_devices.is_empty() {
    let evidence: Vec<String> = other_devices
      .iter()
      .take(MAX_WMI_EVIDENCE_ITEMS)
      .map(|d| {
        if let Some(class) = &d.pnp_class {
          format!(
            "{} [{}] (ConfigManagerErrorCode={})",
            d.name, class, d.error_code
          )
        } else {
          format!("{} (ConfigManagerErrorCode={})", d.name, d.error_code)
        }
      })
      .collect();
    issues.push(Issue {
      id: "win-wmi-pnp-device-errors".into(),
      title: "Windows hardware devices reporting driver errors".into(),
      description: format!(
        "WMI reported {} PnP hardware device(s) with non-zero ConfigManagerErrorCode values.",
        other_devices.len()
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence,
      local_details: Vec::new(),
    });
  }

  issues
}

/// Pure analyzer for WMI `Win32_VideoController` status entries.
///
/// Flags any display controller whose reported `Status` is non-empty and not
/// `"OK"` (ASCII case-insensitive). Maps unhealthy NVIDIA GPUs to
/// `com.nvidia.driver.container-and-nvapi-repair`.
pub fn analyze_gpu_controllers(controllers: &[GpuControllerStatus]) -> Vec<Issue> {
  let unhealthy: Vec<&GpuControllerStatus> = controllers
    .iter()
    .filter(|gpu| {
      let st = gpu.status.trim();
      !st.is_empty() && !st.eq_ignore_ascii_case("OK")
    })
    .collect();

  if unhealthy.is_empty() {
    return Vec::new();
  }

  let has_nvidia = unhealthy
    .iter()
    .any(|gpu| is_nvidia_gpu_device(&gpu.name, None, Some("Display"), None));

  let evidence: Vec<String> = unhealthy
    .iter()
    .take(MAX_WMI_EVIDENCE_ITEMS)
    .map(|gpu| match &gpu.driver_version {
      Some(ver) if !ver.is_empty() => {
        format!(
          "{}: status={} (driver {})",
          gpu.name,
          gpu.status.trim(),
          ver
        )
      }
      _ => format!("{}: status={}", gpu.name, gpu.status.trim()),
    })
    .collect();

  vec![Issue {
    id: "win-wmi-gpu-status".into(),
    title: "GPU / video controller reported an unhealthy status".into(),
    description: format!(
      "WMI Win32_VideoController reported {} display adapter(s) with a non-OK status, which can cause display artifacts, black screens, or missing GPU acceleration.",
      unhealthy.len()
    ),
    severity: 1,
    category: "errors".into(),
    fix_package_id: if has_nvidia {
      Some("com.nvidia.driver.container-and-nvapi-repair".into())
    } else {
      None
    },
    evidence,
    local_details: Vec::new(),
  }]
}

fn is_windows_wifi_adapter(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  // Exclude virtual Wi-Fi Direct, Bluetooth PAN, hypervisor, and VPN adapters so
  // idle virtual adapters on healthy Windows 10/11 machines never false-positive.
  if lower.contains("wi-fi direct")
    || lower.contains("wifi direct")
    || lower.contains("hosted network")
    || lower.contains("virtual")
    || lower.contains("bluetooth")
    || lower.contains("hyper-v")
    || lower.contains("vmware")
    || lower.contains("virtualbox")
    || lower.contains("wan miniport")
    || lower.contains("wireguard")
    || lower.contains("tailscale")
    || lower.contains("loopback")
    || lower.contains("tap-")
  {
    return false;
  }
  lower.contains("wi-fi")
    || lower.contains("wifi")
    || lower.contains("wireless")
    || lower.contains("wlan")
    || lower.contains("802.11")
}

fn is_apipa_ipv4(ip: &str) -> bool {
  ip.trim().starts_with("169.254.")
}

fn is_routable_ip(ip: &str) -> bool {
  let trimmed = ip.trim();
  if trimmed.is_empty()
    || trimmed == "0.0.0.0"
    || trimmed == "::"
    || trimmed == "::1"
    || trimmed.starts_with("127.")
    || is_apipa_ipv4(trimmed)
  {
    return false;
  }
  let v6_base = trimmed.split('%').next().unwrap_or(trimmed);
  !v6_base.to_ascii_lowercase().starts_with("fe80:")
}

fn net_connection_status_label(code: u16) -> &'static str {
  match code {
    0 => "Disconnected",
    1 => "Connecting",
    2 => "Connected",
    3 => "Disconnecting",
    4 => "Hardware not present",
    5 => "Hardware disabled",
    6 => "Hardware malfunction",
    7 => "Media disconnected",
    8 => "Authenticating",
    9 => "Authentication succeeded",
    10 => "Authentication failed",
    11 => "Invalid address",
    12 => "Credentials required",
    _ => "Unknown",
  }
}

/// Pure analyzer for Windows Wi-Fi adapter connectivity faults.
///
/// Flags an enabled physical Wi-Fi adapter when:
/// - It reports `Connected` (`2`), `Invalid address` (`11`), or `ip_enabled = true`
///   yet holds only an APIPA (`169.254.*`) address or zero routable IP addresses.
/// - It is enabled (`net_enabled = true`) yet stuck in a disconnected media or
///   authentication-failure state (`0`, `6`, `7`, `10`, `12`) while the host has
///   no working IP uplink (`!raw_ip_reachable`).
///
/// Excludes intentionally disabled adapters (`!net_enabled` or status `4`/`5`),
/// virtual Wi-Fi Direct adapters, and idle Wi-Fi adapters on hosts with a
/// healthy wired uplink (`raw_ip_reachable == true` when media is disconnected).
/// Maps detected faults to `com.generic.wifi-connectivity.fix`.
pub fn analyze_windows_wifi(
  adapters: &[WindowsWifiAdapterStatus],
  raw_ip_reachable: bool,
) -> Vec<Issue> {
  let mut evidence = Vec::new();

  for adapter in adapters {
    if !adapter.physical_adapter || !is_windows_wifi_adapter(&adapter.name) {
      continue;
    }
    if !adapter.net_enabled || matches!(adapter.net_connection_status, Some(4 | 5)) {
      continue;
    }

    let has_apipa = adapter.ip_addresses.iter().any(|ip| is_apipa_ipv4(ip));
    let has_routable = adapter.ip_addresses.iter().any(|ip| is_routable_ip(ip));
    let status = adapter.net_connection_status;

    let stuck_no_ip_or_apipa =
      (matches!(status, Some(2 | 11)) || adapter.ip_enabled) && (has_apipa || !has_routable);
    let disconnected_while_enabled =
      !raw_ip_reachable && matches!(status, Some(0 | 6 | 7 | 10 | 12));

    if stuck_no_ip_or_apipa || disconnected_while_enabled {
      let status_text = status.map_or_else(
        || "unknown".to_string(),
        |c| format!("{} ({c})", net_connection_status_label(c)),
      );
      let ip_summary = if has_apipa {
        let apipa = adapter
          .ip_addresses
          .iter()
          .find(|ip| is_apipa_ipv4(ip))
          .map_or("169.254.x.x", String::as_str);
        format!("APIPA {apipa} (DHCP lease missing)")
      } else if adapter.ip_addresses.is_empty() || !has_routable {
        "no routable IP address assigned".to_string()
      } else {
        adapter.ip_addresses.join(", ")
      };
      if evidence.len() < MAX_WMI_EVIDENCE_ITEMS {
        evidence.push(format!(
          "{}: enabled, status={status_text}, {ip_summary}",
          adapter.name
        ));
      }
    }
  }

  if evidence.is_empty() {
    return Vec::new();
  }

  vec![Issue {
    id: "win-wifi-connectivity".into(),
    title: "Windows Wi-Fi adapter has no valid network connection".into(),
    description: "An enabled Wi-Fi adapter is stuck with an APIPA (169.254.x.x) or missing IP address, or reports disconnected media while enabled. Resetting the Wi-Fi adapter, Winsock catalog, and DHCP lease can restore connectivity.".into(),
    severity: 0,
    category: "network".into(),
    fix_package_id: Some("com.generic.wifi-connectivity.fix".into()),
    evidence,
    local_details: Vec::new(),
  }]
}

/// Pure analyzer mapping Windows health observations into actionable [`Issue`]s
/// with real catalog `fix_package_id`s where certified JFX modules apply.
pub fn analyze_windows_health(snapshot: &WindowsHealthSnapshot) -> Vec<Issue> {
  let mut issues = Vec::new();

  let low_disk = snapshot
    .system_drive_free_pct
    .is_some_and(|pct| pct < LOW_DISK_FREE_PCT);
  let bloated_temp = snapshot.temp_dir_bytes >= TEMP_BLOAT_BYTES;

  if low_disk || bloated_temp {
    let mut evidence = Vec::new();
    if let Some(pct) = snapshot.system_drive_free_pct
      && pct < LOW_DISK_FREE_PCT
    {
      evidence.push(format!("System drive has only {pct:.1}% free space"));
    }
    if bloated_temp {
      let temp_gb = snapshot.temp_dir_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
      evidence.push(format!("Windows %TEMP% folder is using {temp_gb:.1} GB"));
    }
    let severity = u8::from(!low_disk);
    issues.push(Issue {
      id: "win-temp-disk-pressure".into(),
      title: if low_disk {
        "System drive is running low on free space".into()
      } else {
        "Temporary files are taking up excessive disk space".into()
      },
      description: "Clearing Windows temporary files, thumbnail caches, and stale update downloads can reclaim disk space and prevent app crashes.".into(),
      severity,
      category: "performance".into(),
      fix_package_id: Some("com.generic.temp-files.cleanup".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  let dns_broken =
    snapshot.dnscache_auto_stopped || (snapshot.raw_ip_reachable && !snapshot.dns_resolves);
  if dns_broken {
    let mut evidence = Vec::new();
    if snapshot.dnscache_auto_stopped {
      evidence.push("Windows DNS Client service (Dnscache) is stopped".into());
    }
    if snapshot.raw_ip_reachable && !snapshot.dns_resolves {
      evidence.push("Direct IP connectivity works, but DNS hostname lookup failed".into());
    }
    issues.push(Issue {
      id: "win-dns-resolution".into(),
      title: "DNS resolution is failing".into(),
      description: "Websites may fail to load even though your network connection is active. Flushing the Windows DNS cache and restarting Dnscache usually fixes this.".into(),
      severity: 0,
      category: "network".into(),
      fix_package_id: Some("com.generic.dns-cache.flush".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  if snapshot.spooler_auto_stopped {
    issues.push(Issue {
      id: "win-spooler-stopped".into(),
      title: "Windows Print Spooler service is stopped".into(),
      description: "The Print Spooler service is set to start automatically but is currently stopped, which prevents printing.".into(),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.generic.printer-spooler.fix".into()),
      evidence: vec!["Service 'Spooler' is AUTO_START but currently STOPPED".into()],
      local_details: Vec::new(),
    });
  }

  if snapshot.defender_auto_stopped {
    issues.push(Issue {
      id: "win-defender-stopped".into(),
      title: "Windows Defender service is stopped".into(),
      description: "The Windows Defender Antivirus service (WinDefend) is set to start automatically but is not running.".into(),
      severity: 0,
      category: "security".into(),
      fix_package_id: Some("com.microsoft.defender.repair".into()),
      evidence: vec!["Service 'WinDefend' is AUTO_START but currently STOPPED".into()],
      local_details: Vec::new(),
    });
  }

  if let Some((name, cpu)) = snapshot
    .runaway_processes
    .iter()
    .filter(|(_, cpu)| *cpu >= RUNAWAY_CPU_PCT)
    .max_by(|a, b| a.1.total_cmp(&b.1))
  {
    let slug: String = name
      .to_ascii_lowercase()
      .chars()
      .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
      .collect();
    issues.push(Issue {
      id: format!("win-runaway-{slug}"),
      title: format!("\"{name}\" is using excessive CPU"),
      description: format!(
        "\"{name}\" is consuming {cpu:.0}% CPU, which can make Windows slow or unresponsive."
      ),
      severity: 1,
      category: "performance".into(),
      fix_package_id: None,
      evidence: vec![format!("{name}: {cpu:.0}% CPU")],
      local_details: Vec::new(),
    });
  }

  issues.extend(analyze_pnp_problem_devices(&snapshot.problem_pnp_devices));
  issues.extend(analyze_gpu_controllers(&snapshot.gpu_controllers));
  issues.extend(analyze_windows_wifi(
    &snapshot.wifi_adapters,
    snapshot.raw_ip_reachable,
  ));

  issues
}

/// Returns `true` if a Windows service is configured `AUTO_START` yet currently
/// `STOPPED`, queried directly through the Win32 Service Control Manager API
/// (`windows-service` crate — zero subprocess spawns, zero PATH hijacking,
/// zero console flash).
#[cfg(windows)]
fn is_auto_start_service_stopped(service_name: &str) -> bool {
  use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
  use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

  let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
  else {
    return false;
  };
  let Ok(service) = manager.open_service(
    service_name,
    ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
  ) else {
    return false;
  };
  let is_auto = service
    .query_config()
    .is_ok_and(|cfg| cfg.start_type == ServiceStartType::AutoStart);
  if !is_auto {
    return false;
  }
  service
    .query_status()
    .is_ok_and(|st| st.current_state == ServiceState::Stopped)
}

/// Compute bounded size of a directory tree without following symlinks/reparse
/// points (verifying both `root` itself and every descendant).
#[cfg(windows)]
fn bounded_dir_size(root: &std::path::Path) -> u64 {
  use std::os::windows::fs::MetadataExt;
  const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

  let Ok(root_meta) = std::fs::symlink_metadata(root) else {
    return 0;
  };
  if !root_meta.file_type().is_dir()
    || root_meta.file_type().is_symlink()
    || (root_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
  {
    return 0;
  }

  let mut total = 0u64;
  let mut scanned = 0usize;
  let mut stack = vec![root.to_path_buf()];

  while let Some(dir) = stack.pop() {
    let Ok(rd) = std::fs::read_dir(&dir) else {
      continue;
    };
    for entry in rd.flatten() {
      scanned += 1;
      if scanned > MAX_TEMP_ENTRIES_SCANNED {
        return total;
      }
      let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
        continue;
      };
      if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
      {
        continue;
      }
      if meta.file_type().is_dir() {
        stack.push(entry.path());
      } else if meta.file_type().is_file() {
        total = total.saturating_add(meta.len());
      }
    }
  }
  total
}

/// Perform a bounded (3-second) DNS hostname resolution probe so a broken DNS
/// resolver cannot stall a Windows health scan for 15+ seconds.
#[cfg(windows)]
fn dns_resolves_bounded(host: &'static str, port: u16) -> bool {
  use std::net::ToSocketAddrs;
  use std::sync::mpsc;
  use std::time::Duration;

  let (tx, rx) = mpsc::channel();
  std::thread::spawn(move || {
    let ok = (host, port)
      .to_socket_addrs()
      .is_ok_and(|mut it| it.next().is_some());
    let _ = tx.send(ok);
  });
  rx.recv_timeout(Duration::from_secs(3)).unwrap_or(false)
}

#[cfg(windows)]
fn collect() -> WindowsHealthSnapshot {
  use crate::platform::windows::wmi_diag;
  use std::net::{SocketAddr, TcpStream};
  use std::time::Duration;
  use sysinfo::{Disks, ProcessesToUpdate, System};

  let mut snap = WindowsHealthSnapshot::default();

  // 1. System drive free space %
  let disks = Disks::new_with_refreshed_list();
  let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
  for disk in disks.list() {
    let mount = disk.mount_point().to_string_lossy();
    if mount
      .to_ascii_uppercase()
      .starts_with(&sys_drive.to_ascii_uppercase())
      && disk.total_space() > 0
    {
      snap.system_drive_free_pct =
        Some((disk.available_space() as f64 / disk.total_space() as f64) * 100.0);
      break;
    }
  }

  // 2. User %TEMP% size (bounded, symlink/reparse-safe including root itself)
  let temp_dir = std::env::temp_dir();
  snap.temp_dir_bytes = bounded_dir_size(&temp_dir);

  // 3. Raw IP connectivity vs bounded DNS resolution
  let probes: [SocketAddr; 2] = [
    SocketAddr::from(([1, 1, 1, 1], 443)),
    SocketAddr::from(([8, 8, 8, 8], 443)),
  ];
  snap.raw_ip_reachable = probes
    .iter()
    .any(|addr| TcpStream::connect_timeout(addr, Duration::from_secs(2)).is_ok());
  if snap.raw_ip_reachable {
    snap.dns_resolves = dns_resolves_bounded("www.google.com", 443);
  }

  // 4. Critical auto-start Windows services unexpectedly stopped (direct SCM query)
  snap.dnscache_auto_stopped = is_auto_start_service_stopped("Dnscache");
  snap.spooler_auto_stopped = is_auto_start_service_stopped("Spooler");
  snap.defender_auto_stopped = is_auto_start_service_stopped("WinDefend");

  // 5. Runaway non-system processes (two short samples via sysinfo, normalized by
  // logical core count from `available_parallelism` so multi-core PCs don't false-positive).
  let mut sys = System::new();
  sys.refresh_processes(ProcessesToUpdate::All, true);
  std::thread::sleep(Duration::from_millis(200));
  sys.refresh_processes(ProcessesToUpdate::All, true);
  let cores = std::thread::available_parallelism()
    .map(std::num::NonZeroUsize::get)
    .unwrap_or(1) as f32;
  for proc_info in sys.processes().values() {
    let name = proc_info.name().to_string_lossy().to_string();
    let lower = name.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "system idle process" | "system" | "registry" | "memory compression" | "justfixit-agent.exe"
    ) {
      continue;
    }
    let normalized_cpu = proc_info.cpu_usage() / cores;
    if normalized_cpu >= RUNAWAY_CPU_PCT {
      snap.runaway_processes.push((name, normalized_cpu));
    }
  }

  // 6. Best-effort WMI hardware diagnostics (PnP problem devices & GPU status).
  // Failures are logged and ignored so a degraded WMI repository never breaks
  // the rest of the Windows health check.
  match wmi_diag::get_problem_devices() {
    Ok(devices) => {
      snap.problem_pnp_devices = devices
        .into_iter()
        .filter(|d| d.present.unwrap_or(true))
        .filter_map(|d| {
          let code = d.config_manager_error_code.unwrap_or(0);
          if code == 0 {
            return None;
          }
          Some(PnpDeviceProblem {
            name: d
              .name
              .or_else(|| d.device_id.clone())
              .unwrap_or_else(|| "Unknown PnP device".to_string()),
            device_id: d.device_id,
            pnp_class: d.pnp_class,
            service: d.service,
            error_code: code,
          })
        })
        .collect();
    }
    Err(e) => {
      tracing::warn!(error = %e, "best-effort WMI get_problem_devices query failed");
    }
  }

  match wmi_diag::get_gpu_info() {
    Ok(gpus) => {
      snap.gpu_controllers = gpus
        .into_iter()
        .map(|g| GpuControllerStatus {
          name: g
            .name
            .unwrap_or_else(|| "Unknown Video Controller".to_string()),
          status: g.status.unwrap_or_default(),
          driver_version: g.driver_version,
        })
        .collect();
    }
    Err(e) => {
      tracing::warn!(error = %e, "best-effort WMI get_gpu_info query failed");
    }
  }

  // 7. Best-effort WMI Wi-Fi adapter + IP configuration diagnostics.
  let net_configs = match wmi_diag::get_network_config() {
    Ok(configs) => configs,
    Err(e) => {
      tracing::warn!(error = %e, "best-effort WMI get_network_config query failed");
      Vec::new()
    }
  };
  match wmi_diag::get_network_adapters() {
    Ok(adapters) => {
      snap.wifi_adapters = adapters
        .into_iter()
        .filter(|a| a.physical_adapter.unwrap_or(false))
        .filter_map(|a| {
          let name = a.name?;
          if !is_windows_wifi_adapter(&name) {
            return None;
          }
          let mac_lower = a.mac_address.as_deref().map(str::to_ascii_lowercase);
          let matched_cfg = net_configs.iter().find(|cfg| {
            let mac_match = mac_lower.as_deref().is_some_and(|m| {
              !m.is_empty()
                && cfg
                  .mac_address
                  .as_deref()
                  .is_some_and(|cm| cm.eq_ignore_ascii_case(m))
            });
            let desc_match = cfg
              .description
              .as_deref()
              .is_some_and(|d| d.eq_ignore_ascii_case(&name));
            mac_match || desc_match
          });
          Some(WindowsWifiAdapterStatus {
            name,
            physical_adapter: a.physical_adapter.unwrap_or(false),
            net_enabled: a.net_enabled.unwrap_or(false),
            net_connection_status: a.net_connection_status,
            ip_addresses: matched_cfg
              .and_then(|c| c.ip_address.clone())
              .unwrap_or_default(),
            ip_enabled: matched_cfg.and_then(|c| c.ip_enabled).unwrap_or(false),
            dhcp_enabled: matched_cfg.and_then(|c| c.dhcp_enabled).unwrap_or(false),
          })
        })
        .collect();
    }
    Err(e) => {
      tracing::warn!(error = %e, "best-effort WMI get_network_adapters query failed");
    }
  }

  snap
}

/// Run the Windows system health check.
pub fn outcome() -> CheckOutcome {
  #[cfg(windows)]
  {
    CheckOutcome::ran("process_health", analyze_windows_health(&collect()))
  }
  #[cfg(not(windows))]
  {
    CheckOutcome::unsupported("process_health")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn healthy_windows_snapshot_produces_no_issues() {
    let snap = WindowsHealthSnapshot {
      system_drive_free_pct: Some(45.0),
      temp_dir_bytes: 128 * 1024 * 1024,
      raw_ip_reachable: true,
      dns_resolves: true,
      dnscache_auto_stopped: false,
      spooler_auto_stopped: false,
      defender_auto_stopped: false,
      runaway_processes: vec![],
      problem_pnp_devices: vec![],
      gpu_controllers: vec![GpuControllerStatus {
        name: "NVIDIA GeForce RTX 4060".into(),
        status: "OK".into(),
        driver_version: Some("32.0.15.6636".into()),
      }],
      wifi_adapters: vec![WindowsWifiAdapterStatus {
        name: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
        physical_adapter: true,
        net_enabled: true,
        net_connection_status: Some(2),
        ip_addresses: vec!["192.168.1.42".into()],
        ip_enabled: true,
        dhcp_enabled: true,
      }],
    };
    assert_eq!(analyze_windows_health(&snap).len(), 0);
  }

  #[test]
  fn offline_machine_does_not_false_positive_on_dns() {
    let snap = WindowsHealthSnapshot {
      system_drive_free_pct: Some(50.0),
      raw_ip_reachable: false,
      dns_resolves: false,
      ..WindowsHealthSnapshot::default()
    };
    assert_eq!(analyze_windows_health(&snap).len(), 0);
  }

  #[test]
  fn low_disk_and_temp_bloat_map_to_temp_cleanup_package() {
    let snap = WindowsHealthSnapshot {
      system_drive_free_pct: Some(4.2),
      temp_dir_bytes: 3 * 1024 * 1024 * 1024,
      ..WindowsHealthSnapshot::default()
    };
    let issues = analyze_windows_health(&snap);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "win-temp-disk-pressure");
    assert_eq!(issues[0].severity, 0);
    assert_eq!(
      issues[0].fix_package_id.as_deref(),
      Some("com.generic.temp-files.cleanup")
    );
  }

  #[test]
  fn dns_failure_and_stopped_services_map_to_catalog_packages() {
    let snap = WindowsHealthSnapshot {
      system_drive_free_pct: Some(50.0),
      raw_ip_reachable: true,
      dns_resolves: false,
      dnscache_auto_stopped: false,
      spooler_auto_stopped: true,
      defender_auto_stopped: true,
      runaway_processes: vec![("stuckapp.exe".into(), 96.5)],
      ..WindowsHealthSnapshot::default()
    };
    let issues = analyze_windows_health(&snap);
    assert!(issues.iter().any(|i| {
      i.id == "win-dns-resolution"
        && i.fix_package_id.as_deref() == Some("com.generic.dns-cache.flush")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "win-spooler-stopped"
        && i.fix_package_id.as_deref() == Some("com.generic.printer-spooler.fix")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "win-defender-stopped"
        && i.fix_package_id.as_deref() == Some("com.microsoft.defender.repair")
    }));
    assert!(
      issues
        .iter()
        .any(|i| { i.id == "win-runaway-stuckapp-exe" && i.fix_package_id.is_none() })
    );
  }

  #[test]
  fn wmi_pnp_problem_devices_ignore_disabled_code_22_and_classify_broken_devices() {
    let devices = vec![
      PnpDeviceProblem {
        name: "Disabled Webcam".into(),
        device_id: Some("USB\\VID_0001&PID_0002".into()),
        pnp_class: Some("Camera".into()),
        service: None,
        error_code: 22,
      },
      PnpDeviceProblem {
        name: "NVIDIA GeForce RTX 4060".into(),
        device_id: Some("PCI\\VEN_10DE&DEV_2882".into()),
        pnp_class: Some("Display".into()),
        service: Some("nvlddmkm".into()),
        error_code: 43,
      },
      PnpDeviceProblem {
        name: "Hyper-V Virtual Ethernet Adapter".into(),
        device_id: Some("ROOT\\VMS_VSMP\\0000".into()),
        pnp_class: Some("Net".into()),
        service: Some("wvms_mp".into()),
        error_code: 31,
      },
      PnpDeviceProblem {
        name: "Unknown PCI Serial Controller".into(),
        device_id: Some("PCI\\VEN_8086&DEV_0001".into()),
        pnp_class: Some("System".into()),
        service: None,
        error_code: 28,
      },
    ];

    let issues = analyze_pnp_problem_devices(&devices);
    assert_eq!(issues.len(), 3);
    assert!(issues.iter().any(|i| {
      i.id == "win-wmi-nvidia-pnp-error"
        && i.fix_package_id.as_deref() == Some("com.nvidia.driver.container-and-nvapi-repair")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "win-wmi-hyperv-vswitch-error"
        && i.fix_package_id.as_deref() == Some("com.microsoft.hyperv.vswitch-driver-repair")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "win-wmi-pnp-device-errors"
        && i.fix_package_id.is_none()
        && i.evidence.iter().all(|e| !e.contains("Disabled Webcam"))
    }));
  }

  #[test]
  fn wmi_gpu_controllers_flag_non_ok_status_and_map_nvidia() {
    let ok_only = vec![GpuControllerStatus {
      name: "Intel UHD Graphics".into(),
      status: "OK".into(),
      driver_version: Some("31.0.101.5186".into()),
    }];
    assert_eq!(analyze_gpu_controllers(&ok_only).len(), 0);

    let degraded_nvidia = vec![GpuControllerStatus {
      name: "NVIDIA GeForce RTX 4070".into(),
      status: "Error".into(),
      driver_version: Some("32.0.15.6636".into()),
    }];
    let issues = analyze_gpu_controllers(&degraded_nvidia);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "win-wmi-gpu-status");
    assert_eq!(
      issues[0].fix_package_id.as_deref(),
      Some("com.nvidia.driver.container-and-nvapi-repair")
    );
    assert!(issues[0].evidence[0].contains("status=Error"));

    let degraded_amd = vec![GpuControllerStatus {
      name: "AMD Radeon RX 7800 XT".into(),
      status: "Degraded".into(),
      driver_version: None,
    }];
    let amd_issues = analyze_gpu_controllers(&degraded_amd);
    assert_eq!(amd_issues.len(), 1);
    assert!(amd_issues[0].fix_package_id.is_none());
  }

  #[test]
  fn bare_tesla_rtx_and_unclassified_nvidia_audio_do_not_attach_nvidia_gpu_fix() {
    let devices = vec![
      PnpDeviceProblem {
        name: "Tesla USB Audio".into(),
        device_id: Some("USB\\VID_1234&PID_5678".into()),
        pnp_class: None,
        service: Some("usbaudio".into()),
        error_code: 43,
      },
      PnpDeviceProblem {
        name: "Realtek RTX Audio".into(),
        device_id: Some("HDAUDIO\\FUNC_01&VEN_10EC".into()),
        pnp_class: None,
        service: None,
        error_code: 10,
      },
      PnpDeviceProblem {
        name: "NVIDIA High Definition Audio".into(),
        device_id: Some("HDAUDIO\\FUNC_01&VEN_10DE".into()),
        pnp_class: None,
        service: Some("nvhda64v".into()),
        error_code: 43,
      },
    ];
    let pnp_issues = analyze_pnp_problem_devices(&devices);
    assert!(
      !pnp_issues
        .iter()
        .any(|i| i.id == "win-wmi-nvidia-pnp-error"),
      "non-GPU devices must not emit win-wmi-nvidia-pnp-error: {pnp_issues:?}"
    );
    assert!(
      pnp_issues
        .iter()
        .any(|i| { i.id == "win-wmi-pnp-device-errors" && i.fix_package_id.is_none() })
    );

    // Unclassified NVIDIA GPU WITH PCI\VEN_10DE still maps to NVIDIA repair.
    let unclassified_gpu = vec![PnpDeviceProblem {
      name: "Video Controller (VGA Compatible)".into(),
      device_id: Some("PCI\\VEN_10DE&DEV_2786".into()),
      pnp_class: None,
      service: None,
      error_code: 43,
    }];
    let gpu_issues = analyze_pnp_problem_devices(&unclassified_gpu);
    assert!(gpu_issues.iter().any(|i| {
      i.id == "win-wmi-nvidia-pnp-error"
        && i.fix_package_id.as_deref() == Some("com.nvidia.driver.container-and-nvapi-repair")
    }));
  }

  #[test]
  fn wifi_detector_flags_apipa_missing_ip_and_disconnected_media_and_avoids_false_positives() {
    // 1. Connected physical Wi-Fi stuck on APIPA 169.254.x.x -> maps to com.generic.wifi-connectivity.fix
    let apipa_adapters = vec![WindowsWifiAdapterStatus {
      name: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
      physical_adapter: true,
      net_enabled: true,
      net_connection_status: Some(2),
      ip_addresses: vec!["169.254.44.18".into(), "fe80::1".into()],
      ip_enabled: true,
      dhcp_enabled: true,
    }];
    let apipa_issues = analyze_windows_wifi(&apipa_adapters, false);
    assert_eq!(apipa_issues.len(), 1);
    assert_eq!(apipa_issues[0].id, "win-wifi-connectivity");
    assert_eq!(
      apipa_issues[0].fix_package_id.as_deref(),
      Some("com.generic.wifi-connectivity.fix")
    );
    assert!(apipa_issues[0].evidence[0].contains("169.254.44.18"));

    // 2. Enabled Wi-Fi with disconnected media state (7) when no other uplink works -> flagged
    let media_disc = vec![WindowsWifiAdapterStatus {
      name: "Realtek 8822CE Wireless LAN 802.11ac PCI-E NIC".into(),
      physical_adapter: true,
      net_enabled: true,
      net_connection_status: Some(7),
      ip_addresses: vec![],
      ip_enabled: false,
      dhcp_enabled: true,
    }];
    let disc_issues = analyze_windows_wifi(&media_disc, false);
    assert_eq!(disc_issues.len(), 1);
    assert_eq!(
      disc_issues[0].fix_package_id.as_deref(),
      Some("com.generic.wifi-connectivity.fix")
    );
    assert!(disc_issues[0].evidence[0].contains("Media disconnected (7)"));

    // 3. Same media-disconnected Wi-Fi when wired Ethernet is healthy (raw_ip_reachable=true) -> NO false positive
    assert_eq!(analyze_windows_wifi(&media_disc, true).len(), 0);

    // 4. Intentionally disabled Wi-Fi (net_enabled=false or status=5), virtual Wi-Fi Direct, and Bluetooth -> ignored
    let non_faults = vec![
      WindowsWifiAdapterStatus {
        name: "Intel(R) Wi-Fi 6 AX200".into(),
        physical_adapter: true,
        net_enabled: false,
        net_connection_status: Some(5),
        ip_addresses: vec![],
        ip_enabled: false,
        dhcp_enabled: true,
      },
      WindowsWifiAdapterStatus {
        name: "Microsoft Wi-Fi Direct Virtual Adapter".into(),
        physical_adapter: true,
        net_enabled: true,
        net_connection_status: Some(7),
        ip_addresses: vec![],
        ip_enabled: false,
        dhcp_enabled: false,
      },
      WindowsWifiAdapterStatus {
        name: "Bluetooth Device (Personal Area Network)".into(),
        physical_adapter: true,
        net_enabled: true,
        net_connection_status: Some(7),
        ip_addresses: vec![],
        ip_enabled: false,
        dhcp_enabled: true,
      },
    ];
    assert_eq!(analyze_windows_wifi(&non_faults, false).len(), 0);

    // 5. Wired into analyze_windows_health end-to-end
    let snap = WindowsHealthSnapshot {
      system_drive_free_pct: Some(50.0),
      raw_ip_reachable: false,
      wifi_adapters: apipa_adapters,
      ..WindowsHealthSnapshot::default()
    };
    let all_issues = analyze_windows_health(&snap);
    assert!(all_issues.iter().any(|i| {
      i.id == "win-wifi-connectivity"
        && i.fix_package_id.as_deref() == Some("com.generic.wifi-connectivity.fix")
    }));
  }
}
