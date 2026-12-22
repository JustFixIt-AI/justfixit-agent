//! Individual scanner checks — each finds a specific class of breakage.
//!
//! Rules:
//! - Only report things that are ACTUALLY BROKEN
//! - If there's no error, it's not a problem
//! - Never flag configuration preferences as problems

pub mod app_logs;
pub mod browser_extensions;
pub mod browser_notifications;
#[cfg(target_os = "macos")]
pub mod crash_reports;
pub mod event_log;
pub mod hardware_peripherals;
#[cfg(target_os = "macos")]
pub mod launch_agents;
pub mod linux_health;
pub mod linux_journal;
#[cfg(target_os = "macos")]
pub mod log_errors;
pub mod macos_health;
pub mod malware_indicators;
pub mod persistence_audit;
pub mod plist_xml;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod process_health;
pub mod pup_and_bloatware;
pub mod shortcut_hijack;
pub mod startup_items_windows;
pub mod wer_crashes;
pub mod windows_health;

use super::Issue;

#[derive(Debug, Clone, PartialEq)]
pub enum CheckStatus {
  Ran,
  Unsupported,
  Error(String),
}

#[derive(Debug, Clone)]
pub struct CheckOutcome {
  pub name: &'static str,
  pub status: CheckStatus,
  pub issues: Vec<Issue>,
}

impl CheckOutcome {
  pub fn ran(name: &'static str, issues: Vec<Issue>) -> Self {
    Self {
      name,
      status: CheckStatus::Ran,
      issues,
    }
  }
  pub fn unsupported(name: &'static str) -> Self {
    Self {
      name,
      status: CheckStatus::Unsupported,
      issues: Vec::new(),
    }
  }
  pub fn error(name: &'static str, msg: impl Into<String>) -> Self {
    Self {
      name,
      status: CheckStatus::Error(msg.into()),
      issues: Vec::new(),
    }
  }
}

fn crash_reports_outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("crash_reports", crash_reports::check())
  }
  #[cfg(windows)]
  {
    wer_crashes::outcome()
  }
  #[cfg(not(any(target_os = "macos", windows)))]
  {
    CheckOutcome::unsupported("crash_reports")
  }
}

fn log_errors_outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("log_errors", log_errors::check())
  }
  #[cfg(windows)]
  {
    event_log::outcome()
  }
  #[cfg(target_os = "linux")]
  {
    linux_journal::outcome()
  }
  #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
  {
    CheckOutcome::unsupported("log_errors")
  }
}

fn startup_outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("launch_agents", launch_agents::check())
  }
  #[cfg(windows)]
  {
    startup_items_windows::outcome()
  }
  #[cfg(not(any(target_os = "macos", windows)))]
  {
    CheckOutcome::unsupported("launch_agents")
  }
}

fn process_health_outcome() -> CheckOutcome {
  #[cfg(any(target_os = "macos", target_os = "linux"))]
  {
    CheckOutcome::ran("process_health", process_health::check())
  }
  #[cfg(windows)]
  {
    windows_health::outcome()
  }
  #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
  {
    CheckOutcome::unsupported("process_health")
  }
}

pub fn run_all_outcomes() -> Vec<CheckOutcome> {
  vec![
    crash_reports_outcome(),
    log_errors_outcome(),
    startup_outcome(),
    CheckOutcome::ran("browser_extensions", browser_extensions::check()),
    CheckOutcome::ran("browser_notifications", browser_notifications::check()),
    process_health_outcome(),
    macos_health::outcome(),
    #[cfg(target_os = "linux")]
    linux_health::outcome(),
    hardware_peripherals::outcome(),
    CheckOutcome::ran("malware_indicators", malware_indicators::check()),
    pup_and_bloatware::outcome(),
    persistence_audit::outcome(),
    app_logs::outcome(),
    #[cfg(target_os = "windows")]
    shortcut_hijack::outcome(),
  ]
}

pub fn run_category_outcomes(category: &str) -> Vec<CheckOutcome> {
  match category {
    "crashes" | "stability" => vec![crash_reports_outcome()],
    "errors" | "logs" => {
      #[cfg(target_os = "linux")]
      {
        vec![
          log_errors_outcome(),
          app_logs::outcome(),
          linux_health::outcome(),
        ]
      }
      #[cfg(not(target_os = "linux"))]
      {
        vec![log_errors_outcome(), app_logs::outcome()]
      }
    }
    "startup" | "unwanted" => vec![startup_outcome(), persistence_audit::outcome()],
    "cleaner" | "pup" | "bloatware" | "junk" | "storage" => {
      #[cfg(target_os = "linux")]
      {
        vec![pup_and_bloatware::outcome(), linux_health::outcome()]
      }
      #[cfg(not(target_os = "linux"))]
      {
        vec![pup_and_bloatware::outcome()]
      }
    }
    "browser" | "popups" | "notifications" => {
      #[cfg(target_os = "windows")]
      {
        vec![
          CheckOutcome::ran("browser_extensions", browser_extensions::check()),
          CheckOutcome::ran("browser_notifications", browser_notifications::check()),
          shortcut_hijack::outcome(),
        ]
      }
      #[cfg(not(target_os = "windows"))]
      {
        vec![
          CheckOutcome::ran("browser_extensions", browser_extensions::check()),
          CheckOutcome::ran("browser_notifications", browser_notifications::check()),
        ]
      }
    }
    "performance" | "slow" => {
      #[cfg(target_os = "macos")]
      {
        vec![
          process_health_outcome(),
          macos_health::outcome(),
          pup_and_bloatware::outcome(),
        ]
      }
      #[cfg(target_os = "linux")]
      {
        vec![
          process_health_outcome(),
          linux_health::outcome(),
          pup_and_bloatware::outcome(),
        ]
      }
      #[cfg(not(any(target_os = "macos", target_os = "linux")))]
      {
        vec![process_health_outcome(), pup_and_bloatware::outcome()]
      }
    }
    "network" | "wifi" | "internet" | "dns" => {
      #[cfg(target_os = "macos")]
      {
        vec![macos_health::outcome(), persistence_audit::outcome()]
      }
      #[cfg(windows)]
      {
        vec![
          windows_health::outcome(),
          event_log::outcome(),
          persistence_audit::outcome(),
        ]
      }
      #[cfg(target_os = "linux")]
      {
        vec![linux_health::outcome(), persistence_audit::outcome()]
      }
      #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
      {
        vec![
          CheckOutcome::unsupported("network_health"),
          persistence_audit::outcome(),
        ]
      }
    }
    "hardware" | "peripherals" | "bluetooth" | "audio" | "sound" | "display" | "graphics"
    | "gpu" => {
      vec![hardware_peripherals::outcome()]
    }
    "malware" | "security" => {
      #[cfg(windows)]
      {
        vec![
          CheckOutcome::ran("malware_indicators", malware_indicators::check()),
          pup_and_bloatware::outcome(),
          persistence_audit::outcome(),
          CheckOutcome::ran("browser_notifications", browser_notifications::check()),
          shortcut_hijack::outcome(),
          windows_health::outcome(),
          event_log::outcome(),
        ]
      }
      #[cfg(not(windows))]
      {
        vec![
          CheckOutcome::ran("malware_indicators", malware_indicators::check()),
          pup_and_bloatware::outcome(),
          persistence_audit::outcome(),
          CheckOutcome::ran("browser_notifications", browser_notifications::check()),
        ]
      }
    }
    _ => run_all_outcomes(),
  }
}

/// Determine whether a Windows PnP device or display controller represents an
/// NVIDIA GPU display adapter.
///
/// # Matching rules
/// - Non-display PnP classes (`Some(class)` other than `"Display"`) always
///   return `false` so companion devices (such as NVIDIA High Definition Audio
///   or USB-C controllers) are excluded.
/// - When `pnp_class` is `None`, hardware or driver proof (`PCI\VEN_10DE` in
///   `device_id`, or `nvlddmkm` / `nvdisplay` in `service`) is required.
/// - When `pnp_class` is `Some("Display")`, hardware/driver proof or explicit
///   NVIDIA GPU family names (`"nvidia"`, `"geforce"`, `"quadro"`) match.
///   Bare `"tesla"` and `"rtx"` substrings are intentionally excluded so
///   unrelated peripherals never false-positive.
pub fn is_nvidia_gpu_device(
  name: &str,
  device_id: Option<&str>,
  pnp_class: Option<&str>,
  service: Option<&str>,
) -> bool {
  let id = device_id.unwrap_or_default().to_ascii_lowercase();
  let svc = service.unwrap_or_default().to_ascii_lowercase();
  let has_pci_or_driver =
    id.contains(r"pci\ven_10de") || svc.contains("nvlddmkm") || svc.contains("nvdisplay");

  match pnp_class {
    Some(class) if class.eq_ignore_ascii_case("Display") => {
      let n = name.to_ascii_lowercase();
      has_pci_or_driver || n.contains("nvidia") || n.contains("geforce") || n.contains("quadro")
    }
    Some(_) => false,
    None => has_pci_or_driver,
  }
}

#[cfg(test)]
mod tests {
  use super::is_nvidia_gpu_device;

  #[test]
  fn nvidia_gpu_device_requires_pci_or_driver_when_class_none_and_rejects_bare_tesla_rtx() {
    // Missing pnp_class requires PCI\VEN_10DE or nvlddmkm/nvdisplay.
    assert!(is_nvidia_gpu_device(
      "Video Controller",
      Some(r"PCI\VEN_10DE&DEV_2882"),
      None,
      None,
    ));
    assert!(is_nvidia_gpu_device(
      "Unknown Display",
      None,
      None,
      Some("nvlddmkm"),
    ));
    assert!(is_nvidia_gpu_device(
      "NVIDIA Display Container",
      None,
      None,
      Some("NVDisplay.ContainerLocalSystem"),
    ));
    assert!(!is_nvidia_gpu_device(
      "NVIDIA High Definition Audio",
      Some(r"HDAUDIO\FUNC_01&VEN_10DE"),
      None,
      Some("nvhda64v"),
    ));

    // Bare "tesla" or "rtx" substrings must NEVER match even with Display class or None.
    assert!(!is_nvidia_gpu_device(
      "Tesla USB Audio",
      Some(r"USB\VID_1234&PID_5678"),
      None,
      Some("usbaudio"),
    ));
    assert!(!is_nvidia_gpu_device(
      "Tesla USB Audio",
      Some(r"USB\VID_1234&PID_5678"),
      Some("Display"),
      None,
    ));
    assert!(!is_nvidia_gpu_device(
      "Realtek RTX Audio Adapter",
      Some(r"HDAUDIO\FUNC_01&VEN_10EC"),
      Some("Display"),
      None,
    ));

    // Non-Display PnP classes must be rejected even with NVIDIA in name.
    assert!(!is_nvidia_gpu_device(
      "NVIDIA High Definition Audio",
      Some(r"PCI\VEN_10DE&DEV_22BE"),
      Some("MEDIA"),
      Some("nvhda64v"),
    ));

    // Genuine Display-class NVIDIA cards match.
    assert!(is_nvidia_gpu_device(
      "NVIDIA GeForce RTX 4070",
      None,
      Some("Display"),
      None,
    ));
    assert!(is_nvidia_gpu_device(
      "Quadro P4000",
      None,
      Some("Display"),
      None,
    ));
  }
}
