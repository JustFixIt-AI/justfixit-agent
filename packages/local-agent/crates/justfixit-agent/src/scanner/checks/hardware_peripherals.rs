//! Cross-platform native hardware peripheral health detectors covering
//! Bluetooth, Audio/Sound, and Display/Graphics across Windows, macOS, and Linux.
//!
//! Design invariants:
//! - **Zero shell execution:** Every native probe uses direct OS APIs (Win32 SCM
//!   and COM/WMI on Windows; `/sys` and `/proc` reads on Linux) or bounded,
//!   argv-only read-only system utilities at absolute trusted paths on macOS and
//!   Linux.
//! - **Zero false positives on healthy or headless systems:** Missing hardware
//!   (e.g., a headless CI server without a Bluetooth radio, sound card, or
//!   connected monitor) and intentional user toggles (e.g., Device Manager
//!   Code 22 disabled devices, macOS Bluetooth `attrib_off`, Linux rfkill
//!   user soft-block when `bluetooth.service` is healthy, or root/SSH sessions
//!   without a user desktop runtime) are never reported as breakage. Only
//!   concrete fault states are emitted (stopped auto-start service while
//!   hardware exists, non-zero non-disabled PnP error codes, crashed daemon,
//!   missing Bluetooth transport, failed/unreachable desktop audio server,
//!   unbound physical GPU, or software-rendering / low-resolution fallback).
//! - **Pure cross-platform analysis:** All parsing and classification logic is
//!   pure Rust and unit-tested on every OS regardless of compile target.

use crate::scanner::Issue;
use crate::scanner::checks::windows_health::PnpDeviceProblem;
use crate::scanner::checks::{CheckOutcome, is_nvidia_gpu_device};

/// Default per-probe wall-clock timeout in seconds for read-only subprocesses.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 6;

/// Default maximum stdout bytes captured from any single read-only probe (1 MiB).
pub const DEFAULT_MAX_PROBE_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default maximum evidence strings attached to a single peripheral issue.
pub const DEFAULT_MAX_EVIDENCE_ITEMS: usize = 5;

/// Default minimum healthy display horizontal resolution (pixels).
/// Values strictly below both width and height floors (e.g. `640 x 480`)
/// indicate a safe-mode / fallback display driver state.
pub const DEFAULT_MIN_HEALTHY_DISPLAY_WIDTH: u32 = 800;

/// Default minimum healthy display vertical resolution (pixels).
pub const DEFAULT_MIN_HEALTHY_DISPLAY_HEIGHT: u32 = 600;

/// Win32 Config Manager error code for a device intentionally disabled in
/// Device Manager (`CM_PROB_DISABLED`). Excluded across Bluetooth, Audio, and
/// Display adapters so intentionally disabled hardware (e.g., a disabled iGPU
/// or secondary audio device) is never flagged as a driver error.
const CM_PROB_DISABLED: u32 = 22;

/// Validated configuration bounds for [`hardware_peripherals`] probes and
/// analyzers. Every timeout, output cap, and resolution floor is validated
/// fail-closed before use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwarePeripheralsConfig {
  /// Wall-clock timeout in seconds for each bounded read-only probe command.
  pub probe_timeout_secs: u64,
  /// Maximum stdout bytes read from any single read-only probe command.
  pub max_probe_output_bytes: usize,
  /// Maximum number of evidence entries attached per emitted [`Issue`].
  pub max_evidence_items: usize,
  /// Minimum healthy display width in pixels before flagging low-res fallback.
  pub min_healthy_display_width: u32,
  /// Minimum healthy display height in pixels before flagging low-res fallback.
  pub min_healthy_display_height: u32,
}

impl Default for HardwarePeripheralsConfig {
  fn default() -> Self {
    Self {
      probe_timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
      max_probe_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
      max_evidence_items: DEFAULT_MAX_EVIDENCE_ITEMS,
      min_healthy_display_width: DEFAULT_MIN_HEALTHY_DISPLAY_WIDTH,
      min_healthy_display_height: DEFAULT_MIN_HEALTHY_DISPLAY_HEIGHT,
    }
  }
}

impl HardwarePeripheralsConfig {
  /// Validate all configuration bounds fail-closed.
  ///
  /// Returns an error string describing the out-of-range field when any limit
  /// falls outside safe operational ceilings.
  pub fn validate(&self) -> Result<(), String> {
    if self.probe_timeout_secs == 0 || self.probe_timeout_secs > 60 {
      return Err(format!(
        "probe_timeout_secs {} out of allowed range [1, 60]",
        self.probe_timeout_secs
      ));
    }
    if self.max_probe_output_bytes < 4096 || self.max_probe_output_bytes > 16 * 1024 * 1024 {
      return Err(format!(
        "max_probe_output_bytes {} out of allowed range [4096, 16777216]",
        self.max_probe_output_bytes
      ));
    }
    if self.max_evidence_items == 0 || self.max_evidence_items > 32 {
      return Err(format!(
        "max_evidence_items {} out of allowed range [1, 32]",
        self.max_evidence_items
      ));
    }
    if self.min_healthy_display_width < 320 || self.min_healthy_display_width > 1920 {
      return Err(format!(
        "min_healthy_display_width {} out of allowed range [320, 1920]",
        self.min_healthy_display_width
      ));
    }
    if self.min_healthy_display_height < 240 || self.min_healthy_display_height > 1080 {
      return Err(format!(
        "min_healthy_display_height {} out of allowed range [240, 1080]",
        self.min_healthy_display_height
      ));
    }
    Ok(())
  }
}

// ---------------------------------------------------------------------------
// Windows data structures & pure analyzer
// ---------------------------------------------------------------------------

/// Normalized Windows Service Control Manager start type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsServiceStartType {
  AutoStart,
  OnDemand,
  Disabled,
  Other,
}

/// Point-in-time state of a single Windows service queried via Win32 SCM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsServiceStatus {
  /// Windows service key name (e.g., `bthserv`, `Audiosrv`).
  pub name: String,
  /// Configured SCM start mode.
  pub start_type: WindowsServiceStartType,
  /// `true` when the service is currently in `Running` state.
  pub running: bool,
}

impl WindowsServiceStatus {
  /// Returns `true` when the service is configured `AUTO_START` yet stopped.
  pub fn is_auto_stopped(&self) -> bool {
    self.start_type == WindowsServiceStartType::AutoStart && !self.running
  }
}

/// Point-in-time Windows peripheral observations collected natively via Win32
/// SCM and COM/WMI without spawning any shell or subprocess.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsPeripheralsSnapshot {
  /// `true` when at least one present Bluetooth PnP device was observed.
  pub has_bluetooth_hardware: bool,
  /// `true` when at least one audio/sound device was observed.
  pub has_audio_hardware: bool,
  /// State of the Windows Bluetooth Support Service (`bthserv`), if installed.
  pub bthserv: Option<WindowsServiceStatus>,
  /// State of the Windows Audio service (`Audiosrv`), if installed.
  pub audiosrv: Option<WindowsServiceStatus>,
  /// State of the Windows Audio Endpoint Builder service (`AudioEndpointBuilder`),
  /// if installed.
  pub audio_endpoint_builder: Option<WindowsServiceStatus>,
  /// Present PnP devices reporting a non-zero `ConfigManagerErrorCode`.
  pub problem_pnp_devices: Vec<PnpDeviceProblem>,
  /// Display/GPU kernel or container driver services that are installed for an
  /// active adapter yet unexpectedly stopped (e.g., `nvlddmkm`, `amdkmdag`).
  pub stopped_display_driver_services: Vec<String>,
}

fn is_windows_bluetooth_pnp(dev: &PnpDeviceProblem) -> bool {
  if dev
    .pnp_class
    .as_deref()
    .is_some_and(|c| c.eq_ignore_ascii_case("Bluetooth"))
  {
    return true;
  }
  let name = dev.name.to_ascii_lowercase();
  let svc = dev
    .service
    .as_deref()
    .unwrap_or_default()
    .to_ascii_lowercase();
  name.contains("bluetooth")
    || svc == "bthusb"
    || svc == "bthport"
    || svc == "bthpan"
    || svc == "ibtusb"
    || svc == "rfcomm"
}

fn is_windows_audio_pnp(dev: &PnpDeviceProblem) -> bool {
  if dev.pnp_class.as_deref().is_some_and(|c| {
    c.eq_ignore_ascii_case("AudioEndpoint")
      || c.eq_ignore_ascii_case("MEDIA")
      || c.eq_ignore_ascii_case("Sound")
  }) {
    // Exclude non-audio cameras/capture devices that also sit under MEDIA.
    let name = dev.name.to_ascii_lowercase();
    if name.contains("camera") || name.contains("webcam") || name.contains("video capture") {
      return false;
    }
    return true;
  }
  let name = dev.name.to_ascii_lowercase();
  let svc = dev
    .service
    .as_deref()
    .unwrap_or_default()
    .to_ascii_lowercase();
  name.contains("high definition audio")
    || name.contains("realtek audio")
    || svc == "hdaudbus"
    || svc == "hdaudio"
    || svc == "usbaudio"
}

fn is_windows_display_pnp(dev: &PnpDeviceProblem) -> bool {
  dev
    .pnp_class
    .as_deref()
    .is_some_and(|c| c.eq_ignore_ascii_case("Display"))
}

/// Pure analyzer converting a [`WindowsPeripheralsSnapshot`] into actionable
/// Bluetooth (`bt-*`), Audio (`audio-*`), and Display (`display-*`) [`Issue`]s.
///
/// Zero-false-positive guarantees:
/// - Headless servers or VMs without Bluetooth/Audio hardware produce no service
///   warnings even when `bthserv` or `Audiosrv` are stopped or manual.
/// - `bthserv` in Windows' default `OnDemand` (Manual Trigger Start) + stopped
///   state is never flagged unless a Bluetooth PnP error is also present.
/// - Bluetooth, Audio, and Display PnP devices intentionally disabled
///   (`Code 22`, `CM_PROB_DISABLED`) are ignored; non-zero driver/hardware
///   error codes (such as `Code 43`, `Code 31`, `Code 10`) are flagged.
pub fn analyze_windows_peripherals(
  snapshot: &WindowsPeripheralsSnapshot,
  cfg: &HardwarePeripheralsConfig,
) -> Vec<Issue> {
  let max_evidence = cfg.max_evidence_items.max(1);
  let mut issues = Vec::new();

  // 1. Windows Bluetooth: PnP error devices + bthserv service state.
  let bt_pnp_errors: Vec<&PnpDeviceProblem> = snapshot
    .problem_pnp_devices
    .iter()
    .filter(|d| {
      d.error_code != 0 && d.error_code != CM_PROB_DISABLED && is_windows_bluetooth_pnp(d)
    })
    .collect();

  if !bt_pnp_errors.is_empty() {
    let evidence: Vec<String> = bt_pnp_errors
      .iter()
      .take(max_evidence)
      .map(|d| format!("{} (ConfigManagerErrorCode={})", d.name, d.error_code))
      .collect();
    issues.push(Issue {
      id: "bt-windows-pnp-error".into(),
      title: "Windows Bluetooth adapter is reporting a hardware/driver error".into(),
      description: format!(
        "Windows Device Manager reported {} Bluetooth device(s) with a non-zero ConfigManagerErrorCode. Restarting the Bluetooth Support Service (bthserv) or resetting the adapter can restore pairing.",
        bt_pnp_errors.len()
      ),
      severity: 1,
      category: "bluetooth".into(),
      fix_package_id: Some("com.generic.windows-bluetooth.fix".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  if snapshot.has_bluetooth_hardware
    && let Some(bthserv) = &snapshot.bthserv
    && bthserv.is_auto_stopped()
  {
    issues.push(Issue {
      id: "bt-windows-service-stopped".into(),
      title: "Windows Bluetooth Support Service (bthserv) is stopped".into(),
      description: "Bluetooth hardware is present and bthserv is configured for automatic startup, but the service is currently stopped. Restarting bthserv restores Bluetooth connectivity and pairing.".into(),
      severity: 1,
      category: "bluetooth".into(),
      fix_package_id: Some("com.generic.windows-bluetooth.fix".into()),
      evidence: vec!["Service 'bthserv' is AUTO_START but currently STOPPED".into()],
      local_details: Vec::new(),
    });
  }

  // 2. Windows Audio: Audiosrv / AudioEndpointBuilder services + PnP audio errors.
  let mut stopped_audio_services = Vec::new();
  if snapshot.has_audio_hardware {
    if let Some(svc) = &snapshot.audiosrv
      && svc.is_auto_stopped()
    {
      stopped_audio_services.push("Audiosrv (Windows Audio) is AUTO_START but STOPPED".to_string());
    }
    if let Some(svc) = &snapshot.audio_endpoint_builder
      && svc.is_auto_stopped()
    {
      stopped_audio_services.push(
        "AudioEndpointBuilder (Windows Audio Endpoint Builder) is AUTO_START but STOPPED"
          .to_string(),
      );
    }
  }
  if !stopped_audio_services.is_empty() {
    issues.push(Issue {
      id: "audio-windows-service-stopped".into(),
      title: "Windows Audio service is stopped".into(),
      description: "One or more required Windows Audio services are configured for automatic startup but currently stopped, preventing sound playback and recording.".into(),
      severity: 1,
      category: "audio".into(),
      fix_package_id: Some("com.generic.windows-audio.fix".into()),
      evidence: stopped_audio_services
        .into_iter()
        .take(max_evidence)
        .collect(),
      local_details: Vec::new(),
    });
  }

  let audio_pnp_errors: Vec<&PnpDeviceProblem> = snapshot
    .problem_pnp_devices
    .iter()
    .filter(|d| d.error_code != 0 && d.error_code != CM_PROB_DISABLED && is_windows_audio_pnp(d))
    .collect();
  if !audio_pnp_errors.is_empty() {
    let evidence: Vec<String> = audio_pnp_errors
      .iter()
      .take(max_evidence)
      .map(|d| format!("{} (ConfigManagerErrorCode={})", d.name, d.error_code))
      .collect();
    issues.push(Issue {
      id: "audio-windows-pnp-error".into(),
      title: "Windows audio device is reporting a driver error".into(),
      description: format!(
        "Windows Device Manager reported {} audio device(s) in an error state. Restarting the Windows Audio subsystem can recover stuck audio endpoints.",
        audio_pnp_errors.len()
      ),
      severity: 1,
      category: "audio".into(),
      fix_package_id: Some("com.generic.windows-audio.fix".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  // 3. Windows Display: PnP Display class error codes (e.g. Code 43 / Code 31,
  //    excluding Code 22 intentionally disabled in Device Manager) and stopped
  //    display driver services.
  let display_pnp_errors: Vec<&PnpDeviceProblem> = snapshot
    .problem_pnp_devices
    .iter()
    .filter(|d| d.error_code != 0 && d.error_code != CM_PROB_DISABLED && is_windows_display_pnp(d))
    .collect();
  if !display_pnp_errors.is_empty() {
    let has_nvidia = display_pnp_errors.iter().any(|d| {
      is_nvidia_gpu_device(
        &d.name,
        d.device_id.as_deref(),
        d.pnp_class.as_deref(),
        d.service.as_deref(),
      )
    });
    let evidence: Vec<String> = display_pnp_errors
      .iter()
      .take(max_evidence)
      .map(|d| {
        let code_note = match d.error_code {
          31 => "Code 31: driver load failed",
          43 => "Code 43: device reported problems",
          _ => "driver/hardware error",
        };
        format!(
          "{} (ConfigManagerErrorCode={}, {})",
          d.name, d.error_code, code_note
        )
      })
      .collect();
    issues.push(Issue {
      id: "display-windows-pnp-error".into(),
      title: "Windows display adapter is reporting a GPU driver error".into(),
      description: format!(
        "Windows Device Manager reported {} display adapter(s) with a non-zero error code (such as Code 43 or Code 31), which can disable GPU acceleration or cause low-resolution fallback.",
        display_pnp_errors.len()
      ),
      severity: 1,
      category: "display".into(),
      fix_package_id: if has_nvidia {
        Some("com.nvidia.driver.container-and-nvapi-repair".into())
      } else {
        None
      },
      evidence,
      local_details: Vec::new(),
    });
  }

  if !snapshot.stopped_display_driver_services.is_empty() {
    let has_nvidia = snapshot
      .stopped_display_driver_services
      .iter()
      .any(|s| is_nvidia_gpu_device(s, None, Some("Display"), Some(s)));
    let evidence: Vec<String> = snapshot
      .stopped_display_driver_services
      .iter()
      .take(max_evidence)
      .map(|svc| format!("Display driver service '{svc}' is stopped"))
      .collect();
    issues.push(Issue {
      id: "display-windows-driver-stopped".into(),
      title: "Windows display driver service is stopped".into(),
      description: "An installed display/GPU driver service is unexpectedly stopped, which can cause black screens, display artifacts, or missing hardware acceleration.".into(),
      severity: 1,
      category: "display".into(),
      fix_package_id: if has_nvidia {
        Some("com.nvidia.driver.container-and-nvapi-repair".into())
      } else {
        None
      },
      evidence,
      local_details: Vec::new(),
    });
  }

  issues
}

// ---------------------------------------------------------------------------
// macOS data structures, pure parsers & analyzer
// ---------------------------------------------------------------------------

/// Parsed Bluetooth controller summary from `system_profiler SPBluetoothDataType -json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosBluetoothInfo {
  /// `true` when `controller_properties` is present in `SPBluetoothDataType`.
  pub has_controller: bool,
  /// Raw `controller_state` (e.g., `attrib_on`, `attrib_off`, `attrib_unknown`).
  pub state: Option<String>,
  /// Raw `controller_transport` (e.g., `PCIe`, `USB`).
  pub transport: Option<String>,
  /// Raw `controller_address` (e.g., `84:2F:57:...` or `NULL`).
  pub address: Option<String>,
  /// Optional chipset identifier (`controller_chipset`).
  pub chipset: Option<String>,
}

/// Parsed CoreAudio summary from `system_profiler SPAudioDataType -json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosAudioInfo {
  /// Total CoreAudio device entries (`_items`) enumerated.
  pub total_devices: usize,
  /// Names of devices exposing at least one output channel (`coreaudio_device_output > 0`).
  pub output_devices: Vec<String>,
  /// `true` when at least one device is marked `coreaudio_default_audio_output_device = spaudio_yes`.
  pub has_default_output: bool,
}

/// Parsed single display entry under `SPDisplaysDataType[*].spdisplays_ndrvs[*]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosDisplayEntry {
  /// Human-readable display name (`_name`).
  pub name: String,
  /// `true` when the display is reported online (`spdisplays_online == spdisplays_yes`
  /// or omitted alongside a valid resolution).
  pub online: bool,
  /// Physical pixel resolution parsed from `_spdisplays_pixels` (e.g. `(3024, 1964)`).
  pub pixel_resolution: Option<(u32, u32)>,
  /// Logical UI resolution parsed from `_spdisplays_resolution` / `spdisplays_resolution`.
  pub logical_resolution: Option<(u32, u32)>,
}

/// Parsed single GPU entry from `SPDisplaysDataType[*]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosGpuEntry {
  /// GPU model name (`sppci_model` or `_name`).
  pub name: String,
  /// Metal family support string (`spdisplays_mtlgpufamilysupport` or `spdisplays_metal`).
  pub metal_support: Option<String>,
  /// Connected/configured displays reported under `spdisplays_ndrvs`.
  pub displays: Vec<MacosDisplayEntry>,
}

/// Parsed displays/GPUs payload from `system_profiler SPDisplaysDataType -json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosDisplaysInfo {
  /// Enumerated GPU entries.
  pub gpus: Vec<MacosGpuEntry>,
}

/// Point-in-time macOS peripheral observations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosPeripheralsSnapshot {
  /// `Some(true)` if `bluetoothd` was seen in `/bin/ps`, `Some(false)` if `/bin/ps`
  /// succeeded and `bluetoothd` was absent, `None` if `/bin/ps` could not be run.
  pub bluetoothd_running: Option<bool>,
  /// `Some(true)` if `coreaudiod` was seen in `/bin/ps`, `Some(false)` if absent.
  pub coreaudiod_running: Option<bool>,
  /// Parsed `system_profiler SPBluetoothDataType -json` result, if available.
  pub bluetooth: Option<MacosBluetoothInfo>,
  /// Parsed `system_profiler SPAudioDataType -json` result, if available.
  pub audio: Option<MacosAudioInfo>,
  /// Parsed `system_profiler SPDisplaysDataType -json` result, if available.
  pub displays: Option<MacosDisplaysInfo>,
}

/// Pure parser checking whether a daemon basename (e.g. `"bluetoothd"` or
/// `"coreaudiod"`) is present in `/bin/ps -eo comm` output.
pub fn parse_macos_daemon_running(ps_output: &str, daemon_basename: &str) -> bool {
  ps_output.lines().skip(1).any(|line| {
    let trimmed = line.trim();
    if trimmed.is_empty() {
      return false;
    }
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    base == daemon_basename
  })
}

/// Pure parser for `/usr/sbin/system_profiler SPBluetoothDataType -json`.
///
/// Returns `None` on invalid JSON or when `SPBluetoothDataType` is missing.
/// Returns `Some(MacosBluetoothInfo { has_controller: false, .. })` on empty
/// arrays or VMs without a Bluetooth controller.
pub fn parse_macos_bluetooth_json(json_str: &str) -> Option<MacosBluetoothInfo> {
  let root: serde_json::Value = serde_json::from_str(json_str).ok()?;
  let arr = root.get("SPBluetoothDataType")?.as_array()?;
  for item in arr {
    if let Some(props) = item
      .get("controller_properties")
      .and_then(|v| v.as_object())
    {
      let get_str = |key: &str| {
        props
          .get(key)
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty())
      };
      return Some(MacosBluetoothInfo {
        has_controller: true,
        state: get_str("controller_state"),
        transport: get_str("controller_transport"),
        address: get_str("controller_address"),
        chipset: get_str("controller_chipset"),
      });
    }
  }
  Some(MacosBluetoothInfo::default())
}

/// Pure parser for `/usr/sbin/system_profiler SPAudioDataType -json`.
///
/// Returns `None` on invalid JSON or when `SPAudioDataType` is missing.
pub fn parse_macos_audio_json(json_str: &str) -> Option<MacosAudioInfo> {
  let root: serde_json::Value = serde_json::from_str(json_str).ok()?;
  let arr = root.get("SPAudioDataType")?.as_array()?;
  let mut info = MacosAudioInfo::default();
  for section in arr {
    let Some(items) = section.get("_items").and_then(|v| v.as_array()) else {
      continue;
    };
    for dev in items {
      info.total_devices += 1;
      let output_channels = dev
        .get("coreaudio_device_output")
        .and_then(|v| {
          v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .unwrap_or(0);
      if output_channels > 0 {
        let name = dev
          .get("_name")
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty())
          .unwrap_or_else(|| "Unnamed Audio Output".to_string());
        info.output_devices.push(name);
      }
      if dev
        .get("coreaudio_default_audio_output_device")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("spaudio_yes") || s.eq_ignore_ascii_case("yes"))
      {
        info.has_default_output = true;
      }
    }
  }
  Some(info)
}

/// Parse a macOS display resolution string such as `"3024 x 1964"`,
/// `"1512 x 982 @ 120.00Hz"`, or `"640 x 480"` into `(width, height)`.
pub fn parse_resolution_pair(raw: &str) -> Option<(u32, u32)> {
  // Strip optional refresh rate / suffix after `@` or `(`.
  let head = raw.split(['@', '(']).next()?.trim();
  let mut parts = head.split(['x', 'X', '×']);
  let w_str = parts.next()?.trim();
  let h_str = parts.next()?.split_whitespace().next()?.trim();
  let w = w_str.parse::<u32>().ok()?;
  let h = h_str.parse::<u32>().ok()?;
  if w == 0 || h == 0 {
    return None;
  }
  Some((w, h))
}

/// Pure parser for `/usr/sbin/system_profiler SPDisplaysDataType -json`.
///
/// Returns `None` on invalid JSON or when `SPDisplaysDataType` is missing.
pub fn parse_macos_displays_json(json_str: &str) -> Option<MacosDisplaysInfo> {
  let root: serde_json::Value = serde_json::from_str(json_str).ok()?;
  let arr = root.get("SPDisplaysDataType")?.as_array()?;
  let mut gpus = Vec::new();
  for item in arr {
    let name = item
      .get("sppci_model")
      .or_else(|| item.get("_name"))
      .and_then(|v| v.as_str())
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty())
      .unwrap_or_else(|| "Unknown GPU".to_string());

    let metal_support = item
      .get("spdisplays_mtlgpufamilysupport")
      .or_else(|| item.get("spdisplays_metal"))
      .and_then(|v| v.as_str())
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());

    let mut displays = Vec::new();
    if let Some(ndrvs) = item.get("spdisplays_ndrvs").and_then(|v| v.as_array()) {
      for drv in ndrvs {
        let disp_name = drv
          .get("_name")
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty())
          .unwrap_or_else(|| "Unknown Display".to_string());

        let pixel_resolution = drv
          .get("_spdisplays_pixels")
          .and_then(|v| v.as_str())
          .and_then(parse_resolution_pair);

        let logical_resolution = drv
          .get("_spdisplays_resolution")
          .or_else(|| drv.get("spdisplays_resolution"))
          .and_then(|v| v.as_str())
          .and_then(parse_resolution_pair);

        let online = match drv.get("spdisplays_online").and_then(|v| v.as_str()) {
          Some(v) => v.eq_ignore_ascii_case("spdisplays_yes") || v.eq_ignore_ascii_case("yes"),
          None => pixel_resolution.is_some() || logical_resolution.is_some(),
        };

        displays.push(MacosDisplayEntry {
          name: disp_name,
          online,
          pixel_resolution,
          logical_resolution,
        });
      }
    }

    gpus.push(MacosGpuEntry {
      name,
      metal_support,
      displays,
    });
  }
  Some(MacosDisplaysInfo { gpus })
}

fn is_missing_or_null_transport(transport: Option<&str>) -> bool {
  match transport {
    None => true,
    Some(t) => {
      let lower = t.trim().to_ascii_lowercase();
      lower.is_empty()
        || matches!(
          lower.as_str(),
          "none" | "null" | "n/a" | "unknown" | "unavailable" | "attrib_unknown"
        )
    }
  }
}

fn is_null_bt_address(address: Option<&str>) -> bool {
  address.is_some_and(|a| {
    let lower = a.trim().to_ascii_lowercase();
    lower == "null" || lower == "00:00:00:00:00:00" || lower == "00-00-00-00-00-00"
  })
}

fn is_macos_bt_intentionally_off(state: Option<&str>) -> bool {
  state.is_some_and(|s| {
    let lower = s.trim().to_ascii_lowercase();
    lower == "attrib_off" || lower == "off"
  })
}

fn is_faulty_macos_bt_state(state: Option<&str>) -> bool {
  state.is_some_and(|s| {
    let lower = s.trim().to_ascii_lowercase();
    matches!(
      lower.as_str(),
      "attrib_unknown"
        | "attrib_error"
        | "attrib_unresponsive"
        | "attrib_unavailable"
        | "attrib_unsupported"
        | "unknown"
        | "error"
        | "unresponsive"
        | "unavailable"
        | "not available"
    )
  })
}

fn is_macos_software_gpu_fallback(gpu: &MacosGpuEntry) -> bool {
  let name_lower = gpu.name.to_ascii_lowercase();
  if name_lower.contains("software")
    || name_lower.contains("llvmpipe")
    || name_lower.contains("basic display")
    || name_lower.contains("vesa")
  {
    return true;
  }
  let has_online_display = gpu.displays.iter().any(|d| d.online);
  has_online_display
    && gpu.metal_support.as_deref().is_some_and(|m| {
      let lower = m.trim().to_ascii_lowercase();
      lower == "spdisplays_not_supported" || lower == "not supported" || lower == "none"
    })
}

/// Pure analyzer converting a [`MacosPeripheralsSnapshot`] into actionable
/// Bluetooth (`bt-*`), Audio (`audio-*`), and Display (`display-*`) [`Issue`]s.
///
/// Zero-false-positive guarantees:
/// - Headless Macs or VMs without a Bluetooth controller (`has_controller == false`)
///   or without attached displays (`spdisplays_ndrvs` empty) emit no false positives.
/// - Intentionally toggling Bluetooth Off (`attrib_off` while `bluetoothd` is
///   running and `controller_transport` is valid) is treated as user preference.
pub fn analyze_macos_peripherals(
  snapshot: &MacosPeripheralsSnapshot,
  cfg: &HardwarePeripheralsConfig,
) -> Vec<Issue> {
  let max_evidence = cfg.max_evidence_items.max(1);
  let mut issues = Vec::new();

  // 1. macOS Bluetooth: daemon health + controller/transport faults.
  if let Some(bt) = &snapshot.bluetooth
    && bt.has_controller
  {
    if snapshot.bluetoothd_running == Some(false) {
      issues.push(Issue {
        id: "bt-macos-daemon-stopped".into(),
        title: "macOS Bluetooth daemon (bluetoothd) is not running".into(),
        description: "A Bluetooth controller is present on this Mac, but the bluetoothd system daemon is not running. Restarting bluetoothd usually restores Bluetooth connectivity.".into(),
        severity: 1,
        category: "bluetooth".into(),
        fix_package_id: Some("com.justfixit.macos.network.fix-bluetooth".into()),
        evidence: vec!["Process 'bluetoothd' not found in active process table while Bluetooth controller is present".into()],
        local_details: Vec::new(),
      });
    }

    let intentionally_off = is_macos_bt_intentionally_off(bt.state.as_deref());
    // macOS legitimately reports `controller_address: "NULL"` when the user
    // has toggled Bluetooth Off (`attrib_off`); only treat a null address as a
    // hardware fault when Bluetooth is not intentionally turned off.
    let null_address_fault = !intentionally_off && is_null_bt_address(bt.address.as_deref());
    let transport_broken =
      is_missing_or_null_transport(bt.transport.as_deref()) || null_address_fault;
    let state_faulty = is_faulty_macos_bt_state(bt.state.as_deref());

    if transport_broken || state_faulty {
      let mut evidence = Vec::new();
      if let Some(st) = &bt.state {
        evidence.push(format!("controller_state={st}"));
      }
      if let Some(tr) = &bt.transport {
        evidence.push(format!("controller_transport={tr}"));
      } else {
        evidence.push("controller_transport=<missing>".into());
      }
      if null_address_fault && let Some(addr) = &bt.address {
        evidence.push(format!("controller_address={addr}"));
      }
      issues.push(Issue {
        id: "bt-macos-controller-fault".into(),
        title: "macOS Bluetooth controller is unresponsive or missing transport".into(),
        description: "macOS System Profiler reports an unresponsive Bluetooth controller or missing hardware transport, which prevents pairing and wireless peripherals from connecting.".into(),
        severity: 1,
        category: "bluetooth".into(),
        fix_package_id: Some("com.justfixit.macos.network.fix-bluetooth".into()),
        evidence: evidence.into_iter().take(max_evidence).collect(),
        local_details: Vec::new(),
      });
    }
  }

  // 2. macOS Audio: coreaudiod daemon health + missing output device.
  if snapshot.coreaudiod_running == Some(false) {
    issues.push(Issue {
      id: "audio-macos-coreaudiod-stopped".into(),
      title: "macOS audio daemon (coreaudiod) is not running".into(),
      description: "The macOS CoreAudio daemon (coreaudiod) is not running, which disables all audio playback and microphone input until restarted.".into(),
      severity: 1,
      category: "audio".into(),
      fix_package_id: Some("com.apple.macos-audio.fix".into()),
      evidence: vec!["Process 'coreaudiod' not found in active process table".into()],
      local_details: Vec::new(),
    });
  }

  if let Some(audio) = &snapshot.audio
    && audio.total_devices > 0
    && audio.output_devices.is_empty()
  {
    issues.push(Issue {
      id: "audio-macos-no-output-device".into(),
      title: "macOS reports no available audio output devices".into(),
      description: format!(
        "CoreAudio enumerated {} audio item(s) but zero output devices, which results in no sound playback. Restarting coreaudiod can re-enumerate audio endpoints.",
        audio.total_devices
      ),
      severity: 1,
      category: "audio".into(),
      fix_package_id: Some("com.apple.macos-audio.fix".into()),
      evidence: vec![format!(
        "SPAudioDataType: {} total audio item(s), 0 output devices",
        audio.total_devices
      )],
      local_details: Vec::new(),
    });
  }

  // 3. macOS Display / GPU: software/driver fallback, all-offline displays,
  //    or low-resolution safe-mode fallback.
  if let Some(displays_info) = &snapshot.displays
    && !displays_info.gpus.is_empty()
  {
    let fallback_gpus: Vec<String> = displays_info
      .gpus
      .iter()
      .filter(|g| is_macos_software_gpu_fallback(g))
      .map(|g| match &g.metal_support {
        Some(m) => format!("{} (metal={m})", g.name),
        None => format!("{} (software/fallback renderer)", g.name),
      })
      .collect();

    if !fallback_gpus.is_empty() {
      issues.push(Issue {
        id: "display-macos-gpu-fallback".into(),
        title: "macOS GPU is running in software or unaccelerated fallback mode".into(),
        description: "System Profiler indicates a display adapter without hardware Metal acceleration or using a software fallback renderer, which causes severe UI lag and graphics failures.".into(),
        severity: 1,
        category: "display".into(),
        fix_package_id: None,
        evidence: fallback_gpus.into_iter().take(max_evidence).collect(),
        local_details: Vec::new(),
      });
    }

    let mut total_displays = 0usize;
    let mut online_displays = 0usize;
    let mut low_res_evidence = Vec::new();

    for gpu in &displays_info.gpus {
      for disp in &gpu.displays {
        total_displays += 1;
        if disp.online {
          online_displays += 1;
          if let Some((w, h)) = disp.pixel_resolution.or(disp.logical_resolution)
            && w < cfg.min_healthy_display_width
            && h < cfg.min_healthy_display_height
          {
            low_res_evidence.push(format!("{}: {}x{} (online)", disp.name, w, h));
          }
        }
      }
    }

    if total_displays > 0 && online_displays == 0 {
      issues.push(Issue {
        id: "display-macos-no-online-display".into(),
        title: "Attached macOS display(s) reported offline".into(),
        description: format!(
          "System Profiler lists {total_displays} display entry(ies) under SPDisplaysDataType, but none are reported online."
        ),
        severity: 1,
        category: "display".into(),
        fix_package_id: None,
        evidence: vec![format!(
          "SPDisplaysDataType: {total_displays} display(s) listed, 0 online"
        )],
        local_details: Vec::new(),
      });
    }

    if !low_res_evidence.is_empty() {
      issues.push(Issue {
        id: "display-macos-low-resolution".into(),
        title: "macOS display is stuck in a low-resolution fallback mode".into(),
        description: format!(
          "An online display is running below {}x{}, which commonly indicates a graphics driver or EDID handshake fault.",
          cfg.min_healthy_display_width, cfg.min_healthy_display_height
        ),
        severity: 1,
        category: "display".into(),
        fix_package_id: None,
        evidence: low_res_evidence.into_iter().take(max_evidence).collect(),
        local_details: Vec::new(),
      });
    }
  }

  issues
}

// ---------------------------------------------------------------------------
// Linux data structures, pure parsers & analyzer
// ---------------------------------------------------------------------------

/// Parsed outcome of a read-only Linux user audio probe (`wpctl status` or `pactl info`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxAudioProbeResult {
  /// `true` when the CLI connected cleanly to PipeWire / PulseAudio.
  pub connected: bool,
  /// Count of real (non-dummy/null) audio output sinks detected.
  pub real_sink_count: usize,
  /// `true` when the audio server only exposes a null/dummy fallback sink
  /// (`auto_null` / `Dummy Output`).
  pub dummy_sink_only: bool,
  /// Short error detail when `connected == false`.
  pub error_detail: Option<String>,
}

/// Single DRM display connector observed under `/sys/class/drm/card*-*`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxDrmConnector {
  /// Connector sysfs name (e.g., `card0-HDMI-A-1`).
  pub name: String,
  /// Normalized connector status (`connected`, `disconnected`, `unknown`).
  pub status: String,
}

/// Single DRM graphics card observed under `/sys/class/drm/cardN`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxDrmCard {
  /// Card sysfs name (e.g., `card0`).
  pub card_name: String,
  /// `true` when `/sys/class/drm/cardN/device` exists (backed by a hardware/bus device).
  pub has_device_dir: bool,
  /// Kernel driver name resolved from `/sys/class/drm/cardN/device/driver` basename.
  pub driver: Option<String>,
  /// Connectors belonging to this card.
  pub connectors: Vec<LinuxDrmConnector>,
}

/// Point-in-time Linux peripheral observations collected from sysfs, procfs, and
/// bounded argv-only systemd/PipeWire/PulseAudio/rfkill/GL queries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxPeripheralsSnapshot {
  /// Bluetooth HCI adapters enumerated under `/sys/class/bluetooth` (e.g., `hci0`).
  pub bt_adapters: Vec<String>,
  /// Output of `systemctl is-active bluetooth.service` (e.g., `active`, `inactive`, `failed`).
  pub bt_service_state: Option<String>,
  /// `Some(true)` if `bluetooth.service` is enabled (`enabled`/`enabled-runtime`/`static`).
  pub bt_service_enabled: Option<bool>,
  /// Bluetooth radios currently soft-blocked by `rfkill`.
  pub bt_rfkill_soft_blocked: Vec<String>,
  /// ALSA sound cards parsed from `/proc/asound/cards`.
  pub alsa_cards: Vec<String>,
  /// `true` when running inside a non-root user desktop runtime session
  /// (`XDG_RUNTIME_DIR` set and effective UID != 0). Gates user-session
  /// PipeWire/PulseAudio daemon reachability checks so root daemons and
  /// headless SSH sessions with onboard ALSA never false-positive.
  pub has_user_runtime_session: bool,
  /// Output of `systemctl --user is-active pipewire.service` (if queried).
  pub pipewire_service_state: Option<String>,
  /// Output of `systemctl --user is-active pulseaudio.service` (if queried).
  pub pulseaudio_service_state: Option<String>,
  /// Parsed `wpctl status` probe result, if `wpctl` was available.
  pub wpctl_probe: Option<LinuxAudioProbeResult>,
  /// Parsed `pactl info` probe result, if `pactl` was available.
  pub pactl_probe: Option<LinuxAudioProbeResult>,
  /// DRM graphics cards inspected under `/sys/class/drm`.
  pub drm_cards: Vec<LinuxDrmCard>,
  /// Optional OpenGL renderer string (e.g., `llvmpipe (LLVM 19.1.0, 256 bits)`).
  pub gl_renderer: Option<String>,
}

/// Pure parser for Linux `rfkill list` / `rfkill list bluetooth` text output.
///
/// Returns `(soft_blocked_names, hard_blocked_names)` restricted to Bluetooth
/// rfkill entries.
pub fn parse_linux_rfkill_output(output: &str) -> (Vec<String>, Vec<String>) {
  let mut soft_blocked = Vec::new();
  let mut hard_blocked = Vec::new();

  let mut current_name: Option<String> = None;
  let mut current_is_bt = false;

  for line in output.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty() {
      continue;
    }
    if !line.starts_with(char::is_whitespace) {
      // Header line: e.g. `0: hci0: Bluetooth` or `1: phy0: Wireless LAN`
      let parts: Vec<&str> = trimmed.split(':').map(str::trim).collect();
      if parts.len() >= 3 {
        current_name = Some(parts[1].to_string());
        current_is_bt = parts[2].eq_ignore_ascii_case("bluetooth");
      } else {
        current_name = None;
        current_is_bt = false;
      }
      continue;
    }

    if !current_is_bt {
      continue;
    }
    let Some(name) = current_name.as_ref() else {
      continue;
    };

    if let Some(val) = trimmed.strip_prefix("Soft blocked:") {
      if val.trim().eq_ignore_ascii_case("yes") {
        soft_blocked.push(name.clone());
      }
    } else if let Some(val) = trimmed.strip_prefix("Hard blocked:") {
      if val.trim().eq_ignore_ascii_case("yes") {
        hard_blocked.push(name.clone());
      }
    }
  }

  (soft_blocked, hard_blocked)
}

/// Pure parser for Linux `/proc/asound/cards`.
///
/// Returns an empty `Vec` on `"--- no soundcards ---"` or blank input so
/// headless Linux servers/containers produce zero false positives.
pub fn parse_linux_asound_cards(content: &str) -> Vec<String> {
  let mut cards = Vec::new();
  for line in content.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.contains("no soundcards") {
      continue;
    }
    // Card header lines start with `<index> [<id>]: <driver> - <name>`
    let Some((left, right)) = trimmed.split_once("]:") else {
      continue;
    };
    let idx_part = left.split_whitespace().next().unwrap_or_default();
    if idx_part.is_empty() || !idx_part.chars().all(|c| c.is_ascii_digit()) {
      continue;
    }
    let desc = right.trim();
    if !desc.is_empty() {
      cards.push(format!("{idx_part}: {desc}"));
    }
  }
  cards
}

/// Pure parser for PipeWire `wpctl status` output.
pub fn parse_linux_wpctl_status(output: &str, exit_success: bool) -> LinuxAudioProbeResult {
  let lower = output.to_ascii_lowercase();
  if !exit_success
    || lower.contains("could not connect")
    || lower.contains("connection refused")
    || lower.contains("failed to connect")
  {
    let detail = output
      .lines()
      .map(str::trim)
      .find(|l| !l.is_empty())
      .map(ToString::to_string)
      .unwrap_or_else(|| "wpctl could not connect to PipeWire".to_string());
    return LinuxAudioProbeResult {
      connected: false,
      real_sink_count: 0,
      dummy_sink_only: false,
      error_detail: Some(detail),
    };
  }

  let mut in_audio = false;
  let mut in_sinks = false;
  let mut real_sinks = 0usize;
  let mut dummy_sinks = 0usize;

  for line in output.lines() {
    let trimmed = line.trim();
    if trimmed == "Audio" {
      in_audio = true;
      in_sinks = false;
      continue;
    }
    if matches!(trimmed, "Video" | "Settings") {
      in_audio = false;
      in_sinks = false;
      continue;
    }
    if !in_audio {
      continue;
    }

    // Strip tree drawing characters (`├─`, `│`, `└─`, `*`).
    let cleaned = trimmed.trim_start_matches(['│', '├', '└', '─', ' ']).trim();

    if cleaned.starts_with("Sinks:") {
      in_sinks = true;
      continue;
    }
    if in_sinks {
      if cleaned.is_empty()
        || cleaned.starts_with("Sources:")
        || cleaned.starts_with("Filters:")
        || cleaned.starts_with("Streams:")
        || cleaned.starts_with("Devices:")
        || cleaned.starts_with("Endpoints:")
      {
        in_sinks = false;
        continue;
      }
      // Sink entries look like: `*   47. Built-in Audio Analog Stereo [vol: 0.70]`
      // or `    52. Dummy Output [vol: 1.00]`
      let item = cleaned.trim_start_matches('*').trim();
      let Some((id_part, label)) = item.split_once('.') else {
        continue;
      };
      if id_part.trim().chars().all(|c| c.is_ascii_digit()) && !id_part.trim().is_empty() {
        let label_lower = label.to_ascii_lowercase();
        if label_lower.contains("dummy output") || label_lower.contains("auto_null") {
          dummy_sinks += 1;
        } else {
          real_sinks += 1;
        }
      }
    }
  }

  LinuxAudioProbeResult {
    connected: true,
    real_sink_count: real_sinks,
    dummy_sink_only: real_sinks == 0 && dummy_sinks > 0,
    error_detail: None,
  }
}

/// Pure parser for PulseAudio / PipeWire-Pulse `pactl info` output.
pub fn parse_linux_pactl_info(output: &str, exit_success: bool) -> LinuxAudioProbeResult {
  let lower = output.to_ascii_lowercase();
  if !exit_success
    || lower.contains("connection failure")
    || lower.contains("connection refused")
    || lower.contains("pa_context_connect() failed")
  {
    let detail = output
      .lines()
      .map(str::trim)
      .find(|l| !l.is_empty())
      .map(ToString::to_string)
      .unwrap_or_else(|| "pactl could not connect to audio server".to_string());
    return LinuxAudioProbeResult {
      connected: false,
      real_sink_count: 0,
      dummy_sink_only: false,
      error_detail: Some(detail),
    };
  }

  let mut default_sink: Option<String> = None;
  for line in output.lines() {
    let trimmed = line.trim();
    if let Some(val) = trimmed.strip_prefix("Default Sink:") {
      let s = val.trim();
      if !s.is_empty() {
        default_sink = Some(s.to_string());
      }
    }
  }

  let is_dummy = default_sink.as_deref().is_some_and(|s| {
    let l = s.to_ascii_lowercase();
    l == "auto_null" || l.contains("dummy")
  });
  let real_sink_count = usize::from(default_sink.is_some() && !is_dummy);

  LinuxAudioProbeResult {
    connected: true,
    real_sink_count,
    dummy_sink_only: is_dummy,
    error_detail: None,
  }
}

/// Pure parser normalizing a Linux `/sys/class/drm/card*-*/status` value.
pub fn parse_linux_drm_connector_status(content: &str) -> String {
  let s = content.trim().to_ascii_lowercase();
  if s.is_empty() {
    "unknown".to_string()
  } else {
    s
  }
}

/// Pure parser extracting the OpenGL renderer string from `glxinfo -B` output.
pub fn parse_linux_gl_renderer(output: &str) -> Option<String> {
  for line in output.lines() {
    let trimmed = line.trim();
    if let Some(val) = trimmed.strip_prefix("OpenGL renderer string:") {
      let r = val.trim();
      if !r.is_empty() {
        return Some(r.to_string());
      }
    }
  }
  None
}

/// Returns `true` when an OpenGL renderer string indicates CPU software
/// rendering fallback (`llvmpipe`, `softpipe`, `swrast`, or `SwiftShader`).
pub fn is_software_gl_renderer(renderer: &str) -> bool {
  let lower = renderer.to_ascii_lowercase();
  lower.contains("llvmpipe")
    || lower.contains("softpipe")
    || lower.contains("swrast")
    || lower.contains("swiftshader")
}

/// Pure parser extracting the effective UID (`euid`, second column of `Uid:`)
/// from Linux `/proc/self/status` without `unsafe` FFI.
pub fn parse_linux_proc_euid(status_content: &str) -> Option<u32> {
  for line in status_content.lines() {
    if let Some(rest) = line.strip_prefix("Uid:") {
      // Columns are: real, effective, saved-set, filesystem UID.
      let mut cols = rest.split_whitespace();
      let _real = cols.next()?;
      let effective = cols.next()?;
      return effective.parse::<u32>().ok();
    }
  }
  None
}

/// Returns `true` when a DRM card represents a virtual test/memory-sharing
/// device (`vkms` / `vgem`) or lacks a backing hardware/bus device directory.
fn is_virtual_non_physical_drm_card(card: &LinuxDrmCard) -> bool {
  if !card.has_device_dir {
    return true;
  }
  card.driver.as_deref().is_some_and(|d| {
    let lower = d.to_ascii_lowercase();
    lower == "vkms" || lower == "vgem"
  })
}

/// Pure analyzer converting a [`LinuxPeripheralsSnapshot`] into actionable
/// Bluetooth (`bt-*`), Audio (`audio-*`), and Display (`display-*`) [`Issue`]s.
///
/// Zero-false-positive guarantees:
/// - Headless servers and containers without `/sys/class/bluetooth` adapters,
///   `/proc/asound/cards` sound cards, or physical `/sys/class/drm` cards emit
///   zero issues.
/// - `bluetooth.service` failed/stopped states are only flagged when at least
///   one Bluetooth HCI adapter exists.
/// - Simple user-toggled `rfkill` soft-block is not flagged as a fault when
///   `bluetooth.service` is healthy (matching macOS `attrib_off` and Windows
///   Code 22 user-intent exemptions); when `bluetooth.service` has failed or
///   stopped unexpectedly, soft-blocked radio names are attached as evidence.
/// - `audio-linux-daemon-unreachable` requires a non-root user desktop runtime
///   session (`has_user_runtime_session == true`) so root daemons and headless
///   SSH sessions with onboard ALSA never false-positive.
/// - `display-linux-software-fallback` requires at least one physical DRM GPU
///   card so headless Xvfb CI and software-only VMs never false-positive.
pub fn analyze_linux_peripherals(
  snapshot: &LinuxPeripheralsSnapshot,
  cfg: &HardwarePeripheralsConfig,
) -> Vec<Issue> {
  let max_evidence = cfg.max_evidence_items.max(1);
  let mut issues = Vec::new();

  // 1. Linux Bluetooth: bluetooth.service state (only when a BT adapter exists).
  //    User-toggled rfkill soft-block is NOT flagged as an error while
  //    bluetooth.service is healthy; it is attached as supporting evidence
  //    when bluetooth.service is failed or unexpectedly stopped.
  let bt_state = snapshot
    .bt_service_state
    .as_deref()
    .map(|s| s.trim().to_ascii_lowercase());

  if !snapshot.bt_adapters.is_empty() {
    if bt_state.as_deref() == Some("failed") {
      let mut evidence = vec![
        "systemctl is-active bluetooth.service -> failed".to_string(),
        format!("Adapters: {}", snapshot.bt_adapters.join(", ")),
      ];
      for blocked in &snapshot.bt_rfkill_soft_blocked {
        evidence.push(format!("rfkill soft-blocked Bluetooth radio: {blocked}"));
      }
      issues.push(Issue {
        id: "bt-linux-service-failed".into(),
        title: "Linux Bluetooth service (bluetooth.service) has failed".into(),
        description: "systemd reports bluetooth.service in a failed state, which disables Bluetooth connectivity until the daemon is restarted or repaired.".into(),
        severity: 1,
        category: "bluetooth".into(),
        fix_package_id: None,
        evidence: evidence.into_iter().take(max_evidence).collect(),
        local_details: Vec::new(),
      });
    } else if snapshot.bt_service_enabled == Some(true)
      && matches!(bt_state.as_deref(), Some("inactive" | "dead"))
    {
      let mut evidence = vec![
        format!(
          "bluetooth.service is enabled but {}",
          bt_state.as_deref().unwrap_or("inactive")
        ),
        format!("Adapters: {}", snapshot.bt_adapters.join(", ")),
      ];
      for blocked in &snapshot.bt_rfkill_soft_blocked {
        evidence.push(format!("rfkill soft-blocked Bluetooth radio: {blocked}"));
      }
      issues.push(Issue {
        id: "bt-linux-service-stopped".into(),
        title: "Linux Bluetooth service (bluetooth.service) is stopped".into(),
        description: "A Bluetooth adapter is present and bluetooth.service is enabled, but the service is currently inactive.".into(),
        severity: 1,
        category: "bluetooth".into(),
        fix_package_id: None,
        evidence: evidence.into_iter().take(max_evidence).collect(),
        local_details: Vec::new(),
      });
    }
  }

  // 2. Linux Audio: PipeWire / PulseAudio user services, wpctl/pactl & ALSA cards.
  let pw_state = snapshot
    .pipewire_service_state
    .as_deref()
    .map(|s| s.trim().to_ascii_lowercase());
  let pa_state = snapshot
    .pulseaudio_service_state
    .as_deref()
    .map(|s| s.trim().to_ascii_lowercase());

  let mut failed_audio_units = Vec::new();
  if pw_state.as_deref() == Some("failed") {
    failed_audio_units.push("systemd user unit 'pipewire.service' is failed".to_string());
  }
  if pa_state.as_deref() == Some("failed") {
    failed_audio_units.push("systemd user unit 'pulseaudio.service' is failed".to_string());
  }
  if !failed_audio_units.is_empty() {
    issues.push(Issue {
      id: "audio-linux-service-failed".into(),
      title: "Linux audio server service has failed".into(),
      description: "A user audio daemon (PipeWire or PulseAudio) is in a failed systemd state, preventing sound playback and recording.".into(),
      severity: 1,
      category: "audio".into(),
      fix_package_id: None,
      evidence: failed_audio_units.into_iter().take(max_evidence).collect(),
      local_details: Vec::new(),
    });
  }

  if !snapshot.alsa_cards.is_empty() {
    let any_service_active =
      pw_state.as_deref() == Some("active") || pa_state.as_deref() == Some("active");
    let any_probe_connected = snapshot.wpctl_probe.as_ref().is_some_and(|p| p.connected)
      || snapshot.pactl_probe.as_ref().is_some_and(|p| p.connected);

    let mut probe_errors = Vec::new();
    if let Some(p) = &snapshot.wpctl_probe
      && !p.connected
    {
      probe_errors.push(format!(
        "wpctl status failed: {}",
        p.error_detail.as_deref().unwrap_or("disconnected")
      ));
    }
    if let Some(p) = &snapshot.pactl_probe
      && !p.connected
    {
      probe_errors.push(format!(
        "pactl info failed: {}",
        p.error_detail.as_deref().unwrap_or("disconnected")
      ));
    }

    if snapshot.has_user_runtime_session
      && !any_probe_connected
      && !any_service_active
      && !probe_errors.is_empty()
    {
      probe_errors.push(format!("ALSA hardware present: {}", snapshot.alsa_cards[0]));
      issues.push(Issue {
        id: "audio-linux-daemon-unreachable".into(),
        title: "Linux audio server (PipeWire/PulseAudio) is unreachable".into(),
        description: "ALSA sound hardware is present in an active user desktop session, but neither PipeWire nor PulseAudio accepted a connection. Starting or restarting the user audio daemon usually restores sound.".into(),
        severity: 1,
        category: "audio".into(),
        fix_package_id: None,
        evidence: probe_errors.into_iter().take(max_evidence).collect(),
        local_details: Vec::new(),
      });
    } else if any_probe_connected {
      let has_real_sink = snapshot
        .wpctl_probe
        .as_ref()
        .is_some_and(|p| p.connected && p.real_sink_count > 0)
        || snapshot
          .pactl_probe
          .as_ref()
          .is_some_and(|p| p.connected && p.real_sink_count > 0);
      let dummy_only = snapshot
        .wpctl_probe
        .as_ref()
        .is_some_and(|p| p.connected && p.dummy_sink_only)
        || snapshot
          .pactl_probe
          .as_ref()
          .is_some_and(|p| p.connected && p.dummy_sink_only);

      if !has_real_sink && dummy_only {
        issues.push(Issue {
          id: "audio-linux-dummy-output".into(),
          title: "Linux audio is stuck on Dummy Output".into(),
          description: "ALSA sound hardware is detected, but PipeWire/PulseAudio only exposes a null/Dummy Output sink, resulting in no sound.".into(),
          severity: 1,
          category: "audio".into(),
          fix_package_id: None,
          evidence: vec![
            "Audio server active but only Dummy Output / auto_null sink available".into(),
            format!("ALSA hardware present: {}", snapshot.alsa_cards[0]),
          ],
          local_details: Vec::new(),
        });
      }
    }
  }

  // 3. Linux Display: physical DRM driver binding & software rendering fallback
  //    (llvmpipe/softpipe/swrast/SwiftShader), ignoring virtual `vkms`/`vgem`
  //    devices and headless software-only environments with no physical GPU.
  let physical_cards: Vec<&LinuxDrmCard> = snapshot
    .drm_cards
    .iter()
    .filter(|card| !is_virtual_non_physical_drm_card(card))
    .collect();

  let unbound_cards: Vec<String> = physical_cards
    .iter()
    .filter(|card| card.driver.is_none())
    .map(|card| {
      format!(
        "/sys/class/drm/{}/device has no bound kernel driver",
        card.card_name
      )
    })
    .collect();

  if !unbound_cards.is_empty() {
    issues.push(Issue {
      id: "display-linux-gpu-unbound".into(),
      title: "Linux graphics card has no bound kernel DRM driver".into(),
      description: "A DRM display device under /sys/class/drm has no bound kernel driver, preventing hardware-accelerated graphics and multi-monitor output.".into(),
      severity: 1,
      category: "display".into(),
      fix_package_id: None,
      evidence: unbound_cards.into_iter().take(max_evidence).collect(),
      local_details: Vec::new(),
    });
  }

  if !physical_cards.is_empty()
    && let Some(renderer) = &snapshot.gl_renderer
    && is_software_gl_renderer(renderer)
  {
    issues.push(Issue {
      id: "display-linux-software-fallback".into(),
      title: "Linux display is running on software rendering fallback".into(),
      description: "A physical GPU is present under /sys/class/drm, but OpenGL is using CPU software rendering (such as llvmpipe) instead of a hardware GPU driver.".into(),
      severity: 1,
      category: "display".into(),
      fix_package_id: None,
      evidence: vec![format!("OpenGL renderer: {renderer}")],
      local_details: Vec::new(),
    });
  }

  issues
}

// ---------------------------------------------------------------------------
// Bounded read-only subprocess helper (macOS & Linux — zero shell)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct ProbeOutput {
  success: bool,
  stdout: String,
  #[cfg(target_os = "linux")]
  stderr: String,
}

/// Run a read-only probe command at an absolute trusted path with strict
/// wall-clock timeout and bounded stdout (and stderr on Linux) capture,
/// killing the child if it exceeds `timeout`. Never invokes a shell.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_probe_bounded(
  program: &str,
  args: &[&str],
  timeout: std::time::Duration,
  max_bytes: usize,
) -> Option<ProbeOutput> {
  use std::io::Read;
  use std::path::Path;
  use std::process::{Command, Stdio};
  use std::time::Instant;

  if !Path::new(program).is_absolute() || !Path::new(program).is_file() {
    return None;
  }

  #[cfg(target_os = "linux")]
  let stderr_stdio = Stdio::piped();
  #[cfg(not(target_os = "linux"))]
  let stderr_stdio = Stdio::null();

  let mut child = Command::new(program)
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(stderr_stdio)
    .spawn()
    .ok()?;

  let stdout_pipe = child.stdout.take()?;
  let cap = max_bytes as u64;

  let out_reader = std::thread::spawn(move || {
    let mut buf = Vec::new();
    let _ = stdout_pipe.take(cap).read_to_end(&mut buf);
    buf
  });

  #[cfg(target_os = "linux")]
  let err_reader = {
    let stderr_pipe = child.stderr.take()?;
    let err_cap = (max_bytes.min(64 * 1024)) as u64;
    std::thread::spawn(move || {
      let mut buf = Vec::new();
      let _ = stderr_pipe.take(err_cap).read_to_end(&mut buf);
      buf
    })
  };

  let deadline = Instant::now() + timeout;
  loop {
    match child.try_wait() {
      Ok(Some(status)) => {
        let out_bytes = out_reader.join().unwrap_or_default();
        #[cfg(target_os = "linux")]
        let err_bytes = err_reader.join().unwrap_or_default();
        return Some(ProbeOutput {
          success: status.success(),
          stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
          #[cfg(target_os = "linux")]
          stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        });
      }
      Ok(None) => {
        if Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        return None;
      }
    }
  }
}

#[cfg(target_os = "linux")]
fn resolve_trusted_bin<'a>(candidates: &[&'a str]) -> Option<&'a str> {
  candidates
    .iter()
    .copied()
    .find(|p| std::path::Path::new(p).is_file())
}

// ---------------------------------------------------------------------------
// Native OS collectors
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn query_windows_service_status(service_name: &str) -> Option<WindowsServiceStatus> {
  use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
  use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

  let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
  let service = manager
    .open_service(
      service_name,
      ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
    )
    .ok()?;

  let cfg = service.query_config().ok()?;
  let st = service.query_status().ok()?;

  let start_type = match cfg.start_type {
    ServiceStartType::AutoStart => WindowsServiceStartType::AutoStart,
    ServiceStartType::OnDemand => WindowsServiceStartType::OnDemand,
    ServiceStartType::Disabled => WindowsServiceStartType::Disabled,
    _ => WindowsServiceStartType::Other,
  };

  Some(WindowsServiceStatus {
    name: service_name.to_string(),
    start_type,
    // Treat StartPending as healthy/starting so boot-time scans do not
    // false-positive while a service is coming up.
    running: matches!(
      st.current_state,
      ServiceState::Running | ServiceState::StartPending
    ),
  })
}

#[cfg(windows)]
fn collect_windows() -> WindowsPeripheralsSnapshot {
  use crate::platform::windows::wmi_diag::{self, Win32PnPEntity, Win32SoundDevice};

  // 1. Direct Win32 SCM queries (zero subprocesses).
  let mut snap = WindowsPeripheralsSnapshot {
    bthserv: query_windows_service_status("bthserv"),
    audiosrv: query_windows_service_status("Audiosrv"),
    audio_endpoint_builder: query_windows_service_status("AudioEndpointBuilder"),
    ..WindowsPeripheralsSnapshot::default()
  };

  // 2. Hardware presence via COM/WMI so headless machines never false-positive.
  //    Use `SELECT *` because `wmi 0.14.5`'s `IWbemClassObject::Get` requires
  //    every struct field on `Win32PnPEntity` / `Win32SoundDevice` to be present
  //    in the query result.
  match wmi_diag::query_wmi::<Win32PnPEntity>(
    "SELECT * FROM Win32_PnPEntity WHERE PNPClass = 'Bluetooth'",
  ) {
    Ok(devs) => {
      snap.has_bluetooth_hardware = devs.iter().any(|d| d.present.unwrap_or(true));
    }
    Err(e) => {
      tracing::warn!(error = %e, "best-effort WMI Bluetooth presence query failed");
    }
  }

  match wmi_diag::query_wmi::<Win32SoundDevice>("SELECT * FROM Win32_SoundDevice") {
    Ok(devs) => {
      snap.has_audio_hardware = !devs.is_empty();
    }
    Err(e) => {
      tracing::warn!(error = %e, "best-effort WMI Win32_SoundDevice query failed");
    }
  }

  // 3. Present PnP problem devices (`ConfigManagerErrorCode != 0`).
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

  // 4. Display driver services: check auto-start GPU services that are stopped
  //    only when a matching display PnP device references them.
  if let Ok(display_devs) = wmi_diag::query_wmi::<Win32PnPEntity>(
    "SELECT * FROM Win32_PnPEntity WHERE PNPClass = 'Display'",
  ) {
    let mut checked = std::collections::BTreeSet::new();
    for dev in display_devs {
      if !dev.present.unwrap_or(true) {
        continue;
      }
      if let Some(svc_name) = dev
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && checked.insert(svc_name.to_ascii_lowercase())
        && let Some(svc_status) = query_windows_service_status(svc_name)
        && svc_status.is_auto_stopped()
      {
        snap
          .stopped_display_driver_services
          .push(svc_name.to_string());
      }
    }
  }

  snap
}

#[cfg(target_os = "macos")]
fn collect_macos(cfg: &HardwarePeripheralsConfig) -> MacosPeripheralsSnapshot {
  let timeout = std::time::Duration::from_secs(cfg.probe_timeout_secs);
  let max_bytes = cfg.max_probe_output_bytes;
  let mut snap = MacosPeripheralsSnapshot::default();

  // 1. Single `/bin/ps -eo comm` pass for both `bluetoothd` and `coreaudiod`.
  if let Some(ps_out) = run_probe_bounded("/bin/ps", &["-eo", "comm"], timeout, max_bytes)
    && ps_out.success
  {
    snap.bluetoothd_running = Some(parse_macos_daemon_running(&ps_out.stdout, "bluetoothd"));
    snap.coreaudiod_running = Some(parse_macos_daemon_running(&ps_out.stdout, "coreaudiod"));
  }

  // 2. Bluetooth controller profile.
  if let Some(out) = run_probe_bounded(
    "/usr/sbin/system_profiler",
    &["SPBluetoothDataType", "-json"],
    timeout,
    max_bytes,
  ) && out.success
  {
    snap.bluetooth = parse_macos_bluetooth_json(&out.stdout);
  }

  // 3. Audio devices profile.
  if let Some(out) = run_probe_bounded(
    "/usr/sbin/system_profiler",
    &["SPAudioDataType", "-json"],
    timeout,
    max_bytes,
  ) && out.success
  {
    snap.audio = parse_macos_audio_json(&out.stdout);
  }

  // 4. Displays / GPU profile.
  if let Some(out) = run_probe_bounded(
    "/usr/sbin/system_profiler",
    &["SPDisplaysDataType", "-json"],
    timeout,
    max_bytes,
  ) && out.success
  {
    snap.displays = parse_macos_displays_json(&out.stdout);
  }

  snap
}

#[cfg(target_os = "linux")]
fn collect_linux_rfkill_sysfs() -> Option<Vec<String>> {
  let entries = std::fs::read_dir("/sys/class/rfkill").ok()?;
  let mut soft_blocked = Vec::new();
  for entry in entries.flatten() {
    let dir = entry.path();
    let kind = std::fs::read_to_string(dir.join("type")).unwrap_or_default();
    if !kind.trim().eq_ignore_ascii_case("bluetooth") {
      continue;
    }
    let soft = std::fs::read_to_string(dir.join("soft")).unwrap_or_default();
    if soft.trim() == "1" {
      let name = std::fs::read_to_string(dir.join("name"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
      soft_blocked.push(name);
    }
  }
  Some(soft_blocked)
}

#[cfg(target_os = "linux")]
fn collect_linux_drm_sysfs() -> Vec<LinuxDrmCard> {
  use std::collections::BTreeMap;
  use std::path::Path;

  let drm_root = Path::new("/sys/class/drm");
  let Ok(entries) = std::fs::read_dir(drm_root) else {
    return Vec::new();
  };

  let mut cards: BTreeMap<String, LinuxDrmCard> = BTreeMap::new();
  let mut connector_entries: Vec<(String, String, std::path::PathBuf)> = Vec::new();

  for entry in entries.flatten() {
    let name = entry.file_name().to_string_lossy().into_owned();
    let Some(rest) = name.strip_prefix("card") else {
      continue;
    };
    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
      let path = entry.path();
      let device_dir = path.join("device");
      let has_device_dir = device_dir.exists();
      let driver = if has_device_dir {
        std::fs::read_link(device_dir.join("driver"))
          .ok()
          .and_then(|target| target.file_name().map(|f| f.to_string_lossy().into_owned()))
      } else {
        None
      };
      cards.insert(
        name.clone(),
        LinuxDrmCard {
          card_name: name,
          has_device_dir,
          driver,
          connectors: Vec::new(),
        },
      );
    } else if let Some((card_prefix, _connector_suffix)) = name.split_once('-') {
      connector_entries.push((card_prefix.to_string(), name, entry.path()));
    }
  }

  for (card_prefix, conn_name, conn_path) in connector_entries {
    if let Some(card) = cards.get_mut(&card_prefix)
      && let Ok(status_raw) = std::fs::read_to_string(conn_path.join("status"))
    {
      card.connectors.push(LinuxDrmConnector {
        name: conn_name,
        status: parse_linux_drm_connector_status(&status_raw),
      });
    }
  }

  cards.into_values().collect()
}

#[cfg(target_os = "linux")]
fn collect_linux(cfg: &HardwarePeripheralsConfig) -> LinuxPeripheralsSnapshot {
  let timeout = std::time::Duration::from_secs(cfg.probe_timeout_secs);
  let max_bytes = cfg.max_probe_output_bytes;
  let mut snap = LinuxPeripheralsSnapshot::default();

  // 1. Bluetooth adapters (`/sys/class/bluetooth`) + rfkill sysfs + systemd unit.
  if let Ok(entries) = std::fs::read_dir("/sys/class/bluetooth") {
    for entry in entries.flatten() {
      let name = entry.file_name().to_string_lossy().into_owned();
      if name.starts_with("hci") {
        snap.bt_adapters.push(name);
      }
    }
    snap.bt_adapters.sort();
  }

  if let Some(sysfs_blocked) = collect_linux_rfkill_sysfs() {
    snap.bt_rfkill_soft_blocked = sysfs_blocked;
  } else if let Some(rfkill_bin) =
    resolve_trusted_bin(&["/usr/sbin/rfkill", "/usr/bin/rfkill", "/sbin/rfkill"])
    && let Some(out) = run_probe_bounded(rfkill_bin, &["list", "bluetooth"], timeout, max_bytes)
    && out.success
  {
    let (soft, _hard) = parse_linux_rfkill_output(&out.stdout);
    snap.bt_rfkill_soft_blocked = soft;
  }

  let systemctl_bin = resolve_trusted_bin(&["/usr/bin/systemctl", "/bin/systemctl"]);
  if let Some(systemctl) = systemctl_bin {
    if let Some(out) = run_probe_bounded(
      systemctl,
      &["is-active", "bluetooth.service"],
      timeout,
      max_bytes,
    ) {
      let st = out.stdout.trim();
      if !st.is_empty() {
        snap.bt_service_state = Some(st.to_string());
      }
    }
    if let Some(out) = run_probe_bounded(
      systemctl,
      &["is-enabled", "bluetooth.service"],
      timeout,
      max_bytes,
    ) {
      let en = out.stdout.trim().to_ascii_lowercase();
      if !en.is_empty() {
        snap.bt_service_enabled = Some(matches!(
          en.as_str(),
          "enabled" | "enabled-runtime" | "static"
        ));
      }
    }
  }

  // 2. Audio: `/proc/asound/cards` + user PipeWire/PulseAudio probes (only in
  //    a non-root user desktop runtime session with `XDG_RUNTIME_DIR` set).
  if let Ok(cards_raw) = std::fs::read_to_string("/proc/asound/cards") {
    snap.alsa_cards = parse_linux_asound_cards(&cards_raw);
  }

  let xdg_runtime_set = std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty());
  let non_root_euid = std::fs::read_to_string("/proc/self/status")
    .ok()
    .and_then(|s| parse_linux_proc_euid(&s))
    .is_some_and(|uid| uid != 0);
  snap.has_user_runtime_session = xdg_runtime_set && non_root_euid;

  if snap.has_user_runtime_session {
    if let Some(systemctl) = systemctl_bin {
      if let Some(out) = run_probe_bounded(
        systemctl,
        &["--user", "is-active", "pipewire.service"],
        timeout,
        max_bytes,
      ) {
        let st = out.stdout.trim();
        if !st.is_empty() {
          snap.pipewire_service_state = Some(st.to_string());
        }
      }
      if let Some(out) = run_probe_bounded(
        systemctl,
        &["--user", "is-active", "pulseaudio.service"],
        timeout,
        max_bytes,
      ) {
        let st = out.stdout.trim();
        if !st.is_empty() {
          snap.pulseaudio_service_state = Some(st.to_string());
        }
      }
    }

    if !snap.alsa_cards.is_empty() {
      if let Some(wpctl) = resolve_trusted_bin(&["/usr/bin/wpctl", "/bin/wpctl"])
        && let Some(out) = run_probe_bounded(wpctl, &["status"], timeout, max_bytes)
      {
        let combined = if out.stdout.is_empty() {
          &out.stderr
        } else {
          &out.stdout
        };
        snap.wpctl_probe = Some(parse_linux_wpctl_status(combined, out.success));
      }

      if let Some(pactl) = resolve_trusted_bin(&["/usr/bin/pactl", "/bin/pactl"])
        && let Some(out) = run_probe_bounded(pactl, &["info"], timeout, max_bytes)
      {
        let combined = if out.stdout.is_empty() {
          &out.stderr
        } else {
          &out.stdout
        };
        snap.pactl_probe = Some(parse_linux_pactl_info(combined, out.success));
      }
    }
  }

  // 3. Display: `/sys/class/drm` cards/connectors + optional `glxinfo -B` when
  //    a graphical display session is active and a physical DRM GPU is present.
  snap.drm_cards = collect_linux_drm_sysfs();
  let has_physical_gpu = snap
    .drm_cards
    .iter()
    .any(|card| !is_virtual_non_physical_drm_card(card));
  let has_graphical_session =
    std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
  if has_physical_gpu
    && has_graphical_session
    && let Some(glxinfo) = resolve_trusted_bin(&["/usr/bin/glxinfo", "/bin/glxinfo"])
    && let Some(out) = run_probe_bounded(glxinfo, &["-B"], timeout, max_bytes)
    && out.success
  {
    snap.gl_renderer = parse_linux_gl_renderer(&out.stdout);
  }

  snap
}

/// Execute the native cross-platform Bluetooth, Audio, and Display health check
/// using [`HardwarePeripheralsConfig::default()`].
pub fn outcome() -> CheckOutcome {
  outcome_with_config(&HardwarePeripheralsConfig::default())
}

/// Execute the native cross-platform Bluetooth, Audio, and Display health check
/// with an explicitly supplied [`HardwarePeripheralsConfig`].
///
/// Fails closed with `CheckOutcome::error` if `cfg.validate()` rejects any bound.
pub fn outcome_with_config(cfg: &HardwarePeripheralsConfig) -> CheckOutcome {
  if let Err(err) = cfg.validate() {
    return CheckOutcome::error("hardware_peripherals", err);
  }

  #[cfg(windows)]
  {
    let snap = collect_windows();
    CheckOutcome::ran(
      "hardware_peripherals",
      analyze_windows_peripherals(&snap, cfg),
    )
  }
  #[cfg(target_os = "macos")]
  {
    let snap = collect_macos(cfg);
    CheckOutcome::ran(
      "hardware_peripherals",
      analyze_macos_peripherals(&snap, cfg),
    )
  }
  #[cfg(target_os = "linux")]
  {
    let snap = collect_linux(cfg);
    CheckOutcome::ran(
      "hardware_peripherals",
      analyze_linux_peripherals(&snap, cfg),
    )
  }
  #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
  {
    CheckOutcome::unsupported("hardware_peripherals")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  // -------------------------------------------------------------------------
  // Configuration validation tests
  // -------------------------------------------------------------------------

  #[test]
  fn default_config_validates_cleanly() {
    assert!(HardwarePeripheralsConfig::default().validate().is_ok());
  }

  #[test]
  fn invalid_config_bounds_fail_closed() {
    let cfg = HardwarePeripheralsConfig {
      probe_timeout_secs: 0,
      ..HardwarePeripheralsConfig::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = HardwarePeripheralsConfig {
      max_probe_output_bytes: 128,
      ..HardwarePeripheralsConfig::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = HardwarePeripheralsConfig {
      max_evidence_items: 0,
      ..HardwarePeripheralsConfig::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = HardwarePeripheralsConfig {
      min_healthy_display_width: 100,
      ..HardwarePeripheralsConfig::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = HardwarePeripheralsConfig {
      min_healthy_display_height: 50,
      ..HardwarePeripheralsConfig::default()
    };
    assert!(cfg.validate().is_err());

    let outcome = outcome_with_config(&cfg);
    assert!(matches!(
      outcome.status,
      crate::scanner::CheckStatus::Error(_)
    ));
  }

  // -------------------------------------------------------------------------
  // Windows pure analyzer tests
  // -------------------------------------------------------------------------

  #[test]
  fn windows_headless_ci_server_without_bt_or_audio_emits_zero_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = WindowsPeripheralsSnapshot {
      has_bluetooth_hardware: false,
      has_audio_hardware: false,
      bthserv: Some(WindowsServiceStatus {
        name: "bthserv".into(),
        start_type: WindowsServiceStartType::OnDemand,
        running: false,
      }),
      audiosrv: Some(WindowsServiceStatus {
        name: "Audiosrv".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: false,
      }),
      audio_endpoint_builder: Some(WindowsServiceStatus {
        name: "AudioEndpointBuilder".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: false,
      }),
      problem_pnp_devices: vec![],
      stopped_display_driver_services: vec![],
    };
    assert!(analyze_windows_peripherals(&snap, &cfg).is_empty());
  }

  #[test]
  fn windows_healthy_desktop_with_ondemand_bthserv_emits_zero_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = WindowsPeripheralsSnapshot {
      has_bluetooth_hardware: true,
      has_audio_hardware: true,
      bthserv: Some(WindowsServiceStatus {
        name: "bthserv".into(),
        start_type: WindowsServiceStartType::OnDemand,
        running: false,
      }),
      audiosrv: Some(WindowsServiceStatus {
        name: "Audiosrv".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: true,
      }),
      audio_endpoint_builder: Some(WindowsServiceStatus {
        name: "AudioEndpointBuilder".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: true,
      }),
      problem_pnp_devices: vec![
        // Code 22 on Bluetooth/Audio is user-disabled and ignored.
        PnpDeviceProblem {
          name: "Intel Wireless Bluetooth".into(),
          device_id: Some("USB\\VID_8087".into()),
          pnp_class: Some("Bluetooth".into()),
          service: Some("BTHUSB".into()),
          error_code: 22,
        },
        PnpDeviceProblem {
          name: "NVIDIA High Definition Audio".into(),
          device_id: Some("HDAUDIO\\FUNC_01".into()),
          pnp_class: Some("MEDIA".into()),
          service: Some("HDAudBus".into()),
          error_code: 22,
        },
      ],
      stopped_display_driver_services: vec![],
    };
    assert!(analyze_windows_peripherals(&snap, &cfg).is_empty());
  }

  #[test]
  fn windows_faulty_bt_audio_and_display_map_to_verified_catalog_packages() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = WindowsPeripheralsSnapshot {
      has_bluetooth_hardware: true,
      has_audio_hardware: true,
      bthserv: Some(WindowsServiceStatus {
        name: "bthserv".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: false,
      }),
      audiosrv: Some(WindowsServiceStatus {
        name: "Audiosrv".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: false,
      }),
      audio_endpoint_builder: Some(WindowsServiceStatus {
        name: "AudioEndpointBuilder".into(),
        start_type: WindowsServiceStartType::AutoStart,
        running: false,
      }),
      problem_pnp_devices: vec![
        PnpDeviceProblem {
          name: "Intel(R) Wireless Bluetooth(R)".into(),
          device_id: Some("USB\\VID_8087&PID_0032".into()),
          pnp_class: Some("Bluetooth".into()),
          service: Some("BTHUSB".into()),
          error_code: 43,
        },
        PnpDeviceProblem {
          name: "Realtek(R) Audio".into(),
          device_id: Some("HDAUDIO\\FUNC_01&VEN_10EC".into()),
          pnp_class: Some("MEDIA".into()),
          service: Some("IntcAzAudAddService".into()),
          error_code: 10,
        },
        PnpDeviceProblem {
          name: "NVIDIA GeForce RTX 4070".into(),
          device_id: Some("PCI\\VEN_10DE&DEV_2786".into()),
          pnp_class: Some("Display".into()),
          service: Some("nvlddmkm".into()),
          error_code: 43,
        },
      ],
      stopped_display_driver_services: vec!["nvlddmkm".into()],
    };

    let issues = analyze_windows_peripherals(&snap, &cfg);
    assert!(issues.iter().any(|i| {
      i.id == "bt-windows-pnp-error"
        && i.fix_package_id.as_deref() == Some("com.generic.windows-bluetooth.fix")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "bt-windows-service-stopped"
        && i.fix_package_id.as_deref() == Some("com.generic.windows-bluetooth.fix")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "audio-windows-service-stopped"
        && i.fix_package_id.as_deref() == Some("com.generic.windows-audio.fix")
        && i.evidence.len() == 2
    }));
    assert!(issues.iter().any(|i| {
      i.id == "audio-windows-pnp-error"
        && i.fix_package_id.as_deref() == Some("com.generic.windows-audio.fix")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "display-windows-pnp-error"
        && i.fix_package_id.as_deref() == Some("com.nvidia.driver.container-and-nvapi-repair")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "display-windows-driver-stopped"
        && i.fix_package_id.as_deref() == Some("com.nvidia.driver.container-and-nvapi-repair")
    }));
  }

  #[test]
  fn windows_display_excludes_code_22_and_flags_code_31_without_nvidia_package() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = WindowsPeripheralsSnapshot {
      problem_pnp_devices: vec![
        // Intentionally disabled GPU (Code 22) must be ignored.
        PnpDeviceProblem {
          name: "AMD Radeon RX 7800 XT".into(),
          device_id: Some("PCI\\VEN_1002&DEV_747E".into()),
          pnp_class: Some("Display".into()),
          service: Some("amdkmdag".into()),
          error_code: 22,
        },
        PnpDeviceProblem {
          name: "Intel(R) UHD Graphics 770".into(),
          device_id: Some("PCI\\VEN_8086&DEV_4680".into()),
          pnp_class: Some("Display".into()),
          service: Some("igfxn".into()),
          error_code: 31,
        },
      ],
      ..WindowsPeripheralsSnapshot::default()
    };

    let issues = analyze_windows_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "display-windows-pnp-error");
    assert_eq!(issues[0].fix_package_id, None);
    assert_eq!(issues[0].evidence.len(), 1);
    assert!(issues[0].evidence[0].contains("Code 31"));
  }

  #[test]
  fn windows_display_does_not_match_bare_tesla_or_rtx_names_as_nvidia() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = WindowsPeripheralsSnapshot {
      problem_pnp_devices: vec![
        PnpDeviceProblem {
          name: "Tesla Virtual Display Adapter".into(),
          device_id: Some("ROOT\\TESLA\\0000".into()),
          pnp_class: Some("Display".into()),
          service: Some("viddrv".into()),
          error_code: 43,
        },
        PnpDeviceProblem {
          name: "Generic RTX Display".into(),
          device_id: Some("PCI\\VEN_8086&DEV_9A49".into()),
          pnp_class: Some("Display".into()),
          service: Some("igfxn".into()),
          error_code: 43,
        },
      ],
      stopped_display_driver_services: vec!["rtx_stub_drv".into()],
      ..WindowsPeripheralsSnapshot::default()
    };

    let issues = analyze_windows_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 2);
    assert!(
      issues.iter().all(|i| i.fix_package_id.is_none()),
      "non-NVIDIA Display devices with bare 'tesla'/'rtx' must not attach NVIDIA repair: {issues:?}"
    );
  }

  // -------------------------------------------------------------------------
  // macOS pure parser & analyzer tests
  // -------------------------------------------------------------------------

  #[test]
  fn macos_healthy_real_schema_parsers_produce_zero_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let ps = "COMM\n/usr/sbin/coreaudiod\n/usr/sbin/bluetoothd\n/usr/libexec/logd\n";
    let bt_json = r#"{
      "SPBluetoothDataType": [{
        "controller_properties": {
          "controller_address": "84:2F:57:43:53:E6",
          "controller_chipset": "BCM_4388C2",
          "controller_state": "attrib_on",
          "controller_transport": "PCIe"
        }
      }]
    }"#;
    let audio_json = r#"{
      "SPAudioDataType": [{
        "_name": "coreaudio_device",
        "_items": [
          {
            "_name": "MacBook Pro Microphone",
            "coreaudio_device_input": 1
          },
          {
            "_name": "MacBook Pro Speakers",
            "coreaudio_default_audio_output_device": "spaudio_yes",
            "coreaudio_device_output": 2
          }
        ]
      }]
    }"#;
    let display_json = r#"{
      "SPDisplaysDataType": [{
        "_name": "Apple M4 Pro",
        "sppci_model": "Apple M4 Pro",
        "spdisplays_mtlgpufamilysupport": "spdisplays_metal4",
        "spdisplays_ndrvs": [{
          "_name": "Color LCD",
          "_spdisplays_pixels": "3024 x 1964",
          "_spdisplays_resolution": "1512 x 982 @ 120.00Hz",
          "spdisplays_online": "spdisplays_yes"
        }]
      }]
    }"#;

    let snap = MacosPeripheralsSnapshot {
      bluetoothd_running: Some(parse_macos_daemon_running(ps, "bluetoothd")),
      coreaudiod_running: Some(parse_macos_daemon_running(ps, "coreaudiod")),
      bluetooth: parse_macos_bluetooth_json(bt_json),
      audio: parse_macos_audio_json(audio_json),
      displays: parse_macos_displays_json(display_json),
    };
    assert_eq!(snap.bluetoothd_running, Some(true));
    assert_eq!(snap.coreaudiod_running, Some(true));
    assert!(analyze_macos_peripherals(&snap, &cfg).is_empty());
  }

  #[test]
  fn macos_headless_vm_and_user_bt_off_emit_zero_false_positives() {
    let cfg = HardwarePeripheralsConfig::default();
    // Case 1: Headless Mac VM with no BT controller, no audio items, no attached displays.
    let vm_snap = MacosPeripheralsSnapshot {
      bluetoothd_running: Some(false),
      coreaudiod_running: Some(true),
      bluetooth: parse_macos_bluetooth_json(r#"{"SPBluetoothDataType": []}"#),
      audio: parse_macos_audio_json(r#"{"SPAudioDataType": [{"_items": []}]}"#),
      displays: parse_macos_displays_json(
        r#"{"SPDisplaysDataType": [{"sppci_model": "Apple Virtual GPU"}]}"#,
      ),
    };
    assert!(analyze_macos_peripherals(&vm_snap, &cfg).is_empty());

    // Case 2: User toggled Bluetooth Off in System Settings (valid PCIe transport & bluetoothd running).
    let bt_off_snap = MacosPeripheralsSnapshot {
      bluetoothd_running: Some(true),
      coreaudiod_running: Some(true),
      bluetooth: parse_macos_bluetooth_json(
        r#"{"SPBluetoothDataType": [{"controller_properties": {"controller_state": "attrib_off", "controller_transport": "PCIe", "controller_address": "84:2F:57:43:53:E6"}}]}"#,
      ),
      audio: None,
      displays: None,
    };
    assert!(analyze_macos_peripherals(&bt_off_snap, &cfg).is_empty());

    // Case 3: macOS reports `controller_address: "NULL"` when Bluetooth is toggled Off (`attrib_off`).
    let bt_off_null_addr_snap = MacosPeripheralsSnapshot {
      bluetoothd_running: Some(true),
      coreaudiod_running: Some(true),
      bluetooth: parse_macos_bluetooth_json(
        r#"{"SPBluetoothDataType": [{"controller_properties": {"controller_state": "attrib_off", "controller_transport": "PCIe", "controller_address": "NULL"}}]}"#,
      ),
      audio: None,
      displays: None,
    };
    assert!(analyze_macos_peripherals(&bt_off_null_addr_snap, &cfg).is_empty());
  }

  #[test]
  fn macos_faulty_bt_audio_and_displays_emit_expected_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let ps = "COMM\n/sbin/launchd\n";
    let bt_json = r#"{
      "SPBluetoothDataType": [{
        "controller_properties": {
          "controller_address": "NULL",
          "controller_state": "attrib_unknown",
          "controller_transport": ""
        }
      }]
    }"#;
    let audio_json = r#"{
      "SPAudioDataType": [{
        "_items": [
          { "_name": "USB Microphone Only", "coreaudio_device_input": 1 }
        ]
      }]
    }"#;
    let display_json = r#"{
      "SPDisplaysDataType": [{
        "sppci_model": "Software Renderer",
        "spdisplays_mtlgpufamilysupport": "spdisplays_not_supported",
        "spdisplays_ndrvs": [{
          "_name": "Fallback Display",
          "_spdisplays_pixels": "640 x 480",
          "spdisplays_online": "spdisplays_yes"
        }]
      }]
    }"#;

    let snap = MacosPeripheralsSnapshot {
      bluetoothd_running: Some(parse_macos_daemon_running(ps, "bluetoothd")),
      coreaudiod_running: Some(parse_macos_daemon_running(ps, "coreaudiod")),
      bluetooth: parse_macos_bluetooth_json(bt_json),
      audio: parse_macos_audio_json(audio_json),
      displays: parse_macos_displays_json(display_json),
    };

    let issues = analyze_macos_peripherals(&snap, &cfg);
    assert!(issues.iter().any(|i| {
      i.id == "bt-macos-daemon-stopped"
        && i.fix_package_id.as_deref() == Some("com.justfixit.macos.network.fix-bluetooth")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "bt-macos-controller-fault"
        && i.fix_package_id.as_deref() == Some("com.justfixit.macos.network.fix-bluetooth")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "audio-macos-coreaudiod-stopped"
        && i.fix_package_id.as_deref() == Some("com.apple.macos-audio.fix")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "audio-macos-no-output-device"
        && i.fix_package_id.as_deref() == Some("com.apple.macos-audio.fix")
    }));
    assert!(issues.iter().any(|i| i.id == "display-macos-gpu-fallback"));
    assert!(
      issues
        .iter()
        .any(|i| i.id == "display-macos-low-resolution")
    );
  }

  #[test]
  fn macos_all_displays_offline_is_flagged_and_malformed_json_returns_none() {
    let cfg = HardwarePeripheralsConfig::default();
    assert!(parse_macos_bluetooth_json("{not valid").is_none());
    assert!(parse_macos_audio_json("{}").is_none());
    assert!(parse_macos_displays_json("[]").is_none());

    let display_json = r#"{
      "SPDisplaysDataType": [{
        "sppci_model": "Apple M4",
        "spdisplays_mtlgpufamilysupport": "spdisplays_metal4",
        "spdisplays_ndrvs": [{
          "_name": "External Monitor",
          "spdisplays_online": "spdisplays_no"
        }]
      }]
    }"#;
    let snap = MacosPeripheralsSnapshot {
      displays: parse_macos_displays_json(display_json),
      ..MacosPeripheralsSnapshot::default()
    };
    let issues = analyze_macos_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "display-macos-no-online-display");
  }

  #[test]
  fn resolution_parser_handles_retina_refresh_rate_and_invalid_inputs() {
    assert_eq!(parse_resolution_pair("3024 x 1964"), Some((3024, 1964)));
    assert_eq!(
      parse_resolution_pair("1512 x 982 @ 120.00Hz"),
      Some((1512, 982))
    );
    assert_eq!(parse_resolution_pair("640x480"), Some((640, 480)));
    assert_eq!(parse_resolution_pair("0 x 480"), None);
    assert_eq!(parse_resolution_pair("not a resolution"), None);
  }

  // -------------------------------------------------------------------------
  // Linux pure parser & analyzer tests
  // -------------------------------------------------------------------------

  #[test]
  fn linux_headless_container_emits_zero_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = LinuxPeripheralsSnapshot {
      bt_adapters: vec![],
      bt_service_state: Some("inactive".into()),
      bt_service_enabled: Some(false),
      bt_rfkill_soft_blocked: vec![],
      alsa_cards: parse_linux_asound_cards("--- no soundcards ---\n"),
      has_user_runtime_session: false,
      pipewire_service_state: Some("inactive".into()),
      pulseaudio_service_state: None,
      wpctl_probe: None,
      pactl_probe: None,
      drm_cards: vec![LinuxDrmCard {
        card_name: "card0".into(),
        has_device_dir: true,
        driver: Some("virtio-pci".into()),
        connectors: vec![LinuxDrmConnector {
          name: "card0-Virtual-1".into(),
          status: parse_linux_drm_connector_status("disconnected\n"),
        }],
      }],
      gl_renderer: None,
    };
    assert!(snap.alsa_cards.is_empty());
    assert!(analyze_linux_peripherals(&snap, &cfg).is_empty());
  }

  #[test]
  fn linux_healthy_desktop_parsers_produce_zero_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let asound = " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH at 0xfe020000 irq 142\n";
    let rfkill = "0: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: no\n1: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n";
    let wpctl = "\
PipeWire 'pipewire-0' [1.0.5]
Audio
 ├─ Devices:
 │      42. Built-in Audio [alsa]
 ├─ Sinks:
 │  *   47. Built-in Audio Analog Stereo [vol: 0.70]
 ├─ Sources:
 │  *   48. Built-in Audio Digital Microphone [vol: 1.00]
Video
";
    let pactl = "\
Server String: /run/user/1000/pulse/native
Server Name: PulseAudio (on PipeWire 1.0.5)
Default Sink: alsa_output.pci-0000_00_1f.3.analog-stereo
";
    let glx = "\
OpenGL vendor string: AMD
OpenGL renderer string: AMD Radeon RX 7800 XT (radeonsi, navi32, LLVM 18.1.3)
";

    let (bt_soft, bt_hard) = parse_linux_rfkill_output(rfkill);
    assert!(bt_soft.is_empty());
    assert!(bt_hard.is_empty());

    let snap = LinuxPeripheralsSnapshot {
      bt_adapters: vec!["hci0".into()],
      bt_service_state: Some("active".into()),
      bt_service_enabled: Some(true),
      bt_rfkill_soft_blocked: bt_soft,
      alsa_cards: parse_linux_asound_cards(asound),
      has_user_runtime_session: true,
      pipewire_service_state: Some("active".into()),
      pulseaudio_service_state: None,
      wpctl_probe: Some(parse_linux_wpctl_status(wpctl, true)),
      pactl_probe: Some(parse_linux_pactl_info(pactl, true)),
      drm_cards: vec![LinuxDrmCard {
        card_name: "card0".into(),
        has_device_dir: true,
        driver: Some("amdgpu".into()),
        connectors: vec![LinuxDrmConnector {
          name: "card0-DP-1".into(),
          status: "connected".into(),
        }],
      }],
      gl_renderer: parse_linux_gl_renderer(glx),
    };
    assert_eq!(snap.alsa_cards.len(), 1);
    assert!(analyze_linux_peripherals(&snap, &cfg).is_empty());
  }

  #[test]
  fn linux_faulty_bt_audio_and_display_emit_expected_issues() {
    let cfg = HardwarePeripheralsConfig::default();
    let rfkill = "0: hci0: Bluetooth\n\tSoft blocked: yes\n\tHard blocked: no\n";
    let (bt_soft, _) = parse_linux_rfkill_output(rfkill);
    assert_eq!(bt_soft, vec!["hci0"]);

    let asound = " 0 [Generic        ]: HDA-Intel - HD-Audio Generic\n";
    let wpctl_err = parse_linux_wpctl_status("Could not connect to PipeWire", false);
    let pactl_err = parse_linux_pactl_info("Connection failure: Connection refused", false);
    let glx_llvmpipe = "OpenGL renderer string: llvmpipe (LLVM 19.1.0, 256 bits)\n";

    let snap = LinuxPeripheralsSnapshot {
      bt_adapters: vec!["hci0".into()],
      bt_service_state: Some("failed".into()),
      bt_service_enabled: Some(true),
      bt_rfkill_soft_blocked: bt_soft,
      alsa_cards: parse_linux_asound_cards(asound),
      has_user_runtime_session: true,
      pipewire_service_state: Some("failed".into()),
      pulseaudio_service_state: Some("inactive".into()),
      wpctl_probe: Some(wpctl_err),
      pactl_probe: Some(pactl_err),
      drm_cards: vec![
        LinuxDrmCard {
          card_name: "card0".into(),
          has_device_dir: true,
          driver: None,
          connectors: vec![],
        },
        LinuxDrmCard {
          card_name: "card1".into(),
          has_device_dir: true,
          driver: Some("i915".into()),
          connectors: vec![LinuxDrmConnector {
            name: "card1-HDMI-A-1".into(),
            status: "connected".into(),
          }],
        },
      ],
      gl_renderer: parse_linux_gl_renderer(glx_llvmpipe),
    };

    let issues = analyze_linux_peripherals(&snap, &cfg);
    assert!(issues.iter().any(|i| {
      i.id == "bt-linux-service-failed"
        && i.evidence.iter().any(|e| e.contains("rfkill soft-blocked"))
    }));
    assert!(issues.iter().any(|i| i.id == "audio-linux-service-failed"));
    assert!(
      issues
        .iter()
        .any(|i| i.id == "audio-linux-daemon-unreachable")
    );
    assert!(issues.iter().any(|i| i.id == "display-linux-gpu-unbound"));
    assert!(
      issues
        .iter()
        .any(|i| i.id == "display-linux-software-fallback")
    );
  }

  #[test]
  fn linux_healthy_host_guards_eliminate_false_positives() {
    let cfg = HardwarePeripheralsConfig::default();

    // 1. bluetooth.service failed on a server with NO Bluetooth adapters -> zero issues.
    let no_bt_hw = LinuxPeripheralsSnapshot {
      bt_adapters: vec![],
      bt_service_state: Some("failed".into()),
      ..LinuxPeripheralsSnapshot::default()
    };
    assert!(analyze_linux_peripherals(&no_bt_hw, &cfg).is_empty());

    // 2. User toggled Bluetooth off via rfkill while bluetooth.service is active -> zero issues.
    let user_bt_soft_blocked = LinuxPeripheralsSnapshot {
      bt_adapters: vec!["hci0".into()],
      bt_service_state: Some("active".into()),
      bt_service_enabled: Some(true),
      bt_rfkill_soft_blocked: vec!["hci0".into()],
      ..LinuxPeripheralsSnapshot::default()
    };
    assert!(analyze_linux_peripherals(&user_bt_soft_blocked, &cfg).is_empty());

    // 3. Root daemon / SSH session with onboard ALSA (no user desktop runtime) -> zero issues.
    let root_ssh_alsa = LinuxPeripheralsSnapshot {
      alsa_cards: parse_linux_asound_cards(" 0 [PCH]: HDA-Intel - HDA Intel PCH\n"),
      has_user_runtime_session: false,
      wpctl_probe: Some(parse_linux_wpctl_status(
        "Could not connect to PipeWire",
        false,
      )),
      pactl_probe: Some(parse_linux_pactl_info(
        "Connection failure: Connection refused",
        false,
      )),
      ..LinuxPeripheralsSnapshot::default()
    };
    assert!(analyze_linux_peripherals(&root_ssh_alsa, &cfg).is_empty());

    // 4. Headless Xvfb / virtual vkms+vgem CI with llvmpipe and NO physical GPU -> zero issues.
    let headless_xvfb = LinuxPeripheralsSnapshot {
      drm_cards: vec![
        LinuxDrmCard {
          card_name: "card0".into(),
          has_device_dir: true,
          driver: Some("vkms".into()),
          connectors: vec![],
        },
        LinuxDrmCard {
          card_name: "card1".into(),
          has_device_dir: true,
          driver: Some("vgem".into()),
          connectors: vec![],
        },
        LinuxDrmCard {
          card_name: "card2".into(),
          has_device_dir: false,
          driver: None,
          connectors: vec![],
        },
      ],
      gl_renderer: Some("llvmpipe (LLVM 19.1.0, 256 bits)".into()),
      ..LinuxPeripheralsSnapshot::default()
    };
    assert!(analyze_linux_peripherals(&headless_xvfb, &cfg).is_empty());

    // 5. `/proc/self/status` euid parser handles root and non-root cleanly.
    assert_eq!(
      parse_linux_proc_euid("Name:\tjustfixit\nUid:\t0\t0\t0\t0\n"),
      Some(0)
    );
    assert_eq!(
      parse_linux_proc_euid("Name:\tjustfixit\nUid:\t1000\t1000\t1000\t1000\n"),
      Some(1000)
    );
    assert_eq!(parse_linux_proc_euid("Name:\tno_uid\n"), None);
  }

  #[test]
  fn linux_dummy_output_with_alsa_hardware_is_flagged() {
    let cfg = HardwarePeripheralsConfig::default();
    let wpctl_dummy = "\
Audio
 ├─ Sinks:
 │  *   52. Dummy Output [vol: 1.00]
 ├─ Sources:
";
    let pactl_dummy = "Server Name: PulseAudio (on PipeWire 1.0.5)\nDefault Sink: auto_null\n";

    let snap = LinuxPeripheralsSnapshot {
      alsa_cards: parse_linux_asound_cards(" 0 [PCH]: HDA-Intel - HDA Intel PCH\n"),
      pipewire_service_state: Some("active".into()),
      wpctl_probe: Some(parse_linux_wpctl_status(wpctl_dummy, true)),
      pactl_probe: Some(parse_linux_pactl_info(pactl_dummy, true)),
      ..LinuxPeripheralsSnapshot::default()
    };

    let issues = analyze_linux_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "audio-linux-dummy-output");
  }

  #[test]
  fn linux_enabled_but_stopped_bt_service_with_adapter_is_flagged() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = LinuxPeripheralsSnapshot {
      bt_adapters: vec!["hci0".into()],
      bt_service_state: Some("inactive".into()),
      bt_service_enabled: Some(true),
      ..LinuxPeripheralsSnapshot::default()
    };
    let issues = analyze_linux_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "bt-linux-service-stopped");
  }

  #[test]
  fn windows_media_camera_and_disabled_services_do_not_false_positive() {
    let cfg = HardwarePeripheralsConfig::default();
    let snap = WindowsPeripheralsSnapshot {
      has_bluetooth_hardware: true,
      has_audio_hardware: true,
      bthserv: Some(WindowsServiceStatus {
        name: "bthserv".into(),
        start_type: WindowsServiceStartType::Disabled,
        running: false,
      }),
      audiosrv: Some(WindowsServiceStatus {
        name: "Audiosrv".into(),
        start_type: WindowsServiceStartType::Disabled,
        running: false,
      }),
      audio_endpoint_builder: None,
      problem_pnp_devices: vec![PnpDeviceProblem {
        name: "Integrated Webcam Camera".into(),
        device_id: Some("USB\\VID_04F2".into()),
        pnp_class: Some("MEDIA".into()),
        service: Some("usbvideo".into()),
        error_code: 43,
      }],
      stopped_display_driver_services: vec!["amdkmdag".into()],
    };
    let issues = analyze_windows_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "display-windows-driver-stopped");
    assert_eq!(issues[0].fix_package_id, None);
  }

  #[test]
  fn macos_missing_transport_alone_flags_fault_and_boundary_800x600_is_healthy() {
    let cfg = HardwarePeripheralsConfig::default();
    let bt_json = r#"{
      "SPBluetoothDataType": [{
        "controller_properties": {
          "controller_state": "attrib_on",
          "controller_address": "84:2F:57:43:53:E6"
        }
      }]
    }"#;
    let display_json = r#"{
      "SPDisplaysDataType": [{
        "sppci_model": "Apple M4",
        "spdisplays_mtlgpufamilysupport": "spdisplays_metal4",
        "spdisplays_ndrvs": [{
          "_name": "Compact Panel",
          "_spdisplays_pixels": "800 x 600",
          "spdisplays_online": "spdisplays_yes"
        }]
      }]
    }"#;
    let snap = MacosPeripheralsSnapshot {
      bluetoothd_running: Some(true),
      coreaudiod_running: Some(true),
      bluetooth: parse_macos_bluetooth_json(bt_json),
      audio: None,
      displays: parse_macos_displays_json(display_json),
    };
    let issues = analyze_macos_peripherals(&snap, &cfg);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "bt-macos-controller-fault");
  }

  #[test]
  fn linux_rfkill_hard_block_and_mixed_sinks_do_not_false_positive() {
    let rfkill = "0: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: yes\n";
    let (soft, hard) = parse_linux_rfkill_output(rfkill);
    assert!(soft.is_empty());
    assert_eq!(hard, vec!["hci0"]);

    let wpctl_mixed = "\
Audio
 ├─ Sinks:
 │  *   47. Built-in Audio Analog Stereo [vol: 0.70]
 │      52. Dummy Output [vol: 1.00]
";
    let probe = parse_linux_wpctl_status(wpctl_mixed, true);
    assert!(probe.connected);
    assert_eq!(probe.real_sink_count, 1);
    assert!(!probe.dummy_sink_only);

    assert!(is_software_gl_renderer("llvmpipe (LLVM 19.1.0, 256 bits)"));
    assert!(is_software_gl_renderer("SwiftShader"));
    assert!(!is_software_gl_renderer(
      "Mesa Intel(R) Xe Graphics (ADL GT2)"
    ));
  }

  #[cfg(any(target_os = "macos", target_os = "linux"))]
  #[test]
  fn probe_runner_rejects_relative_program_paths_fail_closed() {
    assert!(
      run_probe_bounded(
        "ps",
        &["-eo", "comm"],
        std::time::Duration::from_secs(2),
        4096
      )
      .is_none()
    );
  }
}
