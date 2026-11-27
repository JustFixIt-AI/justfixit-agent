//! GPU detection across macOS, Windows, and Linux.
//!
//! Returns [`GpuInfo`] describing the best available GPU. Detection is
//! platform-specific and intentionally **non-blocking** — each platform
//! shells out or queries OS APIs synchronously, so callers should run
//! inside `spawn_blocking` if in an async context.

use serde::Serialize;
use tracing::{debug, warn};

/// GPU hardware type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuType {
  /// Dedicated GPU with its own VRAM (NVIDIA, AMD discrete).
  Discrete,
  /// Integrated GPU sharing system memory (Intel UHD, AMD APU).
  Integrated,
  /// Apple Silicon with unified memory architecture.
  AppleSilicon,
  /// No GPU detected or detection failed.
  None,
}

impl std::fmt::Display for GpuType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Discrete => write!(f, "discrete"),
      Self::Integrated => write!(f, "integrated"),
      Self::AppleSilicon => write!(f, "apple_silicon"),
      Self::None => write!(f, "none"),
    }
  }
}

/// Detected GPU information.
#[derive(Debug, Clone, Serialize)]
pub struct GpuInfo {
  /// Whether a usable GPU was detected.
  pub has_gpu: bool,
  /// Human-readable GPU name (e.g., "NVIDIA GeForce RTX 4060").
  pub name: Option<String>,
  /// Dedicated VRAM in megabytes (None for Apple Silicon / integrated).
  pub vram_mb: Option<u64>,
  /// Classification of the detected GPU.
  pub gpu_type: GpuType,
}

impl GpuInfo {
  /// Returns a fallback when no GPU is detected or detection fails.
  fn none() -> Self {
    Self {
      has_gpu: false,
      name: None,
      vram_mb: None,
      gpu_type: GpuType::None,
    }
  }
}

/// Detect GPU information for the current platform.
pub fn detect() -> GpuInfo {
  let info = detect_platform();
  debug!(
    has_gpu = info.has_gpu,
    name = ?info.name,
    vram_mb = ?info.vram_mb,
    gpu_type = %info.gpu_type,
    "GPU detection complete"
  );
  info
}

// ---------------------------------------------------------------------------
// macOS: system_profiler SPDisplaysDataType -json
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn detect_platform() -> GpuInfo {
  detect_macos()
}

#[cfg(target_os = "macos")]
fn detect_macos() -> GpuInfo {
  let output = match std::process::Command::new("system_profiler")
    .args(["SPDisplaysDataType", "-json"])
    .output()
  {
    Ok(o) if o.status.success() => o,
    Ok(o) => {
      warn!(status = %o.status, "system_profiler failed");
      return GpuInfo::none();
    }
    Err(e) => {
      warn!(error = %e, "failed to run system_profiler");
      return GpuInfo::none();
    }
  };

  let json_str = String::from_utf8_lossy(&output.stdout);
  parse_macos_gpu_json(&json_str)
}

#[cfg(target_os = "macos")]
fn parse_macos_gpu_json(json_str: &str) -> GpuInfo {
  // system_profiler -json returns:
  // { "SPDisplaysDataType": [ { "sppci_model": "Apple M4 Max", ... } ] }
  let parsed: serde_json::Value = match serde_json::from_str(json_str) {
    Ok(v) => v,
    Err(e) => {
      warn!(error = %e, "failed to parse system_profiler JSON");
      return GpuInfo::none();
    }
  };

  let displays = match parsed.get("SPDisplaysDataType").and_then(|v| v.as_array()) {
    Some(arr) => arr,
    None => return GpuInfo::none(),
  };

  // Find the best GPU: prefer discrete, then Apple Silicon, then integrated.
  let mut best: Option<GpuInfo> = None;

  for display in displays {
    let name = display
      .get("sppci_model")
      .and_then(|v| v.as_str())
      .map(String::from);

    let gpu_name = match &name {
      Some(n) => n.as_str(),
      None => continue,
    };

    // Determine GPU type from the chipset name.
    let gpu_type = classify_macos_gpu(gpu_name);

    // VRAM: Apple Silicon uses unified memory, so vram_mb is None.
    // For discrete/integrated, parse sppci_vram or sppci_vram_shared.
    let vram_mb = if gpu_type == GpuType::AppleSilicon {
      None
    } else {
      parse_macos_vram(display)
    };

    let info = GpuInfo {
      has_gpu: true,
      name,
      vram_mb,
      gpu_type,
    };

    // Priority: Discrete > AppleSilicon > Integrated > None
    let dominated = match (&best, &info.gpu_type) {
      (None, _) => true,
      (Some(b), GpuType::Discrete) if b.gpu_type != GpuType::Discrete => true,
      (Some(b), GpuType::AppleSilicon)
        if b.gpu_type != GpuType::Discrete && b.gpu_type != GpuType::AppleSilicon =>
      {
        true
      }
      _ => false,
    };

    if dominated {
      best = Some(info);
    }
  }

  best.unwrap_or_else(GpuInfo::none)
}

#[cfg(target_os = "macos")]
fn classify_macos_gpu(name: &str) -> GpuType {
  let lower = name.to_lowercase();

  // Apple Silicon chips: M1, M2, M3, M4 (with optional Pro/Max/Ultra suffix)
  if lower.starts_with("apple m") {
    return GpuType::AppleSilicon;
  }

  // Discrete GPUs commonly found in older Macs or eGPUs
  if lower.contains("radeon") && !lower.contains("integrated") {
    return GpuType::Discrete;
  }
  if lower.contains("nvidia") || lower.contains("geforce") || lower.contains("quadro") {
    return GpuType::Discrete;
  }

  // Intel integrated
  if lower.contains("intel") {
    return GpuType::Integrated;
  }

  // Unknown — treat as integrated to be conservative
  GpuType::Integrated
}

#[cfg(target_os = "macos")]
fn parse_macos_vram(display: &serde_json::Value) -> Option<u64> {
  // system_profiler reports VRAM as a string like "8 GB" or "2048 MB"
  for key in &["sppci_vram", "sppci_vram_shared"] {
    if let Some(vram_str) = display.get(*key).and_then(|v| v.as_str()) {
      return parse_vram_string(vram_str);
    }
  }
  None
}

#[cfg(target_os = "macos")]
fn parse_vram_string(s: &str) -> Option<u64> {
  let s = s.trim().to_lowercase();
  let parts: Vec<&str> = s.split_whitespace().collect();
  if parts.len() < 2 {
    return None;
  }
  let value: u64 = parts[0].parse().ok()?;
  match parts[1] {
    "gb" => Some(value * 1024),
    "mb" => Some(value),
    "tb" => Some(value * 1024 * 1024),
    _ => None,
  }
}

// ---------------------------------------------------------------------------
// Windows: WMI Win32_VideoController (reuses existing wmi_diag module)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn detect_platform() -> GpuInfo {
  detect_windows()
}

#[cfg(target_os = "windows")]
fn detect_windows() -> GpuInfo {
  use crate::platform::windows::wmi_diag;

  let gpus = match wmi_diag::get_gpu_info() {
    Ok(g) => g,
    Err(e) => {
      warn!(error = %e, "WMI GPU query failed");
      return GpuInfo::none();
    }
  };

  // Find the best GPU: prefer discrete NVIDIA/AMD over integrated Intel.
  let mut best: Option<GpuInfo> = None;

  for gpu in &gpus {
    let name = gpu.name.clone();
    let gpu_type = classify_windows_gpu(name.as_deref().unwrap_or(""));

    // WMI AdapterRAM is in bytes (u32, caps at ~4GB). Use it when available.
    let vram_mb = gpu.adapter_ram.map(|bytes| u64::from(bytes) / 1_048_576);

    let info = GpuInfo {
      has_gpu: true,
      name,
      vram_mb,
      gpu_type,
    };

    let dominated = match (&best, &info.gpu_type) {
      (None, _) => true,
      (Some(b), GpuType::Discrete) if b.gpu_type != GpuType::Discrete => true,
      // Prefer higher VRAM among same type
      (Some(b), t) if *t == b.gpu_type => info.vram_mb > b.vram_mb,
      _ => false,
    };

    if dominated {
      best = Some(info);
    }
  }

  best.unwrap_or_else(GpuInfo::none)
}

#[cfg(target_os = "windows")]
fn classify_windows_gpu(name: &str) -> GpuType {
  let lower = name.to_lowercase();

  if lower.contains("nvidia")
    || lower.contains("geforce")
    || lower.contains("quadro")
    || lower.contains("tesla")
    || lower.contains("rtx")
    || lower.contains("gtx")
  {
    return GpuType::Discrete;
  }

  if lower.contains("radeon") && !lower.contains("vega") && !lower.contains("integrated") {
    return GpuType::Discrete;
  }

  // AMD APU integrated graphics
  if lower.contains("radeon") {
    return GpuType::Integrated;
  }

  if lower.contains("intel") {
    return GpuType::Integrated;
  }

  // Unknown — assume discrete if it has dedicated VRAM presence
  GpuType::Integrated
}

// ---------------------------------------------------------------------------
// Linux: /proc/driver/nvidia/version + lspci fallback
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn detect_platform() -> GpuInfo {
  detect_linux()
}

#[cfg(target_os = "linux")]
fn detect_linux() -> GpuInfo {
  // Strategy 1: Check for NVIDIA driver
  if let Some(info) = detect_linux_nvidia() {
    return info;
  }

  // Strategy 2: Parse lspci for VGA controllers
  if let Some(info) = detect_linux_lspci() {
    return info;
  }

  GpuInfo::none()
}

#[cfg(target_os = "linux")]
fn detect_linux_nvidia() -> Option<GpuInfo> {
  use std::fs;

  // /proc/driver/nvidia/version exists if the NVIDIA driver is loaded.
  if fs::metadata("/proc/driver/nvidia").is_err() {
    return None;
  }

  // Try to get GPU name from nvidia-smi (more reliable than parsing /proc).
  let output = std::process::Command::new("nvidia-smi")
    .args([
      "--query-gpu=name,memory.total",
      "--format=csv,noheader,nounits",
    ])
    .output()
    .ok()?;

  if !output.status.success() {
    // NVIDIA driver loaded but nvidia-smi failed — still report as discrete.
    return Some(GpuInfo {
      has_gpu: true,
      name: Some("NVIDIA GPU (driver loaded)".to_string()),
      vram_mb: None,
      gpu_type: GpuType::Discrete,
    });
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  // nvidia-smi outputs lines like: "NVIDIA GeForce RTX 4060, 8192"
  let line = stdout.lines().next()?;
  let parts: Vec<&str> = line.splitn(2, ", ").collect();
  let name = parts.first().map(|s| s.trim().to_string());
  let vram_mb = parts.get(1).and_then(|s| s.trim().parse::<u64>().ok());

  Some(GpuInfo {
    has_gpu: true,
    name,
    vram_mb,
    gpu_type: GpuType::Discrete,
  })
}

#[cfg(target_os = "linux")]
fn detect_linux_lspci() -> Option<GpuInfo> {
  let output = std::process::Command::new("lspci").output().ok()?;

  if !output.status.success() {
    return None;
  }

  let stdout = String::from_utf8_lossy(&output.stdout);

  // Look for VGA-compatible or 3D controller lines.
  let mut best: Option<GpuInfo> = None;

  for line in stdout.lines() {
    let lower = line.to_lowercase();
    if !lower.contains("vga") && !lower.contains("3d controller") && !lower.contains("display") {
      continue;
    }

    // Extract the device description after the class label.
    // Format: "01:00.0 VGA compatible controller: NVIDIA Corporation GeForce RTX 4060 (rev a1)"
    let description = line.split(": ").nth(1).unwrap_or(line).trim().to_string();

    let gpu_type = classify_linux_gpu(&description);

    let info = GpuInfo {
      has_gpu: true,
      name: Some(description),
      vram_mb: None, // lspci doesn't report VRAM
      gpu_type,
    };

    let dominated = match (&best, &info.gpu_type) {
      (None, _) => true,
      (Some(b), GpuType::Discrete) if b.gpu_type != GpuType::Discrete => true,
      _ => false,
    };

    if dominated {
      best = Some(info);
    }
  }

  best
}

#[cfg(target_os = "linux")]
fn classify_linux_gpu(description: &str) -> GpuType {
  let lower = description.to_lowercase();

  if lower.contains("nvidia")
    || lower.contains("geforce")
    || lower.contains("quadro")
    || lower.contains("tesla")
  {
    return GpuType::Discrete;
  }

  if lower.contains("radeon") && !lower.contains("vega") && !lower.contains("integrated") {
    return GpuType::Discrete;
  }

  if lower.contains("intel") {
    return GpuType::Integrated;
  }

  // AMD APU
  if lower.contains("radeon") {
    return GpuType::Integrated;
  }

  GpuType::Integrated
}

// ---------------------------------------------------------------------------
// Unsupported platforms
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn detect_platform() -> GpuInfo {
  debug!("GPU detection not supported on this platform");
  GpuInfo::none()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn gpu_info_none_has_correct_defaults() {
    let info = GpuInfo::none();
    assert!(!info.has_gpu);
    assert!(info.name.is_none());
    assert!(info.vram_mb.is_none());
    assert_eq!(info.gpu_type, GpuType::None);
  }

  #[test]
  fn detect_returns_valid_info() {
    // Should not panic on any platform.
    let info = detect();
    // On CI/containers without GPU, has_gpu may be false.
    // On developer machines, it should detect something.
    // Just verify it returns without error.
    let _ = info;
  }

  #[test]
  fn gpu_type_display() {
    assert_eq!(GpuType::Discrete.to_string(), "discrete");
    assert_eq!(GpuType::Integrated.to_string(), "integrated");
    assert_eq!(GpuType::AppleSilicon.to_string(), "apple_silicon");
    assert_eq!(GpuType::None.to_string(), "none");
  }

  // macOS-specific parser tests
  #[cfg(target_os = "macos")]
  mod macos_tests {
    use super::*;

    #[test]
    fn parse_apple_silicon_m4_max() {
      let json = r#"{
        "SPDisplaysDataType": [{
          "sppci_model": "Apple M4 Max",
          "sppci_bus": "sppci_bus_builtin",
          "sppci_cores": "40"
        }]
      }"#;
      let info = parse_macos_gpu_json(json);
      assert!(info.has_gpu);
      assert_eq!(info.name.as_deref(), Some("Apple M4 Max"));
      assert_eq!(info.gpu_type, GpuType::AppleSilicon);
      assert!(info.vram_mb.is_none()); // unified memory
    }

    #[test]
    fn parse_apple_silicon_m1() {
      let json = r#"{
        "SPDisplaysDataType": [{
          "sppci_model": "Apple M1"
        }]
      }"#;
      let info = parse_macos_gpu_json(json);
      assert!(info.has_gpu);
      assert_eq!(info.gpu_type, GpuType::AppleSilicon);
    }

    #[test]
    fn parse_intel_integrated() {
      let json = r#"{
        "SPDisplaysDataType": [{
          "sppci_model": "Intel UHD Graphics 630",
          "sppci_vram_shared": "1536 MB"
        }]
      }"#;
      let info = parse_macos_gpu_json(json);
      assert!(info.has_gpu);
      assert_eq!(info.gpu_type, GpuType::Integrated);
      assert_eq!(info.vram_mb, Some(1536));
    }

    #[test]
    fn parse_discrete_radeon() {
      let json = r#"{
        "SPDisplaysDataType": [{
          "sppci_model": "AMD Radeon Pro 5500M",
          "sppci_vram": "8 GB"
        }]
      }"#;
      let info = parse_macos_gpu_json(json);
      assert!(info.has_gpu);
      assert_eq!(info.gpu_type, GpuType::Discrete);
      assert_eq!(info.vram_mb, Some(8192));
    }

    #[test]
    fn parse_prefers_discrete_over_integrated() {
      let json = r#"{
        "SPDisplaysDataType": [
          {
            "sppci_model": "Intel UHD Graphics 630",
            "sppci_vram_shared": "1536 MB"
          },
          {
            "sppci_model": "AMD Radeon Pro 5500M",
            "sppci_vram": "8 GB"
          }
        ]
      }"#;
      let info = parse_macos_gpu_json(json);
      assert!(info.has_gpu);
      assert_eq!(info.gpu_type, GpuType::Discrete);
      assert_eq!(info.name.as_deref(), Some("AMD Radeon Pro 5500M"));
    }

    #[test]
    fn parse_empty_displays() {
      let json = r#"{ "SPDisplaysDataType": [] }"#;
      let info = parse_macos_gpu_json(json);
      assert!(!info.has_gpu);
      assert_eq!(info.gpu_type, GpuType::None);
    }

    #[test]
    fn parse_missing_key() {
      let json = r#"{ "other_key": [] }"#;
      let info = parse_macos_gpu_json(json);
      assert!(!info.has_gpu);
    }

    #[test]
    fn parse_vram_string_gb() {
      assert_eq!(parse_vram_string("8 GB"), Some(8192));
    }

    #[test]
    fn parse_vram_string_mb() {
      assert_eq!(parse_vram_string("1536 MB"), Some(1536));
    }

    #[test]
    fn parse_vram_string_invalid() {
      assert_eq!(parse_vram_string("unknown"), None);
      assert_eq!(parse_vram_string(""), None);
    }

    #[test]
    fn classify_nvidia_egpu() {
      assert_eq!(
        classify_macos_gpu("NVIDIA GeForce GTX 1080 Ti"),
        GpuType::Discrete
      );
    }

    #[test]
    fn classify_m2_pro() {
      assert_eq!(classify_macos_gpu("Apple M2 Pro"), GpuType::AppleSilicon);
    }

    #[test]
    fn classify_m3_ultra() {
      assert_eq!(classify_macos_gpu("Apple M3 Ultra"), GpuType::AppleSilicon);
    }
  }

  // Windows-specific classifier tests
  #[cfg(target_os = "windows")]
  mod windows_tests {
    use super::*;

    #[test]
    fn classify_nvidia_rtx() {
      assert_eq!(
        classify_windows_gpu("NVIDIA GeForce RTX 4060"),
        GpuType::Discrete
      );
    }

    #[test]
    fn classify_amd_discrete() {
      assert_eq!(
        classify_windows_gpu("AMD Radeon RX 7900 XTX"),
        GpuType::Discrete
      );
    }

    #[test]
    fn classify_intel_integrated() {
      assert_eq!(
        classify_windows_gpu("Intel(R) UHD Graphics 770"),
        GpuType::Integrated
      );
    }

    #[test]
    fn classify_amd_vega_integrated() {
      assert_eq!(
        classify_windows_gpu("AMD Radeon Vega 8 Graphics"),
        GpuType::Integrated
      );
    }
  }

  // Linux-specific classifier tests
  #[cfg(target_os = "linux")]
  mod linux_tests {
    use super::*;

    #[test]
    fn classify_nvidia_discrete() {
      assert_eq!(
        classify_linux_gpu("NVIDIA Corporation GeForce RTX 4060 (rev a1)"),
        GpuType::Discrete
      );
    }

    #[test]
    fn classify_amd_discrete() {
      assert_eq!(
        classify_linux_gpu("Advanced Micro Devices, Inc. [AMD/ATI] Navi 10 [Radeon RX 5600 OXT]"),
        GpuType::Discrete
      );
    }

    #[test]
    fn classify_intel_integrated() {
      assert_eq!(
        classify_linux_gpu("Intel Corporation UHD Graphics 630"),
        GpuType::Integrated
      );
    }
  }
}
