use std::path::PathBuf;

pub fn detect_platform() -> String {
  let os = std::env::consts::OS;
  let arch = std::env::consts::ARCH;
  let arch_label = match arch {
    "aarch64" => "arm64",
    "x86_64" => "x64",
    other => other,
  };
  format!("{}-{}", os, arch_label)
}

/// Hardware tier detection is delegated to the agent (which has sysinfo).
/// The shell returns "unknown" and the agent provides the real value via IPC
/// during bootstrap. This saves ~200KB from the shell binary.
pub fn detect_hardware_tier() -> String {
  "unknown".into()
}

pub fn justfixit_dir() -> PathBuf {
  dirs::home_dir().unwrap_or_default().join(".justfixit")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_detect_platform_format() {
    let platform = detect_platform();
    let parts: Vec<&str> = platform.split('-').collect();
    assert_eq!(parts.len(), 2);
    assert!(
      ["macos", "windows", "linux"].contains(&parts[0]),
      "unexpected OS: {}",
      parts[0]
    );
    assert!(
      ["arm64", "x64"].contains(&parts[1]),
      "unexpected arch: {}",
      parts[1]
    );
  }

  #[test]
  fn test_detect_hardware_tier() {
    let tier = detect_hardware_tier();
    assert_eq!(
      tier, "unknown",
      "shell always returns unknown — agent provides real tier via IPC"
    );
  }

  #[test]
  fn test_justfixit_dir() {
    let dir = justfixit_dir();
    assert!(dir.ends_with(".justfixit"));
  }
}
