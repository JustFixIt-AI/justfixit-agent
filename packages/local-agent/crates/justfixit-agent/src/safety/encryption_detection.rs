//! Disk encryption detection for FileVault, BitLocker, and LUKS.
//!
//! Before executing fixes that touch boot configuration, disk partitions, or
//! system recovery partitions, the executor checks encryption status. If the
//! boot volume is encrypted, additional warnings are surfaced in the consent
//! dialog and explicit user acknowledgment is required.

use tracing::info;
#[cfg(target_os = "macos")]
use tracing::{debug, warn};

#[derive(Debug, Clone, Default)]
pub struct EncryptionStatus {
  pub is_encrypted: bool,
  pub encryption_type: Option<String>,
  pub boot_volume_encrypted: bool,
  pub details: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EncryptionDetectionError {
  #[error("command execution failed: {0}")]
  CommandFailed(String),

  #[error("unsupported platform for encryption detection")]
  UnsupportedPlatform,
}

/// Detect disk encryption on the current platform.
pub fn detect_encryption() -> Result<EncryptionStatus, EncryptionDetectionError> {
  #[cfg(target_os = "macos")]
  {
    detect_filevault()
  }
  #[cfg(target_os = "windows")]
  {
    detect_bitlocker()
  }
  #[cfg(target_os = "linux")]
  {
    detect_luks()
  }
  #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
  {
    Err(EncryptionDetectionError::UnsupportedPlatform)
  }
}

/// Detect FileVault encryption on macOS by running `fdesetup status`.
#[cfg(target_os = "macos")]
pub fn detect_filevault() -> Result<EncryptionStatus, EncryptionDetectionError> {
  detect_filevault_from_command()
}

/// Actual implementation that runs the system command.
#[cfg(target_os = "macos")]
fn detect_filevault_from_command() -> Result<EncryptionStatus, EncryptionDetectionError> {
  let output = std::process::Command::new("fdesetup")
    .arg("status")
    .output();

  match output {
    Ok(o) => {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      let stderr = String::from_utf8_lossy(&o.stderr).to_string();

      if !o.status.success() {
        // fdesetup may fail if not running as root — still parse what we can
        if stderr.contains("not found") || stderr.contains("No such file") {
          warn!("fdesetup not found on this system");
          return Ok(EncryptionStatus {
            details: "fdesetup command not found".into(),
            ..Default::default()
          });
        }
        debug!(stderr = %stderr, "fdesetup returned non-zero exit");
      }

      Ok(parse_fdesetup_output(&stdout))
    }
    Err(e) => {
      if e.kind() == std::io::ErrorKind::NotFound {
        info!("fdesetup binary not found — assuming non-encrypted or non-macOS");
        Ok(EncryptionStatus {
          details: "fdesetup not available".into(),
          ..Default::default()
        })
      } else {
        Err(EncryptionDetectionError::CommandFailed(e.to_string()))
      }
    }
  }
}

/// Detect BitLocker encryption on Windows via `manage-bde -status C:`.
///
/// Parses the output to determine encryption method, protection status,
/// and lock status. Handles the case where BitLocker is not installed.
#[cfg(target_os = "windows")]
pub fn detect_bitlocker() -> Result<EncryptionStatus, EncryptionDetectionError> {
  info!("BitLocker detection: querying manage-bde");
  detect_bitlocker_from_command()
}

#[cfg(target_os = "windows")]
fn detect_bitlocker_from_command() -> Result<EncryptionStatus, EncryptionDetectionError> {
  let output = std::process::Command::new("manage-bde")
    .args(["-status", "C:"])
    .output();

  match output {
    Ok(o) => {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      let stderr = String::from_utf8_lossy(&o.stderr).to_string();

      if !o.status.success() {
        // manage-bde may not be installed (e.g., Windows Home)
        if stderr.contains("not recognized")
          || stderr.contains("not found")
          || stderr.contains("is not installed")
        {
          info!("manage-bde not available -- BitLocker may not be supported on this edition");
          return Ok(EncryptionStatus {
            details: "BitLocker not available (manage-bde not found)".into(),
            ..Default::default()
          });
        }
        // Other errors (e.g., needs admin)
        return Ok(EncryptionStatus {
          details: format!("manage-bde failed: {stderr}"),
          ..Default::default()
        });
      }

      Ok(parse_manage_bde_output(&stdout))
    }
    Err(e) => {
      if e.kind() == std::io::ErrorKind::NotFound {
        info!("manage-bde binary not found -- BitLocker not available");
        Ok(EncryptionStatus {
          details: "manage-bde not available".into(),
          ..Default::default()
        })
      } else {
        Err(EncryptionDetectionError::CommandFailed(e.to_string()))
      }
    }
  }
}

/// Parse the output of `manage-bde -status C:`.
///
/// Example output:
/// ```text
/// BitLocker Drive Encryption: Configuration Tool version 10.0.22621
///
/// Volume C: [Windows]
/// [OS Volume]
///
///     Size:                 475.71 GB
///     BitLocker Version:    2.0
///     Conversion Status:    Fully Encrypted
///     Percentage Encrypted: 100.0%
///     Encryption Method:    XTS-AES 256
///     Protection Status:    Protection On
///     Lock Status:          Unlocked
///     Identification Field: Unknown
///     Key Protectors:
///         TPM
///         Numerical Password
/// ```
pub fn parse_manage_bde_output(output: &str) -> EncryptionStatus {
  let lower = output.to_lowercase();

  // Check if BitLocker is active
  let conversion_status = extract_bde_field(output, "Conversion Status:");
  let protection_status = extract_bde_field(output, "Protection Status:");
  let encryption_method = extract_bde_field(output, "Encryption Method:");
  let percentage = extract_bde_field(output, "Percentage Encrypted:");
  let lock_status = extract_bde_field(output, "Lock Status:");

  let is_encrypted = conversion_status
    .as_ref()
    .map(|s| {
      let l = s.to_lowercase();
      l.contains("fully encrypted")
        || l.contains("encryption in progress")
        || l.contains("used space only encrypted")
    })
    .unwrap_or(false);

  let protection_on = protection_status
    .as_ref()
    .map(|s| s.to_lowercase().contains("protection on"))
    .unwrap_or(false);

  // Build details string
  let mut details = Vec::new();

  if is_encrypted {
    if let Some(ref method) = encryption_method {
      details.push(format!("BitLocker enabled ({method})"));
    } else {
      details.push("BitLocker enabled".to_string());
    }
  } else if lower.contains("fully decrypted") {
    details.push("BitLocker is fully decrypted".to_string());
  } else {
    details.push("BitLocker not active".to_string());
  }

  if let Some(ref pct) = percentage {
    if !pct.contains("100") {
      details.push(format!("encryption progress: {pct}"));
    }
  }

  if let Some(ref lock) = lock_status {
    details.push(format!("lock status: {lock}"));
  }

  if protection_on {
    details.push("protection: on".to_string());
  }

  let encryption_type = if is_encrypted {
    Some(format!(
      "BitLocker{}",
      encryption_method
        .as_ref()
        .map(|m| format!(" ({m})"))
        .unwrap_or_default()
    ))
  } else {
    None
  };

  EncryptionStatus {
    is_encrypted,
    encryption_type,
    boot_volume_encrypted: is_encrypted,
    details: details.join("; "),
  }
}

/// Extract a field value from manage-bde output.
fn extract_bde_field(output: &str, label: &str) -> Option<String> {
  let lower_label = label.to_lowercase();
  for line in output.lines() {
    let trimmed = line.trim();
    let lower_line = trimmed.to_lowercase();
    if lower_line.starts_with(&lower_label) {
      let value = &trimmed[label.len()..].trim();
      if !value.is_empty() {
        return Some(value.to_string());
      }
    }
  }
  None
}

/// Detect LUKS encryption on Linux (stub — real implementation checks `/etc/crypttab` + `lsblk`).
#[cfg(target_os = "linux")]
pub fn detect_luks() -> Result<EncryptionStatus, EncryptionDetectionError> {
  // TODO: implement via /etc/crypttab + lsblk -f when Linux agent is active
  info!("LUKS detection: stub implementation");
  Ok(EncryptionStatus {
    details: "LUKS detection not yet implemented".into(),
    ..Default::default()
  })
}

/// Parse the output of `fdesetup status` into an `EncryptionStatus`.
///
/// Known outputs:
///   - "FileVault is On."
///   - "FileVault is Off."
///   - "FileVault is On. Encryption in progress: ..."
///   - "FileVault is On. Decryption in progress: ..."
pub fn parse_fdesetup_output(output: &str) -> EncryptionStatus {
  let trimmed = output.trim();

  if trimmed.contains("FileVault is On") {
    let mut details = "FileVault is enabled".to_string();
    if trimmed.contains("Encryption in progress") {
      details.push_str(" (encryption in progress)");
    }
    if trimmed.contains("Decryption in progress") {
      details.push_str(" (decryption in progress)");
    }

    EncryptionStatus {
      is_encrypted: true,
      encryption_type: Some("FileVault".into()),
      boot_volume_encrypted: true,
      details,
    }
  } else if trimmed.contains("FileVault is Off") {
    EncryptionStatus {
      is_encrypted: false,
      encryption_type: None,
      boot_volume_encrypted: false,
      details: "FileVault is disabled".into(),
    }
  } else {
    EncryptionStatus {
      is_encrypted: false,
      encryption_type: None,
      boot_volume_encrypted: false,
      details: format!("unrecognized fdesetup output: {}", trimmed),
    }
  }
}

/// Check whether a given fix affects areas that require encryption awareness.
///
/// Returns true if the fix touches boot configuration, disk partitions, or
/// system recovery partitions.
pub fn fix_affects_encrypted_areas(affected_paths: &[&str]) -> bool {
  const SENSITIVE_PREFIXES: &[&str] = &[
    "/System/Library/CoreServices/boot",
    "/System/Library/Kernels",
    "/usr/standalone/firmware",
    "/private/var/db/BootCache",
    "/Volumes/Recovery",
    "/dev/disk",
    "C:\\Boot",
    "C:\\Windows\\Boot",
    "C:\\Recovery",
    "/boot",
    "/boot/efi",
    "/boot/grub",
  ];

  affected_paths.iter().any(|path| {
    SENSITIVE_PREFIXES
      .iter()
      .any(|prefix| path.starts_with(prefix))
  })
}

/// Generate a warning message for the consent dialog when boot volume is encrypted.
pub fn encryption_warning(status: &EncryptionStatus) -> Option<String> {
  if !status.boot_volume_encrypted {
    return None;
  }

  let enc_type = status
    .encryption_type
    .as_deref()
    .unwrap_or("disk encryption");

  Some(format!(
    "WARNING: Your boot volume is protected by {}. \
         This fix modifies system areas that could affect your ability to boot. \
         A system snapshot will be created before proceeding, but in rare cases \
         you may need your {} recovery key to restore access. \
         Please ensure you have your recovery key available before continuing.",
    enc_type, enc_type
  ))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_filevault_on() {
    let output = "FileVault is On.\n";
    let status = parse_fdesetup_output(output);
    assert!(status.is_encrypted);
    assert_eq!(status.encryption_type, Some("FileVault".into()));
    assert!(status.boot_volume_encrypted);
  }

  #[test]
  fn parse_filevault_off() {
    let output = "FileVault is Off.\n";
    let status = parse_fdesetup_output(output);
    assert!(!status.is_encrypted);
    assert_eq!(status.encryption_type, None);
    assert!(!status.boot_volume_encrypted);
  }

  #[test]
  fn parse_filevault_encryption_in_progress() {
    let output = "FileVault is On.\nEncryption in progress: Percent completed = 45.2\n";
    let status = parse_fdesetup_output(output);
    assert!(status.is_encrypted);
    assert!(status.details.contains("encryption in progress"));
  }

  #[test]
  fn parse_filevault_decryption_in_progress() {
    let output = "FileVault is On.\nDecryption in progress: Percent completed = 80.0\n";
    let status = parse_fdesetup_output(output);
    assert!(status.is_encrypted);
    assert!(status.details.contains("decryption in progress"));
  }

  #[test]
  fn parse_unexpected_output() {
    let output = "something completely different";
    let status = parse_fdesetup_output(output);
    assert!(!status.is_encrypted);
    assert!(status.details.contains("unrecognized"));
  }

  #[test]
  fn parse_empty_output() {
    let status = parse_fdesetup_output("");
    assert!(!status.is_encrypted);
  }

  #[test]
  fn fix_affects_encrypted_areas_detects_boot() {
    assert!(fix_affects_encrypted_areas(&[
      "/System/Library/CoreServices/boot.efi"
    ]));
    assert!(fix_affects_encrypted_areas(&["/boot/grub/grub.cfg"]));
    assert!(fix_affects_encrypted_areas(&["C:\\Boot\\BCD"]));
  }

  #[test]
  fn fix_affects_encrypted_areas_ignores_safe_paths() {
    assert!(!fix_affects_encrypted_areas(&["/usr/local/bin/myapp"]));
    assert!(!fix_affects_encrypted_areas(&["/tmp/fix-output.log"]));
    assert!(!fix_affects_encrypted_areas(&["/Applications/Safari.app"]));
  }

  #[test]
  fn encryption_warning_when_encrypted() {
    let status = EncryptionStatus {
      is_encrypted: true,
      encryption_type: Some("FileVault".into()),
      boot_volume_encrypted: true,
      details: "FileVault is enabled".into(),
    };
    let warning = encryption_warning(&status);
    assert!(warning.is_some());
    let text = warning.unwrap();
    assert!(text.contains("FileVault"));
    assert!(text.contains("recovery key"));
  }

  #[test]
  fn encryption_warning_when_not_encrypted() {
    let status = EncryptionStatus::default();
    assert!(encryption_warning(&status).is_none());
  }

  // --- BitLocker (manage-bde) parsing tests ---

  #[test]
  fn parse_manage_bde_fully_encrypted() {
    let output = "\
BitLocker Drive Encryption: Configuration Tool version 10.0.22621

Volume C: [Windows]
[OS Volume]

    Size:                 475.71 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 256
    Protection Status:    Protection On
    Lock Status:          Unlocked
    Key Protectors:
        TPM
        Numerical Password
";
    let status = parse_manage_bde_output(output);
    assert!(status.is_encrypted);
    assert!(status.boot_volume_encrypted);
    assert!(
      status
        .encryption_type
        .as_ref()
        .unwrap()
        .contains("BitLocker")
    );
    assert!(
      status
        .encryption_type
        .as_ref()
        .unwrap()
        .contains("XTS-AES 256")
    );
    assert!(status.details.contains("protection: on"));
    assert!(status.details.contains("lock status: Unlocked"));
  }

  #[test]
  fn parse_manage_bde_fully_decrypted() {
    let output = "\
Volume C: [Windows]

    Size:                 475.71 GB
    Conversion Status:    Fully Decrypted
    Percentage Encrypted: 0.0%
    Encryption Method:    None
    Protection Status:    Protection Off
    Lock Status:          Unlocked
";
    let status = parse_manage_bde_output(output);
    assert!(!status.is_encrypted);
    assert!(!status.boot_volume_encrypted);
    assert!(status.encryption_type.is_none());
    assert!(status.details.contains("fully decrypted"));
  }

  #[test]
  fn parse_manage_bde_encryption_in_progress() {
    let output = "\
Volume C: [Windows]

    Size:                 475.71 GB
    Conversion Status:    Encryption in Progress
    Percentage Encrypted: 45.2%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection On
    Lock Status:          Unlocked
";
    let status = parse_manage_bde_output(output);
    assert!(status.is_encrypted);
    assert!(status.boot_volume_encrypted);
    assert!(status.details.contains("encryption progress: 45.2%"));
  }

  #[test]
  fn parse_manage_bde_empty_output() {
    let status = parse_manage_bde_output("");
    assert!(!status.is_encrypted);
    assert!(!status.boot_volume_encrypted);
  }

  #[test]
  fn extract_bde_field_works() {
    let output = "    Protection Status:    Protection On\n    Lock Status:          Unlocked\n";
    assert_eq!(
      extract_bde_field(output, "Protection Status:"),
      Some("Protection On".into())
    );
    assert_eq!(
      extract_bde_field(output, "Lock Status:"),
      Some("Unlocked".into())
    );
    assert_eq!(extract_bde_field(output, "Missing Field:"), None);
  }
}
