//! Default problem signatures for bootstrapping the local database.
//!
//! These 20 common problems cover the most frequently encountered
//! issues across Windows, macOS, and Linux. Each signature includes
//! realistic symptoms and maps to a plausible JFX fix package ID.

use super::problem_db::ProblemSignature;

/// Generate the default set of 20 common problem signatures.
///
/// These are used to bootstrap a fresh installation's signature database
/// so that the agent can match common problems immediately without
/// needing to download signatures from the cloud.
pub fn seed_default_signatures() -> Vec<ProblemSignature> {
  vec![
    ProblemSignature {
      id: "sig-001-printer-spooler".into(),
      description: "Printer not printing / spooler stuck".into(),
      symptoms: vec![
        "printer not printing".into(),
        "print spooler stuck".into(),
        "print job queued but nothing happens".into(),
        "printer offline".into(),
        "cannot print documents".into(),
        "print queue not clearing".into(),
      ],
      fix_package_id: "jfx-fix-printer-spooler-v1".into(),
      platform: "windows".into(),
      category: "printer".into(),
      success_count: 150,
      failure_count: 12,
      confidence: 0.93,
    },
    ProblemSignature {
      id: "sig-002-wifi-connect".into(),
      description: "WiFi won't connect".into(),
      symptoms: vec![
        "wifi not connecting".into(),
        "wireless network unavailable".into(),
        "cannot connect to wifi".into(),
        "no internet connection wifi".into(),
        "wifi keeps disconnecting".into(),
        "wifi adapter not found".into(),
      ],
      fix_package_id: "jfx-fix-wifi-reset-v1".into(),
      platform: "all".into(),
      category: "network".into(),
      success_count: 200,
      failure_count: 30,
      confidence: 0.87,
    },
    ProblemSignature {
      id: "sig-003-windows-update".into(),
      description: "Windows Update stuck or failed".into(),
      symptoms: vec![
        "windows update stuck".into(),
        "update failed to install".into(),
        "windows update error".into(),
        "update downloading forever".into(),
        "pending restart for update".into(),
        "update rollback".into(),
      ],
      fix_package_id: "jfx-fix-windows-update-v1".into(),
      platform: "windows".into(),
      category: "update".into(),
      success_count: 180,
      failure_count: 25,
      confidence: 0.88,
    },
    ProblemSignature {
      id: "sig-004-bsod".into(),
      description: "Blue screen of death (BSOD)".into(),
      symptoms: vec![
        "blue screen of death".into(),
        "BSOD error".into(),
        "computer crashed blue screen".into(),
        "stop error code".into(),
        "system crash restart".into(),
        "IRQL_NOT_LESS_OR_EQUAL".into(),
        "KERNEL_DATA_INPAGE_ERROR".into(),
      ],
      fix_package_id: "jfx-fix-bsod-diagnostics-v1".into(),
      platform: "windows".into(),
      category: "crash".into(),
      success_count: 90,
      failure_count: 35,
      confidence: 0.72,
    },
    ProblemSignature {
      id: "sig-005-slow-computer".into(),
      description: "Slow computer / high CPU usage".into(),
      symptoms: vec![
        "computer running slow".into(),
        "high CPU usage".into(),
        "computer freezing".into(),
        "everything is slow".into(),
        "programs taking long to open".into(),
        "fan running loud".into(),
        "system lag".into(),
      ],
      fix_package_id: "jfx-fix-performance-tune-v1".into(),
      platform: "all".into(),
      category: "performance".into(),
      success_count: 220,
      failure_count: 20,
      confidence: 0.92,
    },
    ProblemSignature {
      id: "sig-006-disk-full".into(),
      description: "Disk space full".into(),
      symptoms: vec![
        "disk space full".into(),
        "low disk space warning".into(),
        "no space left on device".into(),
        "cannot save files disk full".into(),
        "C drive full".into(),
        "storage almost full".into(),
      ],
      fix_package_id: "jfx-fix-disk-cleanup-v1".into(),
      platform: "all".into(),
      category: "disk".into(),
      success_count: 250,
      failure_count: 10,
      confidence: 0.96,
    },
    ProblemSignature {
      id: "sig-007-app-crash".into(),
      description: "Application won't open or crashes".into(),
      symptoms: vec![
        "application not responding".into(),
        "program crashes on start".into(),
        "app won't open".into(),
        "application has stopped working".into(),
        "program freezes".into(),
        "force quit application".into(),
      ],
      fix_package_id: "jfx-fix-app-repair-v1".into(),
      platform: "all".into(),
      category: "application".into(),
      success_count: 130,
      failure_count: 40,
      confidence: 0.76,
    },
    ProblemSignature {
      id: "sig-008-no-sound".into(),
      description: "No sound / audio not working".into(),
      symptoms: vec![
        "no sound from speakers".into(),
        "audio not working".into(),
        "no audio output".into(),
        "sound stopped working".into(),
        "volume but no sound".into(),
        "audio device not found".into(),
      ],
      fix_package_id: "jfx-fix-audio-reset-v1".into(),
      platform: "all".into(),
      category: "audio".into(),
      success_count: 160,
      failure_count: 18,
      confidence: 0.90,
    },
    ProblemSignature {
      id: "sig-009-usb-not-recognized".into(),
      description: "USB device not recognized".into(),
      symptoms: vec![
        "USB device not recognized".into(),
        "USB not working".into(),
        "USB drive not showing up".into(),
        "unknown USB device".into(),
        "USB port not working".into(),
        "device descriptor request failed".into(),
      ],
      fix_package_id: "jfx-fix-usb-reset-v1".into(),
      platform: "all".into(),
      category: "hardware".into(),
      success_count: 140,
      failure_count: 22,
      confidence: 0.86,
    },
    ProblemSignature {
      id: "sig-010-display-resolution".into(),
      description: "Display resolution wrong".into(),
      symptoms: vec![
        "screen resolution wrong".into(),
        "display too big".into(),
        "display too small".into(),
        "blurry screen".into(),
        "resolution changed after update".into(),
        "cannot change resolution".into(),
      ],
      fix_package_id: "jfx-fix-display-settings-v1".into(),
      platform: "all".into(),
      category: "display".into(),
      success_count: 110,
      failure_count: 8,
      confidence: 0.93,
    },
    ProblemSignature {
      id: "sig-011-bluetooth".into(),
      description: "Bluetooth not connecting".into(),
      symptoms: vec![
        "bluetooth not connecting".into(),
        "bluetooth device not found".into(),
        "bluetooth not working".into(),
        "cannot pair bluetooth".into(),
        "bluetooth disappeared".into(),
        "bluetooth adapter missing".into(),
      ],
      fix_package_id: "jfx-fix-bluetooth-reset-v1".into(),
      platform: "all".into(),
      category: "network".into(),
      success_count: 120,
      failure_count: 20,
      confidence: 0.86,
    },
    ProblemSignature {
      id: "sig-012-vpn-failed".into(),
      description: "VPN connection failed".into(),
      symptoms: vec![
        "VPN connection failed".into(),
        "cannot connect to VPN".into(),
        "VPN disconnects frequently".into(),
        "VPN authentication error".into(),
        "VPN tunnel not established".into(),
      ],
      fix_package_id: "jfx-fix-vpn-repair-v1".into(),
      platform: "all".into(),
      category: "network".into(),
      success_count: 80,
      failure_count: 30,
      confidence: 0.73,
    },
    ProblemSignature {
      id: "sig-013-browser-slow".into(),
      description: "Browser slow / high memory usage".into(),
      symptoms: vec![
        "browser running slow".into(),
        "browser using too much memory".into(),
        "chrome high memory".into(),
        "browser tabs crashing".into(),
        "web pages loading slowly".into(),
        "browser not responding".into(),
      ],
      fix_package_id: "jfx-fix-browser-cleanup-v1".into(),
      platform: "all".into(),
      category: "application".into(),
      success_count: 170,
      failure_count: 15,
      confidence: 0.92,
    },
    ProblemSignature {
      id: "sig-014-firewall-blocking".into(),
      description: "Firewall blocking application".into(),
      symptoms: vec![
        "firewall blocking app".into(),
        "application blocked by firewall".into(),
        "cannot access network firewall".into(),
        "firewall preventing connection".into(),
        "program needs firewall exception".into(),
      ],
      fix_package_id: "jfx-fix-firewall-rules-v1".into(),
      platform: "all".into(),
      category: "network".into(),
      success_count: 95,
      failure_count: 15,
      confidence: 0.86,
    },
    ProblemSignature {
      id: "sig-015-dns-failed".into(),
      description: "DNS resolution failed".into(),
      symptoms: vec![
        "DNS resolution failed".into(),
        "cannot resolve hostname".into(),
        "DNS server not responding".into(),
        "website not found".into(),
        "ERR_NAME_NOT_RESOLVED".into(),
        "nslookup failed".into(),
      ],
      fix_package_id: "jfx-fix-dns-reset-v1".into(),
      platform: "all".into(),
      category: "network".into(),
      success_count: 190,
      failure_count: 10,
      confidence: 0.95,
    },
    ProblemSignature {
      id: "sig-016-file-permissions".into(),
      description: "File permissions error".into(),
      symptoms: vec![
        "access denied".into(),
        "permission denied".into(),
        "cannot write to file".into(),
        "file is read only".into(),
        "insufficient permissions".into(),
        "operation not permitted".into(),
      ],
      fix_package_id: "jfx-fix-permissions-repair-v1".into(),
      platform: "all".into(),
      category: "filesystem".into(),
      success_count: 100,
      failure_count: 25,
      confidence: 0.80,
    },
    ProblemSignature {
      id: "sig-017-antivirus-scan".into(),
      description: "Antivirus scan needed".into(),
      symptoms: vec![
        "computer might have virus".into(),
        "malware detected".into(),
        "suspicious activity".into(),
        "antivirus out of date".into(),
        "security scan needed".into(),
        "potential threat found".into(),
      ],
      fix_package_id: "jfx-fix-antivirus-scan-v1".into(),
      platform: "windows".into(),
      category: "security".into(),
      success_count: 140,
      failure_count: 5,
      confidence: 0.97,
    },
    ProblemSignature {
      id: "sig-018-time-sync".into(),
      description: "System clock wrong / time sync failed".into(),
      symptoms: vec![
        "system time wrong".into(),
        "clock is incorrect".into(),
        "time sync failed".into(),
        "NTP server unreachable".into(),
        "certificate errors due to time".into(),
        "time keeps resetting".into(),
      ],
      fix_package_id: "jfx-fix-time-sync-v1".into(),
      platform: "all".into(),
      category: "system".into(),
      success_count: 170,
      failure_count: 5,
      confidence: 0.97,
    },
    ProblemSignature {
      id: "sig-019-input-device".into(),
      description: "Keyboard or mouse not responding".into(),
      symptoms: vec![
        "keyboard not working".into(),
        "mouse not responding".into(),
        "keyboard typing wrong characters".into(),
        "mouse cursor frozen".into(),
        "input device not recognized".into(),
        "trackpad not working".into(),
      ],
      fix_package_id: "jfx-fix-input-device-v1".into(),
      platform: "all".into(),
      category: "hardware".into(),
      success_count: 85,
      failure_count: 25,
      confidence: 0.77,
    },
    ProblemSignature {
      id: "sig-020-boot-failure".into(),
      description: "Boot failure / computer won't start".into(),
      symptoms: vec![
        "computer won't boot".into(),
        "boot failure".into(),
        "operating system not found".into(),
        "startup repair".into(),
        "black screen on boot".into(),
        "boot loop".into(),
        "GRUB error".into(),
      ],
      fix_package_id: "jfx-fix-boot-repair-v1".into(),
      platform: "all".into(),
      category: "boot".into(),
      success_count: 60,
      failure_count: 40,
      confidence: 0.60,
    },
  ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn seed_produces_20_signatures() {
    let sigs = seed_default_signatures();
    assert_eq!(sigs.len(), 20);
  }

  #[test]
  fn all_signatures_have_required_fields() {
    for sig in seed_default_signatures() {
      assert!(!sig.id.is_empty(), "id must not be empty");
      assert!(!sig.description.is_empty(), "description must not be empty");
      assert!(!sig.symptoms.is_empty(), "symptoms must not be empty");
      assert!(
        !sig.fix_package_id.is_empty(),
        "fix_package_id must not be empty"
      );
      assert!(!sig.platform.is_empty(), "platform must not be empty");
      assert!(!sig.category.is_empty(), "category must not be empty");
      assert!(
        sig.confidence >= 0.0 && sig.confidence <= 1.0,
        "confidence must be 0.0-1.0, got {} for {}",
        sig.confidence,
        sig.id
      );
    }
  }

  #[test]
  fn all_ids_are_unique() {
    let sigs = seed_default_signatures();
    let mut ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 20, "all signature IDs must be unique");
  }

  #[test]
  fn platforms_are_valid() {
    let valid = ["windows", "macos", "linux", "all"];
    for sig in seed_default_signatures() {
      assert!(
        valid.contains(&sig.platform.as_str()),
        "invalid platform '{}' for {}",
        sig.platform,
        sig.id
      );
    }
  }

  #[test]
  fn confidence_matches_success_rate() {
    for sig in seed_default_signatures() {
      let total = sig.success_count + sig.failure_count;
      if total > 0 {
        let expected = sig.success_count as f32 / total as f32;
        let diff = (sig.confidence - expected).abs();
        assert!(
          diff < 0.02,
          "confidence {:.2} does not match success rate {:.2} for {}",
          sig.confidence,
          expected,
          sig.id
        );
      }
    }
  }
}
