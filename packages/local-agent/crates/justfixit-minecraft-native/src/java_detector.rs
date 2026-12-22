//! Java version detection and Minecraft version compatibility checking.
//!
//! Detects installed Java versions on macOS, Windows, and Linux, then compares
//! against the requirements for a given Minecraft version. Generates JFX-style
//! fix steps when the wrong Java version is configured.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaInstallation {
  pub path: PathBuf,
  pub version: String,
  pub major_version: u32,
  pub vendor: Option<String>,
  pub is_jdk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaCompatibility {
  pub minecraft_version: String,
  pub required_java_major: u32,
  pub installed_java_major: Option<u32>,
  pub compatible: bool,
  pub recommended_install: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaFixStep {
  pub description: String,
  pub action: String,
}

// ---------------------------------------------------------------------------
// Detector
// ---------------------------------------------------------------------------

pub struct JavaDetector;

impl JavaDetector {
  pub fn new() -> Self {
    Self
  }

  /// Detect all installed Java versions on the current system.
  pub fn detect_installations(&self) -> Vec<JavaInstallation> {
    let mut installations = Vec::new();

    #[cfg(target_os = "macos")]
    self.detect_macos(&mut installations);

    #[cfg(target_os = "linux")]
    self.detect_linux(&mut installations);

    #[cfg(target_os = "windows")]
    self.detect_windows(&mut installations);

    // Deduplicate by path
    installations.sort_by(|a, b| a.path.cmp(&b.path));
    installations.dedup_by(|a, b| a.path == b.path);

    installations
  }

  /// Determine the minimum required Java major version for a Minecraft version.
  pub fn required_java_version(minecraft_version: &str) -> u32 {
    let parts: Vec<u32> = minecraft_version
      .split('.')
      .filter_map(|p| p.parse().ok())
      .collect();

    let (major, minor, patch) = (
      parts.first().copied().unwrap_or(0),
      parts.get(1).copied().unwrap_or(0),
      parts.get(2).copied().unwrap_or(0),
    );

    if major > 1 || (major == 1 && (minor > 20 || (minor == 20 && patch >= 5))) {
      // 1.20.5+ requires Java 21
      21
    } else if major == 1 && minor >= 17 {
      // 1.17 through 1.20.4 requires Java 17
      17
    } else {
      // Very old versions, Java 8 is fine
      8
    }
  }

  /// Return the closest compatible installed Java runtime for `minecraft_version`.
  pub fn select_compatible_installation<'a>(
    &self,
    minecraft_version: &str,
    installations: &'a [JavaInstallation],
  ) -> Option<&'a JavaInstallation> {
    let required = Self::required_java_version(minecraft_version);
    installations
      .iter()
      .filter(|j| j.major_version >= required)
      .min_by_key(|j| (j.major_version, !j.is_jdk))
  }

  /// Check compatibility between installed Java and a Minecraft version.
  pub fn check_compatibility(
    &self,
    minecraft_version: &str,
    installations: &[JavaInstallation],
  ) -> JavaCompatibility {
    let required = Self::required_java_version(minecraft_version);

    let best_match = self.select_compatible_installation(minecraft_version, installations);

    let installed_major = best_match.map(|j| j.major_version);
    let compatible = best_match.is_some();

    let recommended_install = if !compatible {
      Some(format!(
        "Install Java {} (Eclipse Temurin recommended: https://adoptium.net/)",
        required
      ))
    } else {
      None
    };

    JavaCompatibility {
      minecraft_version: minecraft_version.to_string(),
      required_java_major: required,
      installed_java_major: installed_major,
      compatible,
      recommended_install,
    }
  }

  /// Generate JFX-compatible fix steps for a Java version mismatch.
  pub fn generate_fix_steps(compatibility: &JavaCompatibility) -> Vec<JavaFixStep> {
    if compatibility.compatible {
      return Vec::new();
    }

    let required = compatibility.required_java_major;

    vec![
      JavaFixStep {
        description: format!(
          "Minecraft {} requires Java {} but no compatible installation found",
          compatibility.minecraft_version, required
        ),
        action: format!("INSTALL_JAVA version={} vendor=temurin", required),
      },
      JavaFixStep {
        description: format!("Configure Minecraft launcher to use Java {}", required),
        action: format!("SET_LAUNCHER_JAVA version={}", required),
      },
    ]
  }

  /// Parse a Java version string into a major version number.
  pub fn parse_major_version(version_str: &str) -> Option<u32> {
    let trimmed = version_str.trim().trim_matches('"');

    // Modern format: "21.0.1" -> 21
    // Legacy format: "1.8.0_392" -> 8
    if let Some(first) = trimmed.split('.').next() {
      if let Ok(major) = first.parse::<u32>() {
        if major == 1 {
          // Legacy format: 1.X.Y -> X is the actual version
          return trimmed
            .split('.')
            .nth(1)
            .and_then(|s| s.split('_').next())
            .and_then(|s| s.parse().ok());
        }
        return Some(major);
      }
    }

    None
  }

  // Platform-specific detection

  #[cfg(target_os = "macos")]
  fn detect_macos(&self, installations: &mut Vec<JavaInstallation>) {
    // Scan /Library/Java/JavaVirtualMachines/
    let jvm_dir = PathBuf::from("/Library/Java/JavaVirtualMachines");
    if jvm_dir.is_dir() {
      if let Ok(entries) = std::fs::read_dir(&jvm_dir) {
        for entry in entries.flatten() {
          let home = entry.path().join("Contents").join("Home");
          if home.is_dir() {
            if let Some(install) = self.probe_java_home(&home) {
              installations.push(install);
            }
          }
        }
      }
    }

    // Check Homebrew OpenJDK locations (macOS only)
    for brew_home in [
      "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
      "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
      "/usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
      "/usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
    ] {
      let path = PathBuf::from(brew_home);
      if path.is_dir()
        && let Some(install) = self.probe_java_home(&path)
      {
        installations.push(install);
      }
    }

    // Check JAVA_HOME env
    if let Ok(java_home) = std::env::var("JAVA_HOME") {
      let path = PathBuf::from(&java_home);
      if path.is_dir() {
        if let Some(install) = self.probe_java_home(&path) {
          installations.push(install);
        }
      }
    }
  }

  #[cfg(target_os = "linux")]
  fn detect_linux(&self, installations: &mut Vec<JavaInstallation>) {
    // Scan common Java installation directories
    let search_dirs = ["/usr/lib/jvm", "/usr/java", "/opt/java"];

    for dir in &search_dirs {
      let path = PathBuf::from(dir);
      if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&path) {
          for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
              if let Some(install) = self.probe_java_home(&entry_path) {
                installations.push(install);
              }
            }
          }
        }
      }
    }

    // Check JAVA_HOME env
    if let Ok(java_home) = std::env::var("JAVA_HOME") {
      let path = PathBuf::from(&java_home);
      if path.is_dir() {
        if let Some(install) = self.probe_java_home(&path) {
          installations.push(install);
        }
      }
    }
  }

  #[cfg(target_os = "windows")]
  fn detect_windows(&self, installations: &mut Vec<JavaInstallation>) {
    // Scan common Windows Java installation directories
    let program_files =
      std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    let program_files_x86 =
      std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| "C:\\Program Files (x86)".to_string());

    let search_dirs = [
      format!("{}\\Java", program_files),
      format!("{}\\Java", program_files_x86),
      format!("{}\\Eclipse Adoptium", program_files),
      format!("{}\\AdoptOpenJDK", program_files),
      format!("{}\\Microsoft\\jdk", program_files),
    ];

    for dir in &search_dirs {
      let path = PathBuf::from(dir);
      if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&path) {
          for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
              if let Some(install) = self.probe_java_home(&entry_path) {
                installations.push(install);
              }
            }
          }
        }
      }
    }

    // Check JAVA_HOME env
    if let Ok(java_home) = std::env::var("JAVA_HOME") {
      let path = PathBuf::from(&java_home);
      if path.is_dir() {
        if let Some(install) = self.probe_java_home(&path) {
          installations.push(install);
        }
      }
    }
  }

  /// Probe a Java home directory for version information by reading the
  /// `release` file.
  pub fn probe_java_home(&self, java_home: &Path) -> Option<JavaInstallation> {
    let release_file = java_home.join("release");
    if !release_file.exists() {
      debug!(path = %java_home.display(), "no release file found");
      return None;
    }

    let content = match std::fs::read_to_string(&release_file) {
      Ok(c) => c,
      Err(e) => {
        warn!(path = %release_file.display(), error = %e, "failed to read release file");
        return None;
      }
    };

    let mut version = None;
    let mut vendor = None;
    let mut is_jdk = false;

    for line in content.lines() {
      if let Some(val) = line.strip_prefix("JAVA_VERSION=") {
        version = Some(val.trim().trim_matches('"').to_string());
      } else if let Some(val) = line.strip_prefix("IMPLEMENTOR=") {
        vendor = Some(val.trim().trim_matches('"').to_string());
      } else if line.starts_with("IMAGE_TYPE=") && line.contains("JDK") {
        is_jdk = true;
      }
    }

    let version_str = version?;
    let major = Self::parse_major_version(&version_str)?;

    Some(JavaInstallation {
      path: java_home.to_path_buf(),
      version: version_str,
      major_version: major,
      vendor,
      is_jdk,
    })
  }
}

impl Default for JavaDetector {
  fn default() -> Self {
    Self::new()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;
  use tempfile::TempDir;

  #[test]
  fn test_required_java_for_mc_versions() {
    // Pre-1.17 = Java 8
    assert_eq!(JavaDetector::required_java_version("1.16.5"), 8);
    assert_eq!(JavaDetector::required_java_version("1.12.2"), 8);
    assert_eq!(JavaDetector::required_java_version("1.7.10"), 8);

    // 1.17 - 1.20.4 = Java 17
    assert_eq!(JavaDetector::required_java_version("1.17"), 17);
    assert_eq!(JavaDetector::required_java_version("1.17.1"), 17);
    assert_eq!(JavaDetector::required_java_version("1.18.2"), 17);
    assert_eq!(JavaDetector::required_java_version("1.19"), 17);
    assert_eq!(JavaDetector::required_java_version("1.20.4"), 17);

    // 1.20.5+ = Java 21
    assert_eq!(JavaDetector::required_java_version("1.20.5"), 21);
    assert_eq!(JavaDetector::required_java_version("1.20.6"), 21);
    assert_eq!(JavaDetector::required_java_version("1.21.0"), 21);
    assert_eq!(JavaDetector::required_java_version("1.21.5"), 21);
    assert_eq!(JavaDetector::required_java_version("1.21.9"), 21);
    assert_eq!(JavaDetector::required_java_version("1.21.10"), 21);
    assert_eq!(JavaDetector::required_java_version("1.21.11"), 21);
    assert_eq!(JavaDetector::required_java_version("1.22.0"), 21);
  }

  #[test]
  fn test_parse_major_version() {
    // Modern format
    assert_eq!(JavaDetector::parse_major_version("21.0.1"), Some(21));
    assert_eq!(JavaDetector::parse_major_version("17.0.8"), Some(17));
    assert_eq!(JavaDetector::parse_major_version("11.0.21"), Some(11));

    // Legacy format
    assert_eq!(JavaDetector::parse_major_version("1.8.0_392"), Some(8));
    assert_eq!(JavaDetector::parse_major_version("1.7.0"), Some(7));

    // Quoted
    assert_eq!(JavaDetector::parse_major_version("\"21.0.1\""), Some(21));
    assert_eq!(JavaDetector::parse_major_version("\"1.8.0_392\""), Some(8));

    // Invalid
    assert_eq!(JavaDetector::parse_major_version(""), None);
    assert_eq!(JavaDetector::parse_major_version("not-a-version"), None);
  }

  #[test]
  fn test_check_compatibility_compatible() {
    let detector = JavaDetector::new();
    let installations = vec![JavaInstallation {
      path: PathBuf::from("/usr/lib/jvm/java-21"),
      version: "21.0.1".to_string(),
      major_version: 21,
      vendor: Some("Eclipse Adoptium".to_string()),
      is_jdk: true,
    }];

    let compat = detector.check_compatibility("1.21.10", &installations);
    assert!(compat.compatible);
    assert_eq!(compat.required_java_major, 21);
    assert_eq!(compat.installed_java_major, Some(21));
    assert!(compat.recommended_install.is_none());
  }

  #[test]
  fn test_check_compatibility_incompatible() {
    let detector = JavaDetector::new();
    let installations = vec![JavaInstallation {
      path: PathBuf::from("/usr/lib/jvm/java-17"),
      version: "17.0.8".to_string(),
      major_version: 17,
      vendor: None,
      is_jdk: true,
    }];

    let compat = detector.check_compatibility("1.21.10", &installations);
    assert!(!compat.compatible);
    assert_eq!(compat.required_java_major, 21);
    assert_eq!(compat.installed_java_major, None);
    assert!(compat.recommended_install.is_some());
  }

  #[test]
  fn test_check_compatibility_no_java() {
    let detector = JavaDetector::new();
    let compat = detector.check_compatibility("1.20.4", &[]);
    assert!(!compat.compatible);
    assert_eq!(compat.required_java_major, 17);
    assert_eq!(compat.installed_java_major, None);

    let compat_21 = detector.check_compatibility("1.20.5", &[]);
    assert!(!compat_21.compatible);
    assert_eq!(compat_21.required_java_major, 21);
    assert_eq!(compat_21.installed_java_major, None);
  }

  #[test]
  fn test_check_compatibility_higher_java_ok() {
    let detector = JavaDetector::new();
    let installations = vec![JavaInstallation {
      path: PathBuf::from("/usr/lib/jvm/java-21"),
      version: "21.0.1".to_string(),
      major_version: 21,
      vendor: None,
      is_jdk: true,
    }];

    // Java 21 should work for MC 1.20.4 (which needs Java 17)
    let compat = detector.check_compatibility("1.20.4", &installations);
    assert!(compat.compatible);
  }

  #[test]
  fn test_generate_fix_steps_incompatible() {
    let compat = JavaCompatibility {
      minecraft_version: "1.21.10".to_string(),
      required_java_major: 21,
      installed_java_major: Some(17),
      compatible: false,
      recommended_install: Some("Install Java 21".to_string()),
    };

    let steps = JavaDetector::generate_fix_steps(&compat);
    assert_eq!(steps.len(), 2);
    assert!(steps[0].action.contains("INSTALL_JAVA"));
    assert!(steps[0].action.contains("version=21"));
    assert!(steps[1].action.contains("SET_LAUNCHER_JAVA"));
  }

  #[test]
  fn test_generate_fix_steps_compatible() {
    let compat = JavaCompatibility {
      minecraft_version: "1.20.4".to_string(),
      required_java_major: 17,
      installed_java_major: Some(17),
      compatible: true,
      recommended_install: None,
    };

    let steps = JavaDetector::generate_fix_steps(&compat);
    assert!(steps.is_empty());
  }

  #[test]
  fn test_probe_java_home() {
    let tmp = TempDir::new().expect("create temp dir");
    let release_content = r#"JAVA_VERSION="21.0.2"
IMPLEMENTOR="Eclipse Adoptium"
IMAGE_TYPE="JDK"
"#;
    fs::write(tmp.path().join("release"), release_content).expect("write release");

    let detector = JavaDetector::new();
    let install = detector.probe_java_home(tmp.path());
    assert!(install.is_some());

    let install = install.unwrap();
    assert_eq!(install.version, "21.0.2");
    assert_eq!(install.major_version, 21);
    assert_eq!(install.vendor.as_deref(), Some("Eclipse Adoptium"));
    assert!(install.is_jdk);
  }

  #[test]
  fn test_probe_java_home_legacy_version() {
    let tmp = TempDir::new().expect("create temp dir");
    let release_content = r#"JAVA_VERSION="1.8.0_392"
IMPLEMENTOR="Oracle Corporation"
IMAGE_TYPE="JRE"
"#;
    fs::write(tmp.path().join("release"), release_content).expect("write release");

    let detector = JavaDetector::new();
    let install = detector.probe_java_home(tmp.path());
    assert!(install.is_some());

    let install = install.unwrap();
    assert_eq!(install.version, "1.8.0_392");
    assert_eq!(install.major_version, 8);
    assert!(!install.is_jdk);
  }

  #[test]
  fn test_probe_java_home_no_release_file() {
    let tmp = TempDir::new().expect("create temp dir");
    let detector = JavaDetector::new();
    let install = detector.probe_java_home(tmp.path());
    assert!(install.is_none());
  }

  #[test]
  fn test_multiple_installations_best_match() {
    let detector = JavaDetector::new();
    let installations = vec![
      JavaInstallation {
        path: PathBuf::from("/java8"),
        version: "1.8.0_392".to_string(),
        major_version: 8,
        vendor: None,
        is_jdk: false,
      },
      JavaInstallation {
        path: PathBuf::from("/java17"),
        version: "17.0.8".to_string(),
        major_version: 17,
        vendor: None,
        is_jdk: true,
      },
      JavaInstallation {
        path: PathBuf::from("/java21"),
        version: "21.0.1".to_string(),
        major_version: 21,
        vendor: None,
        is_jdk: true,
      },
    ];

    // For MC 1.20.4 (needs Java 17), should pick Java 17 (closest match)
    let compat = detector.check_compatibility("1.20.4", &installations);
    assert!(compat.compatible);
    assert_eq!(compat.installed_java_major, Some(17));

    // For MC 1.21.10 (needs Java 21), should pick Java 21
    let compat = detector.check_compatibility("1.21.10", &installations);
    assert!(compat.compatible);
    assert_eq!(compat.installed_java_major, Some(21));
  }
}
