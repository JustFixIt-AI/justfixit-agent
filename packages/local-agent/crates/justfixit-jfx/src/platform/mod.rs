//! Platform-specific command translation for JFX operations.
//!
//! Each platform (macOS, Windows, Linux) implements `PlatformTranslator`
//! to convert abstract JFX operations into concrete shell commands.

pub mod linux;
pub mod macos;
pub mod windows;

// Re-export the canonical JfxOperation from the operations module.
pub use crate::operations::JfxOperation;

/// A concrete platform command ready for execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCommand {
  pub executable: String,
  pub args: Vec<String>,
  pub requires_admin: bool,
  pub description: String,
}

/// Errors from platform translation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TranslateError {
  /// Operation is not supported on this platform.
  #[error("unsupported operation: {0}")]
  UnsupportedOperation(String),
  /// Path is in the denied list.
  #[error("denied path: {0}")]
  DeniedPath(String),
  /// Missing required argument.
  #[error("missing argument: {0}")]
  MissingArgument(String),
}

/// Trait for platform-specific JFX operation translation.
pub trait PlatformTranslator: Send + Sync {
  /// Translate a JFX operation into a platform-specific command.
  fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, TranslateError>;

  /// The name of the platform (e.g., "macos", "windows", "linux").
  fn platform_name(&self) -> &'static str;
}

/// Denied paths that must never be targets of destructive file operations.
const DENIED_PATHS: &[&str] = &[
  "/",
  "/System",
  "/usr",
  "/bin",
  "/sbin",
  "/etc",
  "/var",
  "/private/var",
  "/Library",
  "C:\\Windows",
  "C:\\Windows\\System32",
  "C:\\Program Files",
  "C:\\Program Files (x86)",
];

/// Check whether a path is in the denied list.
pub fn is_denied_path(path: &str) -> bool {
  let normalized = path.trim_end_matches('/').trim_end_matches('\\');
  DENIED_PATHS.iter().any(|denied| {
    let denied_normalized = denied.trim_end_matches('/').trim_end_matches('\\');
    normalized.eq_ignore_ascii_case(denied_normalized)
  })
}

/// Detect the current platform and return the appropriate translator.
pub fn detect_platform() -> Box<dyn PlatformTranslator> {
  #[cfg(target_os = "macos")]
  {
    Box::new(macos::MacosTranslator)
  }
  #[cfg(target_os = "windows")]
  {
    Box::new(windows::WindowsTranslator)
  }
  #[cfg(target_os = "linux")]
  {
    Box::new(linux::LinuxTranslator)
  }
  #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
  {
    compile_error!("Unsupported platform — only macOS, Windows, and Linux are supported");
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn denied_path_root() {
    assert!(is_denied_path("/"));
  }

  #[test]
  fn denied_path_system() {
    assert!(is_denied_path("/System"));
  }

  #[test]
  fn denied_path_windows_system32() {
    assert!(is_denied_path("C:\\Windows\\System32"));
  }

  #[test]
  fn denied_path_case_insensitive_windows() {
    assert!(is_denied_path("c:\\windows\\system32"));
  }

  #[test]
  fn allowed_path_user_file() {
    assert!(!is_denied_path("/Users/alice/Desktop/junk.txt"));
  }

  #[test]
  fn allowed_path_tmp() {
    assert!(!is_denied_path("/tmp/foo"));
  }

  #[test]
  fn denied_path_trailing_slash() {
    assert!(is_denied_path("/System/"));
  }

  #[test]
  fn detect_platform_returns_translator() {
    let t = detect_platform();
    let name = t.platform_name();
    assert!(
      ["macos", "windows", "linux"].contains(&name),
      "unexpected platform: {name}"
    );
  }

  #[test]
  fn translate_error_display() {
    let e = TranslateError::UnsupportedOperation("CHECK_REGISTRY".into());
    assert_eq!(e.to_string(), "unsupported operation: CHECK_REGISTRY");

    let e = TranslateError::DeniedPath("/System".into());
    assert_eq!(e.to_string(), "denied path: /System");

    let e = TranslateError::MissingArgument("name".into());
    assert_eq!(e.to_string(), "missing argument: name");
  }

  #[test]
  fn platform_command_debug() {
    let cmd = PlatformCommand {
      executable: "ls".into(),
      args: vec!["-la".into()],
      requires_admin: false,
      description: "list files".into(),
    };
    let debug = format!("{cmd:?}");
    assert!(debug.contains("ls"));
  }
}
