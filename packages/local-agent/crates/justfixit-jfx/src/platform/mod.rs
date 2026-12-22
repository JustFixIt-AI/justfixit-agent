//! Platform-specific command translation for JFX operations.
//!
//! Each platform (macOS, Windows, Linux) implements `PlatformTranslator`
//! to convert abstract JFX operations into concrete shell commands.

pub mod linux;
pub mod macos;
pub mod system_tool_policy;
pub mod windows;

// Re-export the canonical JfxOperation from the operations module.
pub use crate::operations::JfxOperation;
pub use system_tool_policy::{
  CRITICAL_PROCESSES, CRITICAL_REGISTRY_PATTERNS, CRITICAL_SERVICES, MAX_CHKNTFS_TIMEOUT_SECONDS,
  MAX_SYSTEM_TOOL_ARGS, MIN_DELETE_REGISTRY_SEGMENTS, POWER_OR_RUNLEVEL_SYSTEMD_TARGETS,
  is_critical_process, is_critical_registry_target, is_critical_service,
  is_forbidden_systemd_target, is_protected_systemd_unit, is_transient_stop_exempt_service,
  normalize_service_name, validate_delete_registry_target, validate_set_registry_target,
  validate_system_tool_invocation,
};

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
  /// Invalid or unsafe argument rejected to prevent injection or traversal.
  #[error("invalid argument: {0}")]
  InvalidArgument(String),
  /// System tool is not in `WHITELISTED_SYSTEM_TOOLS`.
  #[error("disallowed system tool: {0}")]
  DisallowedTool(String),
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

/// Lexically normalize a path (convert `\` -> `/`, collapse `.` and `..` segments,
/// strip trailing slash except root) for denied-path comparison.
fn normalize_for_denied_check(path: &str) -> String {
  let replaced = path.trim().replace('\\', "/");
  let is_abs = replaced.starts_with('/');
  let (drive, rest) = if replaced.len() >= 2 && replaced.as_bytes()[1] == b':' {
    (&replaced[..2], &replaced[2..])
  } else {
    ("", replaced.as_str())
  };
  let mut parts: Vec<&str> = Vec::new();
  for seg in rest.split('/') {
    match seg {
      "" | "." => {}
      ".." => {
        parts.pop();
      }
      s => parts.push(s),
    }
  }
  let joined = parts.join("/");
  if !drive.is_empty() {
    if joined.is_empty() {
      format!("{drive}/")
    } else {
      format!("{drive}/{joined}")
    }
  } else if is_abs {
    format!("/{joined}")
  } else {
    joined
  }
}

/// Check whether a path is in the denied list (handles `/` vs `\`, trailing slashes,
/// and lexical `..` traversal such as `/tmp/../System` or `C:/Windows`).
pub fn is_denied_path(path: &str) -> bool {
  if crate::policy::is_denied_path(path) {
    return true;
  }
  let normalized = normalize_for_denied_check(path);
  let normalized = normalized.trim_end_matches('/');
  DENIED_PATHS.iter().any(|denied| {
    let denied_norm = normalize_for_denied_check(denied);
    let denied_norm = denied_norm.trim_end_matches('/');
    normalized.eq_ignore_ascii_case(denied_norm)
  })
}

/// Shell metacharacters forbidden in interpolated/command parameters.
const SHELL_METACHARS: &[char] = &[
  '\0', '\r', '\n', ';', '|', '&', '`', '$', '(', ')', '<', '>', '\'', '"', '\\', '{', '}', '!',
  '*', '?', '^', '%',
];

/// Validate a `RUN_SYSTEM_TOOL` tool name against `WHITELISTED_SYSTEM_TOOLS`.
///
/// Rejects path separators, traversal, whitespace, and non-whitelisted names.
/// Returns the canonical `&'static str` allowlisted tool name.
pub fn validate_system_tool(tool: &str) -> Result<&'static str, TranslateError> {
  if tool.is_empty()
    || tool.contains('/')
    || tool.contains('\\')
    || tool.contains("..")
    || tool.chars().any(|c| c.is_control() || c.is_whitespace())
  {
    return Err(TranslateError::DisallowedTool(tool.to_string()));
  }
  let stripped = tool
    .strip_suffix(".exe")
    .or_else(|| tool.strip_suffix(".EXE"))
    .unwrap_or(tool);
  crate::operations::WHITELISTED_SYSTEM_TOOLS
    .iter()
    .copied()
    .find(|allowed| allowed.eq_ignore_ascii_case(stripped))
    .ok_or_else(|| TranslateError::DisallowedTool(tool.to_string()))
}

/// Validate arguments passed to `RUN_SYSTEM_TOOL` (no control chars or shell metachars).
pub fn validate_system_tool_args(args: &[String]) -> Result<(), TranslateError> {
  for arg in args {
    if arg
      .chars()
      .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>'))
    {
      return Err(TranslateError::InvalidArgument(format!(
        "unsafe character in system tool argument: {arg}"
      )));
    }
  }
  Ok(())
}

/// Validate a service, process, or package identifier (no path separators, traversal,
/// leading `-`, whitespace, or shell metacharacters).
pub fn validate_identifier<'a>(val: &'a str, label: &str) -> Result<&'a str, TranslateError> {
  if val.is_empty()
    || val.len() > 128
    || val.starts_with('-')
    || val.contains("..")
    || !val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@' | b'+'))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid {label}: {val}"
    )));
  }
  Ok(val)
}

/// Validate a network adapter name (allows spaces, e.g. `Wi-Fi` or `Ethernet 2`).
pub fn validate_adapter_name(val: &str) -> Result<&str, TranslateError> {
  if val.trim().is_empty()
    || val.len() > 128
    || val.starts_with('-')
    || val.contains("..")
    || !val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid network adapter name: {val}"
    )));
  }
  Ok(val)
}

/// Validate a browser directory name for `CLEAR_BROWSER_CACHE` (no traversal, `.`, hidden dirs,
/// globs, or separators).
pub fn validate_browser_name(val: &str) -> Result<&str, TranslateError> {
  let trimmed = val.trim();
  if trimmed.is_empty()
    || val.len() > 64
    || val.starts_with('-')
    || val.starts_with('.')
    || trimmed == "."
    || val.contains("..")
    || !val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid browser name: {val}"
    )));
  }
  Ok(val)
}

/// Validate a DNS hostname or IP address for `CHECK_DNS` / `CHECK_NETWORK`.
///
/// Rejects `dig` option/server prefixes (`+trace`, `@127.0.0.1`), leading `-`,
/// whitespace, and non-hostname characters.
pub fn validate_hostname_or_ip<'a>(val: &'a str, label: &str) -> Result<&'a str, TranslateError> {
  if val.is_empty() || val.len() > 253 {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid {label}: {val}"
    )));
  }
  if val.parse::<std::net::IpAddr>().is_ok() {
    return Ok(val);
  }
  if val.starts_with('-')
    || val.starts_with('.')
    || val.ends_with('-')
    || val.ends_with('.')
    || val.contains("..")
    || !val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid {label}: {val}"
    )));
  }
  Ok(val)
}

/// Validate a DNS server address (strict IPv4/IPv6, or `"empty"` when permitted on macOS).
pub fn validate_dns_server(
  server: &str,
  allow_empty_keyword: bool,
) -> Result<&str, TranslateError> {
  if allow_empty_keyword && server.eq_ignore_ascii_case("empty") {
    return Ok(server);
  }
  server
    .parse::<std::net::IpAddr>()
    .map_err(|_| TranslateError::InvalidArgument(format!("invalid DNS server IP: {server}")))?;
  Ok(server)
}

/// Validate a configuration key for `MODIFY_CONFIG`.
pub fn validate_config_key(key: &str) -> Result<&str, TranslateError> {
  if key.is_empty()
    || key.len() > 128
    || !key
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid config key: {key}"
    )));
  }
  Ok(key)
}

/// Validate a configuration value for `MODIFY_CONFIG`.
///
/// Enforces printable ASCII without shell/quote metacharacters (prevents PowerShell
/// Unicode smart-quote breakout such as U+2019 `’` as well as POSIX/Windows metachars).
pub fn validate_config_value(val: &str) -> Result<&str, TranslateError> {
  if val.len() > 1024
    || !val.is_ascii()
    || val
      .chars()
      .any(|c| c.is_control() || SHELL_METACHARS.contains(&c))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "unsafe config value: {val}"
    )));
  }
  Ok(val)
}

/// Validate a read-only filesystem path argument on POSIX platforms (blocks option
/// injection and control bytes, while permitting read-only inspection of `/` or `/etc/...`).
pub fn validate_readonly_path_arg(path: &str) -> Result<&str, TranslateError> {
  if path.is_empty() || path.starts_with('-') || path.chars().any(char::is_control) {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid path argument: {path}"
    )));
  }
  crate::policy::validate_readonly_path_arg(path).map_err(TranslateError::InvalidArgument)?;
  Ok(path)
}

/// Validate a read-only file content path operand (`READ_FILE_CONTENT`),
/// blocking both write-denied system paths and credential/secret paths.
pub fn validate_read_content_path_arg(path: &str) -> Result<&str, TranslateError> {
  if path.is_empty() || path.starts_with('-') || path.chars().any(char::is_control) {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid path argument: {path}"
    )));
  }
  crate::policy::validate_read_content_path_arg(path).map_err(TranslateError::DeniedPath)?;
  Ok(path)
}

/// Validate a mutating filesystem path argument on POSIX platforms.
///
/// Rejects `..` path traversal, 8.3 short names, ADS, device prefixes,
/// sensitive `%ENV%`, and denied roots/subtrees.
pub fn validate_path_arg(path: &str) -> Result<&str, TranslateError> {
  if path.is_empty()
    || path.starts_with('-')
    || !path.is_ascii()
    || path.chars().any(char::is_control)
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid path argument: {path}"
    )));
  }
  if is_denied_path(path) {
    return Err(TranslateError::DeniedPath(path.to_string()));
  }
  validate_readonly_path_arg(path)?;
  crate::policy::validate_mutating_path_arg(path).map_err(TranslateError::InvalidArgument)?;
  Ok(path)
}

/// Validate a Windows browser cache path relative to `%LOCALAPPDATA%`
/// (1 or 2 clean segments such as `Chrome` or `Google\Chrome`; no traversal, globs, or metachars).
pub fn validate_windows_browser_path(val: &str) -> Result<&str, TranslateError> {
  if val.trim().is_empty()
    || val.len() > 128
    || val.starts_with('-')
    || val.starts_with('\\')
    || val.ends_with('\\')
    || val.contains('/')
    || val.contains("..")
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid Windows browser cache path: {val}"
    )));
  }
  let segments: Vec<&str> = val.split('\\').collect();
  if segments.is_empty() || segments.len() > 2 {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid Windows browser cache path depth: {val}"
    )));
  }
  for seg in segments {
    let t = seg.trim();
    if t.is_empty()
      || t == "."
      || t == ".."
      || t.starts_with('.')
      || !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
    {
      return Err(TranslateError::InvalidArgument(format!(
        "invalid Windows browser cache segment: {val}"
      )));
    }
  }
  Ok(val)
}

fn validate_windows_path_syntax(path: &str) -> Result<(), TranslateError> {
  if path.is_empty() || path.starts_with('-') || path.chars().any(char::is_control) {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid Windows path argument: {path}"
    )));
  }
  let slash_norm = path.replace('\\', "/");
  // Reject NTFS Alternate Data Streams (`:` anywhere except as a drive colon at index 1).
  let has_ads_colon = path
    .bytes()
    .enumerate()
    .any(|(idx, b)| b == b':' && !(idx == 1 && path.as_bytes()[0].is_ascii_alphabetic()));
  if path.starts_with('/')
    || slash_norm.starts_with("//./")
    || slash_norm.starts_with("//?/")
    || has_ads_colon
    || !path.is_ascii()
    || path.chars().any(|c| {
      matches!(
        c,
        '&'
          | '|'
          | '^'
          | '%'
          | '!'
          | '<'
          | '>'
          | '"'
          | '\''
          | '`'
          | ';'
          | '$'
          | '*'
          | '?'
          | '['
          | ']'
      )
    })
  {
    return Err(TranslateError::InvalidArgument(format!(
      "unsafe metacharacter, wildcard, device prefix, ADS, or non-ASCII character in Windows path: {path}"
    )));
  }
  Ok(())
}

/// Validate a read-only stat filesystem path argument on Windows (`CHECK_FILE`, `CHECK_PERMISSION`).
///
/// Permits read-only stat of non-credential OS paths (`C:\Program Files (x86)\...`, `C:\Windows\...`)
/// while enforcing Windows syntax/ADS/metachar checks and blocking credential/secret paths.
pub fn validate_windows_readonly_path_arg(path: &str) -> Result<&str, TranslateError> {
  validate_windows_path_syntax(path)?;
  validate_readonly_path_arg(path)?;
  Ok(path)
}

/// Validate a filesystem path argument on Windows.
///
/// Blocks `cmd.exe`/PowerShell metachars, wildcards (`*`, `?`, `[`, `]`), leading `/`
/// option flags (for `icacls.exe`), path traversal (`..`), and non-ASCII characters
/// (including PowerShell Unicode smart-quote delimiters U+2018–U+201B), while permitting
/// parentheses needed for `C:\Program Files (x86)\...` inside single-quoted `-LiteralPath`.
pub fn validate_windows_path_arg(path: &str) -> Result<&str, TranslateError> {
  validate_windows_path_syntax(path)?;
  validate_path_arg(path)?;
  Ok(path)
}

/// Validate a Windows registry key path for `reg.exe`.
///
/// Requires a known Windows hive prefix, rejects control characters, leading
/// option flags, forward slashes, `..` traversal segments, trailing separators,
/// and empty/whitespace-only segments (`\\`, `\/`, `HKLM\ \SYSTEM`).
pub fn validate_windows_registry_path(path: &str) -> Result<&str, TranslateError> {
  if path.is_empty() || path.trim() != path || path.starts_with('/') || path.starts_with('-') {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid Windows registry path: {path}"
    )));
  }
  crate::policy::normalize_registry_path(path).map_err(TranslateError::InvalidArgument)?;
  if crate::policy::is_sensitive_registry_path(path) {
    return Err(TranslateError::DeniedPath(format!(
      "sensitive Windows registry path blocked: {path}"
    )));
  }
  Ok(path)
}

/// Validate a Windows registry value name/data token (no control characters; value name
/// must not start with `/` or `-` to prevent `reg.exe` option injection).
pub fn validate_windows_registry_token<'a>(
  val: &'a str,
  allow_leading_flag: bool,
  label: &str,
) -> Result<&'a str, TranslateError> {
  if val.len() > 1024
    || val.chars().any(char::is_control)
    || (!allow_leading_flag && (val.is_empty() || val.starts_with('/') || val.starts_with('-')))
  {
    return Err(TranslateError::InvalidArgument(format!(
      "invalid Windows registry {label}: {val}"
    )));
  }
  Ok(val)
}

/// Validate a Windows drive letter (e.g., `C` or `C:`) and return the bare uppercase letter.
pub fn validate_windows_drive(drive: &str) -> Result<String, TranslateError> {
  let trimmed = drive.trim().trim_end_matches('\\').trim_end_matches('/');
  let letter = trimmed.strip_suffix(':').unwrap_or(trimmed);
  if letter.len() == 1 && letter.as_bytes()[0].is_ascii_alphabetic() {
    Ok(letter.to_ascii_uppercase())
  } else {
    Err(TranslateError::InvalidArgument(format!(
      "invalid Windows drive specifier: {drive}"
    )))
  }
}

/// Escape regex-special `.` in a validated config key (`[A-Za-z0-9_.-]`).
pub fn escape_regex_key(key: &str) -> String {
  key.replace('.', "\\.")
}

/// Escape characters that have special meaning in a `sed` `s|...|...|` replacement string.
pub fn escape_sed_replacement(val: &str) -> String {
  let mut out = String::with_capacity(val.len());
  for ch in val.chars() {
    match ch {
      '\\' | '|' | '&' => {
        out.push('\\');
        out.push(ch);
      }
      '\n' | '\r' => {}
      _ => out.push(ch),
    }
  }
  out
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
  fn windows_path_rejects_mixed_slash_device_prefixes_and_ads() {
    assert!(validate_windows_path_arg(r"C:\Users\alice\temp.log").is_ok());
    assert!(validate_windows_path_arg(r"\\.\C:\Windows\System32").is_err());
    assert!(validate_windows_path_arg(r"\\?\C:\Windows\System32").is_err());
    assert!(validate_windows_path_arg(r"\\./C:\Windows\System32").is_err());
    assert!(validate_windows_path_arg(r"\/.\C:\Windows\System32").is_err());
    assert!(validate_windows_path_arg("//./C:/Windows/System32").is_err());
    assert!(validate_windows_path_arg(r"C:\tmp\secret.pem::$DATA").is_err());
    assert!(validate_windows_path_arg(r"C:\tmp\file.txt:stream").is_err());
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
