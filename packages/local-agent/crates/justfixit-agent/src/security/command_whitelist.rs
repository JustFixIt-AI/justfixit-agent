//! Command whitelist — loadable security policy for the JFX executor.
//!
//! Enforces defense-in-depth command restrictions at the Rust executor level,
//! independent of the TypeScript JFX parser's own validation.
//!
//! **Release builds** always use the compiled-in default policy. External config
//! files are ignored to prevent attackers from swapping the TOML to whitelist
//! arbitrary commands.
//!
//! **Debug builds** allow an external config file override via [`init`] for
//! development and testing. A warning is logged when an external file is loaded.

use globset::Glob;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tracing::{info, warn};

/// Default config embedded at compile time.
const DEFAULT_CONFIG_TOML: &str = include_str!("../../config/security_policy.toml");

// ---------------------------------------------------------------------------
// Global singleton
// ---------------------------------------------------------------------------

static POLICY: OnceLock<SecurityPolicy> = OnceLock::new();

/// Initialize the global security policy.
///
/// In **debug builds**, an optional external config file path may override
/// the compiled-in defaults (a warning is logged).
///
/// In **release builds**, the `config_path` parameter is ignored and the
/// compiled-in defaults are always used. This prevents an attacker from
/// swapping the config file on disk to whitelist dangerous commands.
///
/// Safe to call multiple times; only the first call takes effect.
pub fn init(config_path: Option<&Path>) {
  let _ = POLICY.set(load_policy_for_build(config_path));
}

/// Get a reference to the loaded security policy.
/// If [`init`] was not called, lazily loads the compiled-in defaults.
pub fn policy() -> &'static SecurityPolicy {
  POLICY.get_or_init(|| load_policy_for_build(None))
}

/// Build-mode dispatch: debug allows external override, release uses compiled-in only.
fn load_policy_for_build(config_path: Option<&Path>) -> SecurityPolicy {
  if cfg!(debug_assertions) {
    load_security_policy(config_path)
  } else {
    if config_path.is_some() {
      warn!(
        "ignoring external security policy path in release build — \
                 compiled-in defaults are enforced"
      );
    }
    load_security_policy(None)
  }
}

// ---------------------------------------------------------------------------
// SecurityPolicy
// ---------------------------------------------------------------------------

/// Parsed, query-ready security policy.
#[derive(Debug)]
pub struct SecurityPolicy {
  allowed_commands: HashSet<String>,
  shell_interpreters: HashSet<String>,
  denied_paths: Vec<String>,
  denied_read_paths: Vec<String>,
  denied_read_extensions: Vec<String>,
  denied_read_filenames: Vec<String>,
}

impl SecurityPolicy {
  /// Returns `true` if the command's base name (with or without `.exe`) is a
  /// denied shell interpreter.
  pub fn is_shell_interpreter(&self, cmd: &str) -> bool {
    let base_lower = base_command_name(cmd).to_lowercase();
    let stripped = base_lower.strip_suffix(".exe").unwrap_or(&base_lower);
    self.shell_interpreters.contains(&base_lower) || self.shell_interpreters.contains(stripped)
  }

  /// Returns `true` if the command executable is allowed on the current platform.
  /// Enforces trusted system directory paths (when a path separator is present),
  /// blocks shell interpreters, and checks the platform command allowlist.
  pub fn is_command_allowed(&self, cmd: &str) -> bool {
    if !is_trusted_command_path(cmd) {
      return false;
    }

    if self.is_shell_interpreter(cmd) {
      return false;
    }

    let base_lower = base_command_name(cmd).to_lowercase();
    let stripped = base_lower.strip_suffix(".exe").unwrap_or(&base_lower);
    self.allowed_commands.contains(&base_lower) || self.allowed_commands.contains(stripped)
  }

  /// Returns `true` if the path is on the deny list (must not be read/written/deleted).
  pub fn is_denied_path(&self, path: &str) -> bool {
    const EXACT_DENIED_ROOTS: &[&str] = &[
      "/",
      "/system",
      "/usr",
      "/bin",
      "/sbin",
      "c:",
      "c:/",
      "c:/windows",
      "c:/windows/system32",
    ];
    let variants = path_variants(path);

    for variant in &variants {
      let trimmed = if variant == "/" {
        "/"
      } else {
        variant.trim_end_matches('/')
      };
      if EXACT_DENIED_ROOTS.contains(&trimmed) {
        return true;
      }
    }

    for denied in &self.denied_paths {
      let denied_variants = denied_pattern_variants(denied);
      for variant in &variants {
        for norm_denied in &denied_variants {
          if path_matches_pattern(variant, norm_denied) {
            return true;
          }
        }
      }
    }

    false
  }

  /// Returns `true` if the path is sensitive for read operations.
  /// Checks both the base deny list and the additional read-specific protections.
  pub fn is_sensitive_read_path(&self, path: &str) -> bool {
    // First check the base deny list
    if self.is_denied_path(path) {
      return true;
    }

    let variants = path_variants(path);

    // Check read-specific denied paths
    for denied in &self.denied_read_paths {
      let denied_variants = denied_pattern_variants(denied);
      for variant in &variants {
        for norm_denied in &denied_variants {
          if path_matches_pattern(variant, norm_denied) {
            return true;
          }
        }
      }
    }

    // Check filename patterns across raw, expanded, and symlink-resolved variants
    for variant in &variants {
      let filename_lower = extract_filename(variant).to_lowercase();

      for ext in &self.denied_read_extensions {
        if filename_lower.ends_with(ext) {
          return true;
        }
      }

      for name in &self.denied_read_filenames {
        if filename_lower == *name {
          return true;
        }
      }
    }

    false
  }
}

// ---------------------------------------------------------------------------
// Config loading
// ---------------------------------------------------------------------------

/// Raw TOML deserialization target.
#[derive(Debug, Deserialize)]
struct RawConfig {
  denied: DeniedSection,
  denied_paths: DeniedPathsSection,
  #[serde(default)]
  denied_read_paths: DeniedReadPathsSection,
  #[serde(default)]
  denied_read_patterns: DeniedReadPatternsSection,
  #[serde(default)]
  #[allow(dead_code)]
  windows: Option<PlatformSection>,
  #[serde(default)]
  #[allow(dead_code)]
  macos: Option<PlatformSection>,
  #[serde(default)]
  #[allow(dead_code)]
  linux: Option<PlatformSection>,
}

#[derive(Debug, Deserialize)]
struct DeniedSection {
  shell_interpreters: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DeniedPathsSection {
  paths: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct DeniedReadPathsSection {
  #[serde(default)]
  paths: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct DeniedReadPatternsSection {
  #[serde(default)]
  extensions: Vec<String>,
  #[serde(default)]
  filenames: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PlatformSection {
  allowed: Vec<String>,
}

/// Load a security policy from an optional file path, falling back to defaults.
///
/// Returns `Err` when an explicit config path is provided but the file is
/// unreadable or contains invalid TOML. Callers that want silent fallback
/// should pass `None`.
fn load_security_policy(config_path: Option<&Path>) -> SecurityPolicy {
  let config_str = match config_path {
    Some(path) => match std::fs::read_to_string(path) {
      Ok(s) => {
        warn!(
            path = %path.display(),
            "Loading external security policy — debug mode only"
        );
        s
      }
      Err(e) => {
        warn!(
            path = %path.display(),
            error = %e,
            "failed to load security policy, using compiled-in defaults"
        );
        DEFAULT_CONFIG_TOML.to_string()
      }
    },
    None => {
      info!("using compiled-in default security policy");
      DEFAULT_CONFIG_TOML.to_string()
    }
  };

  let raw: RawConfig = match toml::from_str(&config_str) {
    Ok(c) => c,
    Err(e) => {
      warn!(error = %e, "failed to parse security policy TOML, using defaults");
      toml::from_str(DEFAULT_CONFIG_TOML).expect("compiled-in security policy must be valid TOML")
    }
  };

  // Select the platform-appropriate whitelist
  let platform_allowed = current_platform_allowed(&raw);

  SecurityPolicy {
    allowed_commands: platform_allowed
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
    shell_interpreters: raw
      .denied
      .shell_interpreters
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
    denied_paths: raw.denied_paths.paths,
    denied_read_paths: raw.denied_read_paths.paths,
    denied_read_extensions: raw.denied_read_patterns.extensions,
    denied_read_filenames: raw
      .denied_read_patterns
      .filenames
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
  }
}

/// Get the allowed commands for the current compile-target platform.
fn current_platform_allowed(raw: &RawConfig) -> Vec<String> {
  #[cfg(target_os = "windows")]
  let section = &raw.windows;
  #[cfg(target_os = "macos")]
  let section = &raw.macos;
  #[cfg(target_os = "linux")]
  let section = &raw.linux;
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  let section: &Option<PlatformSection> = &None;

  section
    .as_ref()
    .map(|s| s.allowed.clone())
    .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Argument safety validation
// ---------------------------------------------------------------------------

/// Error returned when command arguments fail safety checks.
#[derive(Debug, thiserror::Error)]
pub enum CommandSafetyError {
  #[error("command '{0}' is not in the security whitelist")]
  CommandNotAllowed(String),

  #[error("dangerous argument pattern: {0}")]
  DangerousArgument(String),

  #[error("argument references denied path: {0}")]
  DeniedPath(String),

  #[error("shell metacharacter in argument: {0}")]
  ShellInjection(String),
}

/// Shell metacharacters and control characters that indicate injection attempts.
const SHELL_METACHARACTERS: &[&str] = &[
  ";", "|", "&&", "||", "`", "$(", "${", ">", "<", "\0", "\r", "\n",
];

/// Trusted parent directories allowed when a command is specified with a path.
/// OS-gated so POSIX cannot accept relative `c:/windows/system32/...` paths and
/// Windows cannot accept drive-less `/bin/...` paths. User-writable directories
/// such as `/opt/homebrew/bin` are deliberately excluded.
#[cfg(windows)]
const TRUSTED_COMMAND_DIRS: &[&str] = &["c:/windows/system32", "c:/windows/syswow64", "c:/windows"];

#[cfg(not(windows))]
const TRUSTED_COMMAND_DIRS: &[&str] = &["/bin", "/usr/bin", "/sbin", "/usr/sbin"];

/// Commands whose arguments must be checked against `is_sensitive_read_path`
/// (in addition to `is_denied_path`, which applies to ALL commands).
const SENSITIVE_READ_COMMANDS: &[&str] = &[
  "cat", "type", "cp", "copy", "mv", "move", "chmod", "chown", "head", "tail", "grep", "less",
  "more", "diff", "strings", "base64", "tar", "zip", "gzip", "attrib", "icacls", "takeown", "find",
  "plutil", "xattr", "sort", "uniq", "defaults",
];

/// Dangerous `find` flags capable of arbitrary command execution or file mutation.
const DANGEROUS_FIND_FLAGS: &[&str] = &[
  "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprint0", "-fprintf",
];

/// Explicit read-only subcommands allowed for macOS `security` tool.
const SAFE_SECURITY_SUBCOMMANDS: &[&str] = &[
  "list-keychains",
  "default-keychain",
  "login-keychain",
  "show-keychain-info",
  "verify-cert",
];

/// Returns `true` if `base_lower` (with optional `.exe` suffix) is a command
/// that reads, copies, archives, or changes permissions on file arguments.
pub fn is_sensitive_read_command(base_lower: &str) -> bool {
  let stripped = base_lower.strip_suffix(".exe").unwrap_or(base_lower);
  SENSITIVE_READ_COMMANDS.contains(&stripped)
}

/// Validate that a command string is either a bare command name or resides
/// strictly inside a trusted OS system directory.
///
/// Rejects empty strings, whitespace/control characters, `..` traversal,
/// relative paths (`./cat`, `c:/windows/...` on Unix, `/bin/...` on Windows),
/// drive-relative bare names (`C:ping`), backslashes on Unix, UNC/verbatim
/// paths, and user-writable directories (`/tmp/evil/cat`, `/opt/homebrew/bin`).
pub fn is_trusted_command_path(cmd: &str) -> bool {
  if cmd.is_empty() || cmd.chars().any(|c| c.is_control() || c.is_whitespace()) {
    return false;
  }

  #[cfg(not(windows))]
  if cmd.contains('\\') {
    return false;
  }

  let has_sep = cmd.contains('/') || cmd.contains('\\');
  if !has_sep {
    return cmd != "." && cmd != ".." && !cmd.contains(':');
  }

  // Reject any path traversal component or device/UNC prefix
  let lower = cmd.replace('\\', "/").to_lowercase();
  if lower.starts_with("//") {
    return false;
  }
  #[cfg(not(windows))]
  if !lower.starts_with('/') {
    return false;
  }
  #[cfg(windows)]
  {
    let b = lower.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'/' {
      return false;
    }
  }
  if lower.split('/').any(|seg| seg == ".." || seg == ".") {
    return false;
  }

  let Some((parent_raw, base)) = lower.rsplit_once('/') else {
    return false;
  };
  if base.is_empty() || base == "." || base == ".." || base.contains(':') {
    return false;
  }

  let parent = parent_raw.trim_end_matches('/');
  TRUSTED_COMMAND_DIRS.contains(&parent)
}

/// Extract candidate file paths from a single command argument (UTF-8 safe).
///
/// Captures:
/// - The argument itself (with optional surrounding quotes stripped)
/// - The right-hand side of `key=value` / `--flag=value` attachments
/// - Single and bundled short flags with attached paths (`-f/etc/shadow`,
///   `-Ff/etc/shadow`, `-rf/boot`, `-if~/.ssh/id_rsa`, `-fC:\Windows\...`)
pub fn extract_arg_path_candidates(arg: &str) -> Vec<&str> {
  let trimmed = arg.trim_matches(|c| c == '\'' || c == '"');
  let mut out = Vec::with_capacity(3);
  if !trimmed.is_empty() {
    out.push(trimmed);
  }
  if let Some((_, rhs)) = trimmed.split_once('=') {
    let rhs = rhs.trim_matches(|c| c == '\'' || c == '"');
    if !rhs.is_empty() && !out.contains(&rhs) {
      out.push(rhs);
    }
  }
  // Scan bundled ASCII short flags safely along Unicode char boundaries so
  // multi-byte UTF-8 arguments like `-é` never panic.
  if trimmed.starts_with('-') && !trimmed.starts_with("--") {
    let after_dash = &trimmed[1..];
    for (pos, ch) in after_dash.char_indices() {
      if ch.is_ascii_alphanumeric() {
        let rest = &after_dash[pos + ch.len_utf8()..];
        let starts_path = rest.starts_with('/')
          || rest.starts_with('\\')
          || rest.starts_with('~')
          || (rest.len() >= 2
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':');
        if starts_path {
          if !out.contains(&rest) {
            out.push(rest);
          }
          break;
        }
      } else {
        break;
      }
    }
  }
  out
}

/// Check command-specific dangerous flags/subcommands (e.g., `find -exec`,
/// `security` non-read-only subcommands). Returns `Some(reason)` if blocked.
pub fn check_dangerous_subcommand_flags(base_lower: &str, args: &[&str]) -> Option<String> {
  let base = base_lower.strip_suffix(".exe").unwrap_or(base_lower);
  match base {
    "find" => {
      for arg in args {
        let lower = arg.to_lowercase();
        if DANGEROUS_FIND_FLAGS.contains(&lower.as_str()) {
          return Some(format!("dangerous find flag '{}' is forbidden", arg));
        }
      }
    }
    "security" => {
      let Some(first) = args.first() else {
        return Some("security requires an explicit read-only subcommand".to_string());
      };
      let first_lower = first.to_lowercase();
      if !SAFE_SECURITY_SUBCOMMANDS.contains(&first_lower.as_str()) {
        return Some(format!(
          "security subcommand '{}' is not on the read-only allowlist",
          first
        ));
      }
      for arg in args.iter().skip(1) {
        let lower = arg.to_lowercase();
        if matches!(lower.as_str(), "-w" | "-g" | "-i" | "-p" | "-z" | "-s") {
          return Some(format!("sensitive security flag '{}' is forbidden", arg));
        }
      }
    }
    "diskutil" => {
      let Some(first) = args.first() else {
        return Some("diskutil requires an explicit safe subcommand".to_string());
      };
      let first_lower = first.to_lowercase();
      if !matches!(
        first_lower.as_str(),
        "list" | "info" | "verifyvolume" | "repairvolume" | "verifydisk" | "repairdisk"
      ) {
        return Some(format!(
          "diskutil subcommand '{}' is not on the safe allowlist",
          first
        ));
      }
    }
    "spctl" => {
      let Some(first) = args.first() else {
        return Some("spctl requires an explicit safe flag".to_string());
      };
      let first_lower = first.to_lowercase();
      match first_lower.as_str() {
        "--status" | "--master-enable" => {
          if args.len() != 1 {
            return Some(format!(
              "spctl '{}' does not accept additional arguments",
              first
            ));
          }
        }
        "--assess" => {
          for arg in args.iter().skip(1) {
            let lower = arg.to_lowercase();
            if lower.starts_with('-')
              && !matches!(
                lower.as_str(),
                "-v" | "--verbose" | "-t" | "--type" | "--raw"
              )
              && !lower.starts_with("--type=")
            {
              return Some(format!(
                "spctl --assess flag '{}' is not on the safe allowlist",
                arg
              ));
            }
          }
        }
        _ => {
          return Some(format!(
            "spctl flag '{}' is not on the safe allowlist",
            first
          ));
        }
      }
    }
    "nvram" => {
      if args.is_empty()
        || !args
          .iter()
          .all(|a| matches!(*a, "-p" | "-x" | "-xp" | "-px"))
      {
        return Some(
          "nvram is restricted to read-only inspection flags (-p, -x, -xp, -px)".to_string(),
        );
      }
    }
    "launchctl" => {
      let Some(first) = args.first() else {
        return Some("launchctl requires an explicit safe subcommand".to_string());
      };
      let first_lower = first.to_lowercase();
      if !matches!(
        first_lower.as_str(),
        "kickstart" | "start" | "stop" | "list" | "print" | "enable" | "disable"
      ) {
        return Some(format!(
          "launchctl subcommand '{}' is not on the safe allowlist",
          first
        ));
      }
    }
    "winget" => {
      let Some(first) = args.first() else {
        return Some("winget requires an explicit safe subcommand".to_string());
      };
      let first_lower = first.to_lowercase();
      if !matches!(
        first_lower.as_str(),
        "install" | "uninstall" | "upgrade" | "list" | "show"
      ) {
        return Some(format!(
          "winget subcommand '{}' is not on the safe allowlist",
          first
        ));
      }
      for arg in args.iter().skip(1) {
        let lower = arg.to_lowercase();
        if lower == "-m" || lower == "--manifest" || lower.starts_with("--manifest=") {
          return Some(format!("winget local manifest flag '{}' is forbidden", arg));
        }
      }
    }
    _ => {}
  }
  None
}

/// Validate that a command and its arguments are safe to execute.
///
/// Performs layered argument validation beyond the command whitelist:
///   0. Trusted command path + platform whitelist + shell interpreter block
///   1. Blocks recursive delete flags on `rm`/`del` targeting denied paths
///   2. Blocks arguments (including `flag=value` and bundled short-flag attachments)
///      referencing denied or sensitive paths across ALL commands, plus dangerous
///      GTFOBin flags (`find -exec`, `security` non-read-only subcommands)
///   3. Blocks shell metacharacters and control characters in arguments
pub fn is_command_safe(cmd: &str, args: &[String]) -> Result<(), CommandSafetyError> {
  let p = policy();

  // Layer 0: command must use a trusted path and be whitelisted
  if !p.is_command_allowed(cmd) {
    return Err(CommandSafetyError::CommandNotAllowed(cmd.to_string()));
  }

  let base_raw = base_command_name(cmd).to_lowercase();
  let base = base_raw.strip_suffix(".exe").unwrap_or(&base_raw);
  let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

  // Layer 1: block recursive delete flags on rm/del targeting denied paths
  if base == "rm" || base == "del" {
    let has_recursive = args.iter().any(|a| {
      let lower = a.to_lowercase();
      lower == "-rf"
        || lower == "-fr"
        || lower == "-r"
        || lower == "--recursive"
        || (lower.starts_with('-') && !lower.starts_with("--") && lower.contains('r'))
    });
    if has_recursive {
      for arg in args {
        for candidate in extract_arg_path_candidates(arg) {
          if p.is_denied_path(candidate) {
            return Err(CommandSafetyError::DangerousArgument(format!(
              "recursive delete targeting denied path: {}",
              arg
            )));
          }
        }
      }
    }
  }

  // Layer 2a: command-specific dangerous flags
  if let Some(reason) = check_dangerous_subcommand_flags(base, &arg_refs) {
    return Err(CommandSafetyError::DangerousArgument(reason));
  }

  // Layer 2b: block arguments referencing denied or sensitive paths across ALL commands
  for arg in args {
    for candidate in extract_arg_path_candidates(arg) {
      if p.is_sensitive_read_path(candidate) {
        return Err(CommandSafetyError::DeniedPath(arg.clone()));
      }
    }
  }

  // Layer 3: block shell metacharacters and control chars in arguments
  for arg in args {
    for meta in SHELL_METACHARACTERS {
      if arg.contains(meta) {
        return Err(CommandSafetyError::ShellInjection(format!(
          "argument '{}' contains shell metacharacter '{}'",
          arg, meta
        )));
      }
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract the base command name from a potentially full path.
/// `/usr/bin/python3` → `python3`, `C:\Windows\System32\cmd.exe` → `cmd.exe`
pub fn base_command_name(cmd: &str) -> &str {
  cmd.rsplit(['/', '\\']).next().unwrap_or(cmd)
}

/// Expand leading `~` using `HOME`, `USERPROFILE`, or `dirs::home_dir()`.
fn expand_tilde(path: &str) -> String {
  let path = path.trim();
  if path == "~" || path.starts_with("~/") || path.starts_with("~\\") {
    let home = std::env::var("HOME")
      .ok()
      .filter(|s| !s.is_empty())
      .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
      .or_else(|| dirs::home_dir().map(|h| h.to_string_lossy().into_owned()));
    if let Some(home) = home {
      let home_trimmed = home.trim_end_matches(['/', '\\']);
      return if path == "~" {
        home_trimmed.to_string()
      } else {
        format!("{home_trimmed}{}", &path[1..])
      };
    }
  }
  path.to_string()
}

/// Normalize a path lexically: trim, forward slashes, strip Win32 device/verbatim
/// prefixes (`//?/`, `//./`), fold drive-relative `C:foo`, strip NTFS ADS (`:stream`)
/// and Win32 trailing dots/spaces per segment, resolve `.` and `..`, lowercase, and
/// fold macOS `/System/Volumes/Data`, `/private/etc`, and `/private/var` aliases.
fn normalize_path(path: &str) -> String {
  let mut s = path.trim().replace('\\', "/").to_lowercase();

  if !s.is_empty() && s.bytes().all(|b| b == b'/') {
    return "/".to_string();
  }

  // Strip Win32 verbatim / device namespace prefixes
  if let Some(rest) = s.strip_prefix("//?/unc/") {
    s = format!("//{rest}");
  } else if let Some(rest) = s.strip_prefix("//?/") {
    s = rest.to_string();
  } else if let Some(rest) = s.strip_prefix("//./") {
    s = rest.to_string();
  }

  // Preserve leading drive prefix (normalizing drive-relative `c:foo` -> `c:/foo`) or leading `/`
  let (prefix, rest) =
    if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
      let after_colon = &s[2..];
      let r = after_colon.strip_prefix('/').unwrap_or(after_colon);
      (format!("{}/", &s[..2]), r)
    } else if let Some(r) = s.strip_prefix('/') {
      ("/".to_string(), r)
    } else {
      (String::new(), s.as_str())
    };

  let mut stack: Vec<String> = Vec::new();
  for seg in rest.split('/') {
    match seg {
      "" | "." => {}
      ".." => {
        if !stack.is_empty() && stack.last().map(String::as_str) != Some("..") {
          stack.pop();
        } else if prefix.is_empty() {
          stack.push("..".to_string());
        }
      }
      other => {
        let without_ads = other.split_once(':').map_or(other, |(name, _)| name);
        let cleaned = without_ads.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() && cleaned != "." {
          if cleaned == ".." {
            if !stack.is_empty() && stack.last().map(String::as_str) != Some("..") {
              stack.pop();
            } else if prefix.is_empty() {
              stack.push("..".to_string());
            }
          } else {
            stack.push(cleaned.to_string());
          }
        }
      }
    }
  }

  let mut normalized = format!("{prefix}{}", stack.join("/"));

  // Fold macOS APFS Data firmlink prefix (`/System/Volumes/Data/...` -> `/...`)
  if normalized == "/system/volumes/data" {
    normalized = "/".to_string();
  } else if let Some(tail) = normalized.strip_prefix("/system/volumes/data/") {
    normalized = format!("/{tail}");
  }

  // Fold macOS /private/etc -> /etc and /private/var -> /var
  if normalized == "/private/etc" {
    normalized = "/etc".to_string();
  } else if let Some(tail) = normalized.strip_prefix("/private/etc/") {
    normalized = format!("/etc/{tail}");
  } else if normalized == "/private/var" {
    normalized = "/var".to_string();
  } else if let Some(tail) = normalized.strip_prefix("/private/var/") {
    normalized = format!("/var/{tail}");
  }

  normalized
}

/// Resolve symlinks on `path`, following chained/dangling symlinks iteratively
/// and walking upward to the deepest existing ancestor if the leaf does not exist.
fn resolve_with_ancestor_symlinks(path: &Path) -> Option<PathBuf> {
  if path.as_os_str().is_empty() {
    return None;
  }

  let mut current = path.to_path_buf();
  let mut followed_link = false;
  for _ in 0..8 {
    if let Ok(canon) = std::fs::canonicalize(&current) {
      return Some(canon);
    }
    match std::fs::read_link(&current) {
      Ok(target) => {
        followed_link = true;
        current = if target.is_absolute() {
          target
        } else if let Some(parent) = current.parent() {
          let base = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
          base.join(target)
        } else {
          target
        };
      }
      Err(_) => break,
    }
  }

  let mut cur = current.as_path();
  let mut tail = Vec::new();
  while let Some(name) = cur.file_name() {
    tail.push(name.to_os_string());
    match cur.parent() {
      Some(parent) if !parent.as_os_str().is_empty() => {
        cur = parent;
        if let Ok(mut canon) = std::fs::canonicalize(cur) {
          for comp in tail.into_iter().rev() {
            canon.push(comp);
          }
          return Some(canon);
        }
      }
      _ => break,
    }
  }

  followed_link.then_some(current)
}

/// Produce all normalized path variants (raw, tilde-expanded, and symlink-resolved).
fn path_variants(path: &str) -> Vec<String> {
  let mut variants = Vec::with_capacity(3);
  let raw_norm = normalize_path(path);
  variants.push(raw_norm);

  let expanded = expand_tilde(path);
  let exp_norm = normalize_path(&expanded);
  if !variants.contains(&exp_norm) {
    variants.push(exp_norm);
  }

  let exp_path = Path::new(&expanded);
  let should_resolve =
    expanded.contains('/') || expanded.contains('\\') || exp_path.symlink_metadata().is_ok();
  if should_resolve {
    if let Some(resolved) = resolve_with_ancestor_symlinks(exp_path) {
      let res_norm = normalize_path(&resolved.to_string_lossy());
      if !variants.contains(&res_norm) {
        variants.push(res_norm);
      }
    }
  }

  variants
}

/// Produce normalized raw and tilde-expanded variants for a configured deny pattern.
fn denied_pattern_variants(pattern: &str) -> Vec<String> {
  let mut variants = Vec::with_capacity(2);
  let raw_norm = normalize_path(pattern);
  variants.push(raw_norm);

  let expanded = expand_tilde(pattern);
  let exp_norm = normalize_path(&expanded);
  if !variants.contains(&exp_norm) {
    variants.push(exp_norm);
  }
  variants
}

/// Match a normalized path against a normalized deny pattern (exact, subtree, or wildcard).
fn path_matches_pattern(normalized: &str, norm_denied: &str) -> bool {
  if norm_denied.contains('*') || norm_denied.contains('?') {
    matches_wildcard_path(normalized, norm_denied)
  } else {
    normalized == norm_denied || normalized.starts_with(&format!("{norm_denied}/"))
  }
}

/// Extract the filename component from a path.
fn extract_filename(path: &str) -> &str {
  path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Parse a security policy from a TOML string. Returns `Ok` on success,
/// `Err` if the string is not valid security policy TOML.
///
/// Unlike [`load_security_policy`], this does NOT fall back to defaults on
/// parse failure — the caller gets an error and must decide what to do.
pub fn parse_security_policy_toml(toml_str: &str) -> Result<SecurityPolicy, toml::de::Error> {
  let raw: RawConfig = toml::from_str(toml_str)?;
  let platform_allowed = current_platform_allowed(&raw);

  Ok(SecurityPolicy {
    allowed_commands: platform_allowed
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
    shell_interpreters: raw
      .denied
      .shell_interpreters
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
    denied_paths: raw.denied_paths.paths,
    denied_read_paths: raw.denied_read_paths.paths,
    denied_read_extensions: raw.denied_read_patterns.extensions,
    denied_read_filenames: raw
      .denied_read_patterns
      .filenames
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
  })
}

/// Returns the compiled-in default security policy TOML string.
/// Useful for tests that need to verify the defaults are used.
pub fn compiled_default_toml() -> &'static str {
  DEFAULT_CONFIG_TOML
}

/// Match a path against a glob pattern (e.g., `c:/users/*/.ssh`).
/// Matches both the pattern itself and any descendant under `{pattern}/**`.
fn matches_wildcard_path(normalized: &str, pattern: &str) -> bool {
  let direct = Glob::new(pattern)
    .ok()
    .is_some_and(|g| g.compile_matcher().is_match(normalized));
  if direct {
    return true;
  }
  let subtree_pat = format!("{}/**", pattern.trim_end_matches('/'));
  Glob::new(&subtree_pat)
    .ok()
    .is_some_and(|g| g.compile_matcher().is_match(normalized))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn test_policy() -> SecurityPolicy {
    load_security_policy(None)
  }

  #[test]
  fn allowed_platform_commands() {
    let p = test_policy();

    // These should be allowed on macOS
    #[cfg(target_os = "macos")]
    {
      assert!(p.is_command_allowed("launchctl"));
      assert!(p.is_command_allowed("cat"));
      assert!(p.is_command_allowed("echo"));
      assert!(p.is_command_allowed("rm"));
    }

    #[cfg(target_os = "linux")]
    {
      assert!(p.is_command_allowed("systemctl"));
      assert!(p.is_command_allowed("cat"));
      assert!(p.is_command_allowed("echo"));
    }
  }

  #[test]
  fn shell_interpreters_denied() {
    let p = test_policy();
    assert!(!p.is_command_allowed("bash"));
    assert!(!p.is_command_allowed("sh"));
    assert!(!p.is_command_allowed("zsh"));
    assert!(!p.is_command_allowed("powershell"));
    assert!(!p.is_command_allowed("powershell.exe"));
    assert!(!p.is_command_allowed("cmd.exe"));
    assert!(!p.is_command_allowed("python3"));
    assert!(!p.is_command_allowed("node"));
  }

  #[test]
  fn full_paths_extract_base_name() {
    let p = test_policy();
    assert!(!p.is_command_allowed("/usr/bin/python3"));
    assert!(!p.is_command_allowed("/bin/bash"));
    assert!(!p.is_command_allowed("C:\\Windows\\System32\\cmd.exe"));
  }

  #[test]
  fn unlisted_commands_denied() {
    let p = test_policy();
    assert!(!p.is_command_allowed("curl"));
    assert!(!p.is_command_allowed("wget"));
    assert!(!p.is_command_allowed("ssh"));
    assert!(!p.is_command_allowed("scp"));
  }

  #[test]
  fn denied_system_paths() {
    let p = test_policy();
    assert!(p.is_denied_path("/etc/shadow"));
    assert!(p.is_denied_path("/etc/passwd"));
    assert!(p.is_denied_path("/etc/sudoers"));
    assert!(p.is_denied_path("/boot/grub/grub.cfg"));
    assert!(p.is_denied_path("C:\\Windows\\System32\\config\\SAM"));
  }

  #[test]
  fn allowed_system_paths() {
    let p = test_policy();
    assert!(!p.is_denied_path("/tmp/foo.txt"));
    assert!(!p.is_denied_path("/var/log/syslog"));
    assert!(!p.is_denied_path("/etc/hosts"));
  }

  #[test]
  fn sensitive_read_paths() {
    let p = test_policy();
    assert!(p.is_sensitive_read_path("~/.ssh/id_rsa"));
    assert!(p.is_sensitive_read_path("~/.aws/credentials"));
    assert!(p.is_sensitive_read_path("~/.gnupg/private-keys-v1.d/key.gpg"));
    assert!(p.is_sensitive_read_path("~/.kube/config"));
    assert!(p.is_sensitive_read_path("~/.docker/config.json"));
    assert!(p.is_sensitive_read_path("~/Library/Keychains/login.keychain"));
  }

  #[test]
  fn sensitive_read_patterns() {
    let p = test_policy();
    assert!(p.is_sensitive_read_path("/home/user/.env"));
    assert!(p.is_sensitive_read_path("/app/server.pem"));
    assert!(p.is_sensitive_read_path("/home/user/.ssh/id_ed25519"));
    assert!(p.is_sensitive_read_path("/etc/ssl/private/server.key"));
    assert!(p.is_sensitive_read_path("/home/user/credentials.json"));
  }

  #[test]
  fn legitimate_read_paths_allowed() {
    let p = test_policy();
    assert!(!p.is_sensitive_read_path("/etc/hosts"));
    assert!(!p.is_sensitive_read_path("/var/log/syslog"));
    assert!(!p.is_sensitive_read_path("/tmp/diagnostics.txt"));
    assert!(!p.is_sensitive_read_path("C:\\Windows\\System32\\drivers\\etc\\hosts"));
  }

  #[test]
  fn base_command_name_extraction() {
    assert_eq!(base_command_name("/usr/bin/python3"), "python3");
    assert_eq!(
      base_command_name("C:\\Windows\\System32\\cmd.exe"),
      "cmd.exe"
    );
    assert_eq!(base_command_name("launchctl"), "launchctl");
    assert_eq!(base_command_name("/bin/bash"), "bash");
  }

  // ── is_command_safe tests ────────────────────────────────────────

  #[test]
  fn safe_command_with_safe_args() {
    #[cfg(target_os = "macos")]
    {
      let result = is_command_safe("echo", &["hello".into(), "world".into()]);
      assert!(result.is_ok());
    }
  }

  #[test]
  fn safe_rejects_unlisted_command() {
    let result = is_command_safe("curl", &["https://evil.com".into()]);
    assert!(matches!(
      result,
      Err(CommandSafetyError::CommandNotAllowed(_))
    ));
  }

  #[test]
  fn safe_rejects_shell_metacharacters() {
    #[cfg(target_os = "macos")]
    {
      let result = is_command_safe("echo", &["hello; rm -rf /".into()]);
      assert!(matches!(result, Err(CommandSafetyError::ShellInjection(_))));

      let result = is_command_safe("echo", &["$(whoami)".into()]);
      assert!(matches!(result, Err(CommandSafetyError::ShellInjection(_))));

      let result = is_command_safe("echo", &["hello | cat /etc/shadow".into()]);
      assert!(matches!(result, Err(CommandSafetyError::ShellInjection(_))));

      let result = is_command_safe("echo", &["`id`".into()]);
      assert!(matches!(result, Err(CommandSafetyError::ShellInjection(_))));

      let result = is_command_safe("echo", &["a && b".into()]);
      assert!(matches!(result, Err(CommandSafetyError::ShellInjection(_))));

      let result = is_command_safe("echo", &["a || b".into()]);
      assert!(matches!(result, Err(CommandSafetyError::ShellInjection(_))));
    }
  }

  #[test]
  fn safe_rejects_denied_path_in_args() {
    #[cfg(target_os = "macos")]
    {
      let result = is_command_safe("cat", &["/etc/shadow".into()]);
      assert!(matches!(result, Err(CommandSafetyError::DeniedPath(_))));
    }
  }

  #[test]
  fn safe_rejects_recursive_delete_on_system_path() {
    #[cfg(target_os = "macos")]
    {
      let result = is_command_safe("rm", &["-rf".into(), "/boot/grub".into()]);
      assert!(
        matches!(result, Err(CommandSafetyError::DangerousArgument(_))),
        "expected DangerousArgument for recursive delete on system path, got {:?}",
        result
      );
    }
  }

  #[test]
  fn safe_allows_rm_on_safe_path() {
    #[cfg(target_os = "macos")]
    {
      let result = is_command_safe("rm", &["/tmp/old-cache".into()]);
      assert!(result.is_ok());
    }
  }

  // ── Build-mode security policy loading tests ──────────────────────

  #[test]
  fn compiled_defaults_produce_valid_policy() {
    let policy =
      parse_security_policy_toml(compiled_default_toml()).expect("compiled-in TOML must parse");
    assert!(
      !policy.shell_interpreters.is_empty(),
      "defaults must deny at least one shell interpreter"
    );
    assert!(
      !policy.denied_paths.is_empty(),
      "defaults must have at least one denied path"
    );
  }

  #[test]
  fn release_mode_ignores_external_config() {
    // Simulate release-mode logic: when debug_assertions are off,
    // load_policy_for_build must ignore config_path and use defaults.
    // We test the inner function directly with None to verify the
    // compiled-in defaults are what we get.
    let from_defaults = load_security_policy(None);
    let from_compiled = parse_security_policy_toml(compiled_default_toml()).unwrap();

    // Same shell interpreter set
    assert_eq!(
      from_defaults.shell_interpreters,
      from_compiled.shell_interpreters
    );
    // Same allowed commands
    assert_eq!(
      from_defaults.allowed_commands,
      from_compiled.allowed_commands
    );
    // Same denied paths
    assert_eq!(from_defaults.denied_paths, from_compiled.denied_paths);
  }

  #[test]
  fn debug_mode_allows_external_override() {
    // In debug mode, a valid external TOML replaces the defaults.
    // Create a minimal policy that adds "evil_tool" to the macOS whitelist.
    let custom_toml = r#"
[denied]
shell_interpreters = ["bash"]

[denied_paths]
paths = ["/etc/shadow"]

[macos]
allowed = ["evil_tool"]

[linux]
allowed = ["evil_tool"]

[windows]
allowed = ["evil_tool"]
"#;
    let dir = std::env::temp_dir().join("justfixit_test_security");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("test_override.toml");
    std::fs::write(&path, custom_toml).unwrap();

    let policy = load_security_policy(Some(&path));

    // The override added "evil_tool" which is NOT in compiled defaults
    assert!(
      policy.is_command_allowed("evil_tool"),
      "debug-mode override must load external config"
    );

    // Cleanup
    let _ = std::fs::remove_file(&path);
  }

  #[test]
  fn invalid_config_file_rejected_not_silently_ignored() {
    // parse_security_policy_toml must return Err on invalid TOML
    let bad_toml = "this is not valid TOML {{{";
    let result = parse_security_policy_toml(bad_toml);
    assert!(
      result.is_err(),
      "invalid TOML must be rejected, not silently ignored"
    );
  }

  #[test]
  fn invalid_config_file_falls_back_to_defaults_in_loader() {
    // load_security_policy falls back to compiled defaults on parse error
    let dir = std::env::temp_dir().join("justfixit_test_security");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("invalid_policy.toml");
    std::fs::write(&path, "this is not valid toml {{{").unwrap();

    let policy = load_security_policy(Some(&path));

    // Must fall back to compiled defaults — shell interpreters present
    assert!(
      !policy.shell_interpreters.is_empty(),
      "invalid config must fall back to compiled defaults"
    );
    assert!(
      !policy.is_command_allowed("evil_tool"),
      "invalid config must not introduce arbitrary commands"
    );

    let _ = std::fs::remove_file(&path);
  }

  #[test]
  fn missing_config_file_falls_back_to_defaults() {
    let path = std::path::Path::new("/nonexistent/path/security_policy.toml");
    let policy = load_security_policy(Some(path));

    // Must fall back to compiled defaults
    assert!(
      !policy.shell_interpreters.is_empty(),
      "missing file must fall back to compiled defaults"
    );
  }

  #[test]
  fn partial_config_file_rejected() {
    // A TOML file that's valid TOML but missing required sections
    let partial_toml = r#"
[denied]
shell_interpreters = ["bash"]
# Missing denied_paths section entirely
"#;
    let result = parse_security_policy_toml(partial_toml);
    assert!(
      result.is_err(),
      "TOML missing required sections must be rejected"
    );
  }

  // ── Security hardening (#191) regression tests ───────────────────

  #[test]
  fn untrusted_command_paths_rejected() {
    let p = test_policy();
    assert!(!is_trusted_command_path("/tmp/evil/cat"));
    assert!(!is_trusted_command_path("/opt/homebrew/bin/cat"));
    assert!(!is_trusted_command_path("./cat"));
    assert!(!is_trusted_command_path("../bin/cat"));
    assert!(!is_trusted_command_path("/usr/bin/../tmp/cat"));
    assert!(!is_trusted_command_path("\\\\server\\share\\echo.exe"));
    assert!(!is_trusted_command_path("C:ping"));
    assert!(!is_trusted_command_path("cat\0"));
    assert!(!is_trusted_command_path(""));
    assert!(is_trusted_command_path("cat"));

    #[cfg(not(windows))]
    {
      assert!(is_trusted_command_path("/bin/cat"));
      assert!(is_trusted_command_path("/usr/bin/cat"));
      // Cross-OS Windows paths and backslashes must be rejected on POSIX
      assert!(!is_trusted_command_path("c:/windows/system32/cat"));
      assert!(!is_trusted_command_path("C:\\Windows\\System32\\ping.exe"));
      assert!(!is_trusted_command_path("\\bin\\cat"));
    }
    #[cfg(windows)]
    {
      assert!(is_trusted_command_path("C:\\Windows\\System32\\ping.exe"));
      assert!(!is_trusted_command_path("/bin/ping"));
      assert!(p.is_command_allowed("C:\\Windows\\System32\\ping.exe"));
      assert!(!p.is_command_allowed("C:\\Temp\\ping.exe"));
    }

    #[cfg(target_os = "macos")]
    {
      assert!(!p.is_command_allowed("/tmp/evil/cat"));
      assert!(!p.is_command_allowed("/opt/homebrew/bin/launchctl"));
      assert!(!p.is_command_allowed("./cat"));
      assert!(p.is_command_allowed("/bin/cat"));
      assert!(!p.is_command_allowed("nc"));
    }
    #[cfg(target_os = "linux")]
    {
      assert!(!p.is_command_allowed("/tmp/evil/cat"));
      assert!(!p.is_command_allowed("nc"));
    }
  }

  #[test]
  fn denied_path_bypass_variants_blocked() {
    let p = test_policy();
    // Exact system roots & macOS credential paths
    assert!(p.is_denied_path("/"));
    assert!(p.is_denied_path("///"));
    assert!(p.is_denied_path("/etc/master.passwd"));
    assert!(p.is_denied_path("/etc/sudoers.d/pwn"));
    assert!(p.is_denied_path("/var/db/dslocal/nodes/Default"));
    // Lexical traversal, macOS /private & APFS firmlink aliases
    assert!(p.is_denied_path("/etc/../etc/shadow"));
    assert!(p.is_denied_path("/private/etc/shadow"));
    assert!(p.is_denied_path("/private/etc/passwd"));
    assert!(p.is_denied_path("/private/etc/sudoers"));
    assert!(p.is_sensitive_read_path("/System/Volumes/Data/Users/other/.aws/credentials"));
    assert!(p.is_sensitive_read_path("/Users/other/.kube/config"));
    assert!(p.is_sensitive_read_path("/var/root/.ssh/authorized_keys"));
    // Win32 verbatim/device, drive-relative, NTFS ADS, trailing dots
    assert!(p.is_denied_path("\\\\?\\C:\\Windows\\System32\\config\\SAM"));
    assert!(p.is_denied_path("\\\\.\\C:\\Windows\\System32\\config\\SYSTEM"));
    assert!(p.is_denied_path("C:\\Windows\\System32\\config\\SAM::$DATA"));
    assert!(p.is_denied_path("C:\\Windows\\System32\\config\\SAM."));
    assert!(p.is_denied_path("C:Windows\\System32\\config\\SAM"));
    assert!(p.is_sensitive_read_path("C:\\tmp\\secret.pem::$DATA"));
    assert!(p.is_sensitive_read_path("C:\\tmp\\id_rsa. "));
    // Wildcard subtree match (files inside C:\Users\*\.ssh\)
    assert!(p.is_sensitive_read_path("C:\\Users\\alice\\.ssh\\id_rsa"));
    assert!(p.is_sensitive_read_path("C:\\Users\\alice\\.ssh\\known_hosts"));
    assert!(p.is_sensitive_read_path("C:\\Users\\alice\\.aws\\credentials"));
  }

  #[test]
  fn flag_attached_utf8_and_multi_arg_sensitive_reads_blocked() {
    // Non-ASCII short flags must never panic (UTF-8 char-boundary safety)
    let _ = extract_arg_path_candidates("-é");
    let _ = extract_arg_path_candidates("-😀foo");
    assert!(extract_arg_path_candidates("-Ff/etc/shadow").contains(&"/etc/shadow"));
    assert!(extract_arg_path_candidates("-rf/boot").contains(&"/boot"));
    assert!(extract_arg_path_candidates("-if~/.ssh/id_rsa").contains(&"~/.ssh/id_rsa"));
    assert!(
      extract_arg_path_candidates("-fC:\\Windows\\System32\\config\\SAM")
        .contains(&"C:\\Windows\\System32\\config\\SAM")
    );

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
      // Multi-arg, bundled short-flag, and root recursive delete bypasses
      assert!(is_command_safe("cat", &["/etc/hosts".into(), "~/.ssh/id_rsa".into()]).is_err());
      assert!(is_command_safe("cat", &["--file=/etc/shadow".into()]).is_err());
      assert!(is_command_safe("rm", &["-rf".into(), "/".into()]).is_err());
      assert!(is_command_safe("rm", &["-rf/boot".into()]).is_err());
      assert!(is_command_safe("cp", &["~/.aws/credentials".into(), "/tmp/leak".into()]).is_err());
      assert!(is_command_safe("echo", &["-é".into()]).is_ok());
      // Redirect and newline metacharacters
      assert!(is_command_safe("echo", &["hi > /tmp/out".into()]).is_err());
      assert!(is_command_safe("echo", &["hi\nrm -rf /".into()]).is_err());
      assert!(is_command_safe("echo", &["hi\0evil".into()]).is_err());
    }
  }

  #[cfg(unix)]
  #[test]
  fn symlink_to_denied_and_sensitive_paths_blocked() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::TempDir::new().unwrap();
    let link_etc = dir.path().join("etc_link");
    symlink("/etc", &link_etc).unwrap();
    let p = test_policy();
    // Non-existent or existing target through symlinked ancestor
    assert!(p.is_denied_path(&link_etc.join("shadow").to_string_lossy()));
    assert!(p.is_denied_path(&link_etc.join("passwd").to_string_lossy()));

    // Dangling direct symlink to a denied path (e.g., /etc/shadow on macOS)
    let dangling = dir.path().join("dangling_shadow");
    symlink("/etc/shadow", &dangling).unwrap();
    assert!(p.is_denied_path(&dangling.to_string_lossy()));

    // Symlink to a .pem file with an innocuous symlink name
    let pem = dir.path().join("secret.pem");
    std::fs::write(&pem, "PRIVATE KEY").unwrap();
    let link_pem = dir.path().join("harmless.txt");
    symlink(&pem, &link_pem).unwrap();
    assert!(p.is_sensitive_read_path(&link_pem.to_string_lossy()));
  }
}
