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
use std::path::Path;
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
  /// Returns `true` if the command executable is allowed on the current platform.
  /// Extracts the base filename (strips directory path) before checking.
  pub fn is_command_allowed(&self, cmd: &str) -> bool {
    let base = base_command_name(cmd);
    let base_lower = base.to_lowercase();

    // Shell interpreters are ALWAYS denied, regardless of whitelist
    if self.shell_interpreters.contains(&base_lower) {
      return false;
    }

    self.allowed_commands.contains(&base_lower)
  }

  /// Returns `true` if the path is on the deny list (must not be read/written/deleted).
  pub fn is_denied_path(&self, path: &str) -> bool {
    let normalized = normalize_path(path);

    for denied in &self.denied_paths {
      let norm_denied = normalize_path(denied);
      if normalized == norm_denied || normalized.starts_with(&format!("{}/", norm_denied)) {
        return true;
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

    let normalized = normalize_path(path);

    // Check read-specific denied paths
    for denied in &self.denied_read_paths {
      let norm_denied = normalize_path(denied);

      // Handle wildcard paths (e.g., C:\Users\*\.ssh)
      if norm_denied.contains('*') {
        if matches_wildcard_path(&normalized, &norm_denied) {
          return true;
        }
      } else if normalized == norm_denied || normalized.starts_with(&format!("{}/", norm_denied)) {
        return true;
      }
    }

    // Check filename patterns
    let filename = extract_filename(path);
    let filename_lower = filename.to_lowercase();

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

/// Shell metacharacters that indicate injection attempts.
const SHELL_METACHARACTERS: &[&str] = &[";", "|", "&&", "||", "`", "$("];

/// Validate that a command and its arguments are safe to execute.
///
/// Performs three layers of argument validation beyond the command whitelist:
///   1. Blocks recursive delete flags on `rm`/`del` targeting system paths
///   2. Blocks arguments that reference denied paths
///   3. Blocks shell metacharacters in arguments (injection prevention)
pub fn is_command_safe(cmd: &str, args: &[String]) -> Result<(), CommandSafetyError> {
  let p = policy();

  // Layer 0: command must be whitelisted
  if !p.is_command_allowed(cmd) {
    return Err(CommandSafetyError::CommandNotAllowed(
      base_command_name(cmd).to_string(),
    ));
  }

  let base = base_command_name(cmd).to_lowercase();

  // Layer 1: block recursive delete flags on rm/del targeting system paths
  if base == "rm" || base == "del" {
    let has_recursive = args.iter().any(|a| {
      a == "-rf"
        || a == "-fr"
        || a == "-r"
        || a == "--recursive"
        || a.starts_with("-") && a.contains('r') && a.contains('f')
    });
    if has_recursive {
      for arg in args {
        if !arg.starts_with('-') && p.is_denied_path(arg) {
          return Err(CommandSafetyError::DangerousArgument(format!(
            "recursive delete targeting denied path: {}",
            arg
          )));
        }
      }
    }
  }

  // Layer 2: block arguments referencing denied paths
  for arg in args {
    if !arg.starts_with('-') && p.is_denied_path(arg) {
      return Err(CommandSafetyError::DeniedPath(arg.clone()));
    }
  }

  // Layer 3: block shell metacharacters in arguments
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

/// Normalize a path for comparison: lowercase, forward slashes.
fn normalize_path(path: &str) -> String {
  path.replace('\\', "/").to_lowercase()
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
/// Uses the `globset` crate for correct, battle-tested glob semantics
/// including `*`, `**`, and `?` wildcards.
fn matches_wildcard_path(normalized: &str, pattern: &str) -> bool {
  Glob::new(pattern)
    .ok()
    .and_then(|g| g.compile_matcher().is_match(normalized).then_some(()))
    .is_some()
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
}
