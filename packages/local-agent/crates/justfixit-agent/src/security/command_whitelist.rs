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
#[derive(Debug, Clone)]
pub struct SecurityPolicy {
  allowed_commands: HashSet<String>,
  shell_interpreters: HashSet<String>,
  blocked_commands: HashSet<String>,
  denied_paths: Vec<String>,
  denied_read_paths: Vec<String>,
  denied_read_extensions: Vec<String>,
  denied_read_filenames: Vec<String>,
}

/// Alias for [`SecurityPolicy`] used by callers wiring signed remote policies.
pub type CommandWhitelist = SecurityPolicy;

impl Default for SecurityPolicy {
  fn default() -> Self {
    Self::builtin_default()
  }
}

/// Insert a command name (lowercased) and its `.exe`-stripped canonical form
/// into a deny set (`shell_interpreters` or `blocked_commands`) so entries
/// declared with `.exe` (e.g. `eviltool.exe`) block both `eviltool.exe` and
/// bare `eviltool` consistently across platforms.
fn insert_normalized_denied_command(set: &mut HashSet<String>, raw: &str) {
  let lower = raw.trim().to_lowercase();
  if lower.is_empty() {
    return;
  }
  if let Some(stripped) = lower.strip_suffix(".exe")
    && !stripped.is_empty()
  {
    set.insert(stripped.to_string());
  }
  set.insert(lower);
}

impl SecurityPolicy {
  /// Build the compiled-in baseline [`SecurityPolicy`] embedded via `include_str!`.
  pub fn builtin_default() -> Self {
    parse_security_policy_toml(DEFAULT_CONFIG_TOML)
      .expect("compiled-in security policy must be valid TOML")
  }

  /// Merge a cryptographically verified remote policy with the compiled-in
  /// baseline policy, enforcing a **strictly monotonic safety floor**.
  ///
  /// Security invariants:
  /// - Every compiled-in `shell_interpreters`, `blocked_commands`, `denied_paths`,
  ///   `denied_read_paths`, `denied_read_extensions`, and `denied_read_filenames`
  ///   entry remains unconditionally enforced (a remote policy can ADD new blocks
  ///   or update allowed entries, NEVER remove compiled-in safety blocks).
  /// - Any command in the merged `shell_interpreters` or `blocked_commands` set
  ///   (with or without `.exe`), or any non-bare/invalid command token, is
  ///   stripped from `allowed_commands`.
  pub fn merge_with_builtin_floor(remote: Self) -> Self {
    let builtin = Self::builtin_default();

    let mut shell_interpreters = HashSet::new();
    for cmd in builtin
      .shell_interpreters
      .iter()
      .chain(remote.shell_interpreters.iter())
    {
      insert_normalized_denied_command(&mut shell_interpreters, cmd);
    }

    let mut blocked_commands = HashSet::new();
    for cmd in builtin
      .blocked_commands
      .iter()
      .chain(remote.blocked_commands.iter())
    {
      insert_normalized_denied_command(&mut blocked_commands, cmd);
    }

    let mut denied_paths = builtin.denied_paths;
    for path in remote.denied_paths {
      let trimmed = path.trim();
      if !trimmed.is_empty() && !denied_paths.iter().any(|p| p == trimmed) {
        denied_paths.push(trimmed.to_string());
      }
    }

    let mut denied_read_paths = builtin.denied_read_paths;
    for path in remote.denied_read_paths {
      let trimmed = path.trim();
      if !trimmed.is_empty() && !denied_read_paths.iter().any(|p| p == trimmed) {
        denied_read_paths.push(trimmed.to_string());
      }
    }

    let mut denied_read_extensions = builtin.denied_read_extensions;
    for ext in remote.denied_read_extensions {
      let lower = ext.to_lowercase();
      if !lower.is_empty() && !denied_read_extensions.contains(&lower) {
        denied_read_extensions.push(lower);
      }
    }

    let mut denied_read_filenames = builtin.denied_read_filenames;
    for name in remote.denied_read_filenames {
      let lower = name.to_lowercase();
      if !lower.is_empty() && !denied_read_filenames.contains(&lower) {
        denied_read_filenames.push(lower);
      }
    }

    let allowed_commands = remote
      .allowed_commands
      .into_iter()
      .map(|cmd| cmd.to_lowercase())
      .filter(|cmd| {
        if cmd.is_empty()
          || cmd == "."
          || cmd == ".."
          || cmd.contains(':')
          || cmd.contains('/')
          || cmd.contains('\\')
          || cmd.chars().any(|c| c.is_control() || c.is_whitespace())
        {
          return false;
        }
        let stripped = cmd.strip_suffix(".exe").unwrap_or(cmd.as_str());
        !shell_interpreters.contains(cmd.as_str())
          && !shell_interpreters.contains(stripped)
          && !blocked_commands.contains(cmd.as_str())
          && !blocked_commands.contains(stripped)
      })
      .collect();

    Self {
      allowed_commands,
      shell_interpreters,
      blocked_commands,
      denied_paths,
      denied_read_paths,
      denied_read_extensions,
      denied_read_filenames,
    }
  }

  /// Fetch and verify a signed remote security policy via `loader`, falling back
  /// to verified disk cache and then compiled-in defaults on any error.
  pub async fn load_verified_or_builtin(
    loader: &super::remote_policy::RemoteSecurityPolicyLoader,
  ) -> Self {
    loader.load_or_builtin().await
  }

  /// Synchronously load a verified, non-expired cached remote security policy,
  /// falling back to compiled-in defaults on any error.
  pub fn load_verified_from_cache_or_builtin(
    loader: &super::remote_policy::RemoteSecurityPolicyLoader,
  ) -> Self {
    loader.load_cached_or_builtin()
  }

  /// Returns `true` if the command's base name (with or without `.exe`) is a
  /// denied shell interpreter.
  pub fn is_shell_interpreter(&self, cmd: &str) -> bool {
    let base_lower = base_command_name(cmd).to_lowercase();
    let stripped = base_lower.strip_suffix(".exe").unwrap_or(&base_lower);
    let with_exe = format!("{stripped}.exe");
    self.shell_interpreters.contains(&base_lower)
      || self.shell_interpreters.contains(stripped)
      || self.shell_interpreters.contains(&with_exe)
  }

  /// Returns `true` if the command's base name (with or without `.exe`) is
  /// explicitly blocked (either a shell interpreter or in `denied.blocked_commands`).
  pub fn is_blocked_command(&self, cmd: &str) -> bool {
    if self.is_shell_interpreter(cmd) {
      return true;
    }
    let base_lower = base_command_name(cmd).to_lowercase();
    let stripped = base_lower.strip_suffix(".exe").unwrap_or(&base_lower);
    let with_exe = format!("{stripped}.exe");
    self.blocked_commands.contains(&base_lower)
      || self.blocked_commands.contains(stripped)
      || self.blocked_commands.contains(&with_exe)
  }

  /// Returns `true` if the command executable is allowed on the current platform.
  /// Enforces trusted system directory paths (when a path separator is present),
  /// blocks shell interpreters and explicitly blocked commands, and checks the
  /// platform command allowlist.
  pub fn is_command_allowed(&self, cmd: &str) -> bool {
    if !is_trusted_command_path(cmd) {
      return false;
    }

    if self.is_blocked_command(cmd) {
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
    let is_pure_short_flag = path.starts_with('-') && !path.contains(['/', '\\', ':', '~', '.']);
    if !is_pure_short_flag && justfixit_jfx::policy::is_denied_path(path) {
      return true;
    }

    let variants = path_variants(path);

    for variant in &variants {
      if !is_pure_short_flag && justfixit_jfx::policy::is_denied_path(variant) {
        return true;
      }
      let trimmed = if variant == "/" {
        "/"
      } else {
        variant.trim_end_matches('/')
      };
      let is_bare_drive_root = trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':';
      if is_bare_drive_root || EXACT_DENIED_ROOTS.contains(&trimmed) {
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

    self.is_sensitive_stat_path(path)
  }

  /// Returns `true` if the path references credential/secret read protections
  /// (`denied_read_paths`, sensitive extensions/filenames, or credential system
  /// files like `/etc/shadow`, `/etc/sudoers`, Windows `SAM`/`SYSTEM`/`SECURITY`)
  /// WITHOUT blocking benign OS binaries/roots (`/usr`, `/System`, `C:\Windows`)
  /// during stat-only `CHECK_FILE` / `CHECK_DISK` existence checks.
  pub fn is_sensitive_stat_path(&self, path: &str) -> bool {
    let is_pure_short_flag = path.starts_with('-') && !path.contains(['/', '\\', ':', '~', '.']);
    if !is_pure_short_flag && justfixit_jfx::policy::is_sensitive_stat_path(path) {
      return true;
    }

    let variants = path_variants(path);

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

    for variant in &variants {
      if !is_pure_short_flag && justfixit_jfx::policy::is_sensitive_stat_path(variant) {
        return true;
      }
      let lower = variant.to_lowercase();
      if lower == "/etc/shadow"
        || lower.starts_with("/etc/shadow/")
        || lower == "/private/etc/shadow"
        || lower.starts_with("/private/etc/shadow/")
        || lower == "/etc/sudoers"
        || lower.starts_with("/etc/sudoers/")
        || lower == "/private/etc/sudoers"
        || lower.starts_with("/private/etc/sudoers/")
        || lower == "/etc/sudoers.d"
        || lower.starts_with("/etc/sudoers.d/")
        || lower == "/private/etc/sudoers.d"
        || lower.starts_with("/private/etc/sudoers.d/")
        || lower == "/etc/master.passwd"
        || lower.starts_with("/etc/master.passwd/")
        || lower == "/private/etc/master.passwd"
        || lower.starts_with("/private/etc/master.passwd/")
        || lower == "/var/db/dslocal"
        || lower.starts_with("/var/db/dslocal/")
        || lower == "/private/var/db/dslocal"
        || lower.starts_with("/private/var/db/dslocal/")
        || lower.contains("/system32/config/sam")
        || lower.contains("/system32/config/system")
        || lower.contains("/system32/config/security")
      {
        return true;
      }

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
  #[serde(default)]
  blocked_commands: Vec<String>,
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

  let mut shell_interpreters = HashSet::new();
  for cmd in raw.denied.shell_interpreters {
    insert_normalized_denied_command(&mut shell_interpreters, &cmd);
  }
  let mut blocked_commands = HashSet::new();
  for cmd in raw.denied.blocked_commands {
    insert_normalized_denied_command(&mut blocked_commands, &cmd);
  }

  SecurityPolicy {
    allowed_commands: platform_allowed
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
    shell_interpreters,
    blocked_commands,
    denied_paths: raw.denied_paths.paths,
    denied_read_paths: raw.denied_read_paths.paths,
    denied_read_extensions: raw
      .denied_read_patterns
      .extensions
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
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

/// Vetted public NTP hostnames allowed for macOS `systemsetup -setnetworktimeserver`
/// and `sntp` time synchronization (prevents redirecting the system clock to an
/// untrusted NTP server).
const ALLOWED_NTP_SERVERS: &[&str] = &[
  "time.apple.com",
  "time.euro.apple.com",
  "time.asia.apple.com",
  "time.windows.com",
  "time.google.com",
  "time.cloudflare.com",
  "pool.ntp.org",
];

/// Maximum DNS resolvers accepted by `networksetup -setdnsservers`.
const MAX_NETWORKSETUP_DNS_SERVERS: usize = 4;

/// Validate a network adapter/service operand (allows internal spaces such as
/// `Wi-Fi` or `Ethernet 2`, rejects leading/trailing whitespace, option flags,
/// `..` traversal, and non-identifier characters). Mirrors TS `validateAdapterName`.
fn is_safe_network_operand(val: &str) -> bool {
  !val.is_empty()
    && val.len() <= 128
    && val.trim() == val
    && !val.starts_with('-')
    && !val.contains("..")
    && val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b' ' | b'-'))
}

/// Validate a `diskutil` target operand: `/`, `diskN[sM]`, `/dev/diskN[sM]`,
/// or `/Volumes/<name>`. Mirrors TS `isAllowedDiskutilTarget`.
fn is_allowed_diskutil_target(val: &str) -> bool {
  if val == "/" {
    return true;
  }
  if let Some(rest) = val.strip_prefix("/Volumes/") {
    return !rest.is_empty()
      && rest.len() <= 64
      && !rest.contains("..")
      && rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'));
  }
  let disk = val.strip_prefix("/dev/").unwrap_or(val);
  let Some(after_disk) = disk.strip_prefix("disk") else {
    return false;
  };
  let mut parts = after_disk.split('s');
  let Some(first_num) = parts.next() else {
    return false;
  };
  if first_num.is_empty() || !first_num.bytes().all(|b| b.is_ascii_digit()) {
    return false;
  }
  parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate an optional `cleanmgr` / legacy `diskcleanup` run-mode switch.
fn is_cleanmgr_mode_switch(lower: &str) -> bool {
  if matches!(lower, "/verylowdisk" | "/lowdisk" | "/autoclean") {
    return true;
  }
  lower
    .strip_prefix("/sagerun:")
    .is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate a systemd unit identifier (no leading `-`, no path separators or
/// `..`, ASCII identifier characters only).
fn is_safe_unit_identifier(val: &str) -> bool {
  !val.is_empty()
    && val.len() <= 128
    && !val.starts_with('-')
    && !val.contains("..")
    && val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'+' | b'-'))
}

/// Canonical denylist of Linux security, firewall, audit, session, and
/// self-protection systemd units that mutating `systemctl` verbs (`stop`,
/// `disable`, `mask`, `kill`, `restart`, `reload`, `try-restart`,
/// `reload-or-restart`) must NEVER disrupt or disable.
///
/// Stored lowercase without `.service`/unit-type or `@...` template suffixes;
/// compare via [`is_protected_systemd_unit`].
pub const PROTECTED_SYSTEMD_UNITS: &[&str] = &[
  "ufw",
  "firewalld",
  "iptables",
  "ip6tables",
  "nftables",
  "auditd",
  "sshd",
  "ssh",
  "systemd-journald",
  "systemd-journald-dev-log",
  "systemd-journald-audit",
  "apparmor",
  "selinux",
  "fail2ban",
  "clamav-daemon",
  "clamav-freshclam",
  "crowdsec",
  "polkit",
  "dbus",
  "systemd-logind",
  "systemd-udevd",
  "systemd-udevd-control",
  "systemd-udevd-kernel",
  "justfixit-helper",
  "justfixit-agent",
];

/// Normalize a systemd/launchd unit name by delegating to `justfixit_jfx::policy`.
pub fn normalize_systemd_unit_name(unit: &str) -> String {
  justfixit_jfx::policy::normalize_service_name(unit)
}

/// Returns `true` if `unit` matches any protected security/core service/unit
/// in `justfixit_jfx::policy` after normalization.
pub fn is_protected_systemd_unit(unit: &str) -> bool {
  justfixit_jfx::policy::is_critical_service(unit)
}

/// Returns `true` if `unit` is a forbidden systemd target/slice/shutdown unit or `debug-shell`.
pub fn is_forbidden_systemd_target(unit: &str) -> bool {
  justfixit_jfx::policy::is_forbidden_systemd_target(unit)
}

/// Returns `true` for mutating `systemctl` verbs that disrupt, stop, reload,
/// kill, mask, or disable a unit.
fn is_protected_denylisted_systemctl_verb(verb_lower: &str) -> bool {
  matches!(
    verb_lower,
    "stop"
      | "disable"
      | "mask"
      | "kill"
      | "restart"
      | "reload"
      | "try-restart"
      | "reload-or-restart"
  )
}

/// Validate a `systemctl` `(verb, unit)` pair against the canonical
/// policy denylist and an optional per-manifest unit allowlist.
pub fn validate_systemctl_unit_policy(
  verb: &str,
  unit: &str,
  allowed_manifest_units: Option<&[&str]>,
) -> Result<(), String> {
  if !is_safe_unit_identifier(unit) {
    return Err(format!("unsafe systemd unit identifier '{unit}'"));
  }
  let verb_lower = verb.trim().to_ascii_lowercase();
  let is_any_mutating = is_protected_denylisted_systemctl_verb(&verb_lower)
    || matches!(verb_lower.as_str(), "start" | "enable" | "reset-failed");
  if is_any_mutating && is_forbidden_systemd_target(unit) {
    return Err(format!(
      "systemctl '{verb_lower}' on forbidden systemd target/unit '{unit}' is forbidden"
    ));
  }
  if is_protected_denylisted_systemctl_verb(&verb_lower) && is_protected_systemd_unit(unit) {
    return Err(format!(
      "systemctl '{verb_lower}' on protected security/core unit '{unit}' is forbidden"
    ));
  }
  let is_any_mutating = is_protected_denylisted_systemctl_verb(&verb_lower)
    || matches!(verb_lower.as_str(), "start" | "enable" | "reset-failed");
  if is_any_mutating && let Some(allowlist) = allowed_manifest_units {
    let target = normalize_systemd_unit_name(unit);
    let permitted = allowlist
      .iter()
      .any(|entry| normalize_systemd_unit_name(entry) == target);
    if !permitted {
      return Err(format!(
        "systemctl '{verb_lower}' target unit '{unit}' is not in the manifest allowlist"
      ));
    }
  }
  Ok(())
}

/// Validate a `system_profiler` `SP*DataType` report name.
fn is_sp_data_type(arg: &str) -> bool {
  arg
    .strip_prefix("SP")
    .and_then(|s| s.strip_suffix("DataType"))
    .is_some_and(|mid| {
      (1..=48).contains(&mid.len()) && mid.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Explicit allowlist of non-sensitive macOS UI accessibility/animation preference
/// `(domain, key)` pairs permitted for `defaults`.
///
/// Restricting `defaults` to this exact 4-key allowlist prevents arbitrary plist
/// reads (e.g., credential/security domains) or LaunchAgent plist writes.
pub(crate) fn is_allowed_macos_ui_defaults_pair(domain: &str, key: &str) -> bool {
  matches!(
    (domain, key),
    (
      "com.apple.universalaccess",
      "reduceTransparency" | "reduceMotion"
    ) | ("NSGlobalDomain", "NSAutomaticWindowAnimationsEnabled")
      | ("com.apple.dock", "expose-animation-duration")
  )
}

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

  // Apple's Application Firewall CLI lives outside `/bin`..`/usr/sbin`; permit
  // ONLY this exact canonical binary path on macOS (never opening `/usr/libexec/...`).
  #[cfg(target_os = "macos")]
  if lower == "/usr/libexec/applicationfirewall/socketfilterfw" {
    return true;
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
/// - The argument itself (with optional surrounding whitespace/quotes stripped)
/// - The right-hand side of `key=value` / `--flag=value` attachments
/// - Windows `/` and `-`/`--` colon-delimited switch values (`/Flag:Path`,
///   `-LogPath:C:\Windows\...`, `--Source:Path`, and multi-colon DISM values
///   such as `/Source:wim:C:\Boot:1`)
/// - Single and bundled short flags with attached paths (`-f/etc/shadow`,
///   `-Ff/etc/shadow`, `-rf/boot`, `-if~/.ssh/id_rsa`, `-fC:\Windows\...`)
pub fn extract_arg_path_candidates(arg: &str) -> Vec<&str> {
  let trimmed = arg.trim().trim_matches(|c| c == '\'' || c == '"').trim();
  let mut out = Vec::with_capacity(4);
  if !trimmed.is_empty() {
    out.push(trimmed);
  }
  if let Some((_, rhs)) = trimmed.split_once('=') {
    let rhs = rhs.trim().trim_matches(|c| c == '\'' || c == '"').trim();
    if !rhs.is_empty() && !out.contains(&rhs) {
      out.push(rhs);
    }
  }
  // Extract embedded paths from colon-delimited switches (`/Flag:Path`,
  // `-Flag:Path`, `--Flag:Path`) including multi-colon DISM syntax such as
  // `/Source:wim:C:\Boot:1` or `-Source:esd:C:\Windows\install.esd:1`.
  if trimmed.starts_with('/') || trimmed.starts_with('-') {
    for (colon_idx, _) in trimmed.match_indices(':') {
      let rhs = trimmed[colon_idx + 1..]
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .trim();
      if !rhs.is_empty() && !out.contains(&rhs) {
        out.push(rhs);
      }
      // Peel optional trailing numeric image index (`:<digits>`) from DISM
      // source specs like `C:\Boot:1` so the underlying path is checked cleanly.
      if let Some((before_idx, idx_part)) = rhs.rsplit_once(':')
        && !idx_part.is_empty()
        && idx_part.bytes().all(|b| b.is_ascii_digit())
      {
        let cleaned = before_idx.trim().trim_matches(|c| c == '\'' || c == '"');
        if !cleaned.is_empty() && !out.contains(&cleaned) {
          out.push(cleaned);
        }
      }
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
      let first_lower = first.to_ascii_lowercase();
      if !matches!(
        first_lower.as_str(),
        "list" | "info" | "verifyvolume" | "repairvolume" | "verifydisk" | "repairdisk"
      ) {
        return Some(format!(
          "diskutil subcommand '{}' is not on the safe allowlist",
          first
        ));
      }
      // Pin trailing args: `list` accepts 0 args or 1 filter/target; every
      // other subcommand requires exactly 1 vetted volume/disk target.
      let ok_trailing = if first_lower == "list" {
        args.len() == 1
          || (args.len() == 2
            && (matches!(
              args[1].to_ascii_lowercase().as_str(),
              "internal" | "external" | "physical" | "virtual"
            ) || is_allowed_diskutil_target(args[1])))
      } else {
        args.len() == 2 && is_allowed_diskutil_target(args[1])
      };
      if !ok_trailing {
        return Some(format!(
          "diskutil arguments '{}' are not on the safe allowlist",
          args.join(" ")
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
    "tmutil" => {
      let Some(first) = args.first() else {
        return Some("tmutil requires an explicit safe subcommand".to_string());
      };
      let first_lower = first.to_lowercase();
      if !matches!(
        first_lower.as_str(),
        "listlocalsnapshots" | "status" | "localsnapshot" | "stopbackup" | "startbackup"
      ) {
        return Some(format!(
          "tmutil subcommand '{}' is not on the safe allowlist",
          first
        ));
      }
    }
    "mdutil" => {
      if args.is_empty() {
        return Some("mdutil requires an explicit safe flag (-s, -E, -i on|off)".to_string());
      }
      let mut idx = 0;
      let mut has_flag = false;
      while idx < args.len() {
        let arg = args[idx];
        let lower = arg.to_ascii_lowercase();
        if lower == "-i" {
          let next = args.get(idx + 1).map(|s| s.to_ascii_lowercase());
          if !matches!(next.as_deref(), Some("on" | "off")) {
            return Some("mdutil -i requires an explicit 'on' or 'off' value".to_string());
          }
          has_flag = true;
          idx += 2;
          continue;
        }
        if lower.starts_with('-') {
          if !matches!(lower.as_str(), "-s" | "-e" | "-a") {
            return Some(format!(
              "mdutil flag '{}' is not on the safe allowlist",
              arg
            ));
          }
          has_flag = true;
        } else if !is_allowed_diskutil_target(arg) {
          return Some(format!(
            "mdutil volume target '{}' is not on the safe allowlist",
            arg
          ));
        }
        idx += 1;
      }
      if !has_flag {
        return Some("mdutil requires an explicit safe flag (-s, -E, -i on|off)".to_string());
      }
    }
    "chkdsk" => {
      let is_drive =
        |d: &str| d.len() == 2 && d.as_bytes()[0].is_ascii_alphabetic() && d.as_bytes()[1] == b':';
      for arg in args {
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with('/') || lower.starts_with('-') {
          if !matches!(
            lower.as_str(),
            "/f" | "/r" | "/x" | "/scan" | "/spotfix" | "/v" | "/i" | "/c" | "/b" | "/perf"
          ) {
            return Some(format!(
              "chkdsk flag '{}' is not on the safe allowlist",
              arg
            ));
          }
        } else if !is_drive(&lower) {
          return Some(format!(
            "chkdsk operand '{}' must be a Windows drive letter (e.g. C:)",
            arg
          ));
        }
      }
    }
    "chkntfs" => {
      let is_drive =
        |d: &str| d.len() == 2 && d.as_bytes()[0].is_ascii_alphabetic() && d.as_bytes()[1] == b':';
      for arg in args {
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with('/') || lower.starts_with('-') {
          if !matches!(lower.as_str(), "/x" | "/d" | "/c" | "/t")
            && !lower
              .strip_prefix("/t:")
              .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
          {
            return Some(format!(
              "chkntfs flag '{}' is not on the safe allowlist",
              arg
            ));
          }
        } else if !is_drive(&lower) {
          return Some(format!(
            "chkntfs operand '{}' must be a Windows drive letter (e.g. C:)",
            arg
          ));
        }
      }
    }
    "mpcmdrun" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = matches!(
        refs.as_slice(),
        ["-restoredefaults" | "-signatureupdate"] | ["-scan", "-scantype", "1" | "2"]
      );
      if !allowed {
        return Some(format!(
          "MpCmdRun.exe arguments '{}' are not on the Defender repair allowlist",
          args.join(" ")
        ));
      }
    }
    "officeclicktorun" => {
      if args.is_empty() {
        return Some(
          "OfficeClickToRun.exe requires explicit repair arguments (scenario=Repair)".to_string(),
        );
      }
      let mut has_repair_scenario = false;
      let mut seen_keys = std::collections::HashSet::new();
      for arg in args {
        let Some((raw_key, raw_val)) = arg.split_once('=') else {
          return Some(format!(
            "OfficeClickToRun.exe argument '{arg}' must be a key=value pair"
          ));
        };
        let key = raw_key.to_ascii_lowercase();
        let val = raw_val.to_ascii_lowercase();
        if !seen_keys.insert(key.clone()) {
          return Some(format!(
            "OfficeClickToRun.exe duplicate argument key '{raw_key}'"
          ));
        }
        match key.as_str() {
          "scenario" => {
            if val != "repair" {
              return Some(format!(
                "OfficeClickToRun.exe scenario '{raw_val}' is forbidden (only Repair is allowed)"
              ));
            }
            has_repair_scenario = true;
          }
          "platform" => {
            if !matches!(val.as_str(), "x64" | "x86") {
              return Some(format!(
                "OfficeClickToRun.exe platform '{raw_val}' is not allowed (expected x64 or x86)"
              ));
            }
          }
          "culture" => {
            let valid_culture = val.len() <= 12
              && !val.is_empty()
              && val.split('-').enumerate().all(|(idx, seg)| {
                idx < 3
                  && (2..=4).contains(&seg.len())
                  && seg.bytes().all(|b| b.is_ascii_alphabetic())
              });
            if !valid_culture {
              return Some(format!(
                "OfficeClickToRun.exe culture '{raw_val}' is not a valid locale tag"
              ));
            }
          }
          "forceappshutdown" | "displaylevel" => {
            if !matches!(val.as_str(), "true" | "false") {
              return Some(format!(
                "OfficeClickToRun.exe boolean flag '{arg}' must be True or False"
              ));
            }
          }
          "repairtype" => {
            if !matches!(val.as_str(), "quickrepair" | "fullrepair") {
              return Some(format!(
                "OfficeClickToRun.exe repairtype '{raw_val}' is not allowed"
              ));
            }
          }
          _ => {
            return Some(format!(
              "OfficeClickToRun.exe parameter '{raw_key}' is not on the repair allowlist"
            ));
          }
        }
      }
      if !has_repair_scenario {
        return Some("OfficeClickToRun.exe must specify scenario=Repair".to_string());
      }
    }
    "winget" => {
      let Some(first) = args.first() else {
        return Some("winget requires an explicit safe subcommand".to_string());
      };
      let first_lower = first.to_lowercase();
      if !matches!(
        first_lower.as_str(),
        "install" | "uninstall" | "upgrade" | "repair" | "list" | "show"
      ) {
        return Some(format!(
          "winget subcommand '{}' is not on the safe allowlist",
          first
        ));
      }
      // Require exact ID matching and official `winget` source pinning on
      // install/upgrade/repair so malware-registered custom sources or substring
      // matches cannot hijack package resolution.
      let mut has_exact = false;
      let mut source_count = 0usize;
      let mut has_pinned_winget_source = false;
      let mut idx = 1;
      while idx < args.len() {
        let arg = args[idx];
        let lower = arg.to_lowercase();
        if lower == "-m"
          || lower.starts_with("-m=")
          || lower == "--manifest"
          || lower.starts_with("--manifest=")
          || (lower.starts_with("-m") && lower.len() > 2 && !lower.starts_with("--"))
        {
          return Some(format!("winget local manifest flag '{}' is forbidden", arg));
        }
        if arg == "-e" || lower == "--exact" {
          has_exact = true;
          idx += 1;
          continue;
        }
        if lower == "-s" || lower == "--source" {
          source_count += 1;
          let Some(src) = args.get(idx + 1) else {
            return Some(format!(
              "winget flag '{}' requires 'winget' as its value",
              arg
            ));
          };
          if !src.eq_ignore_ascii_case("winget") {
            return Some(format!(
              "winget source '{}' is forbidden (only '--source winget' is allowed)",
              src
            ));
          }
          has_pinned_winget_source = true;
          idx += 2;
          continue;
        }
        if let Some(src) = lower
          .strip_prefix("--source=")
          .or_else(|| lower.strip_prefix("-s="))
        {
          source_count += 1;
          if src != "winget" {
            return Some(format!(
              "winget source '{}' is forbidden (only '--source winget' is allowed)",
              arg
            ));
          }
          has_pinned_winget_source = true;
          idx += 1;
          continue;
        }
        if lower.starts_with("-s") && lower.len() > 2 && !lower.starts_with("--") {
          return Some(format!(
            "winget source flag '{}' is forbidden (use '--source winget')",
            arg
          ));
        }
        idx += 1;
      }
      if source_count > 1 {
        return Some("winget must not specify multiple --source flags".to_string());
      }
      if matches!(first_lower.as_str(), "install" | "upgrade" | "repair") {
        if !has_exact {
          return Some(format!(
            "winget {} requires '--exact' (or '-e') to prevent substring package hijacking",
            first
          ));
        }
        if !has_pinned_winget_source {
          return Some(format!(
            "winget {} requires '--source winget' to prevent custom-source package hijacking",
            first
          ));
        }
      }
    }
    "journalctl" => {
      if args.is_empty() {
        return Some("journalctl requires explicit safe inspection or vacuum flags".to_string());
      }
      let mut idx = 0;
      while idx < args.len() {
        let arg = args[idx];
        let lower = arg.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("--vacuum-time=") {
          let valid = !val.is_empty()
            && val.len() <= 16
            && val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.');
          if !valid {
            return Some(format!("journalctl --vacuum-time value '{arg}' is invalid"));
          }
          idx += 1;
          continue;
        }
        if let Some(val) = lower.strip_prefix("--vacuum-size=") {
          let valid =
            !val.is_empty() && val.len() <= 16 && val.bytes().all(|b| b.is_ascii_alphanumeric());
          if !valid {
            return Some(format!("journalctl --vacuum-size value '{arg}' is invalid"));
          }
          idx += 1;
          continue;
        }
        if matches!(
          lower.as_str(),
          "--no-pager"
            | "--disk-usage"
            | "-b"
            | "--boot"
            | "-e"
            | "-r"
            | "--reverse"
            | "-q"
            | "--quiet"
            | "--utc"
        ) {
          idx += 1;
          continue;
        }
        if matches!(
          lower.as_str(),
          "-u"
            | "--unit"
            | "-n"
            | "--lines"
            | "-p"
            | "--priority"
            | "--since"
            | "--until"
            | "-o"
            | "--output"
        ) {
          let Some(val) = args.get(idx + 1) else {
            return Some(format!("journalctl flag '{arg}' requires a value"));
          };
          if val.is_empty() || val.starts_with('-') {
            return Some(format!(
              "journalctl flag '{arg}' received invalid value '{val}'"
            ));
          }
          idx += 2;
          continue;
        }
        if lower.starts_with("--unit=")
          || lower.starts_with("--lines=")
          || lower.starts_with("--priority=")
          || lower.starts_with("--since=")
          || lower.starts_with("--until=")
          || lower.starts_with("--output=")
        {
          if arg.split_once('=').is_none_or(|(_, v)| v.is_empty()) {
            return Some(format!(
              "journalctl flag '{arg}' requires a non-empty value"
            ));
          }
          idx += 1;
          continue;
        }
        return Some(format!(
          "journalctl argument '{arg}' is not on the safe allowlist"
        ));
      }
    }
    "socketfilterfw" => {
      if let Err(err) = justfixit_jfx::policy::validate_socketfilterfw_args(args) {
        return Some(err);
      }
    }
    "systemsetup" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = match refs.as_slice() {
        ["-getusingnetworktime" | "-getnetworktimeserver" | "-gettimezone"] => true,
        ["-setusingnetworktime", "on" | "off"] => true,
        ["-setnetworktimeserver", server] => ALLOWED_NTP_SERVERS.contains(server),
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "systemsetup arguments '{}' are not on the network-time allowlist",
          args.join(" ")
        ));
      }
    }
    "sntp" => {
      // Match exact macOS `sntp(1)` sync flags (`-s`, `-S`, `-sS`, `-Ss`) and
      // lowercase only the NTP hostname so malformed `-ss`/`-SS` forms fail closed.
      let allowed = match args {
        [server] => ALLOWED_NTP_SERVERS.contains(&server.to_ascii_lowercase().as_str()),
        ["-s" | "-S" | "-sS" | "-Ss", server] => {
          ALLOWED_NTP_SERVERS.contains(&server.to_ascii_lowercase().as_str())
        }
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "sntp arguments '{}' are not on the NTP sync allowlist",
          args.join(" ")
        ));
      }
    }
    "fdesetup" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      if !matches!(refs.as_slice(), ["status" | "isactive"]) {
        return Some(format!(
          "fdesetup is restricted to read-only status checks (status, isactive); rejected '{}'",
          args.join(" ")
        ));
      }
    }
    "defaults" => {
      let allowed = match args {
        // Preserve read-only Finder preference inspection required by
        // `scanner::jfx_scanner` diagnostic checks; writes/deletes remain
        // strictly limited to `is_allowed_macos_ui_defaults_pair`.
        ["read", "com.apple.finder"] => true,
        ["read" | "delete", domain, key] => is_allowed_macos_ui_defaults_pair(domain, key),
        [
          "write",
          "com.apple.universalaccess",
          "reduceTransparency" | "reduceMotion",
          "-bool",
          "true" | "false",
        ]
        | [
          "write",
          "NSGlobalDomain",
          "NSAutomaticWindowAnimationsEnabled",
          "-bool",
          "true" | "false",
        ] => true,
        [
          "write",
          "com.apple.dock",
          "expose-animation-duration",
          "-float",
          val,
        ] => {
          !val.is_empty()
            && val.len() <= 8
            && val.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && val
              .parse::<f64>()
              .is_ok_and(|n| n.is_finite() && (0.0..=2.0).contains(&n))
        }
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "defaults arguments '{}' are not on the macOS UI preference allowlist",
          args.join(" ")
        ));
      }
    }
    "dism" => {
      // Exact `/Online /Cleanup-Image <health action>` only (blocks `/Source`,
      // `/LogPath`, `/Disable-Feature`, `/Remove-Package`, `/Apply-Image`, etc.).
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = matches!(
        refs.as_slice(),
        [
          "/online",
          "/cleanup-image",
          "/restorehealth"
            | "/scanhealth"
            | "/checkhealth"
            | "/startcomponentcleanup"
            | "/analyzecomponentstore"
        ]
      );
      if !allowed {
        return Some(format!(
          "dism arguments '{}' are not on the Cleanup-Image allowlist",
          args.join(" ")
        ));
      }
    }
    "sfc" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      if !matches!(refs.as_slice(), ["/scannow" | "/verifyonly"]) {
        return Some(format!(
          "sfc arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "ipconfig" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      if !matches!(
        refs.as_slice(),
        ["/flushdns" | "/release" | "/renew" | "/registerdns" | "/all" | "/displaydns"]
      ) {
        return Some(format!(
          "ipconfig arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "netsh" => {
      // Exact allowlist matching TS `validateSystemToolArgs` + typed Windows
      // translator/runner shapes (`ResetNetworkAdapter`, `SetDnsServer`).
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = match refs.as_slice() {
        ["winsock", "reset"]
        | ["winsock", "show", "catalog"]
        | ["int" | "interface", "ip", "reset"]
        | [
          "int" | "interface",
          "ip",
          "show",
          "config" | "addresses" | "dnsservers" | "interfaces",
        ]
        | ["int" | "interface", "show", "interface"]
        | [
          "wlan",
          "show",
          "interfaces" | "profiles" | "networks" | "drivers",
        ]
        | ["wlan", "disconnect"]
        | [
          "advfirewall",
          "show",
          "allprofiles" | "currentprofile" | "domainprofile" | "privateprofile" | "publicprofile",
        ]
        | [
          "advfirewall",
          "set",
          "allprofiles" | "currentprofile" | "domainprofile" | "privateprofile" | "publicprofile",
          "state",
          "on",
        ] => true,
        [
          "int" | "interface",
          "set",
          "interface",
          _,
          "enable" | "disable",
        ] => is_safe_network_operand(args[3]),
        [
          "int" | "interface",
          "set",
          "interface",
          _,
          "admin=enable" | "admin=disable",
        ] => args[3]
          .split_once('=')
          .is_some_and(|(k, v)| k.eq_ignore_ascii_case("name") && is_safe_network_operand(v)),
        ["int" | "interface", "ip", "set", "dns", _, "dhcp"] => is_safe_network_operand(args[4]),
        ["int" | "interface", "ip", "set", "dns", _, "static", _] => {
          is_safe_network_operand(args[4]) && args[6].parse::<std::net::IpAddr>().is_ok()
        }
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "netsh arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "diskcleanup" | "cleanmgr" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let is_drive =
        |d: &str| d.len() == 2 && d.as_bytes()[0].is_ascii_alphabetic() && d.as_bytes()[1] == b':';
      let allowed = match refs.as_slice() {
        ["/d", drive] => is_drive(drive),
        ["/d", drive, mode] => is_drive(drive) && is_cleanmgr_mode_switch(mode),
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "{base} arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "wsreset" => {
      if !args.is_empty() {
        return Some(format!(
          "wsreset does not accept arguments: '{}'",
          args.join(" ")
        ));
      }
    }
    "networksetup" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = match refs.as_slice() {
        ["-listallnetworkservices" | "-listallhardwareports"] => true,
        [
          "-getdnsservers"
          | "-getinfo"
          | "-getnetworkserviceenabled"
          | "-getairportpower"
          | "-getairportnetwork"
          | "-getwebproxy"
          | "-getsecurewebproxy"
          | "-setdhcp"
          | "-setv6automatic",
          _,
        ] => is_safe_network_operand(args[1]),
        [
          "-setairportpower" | "-setnetworkserviceenabled",
          _,
          "on" | "off",
        ] => is_safe_network_operand(args[1]),
        ["-setwebproxystate" | "-setsecurewebproxystate", _, "off"] => {
          is_safe_network_operand(args[1])
        }
        ["-setdnsservers", _, rest @ ..]
          if !rest.is_empty() && rest.len() <= MAX_NETWORKSETUP_DNS_SERVERS =>
        {
          is_safe_network_operand(args[1])
            && (rest == ["empty"]
              || args[2..]
                .iter()
                .all(|srv| srv.parse::<std::net::IpAddr>().is_ok()))
        }
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "networksetup arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "dscacheutil" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      if !matches!(refs.as_slice(), ["-flushcache" | "-statistics"]) {
        return Some(format!(
          "dscacheutil arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "purge" => {
      if !args.is_empty() {
        return Some(format!(
          "purge does not accept arguments: '{}'",
          args.join(" ")
        ));
      }
    }
    "system_profiler" => {
      let mut idx = 0usize;
      let mut data_types = 0usize;
      while idx < args.len() {
        let arg = args[idx];
        let lower = arg.to_ascii_lowercase();
        if is_sp_data_type(arg) {
          data_types += 1;
          idx += 1;
          continue;
        }
        if lower == "-json" || lower == "-xml" {
          idx += 1;
          continue;
        }
        if lower == "-detaillevel"
          && args
            .get(idx + 1)
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "mini" | "basic" | "full"))
        {
          idx += 2;
          continue;
        }
        return Some(format!(
          "system_profiler argument '{arg}' is not on the safe allowlist"
        ));
      }
      if data_types == 0 && !args.is_empty() {
        return Some("system_profiler flags require at least one SP*DataType".to_string());
      }
    }
    "sw_vers" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = matches!(
        refs.as_slice(),
        [] | ["-productname" | "-productversion" | "-productversionextra" | "-buildversion"]
      );
      if !allowed {
        return Some(format!(
          "sw_vers arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "pmset" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = match refs.as_slice() {
        ["-g"] => true,
        ["-g", sub] => {
          !sub.is_empty() && sub.len() <= 24 && sub.bytes().all(|b| b.is_ascii_alphanumeric())
        }
        ["-a", "restoredefaults"] => true,
        ["-c" | "-b" | "-a", "lowpowermode", "0" | "1"] => true,
        _ => false,
      };
      if !allowed {
        return Some(format!(
          "pmset arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "softwareupdate" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = matches!(
        refs.as_slice(),
        ["-l" | "--list" | "--background-critical"]
          | ["--install-rosetta", "--agree-to-license"]
          | ["-i" | "--install", "-r" | "--recommended"]
      );
      if !allowed {
        return Some(format!(
          "softwareupdate arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "systemctl" => {
      // Pin zero-operand verbs (`--failed`, `daemon-reload`) to exact arity 1
      // so GNU getopt_long cannot smuggle another verb (`--failed poweroff`),
      // reject arbitrary trailing flags (`-H`/`--host=`, `-M`, `--root`,
      // `--now`) that can invoke SSH or alter systemd behavior, and strictly
      // reject mutating verbs against `PROTECTED_SYSTEMD_UNITS`.
      let Some(first) = args.first() else {
        return Some("systemctl requires an explicit safe subcommand".to_string());
      };
      let first_lower = first.to_ascii_lowercase();
      let mut protected_denial: Option<String> = None;
      let allowed = match first_lower.as_str() {
        "--failed" | "daemon-reload" => args.len() == 1,
        "list-units" | "list-unit-files" => {
          args.len() == 1 || (args.len() == 2 && args[1].eq_ignore_ascii_case("--no-pager"))
        }
        "reset-failed" => match &args[1..] {
          [] => true,
          [unit] => {
            if is_forbidden_systemd_target(unit) {
              protected_denial = Some(format!(
                "systemctl 'reset-failed' on forbidden systemd target/unit '{unit}' is forbidden"
              ));
              false
            } else {
              is_safe_unit_identifier(unit)
            }
          }
          ["--", unit] => {
            if is_forbidden_systemd_target(unit) {
              protected_denial = Some(format!(
                "systemctl 'reset-failed' on forbidden systemd target/unit '{unit}' is forbidden"
              ));
              false
            } else {
              is_safe_unit_identifier(unit)
            }
          }
          _ => false,
        },
        "mask" | "kill" => {
          // Always forbidden for ALL units; emit explicit protected-unit reason when targeted.
          for &arg in &args[1..] {
            if is_safe_unit_identifier(arg)
              && (is_protected_systemd_unit(arg) || is_forbidden_systemd_target(arg))
            {
              protected_denial = Some(format!(
                "systemctl '{first_lower}' on protected security/core unit '{arg}' is forbidden"
              ));
              break;
            }
          }
          false
        }
        "status" | "is-active" | "is-enabled" | "show" | "start" | "stop" | "restart"
        | "reload" | "try-restart" | "reload-or-restart" | "enable" | "disable" => {
          let is_readonly = matches!(
            first_lower.as_str(),
            "status" | "is-active" | "is-enabled" | "show"
          );
          let deny_protected = is_protected_denylisted_systemctl_verb(&first_lower);
          let mut seen_double_dash = false;
          let mut units = 0usize;
          let mut valid = true;
          for &arg in &args[1..] {
            if !seen_double_dash && arg == "--" {
              seen_double_dash = true;
              continue;
            }
            if !seen_double_dash && is_readonly && arg.eq_ignore_ascii_case("--no-pager") {
              continue;
            }
            if is_safe_unit_identifier(arg) {
              if !is_readonly && is_forbidden_systemd_target(arg) {
                protected_denial = Some(format!(
                  "systemctl '{first_lower}' on forbidden systemd target/unit '{arg}' is forbidden"
                ));
                valid = false;
                break;
              }
              if deny_protected && is_protected_systemd_unit(arg) {
                protected_denial = Some(format!(
                  "systemctl '{first_lower}' on protected security/core unit '{arg}' is forbidden"
                ));
                valid = false;
                break;
              }
              units += 1;
            } else {
              valid = false;
              break;
            }
          }
          valid && units > 0
        }
        _ => false,
      };
      if let Some(reason) = protected_denial {
        return Some(reason);
      }
      if !allowed {
        return Some(format!(
          "systemctl arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "uname" => {
      let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
      let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
      let allowed = matches!(
        refs.as_slice(),
        [] | ["-a" | "-s" | "-r" | "-v" | "-m" | "-n" | "-o" | "-p"]
      );
      if !allowed {
        return Some(format!(
          "uname arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    "lsblk" => {
      if !args.iter().all(|a| {
        matches!(
          a.to_ascii_lowercase().as_str(),
          "-f" | "-l" | "-a" | "-b" | "-d" | "-p" | "-j" | "--json"
        )
      }) {
        return Some(format!(
          "lsblk arguments '{}' are not on the safe allowlist",
          args.join(" ")
        ));
      }
    }
    _ if justfixit_jfx::operations::WHITELISTED_SYSTEM_TOOLS.contains(&base) => {
      // Fail closed: every whitelisted RUN_SYSTEM_TOOL must define an explicit
      // argv policy above rather than falling through unchecked.
      return Some(format!(
        "no argv policy defined for whitelisted system tool '{base}' (fail-closed)"
      ));
    }
    _ => {}
  }
  None
}

/// Allow bare volume mount roots (`/`, `C:`, `C:\`) ONLY for explicitly
/// safe maintenance/inspection disk tools and subcommands (`mdutil`, `chkdsk`,
/// `chkntfs`, `df`, `diskutil verifyVolume|repairVolume|info`, `tmutil
/// listlocalsnapshots|status`). Never allows roots for destructive
/// file/ACL utilities (`rm`, `del`, `chmod`, `icacls`, `cp`, `mv`, `cat`).
pub(crate) fn is_allowed_volume_root_arg(base: &str, args: &[&str], candidate: &str) -> bool {
  let trimmed = candidate.trim();
  let is_bare_root = trimmed == "/"
    || (trimmed.len() == 2
      && trimmed.as_bytes()[0].is_ascii_alphabetic()
      && trimmed.as_bytes()[1] == b':')
    || (trimmed.len() == 3
      && trimmed.as_bytes()[0].is_ascii_alphabetic()
      && trimmed.as_bytes()[1] == b':'
      && matches!(trimmed.as_bytes()[2], b'\\' | b'/'));
  if !is_bare_root {
    return false;
  }

  match base {
    "mdutil" | "chkdsk" | "chkntfs" | "df" => true,
    "cleanmgr" | "diskcleanup" => {
      trimmed.len() == 2 && args.first().is_some_and(|a| a.eq_ignore_ascii_case("/d"))
    }
    "diskutil" => args.first().is_some_and(|sub| {
      matches!(
        sub.to_ascii_lowercase().as_str(),
        "verifyvolume" | "repairvolume" | "info" | "list"
      )
    }),
    "tmutil" => args.first().is_some_and(|sub| {
      matches!(
        sub.to_ascii_lowercase().as_str(),
        "listlocalsnapshots" | "status"
      )
    }),
    _ => false,
  }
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
  // (except explicitly tool+subcommand-scoped bare volume roots like `mdutil -E /`,
  // `chkdsk C:`, `diskutil verifyVolume /`, `tmutil listlocalsnapshots /`).
  for arg in args {
    for candidate in extract_arg_path_candidates(arg) {
      if is_allowed_volume_root_arg(base, &arg_refs, candidate) {
        continue;
      }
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
      Some(parent)
        if !parent.as_os_str().is_empty()
          && parent != Path::new("/")
          && parent != Path::new("\\") =>
      {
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

  // On Windows only, do NOT canonicalize bare 2-char drive specifiers (`C:`)
  // against process CWD (Windows SCM services run with `CWD = C:\Windows\System32`).
  // Bare drive roots (`[a-z]:`) are denied explicitly in `is_denied_path` (and
  // permitted only for allowlisted disk tools via `is_allowed_volume_root_arg`),
  // while POSIX keeps full symlink resolution for filenames like `./a:` and
  // Windows drive-relative paths (`C:config\SAM`, `len > 2`) still canonicalize.
  let is_bare_windows_drive = cfg!(windows)
    && expanded.len() == 2
    && expanded.as_bytes()[0].is_ascii_alphabetic()
    && expanded.as_bytes()[1] == b':';

  let exp_path = Path::new(&expanded);
  let should_resolve = !is_bare_windows_drive
    && (expanded.contains('/') || expanded.contains('\\') || exp_path.symlink_metadata().is_ok());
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

  let mut shell_interpreters = HashSet::new();
  for cmd in raw.denied.shell_interpreters {
    insert_normalized_denied_command(&mut shell_interpreters, &cmd);
  }
  let mut blocked_commands = HashSet::new();
  for cmd in raw.denied.blocked_commands {
    insert_normalized_denied_command(&mut blocked_commands, &cmd);
  }

  Ok(SecurityPolicy {
    allowed_commands: platform_allowed
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
    shell_interpreters,
    blocked_commands,
    denied_paths: raw.denied_paths.paths,
    denied_read_paths: raw.denied_read_paths.paths,
    denied_read_extensions: raw
      .denied_read_patterns
      .extensions
      .into_iter()
      .map(|s| s.to_lowercase())
      .collect(),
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
    assert!(!p.is_sensitive_stat_path("C:\\Windows\\System32\\drivers\\etc\\hosts"));
    assert!(p.is_denied_path("C:\\Windows\\System32\\drivers\\etc\\hosts"));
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

  #[test]
  fn mpcmdrun_strict_allowlist_permits_repair_and_blocks_evasion() {
    for ok in [
      &["-RestoreDefaults"][..],
      &["-SignatureUpdate"][..],
      &["-Scan", "-ScanType", "1"][..],
      &["-scan", "-scantype", "2"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("mpcmdrun.exe", ok).is_none(),
        "expected allowed MpCmdRun args: {ok:?}"
      );
    }

    for bad in [
      &[][..],
      &["-RemoveDefinitions", "-All"][..],
      &["-AddExclusion", "C:\\evil"][..],
      &["-Scan", "-ScanType", "3", "-File", "C:\\tmp"][..],
      &["-Scan", "-ScanType", "1", "-DisableRemediation"][..],
      &["-SignatureUpdate", "-UNC", "\\\\evil\\share"][..],
      &["-RestoreDefaults", "-Extra"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("mpcmdrun.exe", bad).is_some(),
        "expected blocked MpCmdRun args: {bad:?}"
      );
    }
  }

  #[test]
  fn officeclicktorun_strict_allowlist_permits_repair_and_blocks_hijack() {
    for ok in [
      &[
        "scenario=Repair",
        "platform=x64",
        "culture=en-us",
        "forceappshutdown=True",
      ][..],
      &[
        "scenario=Repair",
        "platform=x86",
        "culture=de-de",
        "DisplayLevel=False",
        "RepairType=QuickRepair",
      ][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("officeclicktorun.exe", ok).is_none(),
        "expected allowed OfficeClickToRun args: {ok:?}"
      );
    }

    for bad in [
      &[][..],
      &["platform=x64"][..],
      &["scenario=Install", "platform=x64"][..],
      &["scenario=Repair", "updatepath=https://evil.example/c2r"][..],
      &["scenario=Repair", "cdnbaseurl=\\\\evil\\share"][..],
      &["scenario=Repair", "configure=C:\\Temp\\evil.xml"][..],
      &["scenario=Repair", "culture=en-us;evil"][..],
      &["scenario=Repair", "platform=arm64"][..],
      &["scenario=Repair", "scenario=Repair"][..],
      &["scenario=Repair", "bareflag"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("officeclicktorun.exe", bad).is_some(),
        "expected blocked OfficeClickToRun args: {bad:?}"
      );
    }
  }

  #[test]
  fn journalctl_strict_allowlist_permits_vacuum_and_read_only_blocks_dangerous() {
    for ok in [
      &["--vacuum-time=7d"][..],
      &["--vacuum-size=500M"][..],
      &["--disk-usage"][..],
      &["-u", "systemd-resolved", "-n", "50", "--no-pager"][..],
      &["--unit=NetworkManager", "-p", "err", "--since=1 hour ago"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("journalctl", ok).is_none(),
        "expected allowed journalctl args: {ok:?}"
      );
    }

    for bad in [
      &[][..],
      &["--file", "/etc/shadow"][..],
      &["--root", "/"][..],
      &["-D", "/var/log/journal"][..],
      &["--rotate"][..],
      &["--flush"][..],
      &["--vacuum-time="][..],
      &["--vacuum-size=500M;id"][..],
      &["-u"][..],
      &["--bogus"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("journalctl", bad).is_some(),
        "expected blocked journalctl args: {bad:?}"
      );
    }
  }

  #[test]
  fn feat003_macos_tools_strict_allowlists_permit_safe_and_block_dangerous() {
    // socketfilterfw (on-only for setters)
    for ok in [
      &["--getglobalstate"][..],
      &["--getstealthmode"][..],
      &["--getallowsigned"][..],
      &["--listapps"][..],
      &["--setglobalstate", "on"][..],
      &["--setallowsigned", "on"][..],
      &["--setallowsignedapp", "on"][..],
      &["--setstealthmode", "on"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("socketfilterfw", ok).is_none(),
        "expected allowed socketfilterfw args: {ok:?}"
      );
    }
    for bad in [
      &[][..],
      &["--setglobalstate", "off"][..],
      &["--setstealthmode", "off"][..],
      &["--setallowsigned", "off"][..],
      &["--setallowsignedapp", "off"][..],
      &["--add", "/tmp/evil"][..],
      &["--unblockapp", "/tmp/evil"][..],
      &["--setblockall", "on"][..],
      &["--setglobalstate", "maybe"][..],
      &["--getglobalstate", "--setglobalstate", "off"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("socketfilterfw", bad).is_some(),
        "expected blocked socketfilterfw args: {bad:?}"
      );
    }

    // systemsetup
    for ok in [
      &["-getusingnetworktime"][..],
      &["-getnetworktimeserver"][..],
      &["-gettimezone"][..],
      &["-setusingnetworktime", "on"][..],
      &["-setusingnetworktime", "off"][..],
      &["-setnetworktimeserver", "time.apple.com"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("systemsetup", ok).is_none(),
        "expected allowed systemsetup args: {ok:?}"
      );
    }
    for bad in [
      &[][..],
      &["-setremotelogin", "on"][..],
      &["-setremoteappleevents", "on"][..],
      &["-setnetworktimeserver", "evil.attacker.invalid"][..],
      &["-setusingnetworktime", "on", "-setremotelogin", "on"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("systemsetup", bad).is_some(),
        "expected blocked systemsetup args: {bad:?}"
      );
    }

    // sntp
    for ok in [
      &["time.apple.com"][..],
      &["-sS", "time.apple.com"][..],
      &["-s", "time.google.com"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("sntp", ok).is_none(),
        "expected allowed sntp args: {ok:?}"
      );
    }
    for bad in [
      &[][..],
      &["-sS", "evil.attacker.invalid"][..],
      &["-ss", "time.apple.com"][..],
      &["-SS", "time.apple.com"][..],
      &["-K", "/etc/shadow", "time.apple.com"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("sntp", bad).is_some(),
        "expected blocked sntp args: {bad:?}"
      );
    }

    // fdesetup (strictly read-only)
    for ok in [&["status"][..], &["isactive"][..]] {
      assert!(
        check_dangerous_subcommand_flags("fdesetup", ok).is_none(),
        "expected allowed fdesetup args: {ok:?}"
      );
    }
    for bad in [
      &[][..],
      &["enable"][..],
      &["disable"][..],
      &["changerecovery", "-personal"][..],
      &["status", "-verbose"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("fdesetup", bad).is_some(),
        "expected blocked fdesetup args: {bad:?}"
      );
    }

    // defaults (strict 4-key UI preference allowlist)
    for ok in [
      &["read", "com.apple.universalaccess", "reduceTransparency"][..],
      &["read", "com.apple.universalaccess", "reduceMotion"][..],
      &[
        "write",
        "com.apple.universalaccess",
        "reduceTransparency",
        "-bool",
        "true",
      ][..],
      &[
        "write",
        "com.apple.universalaccess",
        "reduceMotion",
        "-bool",
        "false",
      ][..],
      &[
        "write",
        "NSGlobalDomain",
        "NSAutomaticWindowAnimationsEnabled",
        "-bool",
        "false",
      ][..],
      &[
        "delete",
        "NSGlobalDomain",
        "NSAutomaticWindowAnimationsEnabled",
      ][..],
      &[
        "write",
        "com.apple.dock",
        "expose-animation-duration",
        "-float",
        "0.1",
      ][..],
      &["delete", "com.apple.dock", "expose-animation-duration"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("defaults", ok).is_none(),
        "expected allowed defaults args: {ok:?}"
      );
    }
    for bad in [
      &[][..],
      &["read", "com.apple.security"][..],
      &["read", "com.apple.universalaccess"][..],
      &[
        "write",
        "~/Library/LaunchAgents/com.evil.plist",
        "Program",
        "-string",
        "/bin/sh",
      ][..],
      &[
        "write",
        "com.apple.Safari",
        "HomePage",
        "-string",
        "https://evil.example",
      ][..],
      &[
        "write",
        "com.apple.dock",
        "expose-animation-duration",
        "-float",
        "-1",
      ][..],
      &[
        "write",
        "com.apple.dock",
        "expose-animation-duration",
        "-float",
        "99",
      ][..],
      &[
        "write",
        "com.apple.dock",
        "expose-animation-duration",
        "-float",
        "NaN",
      ][..],
      &[
        "write",
        "com.apple.universalaccess",
        "reduceTransparency",
        "-string",
        "1",
      ][..],
      &["delete", "com.apple.universalaccess"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("defaults", bad).is_some(),
        "expected blocked defaults args: {bad:?}"
      );
    }
  }

  #[cfg(target_os = "macos")]
  #[test]
  fn trusted_command_path_allows_only_canonical_socketfilterfw_not_siblings() {
    assert!(is_trusted_command_path(
      "/usr/libexec/ApplicationFirewall/socketfilterfw"
    ));
    assert!(!is_trusted_command_path(
      "/usr/libexec/ApplicationFirewall/evil"
    ));
    assert!(!is_trusted_command_path(
      "/usr/libexec/other/socketfilterfw"
    ));
  }

  /// Regression test for every tool in `WHITELISTED_SYSTEM_TOOLS`
  /// must have an explicit argv policy arm (never hitting the fail-closed
  /// missing-policy fallback) and enforce strict allowed vs. blocked shapes.
  #[test]
  fn bug006_every_whitelisted_system_tool_has_explicit_argv_policy() {
    for &tool in justfixit_jfx::operations::WHITELISTED_SYSTEM_TOOLS {
      let reason = check_dangerous_subcommand_flags(tool, &["__nonexistent_probe__"]);
      assert!(
        reason.is_some(),
        "whitelisted system tool '{tool}' accepted bogus probe arg"
      );
      assert!(
        !reason
          .as_deref()
          .unwrap_or("")
          .contains("no argv policy defined"),
        "whitelisted system tool '{tool}' is missing an explicit argv policy arm"
      );
    }

    // dism
    for ok in [
      &["/Online", "/Cleanup-Image", "/RestoreHealth"][..],
      &["/online", "/cleanup-image", "/scanhealth"][..],
      &["/Online", "/Cleanup-Image", "/StartComponentCleanup"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("dism", ok).is_none(),
        "{ok:?}"
      );
    }
    for bad in [
      &[][..],
      &[
        "/Online",
        "/Disable-Feature",
        "/FeatureName:Windows-Defender",
      ][..],
      &[
        "/Online",
        "/Cleanup-Image",
        "/RestoreHealth",
        "/Source:C:\\evil",
      ][..],
      &["/Apply-Image", "/ImageFile:x.wim"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("dism", bad).is_some(),
        "{bad:?}"
      );
    }

    // sfc & ipconfig & cleanmgr / diskcleanup & wsreset
    assert!(check_dangerous_subcommand_flags("sfc", &["/scannow"]).is_none());
    assert!(check_dangerous_subcommand_flags("sfc", &["/verifyonly"]).is_none());
    assert!(check_dangerous_subcommand_flags("sfc", &["/scanfile=C:\\x"]).is_some());
    assert!(check_dangerous_subcommand_flags("ipconfig", &["/flushdns"]).is_none());
    assert!(check_dangerous_subcommand_flags("ipconfig", &["/release"]).is_none());
    assert!(check_dangerous_subcommand_flags("ipconfig", &["/setclassid", "Wi-Fi", "x"]).is_some());
    assert!(check_dangerous_subcommand_flags("cleanmgr", &["/d", "C:"]).is_none());
    assert!(check_dangerous_subcommand_flags("cleanmgr", &["/d", "C:", "/verylowdisk"]).is_none());
    assert!(check_dangerous_subcommand_flags("diskcleanup", &["/d", "C:", "/sagerun:1"]).is_none());
    assert!(check_dangerous_subcommand_flags("cleanmgr", &["/sageset:1"]).is_some());
    assert!(check_dangerous_subcommand_flags("wsreset", &[]).is_none());
    assert!(check_dangerous_subcommand_flags("wsreset", &["/x"]).is_some());

    // netsh
    for ok in [
      &["winsock", "reset"][..],
      &["int", "ip", "reset"][..],
      &["interface", "ip", "show", "dnsservers"][..],
      &["interface", "set", "interface", "Wi-Fi", "disable"][..],
      &[
        "interface",
        "set",
        "interface",
        "name=Wi-Fi",
        "admin=enable",
      ][..],
      &["interface", "ip", "set", "dns", "Wi-Fi", "dhcp"][..],
      &[
        "interface",
        "ip",
        "set",
        "dns",
        "Wi-Fi",
        "static",
        "1.1.1.1",
      ][..],
      &["advfirewall", "set", "allprofiles", "state", "on"][..],
      &["wlan", "show", "interfaces"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("netsh", ok).is_none(),
        "{ok:?}"
      );
    }
    for bad in [
      &["advfirewall", "set", "allprofiles", "state", "off"][..],
      &["advfirewall", "reset"][..],
      &["firewall", "set", "opmode", "disable"][..],
      &["int", "ip", "set", "address", "Wi-Fi", "static", "1.2.3.4"][..],
      &["int", "ip", "reset", "C:\\reset.log"][..],
      &[
        "interface",
        "ip",
        "set",
        "dns",
        "Wi-Fi",
        "static",
        "evil.example",
      ][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("netsh", bad).is_some(),
        "{bad:?}"
      );
    }

    // networksetup
    for ok in [
      &["-listallnetworkservices"][..],
      &["-getwebproxy", "Wi-Fi"][..],
      &["-setwebproxystate", "Wi-Fi", "off"][..],
      &["-setsecurewebproxystate", "Wi-Fi", "off"][..],
      &["-setairportpower", "en0", "off"][..],
      &["-setnetworkserviceenabled", "Wi-Fi", "off"][..],
      &["-setdnsservers", "Wi-Fi", "Empty"][..],
      &["-setdnsservers", "Wi-Fi", "1.1.1.1", "8.8.8.8"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("networksetup", ok).is_none(),
        "{ok:?}"
      );
    }
    for bad in [
      &["-setwebproxy", "Wi-Fi", "evil.example", "8080"][..],
      &["-setwebproxystate", "Wi-Fi", "on"][..],
      &["-setdnsservers", "Wi-Fi", "evil.example"][..],
      &[
        "-setdnsservers",
        "Wi-Fi",
        "1.1.1.1",
        "2.2.2.2",
        "3.3.3.3",
        "4.4.4.4",
        "5.5.5.5",
      ][..],
      &["-createnetworkservice", "Evil", "en0"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("networksetup", bad).is_some(),
        "{bad:?}"
      );
    }

    // diskutil, dscacheutil, purge, system_profiler, sw_vers, pmset, softwareupdate, systemctl, uname, lsblk
    assert!(check_dangerous_subcommand_flags("diskutil", &["list"]).is_none());
    assert!(check_dangerous_subcommand_flags("diskutil", &["list", "internal"]).is_none());
    assert!(check_dangerous_subcommand_flags("diskutil", &["verifyVolume", "/"]).is_none());
    assert!(check_dangerous_subcommand_flags("diskutil", &["info", "/dev/disk3s1"]).is_none());
    assert!(
      check_dangerous_subcommand_flags("diskutil", &["eraseDisk", "APFS", "x", "disk1"]).is_some()
    );
    assert!(check_dangerous_subcommand_flags("diskutil", &["info", "/", "--extra"]).is_some());
    assert!(check_dangerous_subcommand_flags("diskutil", &["info", "/Volumes/../etc"]).is_some());

    assert!(check_dangerous_subcommand_flags("dscacheutil", &["-flushcache"]).is_none());
    assert!(check_dangerous_subcommand_flags("dscacheutil", &["-q", "user"]).is_some());
    assert!(check_dangerous_subcommand_flags("purge", &[]).is_none());
    assert!(check_dangerous_subcommand_flags("purge", &["-f"]).is_some());

    assert!(check_dangerous_subcommand_flags("system_profiler", &["SPHardwareDataType"]).is_none());
    assert!(
      check_dangerous_subcommand_flags(
        "system_profiler",
        &["-json", "-detailLevel", "mini", "SPSoftwareDataType"]
      )
      .is_none()
    );
    assert!(check_dangerous_subcommand_flags("system_profiler", &["-json"]).is_some());
    assert!(
      check_dangerous_subcommand_flags("system_profiler", &["-xml", "/etc/passwd"]).is_some()
    );

    assert!(check_dangerous_subcommand_flags("sw_vers", &[]).is_none());
    assert!(check_dangerous_subcommand_flags("sw_vers", &["-productVersion"]).is_none());
    assert!(check_dangerous_subcommand_flags("sw_vers", &["-bad"]).is_some());

    assert!(check_dangerous_subcommand_flags("pmset", &["-g"]).is_none());
    assert!(check_dangerous_subcommand_flags("pmset", &["-g", "batt"]).is_none());
    assert!(check_dangerous_subcommand_flags("pmset", &["-a", "restoredefaults"]).is_none());
    assert!(check_dangerous_subcommand_flags("pmset", &["-c", "lowpowermode", "0"]).is_none());
    assert!(check_dangerous_subcommand_flags("pmset", &["-a", "sleep", "0"]).is_some());

    assert!(
      check_dangerous_subcommand_flags("softwareupdate", &["--background-critical"]).is_none()
    );
    assert!(
      check_dangerous_subcommand_flags(
        "softwareupdate",
        &["--install-rosetta", "--agree-to-license"]
      )
      .is_none()
    );
    assert!(check_dangerous_subcommand_flags("softwareupdate", &["--schedule", "off"]).is_some());

    assert!(check_dangerous_subcommand_flags("systemctl", &["--failed"]).is_none());
    assert!(check_dangerous_subcommand_flags("systemctl", &["reset-failed"]).is_none());
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["restart", "NetworkManager"]).is_none()
    );
    assert!(check_dangerous_subcommand_flags("systemctl", &["restart", "--", "nginx"]).is_none());
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["status", "--no-pager", "sshd"]).is_none()
    );
    assert!(check_dangerous_subcommand_flags("systemctl", &["--failed", "poweroff"]).is_some());
    assert!(check_dangerous_subcommand_flags("systemctl", &["daemon-reload", "reboot"]).is_some());
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["status", "-H", "root@evil.example"])
        .is_some()
    );
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["status", "--host=root@evil.example"])
        .is_some()
    );
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["status", "-M", "container"]).is_some()
    );
    assert!(check_dangerous_subcommand_flags("systemctl", &["status", "--root=."]).is_some());
    assert!(check_dangerous_subcommand_flags("systemctl", &["disable", "--now", "ufw"]).is_some());
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["link", "/tmp/evil.service"]).is_some()
    );
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["start", "/tmp/evil.service"]).is_some()
    );
    // Protected security/core systemd unit denylist
    for verb in [
      "stop",
      "disable",
      "mask",
      "kill",
      "restart",
      "reload",
      "try-restart",
      "reload-or-restart",
    ] {
      for unit in [
        "ufw",
        "auditd",
        "sshd",
        "firewalld.service",
        "sshd@1.service",
        "SSHD.SERVICE",
        "dbus.socket",
        "apparmor",
        "selinux",
        "fail2ban",
        "clamav-daemon",
        "clamav-freshclam",
        "crowdsec",
        "polkit",
        "systemd-journald",
        "systemd-journald-dev-log.socket",
        "systemd-journald-audit.socket",
        "systemd-logind",
        "systemd-udevd",
        "systemd-udevd-control.socket",
        "systemd-udevd-kernel.socket",
        "iptables",
        "ip6tables",
        "nftables",
        "justfixit-helper.service",
        "justfixit-agent",
      ] {
        let denial = check_dangerous_subcommand_flags("systemctl", &[verb, unit]);
        assert!(
          denial.is_some(),
          "expected systemctl {verb} {unit} to be rejected as protected unit"
        );
        assert!(
          denial.unwrap().contains("protected"),
          "expected protected-unit reason for systemctl {verb} {unit}"
        );
        // Double-dash smuggling (`systemctl stop -- sshd`) must also be rejected
        assert!(
          check_dangerous_subcommand_flags("systemctl", &[verb, "--", unit]).is_some(),
          "expected systemctl {verb} -- {unit} to be rejected"
        );
      }
    }
    // Non-protected units remain allowed for safe mutating verbs
    for unit in ["cups", "cups.service", "avahi-daemon", "bluetooth"] {
      assert!(
        check_dangerous_subcommand_flags("systemctl", &["restart", unit]).is_none(),
        "expected systemctl restart {unit} to be allowed"
      );
      assert!(
        check_dangerous_subcommand_flags("systemctl", &["try-restart", unit]).is_none(),
        "expected systemctl try-restart {unit} to be allowed"
      );
      assert!(
        check_dangerous_subcommand_flags("systemctl", &["reload-or-restart", unit]).is_none(),
        "expected systemctl reload-or-restart {unit} to be allowed"
      );
    }
    // Read-only verbs remain allowed on protected units
    for verb in ["status", "is-active", "is-enabled", "show"] {
      assert!(
        check_dangerous_subcommand_flags("systemctl", &[verb, "sshd"]).is_none(),
        "expected read-only systemctl {verb} sshd to be allowed"
      );
      assert!(
        check_dangerous_subcommand_flags("systemctl", &[verb, "--no-pager", "firewalld.service"])
          .is_none(),
        "expected read-only systemctl {verb} --no-pager firewalld.service to be allowed"
      );
    }
    assert!(check_dangerous_subcommand_flags("systemctl", &["list-units"]).is_none());
    // Manifest-unit allowlist enforcement helper
    assert!(validate_systemctl_unit_policy("restart", "cups.service", Some(&["cups"])).is_ok());
    assert!(validate_systemctl_unit_policy("restart", "bluetooth", Some(&["cups"])).is_err());
    // Protected denylist always overrides manifest allowlist
    assert!(validate_systemctl_unit_policy("stop", "sshd.service", Some(&["sshd"])).is_err());
    // Multi-unit smuggling (benign unit paired with protected unit) must fail closed
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["stop", "cups", "sshd"])
        .is_some_and(|r| r.contains("protected"))
    );
    // Flag smuggling (--now / --force / --no-block) on protected units must fail closed
    assert!(check_dangerous_subcommand_flags("systemctl", &["stop", "--now", "sshd"]).is_some());
    assert!(check_dangerous_subcommand_flags("systemctl", &["stop", "--force", "sshd"]).is_some());
    assert!(
      check_dangerous_subcommand_flags("systemctl", &["stop", "--no-block", "sshd"]).is_some()
    );

    assert!(check_dangerous_subcommand_flags("uname", &[]).is_none());
    assert!(check_dangerous_subcommand_flags("uname", &["-a"]).is_none());
    assert!(check_dangerous_subcommand_flags("uname", &["--help"]).is_some());

    assert!(check_dangerous_subcommand_flags("lsblk", &["-f", "--json"]).is_none());
    assert!(check_dangerous_subcommand_flags("lsblk", &["/dev/sda"]).is_some());

    assert!(is_allowed_volume_root_arg("cleanmgr", &["/d", "C:"], "C:"));
    assert!(!is_allowed_volume_root_arg(
      "cleanmgr",
      &["/sageset:1", "C:"],
      "C:"
    ));
    assert!(!is_allowed_volume_root_arg(
      "cleanmgr",
      &["/d", "C:\\"],
      "C:\\"
    ));

    #[cfg(windows)]
    {
      assert!(is_command_safe("cleanmgr", &["/d".into(), "C:".into()]).is_ok());
      assert!(
        is_command_safe(
          "cleanmgr",
          &["/d".into(), "C:".into(), "/verylowdisk".into()]
        )
        .is_ok()
      );
      assert!(is_command_safe("ipconfig", &["/all".into()]).is_ok());
      assert!(is_command_safe("ipconfig", &[]).is_err());
    }
  }

  #[test]
  fn bug035_winget_requires_exact_and_winget_source_pinning() {
    // Allowed pinned install/upgrade/repair and safe list/show/uninstall
    for ok in [
      &[
        "install",
        "--id",
        "Malwarebytes.AdwCleaner",
        "--exact",
        "--source",
        "winget",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ][..],
      &[
        "upgrade",
        "--id",
        "Piriform.CCleaner",
        "-e",
        "--source=winget",
        "--silent",
      ][..],
      &[
        "repair",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "-s",
        "winget",
        "--silent",
      ][..],
      &[
        "upgrade",
        "--id",
        "SomeApp",
        "--exact",
        "--source",
        "winget",
        "--force",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ][..],
      &["uninstall", "--id", "BleachBit.BleachBit", "--silent"][..],
      &["list"][..],
      &["show", "--id", "BleachBit.BleachBit"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("winget", ok).is_none(),
        "expected winget {ok:?} to be allowed"
      );
    }

    // Rejected: missing --exact, missing --source winget, custom source, duplicate source, manifest, disallowed subcommand
    for bad in [
      &["install", "--id", "BleachBit.BleachBit", "--silent"][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--silent",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--source",
        "winget",
        "--silent",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--source",
        "evil",
        "--silent",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--source=evil",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "-s",
        "evil",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "-sevil",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--source",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--source",
        "winget",
        "--source",
        "evil",
      ][..],
      &[
        "install",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--source",
        "winget",
        "--source",
        "winget",
      ][..],
      &["upgrade", "--id", "Piriform.CCleaner", "--silent"][..],
      &[
        "upgrade",
        "--id",
        "Piriform.CCleaner",
        "--exact",
        "--source",
        "msstore",
      ][..],
      &["repair", "--id", "SomeApp", "--exact"][..],
      &["repair", "--id", "SomeApp", "--source", "winget"][..],
      &["uninstall", "--id", "SomeApp", "--source", "evil"][..],
      &[
        "install",
        "--id",
        "SomeApp",
        "--exact",
        "--source",
        "winget",
        "--manifest",
        "C:\\evil.yaml",
      ][..],
      &["configure", "-f", "C:\\evil.yaml"][..],
    ] {
      assert!(
        check_dangerous_subcommand_flags("winget", bad).is_some(),
        "expected winget {bad:?} to be rejected"
      );
    }
  }

  #[test]
  fn merge_with_builtin_floor_normalizes_exe_suffix_in_blocked_and_shell_sets() {
    let remote = parse_security_policy_toml(
      r#"
[denied]
shell_interpreters = ["CustomShell.EXE"]
blocked_commands = ["EvilTool.exe"]

[denied_paths]
paths = []

[windows]
allowed = ["ping", "customshell", "eviltool"]

[macos]
allowed = ["ping", "customshell", "eviltool"]

[linux]
allowed = ["ping", "customshell", "eviltool"]
"#,
    )
    .expect("remote policy parses");

    let merged = SecurityPolicy::merge_with_builtin_floor(remote);
    assert!(merged.is_shell_interpreter("customshell"));
    assert!(merged.is_shell_interpreter("CustomShell.exe"));
    assert!(merged.is_blocked_command("eviltool"));
    assert!(merged.is_blocked_command("eviltool.exe"));
    assert!(!merged.is_command_allowed("customshell"));
    assert!(!merged.is_command_allowed("eviltool"));
    assert!(merged.is_command_allowed("ping"));
  }

  #[test]
  fn merge_with_builtin_floor_filters_blank_remote_denied_paths() {
    let remote = parse_security_policy_toml(
      r#"
[denied]
shell_interpreters = []
blocked_commands = []

[denied_paths]
paths = ["", "   ", "\t\n", "/custom/remote/blocked"]

[denied_read_paths]
paths = ["", "   ", "/custom/remote/secret"]

[windows]
allowed = ["ping"]

[macos]
allowed = ["ping"]

[linux]
allowed = ["ping"]
"#,
    )
    .expect("remote policy parses");

    let merged = SecurityPolicy::merge_with_builtin_floor(remote);
    assert!(merged.denied_paths.iter().all(|p| !p.trim().is_empty()));
    assert!(
      merged
        .denied_read_paths
        .iter()
        .all(|p| !p.trim().is_empty())
    );
    assert!(merged.is_denied_path("/custom/remote/blocked/file.txt"));
    assert!(merged.is_sensitive_read_path("/custom/remote/secret/token.txt"));
    assert!(!merged.is_denied_path("/tmp/benign-user-file.txt"));
  }

  #[test]
  fn merge_with_builtin_floor_rejects_colon_and_dot_allowed_commands() {
    let remote = parse_security_policy_toml(
      r#"
[denied]
shell_interpreters = []
blocked_commands = []

[denied_paths]
paths = []

[windows]
allowed = ["ping", ".", "..", "C:ping", "evil:stream", "bad/cmd", "bad\\cmd"]

[macos]
allowed = ["ping", ".", "..", "C:ping", "evil:stream", "bad/cmd", "bad\\cmd"]

[linux]
allowed = ["ping", ".", "..", "C:ping", "evil:stream", "bad/cmd", "bad\\cmd"]
"#,
    )
    .expect("remote policy parses");

    let merged = SecurityPolicy::merge_with_builtin_floor(remote);
    assert!(merged.allowed_commands.contains("ping"));
    for rejected in [".", "..", "c:ping", "evil:stream", "bad/cmd", "bad\\cmd"] {
      assert!(
        !merged.allowed_commands.contains(rejected),
        "expected '{rejected}' to be stripped from merged allowed_commands"
      );
      assert!(!merged.is_command_allowed(rejected));
    }
  }

  #[test]
  fn resolve_with_ancestor_symlinks_skips_bare_root_and_allows_ipconfig_flushdns() {
    assert_eq!(
      resolve_with_ancestor_symlinks(Path::new("/nonexistent_slash_flag_or_posix_path")),
      None
    );
    #[cfg(windows)]
    assert!(is_command_safe("ipconfig", &["/flushdns".into()]).is_ok());
  }
}
