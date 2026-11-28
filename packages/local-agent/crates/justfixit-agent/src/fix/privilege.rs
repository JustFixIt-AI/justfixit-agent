//! Privilege escalation for fixes requiring admin access.
//!
//! - **Windows:** When already running elevated (e.g. under the LocalSystem
//!   `JustFixItAgent` service or an elevated desktop session), executes typed
//!   `(program, args)` directly with zero shell. When running as a standard
//!   user, prompts UAC natively via Win32 `ShellExecuteExW` (`lpVerb = "runas"`,
//!   `SEE_MASK_NOCLOSEPROCESS`, `SW_HIDE`) — never `cmd /C` or `powershell` —
//!   mapping `ERROR_CANCELLED` to [`PrivilegeError::UserCancelled`] and waiting
//!   boundedly for the elevated process exit code. Bare Windows system utilities
//!   are resolved under `%SystemRoot%\System32` to prevent PATH hijacking.
//! - **macOS:** Uses `osascript` to show the native password dialog when a fix
//!   step needs elevated privileges, quoting each argument token individually.
//! - **Other platforms (Linux):** Returns [`PrivilegeError::UnsupportedPlatform`]
//!   (fail closed).

use serde::{Deserialize, Serialize};

/// Shells, script hosts, and exec wrappers that must never be launched through
/// admin elevation.
const FORBIDDEN_ELEVATED_PROGRAMS: &[&str] = &[
  "cmd",
  "powershell",
  "pwsh",
  "wscript",
  "cscript",
  "mshta",
  "rundll32",
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "csh",
  "tcsh",
  "ksh",
  "osascript",
  "python",
  "python3",
  "perl",
  "ruby",
  "node",
  "php",
  "lua",
  "sudo",
  "su",
  "env",
  "xargs",
  "nohup",
  "nice",
  "eval",
  "exec",
  "command",
  "awk",
  "sed",
  "find",
];

/// SIP-protected macOS system directories trusted for elevated binaries.
const MACOS_TRUSTED_BIN_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// Windows script/shell-associated extensions that `ShellExecuteExW` must never elevate.
const FORBIDDEN_WINDOWS_EXTENSIONS: &[&str] = &[
  "bat", "cmd", "com", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "psm1", "msc", "cpl",
  "scr", "pif", "lnk", "msi",
];

/// Windows shell metacharacters forbidden in legacy `execute_with_admin` strings.
const WINDOWS_SHELL_METACHARS: &[char] = &['&', '|', '<', '>', '^', ';', '`', '\r', '\n', '\0'];

/// Maximum time (10 minutes) to wait for a UAC-elevated child process on Windows.
#[cfg(windows)]
const WINDOWS_UAC_WAIT_TIMEOUT_MS: u32 = 10 * 60 * 1000;

/// Win32 `CREATE_NO_WINDOW` flag to prevent console flash in interactive desktop sessions.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
  pub stdout: String,
  pub stderr: String,
  pub exit_code: i32,
}

#[derive(Debug, thiserror::Error)]
pub enum PrivilegeError {
  #[error("command execution failed: {0}")]
  ExecutionFailed(String),

  #[error("user cancelled admin authorization")]
  UserCancelled,

  #[error("admin escalation not supported on this platform")]
  UnsupportedPlatform,

  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
}

pub struct PrivilegeEscalation;

impl PrivilegeEscalation {
  /// Check if a command requires admin privileges.
  ///
  /// Detects both Unix/macOS markers and Windows admin tools. Detected
  /// commands route to `execute_with_admin`; on platforms without an
  /// escalation implementation that returns
  /// `PrivilegeError::UnsupportedPlatform` (fail closed) rather than running
  /// the command unelevated.
  pub fn requires_admin(command: &str) -> bool {
    command.starts_with("sudo ")
      || command.contains("launchctl")
      || command.contains("systemsetup")
      || command.contains("defaults write /Library")
      || command.contains("pkill -")
      || command.contains("dscl")
      || command.contains("spctl")
      || command.contains("csrutil")
      || Self::is_macos_admin_command(command)
      || Self::is_windows_admin_command(command)
  }

  /// macOS system utilities that require administrator privileges for mutating
  /// subcommands while keeping read-only inspections (`diskutil info`/`list`/
  /// `verifyVolume`, `mdutil -s`, `pmset -g`, `networksetup -list*`/`-get*`)
  /// unelevated.
  fn is_macos_admin_command(command: &str) -> bool {
    let trimmed = command.trim_start();
    let mut tokens = trimmed.split_whitespace();
    let Some(first) = tokens.next() else {
      return false;
    };
    let base = first.rsplit('/').next().unwrap_or(first);
    let rest: Vec<&str> = tokens.collect();
    match base {
      "shutdown" | "purge" | "lpadmin" => true,
      "dscacheutil" => rest.contains(&"-flushcache"),
      "mdutil" => rest.iter().any(|t| {
        matches!(*t, "-E" | "-i" | "-X")
          || (t.starts_with('-')
            && !t.starts_with("--")
            && t.chars().skip(1).any(|c| matches!(c, 'E' | 'i' | 'X')))
      }),
      "networksetup" => rest.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        lower.starts_with("-set")
          || matches!(
            lower.as_str(),
            "-createnetworkservice"
              | "-removenetworkservice"
              | "-removepreferredwirelessnetwork"
              | "-createlocation"
              | "-deletelocation"
              | "-switchtolocation"
          )
      }),
      "diskutil" => rest.first().is_some_and(|sub| {
        matches!(
          sub.to_ascii_lowercase().as_str(),
          "repairvolume" | "repairdisk" | "erasedisk" | "erasevolume"
        )
      }),
      "softwareupdate" => rest.iter().any(|t| {
        *t == "--install"
          || *t == "--install-rosetta"
          || (t.starts_with('-') && !t.starts_with("--") && t.chars().skip(1).any(|c| c == 'i'))
      }),
      "pmset" => rest
        .iter()
        .any(|t| matches!(*t, "-a" | "-b" | "-c" | "-u" | "restoredefaults")),
      "tmutil" => rest.first().is_some_and(|sub| {
        matches!(
          sub.to_ascii_lowercase().as_str(),
          "deletelocalsnapshots" | "thinlocalsnapshots" | "enable" | "disable"
        )
      }),
      "killall" => rest
        .iter()
        .any(|t| matches!(*t, "mDNSResponder" | "coreaudiod" | "bluetoothd" | "cupsd")),
      _ => false,
    }
  }

  /// Windows tools from the command whitelist (`config/security_policy.toml`
  /// `[windows].allowed`) that require elevation. Matches on the first token
  /// (case-insensitive, optional `.exe` suffix). `reg` is admin only when it
  /// targets the HKLM hive; `net` only for service control (`start`/`stop`).
  fn is_windows_admin_command(command: &str) -> bool {
    let trimmed = command.trim_start();
    let mut tokens = trimmed.split_whitespace();
    let Some(first) = tokens.next() else {
      return false;
    };
    let mut name = first.to_ascii_lowercase();
    if name.ends_with(".exe") {
      name.truncate(name.len() - ".exe".len());
    }
    match name.as_str() {
      "sc" | "sfc" | "dism" | "netsh" | "vssadmin" | "chkdsk" | "icacls" | "takeown" => true,
      "reg" => {
        let upper = trimmed.to_ascii_uppercase();
        upper.contains("HKLM") || upper.contains("HKEY_LOCAL_MACHINE")
      }
      "net" => {
        let second = tokens.next().unwrap_or("");
        second.eq_ignore_ascii_case("start") || second.eq_ignore_ascii_case("stop")
      }
      _ => false,
    }
  }

  /// Parse a legacy POSIX command string into `(program, args)` safely without
  /// allowing shell chaining, redirection, subshell/variable expansion, or
  /// `sudo` flag smuggling.
  pub(crate) fn split_posix_command_line(
    command: &str,
  ) -> Result<(String, Vec<String>), PrivilegeError> {
    let clean = command.trim();
    if clean.is_empty() {
      return Err(PrivilegeError::ExecutionFailed("empty command".into()));
    }
    if clean
      .chars()
      .any(|c| matches!(c, '\0' | '\r' | '\n' | ';' | '|' | '&' | '`' | '<' | '>'))
      || clean.contains("$(")
      || clean.contains("${")
    {
      return Err(PrivilegeError::ExecutionFailed(
        "elevated POSIX command contains forbidden shell metacharacter".into(),
      ));
    }
    let tokens = shlex::split(clean).ok_or_else(|| {
      PrivilegeError::ExecutionFailed("unterminated quote in elevated POSIX command".into())
    })?;
    let mut iter = tokens.into_iter().peekable();
    // Strip a single leading bare `sudo` ONLY when followed by a non-flag,
    // non-`sudo` executable token (rejecting `sudo -u ...`, `sudo sudo ...`, etc.).
    if iter.peek().map(String::as_str) == Some("sudo") {
      let _ = iter.next();
      match iter.peek().map(String::as_str) {
        Some(next) if next.starts_with('-') || next == "sudo" => {
          return Err(PrivilegeError::ExecutionFailed(
            "refusing sudo flags or nested sudo in elevated command".into(),
          ));
        }
        None => {
          return Err(PrivilegeError::ExecutionFailed("empty command".into()));
        }
        Some(_) => {}
      }
    }
    let Some(program) = iter.next().filter(|p| !p.trim().is_empty()) else {
      return Err(PrivilegeError::ExecutionFailed("empty command".into()));
    };
    Ok((program, iter.collect()))
  }

  /// Cross-platform syntax validation for a macOS elevated program target.
  ///
  /// Rejects control/whitespace characters, `=` (preventing `/bin/sh`
  /// `FOO=1 cmd` env-assignment smuggling), leading `-`, `..`, relative paths,
  /// non-SIP paths outside `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, and
  /// forbidden shells/script interpreters/exec-wrappers.
  pub(crate) fn validate_macos_elevated_program_syntax(
    program: &str,
  ) -> Result<String, PrivilegeError> {
    let trimmed = program.trim();
    if trimmed.is_empty()
      || trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '=')
      || trimmed.starts_with('-')
      || trimmed.contains("..")
    {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "invalid elevated macOS program: {program}"
      )));
    }
    if Self::is_forbidden_elevated_program(trimmed) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing to elevate shell, interpreter, or wrapper: {trimmed}"
      )));
    }
    if trimmed.contains('/') {
      let in_trusted_dir = MACOS_TRUSTED_BIN_DIRS.iter().any(|dir| {
        trimmed
          .strip_prefix(dir)
          .and_then(|rest| rest.strip_prefix('/'))
          .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains('/'))
      });
      if !in_trusted_dir {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "elevated macOS program must reside in a SIP-protected system bin dir: {trimmed}"
        )));
      }
    }
    Ok(trimmed.to_string())
  }

  /// Resolve a macOS elevated binary strictly inside SIP-protected system bin
  /// directories (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`), failing closed on
  /// miss, symlinks, or non-regular files. Eliminates `/bin/sh` builtins, env
  /// assignments, and `PATH` hijacking in one step.
  #[cfg(target_os = "macos")]
  fn resolve_macos_system_program(program: &str) -> Result<String, PrivilegeError> {
    let validated = Self::validate_macos_elevated_program_syntax(program)?;
    let candidates: Vec<std::path::PathBuf> = if validated.starts_with('/') {
      vec![std::path::PathBuf::from(&validated)]
    } else {
      MACOS_TRUSTED_BIN_DIRS
        .iter()
        .map(|dir| std::path::Path::new(dir).join(&validated))
        .collect()
    };

    for candidate in candidates {
      if let Ok(meta) = std::fs::symlink_metadata(&candidate)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
      {
        return Ok(candidate.to_string_lossy().into_owned());
      }
    }

    Err(PrivilegeError::ExecutionFailed(format!(
      "elevated macOS binary not found in trusted system directories: {validated}"
    )))
  }

  /// Execute a typed `(program, args)` command with admin privileges without
  /// lossy whitespace joining or whole-string single-quoting.
  ///
  /// On macOS:
  /// - Resolves `program` strictly inside SIP-protected `/bin`, `/sbin`,
  ///   `/usr/bin`, `/usr/sbin` (rejecting shells/interpreters/wrappers,
  ///   env assignments, builtins, relative paths, symlinks, and control chars).
  /// - When already running as root (`geteuid() == 0`, e.g. `LaunchDaemon`),
  ///   executes directly via `tokio::process::Command` without `osascript`.
  /// - Otherwise quotes the resolved absolute path and each argument individually
  ///   with `shlex` before invoking `/usr/bin/osascript`.
  #[cfg(target_os = "macos")]
  #[allow(unsafe_code)]
  pub async fn execute_argv_with_admin(
    program: &str,
    args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    if args
      .iter()
      .any(|a| a.chars().any(|c| matches!(c, '\0' | '\r' | '\n')))
    {
      return Err(PrivilegeError::ExecutionFailed(
        "elevated argument contains forbidden control character".into(),
      ));
    }
    let resolved_program = Self::resolve_macos_system_program(program)?;

    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    if unsafe { libc::geteuid() } == 0 {
      let output = tokio::process::Command::new(&resolved_program)
        .args(args)
        .output()
        .await?;
      let exit_code = output.status.code().unwrap_or(-1);
      let stdout = String::from_utf8_lossy(&output.stdout).to_string();
      let stderr = String::from_utf8_lossy(&output.stderr).to_string();
      if !output.status.success() {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "exit code {exit_code}: {stderr}"
        )));
      }
      return Ok(CommandOutput {
        stdout,
        stderr,
        exit_code,
      });
    }

    let mut parts: Vec<&str> = Vec::with_capacity(args.len() + 1);
    parts.push(&resolved_program);
    for a in args {
      parts.push(a.as_str());
    }
    let shell_cmd = shlex::try_join(parts)
      .map_err(|e| PrivilegeError::ExecutionFailed(format!("shell quoting failed: {e}")))?;
    let applescript_safe = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(r#"do shell script "{applescript_safe}" with administrator privileges"#);

    let output = tokio::process::Command::new("/usr/bin/osascript")
      .arg("-e")
      .arg(&script)
      .output()
      .await?;

    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if exit_code == -128 || stderr.contains("(-128)") || stderr.contains("User canceled") {
      return Err(PrivilegeError::UserCancelled);
    }

    if !output.status.success() {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "exit code {exit_code}: {stderr}"
      )));
    }

    Ok(CommandOutput {
      stdout,
      stderr,
      exit_code,
    })
  }

  /// Returns `true` if `program` names a shell, script host, or Windows
  /// shell-associated script extension that must never be elevated.
  ///
  /// Strips trailing dots/spaces (which Win32 normalizes away) and splits on
  /// `\\`, `/`, and `:` (defeating drive-relative `C:cmd.exe` bypasses).
  pub(crate) fn is_forbidden_elevated_program(program: &str) -> bool {
    let base = program
      .rsplit(['\\', '/', ':'])
      .next()
      .unwrap_or(program)
      .trim()
      .trim_end_matches(['.', ' '])
      .to_ascii_lowercase();
    if base.is_empty() {
      return true;
    }
    if let Some((_, ext)) = base.rsplit_once('.')
      && FORBIDDEN_WINDOWS_EXTENSIONS.contains(&ext)
    {
      return true;
    }
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    FORBIDDEN_ELEVATED_PROGRAMS.contains(&stem)
  }

  /// Cross-platform syntax validation for a Windows elevated program target.
  ///
  /// Enforces `.exe`-only (or bare command name without extension, to be
  /// resolved strictly inside `%SystemRoot%\System32`), rejects UNC paths,
  /// URI schemes, relative paths, drive-relative paths (`C:foo.exe`), trailing
  /// dot/space obfuscation, control characters, and forbidden shells/scripts.
  pub(crate) fn validate_windows_elevated_program_syntax(
    program: &str,
  ) -> Result<String, PrivilegeError> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
      return Err(PrivilegeError::ExecutionFailed(
        "invalid elevated Windows program".into(),
      ));
    }
    if trimmed.ends_with('.') {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing elevated Windows program with trailing dot: {trimmed}"
      )));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing UNC path for Windows elevation: {trimmed}"
      )));
    }
    if trimmed.contains("://") {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing URI target for Windows elevation: {trimmed}"
      )));
    }
    if trimmed.contains("..") {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing path traversal in Windows elevated program: {trimmed}"
      )));
    }
    if Self::is_forbidden_elevated_program(trimmed) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing to elevate shell or script host: {trimmed}"
      )));
    }

    let has_sep = trimmed.contains('\\') || trimmed.contains('/');
    let has_colon = trimmed.contains(':');
    if has_sep || has_colon {
      let bytes = trimmed.as_bytes();
      let is_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
      if !is_drive_abs || trimmed[2..].contains(':') {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "elevated Windows program path must be drive-rooted absolute: {trimmed}"
        )));
      }
      if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "elevated Windows program must be an .exe binary: {trimmed}"
        )));
      }
    } else if let Some((_, ext)) = trimmed.rsplit_once('.')
      && !ext.eq_ignore_ascii_case("exe")
    {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "elevated Windows program must be an .exe binary: {trimmed}"
      )));
    }

    Ok(trimmed.to_string())
  }

  /// Quote an argument vector into a Windows `CommandLineToArgvW` / MSVC CRT
  /// parameter string for Win32 `ShellExecuteExW`.
  ///
  /// Rejects embedded NUL or newline characters so arguments cannot truncate or
  /// inject lines into the Windows command line.
  pub(crate) fn quote_windows_argv(args: &[String]) -> Result<String, PrivilegeError> {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
      if arg.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        return Err(PrivilegeError::ExecutionFailed(
          "elevated argument contains forbidden control character".into(),
        ));
      }
      if idx > 0 {
        out.push(' ');
      }
      let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
      if !needs_quotes {
        out.push_str(arg);
        continue;
      }
      out.push('"');
      let mut backslashes = 0usize;
      for ch in arg.chars() {
        match ch {
          '\\' => backslashes += 1,
          '"' => {
            for _ in 0..=(backslashes * 2) {
              out.push('\\');
            }
            out.push('"');
            backslashes = 0;
          }
          other => {
            for _ in 0..backslashes {
              out.push('\\');
            }
            backslashes = 0;
            out.push(other);
          }
        }
      }
      for _ in 0..(backslashes * 2) {
        out.push('\\');
      }
      out.push('"');
    }
    Ok(out)
  }

  /// Parse a legacy Windows command string into `(program, args)` following
  /// MSVC `CommandLineToArgvW` backslash-run parity rules without invoking
  /// `cmd.exe`, preserving Windows backslash paths and round-tripping
  /// [`Self::quote_windows_argv`].
  ///
  /// Rejects shell chaining/redirection metacharacters and unbalanced quotes.
  pub(crate) fn split_windows_command_line(
    command: &str,
  ) -> Result<(String, Vec<String>), PrivilegeError> {
    if command
      .chars()
      .any(|c| WINDOWS_SHELL_METACHARS.contains(&c))
    {
      return Err(PrivilegeError::ExecutionFailed(
        "elevated Windows command contains forbidden shell metacharacter".into(),
      ));
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
      match ch {
        '\\' => {
          let mut count = 1usize;
          while chars.peek() == Some(&'\\') {
            let _ = chars.next();
            count += 1;
          }
          if chars.peek() == Some(&'"') {
            let _ = chars.next();
            for _ in 0..(count / 2) {
              current.push('\\');
            }
            if count % 2 == 1 {
              current.push('"');
            } else {
              in_quotes = !in_quotes;
            }
          } else {
            for _ in 0..count {
              current.push('\\');
            }
          }
          has_token = true;
        }
        '"' => {
          in_quotes = !in_quotes;
          has_token = true;
        }
        c if (c == ' ' || c == '\t') && !in_quotes => {
          if has_token {
            tokens.push(std::mem::take(&mut current));
            has_token = false;
          }
        }
        other => {
          current.push(other);
          has_token = true;
        }
      }
    }

    if in_quotes {
      return Err(PrivilegeError::ExecutionFailed(
        "unterminated quote in elevated Windows command".into(),
      ));
    }
    if has_token {
      tokens.push(current);
    }

    let mut iter = tokens.into_iter();
    let Some(program) = iter.next().filter(|p| !p.trim().is_empty()) else {
      return Err(PrivilegeError::ExecutionFailed("empty command".into()));
    };
    Ok((program, iter.collect()))
  }

  /// Resolve `%SystemRoot%\System32` after verifying `%SystemRoot%` is a valid
  /// drive-rooted non-reparse directory (falling back to `C:\Windows`).
  #[cfg(windows)]
  fn verified_windows_system32_dir() -> std::path::PathBuf {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let root = std::env::var("SystemRoot")
      .ok()
      .filter(|r| {
        let b = r.as_bytes();
        b.len() >= 3
          && b[0].is_ascii_alphabetic()
          && b[1] == b':'
          && b[2] == b'\\'
          && !r.contains("..")
          && std::fs::symlink_metadata(r).is_ok_and(|m| {
            m.file_type().is_dir()
              && !m.file_type().is_symlink()
              && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
          })
      })
      .unwrap_or_else(|| r"C:\Windows".to_string());
    std::path::PathBuf::from(root).join("System32")
  }

  /// Resolve and verify a Windows elevated executable path, returning
  /// `(resolved_exe_path, system32_working_dir)`.
  ///
  /// - Bare program names MUST resolve to an existing non-reparse `.exe` inside
  ///   `%SystemRoot%\System32` — fails closed otherwise (never falls back to
  ///   bare `PATH`/CWD/`HKCU\App Paths` lookup).
  /// - Absolute paths MUST be drive-rooted `.exe` regular non-reparse files.
  #[cfg(windows)]
  fn resolve_windows_system_program(program: &str) -> Result<(String, String), PrivilegeError> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let validated = Self::validate_windows_elevated_program_syntax(program)?;
    let sys32 = Self::verified_windows_system32_dir();
    let candidate = if validated.contains('\\') || validated.contains('/') {
      std::path::PathBuf::from(&validated)
    } else {
      let file_name = if validated.to_ascii_lowercase().ends_with(".exe") {
        validated
      } else {
        format!("{validated}.exe")
      };
      sys32.join(file_name)
    };

    let meta = std::fs::symlink_metadata(&candidate).map_err(|_| {
      PrivilegeError::ExecutionFailed(format!(
        "elevated Windows binary not found in trusted location: {}",
        candidate.display()
      ))
    })?;
    if !meta.file_type().is_file()
      || meta.file_type().is_symlink()
      || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing to elevate non-regular or reparse-point target: {}",
        candidate.display()
      )));
    }

    Ok((
      candidate.to_string_lossy().into_owned(),
      sys32.to_string_lossy().into_owned(),
    ))
  }

  /// Query whether the current Windows process token is elevated (Administrator
  /// or LocalSystem service). Fails closed (`false`) on Win32 query error.
  #[cfg(windows)]
  #[allow(unsafe_code)]
  pub fn is_elevated() -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
      GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
      fn drop(&mut self) {
        if !self.0.is_invalid() {
          // SAFETY: owned token handle from `OpenProcessToken`.
          let _ = unsafe { CloseHandle(self.0) };
        }
      }
    }

    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
      return false;
    }
    let _guard = HandleGuard(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned_len: u32 = 0;
    // SAFETY: `elevation` is properly aligned and sized for `TOKEN_ELEVATION`.
    let ok = unsafe {
      GetTokenInformation(
        token,
        TokenElevation,
        Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut returned_len,
      )
    }
    .is_ok();

    ok && elevation.TokenIsElevated != 0
  }

  /// Execute a typed `(program, args)` command with admin privileges on Windows.
  ///
  /// - If the current process is already elevated (e.g., running inside the
  ///   `JustFixItAgent` LocalSystem Windows service), executes directly with
  ///   `tokio::process::Command` (capturing stdout/stderr and exit code).
  /// - If running unelevated as a standard user, invokes Win32 `ShellExecuteExW`
  ///   with `lpVerb = "runas"`, `SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC`,
  ///   and `SW_HIDE`, mapping `ERROR_CANCELLED` to `PrivilegeError::UserCancelled`.
  #[cfg(windows)]
  #[allow(unsafe_code)]
  pub async fn execute_argv_with_admin(
    program: &str,
    args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    // Validate args and resolve program strictly (System32 .exe or verified absolute .exe).
    let params_str = Self::quote_windows_argv(args)?;
    let (resolved_program, sys32_dir) = Self::resolve_windows_system_program(program)?;

    // Fast path: already running elevated (LocalSystem service or Admin desktop).
    if Self::is_elevated() {
      let mut cmd = tokio::process::Command::new(&resolved_program);
      cmd
        .args(args)
        .current_dir(&sys32_dir)
        .creation_flags(CREATE_NO_WINDOW);
      let output = cmd.output().await?;
      let exit_code = output.status.code().unwrap_or(-1);
      let stdout = String::from_utf8_lossy(&output.stdout).to_string();
      let stderr = String::from_utf8_lossy(&output.stderr).to_string();
      if !output.status.success() {
        let detail = if stderr.trim().is_empty() {
          stdout.trim()
        } else {
          stderr.trim()
        };
        return Err(PrivilegeError::ExecutionFailed(format!(
          "exit code {exit_code}: {detail}"
        )));
      }
      return Ok(CommandOutput {
        stdout,
        stderr,
        exit_code,
      });
    }

    // Unelevated user session: prompt native UAC via ShellExecuteExW("runas").
    tokio::task::spawn_blocking(move || {
      use windows::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
      };
      use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
      use windows::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
      };
      use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
      use windows::core::PCWSTR;

      struct HandleGuard(HANDLE);
      impl Drop for HandleGuard {
        fn drop(&mut self) {
          if !self.0.is_invalid() {
            // SAFETY: owned process handle returned by `ShellExecuteExW` with
            // `SEE_MASK_NOCLOSEPROCESS`.
            let _ = unsafe { CloseHandle(self.0) };
          }
        }
      }

      let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
      let file_w: Vec<u16> = resolved_program
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
      let params_w: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
      let dir_w: Vec<u16> = sys32_dir.encode_utf16().chain(std::iter::once(0)).collect();

      let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: if params_str.is_empty() {
          PCWSTR::null()
        } else {
          PCWSTR(params_w.as_ptr())
        },
        lpDirectory: PCWSTR(dir_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
      };

      // SAFETY: all wide buffers (`verb_w`, `file_w`, `params_w`) are NUL-terminated
      // and live for the entire `ShellExecuteExW` call.
      if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
        if err.code() == ERROR_CANCELLED.to_hresult() {
          return Err(PrivilegeError::UserCancelled);
        }
        return Err(PrivilegeError::ExecutionFailed(format!(
          "Windows UAC elevation failed: {err}"
        )));
      }

      if sei.hProcess.is_invalid() {
        return Err(PrivilegeError::ExecutionFailed(
          "Windows UAC launch did not return a process handle".into(),
        ));
      }
      let _proc_guard = HandleGuard(sei.hProcess);

      // SAFETY: `sei.hProcess` is a valid process handle owned by `_proc_guard`.
      let wait = unsafe { WaitForSingleObject(sei.hProcess, WINDOWS_UAC_WAIT_TIMEOUT_MS) };
      if wait == WAIT_TIMEOUT {
        return Err(PrivilegeError::ExecutionFailed(
          "elevated Windows command timed out".into(),
        ));
      }
      if wait != WAIT_OBJECT_0 {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "waiting on elevated Windows process failed (wait={})",
          wait.0
        )));
      }

      let mut raw_code: u32 = 0;
      // SAFETY: `sei.hProcess` has exited and is still open.
      unsafe { GetExitCodeProcess(sei.hProcess, &mut raw_code) }
        .map_err(|e| PrivilegeError::ExecutionFailed(format!("GetExitCodeProcess failed: {e}")))?;

      let exit_code = i32::try_from(raw_code).unwrap_or(-1);
      if raw_code != 0 {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "elevated Windows command exited with code {raw_code}"
        )));
      }

      Ok(CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code,
      })
    })
    .await
    .map_err(|e| PrivilegeError::ExecutionFailed(format!("elevation worker failed: {e}")))?
  }

  /// Execute a typed `(program, args)` command with admin privileges (unsupported OS stub).
  #[cfg(not(any(target_os = "macos", windows)))]
  #[allow(dead_code)]
  pub async fn execute_argv_with_admin(
    _program: &str,
    _args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Err(PrivilegeError::UnsupportedPlatform)
  }

  /// Execute a legacy command string with admin privileges via macOS authorization.
  ///
  /// Splits `(program, args)` safely via [`Self::split_posix_command_line`]
  /// (fixing the prior whole-string `shlex::try_quote` bug that turned multi-word
  /// commands into a single nonexistent executable token) and delegates to
  /// [`Self::execute_argv_with_admin`].
  #[cfg(target_os = "macos")]
  pub async fn execute_with_admin(
    command: &str,
    description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    let (program, args) = Self::split_posix_command_line(command)?;
    Self::execute_argv_with_admin(&program, &args, description).await
  }

  /// Execute a legacy command string with admin privileges on Windows.
  ///
  /// Splits `(program, args)` safely without `cmd.exe`, rejects shell
  /// metacharacters, and delegates to [`Self::execute_argv_with_admin`].
  #[cfg(windows)]
  pub async fn execute_with_admin(
    command: &str,
    description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    let (program, args) = Self::split_windows_command_line(command)?;
    Self::execute_argv_with_admin(&program, &args, description).await
  }

  /// Execute a command with admin privileges (unsupported OS stub).
  #[cfg(not(any(target_os = "macos", windows)))]
  #[allow(dead_code)]
  pub async fn execute_with_admin(
    _command: &str,
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Err(PrivilegeError::UnsupportedPlatform)
  }

  /// Execute a command without admin privileges.
  pub async fn execute_normal(command: &str) -> Result<CommandOutput, PrivilegeError> {
    // Windows has no `sh`; route through `cmd /C`. The payload MUST go via
    // raw_arg: `.args(["/C", command])` would apply MSVC CRT quoting (wrap in
    // `"`, escape embedded `"` as `\"`), which cmd.exe does NOT parse — any
    // command containing quotes or trailing backslashes gets mangled, and the
    // CRT-vs-cmd mismatch is an argument-smuggling surface (BatBadBut /
    // CVE-2024-24576 class; Rust's spawn mitigation covers .bat/.cmd files,
    // not explicit cmd.exe). Resolve the shell via %ComSpec% with a System32
    // fallback rather than trusting PATH in a privilege module.
    #[cfg(windows)]
    let output = {
      use std::os::windows::process::CommandExt as _;
      let comspec =
        std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".to_string());
      let mut cmd = std::process::Command::new(comspec);
      cmd.arg("/C").raw_arg(command);
      let mut cmd = tokio::process::Command::from(cmd);
      cmd.output().await?
    };
    #[cfg(not(windows))]
    let output = tokio::process::Command::new("sh")
      .arg("-c")
      .arg(command)
      .output()
      .await?;

    let exit_code = output.status.code().unwrap_or(-1);

    Ok(CommandOutput {
      stdout: String::from_utf8_lossy(&output.stdout).to_string(),
      stderr: String::from_utf8_lossy(&output.stderr).to_string(),
      exit_code,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn detects_sudo_commands() {
    assert!(PrivilegeEscalation::requires_admin(
      "sudo launchctl kickstart -k system/org.cups.cupsd"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "sudo rm -rf /tmp/cache"
    ));
  }

  #[test]
  fn detects_launchctl_commands() {
    assert!(PrivilegeEscalation::requires_admin(
      "launchctl unload /Library/LaunchDaemons/com.apple.cups.plist"
    ));
  }

  #[test]
  fn detects_system_commands() {
    assert!(PrivilegeEscalation::requires_admin(
      "systemsetup -setremotelogin on"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "defaults write /Library/Preferences/com.apple.foo bar"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "dscl . -create /Users/test"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "spctl --master-disable"
    ));
  }

  #[test]
  fn detects_windows_admin_commands() {
    assert!(PrivilegeEscalation::requires_admin("sfc /scannow"));
    assert!(PrivilegeEscalation::requires_admin(
      "dism /Online /Cleanup-Image /RestoreHealth"
    ));
    assert!(PrivilegeEscalation::requires_admin("sc stop spooler"));
    assert!(PrivilegeEscalation::requires_admin("SC.exe start spooler"));
    assert!(PrivilegeEscalation::requires_admin("netsh winsock reset"));
    assert!(PrivilegeEscalation::requires_admin("net stop spooler"));
    assert!(PrivilegeEscalation::requires_admin("NET START Spooler"));
    assert!(PrivilegeEscalation::requires_admin(
      r"reg add HKLM\SYSTEM\CurrentControlSet\Services\Spooler /v Start /d 2"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      r"reg delete HKEY_LOCAL_MACHINE\Software\Bad /f"
    ));
    assert!(PrivilegeEscalation::requires_admin("vssadmin list shadows"));
    assert!(PrivilegeEscalation::requires_admin(
      r"icacls C:\folder /grant Users:F"
    ));
    assert!(PrivilegeEscalation::requires_admin(r"takeown /f C:\folder"));
    assert!(PrivilegeEscalation::requires_admin("chkdsk C: /f"));
  }

  #[test]
  fn passes_windows_non_admin_commands() {
    assert!(!PrivilegeEscalation::requires_admin("ipconfig /all"));
    assert!(!PrivilegeEscalation::requires_admin(
      r"reg query HKCU\Software\Foo"
    ));
    assert!(!PrivilegeEscalation::requires_admin("ping example.com"));
    assert!(!PrivilegeEscalation::requires_admin("net use"));
    assert!(!PrivilegeEscalation::requires_admin("nslookup example.com"));
    // `scp`/`script` must not false-positive on the `sc` token match
    assert!(!PrivilegeEscalation::requires_admin("scp file host:/tmp/"));
  }

  #[test]
  fn passes_safe_commands() {
    assert!(!PrivilegeEscalation::requires_admin("echo hello"));
    assert!(!PrivilegeEscalation::requires_admin("ls -la"));
    assert!(!PrivilegeEscalation::requires_admin("rm /tmp/test.txt"));
    assert!(!PrivilegeEscalation::requires_admin(
      "defaults read com.apple.finder"
    ));
  }

  #[tokio::test]
  async fn execute_normal_echo() {
    let result = PrivilegeEscalation::execute_normal("echo hello").await;
    assert!(result.is_ok());
    let output = result.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("hello"));
  }

  /// Quoted payloads must reach cmd.exe verbatim (raw_arg), not re-escaped
  /// by CRT quoting rules — see the WR-01 / BatBadBut note in execute_normal.
  #[cfg(windows)]
  #[tokio::test]
  async fn execute_normal_preserves_quotes_on_windows() {
    let result = PrivilegeEscalation::execute_normal(r#"echo "fix applied""#).await;
    let output = result.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(
      output.stdout.contains("fix applied"),
      "quoted payload mangled: {:?}",
      output.stdout
    );
  }

  #[tokio::test]
  async fn execute_normal_failing_command() {
    // `false` has no Windows binary; `exit 1` fails identically under cmd /C.
    #[cfg(windows)]
    const FAILING: &str = "exit 1";
    #[cfg(not(windows))]
    const FAILING: &str = "false";

    let result = PrivilegeEscalation::execute_normal(FAILING).await;
    assert!(result.is_ok());
    let output = result.unwrap();
    assert_ne!(output.exit_code, 0);
  }

  #[test]
  fn quote_windows_argv_follows_msvc_rules_and_rejects_control_chars() {
    let simple = vec!["stop".to_string(), "Spooler".to_string()];
    assert_eq!(
      PrivilegeEscalation::quote_windows_argv(&simple).unwrap(),
      "stop Spooler"
    );

    let with_spaces_and_quotes = vec![
      r"C:\Program Files\App\".to_string(),
      r#"a "quoted" arg"#.to_string(),
      String::new(),
    ];
    assert_eq!(
      PrivilegeEscalation::quote_windows_argv(&with_spaces_and_quotes).unwrap(),
      r#""C:\Program Files\App\\" "a \"quoted\" arg" """#
    );

    assert!(PrivilegeEscalation::quote_windows_argv(&["ok\nbad".to_string()]).is_err());
    assert!(PrivilegeEscalation::quote_windows_argv(&["ok\0bad".to_string()]).is_err());
  }

  #[test]
  fn split_windows_command_line_preserves_backslashes_and_blocks_metachars() {
    let (prog, args) = PrivilegeEscalation::split_windows_command_line(
      r#"reg.exe add "HKLM\SOFTWARE\My App" /v Test /d "hello world" /f"#,
    )
    .unwrap();
    assert_eq!(prog, "reg.exe");
    assert_eq!(
      args,
      vec![
        "add",
        r"HKLM\SOFTWARE\My App",
        "/v",
        "Test",
        "/d",
        "hello world",
        "/f"
      ]
    );

    assert!(PrivilegeEscalation::split_windows_command_line("sc stop Spooler & calc.exe").is_err());
    assert!(PrivilegeEscalation::split_windows_command_line("sfc /scannow | more").is_err());
    assert!(PrivilegeEscalation::split_windows_command_line("netsh \"unterminated").is_err());
    assert!(PrivilegeEscalation::split_windows_command_line("   ").is_err());
  }

  #[test]
  fn split_windows_command_line_round_trips_quote_windows_argv_including_trailing_backslashes() {
    let original_args = vec![
      r"C:\Program Files\My App\".to_string(),
      r#"a "quoted" \path\\"#.to_string(),
      "/grant".to_string(),
      "Users:F".to_string(),
      String::new(),
    ];
    let quoted = PrivilegeEscalation::quote_windows_argv(&original_args).unwrap();
    let full = format!("icacls.exe {quoted}");
    let (prog, parsed) = PrivilegeEscalation::split_windows_command_line(&full).unwrap();
    assert_eq!(prog, "icacls.exe");
    assert_eq!(parsed, original_args);
  }

  #[test]
  fn validate_windows_elevated_program_blocks_bypasses_and_non_exe() {
    // Allowed forms
    assert!(PrivilegeEscalation::validate_windows_elevated_program_syntax("sc").is_ok());
    assert!(PrivilegeEscalation::validate_windows_elevated_program_syntax("sc.exe").is_ok());
    assert!(
      PrivilegeEscalation::validate_windows_elevated_program_syntax(
        r"C:\Windows\System32\netsh.exe"
      )
      .is_ok()
    );

    // Blocked bypasses: trailing dots, drive-relative, scripts, UNC, URIs, traversal
    for bad in [
      "cmd.exe.",
      "powershell.exe..",
      "C:cmd.exe",
      "C:sc.exe",
      "helper.bat",
      "helper.cmd",
      "script.vbs",
      "script.ps1",
      "shell.com",
      r"\\attacker\share\sc.exe",
      "file://C:/Windows/System32/sc.exe",
      "ms-msdt:foo",
      r"..\sc.exe",
      r"C:\Windows\System32\..\cmd.exe",
      r"C:\Windows\System32\tool.dll",
    ] {
      assert!(
        PrivilegeEscalation::validate_windows_elevated_program_syntax(bad).is_err(),
        "expected rejection for {bad}"
      );
    }
  }

  #[test]
  fn forbidden_elevated_programs_blocks_shells_and_allows_system_tools() {
    assert!(PrivilegeEscalation::is_forbidden_elevated_program("cmd"));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      r"C:\Windows\System32\cmd.exe"
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "cmd.exe."
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "C:cmd.exe"
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "PowerShell.EXE"
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program("pwsh"));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "rundll32.exe"
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "evil.bat"
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "evil.ps1"
    ));
    assert!(PrivilegeEscalation::is_forbidden_elevated_program(
      "/bin/sh"
    ));

    assert!(!PrivilegeEscalation::is_forbidden_elevated_program(
      "sc.exe"
    ));
    assert!(!PrivilegeEscalation::is_forbidden_elevated_program("netsh"));
    assert!(!PrivilegeEscalation::is_forbidden_elevated_program("sfc"));
    assert!(!PrivilegeEscalation::is_forbidden_elevated_program("dism"));
  }

  #[test]
  fn detects_macos_mutating_admin_commands_and_allows_readonly() {
    assert!(PrivilegeEscalation::requires_admin(
      "dscacheutil -flushcache"
    ));
    assert!(PrivilegeEscalation::requires_admin("mdutil -E /"));
    assert!(PrivilegeEscalation::requires_admin("mdutil -i on /"));
    assert!(PrivilegeEscalation::requires_admin("mdutil -aE /"));
    assert!(PrivilegeEscalation::requires_admin(
      "networksetup -setairportpower en0 off"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "networksetup -removepreferredwirelessnetwork en0 BadNet"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "diskutil repairVolume /"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "diskutil repairvolume /"
    ));
    assert!(PrivilegeEscalation::requires_admin("softwareupdate -i -a"));
    assert!(PrivilegeEscalation::requires_admin("softwareupdate -iA"));
    assert!(PrivilegeEscalation::requires_admin(
      "pmset -a displaysleep 10"
    ));
    assert!(PrivilegeEscalation::requires_admin("shutdown -r now"));
    assert!(PrivilegeEscalation::requires_admin("purge"));
    assert!(PrivilegeEscalation::requires_admin(
      "killall -HUP mDNSResponder"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "tmutil deletelocalsnapshots 2026-01-01-000000"
    ));

    // Read-only inspections must remain unelevated
    assert!(!PrivilegeEscalation::requires_admin("diskutil info disk0"));
    assert!(!PrivilegeEscalation::requires_admin("diskutil list"));
    assert!(!PrivilegeEscalation::requires_admin(
      "diskutil verifyVolume /"
    ));
    assert!(!PrivilegeEscalation::requires_admin("mdutil -s /"));
    assert!(!PrivilegeEscalation::requires_admin(
      "networksetup -listallhardwareports"
    ));
    assert!(!PrivilegeEscalation::requires_admin("pmset -g batt"));
    assert!(!PrivilegeEscalation::requires_admin("softwareupdate -l"));
  }

  #[test]
  fn split_posix_command_line_tokenizes_cleanly_and_blocks_metachars() {
    let (prog, args) = PrivilegeEscalation::split_posix_command_line(
      "sudo /usr/sbin/networksetup -setdnsservers 'Wi-Fi' 1.1.1.1 8.8.8.8",
    )
    .unwrap();
    assert_eq!(prog, "/usr/sbin/networksetup");
    assert_eq!(args, vec!["-setdnsservers", "Wi-Fi", "1.1.1.1", "8.8.8.8"]);

    for bad in [
      "mdutil -E /; id",
      "mdutil -E / && whoami",
      "mdutil -E $(whoami)",
      "mdutil -E ${HOME}",
      "mdutil -E `id`",
      "mdutil 'unterminated",
      "sudo -u root id",
      "sudo sudo mdutil -E /",
      "sudo",
      "   ",
    ] {
      assert!(
        PrivilegeEscalation::split_posix_command_line(bad).is_err(),
        "expected rejection for {bad}"
      );
    }
  }

  #[test]
  fn validate_macos_elevated_program_blocks_env_builtins_wrappers_and_untrusted_paths() {
    for ok in [
      "launchctl",
      "/bin/launchctl",
      "/usr/sbin/networksetup",
      "/usr/bin/dscacheutil",
      "/sbin/mount_apfs",
    ] {
      assert!(
        PrivilegeEscalation::validate_macos_elevated_program_syntax(ok).is_ok(),
        "expected allowed macOS program: {ok}"
      );
    }

    for bad in [
      "FOO=1",
      "PATH=/tmp",
      "eval",
      "exec",
      "command",
      "sudo",
      "/usr/bin/sudo",
      "/usr/bin/env",
      "/usr/bin/osascript",
      "/usr/bin/python3",
      "/bin/tcsh",
      "./evil",
      "../evil",
      "/tmp/evil",
      "/usr/local/bin/evil",
      "/usr/bin/../../tmp/evil",
      "-flag",
    ] {
      assert!(
        PrivilegeEscalation::validate_macos_elevated_program_syntax(bad).is_err(),
        "expected rejection for {bad}"
      );
    }
  }
}
