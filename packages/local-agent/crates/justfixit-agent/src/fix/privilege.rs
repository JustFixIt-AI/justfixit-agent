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
//! - **Linux:** When already running as `root` (e.g. under the systemd
//!   `justfixit-helper.service`), executes typed `(program, args)` directly.
//!   Otherwise invokes PolicyKit (`/usr/bin/pkexec`) on a canonicalized
//!   root-owned system binary with zero shell interpolation.
//! - **Other platforms:** Returns [`PrivilegeError::UnsupportedPlatform`]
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
  "pkexec",
  "doas",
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
  "busybox",
];

/// SIP-protected macOS system directories trusted for elevated binaries.
const MACOS_TRUSTED_BIN_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// Exact canonical SIP-protected path for Apple's Application Firewall CLI
/// (lives outside `/bin`..`/usr/sbin`; permitted ONLY by exact match, never by
/// opening `/usr/libexec/ApplicationFirewall/` broadly).
const MACOS_SOCKETFILTERFW_PATH: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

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

/// Maximum time (20 minutes) to wait for a one-shot elevated signed-package
/// child process (`--execute-signed-package`, e.g. `DISM /RestoreHealth` + `sfc`).
#[cfg(windows)]
const WINDOWS_SELF_ELEVATED_TIMEOUT_MS: u32 = 20 * 60 * 1000;

/// Maximum time (20 minutes) to wait for a one-shot elevated signed-package
/// child process on macOS.
#[cfg(target_os = "macos")]
const MACOS_SELF_ELEVATED_TIMEOUT_SECS: u64 = 20 * 60;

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
    let lower = command.to_ascii_lowercase();
    command.starts_with("sudo ")
      || lower.contains("systemsetup")
      || command.contains("defaults write /Library")
      || command.contains("pkill -")
      || lower.contains("dscl")
      || lower.contains("spctl")
      || lower.contains("csrutil")
      || Self::is_macos_admin_command(command)
      || Self::is_linux_admin_command(command)
      || Self::is_windows_admin_command(command)
  }

  /// Linux system utilities that require root / polkit (`pkexec`) privileges
  /// for mutating subcommands while keeping read-only inspections (`systemctl
  /// status`/`is-active`/`is-enabled`/`--failed`, `ip addr`/`route`, `lsblk`,
  /// `ss`) unelevated.
  fn is_linux_admin_command(command: &str) -> bool {
    let trimmed = command.trim_start();
    let mut tokens = trimmed.split_whitespace();
    let Some(first) = tokens.next() else {
      return false;
    };
    let base = first
      .rsplit('/')
      .next()
      .unwrap_or(first)
      .to_ascii_lowercase();
    let rest: Vec<&str> = tokens.collect();
    match base.as_str() {
      "shutdown" | "reboot" => true,
      "systemctl" => rest.iter().any(|t| {
        matches!(
          t.to_ascii_lowercase().as_str(),
          "start"
            | "stop"
            | "restart"
            | "reload"
            | "enable"
            | "disable"
            | "daemon-reload"
            | "reset-failed"
        )
      }),
      "apt" | "apt-get" | "dnf" | "yum" => rest.iter().any(|t| {
        matches!(
          t.to_ascii_lowercase().as_str(),
          "install"
            | "remove"
            | "purge"
            | "upgrade"
            | "dist-upgrade"
            | "autoremove"
            | "update"
            | "reinstall"
            | "clean"
        )
      }),
      "dpkg" => rest.iter().any(|t| {
        matches!(
          *t,
          "--configure" | "-i" | "--install" | "-r" | "--remove" | "-P" | "--purge"
        )
      }),
      "resolvectl" => rest.iter().any(|t| {
        matches!(
          t.to_ascii_lowercase().as_str(),
          "flush-caches" | "dns" | "revert" | "domain"
        )
      }),
      "systemd-resolve" => rest
        .iter()
        .any(|t| t.eq_ignore_ascii_case("--flush-caches")),
      "ip" => rest.iter().any(|t| {
        matches!(
          t.to_ascii_lowercase().as_str(),
          "set" | "add" | "del" | "delete" | "flush" | "up" | "down"
        )
      }),
      _ => false,
    }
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
    let base = first
      .rsplit('/')
      .next()
      .unwrap_or(first)
      .to_ascii_lowercase();
    let rest: Vec<&str> = tokens.collect();
    match base.as_str() {
      "shutdown" | "purge" | "lpadmin" => true,
      "launchctl" => rest.first().is_some_and(|sub| {
        matches!(
          sub.to_ascii_lowercase().as_str(),
          "kickstart"
            | "bootstrap"
            | "bootout"
            | "enable"
            | "disable"
            | "load"
            | "unload"
            | "start"
            | "stop"
            | "kill"
        )
      }),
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
          || *t == "--background-critical"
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
      "socketfilterfw" => rest
        .iter()
        .any(|t| t.to_ascii_lowercase().starts_with("--set")),
      "sntp" => rest
        .iter()
        .any(|t| matches!(t.to_ascii_lowercase().as_str(), "-s" | "-ss")),
      _ => false,
    }
  }

  /// Windows tools from the command whitelist (`config/security_policy.toml`
  /// `[windows].allowed`) that require elevation. Matches on the first token
  /// (case-insensitive, optional `.exe` suffix). `reg` is admin only when it
  /// targets the HKLM hive; `net` only for service control (`start`/`stop`).
  fn is_windows_admin_command(command: &str) -> bool {
    let trimmed = command.trim_start();
    let (first_owned, second_owned) = match Self::split_windows_command_line(trimmed) {
      Ok((prog, args)) => (prog, args.into_iter().next().unwrap_or_default()),
      Err(_) => {
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
          return false;
        };
        (
          first.trim_matches('"').to_string(),
          tokens.next().unwrap_or("").to_string(),
        )
      }
    };
    let base = first_owned
      .rsplit(['\\', '/'])
      .next()
      .unwrap_or(&first_owned);
    let mut name = base.to_ascii_lowercase();
    if name.ends_with(".exe") {
      name.truncate(name.len() - ".exe".len());
    }
    match name.as_str() {
      "sc" | "sfc" | "dism" | "netsh" | "vssadmin" | "chkdsk" | "chkntfs" | "icacls"
      | "takeown" | "mpcmdrun" | "officeclicktorun" => true,
      "reg" => {
        let upper = trimmed.to_ascii_uppercase();
        upper.contains("HKLM") || upper.contains("HKEY_LOCAL_MACHINE")
      }
      "net" => {
        second_owned.eq_ignore_ascii_case("start") || second_owned.eq_ignore_ascii_case("stop")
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
      let in_trusted_dir = trimmed == MACOS_SOCKETFILTERFW_PATH
        || MACOS_TRUSTED_BIN_DIRS.iter().any(|dir| {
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
  /// directories (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`) or the exact
  /// canonical Apple Application Firewall binary path
  /// (`/usr/libexec/ApplicationFirewall/socketfilterfw`), failing closed on
  /// miss, symlinks, or non-regular files. Eliminates `/bin/sh` builtins, env
  /// assignments, and `PATH` hijacking in one step.
  #[cfg(target_os = "macos")]
  fn resolve_macos_system_program(program: &str) -> Result<String, PrivilegeError> {
    let validated = Self::validate_macos_elevated_program_syntax(program)?;
    let candidates: Vec<std::path::PathBuf> = if validated.starts_with('/') {
      vec![std::path::PathBuf::from(&validated)]
    } else if validated.eq_ignore_ascii_case("socketfilterfw") {
      vec![std::path::PathBuf::from(MACOS_SOCKETFILTERFW_PATH)]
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
  pub async fn execute_argv_with_admin(
    program: &str,
    args: &[String],
    description: &str,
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

    if Self::is_process_elevated() {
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
    let prompt_text = Self::build_macos_osascript_prompt(description);
    let script = format!(
      r#"do shell script "{applescript_safe}" with prompt "{prompt_text}" with administrator privileges"#
    );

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

  /// Returns `true` if `program` names a shell, script host, versioned
  /// interpreter (e.g., `python3.12`, `perl5.38`, `ruby3.2`, `php8.3`,
  /// `lua5.4`, `busybox`), or Windows shell-associated script extension that
  /// must never be elevated.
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
    if FORBIDDEN_ELEVATED_PROGRAMS.contains(&stem) {
      return true;
    }
    // Strip trailing version suffixes (e.g., `python3.12` -> `python`, `bash5` -> `bash`)
    // so canonicalizing `/usr/bin/python3` -> `/usr/bin/python3.12` cannot bypass the denylist.
    let unversioned = stem.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !unversioned.is_empty() && FORBIDDEN_ELEVATED_PROGRAMS.contains(&unversioned) {
      return true;
    }
    const VERSIONED_INTERPRETER_PREFIXES: &[&str] =
      &["python", "perl", "ruby", "php", "lua", "busybox"];
    VERSIONED_INTERPRETER_PREFIXES.iter().any(|prefix| {
      stem.strip_prefix(prefix).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit() || c == '.' || c == '-')
      })
    })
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

  /// Parse a Windows Defender platform version directory name (e.g.
  /// `4.18.24090.11-0`) into a numeric comparison key so version selection is
  /// never fooled by lexicographical ordering (`4.18.9` vs `4.18.10`) or
  /// non-version directory names.
  #[cfg(any(windows, test))]
  pub(crate) fn parse_defender_platform_version(name: &str) -> Option<Vec<u64>> {
    if name.is_empty() || name.len() > 64 {
      return None;
    }
    let mut parts = Vec::new();
    for seg in name.split(['.', '-']) {
      if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
      }
      parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.len() < 3 {
      return None;
    }
    Some(parts)
  }

  /// Select the highest-versioned `MpCmdRun.exe` under a Defender `Platform`
  /// directory (e.g. `%ProgramData%\Microsoft\Windows Defender\Platform`),
  /// rejecting symlinks/reparse points on both the version directory and the
  /// binary itself. Cross-platform for unit testing.
  #[cfg(any(windows, test))]
  pub(crate) fn select_newest_defender_platform_binary(
    platform_root: &std::path::Path,
  ) -> Option<std::path::PathBuf> {
    let entries = std::fs::read_dir(platform_root).ok()?;
    let mut best: Option<(Vec<u64>, std::path::PathBuf)> = None;
    for entry in entries.flatten() {
      let dir_path = entry.path();
      let fname = entry.file_name();
      let Some(name_str) = fname.to_str() else {
        continue;
      };
      let Some(ver) = Self::parse_defender_platform_version(name_str) else {
        continue;
      };
      let Ok(dir_meta) = std::fs::symlink_metadata(&dir_path) else {
        continue;
      };
      if !dir_meta.file_type().is_dir() || Self::is_symlink_or_reparse_meta(&dir_meta) {
        continue;
      }
      let candidate = dir_path.join("MpCmdRun.exe");
      let Ok(file_meta) = std::fs::symlink_metadata(&candidate) else {
        continue;
      };
      if !file_meta.file_type().is_file() || Self::is_symlink_or_reparse_meta(&file_meta) {
        continue;
      }
      if best.as_ref().is_none_or(|(best_ver, _)| ver > *best_ver) {
        best = Some((ver, candidate));
      }
    }
    best.map(|(_, p)| p)
  }

  #[cfg(any(windows, target_os = "macos", test))]
  fn is_symlink_or_reparse_meta(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
      return true;
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return true;
      }
    }
    false
  }

  /// Verify that `path` is absolute and EVERY directory component from the
  /// filesystem root through `path` itself is a real non-reparse directory (no
  /// NTFS junctions or symlinks anywhere in the ancestor chain).
  #[cfg(any(windows, target_os = "macos", test))]
  pub(crate) fn verify_non_reparse_directory_chain(path: &std::path::Path) -> bool {
    use std::path::{Component, PathBuf};
    if !path.is_absolute()
      || path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
      return false;
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
      cur.push(comp.as_os_str());
      if matches!(comp, Component::Prefix(_)) {
        continue;
      }
      let Ok(meta) = std::fs::symlink_metadata(&cur) else {
        return false;
      };
      if !meta.file_type().is_dir() || Self::is_symlink_or_reparse_meta(&meta) {
        return false;
      }
    }
    !cur.as_os_str().is_empty()
  }

  /// Verify every directory component from `root` through `rel_segments` is a
  /// real non-reparse directory, then verify `exe_name` is a regular non-reparse
  /// file inside the leaf directory.
  #[cfg(windows)]
  fn verify_trusted_subpath(
    root: &std::path::Path,
    rel_segments: &[&str],
    exe_name: &str,
  ) -> Option<std::path::PathBuf> {
    if !Self::verify_non_reparse_directory_chain(root) {
      return None;
    }
    let mut cur = root.to_path_buf();
    for seg in rel_segments {
      cur.push(seg);
      let meta = std::fs::symlink_metadata(&cur).ok()?;
      if !meta.file_type().is_dir() || Self::is_symlink_or_reparse_meta(&meta) {
        return None;
      }
    }
    cur.push(exe_name);
    let file_meta = std::fs::symlink_metadata(&cur).ok()?;
    if !file_meta.file_type().is_file() || Self::is_symlink_or_reparse_meta(&file_meta) {
      return None;
    }
    Some(cur)
  }

  /// Query an authoritative OS directory via Win32 `SHGetKnownFolderPath`
  /// (ignoring mutable process environment variables like `%ProgramData%`,
  /// `%ProgramFiles%`, and `%SystemRoot%`), and verify the entire ancestor
  /// directory chain is free of symlinks/reparse points.
  #[cfg(windows)]
  #[allow(unsafe_code)]
  fn known_windows_folder(folder_id: &windows::core::GUID) -> Option<std::path::PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    use windows::core::PWSTR;

    struct CoTaskMemGuard(PWSTR);
    impl Drop for CoTaskMemGuard {
      fn drop(&mut self) {
        if !self.0.is_null() {
          // SAFETY: pointer was allocated by `SHGetKnownFolderPath` via COM task allocator.
          unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
        }
      }
    }

    // SAFETY: `folder_id` points to a valid static `KNOWNFOLDERID` GUID and
    // `None` requests the default machine/process token.
    let pwstr = unsafe { SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) }.ok()?;
    let _guard = CoTaskMemGuard(pwstr);
    // SAFETY: `SHGetKnownFolderPath` returns a valid NUL-terminated UTF-16 string on `Ok`.
    let path_str = unsafe { pwstr.to_string() }.ok()?;
    let b = path_str.as_bytes();
    if b.len() < 3
      || !b[0].is_ascii_alphabetic()
      || b[1] != b':'
      || b[2] != b'\\'
      || path_str.contains("..")
    {
      return None;
    }
    let path = std::path::PathBuf::from(path_str);
    Self::verify_non_reparse_directory_chain(&path).then_some(path)
  }

  /// Resolve the authoritative Windows installation directory (typically
  /// `C:\Windows`) via Win32 `SHGetKnownFolderPath(FOLDERID_Windows)`, refusing
  /// mutable `%SystemRoot%` env-var overrides and reparse-point ancestors.
  #[cfg(windows)]
  pub(crate) fn verified_windows_root_dir() -> Result<std::path::PathBuf, String> {
    use windows::Win32::UI::Shell::FOLDERID_Windows;
    Self::known_windows_folder(&FOLDERID_Windows)
      .ok_or_else(|| "failed to resolve verified Windows directory via SHGetKnownFolderPath".into())
  }

  /// Resolve the authoritative Windows `ProgramData` directory via Win32
  /// `SHGetKnownFolderPath(FOLDERID_ProgramData)` (ignoring mutable env vars).
  #[cfg(windows)]
  pub(crate) fn verified_windows_program_data_dir() -> Result<std::path::PathBuf, String> {
    use windows::Win32::UI::Shell::FOLDERID_ProgramData;
    Self::known_windows_folder(&FOLDERID_ProgramData).ok_or_else(|| {
      "failed to resolve verified Windows ProgramData directory via SHGetKnownFolderPath".into()
    })
  }

  /// Explicit trusted non-System32 Windows binaries resolved strictly from
  /// authoritative Win32 Known Folders (`FOLDERID_ProgramData`,
  /// `FOLDERID_ProgramFiles`, `FOLDERID_ProgramFilesX86`) — never mutable env
  /// vars, `PATH`, or CWD.
  #[cfg(windows)]
  fn resolve_trusted_program_files_binary(stem_lower: &str) -> Option<std::path::PathBuf> {
    use windows::Win32::UI::Shell::{
      FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86,
    };

    match stem_lower {
      "mpcmdrun" => {
        // 1. Prefer the newest Defender Platform update under FOLDERID_ProgramData.
        if let Some(program_data) = Self::known_windows_folder(&FOLDERID_ProgramData) {
          let mut cur = program_data;
          let mut ok = true;
          for seg in ["Microsoft", "Windows Defender", "Platform"] {
            cur.push(seg);
            if !std::fs::symlink_metadata(&cur)
              .is_ok_and(|m| m.file_type().is_dir() && !Self::is_symlink_or_reparse_meta(&m))
            {
              ok = false;
              break;
            }
          }
          if ok && let Some(found) = Self::select_newest_defender_platform_binary(&cur) {
            return Some(found);
          }
        }
        // 2. Fall back to the inbox Defender path under FOLDERID_ProgramFiles.
        Self::known_windows_folder(&FOLDERID_ProgramFiles)
          .and_then(|pf| Self::verify_trusted_subpath(&pf, &["Windows Defender"], "MpCmdRun.exe"))
      }
      "officeclicktorun" => {
        for folder_id in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86] {
          if let Some(pf) = Self::known_windows_folder(folder_id)
            && let Some(found) = Self::verify_trusted_subpath(
              &pf,
              &["Common Files", "Microsoft Shared", "ClickToRun"],
              "OfficeClickToRun.exe",
            )
          {
            return Some(found);
          }
        }
        None
      }
      _ => None,
    }
  }

  /// Resolve the authoritative `System32` directory via Win32
  /// `SHGetKnownFolderPath(FOLDERID_System)` with full non-reparse ancestor
  /// verification.
  #[cfg(windows)]
  pub(crate) fn verified_windows_system32_dir() -> Result<std::path::PathBuf, PrivilegeError> {
    use windows::Win32::UI::Shell::FOLDERID_System;
    Self::known_windows_folder(&FOLDERID_System).ok_or_else(|| {
      PrivilegeError::ExecutionFailed(
        "failed to resolve verified Windows System32 directory via SHGetKnownFolderPath".into(),
      )
    })
  }

  /// Resolve and verify a Windows elevated executable path, returning
  /// `(resolved_exe_path, system32_working_dir)`.
  ///
  /// - Bare program names MUST resolve either through the explicit trusted
  ///   Program Files / ProgramData binary registry (`MpCmdRun.exe`,
  ///   `OfficeClickToRun.exe`) or to an existing non-reparse `.exe` inside
  ///   `FOLDERID_System` (`System32`) — fails closed otherwise (never falls
  ///   back to mutable env vars, `PATH`, CWD, or `HKCU\App Paths`).
  /// - Absolute paths MUST be drive-rooted `.exe` regular non-reparse files
  ///   whose entire ancestor directory chain is non-reparse.
  #[cfg(windows)]
  pub(crate) fn resolve_windows_system_program(
    program: &str,
  ) -> Result<(String, String), PrivilegeError> {
    let validated = Self::validate_windows_elevated_program_syntax(program)?;
    let sys32 = Self::verified_windows_system32_dir()?;
    let candidate = if validated.contains('\\') || validated.contains('/') {
      let p = std::path::PathBuf::from(&validated);
      let Some(parent) = p.parent() else {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "elevated Windows binary has no parent directory: {}",
          p.display()
        )));
      };
      if !Self::verify_non_reparse_directory_chain(parent) {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "refusing elevated Windows binary with symlink/reparse ancestor: {}",
          p.display()
        )));
      }
      p
    } else {
      let lower = validated.to_ascii_lowercase();
      let stem_lower = lower.strip_suffix(".exe").unwrap_or(&lower);
      if matches!(stem_lower, "mpcmdrun" | "officeclicktorun") {
        Self::resolve_trusted_program_files_binary(stem_lower).ok_or_else(|| {
          PrivilegeError::ExecutionFailed(format!(
            "trusted Windows binary '{validated}' not found in verified Program Files / ProgramData location"
          ))
        })?
      } else {
        let file_name = if lower.ends_with(".exe") {
          validated
        } else {
          format!("{validated}.exe")
        };
        sys32.join(file_name)
      }
    };

    let meta = std::fs::symlink_metadata(&candidate).map_err(|_| {
      PrivilegeError::ExecutionFailed(format!(
        "elevated Windows binary not found in trusted location: {}",
        candidate.display()
      ))
    })?;
    if !meta.file_type().is_file() || Self::is_symlink_or_reparse_meta(&meta) {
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
    Self::run_windows_uac_process(
      resolved_program,
      params_str,
      sys32_dir,
      WINDOWS_UAC_WAIT_TIMEOUT_MS,
      "elevated Windows command",
    )
    .await
  }

  /// Trigger an explicit interactive Windows UAC authorization prompt without
  /// mutating OS state by launching the verified `justfixit-agent --version`
  /// binary via `ShellExecuteExW("runas")`.
  #[cfg(windows)]
  pub(crate) async fn run_windows_uac_prompt_version(
    verified_exe: std::path::PathBuf,
    working_dir: std::path::PathBuf,
  ) -> Result<(), PrivilegeError> {
    let params_str = Self::quote_windows_argv(&["--version".to_string()])?;
    let _ = Self::run_windows_uac_process(
      verified_exe.to_string_lossy().into_owned(),
      params_str,
      working_dir.to_string_lossy().into_owned(),
      WINDOWS_UAC_WAIT_TIMEOUT_MS,
      "Tier-3 authorization prompt",
    )
    .await?;
    Ok(())
  }

  /// Shared Win32 `ShellExecuteExW("runas")` launcher with STA COM
  /// initialization, bounded wait timeout, best-effort timeout termination, and
  /// RAII handle cleanup.
  #[cfg(windows)]
  #[allow(unsafe_code)]
  async fn run_windows_uac_process(
    resolved_exe: String,
    params_str: String,
    working_dir: String,
    timeout_ms: u32,
    label: &'static str,
  ) -> Result<CommandOutput, PrivilegeError> {
    tokio::task::spawn_blocking(move || {
      use windows::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
      };
      use windows::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
      };
      use windows::Win32::System::Threading::{
        GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
      };
      use windows::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
      };
      use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
      use windows::core::PCWSTR;

      struct ComGuard(bool);
      impl Drop for ComGuard {
        fn drop(&mut self) {
          if self.0 {
            // SAFETY: balanced with successful `CoInitializeEx` on this worker thread.
            unsafe { CoUninitialize() };
          }
        }
      }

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

      // Per Microsoft docs, initialize STA COM on the worker thread before ShellExecuteExW.
      // SAFETY: `CoInitializeEx` with `None` reserved pointer is valid on any thread.
      let com_init =
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
      let _com_guard = ComGuard(com_init.is_ok());

      let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
      let file_w: Vec<u16> = resolved_exe
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
      let params_w: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
      let dir_w: Vec<u16> = working_dir
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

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

      // SAFETY: all wide buffers (`verb_w`, `file_w`, `params_w`, `dir_w`) are
      // NUL-terminated and live for the entire `ShellExecuteExW` call.
      if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
        if err.code() == ERROR_CANCELLED.to_hresult() {
          return Err(PrivilegeError::UserCancelled);
        }
        return Err(PrivilegeError::ExecutionFailed(format!(
          "Windows UAC launch failed ({label}): {err}"
        )));
      }

      if sei.hProcess.is_invalid() {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "Windows UAC launch did not return a process handle ({label})"
        )));
      }
      let _proc_guard = HandleGuard(sei.hProcess);

      // SAFETY: `sei.hProcess` is a valid process handle owned by `_proc_guard`.
      let wait = unsafe { WaitForSingleObject(sei.hProcess, timeout_ms) };
      if wait == WAIT_TIMEOUT {
        // Best-effort termination (may return ACCESS_DENIED from unelevated caller).
        // SAFETY: `sei.hProcess` is a valid open process handle.
        let _ = unsafe { TerminateProcess(sei.hProcess, 1) };
        return Err(PrivilegeError::ExecutionFailed(format!(
          "{label} timed out"
        )));
      }
      if wait != WAIT_OBJECT_0 {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "waiting on {label} failed (wait={})",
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
          "{label} exited with code {raw_code}"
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

  /// Build a sanitized macOS `osascript` administrator prompt string without
  /// control chars, quotes, backslashes, or Unicode line/paragraph separators,
  /// avoiding duplicate `"JustFixIt:"` prefixes on empty descriptions.
  pub(crate) fn build_macos_osascript_prompt(description: &str) -> String {
    let cleaned: String = description
      .chars()
      .filter(|c| !c.is_control() && !matches!(*c, '"' | '\\' | '\u{2028}' | '\u{2029}'))
      .take(140)
      .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
      "JustFixIt needs administrator privileges to apply this repair.".to_string()
    } else if trimmed.to_ascii_lowercase().starts_with("justfixit") {
      trimmed.to_string()
    } else {
      format!("JustFixIt: {trimmed}")
    }
  }

  /// Validate a Linux elevated program argument fail-closed before resolving it
  /// on disk (cross-platform so unit tests run on macOS/Windows too).
  ///
  /// Rejects empty strings, whitespace, control characters, path traversal
  /// (`..`), leading `-`, `=`, `/` inside relative names, and forbidden shells
  /// or privilege wrappers (`FORBIDDEN_ELEVATED_PROGRAMS`).
  pub(crate) fn validate_linux_elevated_program_syntax(
    program: &str,
  ) -> Result<(), PrivilegeError> {
    if program.is_empty()
      || program
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\0' | '\r' | '\n'))
    {
      return Err(PrivilegeError::ExecutionFailed(
        "elevated program contains forbidden control character or whitespace".into(),
      ));
    }
    if program.starts_with('-') || program.contains('=') || program.contains("..") {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refused unsafe elevated program syntax: {program}"
      )));
    }
    if !program.starts_with('/') && (program.contains('/') || program.contains('\\')) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refused relative path in elevated program: {program}"
      )));
    }
    if Self::is_forbidden_elevated_program(program) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refused to elevate forbidden shell or script host: {program}"
      )));
    }
    Ok(())
  }

  /// Verify that a canonical Linux binary path sits directly inside a trusted
  /// single-level system bin directory (`/usr/bin`, `/bin`, `/usr/sbin`,
  /// `/sbin`) with no nested subdirectories (`!leaf.contains('/')`).
  #[cfg(any(target_os = "linux", test))]
  pub(crate) fn is_trusted_linux_single_level_system_path(canonical: &str) -> bool {
    const LINUX_TRUSTED_BIN_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
    LINUX_TRUSTED_BIN_DIRS.iter().any(|dir| {
      canonical
        .strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains('/'))
    })
  }

  /// Verify on Unix that `path` is a regular, non-symlink file owned by `root`
  /// (`uid == 0`) with neither group nor world write bits (`(mode & 0o022) == 0`).
  #[cfg(unix)]
  pub(crate) fn verify_root_owned_non_writable_file(
    path: &std::path::Path,
  ) -> Result<(), PrivilegeError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
      PrivilegeError::ExecutionFailed(format!(
        "failed to inspect elevated binary {}: {e}",
        path.display()
      ))
    })?;
    if meta.file_type().is_symlink() {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing symlinked elevated binary: {}",
        path.display()
      )));
    }
    if !meta.file_type().is_file() {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing non-regular elevated binary: {}",
        path.display()
      )));
    }
    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing elevated binary not owned by root or group/world-writable (uid={}, mode={:#o}): {}",
        meta.uid(),
        meta.mode() & 0o7777,
        path.display()
      )));
    }
    Ok(())
  }

  /// Resolve the first candidate `pkexec` binary path that is a non-symlink
  /// regular file owned by `root` with `(mode & 0o022) == 0`.
  #[cfg(unix)]
  pub(crate) fn resolve_verified_pkexec_binary(candidates: &[&str]) -> Option<String> {
    candidates.iter().find_map(|p| {
      let path = std::path::Path::new(p);
      Self::verify_root_owned_non_writable_file(path)
        .ok()
        .map(|()| (*p).to_string())
    })
  }

  /// Execute a typed `(program, args)` command with admin privileges on Linux
  /// via PolicyKit (`pkexec`) with zero shell interpolation.
  #[cfg(target_os = "linux")]
  pub async fn execute_argv_with_admin(
    program: &str,
    args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Self::validate_linux_elevated_program_syntax(program)?;
    if args
      .iter()
      .any(|a| a.chars().any(|c| matches!(c, '\0' | '\r' | '\n')))
    {
      return Err(PrivilegeError::ExecutionFailed(
        "elevated argument contains forbidden control character".into(),
      ));
    }

    let resolved_program = Self::resolve_linux_system_program(program)?;

    if Self::is_process_elevated() {
      let output = tokio::process::Command::new(&resolved_program)
        .args(args)
        .kill_on_drop(true)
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

    let pkexec = Self::resolve_verified_pkexec_binary(&["/usr/bin/pkexec", "/bin/pkexec"])
      .ok_or(PrivilegeError::UnsupportedPlatform)?;

    // Note: PolicyKit's `pkexec` does NOT accept `--` as an option delimiter;
    // `resolved_program` is guaranteed to be a canonical absolute path starting
    // with `/`, so `pkexec` never parses it as a flag.
    let output = tokio::process::Command::new(&pkexec)
      .arg(&resolved_program)
      .args(args)
      .kill_on_drop(true)
      .output()
      .await?;

    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
      // pkexec returns 126 when the user dismisses the polkit auth dialog.
      if exit_code == 126 || stderr.contains("dismissed") || stderr.contains("Request dismissed") {
        return Err(PrivilegeError::UserCancelled);
      }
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

  /// Resolve a Linux system binary against standard root-owned system dirs.
  ///
  /// Canonicalizes on BOTH absolute and relative branches, enforces trusted
  /// single-level system bin directories (`!leaf.contains('/')`), verifies
  /// `uid == 0` and `(mode & 0o022) == 0`, and re-verifies
  /// `!is_forbidden_elevated_program` on the canonical target to block
  /// symlink-to-interpreter bypasses.
  #[cfg(target_os = "linux")]
  fn resolve_linux_system_program(program: &str) -> Result<String, PrivilegeError> {
    Self::validate_linux_elevated_program_syntax(program)?;

    let candidate_path = if program.starts_with('/') {
      let path = std::path::PathBuf::from(program);
      if !path.is_file() {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "system binary not found: {program}"
        )));
      }
      path
    } else {
      let mut found = None;
      for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let candidate = std::path::Path::new(dir).join(program);
        if candidate.is_file() {
          found = Some(candidate);
          break;
        }
      }
      found.ok_or_else(|| {
        PrivilegeError::ExecutionFailed(format!(
          "system binary not found in standard directories: {program}"
        ))
      })?
    };

    let canonical = candidate_path.canonicalize().map_err(|e| {
      PrivilegeError::ExecutionFailed(format!("failed to resolve system binary {program}: {e}"))
    })?;
    let s = canonical.to_string_lossy().to_string();
    if !Self::is_trusted_linux_single_level_system_path(&s) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refused to elevate binary outside single-level system directories: {s}"
      )));
    }
    Self::verify_root_owned_non_writable_file(&canonical)?;
    if Self::is_forbidden_elevated_program(&s) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refused to elevate symlink resolving to forbidden shell or interpreter: {s}"
      )));
    }
    Ok(s)
  }

  /// Execute a typed `(program, args)` command with admin privileges (unsupported OS stub).
  #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
  #[allow(dead_code)]
  pub async fn execute_argv_with_admin(
    _program: &str,
    _args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Err(PrivilegeError::UnsupportedPlatform)
  }

  /// Cross-platform check for whether the current process already holds
  /// administrator / root privileges.
  pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
      Self::is_elevated()
    }
    #[cfg(unix)]
    {
      #[allow(unsafe_code)]
      // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
      let euid = unsafe { libc::geteuid() };
      euid == 0
    }
    #[cfg(not(any(windows, unix)))]
    {
      false
    }
  }

  /// Returns `true` iff `path` names the `justfixit-agent` binary itself (not
  /// an integration test harness or downstream embedding executable).
  pub(crate) fn is_agent_self_executable(path: &std::path::Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
      return false;
    };
    #[cfg(windows)]
    {
      stem.eq_ignore_ascii_case("justfixit-agent")
    }
    #[cfg(not(windows))]
    {
      stem == "justfixit-agent"
    }
  }

  /// Validate a `sha256:<64 lowercase hex>` content-hash string.
  pub(crate) fn is_valid_sha256_content_hash(raw: &str) -> bool {
    raw.strip_prefix("sha256:").is_some_and(|hex| {
      hex.len() == 64
        && hex
          .bytes()
          .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
  }

  /// Parse and validate a strictly ascending, bounded comma-separated list of
  /// 1-based step indices (`1..=64` entries, digits and commas only).
  pub fn parse_steps_csv(raw: &str) -> Result<Vec<usize>, String> {
    if raw.is_empty() || raw.len() > 256 {
      return Err("invalid --steps list: empty or exceeds 256 characters".into());
    }
    if !raw.bytes().all(|b| b.is_ascii_digit() || b == b',') {
      return Err("invalid --steps list: only ASCII digits and commas are allowed".into());
    }
    let mut out = Vec::new();
    let mut prev = 0usize;
    for part in raw.split(',') {
      if part.is_empty() || part.len() > 5 {
        return Err(format!("invalid step index token '{part}' in --steps"));
      }
      let idx: usize = part
        .parse()
        .map_err(|_| format!("invalid step index '{part}' in --steps"))?;
      if idx == 0 || idx <= prev {
        return Err(format!(
          "--steps indices must be >= 1 and strictly ascending (got '{raw}')"
        ));
      }
      prev = idx;
      out.push(idx);
      if out.len() > 64 {
        return Err("--steps exceeds maximum of 64 step indices".into());
      }
    }
    if out.is_empty() {
      return Err("--steps must contain at least one step index".into());
    }
    Ok(out)
  }

  /// Return the canonical OS SID string (`S-1-5-...`) for the current Windows process user.
  #[cfg(windows)]
  pub fn current_user_sid() -> Result<String, String> {
    crate::comms::ipc_server::current_user_sid_string_for_helper().map_err(|e| e.to_string())
  }

  /// Validate arguments passed to [`Self::execute_self_elevated`].
  ///
  /// Permits ONLY the exact Phase 1A/1B signed-package CLI shape:
  /// `--execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <out> --consent-grant-file <grant> [--steps <1,2,3>] [--backup-scope <scope>]`.
  ///
  /// Rejects arbitrary flags, control characters, relative/UNC/drive-relative
  /// paths, `..` traversal components, malformed content hashes, non-`.json`
  /// result/consent outputs, malformed `--steps` masks, invalid `--backup-scope`
  /// values, and colliding input/output paths.
  pub(crate) fn validate_self_elevated_args(args: &[String]) -> Result<(), PrivilegeError> {
    let base_ok = args.len() >= 8
      && args[0] == "--execute-signed-package"
      && args[2] == "--expected-content-hash"
      && args[4] == "--result-out"
      && args[6] == "--consent-grant-file";
    let (steps_arg, scope_arg) = if !base_ok {
      return Err(PrivilegeError::ExecutionFailed(
        "self-elevation only permits --execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <out> --consent-grant-file <grant> [--steps <csv>] [--backup-scope <scope>]"
          .into(),
      ));
    } else {
      match args.len() {
        8 => (None, None),
        10 if args[8] == "--steps" => (Some(&args[9]), None),
        10 if args[8] == "--backup-scope" => (None, Some(&args[9])),
        12 if args[8] == "--steps" && args[10] == "--backup-scope" => {
          (Some(&args[9]), Some(&args[11]))
        }
        _ => {
          return Err(PrivilegeError::ExecutionFailed(
            "self-elevation only permits --execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <out> --consent-grant-file <grant> [--steps <csv>] [--backup-scope <scope>]"
              .into(),
          ));
        }
      }
    };
    if let Some(raw_steps) = steps_arg {
      Self::parse_steps_csv(raw_steps).map_err(PrivilegeError::ExecutionFailed)?;
    }
    if let Some(raw_scope) = scope_arg {
      crate::agent::snapshot::BackupScope::parse_strict(raw_scope)
        .map_err(PrivilegeError::ExecutionFailed)?;
    }

    if !Self::is_valid_sha256_content_hash(&args[3]) {
      return Err(PrivilegeError::ExecutionFailed(
        "invalid --expected-content-hash (expected sha256:<64 lowercase hex>)".into(),
      ));
    }

    for (label, raw) in [
      ("package path", &args[1]),
      ("result path", &args[5]),
      ("consent grant path", &args[7]),
    ] {
      if raw.is_empty()
        || raw.chars().any(char::is_control)
        || raw.starts_with('-')
        || raw.starts_with(r"\\")
        || raw.starts_with("//")
        || raw.contains("..")
      {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "invalid {label} for self-elevation: {raw}"
        )));
      }
      let is_unix_abs = raw.starts_with('/');
      let b = raw.as_bytes();
      let is_win_drive_abs = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
        && !raw[2..].contains(':');
      if !is_unix_abs && !is_win_drive_abs {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "self-elevation {label} must be an absolute path: {raw}"
        )));
      }
      #[cfg(windows)]
      if !is_win_drive_abs {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "Windows self-elevation {label} must be drive-rooted: {raw}"
        )));
      }
      #[cfg(unix)]
      if !is_unix_abs {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "Unix self-elevation {label} must be rooted at '/': {raw}"
        )));
      }
    }

    if !args[5].to_ascii_lowercase().ends_with(".json") {
      return Err(PrivilegeError::ExecutionFailed(
        "self-elevation result path must end with .json".into(),
      ));
    }
    if !args[7].to_ascii_lowercase().ends_with(".json") {
      return Err(PrivilegeError::ExecutionFailed(
        "self-elevation consent grant path must end with .json".into(),
      ));
    }

    let norm = |s: &str| {
      if cfg!(windows) {
        s.replace('/', "\\").to_ascii_lowercase()
      } else {
        s.to_string()
      }
    };
    let p_pkg = norm(&args[1]);
    let p_out = norm(&args[5]);
    let p_grant = norm(&args[7]);
    if p_pkg == p_out || p_pkg == p_grant || p_out == p_grant {
      return Err(PrivilegeError::ExecutionFailed(
        "self-elevation package, result output, and consent grant paths must all differ".into(),
      ));
    }
    if std::path::Path::new(&p_out).parent() != std::path::Path::new(&p_grant).parent() {
      return Err(PrivilegeError::ExecutionFailed(
        "self-elevation consent grant file must reside in the same staging directory as --result-out"
          .into(),
      ));
    }

    Ok(())
  }

  /// Verify that a release-build Windows binary resides under an authoritative,
  /// admin-owned Program Files directory (`FOLDERID_ProgramFiles` or
  /// `FOLDERID_ProgramFilesX86`), preventing DLL hijacking or running-exe
  /// rename swaps from user-writable `%LOCALAPPDATA%` installs.
  #[cfg(all(windows, not(any(debug_assertions, test))))]
  fn verify_windows_trusted_install_location(
    exe_path: &std::path::Path,
  ) -> Result<(), PrivilegeError> {
    use windows::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86};

    let exe_norm = exe_path
      .to_string_lossy()
      .replace('/', "\\")
      .to_ascii_lowercase();
    for folder_id in [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86] {
      if let Some(pf) = Self::known_windows_folder(folder_id) {
        let mut prefix = pf.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        if !prefix.ends_with('\\') {
          prefix.push('\\');
        }
        if exe_norm.starts_with(&prefix) {
          return Ok(());
        }
      }
    }
    Err(PrivilegeError::ExecutionFailed(format!(
      "refusing release self-elevation outside verified Program Files directory: {}",
      exe_path.display()
    )))
  }

  /// Verify that a release-build macOS binary and every ancestor directory from
  /// `/` through its parent are root-owned (`uid == 0`) and not group/world
  /// writable (`mode & 0o022 == 0`), allowing stock macOS `/Applications`
  /// (`root:admin`, gid `80`, not world-writable) while keeping strict
  /// `uid == 0 && (mode & 0o022) == 0` on the app bundle and binary itself.
  #[cfg(all(target_os = "macos", not(any(debug_assertions, test))))]
  fn verify_macos_trusted_install_location(
    exe_path: &std::path::Path,
  ) -> Result<(), PrivilegeError> {
    use std::os::unix::fs::MetadataExt;
    const MACOS_ADMIN_GID: u32 = 80;

    let exe_meta = std::fs::symlink_metadata(exe_path).map_err(|e| {
      PrivilegeError::ExecutionFailed(format!(
        "cannot stat executable '{}': {e}",
        exe_path.display()
      ))
    })?;
    if exe_meta.uid() != 0 || (exe_meta.mode() & 0o022) != 0 {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing release self-elevation of non-root-owned or writable executable: {}",
        exe_path.display()
      )));
    }
    let mut cur = std::path::PathBuf::new();
    for comp in exe_path.parent().into_iter().flat_map(|p| p.components()) {
      cur.push(comp.as_os_str());
      let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
        PrivilegeError::ExecutionFailed(format!(
          "cannot stat executable ancestor '{}': {e}",
          cur.display()
        ))
      })?;
      let is_stock_applications = cur == std::path::Path::new("/Applications")
        && meta.uid() == 0
        && meta.gid() == MACOS_ADMIN_GID
        && (meta.mode() & 0o002) == 0;
      if !is_stock_applications && (meta.uid() != 0 || (meta.mode() & 0o022) != 0) {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "refusing release self-elevation with non-root or group/world-writable ancestor: {}",
          cur.display()
        )));
      }
    }
    Ok(())
  }

  /// Pre-check whether `raw_exe` is eligible for one-shot self-elevation
  /// (`justfixit-agent` binary stem, and in release builds residing in an
  /// admin/root-protected install location). Used by
  /// `try_delegate_elevated_execution` so user-writable installs (e.g. per-user
  /// Windows NSIS `%LOCALAPPDATA%` or drag-installed macOS DMG) fall back
  /// gracefully to in-process per-step elevation instead of hard-failing repairs.
  #[cfg(any(windows, target_os = "macos"))]
  pub(crate) fn is_trusted_self_elevation_exe(raw_exe: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
      let raw_str = raw_exe.to_string_lossy();
      let normalized = if let Some(rest) = raw_str.strip_prefix(r"\\?\") {
        if rest.to_ascii_uppercase().starts_with("UNC\\") {
          return false;
        }
        std::path::PathBuf::from(rest)
      } else {
        raw_exe.to_path_buf()
      };
      #[cfg(not(any(debug_assertions, test)))]
      {
        Self::is_agent_self_executable(&normalized)
          && Self::verify_windows_trusted_install_location(&normalized).is_ok()
      }
      #[cfg(any(debug_assertions, test))]
      {
        Self::is_agent_self_executable(&normalized)
      }
    }
    #[cfg(target_os = "macos")]
    {
      let Ok(canon) = std::fs::canonicalize(raw_exe) else {
        return false;
      };
      #[cfg(not(any(debug_assertions, test)))]
      {
        Self::is_agent_self_executable(&canon)
          && Self::verify_macos_trusted_install_location(&canon).is_ok()
      }
      #[cfg(any(debug_assertions, test))]
      {
        Self::is_agent_self_executable(&canon)
      }
    }
  }

  /// Verify that a Windows executable path is the `justfixit-agent` binary,
  /// free of UNC paths, symlinks, and NTFS reparse points along its entire
  /// ancestor chain, and (in release builds) resides under an authoritative
  /// Program Files directory (`FOLDERID_ProgramFiles` / `FOLDERID_ProgramFilesX86`).
  ///
  /// Shared by one-shot UAC self-elevation (`execute_self_elevated`) and
  /// permanent Windows SCM service registration (`install_service`).
  #[cfg(windows)]
  pub(crate) fn verify_windows_trusted_service_exe(
    raw_exe: &std::path::Path,
  ) -> Result<std::path::PathBuf, PrivilegeError> {
    let raw_exe_str = raw_exe.to_string_lossy().into_owned();
    // Strip Windows `\\?\` drive-verbatim prefix when present (still refusing `\\?\UNC\...`).
    let normalized_exe = if let Some(rest) = raw_exe_str.strip_prefix(r"\\?\") {
      if rest.to_ascii_uppercase().starts_with("UNC\\") {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "refusing UNC path for privileged execution: {raw_exe_str}"
        )));
      }
      rest.to_string()
    } else {
      raw_exe_str
    };
    let validated_exe = Self::validate_windows_elevated_program_syntax(&normalized_exe)?;
    let exe_path = std::path::PathBuf::from(&validated_exe);
    if !Self::is_agent_self_executable(&exe_path) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing privileged execution for non-agent binary: {}",
        exe_path.display()
      )));
    }
    let Some(parent) = exe_path.parent() else {
      return Err(PrivilegeError::ExecutionFailed(
        "current executable has no parent directory".into(),
      ));
    };
    if !Self::verify_non_reparse_directory_chain(parent) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing privileged executable with symlink/reparse ancestor: {}",
        exe_path.display()
      )));
    }
    let meta = std::fs::symlink_metadata(&exe_path).map_err(|e| {
      PrivilegeError::ExecutionFailed(format!(
        "cannot stat current executable '{}': {e}",
        exe_path.display()
      ))
    })?;
    if !meta.file_type().is_file() || Self::is_symlink_or_reparse_meta(&meta) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing non-regular or reparse executable: {}",
        exe_path.display()
      )));
    }
    #[cfg(not(any(debug_assertions, test)))]
    Self::verify_windows_trusted_install_location(&exe_path)?;
    Ok(exe_path)
  }

  /// Launch the currently running `justfixit-agent` binary with elevated
  /// privileges strictly for one-shot Ed25519-signed package execution
  /// (`--execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <json>`).
  ///
  /// Does NOT widen `resolve_windows_system_program` or
  /// `resolve_macos_system_program`; only `std::env::current_exe()` (verified
  /// as `justfixit-agent`, a regular non-reparse file with a non-reparse
  /// ancestor chain, and in release builds residing in an admin/root-owned
  /// install directory) may be self-elevated.
  #[cfg(windows)]
  pub async fn execute_self_elevated(
    args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Self::validate_self_elevated_args(args)?;
    let params_str = Self::quote_windows_argv(args)?;

    let current_exe = std::env::current_exe().map_err(|e| {
      PrivilegeError::ExecutionFailed(format!("failed to locate current executable: {e}"))
    })?;
    let exe_path = Self::verify_windows_trusted_service_exe(&current_exe)?;
    let validated_exe = exe_path.to_string_lossy().into_owned();

    let sys32_dir = Self::verified_windows_system32_dir()?
      .to_string_lossy()
      .into_owned();

    if Self::is_elevated() {
      let mut cmd = tokio::process::Command::new(&exe_path);
      cmd
        .args(args)
        .current_dir(&sys32_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true);
      let output = tokio::time::timeout(
        std::time::Duration::from_millis(u64::from(WINDOWS_SELF_ELEVATED_TIMEOUT_MS)),
        cmd.output(),
      )
      .await
      .map_err(|_| {
        PrivilegeError::ExecutionFailed("elevated signed-package runner timed out".into())
      })??;
      let exit_code = output.status.code().unwrap_or(-1);
      let stdout = String::from_utf8_lossy(&output.stdout).to_string();
      let stderr = String::from_utf8_lossy(&output.stderr).to_string();
      if !output.status.success() {
        return Err(PrivilegeError::ExecutionFailed(format!(
          "exit code {exit_code}: {}",
          if stderr.trim().is_empty() {
            stdout.trim()
          } else {
            stderr.trim()
          }
        )));
      }
      return Ok(CommandOutput {
        stdout,
        stderr,
        exit_code,
      });
    }

    Self::run_windows_uac_process(
      validated_exe,
      params_str,
      sys32_dir,
      WINDOWS_SELF_ELEVATED_TIMEOUT_MS,
      "elevated signed-package runner",
    )
    .await
  }

  /// Launch the currently running `justfixit-agent` binary with elevated
  /// privileges on macOS via `/usr/bin/osascript` strictly for
  /// `--execute-signed-package <pkg> --expected-content-hash <sha256:hex> --result-out <json>`.
  #[cfg(target_os = "macos")]
  pub async fn execute_self_elevated(
    args: &[String],
    description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Self::validate_self_elevated_args(args)?;

    let raw_exe = std::env::current_exe().map_err(|e| {
      PrivilegeError::ExecutionFailed(format!("failed to locate current executable: {e}"))
    })?;
    let exe_path = std::fs::canonicalize(&raw_exe).map_err(|e| {
      PrivilegeError::ExecutionFailed(format!("failed to canonicalize current executable: {e}"))
    })?;
    let exe_str = exe_path.to_string_lossy().into_owned();
    if exe_str.is_empty() || exe_str.chars().any(char::is_control) {
      return Err(PrivilegeError::ExecutionFailed(
        "refusing to self-elevate executable path containing control characters".into(),
      ));
    }
    if !Self::is_agent_self_executable(&exe_path) || Self::is_forbidden_elevated_program(&exe_str) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing to self-elevate non-agent or forbidden executable: {exe_str}"
      )));
    }
    let Some(parent) = exe_path.parent() else {
      return Err(PrivilegeError::ExecutionFailed(
        "current executable has no parent directory".into(),
      ));
    };
    if !Self::verify_non_reparse_directory_chain(parent) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing to self-elevate executable with symlink ancestor: {exe_str}"
      )));
    }
    let meta = std::fs::symlink_metadata(&exe_path).map_err(|e| {
      PrivilegeError::ExecutionFailed(format!("cannot stat current executable '{exe_str}': {e}"))
    })?;
    if !meta.file_type().is_file() || Self::is_symlink_or_reparse_meta(&meta) {
      return Err(PrivilegeError::ExecutionFailed(format!(
        "refusing to self-elevate non-regular or symlink executable: {exe_str}"
      )));
    }
    #[cfg(not(any(debug_assertions, test)))]
    Self::verify_macos_trusted_install_location(&exe_path)?;

    let timeout = std::time::Duration::from_secs(MACOS_SELF_ELEVATED_TIMEOUT_SECS);

    if Self::is_process_elevated() {
      let mut cmd = tokio::process::Command::new(&exe_path);
      cmd.args(args).kill_on_drop(true);
      let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| {
          PrivilegeError::ExecutionFailed("elevated signed-package runner timed out".into())
        })??;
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
    parts.push(&exe_str);
    for a in args {
      parts.push(a.as_str());
    }
    let shell_cmd = shlex::try_join(parts)
      .map_err(|e| PrivilegeError::ExecutionFailed(format!("shell quoting failed: {e}")))?;
    let applescript_safe = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let prompt_text = Self::build_macos_osascript_prompt(description);
    let script = format!(
      r#"do shell script "{applescript_safe}" with prompt "{prompt_text}" with administrator privileges"#
    );

    let mut cmd = tokio::process::Command::new("/usr/bin/osascript");
    cmd.arg("-e").arg(&script).kill_on_drop(true);
    let output = tokio::time::timeout(timeout, cmd.output())
      .await
      .map_err(|_| {
        PrivilegeError::ExecutionFailed("elevated signed-package runner timed out".into())
      })??;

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

  /// Self-elevation stub for platforms without native GUI elevation (fail closed).
  #[cfg(not(any(target_os = "macos", windows)))]
  #[allow(dead_code)]
  pub async fn execute_self_elevated(
    args: &[String],
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Self::validate_self_elevated_args(args)?;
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

  /// Execute a legacy command string with admin privileges on Linux via PolicyKit (`pkexec`).
  #[cfg(target_os = "linux")]
  pub async fn execute_with_admin(
    command: &str,
    description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    let (program, args) = Self::split_posix_command_line(command)?;
    Self::execute_argv_with_admin(&program, &args, description).await
  }

  /// Execute a command with admin privileges (unsupported OS stub).
  #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
  #[allow(dead_code)]
  pub async fn execute_with_admin(
    _command: &str,
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    Err(PrivilegeError::UnsupportedPlatform)
  }

  /// Test-only unprivileged shell execution helper gated strictly behind `#[cfg(test)]`.
  ///
  /// Production builds MUST NEVER expose a public `sh -c` / `cmd /C` shell
  /// primitive; all production command execution uses argv-only whitelisted paths.
  #[cfg(test)]
  pub(crate) async fn execute_normal(command: &str) -> Result<CommandOutput, PrivilegeError> {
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
  fn production_privilege_module_exposes_no_public_execute_normal_shell_primitive() {
    // Normalize CRLF so this invariant test stays identical on Windows MSVC checkouts.
    let src = include_str!("privilege.rs").replace("\r\n", "\n");
    let prod_section = src
      .split("\n#[cfg(test)]\nmod tests")
      .next()
      .expect("privilege.rs must contain unit test module");
    assert!(
      !prod_section.contains("pub async fn execute_normal"),
      "execute_normal must never be a public shell primitive in production builds"
    );
    assert!(
      prod_section.contains("#[cfg(test)]\n  pub(crate) async fn execute_normal"),
      "execute_normal must be strictly gated behind #[cfg(test)]"
    );
  }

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
    assert!(PrivilegeEscalation::requires_admin(
      "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "SocketFilterFW --setglobalstate on"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "sntp -sS time.apple.com"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "sntp -SS time.apple.com"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "sntp -ss time.apple.com"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "softwareupdate --background-critical"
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
    assert!(!PrivilegeEscalation::requires_admin(
      "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
    ));
    assert!(!PrivilegeEscalation::requires_admin("fdesetup status"));
    assert!(!PrivilegeEscalation::requires_admin("sntp time.apple.com"));
    assert!(!PrivilegeEscalation::requires_admin(
      "defaults write com.apple.universalaccess reduceTransparency -bool true"
    ));
  }

  #[test]
  fn validate_macos_elevated_program_syntax_allows_only_canonical_socketfilterfw() {
    assert_eq!(
      PrivilegeEscalation::validate_macos_elevated_program_syntax(
        "/usr/libexec/ApplicationFirewall/socketfilterfw"
      )
      .expect("canonical socketfilterfw path must be accepted"),
      "/usr/libexec/ApplicationFirewall/socketfilterfw"
    );
    for bad in [
      "/usr/libexec/ApplicationFirewall/evil",
      "/usr/libexec/other/socketfilterfw",
      "/usr/libexec/ApplicationFirewall/../bin/sh",
      "/usr/libexec/applicationfirewall/socketfilterfw",
    ] {
      assert!(
        PrivilegeEscalation::validate_macos_elevated_program_syntax(bad).is_err(),
        "expected non-canonical libexec path to fail closed: {bad}"
      );
    }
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

  #[test]
  fn windows_admin_detection_includes_defender_office_and_chkntfs() {
    assert!(PrivilegeEscalation::requires_admin(
      "MpCmdRun.exe -RestoreDefaults"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      r#""C:\Program Files\Windows Defender\MpCmdRun.exe" -RestoreDefaults"#
    ));
    assert!(PrivilegeEscalation::requires_admin(
      r"C:\Windows\System32\sc.exe stop Spooler"
    ));
    assert!(PrivilegeEscalation::requires_admin(
      "OfficeClickToRun.exe scenario=Repair"
    ));
    assert!(PrivilegeEscalation::requires_admin("chkntfs /c C:"));
  }

  #[cfg(unix)]
  #[test]
  fn verify_non_reparse_directory_chain_rejects_symlink_ancestors() {
    let real_root = tempfile::TempDir::new().unwrap();
    let real_leaf = real_root.path().join("real_leaf");
    std::fs::create_dir_all(&real_leaf).unwrap();
    let canonical_leaf = std::fs::canonicalize(&real_leaf).unwrap();
    assert!(PrivilegeEscalation::verify_non_reparse_directory_chain(
      &canonical_leaf
    ));

    let link_parent = real_root.path().join("link_parent");
    std::os::unix::fs::symlink(&canonical_leaf, &link_parent).unwrap();
    let nested_under_link = link_parent.join("child");
    std::fs::create_dir_all(&canonical_leaf.join("child")).unwrap();
    assert!(
      !PrivilegeEscalation::verify_non_reparse_directory_chain(&nested_under_link),
      "symlink ancestor must fail closed"
    );
  }

  #[test]
  fn select_newest_defender_platform_binary_uses_numeric_version_and_skips_symlinks() {
    let root = tempfile::TempDir::new().unwrap();
    let v_old = root.path().join("4.18.24090.9-0");
    let v_new = root.path().join("4.18.24090.11-0");
    let v_bogus = root.path().join("999.evil");
    std::fs::create_dir_all(&v_old).unwrap();
    std::fs::create_dir_all(&v_new).unwrap();
    std::fs::create_dir_all(&v_bogus).unwrap();
    std::fs::write(v_old.join("MpCmdRun.exe"), b"old").unwrap();
    std::fs::write(v_new.join("MpCmdRun.exe"), b"new").unwrap();
    std::fs::write(v_bogus.join("MpCmdRun.exe"), b"bogus").unwrap();

    #[cfg(unix)]
    {
      let v_symlink_dir = root.path().join("9.99.99999.9-0");
      std::os::unix::fs::symlink(&v_old, &v_symlink_dir).unwrap();
    }

    let picked = PrivilegeEscalation::select_newest_defender_platform_binary(root.path())
      .expect("should select highest numeric versioned MpCmdRun.exe");
    assert_eq!(picked, v_new.join("MpCmdRun.exe"));
  }

  #[test]
  fn validate_self_elevated_args_enforces_exact_signed_package_shape() {
    #[cfg(unix)]
    let (good_pkg, good_out, good_grant) = (
      "/tmp/run-1/package.jfx",
      "/tmp/run-1/result.json",
      "/tmp/run-1/consent.json",
    );
    #[cfg(windows)]
    let (good_pkg, good_out, good_grant) = (
      r"C:\Temp\run-1\package.jfx",
      r"C:\Temp\run-1\result.json",
      r"C:\Temp\run-1\consent.json",
    );
    let good_hash = format!("sha256:{}", "a".repeat(64));

    assert!(
      PrivilegeEscalation::validate_self_elevated_args(&[
        "--execute-signed-package".to_string(),
        good_pkg.to_string(),
        "--expected-content-hash".to_string(),
        good_hash.clone(),
        "--result-out".to_string(),
        good_out.to_string(),
        "--consent-grant-file".to_string(),
        good_grant.to_string(),
      ])
      .is_ok()
    );
    assert!(
      PrivilegeEscalation::validate_self_elevated_args(&[
        "--execute-signed-package".to_string(),
        good_pkg.to_string(),
        "--expected-content-hash".to_string(),
        good_hash.clone(),
        "--result-out".to_string(),
        good_out.to_string(),
        "--consent-grant-file".to_string(),
        good_grant.to_string(),
        "--steps".to_string(),
        "2,3,5".to_string(),
      ])
      .is_ok()
    );

    // Reject missing --consent-grant-file, arbitrary flags, extra args, bad hashes,
    // non-.json outputs/grants, relative paths, traversal, UNC, colliding paths, and control chars.
    let bad_cases: Vec<Vec<&str>> = vec![
      vec!["--fix-file", good_pkg],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        "sha256:short",
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        "/tmp/run-1/not-json.txt",
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        "/tmp/run-1/not-json.txt",
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        "relative/consent.json",
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_out,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--debug",
      ],
      vec![
        "--execute-signed-package",
        "relative/pkg.jfx",
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_pkg,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        "/tmp/../etc/passwd",
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        r"\\attacker\share\pkg.jfx",
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        "/tmp/bad\npath.jfx",
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--steps",
        "0,1",
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--steps",
        "3,2",
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--steps",
        "1;whoami",
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--backup-scope",
        "unknown_mode",
      ],
      vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--backup-scope",
        "targeted_files",
        "--steps",
        "1",
      ],
    ];
    for case in bad_cases {
      let v: Vec<String> = case.into_iter().map(str::to_string).collect();
      assert!(
        PrivilegeEscalation::validate_self_elevated_args(&v).is_err(),
        "expected rejection for {v:?}"
      );
    }

    for valid_scope in ["targeted_files", "full_machine", "skip_malware_safe"] {
      let with_scope: Vec<String> = vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--backup-scope",
        valid_scope,
      ]
      .into_iter()
      .map(str::to_string)
      .collect();
      assert!(
        PrivilegeEscalation::validate_self_elevated_args(&with_scope).is_ok(),
        "expected acceptance for {with_scope:?}"
      );

      let with_steps_and_scope: Vec<String> = vec![
        "--execute-signed-package",
        good_pkg,
        "--expected-content-hash",
        &good_hash,
        "--result-out",
        good_out,
        "--consent-grant-file",
        good_grant,
        "--steps",
        "1,2",
        "--backup-scope",
        valid_scope,
      ]
      .into_iter()
      .map(str::to_string)
      .collect();
      assert!(
        PrivilegeEscalation::validate_self_elevated_args(&with_steps_and_scope).is_ok(),
        "expected acceptance for {with_steps_and_scope:?}"
      );
    }

    // Mismatched --consent-grant-file parent directory MUST be rejected.
    let mismatched_grant_dir = [
      "--execute-signed-package",
      good_pkg,
      "--expected-content-hash",
      &good_hash,
      "--result-out",
      good_out,
      "--consent-grant-file",
      if cfg!(windows) {
        r"C:\Temp\other-dir\consent.json"
      } else {
        "/tmp/other-dir/consent.json"
      },
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();
    assert!(
      PrivilegeEscalation::validate_self_elevated_args(&mismatched_grant_dir).is_err(),
      "mismatched --consent-grant-file parent directory must fail closed"
    );

    assert!(PrivilegeEscalation::is_agent_self_executable(
      std::path::Path::new("/Applications/JustFixIt.app/Contents/MacOS/justfixit-agent")
    ));
    assert!(!PrivilegeEscalation::is_agent_self_executable(
      std::path::Path::new("/tmp/wire_jfx_runner-abc123")
    ));
  }

  #[test]
  fn bug019_linux_elevated_program_syntax_blocks_traversal_and_forbidden_wrappers() {
    assert!(PrivilegeEscalation::validate_linux_elevated_program_syntax("systemctl").is_ok());
    assert!(
      PrivilegeEscalation::validate_linux_elevated_program_syntax("/usr/bin/systemctl").is_ok()
    );

    for bad in [
      "",
      "../../tmp/evil",
      "../evil",
      "bin/evil",
      "/usr/bin/../../tmp/evil",
      "-flag",
      "foo=bar",
      "pkexec",
      "doas",
      "sudo",
      "bash",
      "/bin/sh",
      "sys temctl",
      "systemctl\nwhoami",
    ] {
      assert!(
        PrivilegeEscalation::validate_linux_elevated_program_syntax(bad).is_err(),
        "expected Linux elevated syntax rejection for {bad:?}"
      );
    }
  }

  #[test]
  fn bug019_osascript_prompt_sanitizes_unicode_separators_and_avoids_double_prefix() {
    let empty = PrivilegeEscalation::build_macos_osascript_prompt("");
    assert_eq!(
      empty,
      "JustFixIt needs administrator privileges to apply this repair."
    );
    assert!(!empty.starts_with("JustFixIt: JustFixIt"));

    let normal = PrivilegeEscalation::build_macos_osascript_prompt("Flush DNS cache");
    assert_eq!(normal, "JustFixIt: Flush DNS cache");

    let malicious = PrivilegeEscalation::build_macos_osascript_prompt(
      "Fix\"\\evil\u{2028}line2\u{2029}line3\nctl",
    );
    assert!(!malicious.contains('"'));
    assert!(!malicious.contains('\\'));
    assert!(!malicious.contains('\u{2028}'));
    assert!(!malicious.contains('\u{2029}'));
    assert!(!malicious.contains('\n'));
  }

  #[test]
  fn bug027_forbidden_elevated_programs_blocks_versioned_interpreters_and_busybox() {
    for forbidden in [
      "python3.12",
      "/usr/bin/python3.12",
      "/usr/bin/python3.11m",
      "python3-minimal",
      "perl5.38",
      "/usr/bin/perl5.38.2",
      "ruby3.2",
      "/usr/bin/ruby3.2",
      "php8.3",
      "/usr/bin/php8.3",
      "lua5.4",
      "/usr/bin/lua5.4",
      "busybox",
      "/bin/busybox",
      "busybox-static",
      "bash5",
    ] {
      assert!(
        PrivilegeEscalation::is_forbidden_elevated_program(forbidden),
        "expected forbidden interpreter/wrapper rejection for {forbidden:?}"
      );
    }

    // Legitimate system tools remain allowed
    for allowed in [
      "systemctl",
      "/usr/bin/systemctl",
      "resolvectl",
      "dscacheutil",
      "pmset",
      "networksetup",
      "reg.exe",
      "sc.exe",
    ] {
      assert!(
        !PrivilegeEscalation::is_forbidden_elevated_program(allowed),
        "expected {allowed:?} to remain allowed"
      );
    }
  }

  #[test]
  fn bug027_linux_single_level_path_and_root_owned_pkexec_checks() {
    assert!(PrivilegeEscalation::is_trusted_linux_single_level_system_path("/usr/bin/systemctl"));
    assert!(PrivilegeEscalation::is_trusted_linux_single_level_system_path("/sbin/ip"));
    assert!(
      !PrivilegeEscalation::is_trusted_linux_single_level_system_path("/usr/bin/subdir/evil")
    );
    assert!(
      !PrivilegeEscalation::is_trusted_linux_single_level_system_path("/usr/local/bin/systemctl")
    );
    assert!(!PrivilegeEscalation::is_trusted_linux_single_level_system_path("/usr/bin/"));

    #[cfg(unix)]
    {
      // Non-root temp file and symlink must both fail `verify_root_owned_non_writable_file`
      let dir = tempfile::TempDir::new().unwrap();
      let user_bin = dir.path().join("fake-pkexec");
      std::fs::write(&user_bin, b"#!/bin/sh\n").unwrap();
      let link_bin = dir.path().join("link-pkexec");
      std::os::unix::fs::symlink(&user_bin, &link_bin).unwrap();

      if !PrivilegeEscalation::is_process_elevated() {
        assert!(PrivilegeEscalation::verify_root_owned_non_writable_file(&user_bin).is_err());
      }
      assert!(PrivilegeEscalation::verify_root_owned_non_writable_file(&link_bin).is_err());

      let user_str = user_bin.to_string_lossy().to_string();
      let link_str = link_bin.to_string_lossy().to_string();
      if !PrivilegeEscalation::is_process_elevated() {
        assert_eq!(
          PrivilegeEscalation::resolve_verified_pkexec_binary(&[&link_str, &user_str]),
          None
        );
      }

      // Real root-owned, non-symlink, non-group/world-writable OS binary passes verification.
      // Inspect with `symlink_metadata` (not `Path::is_file`, which follows symlinks) so Linux
      // distributions where `/usr/bin/true` is a symlink to multicall coreutils still select a
      // real regular binary.
      use std::os::unix::fs::MetadataExt;
      let os_candidates = [
        "/usr/bin/true",
        "/usr/bin/bash",
        "/usr/bin/env",
        "/usr/bin/pkexec",
        "/usr/bin/sudo",
        "/bin/sh",
      ];
      let real_os_bin = os_candidates
        .iter()
        .copied()
        .find(|p| {
          std::fs::symlink_metadata(p).is_ok_and(|m| {
            !m.file_type().is_symlink()
              && m.file_type().is_file()
              && m.uid() == 0
              && (m.mode() & 0o022) == 0
          })
        })
        .expect("expected at least one non-symlink root-owned regular OS binary on Unix");
      assert_eq!(
        PrivilegeEscalation::resolve_verified_pkexec_binary(&[&link_str, real_os_bin]),
        Some(real_os_bin.to_string())
      );
    }
  }
}
