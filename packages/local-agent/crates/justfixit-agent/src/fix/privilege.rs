//! Privilege escalation for fixes requiring admin access.
//!
//! macOS: uses `osascript` to show the native password dialog when a fix
//! step needs elevated privileges.
//!
//! Windows: admin-requiring commands ARE detected (`requires_admin` covers
//! the elevation-requiring tools from the Windows command whitelist in
//! `config/security_policy.toml`), but UAC elevation is NOT yet implemented —
//! `execute_with_admin` returns `UnsupportedPlatform`, so admin-classified
//! commands fail closed instead of silently running unelevated via `cmd /C`.
//!
//! Other platforms: `execute_with_admin` returns `UnsupportedPlatform`.

use serde::{Deserialize, Serialize};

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
      || Self::is_windows_admin_command(command)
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

  /// Execute a command with admin privileges via macOS authorization.
  ///
  /// Uses `osascript` to show the native password dialog. The `description`
  /// parameter is logged but the native dialog shows the command itself.
  #[cfg(target_os = "macos")]
  pub async fn execute_with_admin(
    command: &str,
    _description: &str,
  ) -> Result<CommandOutput, PrivilegeError> {
    let clean_cmd = command.strip_prefix("sudo ").unwrap_or(command);

    // Use shlex crate for proper POSIX shell escaping instead of a manual
    // .replace() chain which is fragile and prone to missed metacharacters.
    // The escaped string is embedded in an AppleScript double-quoted string,
    // so we also escape backslashes and double-quotes for the AppleScript layer.
    let shell_escaped = shlex::try_quote(clean_cmd)
      .map_err(|e| PrivilegeError::ExecutionFailed(format!("shell quoting failed: {e}")))?;
    // shlex::try_quote wraps in single quotes for strings with metacharacters,
    // but we need it inside an AppleScript double-quoted string, so escape
    // the AppleScript layer: backslashes and double-quotes.
    let applescript_safe = shell_escaped.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(r#"do shell script "{applescript_safe}" with administrator privileges"#);

    let output = tokio::process::Command::new("osascript")
      .arg("-e")
      .arg(&script)
      .output()
      .await?;

    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if exit_code == -128 || stderr.contains("User canceled") {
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

  /// Execute a command with admin privileges (non-macOS stub).
  #[cfg(not(target_os = "macos"))]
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
}
