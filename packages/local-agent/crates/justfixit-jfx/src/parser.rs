//! JFX Operation Parser — tokenizes and parses JFX operation strings.
//!
//! Syntax: `OPERATION_NAME [args...] [→ $variable] [ON_FAIL policy]`
//!
//! Ported from `archive/jfx-lang-typescript/src/parser.ts`.

use crate::operations::{JfxOperation, is_known_operation};

/// Minimum allowed duration in seconds for `WAIT`.
pub const MIN_WAIT_SECONDS: u32 = 1;

/// Maximum allowed duration in seconds for `WAIT` (1 hour).
pub const MAX_WAIT_SECONDS: u32 = 3600;

/// What to do when an operation fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnFailPolicy {
  Continue,
  Abort,
  Rollback,
  Retry { max_attempts: u32 },
  Skip,
}

impl std::fmt::Display for OnFailPolicy {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Continue => write!(f, "CONTINUE"),
      Self::Abort => write!(f, "ABORT"),
      Self::Rollback => write!(f, "ROLLBACK"),
      Self::Retry { max_attempts } => write!(f, "RETRY {max_attempts}"),
      Self::Skip => write!(f, "SKIP"),
    }
  }
}

/// A fully parsed JFX operation line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOperation {
  pub operation: JfxOperation,
  pub on_fail: Option<OnFailPolicy>,
  pub variable_capture: Option<String>,
  pub raw: String,
}

/// Errors that can occur during parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
  #[error("empty operation string")]
  EmptyInput,

  #[error("unknown operation: {0}")]
  UnknownOperation(String),

  #[error("malformed arguments for {operation}: {reason}")]
  MalformedArgs { operation: String, reason: String },

  #[error("invalid ON_FAIL policy: {0}")]
  InvalidOnFail(String),

  #[error("invalid RETRY count: {0}")]
  InvalidRetryCount(String),

  #[error("unterminated quoted string")]
  UnterminatedQuote,
}

/// Tokenize a string respecting double-quoted and single-quoted strings.
fn tokenize(input: &str) -> Result<Vec<String>, ParseError> {
  let mut tokens = Vec::new();
  let mut current = String::new();
  let mut in_quote: Option<char> = None;
  let chars: Vec<char> = input.chars().collect();
  let mut i = 0;

  while i < chars.len() {
    let ch = chars[i];

    if let Some(q) = in_quote {
      if ch == q {
        in_quote = None;
        tokens.push(std::mem::take(&mut current));
      } else {
        current.push(ch);
      }
    } else if ch == '"' || ch == '\'' {
      if !current.is_empty() {
        tokens.push(std::mem::take(&mut current));
      }
      in_quote = Some(ch);
    } else if ch.is_whitespace() {
      if !current.is_empty() {
        tokens.push(std::mem::take(&mut current));
      }
    } else {
      current.push(ch);
    }

    i += 1;
  }

  if in_quote.is_some() {
    return Err(ParseError::UnterminatedQuote);
  }

  if !current.is_empty() {
    tokens.push(current);
  }

  Ok(tokens)
}

/// Re-join already-tokenized arguments for nested expression operations (`IF`, `VERIFY`)
/// while preserving tokens that contain whitespace, quotes, or are empty so downstream
/// `tokenize` / `parse_operation` calls do not split paths like `C:\Program Files\...`
/// or `HKLM\...\Session Manager\Power`.
///
/// Single-argument forms such as `VERIFY "DNS resolves correctly"` are returned verbatim
/// without adding outer quotes. Multi-token expressions fail closed with
/// `ParseError::MalformedArgs` if any token contains both `'` and `"` (unrepresentable
/// in `tokenize`'s quote grammar).
fn join_condition_tokens(operation: &str, args: &[String]) -> Result<String, ParseError> {
  if let [single] = args {
    return Ok(single.clone());
  }
  let mut parts = Vec::with_capacity(args.len());
  for tok in args {
    let needs_quoting = tok.is_empty()
      || tok
        .chars()
        .any(|c| c.is_whitespace() || c == '\'' || c == '"');
    if !needs_quoting {
      parts.push(tok.clone());
    } else if !tok.contains('\'') {
      parts.push(format!("'{tok}'"));
    } else if !tok.contains('"') {
      parts.push(format!("\"{tok}\""));
    } else {
      return Err(ParseError::MalformedArgs {
        operation: operation.into(),
        reason: "nested expression token cannot contain both single and double quotes".into(),
      });
    }
  }
  Ok(parts.join(" "))
}

/// Extract ON_FAIL policy from the end of a token list.
/// Returns (remaining_tokens, on_fail_policy).
fn extract_on_fail(tokens: &[String]) -> Result<(&[String], Option<OnFailPolicy>), ParseError> {
  let len = tokens.len();
  if len < 2 {
    return Ok((tokens, None));
  }

  // Look for ON_FAIL keyword
  for i in (0..len).rev() {
    if tokens[i] == "ON_FAIL" {
      if i + 1 >= len {
        return Err(ParseError::InvalidOnFail(
          "missing policy after ON_FAIL".into(),
        ));
      }
      let policy_str = &tokens[i + 1];
      let policy = match policy_str.as_str() {
        "CONTINUE" | "LOG_WARNING" => OnFailPolicy::Continue,
        "ABORT" => OnFailPolicy::Abort,
        "ROLLBACK" => OnFailPolicy::Rollback,
        "SKIP" => OnFailPolicy::Skip,
        "RETRY" => {
          if i + 2 >= len {
            return Err(ParseError::InvalidRetryCount(
              "missing retry count after RETRY".into(),
            ));
          }
          let count: u32 = tokens[i + 2]
            .parse()
            .map_err(|_| ParseError::InvalidRetryCount(tokens[i + 2].clone()))?;
          OnFailPolicy::Retry {
            max_attempts: count,
          }
        }
        other => return Err(ParseError::InvalidOnFail(other.into())),
      };
      return Ok((&tokens[..i], Some(policy)));
    }
  }

  Ok((tokens, None))
}

/// Extract variable capture (`→ $var_name`) from the end of a token list.
/// Returns (remaining_tokens, variable_name).
fn extract_variable_capture(tokens: &[String]) -> (&[String], Option<String>) {
  let len = tokens.len();
  if len < 2 {
    return (tokens, None);
  }

  // Look for → followed by $var
  for i in (0..len - 1).rev() {
    if tokens[i] == "→" || tokens[i] == "->" {
      let var_token = &tokens[i + 1];
      if let Some(stripped) = var_token.strip_prefix('$') {
        if !stripped.is_empty() {
          return (&tokens[..i], Some(stripped.to_string()));
        }
      }
    }
  }

  (tokens, None)
}

/// Parse a single JFX operation line into a `ParsedOperation`.
pub fn parse_operation(line: &str) -> Result<ParsedOperation, ParseError> {
  let trimmed = line.trim();
  if trimmed.is_empty() {
    return Err(ParseError::EmptyInput);
  }

  let raw = trimmed.to_string();
  let all_tokens = tokenize(trimmed)?;

  if all_tokens.is_empty() {
    return Err(ParseError::EmptyInput);
  }

  let op_name = &all_tokens[0];

  if !is_known_operation(op_name) {
    return Err(ParseError::UnknownOperation(op_name.clone()));
  }

  let rest = &all_tokens[1..];

  // Extract ON_FAIL first (it's at the end of the line)
  let (rest, on_fail) = extract_on_fail(rest)?;

  // Extract variable capture
  let (args, variable_capture) = extract_variable_capture(rest);

  let operation = build_operation(op_name, args)?;

  Ok(ParsedOperation {
    operation,
    on_fail,
    variable_capture,
    raw,
  })
}

/// Build a JfxOperation from an operation name and argument tokens.
#[allow(clippy::too_many_lines)]
fn build_operation(name: &str, args: &[String]) -> Result<JfxOperation, ParseError> {
  let need = |min: usize, max: usize| -> Result<(), ParseError> {
    if args.len() < min || args.len() > max {
      Err(ParseError::MalformedArgs {
        operation: name.into(),
        reason: format!("expected {min}-{max} args, got {}", args.len()),
      })
    } else {
      Ok(())
    }
  };

  match name {
    // Diagnostic
    "CHECK_SERVICE" => {
      need(1, 2)?;
      Ok(JfxOperation::CheckService {
        name: args
          .last()
          .ok_or_else(|| ParseError::MalformedArgs {
            operation: name.into(),
            reason: "missing service name".into(),
          })?
          .clone(),
      })
    }
    "CHECK_PROCESS" => {
      need(1, 2)?;
      Ok(JfxOperation::CheckProcess {
        name: args
          .last()
          .ok_or_else(|| ParseError::MalformedArgs {
            operation: name.into(),
            reason: "missing process name".into(),
          })?
          .clone(),
      })
    }
    "CHECK_REGISTRY" => {
      need(1, 2)?;
      Ok(JfxOperation::CheckRegistry {
        path: args
          .last()
          .ok_or_else(|| ParseError::MalformedArgs {
            operation: name.into(),
            reason: "missing registry path".into(),
          })?
          .clone(),
      })
    }
    "CHECK_FILE" => {
      need(1, 2)?;
      Ok(JfxOperation::CheckFile {
        path: args
          .last()
          .ok_or_else(|| ParseError::MalformedArgs {
            operation: name.into(),
            reason: "missing file path".into(),
          })?
          .clone(),
      })
    }
    "CHECK_DISK" => {
      need(0, 3)?;
      // Support:
      // - `CHECK_DISK` (default drive)
      // - `CHECK_DISK C:` / `CHECK_DISK /` (1-arg path)
      // - `CHECK_DISK space C:` (2-arg keyword + path)
      // - `CHECK_DISK C: 10` (2-arg path + min_gb)
      // - `CHECK_DISK space C: 10` (3-arg keyword + path + min_gb)
      let (path, min_gb_str) = match args.len() {
        0 => (None, None),
        1 => {
          if args[0].eq_ignore_ascii_case("space") {
            (None, None)
          } else {
            (Some(args[0].clone()), None)
          }
        }
        2 => {
          if args[0].eq_ignore_ascii_case("space") {
            (Some(args[1].clone()), None)
          } else {
            (Some(args[0].clone()), Some(args[1].as_str()))
          }
        }
        _ => (Some(args[1].clone()), Some(args[2].as_str())),
      };
      let min_gb = match min_gb_str {
        Some(raw) => Some(raw.parse::<u32>().map_err(|_| ParseError::MalformedArgs {
          operation: name.into(),
          reason: format!("invalid disk size: {raw}"),
        })?),
        None => None,
      };
      Ok(JfxOperation::CheckDisk { path, min_gb })
    }
    "CHECK_NETWORK" => {
      need(0, 2)?;
      let target = if args.len() >= 2 {
        Some(args[1].clone())
      } else if args.len() == 1 {
        Some(args[0].clone())
      } else {
        None
      };
      Ok(JfxOperation::CheckNetwork { target })
    }
    "CHECK_DNS" => {
      need(0, 2)?;
      let domain = if args.len() >= 2 {
        Some(args[1].clone())
      } else if args.len() == 1 {
        Some(args[0].clone())
      } else {
        None
      };
      Ok(JfxOperation::CheckDns { domain })
    }
    "CHECK_PORT" => {
      need(1, 2)?;
      let port_str = args.last().ok_or_else(|| ParseError::MalformedArgs {
        operation: name.into(),
        reason: "missing port number".into(),
      })?;
      let port: u16 = port_str.parse().map_err(|_| ParseError::MalformedArgs {
        operation: name.into(),
        reason: format!("invalid port: {port_str}"),
      })?;
      Ok(JfxOperation::CheckPort { port })
    }
    "READ_REGISTRY" => {
      need(1, 1)?;
      Ok(JfxOperation::ReadRegistry {
        path: args[0].clone(),
      })
    }
    "READ_FILE_CONTENT" => {
      need(1, 1)?;
      Ok(JfxOperation::ReadFileContent {
        path: args[0].clone(),
      })
    }
    "LIST_INSTALLED_SOFTWARE" => {
      need(0, 0)?;
      Ok(JfxOperation::ListInstalledSoftware)
    }
    "GET_OS_VERSION" => {
      need(0, 0)?;
      Ok(JfxOperation::GetOsVersion)
    }
    "GET_SYSTEM_INFO" => {
      need(0, 0)?;
      Ok(JfxOperation::GetSystemInfo)
    }

    // Service
    "RESTART_SERVICE" => {
      need(1, 1)?;
      Ok(JfxOperation::RestartService {
        name: args[0].clone(),
      })
    }
    "START_SERVICE" => {
      need(1, 1)?;
      Ok(JfxOperation::StartService {
        name: args[0].clone(),
      })
    }
    "STOP_SERVICE" => {
      need(1, 1)?;
      Ok(JfxOperation::StopService {
        name: args[0].clone(),
      })
    }
    "ENABLE_SERVICE" => {
      need(1, 1)?;
      Ok(JfxOperation::EnableService {
        name: args[0].clone(),
      })
    }
    "DISABLE_SERVICE" => {
      need(1, 1)?;
      Ok(JfxOperation::DisableService {
        name: args[0].clone(),
      })
    }

    // Process
    "KILL_PROCESS" => {
      need(1, 1)?;
      Ok(JfxOperation::KillProcess {
        name: args[0].clone(),
      })
    }
    "WAIT_FOR_PROCESS" => {
      need(1, 2)?;
      let timeout = if args.len() == 2 {
        Some(
          args[1]
            .parse::<u32>()
            .map_err(|_| ParseError::MalformedArgs {
              operation: name.into(),
              reason: format!("invalid timeout: {}", args[1]),
            })?,
        )
      } else {
        None
      };
      Ok(JfxOperation::WaitForProcess {
        name: args[0].clone(),
        timeout_secs: timeout,
      })
    }

    // File
    "DELETE_FILE" => {
      need(1, 1)?;
      Ok(JfxOperation::DeleteFile {
        path: args[0].clone(),
      })
    }
    "COPY_FILE" => {
      need(2, 2)?;
      Ok(JfxOperation::CopyFile {
        source: args[0].clone(),
        dest: args[1].clone(),
      })
    }
    "MOVE_FILE" => {
      need(2, 2)?;
      Ok(JfxOperation::MoveFile {
        source: args[0].clone(),
        dest: args[1].clone(),
      })
    }
    "CREATE_DIRECTORY" => {
      need(1, 1)?;
      Ok(JfxOperation::CreateDirectory {
        path: args[0].clone(),
      })
    }
    "SET_PERMISSIONS" => {
      need(2, 2)?;
      Ok(JfxOperation::SetPermissions {
        path: args[0].clone(),
        mode: args[1].clone(),
      })
    }

    // Registry
    "SET_REGISTRY" => {
      need(3, 3)?;
      Ok(JfxOperation::SetRegistry {
        path: args[0].clone(),
        key: args[1].clone(),
        value: args[2].clone(),
      })
    }
    "DELETE_REGISTRY" => {
      need(1, 1)?;
      Ok(JfxOperation::DeleteRegistry {
        path: args[0].clone(),
      })
    }

    // Network
    "FLUSH_DNS" => {
      need(0, 0)?;
      Ok(JfxOperation::FlushDns)
    }
    "RESET_NETWORK_ADAPTER" => {
      need(1, 1)?;
      Ok(JfxOperation::ResetNetworkAdapter {
        name: args[0].clone(),
      })
    }
    "SET_DNS_SERVER" => {
      need(2, 2)?;
      Ok(JfxOperation::SetDnsServer {
        adapter: args[0].clone(),
        server: args[1].clone(),
      })
    }

    // Software
    "INSTALL_PACKAGE" => {
      need(1, 2)?;
      let version = if args.len() == 2 {
        Some(args[1].clone())
      } else {
        None
      };
      Ok(JfxOperation::InstallPackage {
        name: args[0].clone(),
        version,
      })
    }
    "UNINSTALL_PACKAGE" => {
      need(1, 1)?;
      Ok(JfxOperation::UninstallPackage {
        name: args[0].clone(),
      })
    }
    "UPDATE_PACKAGE" => {
      need(1, 2)?;
      let version = if args.len() == 2 {
        Some(args[1].clone())
      } else {
        None
      };
      Ok(JfxOperation::UpdatePackage {
        name: args[0].clone(),
        version,
      })
    }
    "REPAIR_PACKAGE" => {
      need(1, 1)?;
      Ok(JfxOperation::RepairPackage {
        name: args[0].clone(),
      })
    }

    // Cache
    "CLEAR_BROWSER_CACHE" => {
      need(1, 1)?;
      Ok(JfxOperation::ClearBrowserCache {
        browser: args[0].clone(),
      })
    }
    "CLEAR_TEMP_FILES" => {
      need(0, 0)?;
      Ok(JfxOperation::ClearTempFiles)
    }
    "CLEAR_THUMBNAIL_CACHE" => {
      need(0, 0)?;
      Ok(JfxOperation::ClearThumbnailCache)
    }
    "RESET_WINDOWS_UPDATE_CACHE" => {
      need(0, 0)?;
      Ok(JfxOperation::ResetWindowsUpdateCache)
    }
    "CLEAR_PRINT_QUEUE" => {
      need(0, 0)?;
      Ok(JfxOperation::ClearPrintQueue)
    }

    // System
    "REBOOT" => {
      need(0, 0)?;
      Ok(JfxOperation::Reboot)
    }
    "RUN_SYSTEM_TOOL" => {
      need(1, 10)?;
      // Fixtures frequently bundle flags inside a single quoted second token, e.g.
      // `RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /RestoreHealth'`.
      // Split only that single bundled-flag case (filtering empty strings) so
      // multi-arg invocations like `RUN_SYSTEM_TOOL 'diskutil' 'verifyVolume' '/Volumes/Macintosh HD'`
      // preserve spaces inside quoted path arguments.
      let expanded_args: Vec<String> = if args.len() == 2 {
        let single = args[1].trim();
        if single.is_empty() {
          Vec::new()
        } else if single.contains(char::is_whitespace) {
          let split: Vec<String> = single.split_whitespace().map(str::to_string).collect();
          if split.len() > 16 {
            return Err(ParseError::MalformedArgs {
              operation: name.into(),
              reason: "RUN_SYSTEM_TOOL accepts at most 16 arguments".into(),
            });
          }
          split
        } else {
          vec![single.to_string()]
        }
      } else {
        args[1..]
          .iter()
          .filter(|a| !a.is_empty())
          .cloned()
          .collect()
      };
      Ok(JfxOperation::RunSystemTool {
        tool: args[0].clone(),
        args: expanded_args,
      })
    }

    // Flow
    "IF" => {
      need(1, 20)?;
      Ok(JfxOperation::If {
        condition: join_condition_tokens(name, args)?,
      })
    }
    "END_IF" => {
      need(0, 0)?;
      Ok(JfxOperation::EndIf)
    }
    "WAIT" => {
      need(1, 1)?;
      let seconds: u32 = args[0].parse().map_err(|_| ParseError::MalformedArgs {
        operation: name.into(),
        reason: format!("invalid seconds: {}", args[0]),
      })?;
      if !(MIN_WAIT_SECONDS..=MAX_WAIT_SECONDS).contains(&seconds) {
        return Err(ParseError::MalformedArgs {
          operation: name.into(),
          reason: format!(
            "WAIT duration {seconds}s out of allowed range ({MIN_WAIT_SECONDS}..={MAX_WAIT_SECONDS}s)"
          ),
        });
      }
      Ok(JfxOperation::Wait { seconds })
    }
    "LOG" => {
      need(1, 100)?;
      Ok(JfxOperation::Log {
        message: args.join(" "),
      })
    }
    "VERIFY" => {
      need(1, 20)?;
      Ok(JfxOperation::Verify {
        criteria: join_condition_tokens(name, args)?,
      })
    }

    // Diagnostic (permission) — accepts both `CHECK_PERMISSION <path>` and
    // `CHECK_PERMISSION readable|writable|executable <path>` (matching GBNF/TS).
    "CHECK_PERMISSION" => {
      need(1, 2)?;
      Ok(JfxOperation::CheckPermission {
        path: args
          .last()
          .ok_or_else(|| ParseError::MalformedArgs {
            operation: name.into(),
            reason: "missing path".into(),
          })?
          .clone(),
      })
    }

    // Process
    "STOP_PROCESS" => {
      need(1, 1)?;
      Ok(JfxOperation::StopProcess {
        name: args[0].clone(),
      })
    }

    // File
    "BACKUP_FILE" => {
      need(1, 2)?;
      let dest = if args.len() == 2 {
        Some(args[1].clone())
      } else {
        None
      };
      Ok(JfxOperation::BackupFile {
        path: args[0].clone(),
        dest,
      })
    }
    "RESTORE_FILE" => {
      need(1, 2)?;
      let dest = if args.len() == 2 {
        Some(args[1].clone())
      } else {
        None
      };
      Ok(JfxOperation::RestoreFile {
        path: args[0].clone(),
        dest,
      })
    }
    "MODIFY_CONFIG" => {
      need(3, 3)?;
      Ok(JfxOperation::ModifyConfig {
        path: args[0].clone(),
        key: args[1].clone(),
        value: args[2].clone(),
      })
    }
    "SET_PERMISSION" => {
      need(2, 2)?;
      Ok(JfxOperation::SetPermission {
        path: args[0].clone(),
        mode: args[1].clone(),
      })
    }

    _ => Err(ParseError::UnknownOperation(name.into())),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  // ── Tokenizer tests ──────────────────────────────────────────

  #[test]
  fn tokenize_simple() {
    let tokens = tokenize("RESTART_SERVICE cups").unwrap();
    assert_eq!(tokens, vec!["RESTART_SERVICE", "cups"]);
  }

  #[test]
  fn tokenize_double_quotes() {
    let tokens = tokenize(r#"LOG "hello world""#).unwrap();
    assert_eq!(tokens, vec!["LOG", "hello world"]);
  }

  #[test]
  fn tokenize_single_quotes() {
    let tokens = tokenize("LOG 'hello world'").unwrap();
    assert_eq!(tokens, vec!["LOG", "hello world"]);
  }

  #[test]
  fn tokenize_multiple_spaces() {
    let tokens = tokenize("RESTART_SERVICE    cups").unwrap();
    assert_eq!(tokens, vec!["RESTART_SERVICE", "cups"]);
  }

  #[test]
  fn tokenize_unterminated_quote() {
    let result = tokenize(r#"LOG "hello"#);
    assert_eq!(result, Err(ParseError::UnterminatedQuote));
  }

  #[test]
  fn tokenize_empty() {
    let tokens = tokenize("").unwrap();
    assert_eq!(tokens, Vec::<String>::new());
  }

  #[test]
  fn tokenize_mixed_quotes_and_bare() {
    let tokens = tokenize(r#"COPY_FILE "/path with spaces/file.txt" /dest"#).unwrap();
    assert_eq!(
      tokens,
      vec!["COPY_FILE", "/path with spaces/file.txt", "/dest"]
    );
  }

  // ── Basic parse tests (one per category) ─────────────────────

  #[test]
  fn parse_check_service() {
    let parsed = parse_operation("CHECK_SERVICE cups").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckService {
        name: "cups".into()
      }
    );
    assert_eq!(parsed.on_fail, None);
    assert_eq!(parsed.variable_capture, None);
  }

  #[test]
  fn parse_check_service_with_status_prefix() {
    let parsed = parse_operation("CHECK_SERVICE status cups").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckService {
        name: "cups".into()
      }
    );
  }

  #[test]
  fn parse_check_process() {
    let parsed = parse_operation("CHECK_PROCESS running nginx").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckProcess {
        name: "nginx".into()
      }
    );
  }

  #[test]
  fn parse_check_file() {
    let parsed = parse_operation("CHECK_FILE exists /etc/hosts").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckFile {
        path: "/etc/hosts".into()
      }
    );
  }

  #[test]
  fn parse_check_disk() {
    let parsed = parse_operation("CHECK_DISK space / 10").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckDisk {
        path: Some("/".into()),
        min_gb: Some(10)
      }
    );
  }

  #[test]
  fn parse_check_network() {
    let parsed = parse_operation("CHECK_NETWORK connectivity google.com").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckNetwork {
        target: Some("google.com".into())
      }
    );
  }

  #[test]
  fn parse_check_dns() {
    let parsed = parse_operation("CHECK_DNS resolves example.com").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckDns {
        domain: Some("example.com".into())
      }
    );
  }

  #[test]
  fn parse_check_port() {
    let parsed = parse_operation("CHECK_PORT open 443").unwrap();
    assert_eq!(parsed.operation, JfxOperation::CheckPort { port: 443 });
  }

  #[test]
  fn parse_check_port_bare() {
    let parsed = parse_operation("CHECK_PORT 8080").unwrap();
    assert_eq!(parsed.operation, JfxOperation::CheckPort { port: 8080 });
  }

  #[test]
  fn parse_read_registry() {
    let parsed = parse_operation(r"READ_REGISTRY HKLM\SOFTWARE\Test").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::ReadRegistry {
        path: r"HKLM\SOFTWARE\Test".into()
      }
    );
  }

  #[test]
  fn parse_read_file_content() {
    let parsed = parse_operation("READ_FILE_CONTENT /etc/resolv.conf").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::ReadFileContent {
        path: "/etc/resolv.conf".into()
      }
    );
  }

  #[test]
  fn parse_list_installed_software() {
    let parsed = parse_operation("LIST_INSTALLED_SOFTWARE").unwrap();
    assert_eq!(parsed.operation, JfxOperation::ListInstalledSoftware);
  }

  #[test]
  fn parse_get_os_version() {
    let parsed = parse_operation("GET_OS_VERSION").unwrap();
    assert_eq!(parsed.operation, JfxOperation::GetOsVersion);
  }

  #[test]
  fn parse_get_system_info() {
    let parsed = parse_operation("GET_SYSTEM_INFO").unwrap();
    assert_eq!(parsed.operation, JfxOperation::GetSystemInfo);
  }

  #[test]
  fn parse_restart_service() {
    let parsed = parse_operation("RESTART_SERVICE cups").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::RestartService {
        name: "cups".into()
      }
    );
  }

  #[test]
  fn parse_start_service() {
    let parsed = parse_operation("START_SERVICE sshd").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::StartService {
        name: "sshd".into()
      }
    );
  }

  #[test]
  fn parse_stop_service() {
    let parsed = parse_operation("STOP_SERVICE nginx").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::StopService {
        name: "nginx".into()
      }
    );
  }

  #[test]
  fn parse_enable_service() {
    let parsed = parse_operation("ENABLE_SERVICE docker").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::EnableService {
        name: "docker".into()
      }
    );
  }

  #[test]
  fn parse_disable_service() {
    let parsed = parse_operation("DISABLE_SERVICE bluetooth").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::DisableService {
        name: "bluetooth".into()
      }
    );
  }

  #[test]
  fn parse_kill_process() {
    let parsed = parse_operation("KILL_PROCESS safari").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::KillProcess {
        name: "safari".into()
      }
    );
  }

  #[test]
  fn parse_wait_for_process() {
    let parsed = parse_operation("WAIT_FOR_PROCESS installer 60").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::WaitForProcess {
        name: "installer".into(),
        timeout_secs: Some(60)
      }
    );
  }

  #[test]
  fn parse_wait_for_process_no_timeout() {
    let parsed = parse_operation("WAIT_FOR_PROCESS installer").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::WaitForProcess {
        name: "installer".into(),
        timeout_secs: None
      }
    );
  }

  #[test]
  fn parse_delete_file() {
    let parsed = parse_operation("DELETE_FILE /tmp/junk.log").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::DeleteFile {
        path: "/tmp/junk.log".into()
      }
    );
  }

  #[test]
  fn parse_copy_file() {
    let parsed = parse_operation("COPY_FILE /src/a.txt /dst/b.txt").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CopyFile {
        source: "/src/a.txt".into(),
        dest: "/dst/b.txt".into()
      }
    );
  }

  #[test]
  fn parse_move_file() {
    let parsed = parse_operation("MOVE_FILE /old/file /new/file").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::MoveFile {
        source: "/old/file".into(),
        dest: "/new/file".into()
      }
    );
  }

  #[test]
  fn parse_create_directory() {
    let parsed = parse_operation("CREATE_DIRECTORY /tmp/newdir").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CreateDirectory {
        path: "/tmp/newdir".into()
      }
    );
  }

  #[test]
  fn parse_set_permissions() {
    let parsed = parse_operation("SET_PERMISSIONS /tmp/file 755").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::SetPermissions {
        path: "/tmp/file".into(),
        mode: "755".into()
      }
    );
  }

  #[test]
  fn parse_set_registry() {
    let parsed = parse_operation(r"SET_REGISTRY HKLM\Path ValueName DataValue").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::SetRegistry {
        path: r"HKLM\Path".into(),
        key: "ValueName".into(),
        value: "DataValue".into()
      }
    );
  }

  #[test]
  fn parse_delete_registry() {
    let parsed = parse_operation(r"DELETE_REGISTRY HKLM\Path\Key").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::DeleteRegistry {
        path: r"HKLM\Path\Key".into()
      }
    );
  }

  #[test]
  fn parse_flush_dns() {
    let parsed = parse_operation("FLUSH_DNS").unwrap();
    assert_eq!(parsed.operation, JfxOperation::FlushDns);
  }

  #[test]
  fn parse_reset_network_adapter() {
    let parsed = parse_operation("RESET_NETWORK_ADAPTER en0").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::ResetNetworkAdapter { name: "en0".into() }
    );
  }

  #[test]
  fn parse_set_dns_server() {
    let parsed = parse_operation("SET_DNS_SERVER en0 8.8.8.8").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::SetDnsServer {
        adapter: "en0".into(),
        server: "8.8.8.8".into()
      }
    );
  }

  #[test]
  fn parse_install_package() {
    let parsed = parse_operation("INSTALL_PACKAGE vim").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::InstallPackage {
        name: "vim".into(),
        version: None
      }
    );
  }

  #[test]
  fn parse_install_package_with_version() {
    let parsed = parse_operation("INSTALL_PACKAGE vim 9.0").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::InstallPackage {
        name: "vim".into(),
        version: Some("9.0".into())
      }
    );
  }

  #[test]
  fn parse_uninstall_package() {
    let parsed = parse_operation("UNINSTALL_PACKAGE bloatware").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::UninstallPackage {
        name: "bloatware".into()
      }
    );
  }

  #[test]
  fn parse_update_package() {
    let parsed = parse_operation("UPDATE_PACKAGE openssl").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::UpdatePackage {
        name: "openssl".into(),
        version: None
      }
    );
  }

  #[test]
  fn parse_repair_package() {
    let parsed = parse_operation("REPAIR_PACKAGE office365").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::RepairPackage {
        name: "office365".into()
      }
    );
  }

  #[test]
  fn parse_clear_browser_cache() {
    let parsed = parse_operation("CLEAR_BROWSER_CACHE chrome").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::ClearBrowserCache {
        browser: "chrome".into()
      }
    );
  }

  #[test]
  fn parse_clear_temp_files() {
    let parsed = parse_operation("CLEAR_TEMP_FILES").unwrap();
    assert_eq!(parsed.operation, JfxOperation::ClearTempFiles);
  }

  #[test]
  fn parse_clear_thumbnail_cache() {
    let parsed = parse_operation("CLEAR_THUMBNAIL_CACHE").unwrap();
    assert_eq!(parsed.operation, JfxOperation::ClearThumbnailCache);
  }

  #[test]
  fn parse_reset_windows_update_cache() {
    let parsed = parse_operation("RESET_WINDOWS_UPDATE_CACHE").unwrap();
    assert_eq!(parsed.operation, JfxOperation::ResetWindowsUpdateCache);
    assert!(parse_operation("RESET_WINDOWS_UPDATE_CACHE extra").is_err());
  }

  #[test]
  fn parse_clear_print_queue() {
    let parsed = parse_operation("CLEAR_PRINT_QUEUE").unwrap();
    assert_eq!(parsed.operation, JfxOperation::ClearPrintQueue);
    assert!(parse_operation("CLEAR_PRINT_QUEUE extra").is_err());
  }

  #[test]
  fn parse_reboot() {
    let parsed = parse_operation("REBOOT").unwrap();
    assert_eq!(parsed.operation, JfxOperation::Reboot);
  }

  #[test]
  fn parse_run_system_tool() {
    let parsed = parse_operation("RUN_SYSTEM_TOOL diskutil list").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::RunSystemTool {
        tool: "diskutil".into(),
        args: vec!["list".into()]
      }
    );
  }

  #[test]
  fn parse_if() {
    let parsed = parse_operation("IF $disk_free < 10").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::If {
        condition: "$disk_free < 10".into()
      }
    );
  }

  #[test]
  fn parse_end_if() {
    let parsed = parse_operation("END_IF").unwrap();
    assert_eq!(parsed.operation, JfxOperation::EndIf);
  }

  #[test]
  fn parse_wait() {
    let parsed = parse_operation("WAIT 5").unwrap();
    assert_eq!(parsed.operation, JfxOperation::Wait { seconds: 5 });
  }

  #[test]
  fn parse_log() {
    let parsed = parse_operation("LOG Starting repair process").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::Log {
        message: "Starting repair process".into()
      }
    );
  }

  #[test]
  fn parse_verify() {
    let parsed = parse_operation("VERIFY service cups is running").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::Verify {
        criteria: "service cups is running".into()
      }
    );
  }

  // ── ON_FAIL tests ────────────────────────────────────────────

  #[test]
  fn parse_on_fail_continue() {
    let parsed = parse_operation("RESTART_SERVICE cups ON_FAIL CONTINUE").unwrap();
    assert_eq!(parsed.on_fail, Some(OnFailPolicy::Continue));
  }

  #[test]
  fn parse_on_fail_abort() {
    let parsed = parse_operation("DELETE_FILE /tmp/x ON_FAIL ABORT").unwrap();
    assert_eq!(parsed.on_fail, Some(OnFailPolicy::Abort));
  }

  #[test]
  fn parse_on_fail_rollback() {
    let parsed = parse_operation("SET_PERMISSIONS /etc/conf 644 ON_FAIL ROLLBACK").unwrap();
    assert_eq!(parsed.on_fail, Some(OnFailPolicy::Rollback));
  }

  #[test]
  fn parse_on_fail_skip() {
    let parsed = parse_operation("CLEAR_BROWSER_CACHE firefox ON_FAIL SKIP").unwrap();
    assert_eq!(parsed.on_fail, Some(OnFailPolicy::Skip));
  }

  #[test]
  fn parse_on_fail_retry() {
    let parsed = parse_operation("RESTART_SERVICE cups ON_FAIL RETRY 3").unwrap();
    assert_eq!(
      parsed.on_fail,
      Some(OnFailPolicy::Retry { max_attempts: 3 })
    );
  }

  #[test]
  fn parse_on_fail_retry_5() {
    let parsed = parse_operation("FLUSH_DNS ON_FAIL RETRY 5").unwrap();
    assert_eq!(
      parsed.on_fail,
      Some(OnFailPolicy::Retry { max_attempts: 5 })
    );
    assert_eq!(parsed.operation, JfxOperation::FlushDns);
  }

  // ── Variable capture tests ───────────────────────────────────

  #[test]
  fn parse_variable_capture_arrow() {
    let parsed = parse_operation("GET_OS_VERSION → $os_ver").unwrap();
    assert_eq!(parsed.variable_capture, Some("os_ver".into()));
    assert_eq!(parsed.operation, JfxOperation::GetOsVersion);
  }

  #[test]
  fn parse_variable_capture_ascii_arrow() {
    let parsed = parse_operation("GET_SYSTEM_INFO -> $info").unwrap();
    assert_eq!(parsed.variable_capture, Some("info".into()));
    assert_eq!(parsed.operation, JfxOperation::GetSystemInfo);
  }

  #[test]
  fn parse_variable_capture_with_on_fail() {
    let parsed = parse_operation("READ_FILE_CONTENT /etc/hosts → $hosts ON_FAIL ABORT").unwrap();
    assert_eq!(parsed.variable_capture, Some("hosts".into()));
    assert_eq!(parsed.on_fail, Some(OnFailPolicy::Abort));
    assert_eq!(
      parsed.operation,
      JfxOperation::ReadFileContent {
        path: "/etc/hosts".into()
      }
    );
  }

  // ── Quoted strings ───────────────────────────────────────────

  #[test]
  fn parse_quoted_path_with_spaces() {
    let parsed =
      parse_operation(r#"DELETE_FILE "/Users/alice/Library/Application Support/junk.log""#)
        .unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::DeleteFile {
        path: "/Users/alice/Library/Application Support/junk.log".into()
      }
    );
  }

  #[test]
  fn parse_copy_quoted_paths() {
    let parsed =
      parse_operation(r#"COPY_FILE "/path with spaces/a.txt" "/other path/b.txt""#).unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CopyFile {
        source: "/path with spaces/a.txt".into(),
        dest: "/other path/b.txt".into()
      }
    );
  }

  #[test]
  fn parse_log_quoted_message() {
    let parsed = parse_operation(r#"LOG "Step 1: restarting service""#).unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::Log {
        message: "Step 1: restarting service".into()
      }
    );
  }

  // ── Edge cases / error tests ─────────────────────────────────

  #[test]
  fn parse_empty_input() {
    assert_eq!(parse_operation(""), Err(ParseError::EmptyInput));
  }

  #[test]
  fn parse_whitespace_only() {
    assert_eq!(parse_operation("   "), Err(ParseError::EmptyInput));
  }

  #[test]
  fn parse_unknown_operation() {
    let err = parse_operation("HACK_SYSTEM root").unwrap_err();
    assert_eq!(err, ParseError::UnknownOperation("HACK_SYSTEM".into()));
  }

  #[test]
  fn parse_missing_required_arg() {
    let err = parse_operation("RESTART_SERVICE").unwrap_err();
    match err {
      ParseError::MalformedArgs { operation, .. } => {
        assert_eq!(operation, "RESTART_SERVICE");
      }
      other => panic!("expected MalformedArgs, got: {other:?}"),
    }
  }

  #[test]
  fn parse_too_many_args() {
    let err = parse_operation("FLUSH_DNS extra_arg").unwrap_err();
    match err {
      ParseError::MalformedArgs { operation, .. } => {
        assert_eq!(operation, "FLUSH_DNS");
      }
      other => panic!("expected MalformedArgs, got: {other:?}"),
    }
  }

  #[test]
  fn parse_invalid_port() {
    let err = parse_operation("CHECK_PORT abc").unwrap_err();
    match err {
      ParseError::MalformedArgs { operation, reason } => {
        assert_eq!(operation, "CHECK_PORT");
        assert!(reason.contains("invalid port"));
      }
      other => panic!("expected MalformedArgs, got: {other:?}"),
    }
  }

  #[test]
  fn parse_invalid_wait_seconds() {
    let err = parse_operation("WAIT not_a_number").unwrap_err();
    match err {
      ParseError::MalformedArgs { operation, .. } => {
        assert_eq!(operation, "WAIT");
      }
      other => panic!("expected MalformedArgs, got: {other:?}"),
    }
  }

  #[test]
  fn parse_invalid_on_fail_policy() {
    let err = parse_operation("RESTART_SERVICE cups ON_FAIL EXPLODE").unwrap_err();
    assert_eq!(err, ParseError::InvalidOnFail("EXPLODE".into()));
  }

  #[test]
  fn parse_retry_missing_count() {
    let err = parse_operation("RESTART_SERVICE cups ON_FAIL RETRY").unwrap_err();
    assert_eq!(
      err,
      ParseError::InvalidRetryCount("missing retry count after RETRY".into())
    );
  }

  #[test]
  fn parse_retry_invalid_count() {
    let err = parse_operation("RESTART_SERVICE cups ON_FAIL RETRY abc").unwrap_err();
    assert_eq!(err, ParseError::InvalidRetryCount("abc".into()));
  }

  #[test]
  fn parse_unterminated_quote() {
    let err = parse_operation(r#"LOG "hello"#).unwrap_err();
    assert_eq!(err, ParseError::UnterminatedQuote);
  }

  #[test]
  fn parse_preserves_raw() {
    let raw = "RESTART_SERVICE cups ON_FAIL RETRY 3";
    let parsed = parse_operation(raw).unwrap();
    assert_eq!(parsed.raw, raw);
  }

  #[test]
  fn parse_leading_trailing_whitespace() {
    let parsed = parse_operation("  FLUSH_DNS  ").unwrap();
    assert_eq!(parsed.operation, JfxOperation::FlushDns);
    assert_eq!(parsed.raw, "FLUSH_DNS");
  }

  #[test]
  fn parse_run_system_tool_multiple_args() {
    let parsed = parse_operation("RUN_SYSTEM_TOOL dism /Online /Cleanup-Image").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::RunSystemTool {
        tool: "dism".into(),
        args: vec!["/Online".into(), "/Cleanup-Image".into()]
      }
    );
  }

  #[test]
  fn error_display_empty() {
    assert_eq!(ParseError::EmptyInput.to_string(), "empty operation string");
  }

  #[test]
  fn error_display_unknown() {
    assert_eq!(
      ParseError::UnknownOperation("FOO".into()).to_string(),
      "unknown operation: FOO"
    );
  }

  #[test]
  fn parse_check_registry() {
    let parsed = parse_operation(r"CHECK_REGISTRY exists HKLM\SOFTWARE\Test").unwrap();
    assert_eq!(
      parsed.operation,
      JfxOperation::CheckRegistry {
        path: r"HKLM\SOFTWARE\Test".into()
      }
    );
  }

  /// Regression: every name in `ALL_OPERATION_NAMES` is declared "known"
  /// (`is_known_operation` returns true), so `build_operation` must be able to
  /// construct it. A failing operation may return a different error (e.g.
  /// `MalformedArgs` when the representative args don't fit), but it must never
  /// return `UnknownOperation` — that means the vocabulary and the parser
  /// disagree, which is the bug this guards against.
  #[test]
  fn build_operation_covers_all_declared_names() {
    // Representative args, probed across several arities so each op (needing
    // 0/1/2/3 args) gets a shot at a non-UnknownOperation result.
    let candidate_args: &[Vec<String>] = &[
      vec![],
      vec!["1".into()],
      vec!["a".into(), "b".into()],
      vec!["a".into(), "b".into(), "c".into()],
    ];

    let mut still_unknown = Vec::new();
    for &name in crate::operations::ALL_OPERATION_NAMES {
      let never_unknown = candidate_args.iter().any(|args| {
        !matches!(
          build_operation(name, args),
          Err(ParseError::UnknownOperation(_))
        )
      });
      if !never_unknown {
        still_unknown.push(name);
      }
    }

    assert!(
      still_unknown.is_empty(),
      "build_operation returned UnknownOperation for declared ops: {still_unknown:?}"
    );
  }

  #[test]
  fn verify_and_if_preserve_whitespace_quoted_paths_for_nested_parsing() {
    let verify = parse_operation(
      r"VERIFY CHECK_REGISTRY exists 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power' == true ON_FAIL ROLLBACK",
    )
    .expect("VERIFY with space-containing registry path should parse");
    let JfxOperation::Verify { criteria } = verify.operation else {
      panic!("expected Verify operation");
    };
    let lhs = criteria.split("==").next().expect("comparison lhs").trim();
    let nested = parse_operation(lhs).expect("nested CHECK_REGISTRY should re-parse cleanly");
    assert_eq!(
      nested.operation,
      JfxOperation::CheckRegistry {
        path: r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power".into(),
      }
    );

    let if_op = parse_operation(r"IF CHECK_FILE exists 'C:\Program Files\My App\app.exe' == true")
      .expect("IF with space-containing file path should parse");
    let JfxOperation::If { condition } = if_op.operation else {
      panic!("expected If operation");
    };
    let if_lhs = condition.split("==").next().expect("comparison lhs").trim();
    let nested_file = parse_operation(if_lhs).expect("nested CHECK_FILE should re-parse cleanly");
    assert_eq!(
      nested_file.operation,
      JfxOperation::CheckFile {
        path: r"C:\Program Files\My App\app.exe".into(),
      }
    );
  }

  #[test]
  fn join_condition_tokens_uses_double_quotes_for_single_quote_tokens_and_fails_closed_on_both() {
    let joined = join_condition_tokens("VERIFY", &["CHECK_FILE".into(), "it's here".into()])
      .expect("single-quote token should re-quote with double quotes");
    assert_eq!(joined, "CHECK_FILE \"it's here\"");
    assert_eq!(
      tokenize(&joined).expect("re-tokenize double-quoted token"),
      vec!["CHECK_FILE", "it's here"]
    );

    let single = join_condition_tokens("VERIFY", &["DNS resolves correctly".into()])
      .expect("single-token verify text should pass through verbatim");
    assert_eq!(single, "DNS resolves correctly");

    let err = join_condition_tokens("VERIFY", &["CHECK_FILE".into(), "a'b\"c".into()])
      .expect_err("multi-token arg with both quote kinds must fail closed");
    assert!(matches!(err, ParseError::MalformedArgs { .. }));
  }

  #[test]
  fn wait_enforces_min_and_max_seconds_bounds() {
    assert_eq!(
      parse_operation("WAIT 1").unwrap().operation,
      JfxOperation::Wait { seconds: 1 }
    );
    assert_eq!(
      parse_operation("WAIT 3600").unwrap().operation,
      JfxOperation::Wait { seconds: 3600 }
    );
    assert!(matches!(
      parse_operation("WAIT 0"),
      Err(ParseError::MalformedArgs { .. })
    ));
    assert!(matches!(
      parse_operation("WAIT 3601"),
      Err(ParseError::MalformedArgs { .. })
    ));
    assert!(matches!(
      parse_operation("WAIT 99999999"),
      Err(ParseError::MalformedArgs { .. })
    ));
  }
}
