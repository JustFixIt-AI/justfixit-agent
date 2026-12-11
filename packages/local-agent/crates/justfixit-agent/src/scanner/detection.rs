//! Detection rule evaluator for JFX packages.
//!
//! Evaluates the `diagnostics.detection_rules` DSL from JFX packages
//! against the current system state using read-only native Rust APIs and
//! argv-only OS queries (never a shell).

use super::jfx_scanner;
use crate::agent::native_ops::validate_registry_operation_policy;
use crate::safety::{ast_analyzer, pattern_rules};
use crate::security::command_whitelist;
use justfixit_jfx::platform::validate_hostname_or_ip;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Bounded TCP connect timeout for `CHECK_NETWORK` reachability probes.
const NETWORK_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded TCP connect timeout for `CHECK_PORT` probes.
const PORT_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounded subprocess timeout for `CHECK_SERVICE` OS queries.
const SERVICE_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Poll interval while waiting for bounded `CHECK_SERVICE` subprocesses.
const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Maximum bytes captured per pipe (stdout / stderr) from bounded service queries.
const MAX_BOUNDED_CMD_OUTPUT_BYTES: u64 = 64 * 1024;
/// Maximum resolved socket addresses probed per network/port check.
const MAX_ADDR_PROBES: usize = 2;
/// Maximum allowed service name length for `CHECK_SERVICE`.
const MAX_SERVICE_NAME_LEN: usize = 128;

/// Result of evaluating a single detection rule.
#[derive(Debug)]
pub struct DetectionResult {
  pub rule: String,
  pub matched: bool,
  pub detail: String,
}

/// Evaluate a list of detection rules from a JFX package.
/// Returns (matched, details) — matched is true if the problem is detected.
///
/// `applies_when` controls AND vs OR logic:
/// - "ANY" (default): at least one rule must match
/// - "ALL": every rule must match
pub fn evaluate_rules(rules: &[String], applies_when: &str) -> (bool, Vec<DetectionResult>) {
  let mut results = Vec::new();

  for rule in rules {
    let result = evaluate_single_rule(rule);
    results.push(result);
  }

  let matched = match applies_when {
    "ALL" => results.iter().all(|r| r.matched),
    _ => results.iter().any(|r| r.matched),
  };

  (matched, results)
}

fn evaluate_single_rule(rule: &str) -> DetectionResult {
  let parts: Vec<&str> = rule.splitn(2, ' ').collect();
  let cmd_type = parts.first().copied().unwrap_or("");
  let args = parts.get(1).copied().unwrap_or("");

  match cmd_type {
    "CHECK_DISK" => eval_check_disk(rule, args),
    "CHECK_FILE" => eval_check_file(rule, args),
    "CHECK_DIR_SIZE" => eval_check_dir_size(rule, args),
    "CHECK_COMMAND_OUTPUT" => eval_check_command_output(rule, args),
    "CHECK_FILE_COUNT" => eval_check_file_count(rule, args),
    "CHECK_PROCESS" => eval_check_process(rule, args),
    "CHECK_PLIST" => eval_check_plist(rule, args),
    "CHECK_SERVICE" => eval_check_service(rule, args),
    "CHECK_REGISTRY" => eval_check_registry(rule, args),
    "READ_REGISTRY" => eval_read_registry(rule, args),
    "CHECK_NETWORK" => eval_check_network(rule, args),
    "CHECK_DNS" => eval_check_dns(rule, args),
    "CHECK_PERMISSION" => eval_check_permission(rule, args),
    "GET_OS_VERSION" => eval_get_os_version(rule, args),
    "CHECK_PORT" => eval_check_port(rule, args),
    "RUN_COMMAND" => eval_run_command(rule, args),
    _ => {
      debug!(rule = rule, "unknown detection rule type, skipping");
      DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("Unknown rule type: {cmd_type}"),
      }
    }
  }
}

/// Validate a filesystem path used by `CHECK_FILE`, `CHECK_DIR_SIZE`,
/// `CHECK_FILE_COUNT`, `CHECK_PLIST`, or `CHECK_DISK`.
fn validate_diagnostic_path(path: &str, allow_root: bool) -> Result<String, String> {
  let expanded = expand_path(path);
  if expanded.is_empty() || expanded.starts_with('-') || expanded.chars().any(|c| c.is_control()) {
    return Err(format!("invalid or flag-like diagnostic path '{path}'"));
  }
  if !(allow_root && expanded == "/")
    && command_whitelist::policy().is_sensitive_read_path(&expanded)
  {
    return Err(format!("sensitive or denied path '{path}'"));
  }
  Ok(expanded)
}

/// CHECK_DISK space / <threshold_percent>
/// e.g., "CHECK_DISK space / 85" → true if disk > 85% full
fn eval_check_disk(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let mount_raw = parts.get(1).copied().unwrap_or("/");
  let threshold: f64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(90.0);

  let mount = match validate_diagnostic_path(mount_raw, true) {
    Ok(m) => m,
    Err(reason) => {
      warn!(mount = %mount_raw, reason = %reason, "CHECK_DISK blocked by safety pipeline");
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  let output = run_cmd("df", &["-h", "--", &mount]);
  let Some(usage_pct) = output.lines().nth(1).and_then(|line| {
    line
      .split_whitespace()
      .nth(4)
      .and_then(|s| parse_finite_f64(s.trim_end_matches('%')))
  }) else {
    return DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!("Unable to determine disk usage for {mount}"),
    };
  };

  let matched = usage_pct > threshold;
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Disk {mount} is {usage_pct:.0}% full (threshold: {threshold}%)"),
  }
}

/// CHECK_FILE exists <path>
fn eval_check_file(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.splitn(2, ' ').collect();
  let check_type = parts.first().copied().unwrap_or("exists");
  let raw_path = parts.get(1).copied().unwrap_or("");
  eval_structured_file_inner(rule, raw_path, check_type, "")
}

/// Evaluate a structured `type: file` diagnostic rule directly without string-DSL re-parsing.
pub(crate) fn eval_structured_file(
  raw_path: &str,
  check_type: &str,
  value: &str,
) -> DetectionResult {
  let rule = format!("file:{check_type}:{raw_path}");
  eval_structured_file_inner(&rule, raw_path, check_type, value)
}

fn eval_structured_file_inner(
  rule: &str,
  raw_path: &str,
  check_type: &str,
  value: &str,
) -> DetectionResult {
  if check_type == "size_gt" {
    let threshold_gb: f64 = value.parse().unwrap_or(5.0);
    return eval_dir_size_inner(rule, raw_path, threshold_gb);
  }

  let path = match validate_diagnostic_path(raw_path, true) {
    Ok(p) => p,
    Err(reason) => {
      warn!(path = %raw_path, reason = %reason, "CHECK_FILE blocked by safety pipeline");
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  match check_type {
    "exists" => {
      let exists = std::path::Path::new(&path).exists();
      DetectionResult {
        rule: rule.to_string(),
        matched: exists,
        detail: format!("{path} exists: {exists}"),
      }
    }
    "missing" | "not_exists" => {
      let missing = !std::path::Path::new(&path).exists();
      DetectionResult {
        rule: rule.to_string(),
        matched: missing,
        detail: format!("{path} missing: {missing}"),
      }
    }
    _ => DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!("Unknown CHECK_FILE type: {check_type}"),
    },
  }
}

/// CHECK_DIR_SIZE <path> <threshold_gb>
/// e.g., "CHECK_DIR_SIZE ~/Library/Caches 10" → true if > 10GB
fn eval_check_dir_size(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let raw_path = parts.first().copied().unwrap_or("");
  let threshold_gb: f64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5.0);
  eval_dir_size_inner(rule, raw_path, threshold_gb)
}

fn eval_dir_size_inner(rule: &str, raw_path: &str, threshold_gb: f64) -> DetectionResult {
  let path = match validate_diagnostic_path(raw_path, false) {
    Ok(p) => p,
    Err(reason) => {
      warn!(path = %raw_path, reason = %reason, "CHECK_DIR_SIZE blocked by safety pipeline");
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  let output = run_cmd("du", &["-sk", "--", &path]);
  let Some(kb) = output.split_whitespace().next().and_then(parse_finite_f64) else {
    return DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!("Unable to determine directory size for {path}"),
    };
  };
  let gb = kb / 1_048_576.0;

  let matched = gb > threshold_gb;
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("{path} is {gb:.1} GB (threshold: {threshold_gb} GB)"),
  }
}

/// CHECK_COMMAND_OUTPUT <command> <operator> <expected>
/// e.g., "CHECK_COMMAND_OUTPUT 'fdesetup status' contains 'FileVault is Off'"
fn eval_check_command_output(rule: &str, args: &str) -> DetectionResult {
  // Parse: 'command args' operator 'expected'
  let (cmd_str, rest) = extract_quoted_and_rest(args);
  let parts: Vec<&str> = rest.trim().splitn(2, ' ').collect();
  let operator = parts.first().copied().unwrap_or("contains");
  let expected = parts
    .get(1)
    .copied()
    .unwrap_or("")
    .trim_matches('\'')
    .trim_matches('"');

  let (program, cmd_args) = match validate_and_parse_diagnostic_command(&cmd_str) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(
        command = %cmd_str,
        reason = %reason,
        "CHECK_COMMAND_OUTPUT blocked by safety pipeline"
      );
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  let arg_refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
  let output = run_cmd(&program, &arg_refs);

  let matched = match operator {
    "contains" => output.contains(expected),
    "not_contains" => !output.contains(expected),
    "equals" => output.trim() == expected,
    "greater_than" => match (parse_finite_f64(output.trim()), parse_finite_f64(expected)) {
      (Some(val), Some(exp)) => val > exp,
      _ => false,
    },
    "less_than" => match (parse_finite_f64(output.trim()), parse_finite_f64(expected)) {
      (Some(val), Some(exp)) => val < exp,
      _ => false,
    },
    _ => false,
  };

  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Command output {operator} '{expected}': {matched}"),
  }
}

/// CHECK_FILE_COUNT <path> <glob> <threshold>
/// e.g., "CHECK_FILE_COUNT ~/Library/LaunchAgents *.plist 10"
fn eval_check_file_count(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let raw_dir = parts.first().copied().unwrap_or("");
  let pattern = parts.get(1).copied().unwrap_or("*");
  let threshold: usize = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);

  let dir = match validate_diagnostic_path(raw_dir, false) {
    Ok(d) => d,
    Err(reason) => {
      warn!(dir = %raw_dir, reason = %reason, "CHECK_FILE_COUNT blocked by safety pipeline");
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  let count = std::fs::read_dir(&dir)
    .map(|entries| {
      entries
        .filter_map(|e| e.ok())
        .filter(|e| {
          let name = e.file_name().to_string_lossy().to_string();
          if pattern == "*" {
            return true;
          }
          let ext = pattern.trim_start_matches("*.");
          name.ends_with(ext)
        })
        .count()
    })
    .unwrap_or(0);

  let matched = count > threshold;
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("{dir} has {count} files matching {pattern} (threshold: {threshold})"),
  }
}

/// Evaluate a structured `type: process` diagnostic rule directly.
pub(crate) fn eval_structured_process(
  proc_name: &str,
  condition: &str,
  threshold: f64,
) -> DetectionResult {
  let rule = format!("process:{proc_name}:{condition}:{threshold}");
  eval_process_inner(&rule, proc_name, condition, threshold)
}

/// CHECK_PROCESS <name> <condition>
/// e.g., "CHECK_PROCESS mds_stores cpu_gt 80"
fn eval_check_process(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let proc_name = parts.first().copied().unwrap_or("");
  let condition = parts.get(1).copied().unwrap_or("running");
  let threshold: f64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);
  eval_process_inner(rule, proc_name, condition, threshold)
}

fn eval_process_inner(
  rule: &str,
  proc_name: &str,
  condition: &str,
  threshold: f64,
) -> DetectionResult {
  let output = run_cmd("ps", &["-eo", "pcpu,pmem,comm"]);
  let proc_lines: Vec<&str> = output.lines().filter(|l| l.contains(proc_name)).collect();

  match condition {
    "running" => {
      let is_running = !proc_lines.is_empty();
      DetectionResult {
        rule: rule.to_string(),
        matched: is_running,
        detail: format!("{proc_name} running: {is_running}"),
      }
    }
    "not_running" => {
      let not_running = proc_lines.is_empty();
      DetectionResult {
        rule: rule.to_string(),
        matched: not_running,
        detail: format!("{proc_name} not running: {not_running}"),
      }
    }
    "cpu_gt" => {
      let max_cpu: f64 = proc_lines
        .iter()
        .filter_map(|l| l.split_whitespace().next()?.parse::<f64>().ok())
        .fold(0.0_f64, f64::max);
      let matched = max_cpu > threshold;
      DetectionResult {
        rule: rule.to_string(),
        matched,
        detail: format!("{proc_name} CPU: {max_cpu:.1}% (threshold: {threshold}%)"),
      }
    }
    _ => DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!("Unknown process condition: {condition}"),
    },
  }
}

/// Evaluate a structured `type: plist` diagnostic rule directly.
pub(crate) fn eval_structured_plist(
  raw_path: &str,
  key: &str,
  operator: &str,
  expected: &str,
) -> DetectionResult {
  let rule = format!("plist:{raw_path}:{key}:{operator}");
  eval_plist_inner(&rule, raw_path, key, operator, expected)
}

/// CHECK_PLIST <path> <key> <operator> <value>
fn eval_check_plist(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let raw_path = parts.first().copied().unwrap_or("");
  let key = parts.get(1).copied().unwrap_or("");
  let operator = parts.get(2).copied().unwrap_or("exists");
  let expected = parts.get(3).copied().unwrap_or("");
  eval_plist_inner(rule, raw_path, key, operator, expected)
}

fn eval_plist_inner(
  rule: &str,
  raw_path: &str,
  key: &str,
  operator: &str,
  expected: &str,
) -> DetectionResult {
  let path = match validate_diagnostic_path(raw_path, false) {
    Ok(p) => p,
    Err(reason) => {
      warn!(path = %raw_path, reason = %reason, "CHECK_PLIST blocked by safety pipeline");
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };
  if key.is_empty() || key.starts_with('-') || key.chars().any(|c| c.is_control()) {
    warn!(key = %key, "CHECK_PLIST blocked: invalid plist key");
    return DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!("BLOCKED by safety pipeline: invalid plist key '{key}'"),
    };
  }

  let output = run_cmd("defaults", &["read", &path, key]);
  let value = output.trim();

  let matched = match operator {
    "equals" => value == expected,
    "not_equals" => value != expected,
    "exists" => !value.is_empty() && !value.contains("does not exist"),
    _ => false,
  };

  // Deliberately omit raw plist value from detail to avoid leaking preference secrets
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Plist {path} key {key} ({operator}): {matched}"),
  }
}

/// Validate and tokenize a diagnostic command for direct execution via
/// `Command::new(program).args(args)` — never `sh -c`.
fn validate_and_parse_diagnostic_command(cmd_str: &str) -> Result<(String, Vec<String>), String> {
  // Enforce canonical diagnostic read-only allowlist, metacharacter block,
  // trusted command path, dangerous flag restrictions, and sensitive-path checks.
  jfx_scanner::diagnostic_command_safety_check(cmd_str)?;

  let tokens = shlex::split(cmd_str.trim())
    .ok_or_else(|| "malformed quoting in diagnostic command".to_string())?;
  let Some((program, raw_args)) = tokens.split_first() else {
    return Err("empty diagnostic command".to_string());
  };

  if !command_whitelist::is_trusted_command_path(program) {
    return Err(format!("untrusted command path '{program}'"));
  }

  let base_cmd = command_whitelist::base_command_name(program).to_lowercase();

  // Expand leading `~/` on individual argument tokens (never on program path).
  let expanded_args: Vec<String> = raw_args.iter().map(|a| expand_path(a)).collect();
  let arg_refs: Vec<&str> = expanded_args.iter().map(String::as_str).collect();

  // Re-verify expanded argument paths against denied / sensitive read policy
  // (catches tilde-expanded paths such as `~/Library/Keychains/...` and symlinks).
  let policy = command_whitelist::policy();
  for arg in &arg_refs {
    for candidate in command_whitelist::extract_arg_path_candidates(arg) {
      if policy.is_sensitive_read_path(candidate) {
        return Err(format!("sensitive or denied path '{arg}'"));
      }
    }
  }

  // Defense-in-depth L1 + L2 safety checks on the expanded command tokens
  let joined_args = expanded_args.join(" ");
  let l1 = pattern_rules::analyze_command(&base_cmd, &[joined_args.as_str()]);
  if let pattern_rules::PatternVerdict::Block {
    category, reason, ..
  } = l1
  {
    return Err(format!("L1 ({category}): {reason}"));
  }

  let l2 = ast_analyzer::analyze_command(&base_cmd, &arg_refs);
  if let ast_analyzer::AstAction::Block { reason } = &l2.action {
    return Err(format!("L2 (blast_radius={}): {reason}", l2.blast_radius));
  }

  Ok((program.clone(), expanded_args))
}

/// Evaluate a structured `type: command` diagnostic rule directly without
/// string-DSL `'...'` round-tripping (safe for commands containing quotes).
pub(crate) fn eval_structured_command(
  cmd_str: &str,
  match_mode: &str,
  expected: &str,
) -> DetectionResult {
  let rule = format!("command:{cmd_str}");
  let (program, cmd_args) = match validate_and_parse_diagnostic_command(cmd_str) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(
        command = %cmd_str,
        reason = %reason,
        "structured diagnostic command blocked by safety pipeline"
      );
      return DetectionResult {
        rule,
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  let arg_refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
  let output = run_cmd(&program, &arg_refs);
  let output_trimmed = output.trim();

  let (matched, detail) = match match_mode {
    "contains" => {
      let m = output_trimmed.contains(expected);
      (m, format!("output contains '{expected}': {m}"))
    }
    "not_contains" => {
      let m = !output_trimmed.contains(expected);
      (m, format!("output not contains '{expected}': {m}"))
    }
    "equals" => {
      let m = output_trimmed == expected;
      (m, format!("output equals '{expected}': {m}"))
    }
    other if other.starts_with("CHECK_OUTPUT") => {
      let check_part = other.strip_prefix("CHECK_OUTPUT").unwrap_or("").trim();
      parse_check_output(output_trimmed, check_part)
    }
    _ => {
      let m = !output_trimmed.is_empty();
      (m, format!("command produced output: {m}"))
    }
  };

  DetectionResult {
    rule,
    matched,
    detail: format!("{detail} (raw: '{}')", truncate(output_trimmed, 100)),
  }
}

/// RUN_COMMAND '<command>' CHECK_OUTPUT <op> <value>
/// Also handles: RUN_COMMAND '<command>' contains '<text>'
/// Executes strictly via `Command::new(program).args(args)` — never a shell.
fn eval_run_command(rule: &str, args: &str) -> DetectionResult {
  let (cmd_str, rest) = extract_quoted_and_rest(args);
  let rest = rest.trim();

  let (program, cmd_args) = match validate_and_parse_diagnostic_command(&cmd_str) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(
          command = %cmd_str,
          reason = %reason,
          "RUN_COMMAND blocked by safety pipeline"
      );
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("BLOCKED by safety pipeline: {reason}"),
      };
    }
  };

  let arg_refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
  let output = run_cmd(&program, &arg_refs);
  let output_trimmed = output.trim();

  // Parse the check condition
  // Format: CHECK_OUTPUT > 1234  OR  contains 'text'  OR  not_contains 'text'
  let (matched, detail) = if rest.starts_with("CHECK_OUTPUT") {
    let check_part = rest.strip_prefix("CHECK_OUTPUT").unwrap_or("").trim();
    parse_check_output(output_trimmed, check_part)
  } else if rest.starts_with("contains") {
    let expected = rest
      .strip_prefix("contains")
      .unwrap_or("")
      .trim()
      .trim_matches('\'')
      .trim_matches('"');
    let m = output_trimmed.contains(expected);
    (m, format!("output contains '{expected}': {m}"))
  } else if rest.starts_with("not_contains") {
    let expected = rest
      .strip_prefix("not_contains")
      .unwrap_or("")
      .trim()
      .trim_matches('\'')
      .trim_matches('"');
    let m = !output_trimmed.contains(expected);
    (m, format!("output not contains '{expected}': {m}"))
  } else if rest.starts_with("equals") {
    let expected = rest
      .strip_prefix("equals")
      .unwrap_or("")
      .trim()
      .trim_matches('\'')
      .trim_matches('"');
    let m = output_trimmed == expected;
    (m, format!("output equals '{expected}': {m}"))
  } else {
    // No condition — just check if command succeeded with non-empty output
    let m = !output_trimmed.is_empty();
    (m, format!("command produced output: {m}"))
  };

  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("{detail} (raw: '{}')", truncate(output_trimmed, 100)),
  }
}

fn parse_check_output(output: &str, condition: &str) -> (bool, String) {
  let condition = condition.trim();
  if condition.is_empty() {
    return (!output.is_empty(), "has output".to_string());
  }

  // Handle text-based checks: "contains 'text'", "not_contains 'text'"
  if condition.starts_with("contains") {
    let expected = condition
      .strip_prefix("contains")
      .unwrap_or("")
      .trim()
      .trim_matches('\'')
      .trim_matches('"');
    let m = output.contains(expected);
    return (m, format!("output contains '{expected}': {m}"));
  }
  if condition.starts_with("not_contains") {
    let expected = condition
      .strip_prefix("not_contains")
      .unwrap_or("")
      .trim()
      .trim_matches('\'')
      .trim_matches('"');
    let m = !output.contains(expected);
    return (m, format!("output not contains '{expected}': {m}"));
  }

  // Parse numeric operator and value: "> 1234", "< 50", ">= 10", "== 0", "!= 0"
  let (op, val_str) = if let Some(rest) = condition.strip_prefix(">=") {
    (">=", rest.trim())
  } else if let Some(rest) = condition.strip_prefix("<=") {
    ("<=", rest.trim())
  } else if let Some(rest) = condition.strip_prefix("==") {
    ("==", rest.trim())
  } else if let Some(rest) = condition.strip_prefix("!=") {
    ("!=", rest.trim())
  } else if let Some(rest) = condition.strip_prefix('>') {
    (">", rest.trim())
  } else if let Some(rest) = condition.strip_prefix('<') {
    ("<", rest.trim())
  } else {
    return (
      false,
      format!("unknown CHECK_OUTPUT condition: {condition}"),
    );
  };

  // Strip quotes from value
  let val_str = val_str.trim_matches('\'').trim_matches('"');

  // Parse output as a finite number — fail closed on empty or non-numeric output
  // rather than defaulting to 0.0 (which would falsely satisfy `== 0` / `<= 0` / `< N`).
  let Some(output_val) = parse_finite_f64_token(output) else {
    return (
      false,
      format!("non-numeric or empty output cannot satisfy '{op} {val_str}'"),
    );
  };
  let Some(threshold) = parse_finite_f64(val_str) else {
    return (
      false,
      format!("invalid numeric threshold '{val_str}' for operator '{op}'"),
    );
  };

  let matched = match op {
    ">" => output_val > threshold,
    "<" => output_val < threshold,
    ">=" => output_val >= threshold,
    "<=" => output_val <= threshold,
    "==" => (output_val - threshold).abs() < 0.001,
    "!=" => (output_val - threshold).abs() >= 0.001,
    _ => false,
  };

  (matched, format!("{output_val} {op} {threshold}: {matched}"))
}

// ---------------------------------------------------------------------------
// Read-only catalog detection rule evaluators (zero shell)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoolOp {
  Eq,
  Ne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceQueryStatus {
  Running,
  Stopped,
  Paused,
  Unknown,
}

fn parse_finite_f64(raw: &str) -> Option<f64> {
  raw.trim().parse::<f64>().ok().filter(|v| v.is_finite())
}

fn parse_finite_f64_token(output: &str) -> Option<f64> {
  output.split_whitespace().find_map(parse_finite_f64)
}

/// Quote-aware tokenizer for detection rule arguments.
/// Preserves backslashes verbatim inside single quotes (required for Windows
/// registry paths such as `'HKLM\SOFTWARE\Microsoft\Windows Defender'`).
fn tokenize_rule_args(input: &str) -> Result<Vec<String>, String> {
  let mut tokens = Vec::new();
  let mut current = String::new();
  let mut in_token = false;
  let mut chars = input.chars().peekable();

  while let Some(ch) = chars.next() {
    match ch {
      '\'' => {
        in_token = true;
        let mut closed = false;
        for c in chars.by_ref() {
          if c == '\'' {
            closed = true;
            break;
          }
          current.push(c);
        }
        if !closed {
          return Err("unclosed single quote in detection rule".to_string());
        }
      }
      '"' => {
        in_token = true;
        let mut closed = false;
        while let Some(c) = chars.next() {
          if c == '"' {
            closed = true;
            break;
          }
          if c == '\\' && chars.peek() == Some(&'"') {
            if let Some(escaped) = chars.next() {
              current.push(escaped);
            }
          } else {
            current.push(c);
          }
        }
        if !closed {
          return Err("unclosed double quote in detection rule".to_string());
        }
      }
      c if c.is_whitespace() => {
        if in_token {
          tokens.push(std::mem::take(&mut current));
          in_token = false;
        }
      }
      other => {
        in_token = true;
        current.push(other);
      }
    }
  }
  if in_token {
    tokens.push(current);
  }
  Ok(tokens)
}

fn parse_bool_literal(raw: &str) -> Option<bool> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "true" => Some(true),
    "false" => Some(false),
    _ => None,
  }
}

fn parse_bool_comparison(
  tokens: &[String],
  default_expected: bool,
) -> Result<(BoolOp, bool), String> {
  match tokens {
    [] => Ok((BoolOp::Eq, default_expected)),
    [val] => parse_bool_literal(val)
      .map(|b| (BoolOp::Eq, b))
      .ok_or_else(|| format!("expected boolean literal, got '{val}'")),
    [op, val] => {
      let bool_op = match op.trim().to_ascii_lowercase().as_str() {
        "==" | "equals" => BoolOp::Eq,
        "!=" | "not_equals" => BoolOp::Ne,
        other => return Err(format!("unsupported boolean operator '{other}'")),
      };
      let expected =
        parse_bool_literal(val).ok_or_else(|| format!("expected boolean literal, got '{val}'"))?;
      Ok((bool_op, expected))
    }
    _ => Err(format!(
      "unexpected trailing tokens in boolean comparison: {}",
      tokens.join(" ")
    )),
  }
}

const fn compare_bool(actual: bool, op: BoolOp, expected: bool) -> bool {
  match op {
    BoolOp::Eq => actual == expected,
    BoolOp::Ne => actual != expected,
  }
}

fn blocked_result(rule: &str, reason: &str) -> DetectionResult {
  DetectionResult {
    rule: rule.to_string(),
    matched: false,
    detail: format!("BLOCKED by safety pipeline: {reason}"),
  }
}

/// Validate a service name for `CHECK_SERVICE`: `[A-Za-z0-9._@-]+`, non-empty,
/// bounded length, never starting with `-` (prevents flag injection into
/// `sc.exe`, `systemctl`, or `launchctl`).
fn validate_service_name(name: &str) -> Result<&str, String> {
  let trimmed = name.trim();
  if trimmed.is_empty() || trimmed.len() > MAX_SERVICE_NAME_LEN {
    return Err(format!("invalid service name length: '{name}'"));
  }
  if trimmed.starts_with('-') || trimmed.starts_with('/') {
    return Err(format!("flag-like service name rejected: '{name}'"));
  }
  if !trimmed
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
  {
    return Err(format!("disallowed characters in service name: '{name}'"));
  }
  Ok(trimmed)
}

fn parse_expected_service_state(raw: &str) -> Result<ServiceQueryStatus, String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "running" | "active" => Ok(ServiceQueryStatus::Running),
    "stopped" | "inactive" | "not_running" => Ok(ServiceQueryStatus::Stopped),
    "paused" => Ok(ServiceQueryStatus::Paused),
    other => Err(format!("unsupported service state '{other}'")),
  }
}

fn parse_service_rule(args: &str) -> Result<(String, BoolOp, ServiceQueryStatus), String> {
  let tokens = tokenize_rule_args(args)?;
  let slice = if tokens
    .first()
    .is_some_and(|t| t.eq_ignore_ascii_case("status"))
  {
    &tokens[1..]
  } else {
    &tokens[..]
  };

  let Some((raw_name, rest)) = slice.split_first() else {
    return Err("missing service name in CHECK_SERVICE".to_string());
  };
  let name = validate_service_name(raw_name)?.to_string();

  match rest {
    [] => Ok((name, BoolOp::Eq, ServiceQueryStatus::Running)),
    [state] => Ok((name, BoolOp::Eq, parse_expected_service_state(state)?)),
    [op, state] => {
      let cmp = match op.trim().to_ascii_lowercase().as_str() {
        "==" | "equals" => BoolOp::Eq,
        "!=" | "not_equals" => BoolOp::Ne,
        other => return Err(format!("unsupported CHECK_SERVICE operator '{other}'")),
      };
      Ok((name, cmp, parse_expected_service_state(state)?))
    }
    _ => Err(format!("malformed CHECK_SERVICE rule arguments: '{args}'")),
  }
}

#[allow(dead_code)]
fn parse_sc_query_status(output: &str) -> ServiceQueryStatus {
  for line in output.lines() {
    let upper = line.to_ascii_uppercase();
    if upper.contains("STATE") {
      if upper.contains("RUNNING") {
        return ServiceQueryStatus::Running;
      }
      if upper.contains("PAUSED") || upper.contains("PAUSE_PENDING") {
        return ServiceQueryStatus::Paused;
      }
      if upper.contains("STOPPED") || upper.contains("STOP_PENDING") {
        return ServiceQueryStatus::Stopped;
      }
    }
  }
  ServiceQueryStatus::Unknown
}

#[allow(dead_code)]
fn parse_systemctl_is_active(output: &str) -> ServiceQueryStatus {
  match output.trim().to_ascii_lowercase().as_str() {
    "active" | "reloading" => ServiceQueryStatus::Running,
    "inactive" | "failed" | "deactivating" => ServiceQueryStatus::Stopped,
    _ => ServiceQueryStatus::Unknown,
  }
}

#[allow(dead_code)]
fn parse_launchctl_list(output: &str, success: bool) -> ServiceQueryStatus {
  if !success || output.contains("Could not find service") {
    return ServiceQueryStatus::Unknown;
  }
  if output.lines().any(|line| {
    let trimmed = line.trim();
    trimmed.starts_with("\"PID\"") && trimmed.contains('=')
  }) {
    ServiceQueryStatus::Running
  } else if output.contains("\"Label\"") {
    ServiceQueryStatus::Stopped
  } else {
    ServiceQueryStatus::Unknown
  }
}

fn compare_service_status(
  actual: ServiceQueryStatus,
  op: BoolOp,
  expected: ServiceQueryStatus,
) -> bool {
  if actual == ServiceQueryStatus::Unknown {
    return false;
  }
  match op {
    BoolOp::Eq => actual == expected,
    BoolOp::Ne => actual != expected,
  }
}

fn query_service_status(name: &str) -> ServiceQueryStatus {
  #[cfg(windows)]
  {
    let Some((_, output)) = run_cmd_bounded("sc.exe", &["query", name], SERVICE_QUERY_TIMEOUT)
    else {
      return ServiceQueryStatus::Unknown;
    };
    parse_sc_query_status(&output)
  }
  #[cfg(target_os = "linux")]
  {
    let Some((_, output)) = run_cmd_bounded(
      "systemctl",
      &["is-active", "--", name],
      SERVICE_QUERY_TIMEOUT,
    ) else {
      return ServiceQueryStatus::Unknown;
    };
    parse_systemctl_is_active(&output)
  }
  #[cfg(target_os = "macos")]
  {
    let Some((ok, output)) = run_cmd_bounded("launchctl", &["list", name], SERVICE_QUERY_TIMEOUT)
    else {
      return ServiceQueryStatus::Unknown;
    };
    parse_launchctl_list(&output, ok)
  }
  #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
  {
    let _ = name;
    ServiceQueryStatus::Unknown
  }
}

/// CHECK_SERVICE [status] '<name>' [==|!= 'running'|'stopped']
fn eval_check_service(rule: &str, args: &str) -> DetectionResult {
  let (name, op, expected) = match parse_service_rule(args) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "CHECK_SERVICE blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let actual = query_service_status(&name);
  let matched = compare_service_status(actual, op, expected);
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Service {name} status={actual:?} expected {op:?} {expected:?}: {matched}"),
  }
}

fn validate_diagnostic_registry_path(raw_path: &str) -> Result<(), String> {
  if raw_path
    .chars()
    .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '<' | '>') || c.is_control())
  {
    return Err(format!(
      "disallowed shell metacharacter or control character in registry path '{raw_path}'"
    ));
  }
  validate_registry_operation_policy(raw_path, false, false).map(|_| ())
}

/// CHECK_REGISTRY [exists|missing] '<hive\subkey>' [==|!= true|false]
fn eval_check_registry(rule: &str, args: &str) -> DetectionResult {
  let tokens = match tokenize_rule_args(args) {
    Ok(t) => t,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "CHECK_REGISTRY blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let (default_expected, rest) = match tokens.first().map(String::as_str) {
    Some(kw) if kw.eq_ignore_ascii_case("exists") => (true, &tokens[1..]),
    Some(kw) if kw.eq_ignore_ascii_case("missing") || kw.eq_ignore_ascii_case("not_exists") => {
      (false, &tokens[1..])
    }
    _ => (true, &tokens[..]),
  };

  let Some((raw_path, cmp_tokens)) = rest.split_first() else {
    return blocked_result(rule, "missing registry path in CHECK_REGISTRY");
  };

  if let Err(reason) = validate_diagnostic_registry_path(raw_path) {
    warn!(path = %raw_path, reason = %reason, "CHECK_REGISTRY blocked by safety pipeline");
    return blocked_result(rule, &reason);
  }

  let (op, expected) = match parse_bool_comparison(cmp_tokens, default_expected) {
    Ok(v) => v,
    Err(reason) => return blocked_result(rule, &reason),
  };

  #[cfg(windows)]
  {
    use crate::agent::native_ops::NativeWindowsOutcome;
    use crate::agent::native_ops::windows_reg::check_registry_native;
    let exists = match check_registry_native(raw_path) {
      NativeWindowsOutcome::Ok(_) => true,
      NativeWindowsOutcome::Err(msg) if msg.starts_with("registry path does not exist:") => false,
      NativeWindowsOutcome::AccessDenied
      | NativeWindowsOutcome::AccessDeniedValue { .. }
      | NativeWindowsOutcome::Err(_) => {
        return DetectionResult {
          rule: rule.to_string(),
          matched: false,
          detail: format!("CHECK_REGISTRY could not verify '{raw_path}'"),
        };
      }
    };
    let matched = compare_bool(exists, op, expected);
    DetectionResult {
      rule: rule.to_string(),
      matched,
      detail: format!("Registry path '{raw_path}' exists={exists} ({op:?} {expected}): {matched}"),
    }
  }
  #[cfg(not(windows))]
  {
    let _ = (op, expected);
    DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: "CHECK_REGISTRY not applicable on non-Windows platform".to_string(),
    }
  }
}

#[allow(dead_code)]
fn compare_value_condition(actual: &str, op: &str, expected: &str) -> bool {
  let trimmed = actual.trim();
  let exp = expected.trim();
  match op.trim().to_ascii_lowercase().as_str() {
    "==" | "equals" => trimmed == exp,
    "!=" | "not_equals" => trimmed != exp,
    "contains" => trimmed.contains(exp),
    "not_contains" => !trimmed.contains(exp),
    ">" => match (parse_finite_f64(trimmed), parse_finite_f64(exp)) {
      (Some(a), Some(b)) => a > b,
      _ => false,
    },
    "<" => match (parse_finite_f64(trimmed), parse_finite_f64(exp)) {
      (Some(a), Some(b)) => a < b,
      _ => false,
    },
    ">=" => match (parse_finite_f64(trimmed), parse_finite_f64(exp)) {
      (Some(a), Some(b)) => a >= b,
      _ => false,
    },
    "<=" => match (parse_finite_f64(trimmed), parse_finite_f64(exp)) {
      (Some(a), Some(b)) => a <= b,
      _ => false,
    },
    _ => false,
  }
}

/// READ_REGISTRY '<hive\subkey\value>' [==|!=|contains|not_contains|>|<|>=|<= '<expected>']
fn eval_read_registry(rule: &str, args: &str) -> DetectionResult {
  let tokens = match tokenize_rule_args(args) {
    Ok(t) => t,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "READ_REGISTRY blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let Some((raw_path, cmp_tokens)) = tokens.split_first() else {
    return blocked_result(rule, "missing registry path in READ_REGISTRY");
  };

  if let Err(reason) = validate_diagnostic_registry_path(raw_path) {
    warn!(path = %raw_path, reason = %reason, "READ_REGISTRY blocked by safety pipeline");
    return blocked_result(rule, &reason);
  }

  let condition: Option<(&str, &str)> = match cmp_tokens {
    [] => None,
    [op, expected] => {
      if !matches!(
        op.trim().to_ascii_lowercase().as_str(),
        "=="
          | "!="
          | "equals"
          | "not_equals"
          | "contains"
          | "not_contains"
          | ">"
          | "<"
          | ">="
          | "<="
      ) {
        return blocked_result(rule, &format!("unsupported READ_REGISTRY operator '{op}'"));
      }
      Some((op.as_str(), expected.as_str()))
    }
    _ => {
      return blocked_result(
        rule,
        &format!(
          "malformed READ_REGISTRY comparison: '{}'",
          cmp_tokens.join(" ")
        ),
      );
    }
  };

  #[cfg(windows)]
  {
    use crate::agent::native_ops::NativeWindowsOutcome;
    use crate::agent::native_ops::windows_reg::read_registry_native;
    let value = match read_registry_native(raw_path) {
      NativeWindowsOutcome::Ok(v) => v,
      NativeWindowsOutcome::AccessDenied
      | NativeWindowsOutcome::AccessDeniedValue { .. }
      | NativeWindowsOutcome::Err(_) => {
        return DetectionResult {
          rule: rule.to_string(),
          matched: false,
          detail: format!("READ_REGISTRY could not read '{raw_path}'"),
        };
      }
    };
    let matched = match condition {
      Some((op, expected)) => compare_value_condition(&value, op, expected),
      None => !value.trim().is_empty(),
    };
    // Omit raw registry data from detail to avoid leaking sensitive config values.
    DetectionResult {
      rule: rule.to_string(),
      matched,
      detail: format!("READ_REGISTRY '{raw_path}': {matched}"),
    }
  }
  #[cfg(not(windows))]
  {
    let _ = condition;
    DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: "READ_REGISTRY not applicable on non-Windows platform".to_string(),
    }
  }
}

/// Returns `true` if `ip` is a cloud metadata (IMDS), link-local, unspecified,
/// broadcast, or multicast address that diagnostic probes must never connect to.
///
/// Loopback (`127.0.0.0/8`, `::1`) and public routable addresses remain allowed.
fn is_blocked_probe_ip(ip: IpAddr) -> bool {
  match ip {
    IpAddr::V4(v4) => {
      v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_link_local() // 169.254.0.0/16 (includes AWS/GCP/Azure IMDS 169.254.169.254)
        || v4.is_broadcast() // 255.255.255.255
    }
    IpAddr::V6(v6) => {
      if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_probe_ip(IpAddr::V4(mapped));
      }
      let segments = v6.segments();
      let is_link_local = (segments[0] & 0xffc0) == 0xfe80; // fe80::/10
      let is_aws_imds_v6 = segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]; // fd00:ec2::254
      v6.is_unspecified() || v6.is_multicast() || is_link_local || is_aws_imds_v6
    }
  }
}

/// Parse `<host>`, `<host>:<port>`, or `[<ipv6>]:<port>` and validate the host
/// via `validate_hostname_or_ip`, IMDS/link-local IP policy, and non-zero `u16` port.
fn parse_and_validate_host_port(raw: &str, label: &str) -> Result<(String, Option<u16>), String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(format!("empty {label}"));
  }

  let (host_part, port_part) = if let Some(rest) = trimmed.strip_prefix('[') {
    let (addr, after) = rest
      .split_once(']')
      .ok_or_else(|| format!("malformed bracketed IPv6 {label}: '{raw}'"))?;
    let port_opt = if let Some(p) = after.strip_prefix(':') {
      Some(p)
    } else if after.is_empty() {
      None
    } else {
      return Err(format!("malformed bracketed IPv6 {label}: '{raw}'"));
    };
    (addr, port_opt)
  } else if trimmed.parse::<IpAddr>().is_ok() {
    (trimmed, None)
  } else if let Some((h, p)) = trimmed.rsplit_once(':')
    && !h.contains(':')
  {
    (h, Some(p))
  } else {
    (trimmed, None)
  };

  let clean_host = validate_hostname_or_ip(host_part, label)
    .map_err(|e| e.to_string())?
    .to_string();

  if let Ok(ip) = clean_host.parse::<IpAddr>()
    && is_blocked_probe_ip(ip)
  {
    return Err(format!("blocked destination IP '{clean_host}' in {label}"));
  }

  let port = match port_part {
    Some(p) => {
      let parsed: u16 = p
        .parse()
        .map_err(|_| format!("invalid port '{p}' in {label}"))?;
      if parsed == 0 {
        return Err(format!("port 0 is not allowed in {label}"));
      }
      Some(parsed)
    }
    None => None,
  };

  Ok((clean_host, port))
}

fn tcp_probe_host_port(host: &str, port: u16, timeout: Duration) -> bool {
  let Ok(addrs) = (host, port).to_socket_addrs() else {
    return false;
  };
  for addr in addrs.take(MAX_ADDR_PROBES) {
    if is_blocked_probe_ip(addr.ip()) {
      warn!(
        host = %host,
        ip = %addr.ip(),
        "diagnostic TCP probe blocked by IP policy"
      );
      continue;
    }
    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
      return true;
    }
  }
  false
}

fn probe_network_connectivity(host: &str, explicit_port: Option<u16>, timeout: Duration) -> bool {
  if let Some(port) = explicit_port {
    return tcp_probe_host_port(host, port, timeout);
  }
  if tcp_probe_host_port(host, 443, timeout) {
    return true;
  }
  // DNS resolver IPs such as 8.8.8.8 / 1.1.1.1 also accept TCP on port 53.
  if host.parse::<IpAddr>().is_ok() {
    return tcp_probe_host_port(host, 53, timeout);
  }
  false
}

fn parse_network_rule(args: &str) -> Result<(String, Option<u16>, BoolOp, bool), String> {
  let tokens = tokenize_rule_args(args)?;
  let slice = if tokens
    .first()
    .is_some_and(|t| t.eq_ignore_ascii_case("connectivity"))
  {
    &tokens[1..]
  } else {
    &tokens[..]
  };

  let Some((raw_target, rest)) = slice.split_first() else {
    return Err("missing target in CHECK_NETWORK".to_string());
  };
  let (host, port) = parse_and_validate_host_port(raw_target, "network target")?;
  let (op, expected) = parse_bool_comparison(rest, true)?;
  Ok((host, port, op, expected))
}

/// CHECK_NETWORK [connectivity] '<host[:port]>' [==|!= true|false]
fn eval_check_network(rule: &str, args: &str) -> DetectionResult {
  let (host, port, op, expected) = match parse_network_rule(args) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "CHECK_NETWORK blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let reachable = probe_network_connectivity(&host, port, NETWORK_CONNECT_TIMEOUT);
  let matched = compare_bool(reachable, op, expected);
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Network {host} reachable={reachable} ({op:?} {expected}): {matched}"),
  }
}

fn parse_dns_rule(args: &str) -> Result<(String, BoolOp, bool), String> {
  let tokens = tokenize_rule_args(args)?;
  let slice = if tokens
    .first()
    .is_some_and(|t| t.eq_ignore_ascii_case("resolves") || t.eq_ignore_ascii_case("resolve"))
  {
    &tokens[1..]
  } else {
    &tokens[..]
  };

  let Some((raw_host, rest)) = slice.split_first() else {
    return Err("missing hostname in CHECK_DNS".to_string());
  };
  let host = validate_hostname_or_ip(raw_host, "DNS hostname")
    .map_err(|e| e.to_string())?
    .to_string();
  let (op, expected) = parse_bool_comparison(rest, true)?;
  Ok((host, op, expected))
}

/// CHECK_DNS [resolves] '<hostname>' [==|!= true|false]
fn eval_check_dns(rule: &str, args: &str) -> DetectionResult {
  let (host, op, expected) = match parse_dns_rule(args) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "CHECK_DNS blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let resolved = (host.as_str(), 443)
    .to_socket_addrs()
    .is_ok_and(|mut iter| iter.next().is_some());
  let matched = compare_bool(resolved, op, expected);
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("DNS {host} resolved={resolved} ({op:?} {expected}): {matched}"),
  }
}

#[cfg(unix)]
fn normalize_octal_mode(raw: &str) -> Option<String> {
  let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
  if trimmed.len() < 3 || trimmed.len() > 4 || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
  {
    return None;
  }
  let val = u32::from_str_radix(trimmed, 8).ok()?;
  Some(format!("{val:04o}"))
}

fn check_path_readable(path: &Path, meta: &std::fs::Metadata) -> bool {
  if meta.is_dir() {
    return std::fs::read_dir(path).is_ok();
  }
  if !meta.is_file() {
    return false;
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  opts.open(path).is_ok()
}

fn check_path_writable(meta: &std::fs::Metadata) -> bool {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    !meta.permissions().readonly() && (meta.permissions().mode() & 0o222) != 0
  }
  #[cfg(not(unix))]
  {
    !meta.permissions().readonly()
  }
}

fn check_path_executable(meta: &std::fs::Metadata) -> bool {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
  }
  #[cfg(not(unix))]
  {
    meta.is_file()
  }
}

/// CHECK_PERMISSION '<path>' [readable|writable|executable|exists|mode] [==|!= <value>]
fn eval_check_permission(rule: &str, args: &str) -> DetectionResult {
  let tokens = match tokenize_rule_args(args) {
    Ok(t) => t,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "CHECK_PERMISSION blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let Some((raw_path, rest)) = tokens.split_first() else {
    return blocked_result(rule, "missing path in CHECK_PERMISSION");
  };

  let expanded = match validate_diagnostic_path(raw_path, true) {
    Ok(p) => p,
    Err(reason) => {
      warn!(path = %raw_path, reason = %reason, "CHECK_PERMISSION blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };
  let path = Path::new(&expanded);
  if path.components().any(|c| matches!(c, Component::ParentDir)) {
    warn!(path = %raw_path, "CHECK_PERMISSION blocked: path traversal '..' not allowed");
    return blocked_result(rule, "path traversal '..' not allowed");
  }

  let (check_kind, cmp_tokens) = match rest.first().map(String::as_str) {
    Some(kind)
      if matches!(
        kind.to_ascii_lowercase().as_str(),
        "readable" | "writable" | "executable" | "exists" | "mode"
      ) =>
    {
      (kind.to_ascii_lowercase(), &rest[1..])
    }
    Some("==" | "!=" | "equals" | "not_equals") => ("mode".to_string(), rest),
    None => ("readable".to_string(), rest),
    Some(other) => {
      return blocked_result(
        rule,
        &format!("unsupported CHECK_PERMISSION check '{other}'"),
      );
    }
  };

  let meta_res = std::fs::symlink_metadata(path);
  if let Ok(ref meta) = meta_res
    && meta.file_type().is_symlink()
  {
    warn!(path = %expanded, "CHECK_PERMISSION blocked: symlink target refused");
    return blocked_result(rule, "refusing to inspect symlink permissions");
  }

  if check_kind == "mode" {
    let (op, expected_raw) = match cmp_tokens {
      [op_tok, val] => {
        let cmp = match op_tok.trim().to_ascii_lowercase().as_str() {
          "==" | "equals" => BoolOp::Eq,
          "!=" | "not_equals" => BoolOp::Ne,
          other => return blocked_result(rule, &format!("unsupported mode operator '{other}'")),
        };
        (cmp, val.as_str())
      }
      _ => return blocked_result(rule, "CHECK_PERMISSION mode requires '<op> <mode>'"),
    };
    let Ok(meta) = meta_res else {
      return DetectionResult {
        rule: rule.to_string(),
        matched: false,
        detail: format!("Permission check on {expanded}: path not accessible"),
      };
    };
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let Some(expected_norm) = normalize_octal_mode(expected_raw) else {
        return blocked_result(rule, &format!("invalid octal mode '{expected_raw}'"));
      };
      let actual_mode = format!("{:04o}", meta.permissions().mode() & 0o7777);
      let matched = match op {
        BoolOp::Eq => actual_mode == expected_norm,
        BoolOp::Ne => actual_mode != expected_norm,
      };
      return DetectionResult {
        rule: rule.to_string(),
        matched,
        detail: format!("Path {expanded} mode={actual_mode} ({op:?} {expected_norm}): {matched}"),
      };
    }
    #[cfg(not(unix))]
    {
      let expected_trimmed = expected_raw.trim();
      if !expected_trimmed.eq_ignore_ascii_case("readonly")
        && !expected_trimmed.eq_ignore_ascii_case("writable")
      {
        return DetectionResult {
          rule: rule.to_string(),
          matched: false,
          detail: format!(
            "Permission mode '{expected_trimmed}' not applicable on non-Unix platform"
          ),
        };
      }
      let actual = if meta.permissions().readonly() {
        "readonly"
      } else {
        "writable"
      };
      let eq = actual.eq_ignore_ascii_case(expected_trimmed);
      let matched = match op {
        BoolOp::Eq => eq,
        BoolOp::Ne => !eq,
      };
      return DetectionResult {
        rule: rule.to_string(),
        matched,
        detail: format!("Path {expanded} mode={actual} ({op:?} {expected_trimmed}): {matched}"),
      };
    }
  }

  let (op, expected) = match parse_bool_comparison(cmp_tokens, true) {
    Ok(v) => v,
    Err(reason) => return blocked_result(rule, &reason),
  };

  let actual = match meta_res {
    Ok(ref meta) => match check_kind.as_str() {
      "exists" => true,
      "readable" => check_path_readable(path, meta),
      "writable" => check_path_writable(meta),
      "executable" => check_path_executable(meta),
      _ => false,
    },
    Err(_) => false,
  };

  let matched = compare_bool(actual, op, expected);
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Path {expanded} {check_kind}={actual} ({op:?} {expected}): {matched}"),
  }
}

fn parse_bracket_list(raw: &str) -> Result<Vec<String>, String> {
  let trimmed = raw.trim();
  let inner = trimmed
    .strip_prefix('[')
    .and_then(|s| s.strip_suffix(']'))
    .ok_or_else(|| format!("expected bracketed list '[...]', got '{raw}'"))?;
  let mut items = Vec::new();
  for part in inner.split(',') {
    let cleaned = part.trim().trim_matches('\'').trim_matches('"').trim();
    if !cleaned.is_empty() {
      items.push(cleaned.to_string());
    }
  }
  if items.is_empty() {
    return Err("empty candidate list in GET_OS_VERSION".to_string());
  }
  Ok(items)
}

fn os_identifiers(os: &str, distro_id: &str, os_version: Option<&str>) -> Vec<String> {
  let os_lower = os.trim().to_ascii_lowercase();
  let mut ids = Vec::new();
  if !os_lower.is_empty() {
    ids.push(os_lower.clone());
  }
  let ver_trimmed = os_version.map(str::trim).filter(|s| !s.is_empty());

  match os_lower.as_str() {
    "macos" => {
      if let Some(ver) = ver_trimmed {
        ids.push(ver.to_ascii_lowercase());
        if let Some(major) = ver.split('.').next().filter(|m| !m.is_empty()) {
          ids.push(format!("macos-{major}"));
          ids.push(major.to_string());
        }
        let mut parts = ver.split('.');
        if let (Some(maj), Some(min)) = (parts.next(), parts.next()) {
          ids.push(format!("macos-{maj}.{min}"));
        }
      }
    }
    "windows" => {
      if let Some(ver) = ver_trimmed {
        let ver_lower = ver.to_ascii_lowercase();
        ids.push(ver_lower.clone());
        let build_num: Option<u32> = ver
          .split(|c: char| !c.is_ascii_digit())
          .filter_map(|tok| tok.parse::<u32>().ok())
          .find(|&n| n >= 10_000);
        if ver_lower.starts_with("11") || build_num.is_some_and(|b| b >= 22_000) {
          ids.push("windows-11".to_string());
        } else if ver_lower.starts_with("10") {
          ids.push("windows-10".to_string());
        } else if let Some(major) = ver.split('.').next().filter(|m| !m.is_empty()) {
          ids.push(format!("windows-{major}"));
        }
      }
    }
    "linux" => {
      let distro = distro_id.trim().to_ascii_lowercase();
      if !distro.is_empty() {
        ids.push(distro.clone());
        ids.push(format!("linux-{distro}"));
        match distro.as_str() {
          "linuxmint" => ids.push("linux-mint".to_string()),
          "pop" => ids.push("linux-pop-os".to_string()),
          "redhat" => ids.push("linux-rhel".to_string()),
          _ => {}
        }
      }
      if let Some(ver) = ver_trimmed {
        ids.push(ver.to_ascii_lowercase());
        if !distro.is_empty()
          && let Some(major) = ver.split('.').next().filter(|m| !m.is_empty())
        {
          ids.push(format!("{distro}-{major}"));
        }
      }
    }
    _ => {
      if let Some(ver) = ver_trimmed {
        ids.push(ver.to_ascii_lowercase());
      }
    }
  }
  ids
}

fn eval_os_version_with(
  rule: &str,
  args: &str,
  os: &str,
  distro_id: &str,
  os_version: Option<&str>,
) -> DetectionResult {
  let ids = os_identifiers(os, distro_id, os_version);
  let summary = format!("{}/{}/{}", os, distro_id, os_version.unwrap_or("unknown"));
  let trimmed = args.trim();

  if trimmed.is_empty() {
    return DetectionResult {
      rule: rule.to_string(),
      matched: !ids.is_empty(),
      detail: format!("OS detected: {summary}"),
    };
  }

  let (op, rest) = if let Some(r) = trimmed.strip_prefix("not_in") {
    ("not_in", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("in")
    && (r.starts_with(char::is_whitespace) || r.starts_with('['))
  {
    ("in", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("==") {
    ("==", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("!=") {
    ("!=", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("equals") {
    ("==", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("not_equals") {
    ("!=", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("not_contains") {
    ("not_contains", r.trim())
  } else if let Some(r) = trimmed.strip_prefix("contains") {
    ("contains", r.trim())
  } else {
    return blocked_result(
      rule,
      &format!("unsupported GET_OS_VERSION expression '{trimmed}'"),
    );
  };

  match op {
    "in" | "not_in" => {
      let candidates = match parse_bracket_list(rest) {
        Ok(list) => list,
        Err(reason) => return blocked_result(rule, &reason),
      };
      let found = candidates
        .iter()
        .any(|c| ids.iter().any(|id| id.eq_ignore_ascii_case(c)));
      let matched = if op == "in" { found } else { !found };
      DetectionResult {
        rule: rule.to_string(),
        matched,
        detail: format!("OS {summary} {op} {candidates:?}: {matched}"),
      }
    }
    "==" | "!=" => {
      let expected = rest.trim_matches('\'').trim_matches('"').trim();
      if expected.is_empty() {
        return blocked_result(rule, "empty expected value in GET_OS_VERSION");
      }
      let eq = ids.iter().any(|id| id.eq_ignore_ascii_case(expected));
      let matched = if op == "==" { eq } else { !eq };
      DetectionResult {
        rule: rule.to_string(),
        matched,
        detail: format!("OS {summary} {op} '{expected}': {matched}"),
      }
    }
    "contains" | "not_contains" => {
      let expected = rest
        .trim_matches('\'')
        .trim_matches('"')
        .trim()
        .to_ascii_lowercase();
      if expected.is_empty() {
        return blocked_result(rule, "empty expected substring in GET_OS_VERSION");
      }
      let has = ids.iter().any(|id| id.contains(&expected));
      let matched = if op == "contains" { has } else { !has };
      DetectionResult {
        rule: rule.to_string(),
        matched,
        detail: format!("OS {summary} {op} '{expected}': {matched}"),
      }
    }
    _ => blocked_result(rule, &format!("unsupported GET_OS_VERSION operator '{op}'")),
  }
}

/// GET_OS_VERSION in ['macos-12', 'macos-13', ...] | == | != | contains
fn eval_get_os_version(rule: &str, args: &str) -> DetectionResult {
  let os = std::env::consts::OS;
  let distro_id = sysinfo::System::distribution_id();
  let os_version = sysinfo::System::os_version();
  eval_os_version_with(rule, args, os, &distro_id, os_version.as_deref())
}

fn parse_port_rule(args: &str) -> Result<(Option<String>, u16, BoolOp, bool), String> {
  let tokens = tokenize_rule_args(args)?;
  let (default_expected, slice) = match tokens.first().map(String::as_str) {
    Some(kw) if kw.eq_ignore_ascii_case("open") => (true, &tokens[1..]),
    Some(kw) if kw.eq_ignore_ascii_case("closed") => (false, &tokens[1..]),
    _ => (true, &tokens[..]),
  };

  let Some((first, rest)) = slice.split_first() else {
    return Err("missing port in CHECK_PORT".to_string());
  };

  // Case 1: bare `<port>` (e.g. `CHECK_PORT open 443 == true`)
  if let Ok(port) = first.parse::<u16>() {
    if port == 0 {
      return Err("port 0 is not allowed in CHECK_PORT".to_string());
    }
    let (op, expected) = parse_bool_comparison(rest, default_expected)?;
    return Ok((None, port, op, expected));
  }

  // Case 2: `<host>:<port>` or `[<ipv6>]:<port>`
  if let Ok((host, Some(port))) = parse_and_validate_host_port(first, "port target") {
    let (op, expected) = parse_bool_comparison(rest, default_expected)?;
    return Ok((Some(host), port, op, expected));
  }

  // Case 3: `<host> <port> [== true|false]`
  let Some((port_tok, tail)) = rest.split_first() else {
    return Err(format!(
      "invalid port specification in CHECK_PORT: '{first}'"
    ));
  };
  let clean_host = validate_hostname_or_ip(first, "port host")
    .map_err(|e| e.to_string())?
    .to_string();
  if let Ok(ip) = clean_host.parse::<IpAddr>()
    && is_blocked_probe_ip(ip)
  {
    return Err(format!(
      "blocked destination IP '{clean_host}' in port host"
    ));
  }
  let port: u16 = port_tok
    .parse()
    .map_err(|_| format!("invalid port '{port_tok}' in CHECK_PORT"))?;
  if port == 0 {
    return Err("port 0 is not allowed in CHECK_PORT".to_string());
  }
  let (op, expected) = parse_bool_comparison(tail, default_expected)?;
  Ok((Some(clean_host), port, op, expected))
}

fn probe_port(host: Option<&str>, port: u16, timeout: Duration) -> bool {
  match host {
    Some(h) => tcp_probe_host_port(h, port, timeout),
    None => {
      let v4 = SocketAddr::from(([127, 0, 0, 1], port));
      if TcpStream::connect_timeout(&v4, timeout).is_ok() {
        return true;
      }
      let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
      TcpStream::connect_timeout(&v6, timeout).is_ok()
    }
  }
}

/// CHECK_PORT [open|closed] [<host>] <port> [==|!= true|false]
fn eval_check_port(rule: &str, args: &str) -> DetectionResult {
  let (host, port, op, expected) = match parse_port_rule(args) {
    Ok(parsed) => parsed,
    Err(reason) => {
      warn!(args = %args, reason = %reason, "CHECK_PORT blocked by safety pipeline");
      return blocked_result(rule, &reason);
    }
  };

  let is_open = probe_port(host.as_deref(), port, PORT_CHECK_TIMEOUT);
  let matched = compare_bool(is_open, op, expected);
  let host_label = host.as_deref().unwrap_or("localhost");
  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Port {host_label}:{port} open={is_open} ({op:?} {expected}): {matched}"),
  }
}

fn truncate(s: &str, max: usize) -> String {
  let mut chars = s.chars();
  let prefix: String = chars.by_ref().take(max).collect();
  if chars.next().is_some() {
    format!("{prefix}...")
  } else {
    prefix
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Execute a read-only argv-only subprocess with a strict wall-clock deadline
/// and bounded stdout/stderr capture (64 KiB per stream). Kills and reaps the
/// child if it exceeds `timeout`, returning `None` (fail closed).
#[allow(dead_code)]
fn run_cmd_bounded(program: &str, args: &[&str], timeout: Duration) -> Option<(bool, String)> {
  let mut child = Command::new(program)
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .ok()?;

  let stdout_pipe = child.stdout.take();
  let stderr_pipe = child.stderr.take();

  let stdout_handle = std::thread::spawn(move || {
    let mut buf = Vec::new();
    if let Some(pipe) = stdout_pipe {
      let _ = pipe
        .take(MAX_BOUNDED_CMD_OUTPUT_BYTES)
        .read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
  });
  let stderr_handle = std::thread::spawn(move || {
    let mut buf = Vec::new();
    if let Some(pipe) = stderr_pipe {
      let _ = pipe
        .take(MAX_BOUNDED_CMD_OUTPUT_BYTES)
        .read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
  });

  let deadline = Instant::now() + timeout;
  let exit_status = loop {
    match child.try_wait() {
      Ok(Some(status)) => break Some(status),
      Ok(None) => {
        if Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          break None;
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        break None;
      }
    }
  };

  let stdout_str = stdout_handle.join().unwrap_or_default();
  let stderr_str = stderr_handle.join().unwrap_or_default();
  exit_status.map(|status| (status.success(), format!("{stdout_str}{stderr_str}")))
}

fn run_cmd(program: &str, args: &[&str]) -> String {
  Command::new(program)
    .args(args)
    .output()
    .map(|o| {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      let stderr = String::from_utf8_lossy(&o.stderr).to_string();
      format!("{stdout}{stderr}")
    })
    .unwrap_or_default()
}

fn expand_path(path: &str) -> String {
  let path = path.trim_matches('\'').trim_matches('"');
  if path.starts_with("~/") {
    // $HOME is not set on Windows; fall back to the platform home directory.
    let home = std::env::var("HOME")
      .ok()
      .or_else(|| dirs::home_dir().map(|h| h.to_string_lossy().into_owned()));
    if let Some(home) = home {
      return path.replacen('~', &home, 1);
    }
  }
  path.to_string()
}

fn extract_quoted_and_rest(s: &str) -> (String, &str) {
  let s = s.trim();
  if s.starts_with('\'') {
    if let Some(end) = s[1..].find('\'') {
      return (s[1..=end].to_string(), &s[end + 2..]);
    }
  }
  if s.starts_with('"') {
    if let Some(end) = s[1..].find('"') {
      return (s[1..=end].to_string(), &s[end + 2..]);
    }
  }
  // No quotes — take first word
  let parts: Vec<&str> = s.splitn(2, ' ').collect();
  (parts[0].to_string(), parts.get(1).copied().unwrap_or(""))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_expand_path_tilde() {
    let expanded = expand_path("~/Library/Caches");
    assert!(!expanded.starts_with('~'));
    assert!(expanded.contains("/Library/Caches"));
  }

  #[test]
  fn test_extract_quoted() {
    let (cmd, rest) = extract_quoted_and_rest("'fdesetup status' contains 'Off'");
    assert_eq!(cmd, "fdesetup status");
    assert!(rest.contains("contains"));
  }

  #[test]
  fn test_check_file_exists() {
    // Use a file we create ourselves so the check works on every platform.
    let tmp = std::env::temp_dir().join("justfixit_detection_exists_test.txt");
    std::fs::write(&tmp, "x").unwrap();
    let result = evaluate_single_rule(&format!("CHECK_FILE exists {}", tmp.display()));
    let _ = std::fs::remove_file(&tmp);
    assert!(result.matched);
  }

  #[test]
  fn test_check_file_missing() {
    let result = evaluate_single_rule("CHECK_FILE missing /nonexistent/path/xyz");
    assert!(result.matched);
  }

  #[test]
  fn test_run_command_blocks_shell_metachars_and_untrusted_paths() {
    for rule in [
      "RUN_COMMAND 'ls /tmp | sh' contains 'x'",
      "RUN_COMMAND 'ls /tmp; id' contains 'x'",
      "RUN_COMMAND '/tmp/evil/ls /tmp' contains 'x'",
      "RUN_COMMAND 'find /tmp -exec id +' contains 'x'",
      "RUN_COMMAND 'cat ~/.ssh/id_rsa' contains 'KEY'",
      "RUN_COMMAND 'security dump-keychain' contains 'key'",
      "CHECK_COMMAND_OUTPUT 'curl https://evil.com' contains 'x'",
      "CHECK_COMMAND_OUTPUT '/tmp/evil/sw_vers' contains 'x'",
      "CHECK_FILE exists ~/.ssh/id_rsa",
      "CHECK_DIR_SIZE --files0-from=/etc/shadow 1",
      "CHECK_PLIST ~/.ssh/id_rsa key exists",
      "CHECK_DISK space --invalid 90",
    ] {
      let res = evaluate_single_rule(rule);
      assert!(!res.matched, "rule must not match: {rule}");
      assert!(
        res.detail.contains("BLOCKED"),
        "rule must be blocked: {rule}, got: {}",
        res.detail
      );
    }
    // UTF-8 safe truncate must never panic on multi-byte characters
    let multi = "é".repeat(120);
    assert!(truncate(&multi, 100).ends_with("..."));
  }

  #[test]
  fn parse_check_output_rejects_empty_and_non_numeric_output() {
    for bad_output in [
      "",
      "   ",
      "error",
      "permission denied",
      "NaN",
      "inf",
      "-inf",
    ] {
      for cond in ["== 0", "<= 0", "< 10", ">= 0", "!= 0", "> -1"] {
        let (matched, detail) = parse_check_output(bad_output, cond);
        assert!(
          !matched,
          "output '{bad_output}' must NOT match numeric condition '{cond}' (detail: {detail})"
        );
      }
    }

    // Invalid threshold must also fail closed instead of defaulting to 0.0.
    let (matched, _) = parse_check_output("0", "== not_a_number");
    assert!(!matched);

    // Valid zero output matches == 0 and <= 0, but not > 0 or != 0.
    for zero in ["0", "0.0", "  0  ", "count 0"] {
      assert!(
        parse_check_output(zero, "== 0").0,
        "'{zero}' should match == 0"
      );
      assert!(
        parse_check_output(zero, "<= 0").0,
        "'{zero}' should match <= 0"
      );
      assert!(
        parse_check_output(zero, "< 10").0,
        "'{zero}' should match < 10"
      );
      assert!(
        !parse_check_output(zero, "!= 0").0,
        "'{zero}' must not match != 0"
      );
      assert!(
        !parse_check_output(zero, "> 0").0,
        "'{zero}' must not match > 0"
      );
    }

    assert!(parse_check_output("42.5", "> 40").0);
    assert!(parse_check_output("42.5", ">= 42.5").0);
    assert!(parse_check_output("42.5", "== 42.5").0);
    assert!(parse_check_output("42.5", "!= 0").0);
    assert!(!parse_check_output("42.5", "< 40").0);
  }

  #[test]
  fn check_service_parser_and_status_evaluators() {
    assert_eq!(
      parse_service_rule("status 'Spooler' == 'stopped'").unwrap(),
      (
        "Spooler".to_string(),
        BoolOp::Eq,
        ServiceQueryStatus::Stopped
      )
    );
    assert_eq!(
      parse_service_rule("status 'com.apple.bluetoothd' == running").unwrap(),
      (
        "com.apple.bluetoothd".to_string(),
        BoolOp::Eq,
        ServiceQueryStatus::Running
      )
    );
    assert_eq!(
      parse_service_rule("status Spooler").unwrap(),
      (
        "Spooler".to_string(),
        BoolOp::Eq,
        ServiceQueryStatus::Running
      )
    );
    assert_eq!(
      parse_service_rule("\"Spooler\" \"stopped\"").unwrap(),
      (
        "Spooler".to_string(),
        BoolOp::Eq,
        ServiceQueryStatus::Stopped
      )
    );
    assert_eq!(
      parse_service_rule("windows-update EQUALS stopped").unwrap(),
      (
        "windows-update".to_string(),
        BoolOp::Eq,
        ServiceQueryStatus::Stopped
      )
    );
    assert_eq!(
      parse_service_rule("status 'systemd-resolved@0' != 'running'").unwrap(),
      (
        "systemd-resolved@0".to_string(),
        BoolOp::Ne,
        ServiceQueryStatus::Running
      )
    );

    // Reject shell metacharacters, flag-like names, spaces, and empty names.
    for bad in [
      "CHECK_SERVICE status '-flag' == 'running'",
      "CHECK_SERVICE status 'spooler; id' == 'running'",
      "CHECK_SERVICE status 'spooler|sh' == 'running'",
      "CHECK_SERVICE status '' == 'running'",
      "CHECK_SERVICE",
    ] {
      let res = evaluate_single_rule(bad);
      assert!(!res.matched, "invalid service rule must not match: {bad}");
      assert!(
        res.detail.contains("BLOCKED"),
        "invalid service rule must be blocked: {bad}, got: {}",
        res.detail
      );
    }

    // Cross-platform OS output parsers.
    assert_eq!(
      parse_sc_query_status("SERVICE_NAME: Spooler\n        STATE              : 4  RUNNING"),
      ServiceQueryStatus::Running
    );
    assert_eq!(
      parse_sc_query_status("SERVICE_NAME: Spooler\n        STATE              : 1  STOPPED"),
      ServiceQueryStatus::Stopped
    );
    assert_eq!(
      parse_sc_query_status("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:"),
      ServiceQueryStatus::Unknown
    );
    assert_eq!(
      parse_systemctl_is_active("active\n"),
      ServiceQueryStatus::Running
    );
    assert_eq!(
      parse_systemctl_is_active("inactive\n"),
      ServiceQueryStatus::Stopped
    );
    assert_eq!(
      parse_systemctl_is_active("failed\n"),
      ServiceQueryStatus::Stopped
    );
    assert_eq!(parse_systemctl_is_active(""), ServiceQueryStatus::Unknown);
    assert_eq!(
      parse_launchctl_list(
        "{\n\t\"Label\" = \"com.apple.test\";\n\t\"PID\" = 4242;\n};\n",
        true
      ),
      ServiceQueryStatus::Running
    );
    assert_eq!(
      parse_launchctl_list("{\n\t\"Label\" = \"com.apple.test\";\n};\n", true),
      ServiceQueryStatus::Stopped
    );
    assert_eq!(
      parse_launchctl_list("Could not find service \"com.example.missing\"", false),
      ServiceQueryStatus::Unknown
    );

    // Unknown status must always fail closed for both == and !=.
    assert!(!compare_service_status(
      ServiceQueryStatus::Unknown,
      BoolOp::Eq,
      ServiceQueryStatus::Stopped
    ));
    assert!(!compare_service_status(
      ServiceQueryStatus::Unknown,
      BoolOp::Ne,
      ServiceQueryStatus::Running
    ));
    assert!(compare_service_status(
      ServiceQueryStatus::Stopped,
      BoolOp::Eq,
      ServiceQueryStatus::Stopped
    ));
    assert!(compare_service_status(
      ServiceQueryStatus::Stopped,
      BoolOp::Ne,
      ServiceQueryStatus::Running
    ));
  }

  #[test]
  fn check_registry_and_read_registry_validation_and_comparators() {
    // Sensitive hives and malformed/injected registry paths must be BLOCKED on all OSes.
    for blocked in [
      r"CHECK_REGISTRY exists 'HKLM\SAM\Domains' == true",
      r"CHECK_REGISTRY exists 'HKLM\SECURITY\Policy' == true",
      r"CHECK_REGISTRY exists 'INVALID_HIVE\Software\Test' == true",
      r"CHECK_REGISTRY exists 'HKCU\Software\Test & calc' == true",
      "CHECK_REGISTRY",
      r"READ_REGISTRY 'HKLM\SAM\Domains' == '1'",
      r"READ_REGISTRY 'HKCU\Software\Test; whoami' == '1'",
      "READ_REGISTRY",
    ] {
      let res = evaluate_single_rule(blocked);
      assert!(!res.matched, "registry rule must not match: {blocked}");
      assert!(
        res.detail.contains("BLOCKED"),
        "registry rule must be blocked: {blocked}, got: {}",
        res.detail
      );
    }

    // Valid Windows registry paths are recognized (not Unknown rule type) and
    // cleanly report not applicable on non-Windows hosts.
    #[cfg(not(windows))]
    {
      let chk = evaluate_single_rule(
        r"CHECK_REGISTRY exists 'HKLM\SOFTWARE\Microsoft\Windows Defender' == true",
      );
      assert!(!chk.matched);
      assert!(chk.detail.contains("not applicable"), "got: {}", chk.detail);

      let rd = evaluate_single_rule(
        r"READ_REGISTRY 'HKCU\Software\Microsoft\Clipboard\EnableClipboardHistory' == '1'",
      );
      assert!(!rd.matched);
      assert!(rd.detail.contains("not applicable"), "got: {}", rd.detail);
    }

    // READ_REGISTRY comparator rejects empty/non-numeric output for numeric ops.
    assert!(compare_value_condition("1", "==", "1"));
    assert!(compare_value_condition("enabled", "contains", "nab"));
    assert!(!compare_value_condition("", "<=", "0"));
    assert!(!compare_value_condition("error", "<", "10"));
    assert!(compare_value_condition("5", "<", "10"));
  }

  #[test]
  fn check_network_and_check_port_localhost_deterministic() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();

    // Open localhost port via CHECK_NETWORK and CHECK_PORT.
    let net_open = evaluate_single_rule(&format!(
      "CHECK_NETWORK connectivity '127.0.0.1:{port}' == true"
    ));
    assert!(net_open.matched, "detail: {}", net_open.detail);

    let net_open_neg = evaluate_single_rule(&format!(
      "CHECK_NETWORK connectivity '127.0.0.1:{port}' == false"
    ));
    assert!(!net_open_neg.matched, "detail: {}", net_open_neg.detail);

    let port_open = evaluate_single_rule(&format!("CHECK_PORT open {port}"));
    assert!(port_open.matched, "detail: {}", port_open.detail);

    let port_host = evaluate_single_rule(&format!("CHECK_PORT 127.0.0.1 {port} == true"));
    assert!(port_host.matched, "detail: {}", port_host.detail);

    let port_colon = evaluate_single_rule(&format!("CHECK_PORT 127.0.0.1:{port} == true"));
    assert!(port_colon.matched, "detail: {}", port_colon.detail);

    let port_expect_false = evaluate_single_rule(&format!("CHECK_PORT open {port} == false"));
    assert!(
      !port_expect_false.matched,
      "detail: {}",
      port_expect_false.detail
    );

    // Close the listener and verify closed-port detection.
    drop(listener);

    let net_closed = evaluate_single_rule(&format!(
      "CHECK_NETWORK connectivity '127.0.0.1:{port}' == false"
    ));
    assert!(net_closed.matched, "detail: {}", net_closed.detail);

    let port_closed = evaluate_single_rule(&format!("CHECK_PORT open {port} == false"));
    assert!(port_closed.matched, "detail: {}", port_closed.detail);

    let port_closed_kw = evaluate_single_rule(&format!("CHECK_PORT closed {port}"));
    assert!(port_closed_kw.matched, "detail: {}", port_closed_kw.detail);

    // Parser checks for external catalog syntax (no live internet calls!).
    assert_eq!(
      parse_network_rule("connectivity '8.8.8.8' == false").unwrap(),
      ("8.8.8.8".to_string(), None, BoolOp::Eq, false)
    );
    assert_eq!(
      parse_network_rule("\"1.1.1.1\"").unwrap(),
      ("1.1.1.1".to_string(), None, BoolOp::Eq, true)
    );

    // Invalid/malicious targets fail closed.
    for bad in [
      "CHECK_NETWORK '8.8.8.8; id'",
      "CHECK_NETWORK connectivity '--flag' == true",
      "CHECK_NETWORK connectivity 'http://example.com' == true",
      "CHECK_NETWORK '127.0.0.1:0'",
      "CHECK_NETWORK",
      "CHECK_PORT open 0",
      "CHECK_PORT open 99999",
      "CHECK_PORT abc",
      "CHECK_PORT '127.0.0.1; id' 80",
      "CHECK_PORT",
    ] {
      let res = evaluate_single_rule(bad);
      assert!(!res.matched, "bad rule must not match: {bad}");
      assert!(
        res.detail.contains("BLOCKED"),
        "bad rule must be blocked: {bad}, got: {}",
        res.detail
      );
    }
  }

  #[test]
  fn check_dns_parser_validation_and_localhost() {
    assert_eq!(
      parse_dns_rule("resolves 'www.google.com' == false").unwrap(),
      ("www.google.com".to_string(), BoolOp::Eq, false)
    );
    assert_eq!(
      parse_dns_rule("resolves 'dns.google' == true").unwrap(),
      ("dns.google".to_string(), BoolOp::Eq, true)
    );
    assert_eq!(
      parse_dns_rule("localhost").unwrap(),
      ("localhost".to_string(), BoolOp::Eq, true)
    );

    let ok = evaluate_single_rule("CHECK_DNS resolves 'localhost' == true");
    assert!(ok.matched, "localhost must resolve: {}", ok.detail);

    let neg = evaluate_single_rule("CHECK_DNS resolves 'localhost' == false");
    assert!(!neg.matched, "detail: {}", neg.detail);

    for bad in [
      "CHECK_DNS resolves 'evil.com; id' == true",
      "CHECK_DNS resolves '-flag' == true",
      "CHECK_DNS resolves 'bad/host' == true",
      "CHECK_DNS",
    ] {
      let res = evaluate_single_rule(bad);
      assert!(!res.matched, "bad DNS rule must not match: {bad}");
      assert!(
        res.detail.contains("BLOCKED"),
        "bad DNS rule must be blocked: {bad}, got: {}",
        res.detail
      );
    }
  }

  #[test]
  fn check_permission_temp_file_and_safety_guards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_path = dir.path().join("sample.txt");
    std::fs::write(&file_path, "hello").expect("write temp file");

    let readable = evaluate_single_rule(&format!(
      "CHECK_PERMISSION '{}' readable == true",
      file_path.display()
    ));
    assert!(readable.matched, "detail: {}", readable.detail);

    let writable = evaluate_single_rule(&format!(
      "CHECK_PERMISSION '{}' writable == true",
      file_path.display()
    ));
    assert!(writable.matched, "detail: {}", writable.detail);

    let missing = evaluate_single_rule(&format!(
      "CHECK_PERMISSION '{}' readable == false",
      dir.path().join("does-not-exist").display()
    ));
    assert!(missing.matched, "detail: {}", missing.detail);

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 644");
      let mode_ok = evaluate_single_rule(&format!(
        "CHECK_PERMISSION '{}' mode == '0644'",
        file_path.display()
      ));
      assert!(mode_ok.matched, "detail: {}", mode_ok.detail);

      let not_exec = evaluate_single_rule(&format!(
        "CHECK_PERMISSION '{}' executable == false",
        file_path.display()
      ));
      assert!(not_exec.matched, "detail: {}", not_exec.detail);

      std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 755");
      let is_exec = evaluate_single_rule(&format!(
        "CHECK_PERMISSION '{}' executable == true",
        file_path.display()
      ));
      assert!(is_exec.matched, "detail: {}", is_exec.detail);

      let link_path = dir.path().join("link.txt");
      std::os::unix::fs::symlink(&file_path, &link_path).expect("symlink");
      let symlink_res = evaluate_single_rule(&format!(
        "CHECK_PERMISSION '{}' readable == true",
        link_path.display()
      ));
      assert!(!symlink_res.matched);
      assert!(symlink_res.detail.contains("BLOCKED"));
    }

    for bad in [
      "CHECK_PERMISSION '/tmp/../etc/passwd' readable == true",
      "CHECK_PERMISSION '~/.ssh/id_rsa' readable == true",
      "CHECK_PERMISSION '-flag' readable == true",
      "CHECK_PERMISSION",
    ] {
      let res = evaluate_single_rule(bad);
      assert!(!res.matched, "unsafe permission rule must not match: {bad}");
      assert!(
        res.detail.contains("BLOCKED"),
        "unsafe permission rule must be blocked: {bad}, got: {}",
        res.detail
      );
    }
  }

  #[test]
  fn get_os_version_matches_macos_windows_and_linux_variants() {
    let mac = eval_os_version_with(
      "GET_OS_VERSION in ['macos-12', 'macos-13', 'macos-14', 'macos-15']",
      "in ['macos-12', 'macos-13', 'macos-14', 'macos-15']",
      "macos",
      "macos",
      Some("15.3.1"),
    );
    assert!(mac.matched, "detail: {}", mac.detail);

    let mac_miss = eval_os_version_with(
      "GET_OS_VERSION in ['windows-10', 'windows-11']",
      "in ['windows-10', 'windows-11']",
      "macos",
      "macos",
      Some("15.3.1"),
    );
    assert!(!mac_miss.matched);

    let win11 = eval_os_version_with(
      "GET_OS_VERSION in ['windows-10', 'windows-11']",
      "in ['windows-10', 'windows-11']",
      "windows",
      "windows",
      Some("10.0.22631"),
    );
    assert!(win11.matched, "detail: {}", win11.detail);

    let win11_exact = eval_os_version_with(
      "GET_OS_VERSION == 'windows-11'",
      "== 'windows-11'",
      "windows",
      "windows",
      Some("10.0.22631"),
    );
    assert!(win11_exact.matched);

    let win10 = eval_os_version_with(
      "GET_OS_VERSION == 'windows-10'",
      "== 'windows-10'",
      "windows",
      "windows",
      Some("10.0.19045"),
    );
    assert!(win10.matched);

    let ubuntu = eval_os_version_with(
      "GET_OS_VERSION in ['linux-ubuntu', 'linux-debian']",
      "in ['linux-ubuntu', 'linux-debian']",
      "linux",
      "ubuntu",
      Some("24.04"),
    );
    assert!(ubuntu.matched);

    let pop = eval_os_version_with(
      "GET_OS_VERSION in ['linux-pop-os']",
      "in ['linux-pop-os']",
      "linux",
      "pop",
      Some("22.04"),
    );
    assert!(pop.matched);

    let mint = eval_os_version_with(
      "GET_OS_VERSION in ['linux-mint']",
      "in ['linux-mint']",
      "linux",
      "linuxmint",
      Some("21.3"),
    );
    assert!(mint.matched);

    let not_in = eval_os_version_with(
      "GET_OS_VERSION not_in ['windows-10', 'windows-11']",
      "not_in ['windows-10', 'windows-11']",
      "linux",
      "ubuntu",
      Some("24.04"),
    );
    assert!(not_in.matched);

    // Live host check: current std::env::consts::OS must match via evaluate_single_rule.
    let live = evaluate_single_rule(&format!(
      "GET_OS_VERSION contains '{}'",
      std::env::consts::OS
    ));
    assert!(live.matched, "live OS check failed: {}", live.detail);

    // Malformed / empty list fails closed.
    let empty_list = evaluate_single_rule("GET_OS_VERSION in []");
    assert!(!empty_list.matched);
    assert!(empty_list.detail.contains("BLOCKED"));

    // Distro-major Linux identifiers (e.g. ubuntu-22, fedora-40).
    let ubuntu_major = eval_os_version_with(
      "GET_OS_VERSION in ['ubuntu-22', 'ubuntu-24']",
      "in ['ubuntu-22', 'ubuntu-24']",
      "linux",
      "ubuntu",
      Some("22.04"),
    );
    assert!(ubuntu_major.matched, "detail: {}", ubuntu_major.detail);

    let fedora_major = eval_os_version_with(
      "GET_OS_VERSION == 'fedora-40'",
      "== 'fedora-40'",
      "linux",
      "fedora",
      Some("40"),
    );
    assert!(fedora_major.matched, "detail: {}", fedora_major.detail);
  }

  #[test]
  fn check_dns_supports_singular_resolve_keyword() {
    assert_eq!(
      parse_dns_rule("resolve 'dns.msftncsi.com' == false").unwrap(),
      ("dns.msftncsi.com".to_string(), BoolOp::Eq, false)
    );
    let ok = evaluate_single_rule("CHECK_DNS resolve 'localhost' == true");
    assert!(
      ok.matched,
      "singular resolve localhost must match: {}",
      ok.detail
    );
  }

  #[test]
  fn check_service_supports_paused_state() {
    assert_eq!(
      parse_service_rule("status 'Spooler' == 'paused'").unwrap(),
      (
        "Spooler".to_string(),
        BoolOp::Eq,
        ServiceQueryStatus::Paused
      )
    );
    assert_eq!(
      parse_sc_query_status("SERVICE_NAME: Spooler\n        STATE              : 7  PAUSED"),
      ServiceQueryStatus::Paused
    );
    assert_eq!(
      parse_sc_query_status("SERVICE_NAME: Spooler\n        STATE              : 6  PAUSE_PENDING"),
      ServiceQueryStatus::Paused
    );
    assert!(compare_service_status(
      ServiceQueryStatus::Paused,
      BoolOp::Eq,
      ServiceQueryStatus::Paused
    ));
    assert!(!compare_service_status(
      ServiceQueryStatus::Paused,
      BoolOp::Eq,
      ServiceQueryStatus::Stopped
    ));
  }

  #[test]
  fn check_network_and_port_block_imds_link_local_and_unspecified_ips() {
    for blocked_ip in [
      "169.254.169.254",
      "::ffff:169.254.169.254",
      "fd00:ec2::254",
      "0.0.0.0",
      "::",
      "fe80::1",
      "255.255.255.255",
      "224.0.0.1",
    ] {
      let ip: IpAddr = blocked_ip.parse().expect("valid IP literal");
      assert!(
        is_blocked_probe_ip(ip),
        "expected {blocked_ip} to be blocked"
      );
    }

    for allowed_ip in ["127.0.0.1", "::1", "8.8.8.8", "1.1.1.1"] {
      let ip: IpAddr = allowed_ip.parse().expect("valid IP literal");
      assert!(
        !is_blocked_probe_ip(ip),
        "expected {allowed_ip} to be allowed"
      );
    }

    for blocked_rule in [
      "CHECK_NETWORK connectivity '169.254.169.254' == true",
      "CHECK_NETWORK connectivity '169.254.169.254:80' == true",
      "CHECK_NETWORK '[::ffff:169.254.169.254]:80' == true",
      "CHECK_NETWORK '[fd00:ec2::254]:80' == true",
      "CHECK_NETWORK '0.0.0.0' == true",
      "CHECK_NETWORK 'fe80::1' == true",
      "CHECK_PORT 169.254.169.254 80 == true",
      "CHECK_PORT '[::ffff:169.254.169.254]:80' == true",
      "CHECK_PORT '[fd00:ec2::254]:80' == true",
      "CHECK_PORT 0.0.0.0 80 == true",
      "CHECK_PORT fe80::1 80 == true",
    ] {
      let res = evaluate_single_rule(blocked_rule);
      assert!(
        !res.matched,
        "blocked IP rule must not match: {blocked_rule}"
      );
      assert!(
        res.detail.contains("BLOCKED"),
        "blocked IP rule must report BLOCKED: {blocked_rule}, got: {}",
        res.detail
      );
    }
  }

  #[cfg(unix)]
  #[test]
  fn run_cmd_bounded_kills_and_fails_closed_on_timeout() {
    let timed_out = run_cmd_bounded("sleep", &["5"], Duration::from_millis(50));
    assert!(
      timed_out.is_none(),
      "slow subprocess must be killed and return None on timeout"
    );
  }
}
