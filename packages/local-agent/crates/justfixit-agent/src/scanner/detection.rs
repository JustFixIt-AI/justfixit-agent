//! Detection rule evaluator for JFX packages.
//!
//! Evaluates the `diagnostics.detection_rules` DSL from JFX packages
//! against the current macOS system state using real shell commands.

use super::jfx_scanner;
use crate::safety::{ast_analyzer, pattern_rules};
use crate::security::command_whitelist;
use std::process::Command;
use tracing::{debug, warn};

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
  let usage_pct = output
    .lines()
    .nth(1)
    .and_then(|line| {
      line
        .split_whitespace()
        .nth(4)
        .and_then(|s| s.trim_end_matches('%').parse::<f64>().ok())
    })
    .unwrap_or(0.0);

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
  let kb: f64 = output
    .split_whitespace()
    .next()
    .and_then(|s| s.parse().ok())
    .unwrap_or(0.0);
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
    "greater_than" => {
      let val: f64 = output.trim().parse().unwrap_or(0.0);
      let exp: f64 = expected.parse().unwrap_or(0.0);
      val > exp
    }
    "less_than" => {
      let val: f64 = output.trim().parse().unwrap_or(0.0);
      let exp: f64 = expected.parse().unwrap_or(0.0);
      val < exp
    }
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

  // Parse numeric operator and value: "> 1234", "< 50", ">= 10", "== 0"
  let (op, val_str) = if condition.starts_with(">=") {
    (">=", condition[2..].trim())
  } else if condition.starts_with("<=") {
    ("<=", condition[2..].trim())
  } else if condition.starts_with("==") {
    ("==", condition[2..].trim())
  } else if condition.starts_with('>') {
    (">", condition[1..].trim())
  } else if condition.starts_with('<') {
    ("<", condition[1..].trim())
  } else {
    return (
      false,
      format!("unknown CHECK_OUTPUT condition: {condition}"),
    );
  };

  // Strip quotes from value
  let val_str = val_str.trim_matches('\'').trim_matches('"');

  // Parse output as number (take first numeric-looking token)
  let output_val: f64 = output
    .split_whitespace()
    .find_map(|tok| tok.parse::<f64>().ok())
    .unwrap_or(0.0);
  let threshold: f64 = val_str.parse().unwrap_or(0.0);

  let matched = match op {
    ">" => output_val > threshold,
    "<" => output_val < threshold,
    ">=" => output_val >= threshold,
    "<=" => output_val <= threshold,
    "==" => (output_val - threshold).abs() < 0.001,
    _ => false,
  };

  (matched, format!("{output_val} {op} {threshold}: {matched}"))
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
}
