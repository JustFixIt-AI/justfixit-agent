//! Detection rule evaluator for JFX packages.
//!
//! Evaluates the `diagnostics.detection_rules` DSL from JFX packages
//! against the current macOS system state using real shell commands.

use crate::safety::{ast_analyzer, pattern_rules};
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

/// CHECK_DISK space / <threshold_percent>
/// e.g., "CHECK_DISK space / 85" → true if disk > 85% full
fn eval_check_disk(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let mount = parts.get(1).copied().unwrap_or("/");
  let threshold: f64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(90.0);

  let output = run_cmd("df", &["-h", mount]);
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
  let path = expand_path(parts.get(1).copied().unwrap_or(""));

  match check_type {
    "exists" => {
      let exists = std::path::Path::new(&path).exists();
      DetectionResult {
        rule: rule.to_string(),
        matched: exists,
        detail: format!("{path} exists: {exists}"),
      }
    }
    "missing" => {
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
  let path = expand_path(parts.first().copied().unwrap_or(""));
  let threshold_gb: f64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5.0);

  let output = run_cmd("du", &["-sk", &path]);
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

  let cmd_parts: Vec<&str> = cmd_str.split_whitespace().collect();
  let program = cmd_parts.first().copied().unwrap_or("");
  let cmd_args: Vec<&str> = cmd_parts.iter().skip(1).copied().collect();

  let output = run_cmd(program, &cmd_args);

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
  let dir = expand_path(parts.first().copied().unwrap_or(""));
  let pattern = parts.get(1).copied().unwrap_or("*");
  let threshold: usize = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);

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

/// CHECK_PROCESS <name> <condition>
/// e.g., "CHECK_PROCESS mds_stores cpu_gt 80"
fn eval_check_process(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let proc_name = parts.first().copied().unwrap_or("");
  let condition = parts.get(1).copied().unwrap_or("running");
  let threshold: f64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);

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

/// CHECK_PLIST <path> <key> <operator> <value>
fn eval_check_plist(rule: &str, args: &str) -> DetectionResult {
  let parts: Vec<&str> = args.split_whitespace().collect();
  let path = expand_path(parts.first().copied().unwrap_or(""));
  let key = parts.get(1).copied().unwrap_or("");
  let operator = parts.get(2).copied().unwrap_or("exists");
  let expected = parts.get(3).copied().unwrap_or("");

  let output = run_cmd("defaults", &["read", &path, key]);
  let value = output.trim();

  let matched = match operator {
    "equals" => value == expected,
    "not_equals" => value != expected,
    "exists" => !value.is_empty() && !value.contains("does not exist"),
    _ => false,
  };

  DetectionResult {
    rule: rule.to_string(),
    matched,
    detail: format!("Plist {path} key {key}: '{value}' {operator} '{expected}': {matched}"),
  }
}

/// RUN_COMMAND '<command>' CHECK_OUTPUT <op> <value>
/// Also handles: RUN_COMMAND '<command>' contains '<text>'
/// The JFX packages use this format with shell commands that need sh -c
fn eval_run_command(rule: &str, args: &str) -> DetectionResult {
  let (cmd_str, rest) = extract_quoted_and_rest(args);
  let rest = rest.trim();

  // Expand ~ in the command
  let cmd_expanded = expand_path(&cmd_str);

  // SECURITY: Defense-in-depth — L1 + L2 safety checks before executing
  // any command that arrives via RUN_COMMAND (whether from JFX YAML or elsewhere).
  let first_token = cmd_expanded.split_whitespace().next().unwrap_or("");
  let base_cmd = first_token.rsplit('/').next().unwrap_or(first_token);
  let remaining_args = &cmd_expanded[first_token.len()..];

  let l1 = pattern_rules::analyze_command(base_cmd, &[remaining_args]);
  if let pattern_rules::PatternVerdict::Block {
    category, reason, ..
  } = l1
  {
    warn!(
        command = %cmd_expanded,
        category = %category,
        reason = %reason,
        "RUN_COMMAND blocked by L1 safety pipeline"
    );
    return DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!("BLOCKED by safety pipeline (L1: {category}): {reason}"),
    };
  }

  let args_vec: Vec<&str> = remaining_args.split_whitespace().collect();
  let l2 = ast_analyzer::analyze_command(base_cmd, &args_vec);
  if let ast_analyzer::AstAction::Block { reason } = &l2.action {
    warn!(
        command = %cmd_expanded,
        blast_radius = l2.blast_radius,
        reason = %reason,
        "RUN_COMMAND blocked by L2 safety pipeline"
    );
    return DetectionResult {
      rule: rule.to_string(),
      matched: false,
      detail: format!(
        "BLOCKED by safety pipeline (L2, blast_radius={}): {reason}",
        l2.blast_radius
      ),
    };
  }

  // SECURITY: This uses sh -c because JFX detection rules legitimately use
  // pipes, redirects, and shell constructs (e.g. `du -sk ... | cut -f1`).
  // Commands are gated by L1+L2 above and originate from signed JFX packages,
  // NOT from user input. See VULN-01 fix in ipc_server.rs for the user-input path.
  let output = run_sh_diagnostic(&cmd_expanded);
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
  if s.len() <= max {
    s.to_string()
  } else {
    format!("{}...", &s[..max])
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

/// Run a JFX diagnostic command via sh -c. Required because JFX detection rules
/// use pipes, redirects, and shell constructs (e.g. `du -sk ~/... | cut -f1`).
///
/// SECURITY: This function is ONLY for signed JFX diagnostic rules, never for
/// user-derived input. All commands are L1+L2 safety-gated before reaching here.
/// The fix execution path in ipc_server.rs uses Command::new().args() instead.
fn run_sh_diagnostic(cmd: &str) -> String {
  Command::new("sh")
    .args(["-c", cmd])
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
}
