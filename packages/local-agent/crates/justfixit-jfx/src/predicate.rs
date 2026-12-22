//! JFX Condition & Verification Predicate Parser and Evaluator
//!
//! Shared single source of truth for parsing, validating, normalizing, and
//! evaluating read-only condition predicates across `IF`, `VERIFY`, `step.verify`,
//! `prerequisites`, `diagnostics.detection_rules`, and
//! `verification.success_criteria`.
//!
//! Supported predicate forms:
//! - Bare `$var` existence check (non-empty string in variable store)
//! - Bare read-only diagnostic operation (exit code 0)
//! - Scalar equality / inequality: `<lhs> == <scalar>`, `<lhs> != <scalar>`
//! - List membership: `<lhs> in [a, b, ...]`, `<lhs> not in [a, b, ...]`
//! - Numeric comparisons: `<lhs> > <num>`, `<lhs> >= <num>`, `<lhs> < <num>`, `<lhs> <= <num>`
//!
//! Security invariants (fail-closed):
//! - RHS literals reject control characters, non-ASCII characters, shell
//!   metacharacters, and chained trailing commands.
//! - Numeric operators (`>`, `>=`, `<`, `<=`) accept ONLY finite numeric
//!   literals on the RHS and strictly parsed finite numbers on the LHS
//!   (never coercing empty or non-numeric output to `0.0`).
//! - Missing variables, empty non-boolean diagnostic output, and execution
//!   errors always evaluate to `false` (even for `!=` / `not in`).

/// Supported comparison operators in JFX condition and verification predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonOperator {
  Eq,
  Ne,
  In,
  NotIn,
  Gt,
  Ge,
  Lt,
  Le,
}

/// Structured representation of a parsed condition or verification predicate.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedConditionPredicate {
  /// Left-hand side expression (`$var`, scalar literal, or diagnostic operation).
  pub lhs: String,
  /// Optional comparison operator (`None` means existence / exit-code check).
  pub operator: Option<ComparisonOperator>,
  /// Unquoted scalar right-hand side for `==`, `!=`, `>`, `>=`, `<`, `<=`.
  pub scalar_rhs: Option<String>,
  /// `true` when `scalar_rhs` was enclosed in matching single or double quotes.
  pub rhs_quoted: bool,
  /// Parsed finite numeric RHS for `>`, `>=`, `<`, `<=`.
  pub numeric_rhs: Option<f64>,
  /// Unquoted item list for `in` and `not in`.
  pub list_rhs: Option<Vec<String>>,
}

/// Minimal command output fields required for diagnostic normalization.
#[derive(Debug, Clone, Copy)]
pub struct DiagnosticCommandOutput<'a> {
  pub exit_code: i32,
  pub stdout: &'a str,
  pub stderr: &'a str,
}

/// Return `true` iff `name` is a valid variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn is_valid_var_name(name: &str) -> bool {
  let mut bytes = name.bytes();
  let Some(first) = bytes.next() else {
    return false;
  };
  (first.is_ascii_alphabetic() || first == b'_')
    && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Return `true` iff `s` is a valid `$var_name` identifier reference.
pub fn is_valid_var_ref(s: &str) -> bool {
  s.strip_prefix('$').is_some_and(is_valid_var_name)
}

/// Parse and validate a single scalar operand in a condition comparison
/// (`==`, `!=`, or an element of `in [...]` / `not in [...]`).
///
/// Accepts either one matched single- or double-quoted literal with no interior
/// matching quote, or one unquoted whitespace-free token. Rejects non-ASCII,
/// control chars, shell metacharacters, and chained trailing tokens.
pub fn parse_safe_scalar_literal(raw: &str) -> Result<(String, bool), &'static str> {
  if raw.is_empty() {
    return Err("empty comparison right-hand side");
  }
  if !raw.is_ascii() || raw.chars().any(char::is_control) {
    return Err("non-ASCII or control character in comparison operand");
  }
  if raw
    .chars()
    .any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')'))
  {
    return Err("unsafe metacharacter in comparison operand");
  }

  let bytes = raw.as_bytes();
  if bytes.len() >= 2
    && ((bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
      || (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"'))
  {
    let quote = bytes[0] as char;
    let inner = &raw[1..raw.len() - 1];
    if inner.contains(quote) {
      return Err("unmatched or chained quote in comparison operand");
    }
    return Ok((inner.to_string(), true));
  }

  if raw
    .chars()
    .any(|c| c.is_whitespace() || c == '\'' || c == '"')
  {
    return Err("unsafe, chained, or whitespace-containing unquoted operand");
  }

  Ok((raw.to_string(), false))
}

/// Parse and validate a strict finite numeric literal (optional `-`, ASCII digits,
/// optional `.digits`; rejects NaN, infinities, hex, exponents, and whitespace).
pub fn parse_strict_finite_number(raw: &str) -> Option<f64> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  let unsigned = trimmed.strip_prefix('-').unwrap_or(trimmed);
  if unsigned.is_empty() {
    return None;
  }
  let mut parts = unsigned.split('.');
  let int_part = parts.next()?;
  if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  if let Some(frac_part) = parts.next() {
    if frac_part.is_empty() || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
  }
  if parts.next().is_some() {
    return None;
  }
  let val = trimmed.parse::<f64>().ok()?;
  val.is_finite().then_some(val)
}

/// Parse and validate an `in [...]` / `not in [...]` bracketed list RHS.
fn parse_safe_in_list_rhs(raw: &str) -> Result<Vec<String>, &'static str> {
  let Some(inner_raw) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
    return Err("unsafe or malformed `in [...]` list");
  };
  let inner = inner_raw.trim();
  if inner.is_empty() {
    return Err("empty `in [...]` list");
  }

  let mut raw_items = Vec::new();
  let mut current = String::new();
  let mut in_quote: Option<char> = None;

  for ch in inner.chars() {
    if let Some(q) = in_quote {
      current.push(ch);
      if ch == q {
        in_quote = None;
      }
    } else if ch == '\'' || ch == '"' {
      in_quote = Some(ch);
      current.push(ch);
    } else if ch == ',' {
      raw_items.push(current.trim().to_string());
      current.clear();
    } else {
      current.push(ch);
    }
  }

  if in_quote.is_some() {
    return Err("unterminated quote in `in [...]` list");
  }
  raw_items.push(current.trim().to_string());

  let mut items = Vec::with_capacity(raw_items.len());
  for item in &raw_items {
    let (val, _) =
      parse_safe_scalar_literal(item).map_err(|_| "unsafe or malformed item in `in [...]` list")?;
    items.push(val);
  }
  Ok(items)
}

struct OperatorMatch<'a> {
  operator: ComparisonOperator,
  lhs: &'a str,
  rhs: &'a str,
}

/// Quote-aware scanner locating the first top-level comparison operator in `expr`.
fn find_top_level_operator(expr: &str) -> Result<Option<OperatorMatch<'_>>, &'static str> {
  let bytes = expr.as_bytes();
  let len = bytes.len();
  let mut in_quote: Option<u8> = None;
  let mut i = 0;

  while i < len {
    let b = bytes[i];
    if let Some(q) = in_quote {
      if b == q {
        in_quote = None;
      }
      i += 1;
      continue;
    }
    if b == b'\'' || b == b'"' {
      in_quote = Some(b);
      i += 1;
      continue;
    }

    let preceded_by_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
    let preceded_by_ws_or_start = i == 0 || preceded_by_ws;

    // 1. Keyword operators: `not in` (checked before `in`) and `in` (ASCII case-insensitive)
    if preceded_by_ws {
      if i + 3 <= len && expr.is_char_boundary(i) && expr.is_char_boundary(i + 3) {
        if expr[i..i + 3].eq_ignore_ascii_case("not") {
          let mut j = i + 3;
          if j < len && bytes[j].is_ascii_whitespace() {
            while j < len && bytes[j].is_ascii_whitespace() {
              j += 1;
            }
            if j + 2 <= len
              && expr.is_char_boundary(j)
              && expr.is_char_boundary(j + 2)
              && expr[j..j + 2].eq_ignore_ascii_case("in")
              && (j + 2 == len || bytes[j + 2].is_ascii_whitespace())
            {
              return Ok(Some(OperatorMatch {
                operator: ComparisonOperator::NotIn,
                lhs: expr[..i].trim(),
                rhs: expr[j + 2..].trim(),
              }));
            }
          }
        }
      }
      if i + 2 <= len
        && expr.is_char_boundary(i)
        && expr.is_char_boundary(i + 2)
        && expr[i..i + 2].eq_ignore_ascii_case("in")
        && (i + 2 == len || bytes[i + 2].is_ascii_whitespace())
      {
        return Ok(Some(OperatorMatch {
          operator: ComparisonOperator::In,
          lhs: expr[..i].trim(),
          rhs: expr[i + 2..].trim(),
        }));
      }
    }

    // 2. Two-character symbolic operators: `==`, `!=`, `>=`, `<=`
    if i + 2 <= len {
      let two_op = match &bytes[i..i + 2] {
        b"==" => Some(ComparisonOperator::Eq),
        b"!=" => Some(ComparisonOperator::Ne),
        b">=" => Some(ComparisonOperator::Ge),
        b"<=" => Some(ComparisonOperator::Le),
        _ => None,
      };
      if let Some(operator) = two_op {
        let followed_by_ws_or_end = i + 2 == len || bytes[i + 2].is_ascii_whitespace();
        let lhs_candidate = expr[..i].trim();
        if (preceded_by_ws_or_start && followed_by_ws_or_end) || is_valid_var_ref(lhs_candidate) {
          return Ok(Some(OperatorMatch {
            operator,
            lhs: lhs_candidate,
            rhs: expr[i + 2..].trim(),
          }));
        }
      }
    }

    // 3. Single-character symbolic operators: `>`, `<`
    if b == b'>' || b == b'<' {
      // Never split `->` variable capture arrow
      if b == b'>' && i > 0 && bytes[i - 1] == b'-' {
        i += 1;
        continue;
      }
      let followed_by_ws_or_end = i + 1 == len || bytes[i + 1].is_ascii_whitespace();
      let lhs_candidate = expr[..i].trim();
      if (preceded_by_ws_or_start && followed_by_ws_or_end) || is_valid_var_ref(lhs_candidate) {
        let operator = if b == b'>' {
          ComparisonOperator::Gt
        } else {
          ComparisonOperator::Lt
        };
        return Ok(Some(OperatorMatch {
          operator,
          lhs: lhs_candidate,
          rhs: expr[i + 1..].trim(),
        }));
      }
    }

    i += 1;
  }

  if in_quote.is_some() {
    return Err("unterminated quote in condition expression");
  }

  Ok(None)
}

/// Parse a condition or verification expression into a structured predicate,
/// validating the operator and right-hand side fail-closed.
pub fn parse_condition_predicate(expr: &str) -> Result<ParsedConditionPredicate, &'static str> {
  let trimmed = expr.trim();
  if trimmed.is_empty() {
    return Err("empty condition/verify expression");
  }

  let Some(found) = find_top_level_operator(trimmed)? else {
    return Ok(ParsedConditionPredicate {
      lhs: trimmed.to_string(),
      operator: None,
      scalar_rhs: None,
      rhs_quoted: false,
      numeric_rhs: None,
      list_rhs: None,
    });
  };

  if found.lhs.is_empty() {
    return Err("empty comparison left-hand side");
  }

  match found.operator {
    ComparisonOperator::Eq | ComparisonOperator::Ne => {
      let (val, quoted) = parse_safe_scalar_literal(found.rhs)?;
      Ok(ParsedConditionPredicate {
        lhs: found.lhs.to_string(),
        operator: Some(found.operator),
        scalar_rhs: Some(val),
        rhs_quoted: quoted,
        numeric_rhs: None,
        list_rhs: None,
      })
    }
    ComparisonOperator::In | ComparisonOperator::NotIn => {
      let items = parse_safe_in_list_rhs(found.rhs)?;
      Ok(ParsedConditionPredicate {
        lhs: found.lhs.to_string(),
        operator: Some(found.operator),
        scalar_rhs: None,
        rhs_quoted: false,
        numeric_rhs: None,
        list_rhs: Some(items),
      })
    }
    ComparisonOperator::Gt
    | ComparisonOperator::Ge
    | ComparisonOperator::Lt
    | ComparisonOperator::Le => {
      let num = parse_strict_finite_number(found.rhs)
        .ok_or("numeric comparison requires a finite numeric right-hand side")?;
      Ok(ParsedConditionPredicate {
        lhs: found.lhs.to_string(),
        operator: Some(found.operator),
        scalar_rhs: Some(found.rhs.to_string()),
        rhs_quoted: false,
        numeric_rhs: Some(num),
        list_rhs: None,
      })
    }
  }
}

/// Extract the state token from Windows `sc.exe query` output (e.g. `STATE : 4 RUNNING`
/// or `STATE : STOPPED`).
fn extract_sc_query_state(raw: &str) -> Option<String> {
  for line in raw.lines() {
    let upper = line.to_ascii_uppercase();
    if let Some(state_idx) = upper.find("STATE") {
      let after_state = &line[state_idx + "STATE".len()..];
      if let Some(colon_idx) = after_state.find(':') {
        let value_part = after_state[colon_idx + 1..].trim();
        let mut tokens = value_part.split_whitespace();
        let first = tokens.next()?;
        let state_tok = if first.bytes().all(|b| b.is_ascii_digit()) {
          tokens.next()?
        } else {
          first
        };
        if !state_tok.is_empty()
          && state_tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
          return Some(state_tok.to_ascii_lowercase());
        }
      }
    }
  }
  None
}

/// Return `true` if `launchctl list` output contains `"PID" = <digits>`.
fn launchctl_has_pid(raw: &str) -> bool {
  for line in raw.lines() {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("\"PID\"") {
      let rest = rest.trim_start();
      if let Some(after_eq) = rest.strip_prefix('=') {
        let digits = after_eq.trim().trim_end_matches(';').trim();
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
          return true;
        }
      }
    }
  }
  false
}

/// Parse available GiB from real POSIX `df -g` (macOS) or `df --block-size=G`
/// (Linux) multi-line table output.
///
/// Returns `None` (fail closed) on malformed, header-only, or non-numeric tables.
pub fn parse_df_available_gb(raw: &str) -> Option<f64> {
  let lines: Vec<&str> = raw
    .lines()
    .map(str::trim)
    .filter(|l| !l.is_empty())
    .collect();
  if lines.len() < 2 {
    return None;
  }
  let header_lower = lines[0].to_ascii_lowercase();
  if !header_lower.contains("filesystem") || !header_lower.contains("avail") {
    return None;
  }

  let data_tokens: Vec<&str> = lines[1..]
    .iter()
    .flat_map(|line| line.split_whitespace())
    .collect();
  let pct_idx = data_tokens.iter().position(|tok| {
    tok
      .strip_suffix('%')
      .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
  })?;
  if pct_idx == 0 {
    return None;
  }
  let avail_raw = data_tokens[pct_idx - 1].trim_end_matches(['G', 'g']);
  parse_strict_finite_number(avail_raw)
}

/// DNS failure indicators checked across both `stdout` and `stderr` (case-insensitive).
const DNS_FAILURE_INDICATORS: &[&str] = &[
  "nxdomain",
  "servfail",
  "refused",
  "connection timed out",
  "no servers could be reached",
  "can't find",
  "non-existent domain",
  "server failed",
  "timed out",
];

/// Return `true` iff `token` looks like a valid `dig +short` IP/FQDN answer token.
fn is_dns_answer_token(token: &str) -> bool {
  !token.is_empty()
    && token
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-'))
}

/// Normalize `CHECK_DNS` stdout/stderr into `"resolved"` or `"unresolved"` (fail-closed).
///
/// Empty stdout (e.g. `dig +short bad.example` NXDOMAIN exiting 0), DNS error
/// tokens in stdout/stderr, comment-only output (`;; ...`), or non-zero exit
/// codes ALWAYS normalize to `"unresolved"`.
fn normalize_dns_output(result: DiagnosticCommandOutput<'_>) -> String {
  let raw = result.stdout.trim();
  if result.exit_code != 0 || raw.is_empty() {
    return "unresolved".to_string();
  }

  let stdout_lower = result.stdout.to_ascii_lowercase();
  let stderr_lower = result.stderr.to_ascii_lowercase();
  if DNS_FAILURE_INDICATORS
    .iter()
    .any(|ind| stdout_lower.contains(ind) || stderr_lower.contains(ind))
  {
    return "unresolved".to_string();
  }

  let raw_lower = raw.to_ascii_lowercase();
  if matches!(raw_lower.as_str(), "false" | "0" | "unresolved") {
    return "unresolved".to_string();
  }
  if matches!(raw_lower.as_str(), "true" | "1" | "resolved") {
    return "resolved".to_string();
  }

  let answer_lines: Vec<&str> = raw
    .lines()
    .map(str::trim)
    .filter(|l| !l.is_empty() && !l.starts_with(";;"))
    .collect();
  if answer_lines.is_empty() {
    return "unresolved".to_string();
  }

  // Windows `nslookup.exe` successful response contains `Name:` and `Address:` / `Addresses:`.
  let has_nslookup_name = answer_lines.iter().any(|l| {
    l.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("name:")) && !l[5..].trim().is_empty()
  });
  let has_nslookup_addr = answer_lines.iter().any(|l| {
    (l.get(..8)
      .is_some_and(|p| p.eq_ignore_ascii_case("address:"))
      && !l[8..].trim().is_empty())
      || (l
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("addresses:"))
        && !l[10..].trim().is_empty())
  });
  if has_nslookup_name && has_nslookup_addr {
    return "resolved".to_string();
  }

  // `dig +short` emits one IPv4, IPv6, or FQDN token per line.
  if answer_lines.iter().all(|l| is_dns_answer_token(l)) {
    return "resolved".to_string();
  }

  "unresolved".to_string()
}

/// Normalize a diagnostic command's stdout/exit code into a canonical string
/// value suitable for predicate comparisons.
pub fn normalize_diagnostic_value(op_name: &str, result: DiagnosticCommandOutput<'_>) -> String {
  let raw = result.stdout.trim();

  if op_name == "CHECK_SERVICE" {
    if let Some(state) = extract_sc_query_state(raw) {
      return state;
    }
    let lower = raw.to_ascii_lowercase();
    if lower == "active" || lower == "running" {
      return "running".to_string();
    }
    if lower == "inactive" || lower == "dead" || lower == "stopped" {
      return "stopped".to_string();
    }
    if lower == "paused" || lower == "failed" {
      return lower;
    }
    if raw.contains("\"Label\"") || raw.contains("\"PID\"") {
      return if launchctl_has_pid(raw) {
        "running".to_string()
      } else {
        "stopped".to_string()
      };
    }
    return raw.to_string();
  }

  if op_name == "CHECK_DNS" {
    return normalize_dns_output(result);
  }

  if op_name == "CHECK_DISK" {
    if result.exit_code != 0 {
      return String::new();
    }
    let lower = raw.to_ascii_lowercase();
    if lower == "true" || lower == "false" {
      return lower;
    }
    if let Some(num) = parse_strict_finite_number(raw) {
      return num.to_string();
    }
    if let Some(avail) = parse_df_available_gb(raw) {
      return avail.to_string();
    }
    return String::new();
  }

  if op_name == "CHECK_REGISTRY" {
    if result.exit_code != 0 {
      return "missing".to_string();
    }
    let lower = raw.to_ascii_lowercase();
    if lower == "true" || lower == "exists" {
      return "exists".to_string();
    }
    if lower == "false" || lower == "missing" {
      return "missing".to_string();
    }
    let upper = raw.to_ascii_uppercase();
    if !raw.is_empty()
      && !lower.contains("error:")
      && (upper.contains("HKEY_")
        || upper.contains("HKLM\\")
        || upper.contains("HKCU\\")
        || upper.contains("HKCR\\")
        || upper.contains("HKU\\")
        || upper.contains("HKCC\\")
        || upper.contains("REG_"))
    {
      return "exists".to_string();
    }
    return String::new();
  }

  if op_name == "CHECK_FILE" && raw.is_empty() {
    return if result.exit_code == 0 {
      "exists".to_string()
    } else {
      "missing".to_string()
    };
  }

  if op_name == "CHECK_NETWORK" && raw.is_empty() {
    return if result.exit_code == 0 {
      "connected".to_string()
    } else {
      "disconnected".to_string()
    };
  }

  raw.to_string()
}

/// Operations with an explicit process exit-code boolean contract (0 => true,
/// non-zero => false). Operations outside this list never fall back to
/// `exit_code == 0` on empty/unrecognized stdout.
fn is_exit_code_boolean_op(op_name: &str) -> bool {
  matches!(
    op_name,
    "CHECK_PROCESS" | "CHECK_FILE" | "CHECK_NETWORK" | "CHECK_PORT"
  )
}

/// Resolve a diagnostic command's boolean truthiness for unquoted `== true` /
/// `== false` / `!= true` / `!= false` predicates.
///
/// Returns `None` when stdout is empty or unrecognized for operations without
/// an explicit exit-code boolean contract so callers ALWAYS fail closed.
fn resolve_diagnostic_boolean(
  op_name: &str,
  normalized_value: &str,
  exit_code: i32,
  disk_min_gb: Option<f64>,
) -> Option<bool> {
  let lower = normalized_value.trim().to_ascii_lowercase();
  if matches!(
    lower.as_str(),
    "false"
      | "0"
      | "stopped"
      | "inactive"
      | "dead"
      | "failed"
      | "missing"
      | "disconnected"
      | "not_found"
      | "unresolved"
  ) {
    return Some(false);
  }
  if matches!(
    lower.as_str(),
    "true" | "1" | "running" | "active" | "exists" | "connected" | "resolved"
  ) {
    return Some(true);
  }

  if op_name == "CHECK_DISK" {
    if exit_code != 0 {
      return Some(false);
    }
    if let (Some(avail_gb), Some(min_gb)) =
      (parse_strict_finite_number(normalized_value), disk_min_gb)
    {
      return Some(avail_gb >= min_gb);
    }
    return None;
  }

  if op_name == "CHECK_PROCESS" && lower.contains("no tasks are running") {
    return Some(false);
  }

  if is_exit_code_boolean_op(op_name) {
    return Some(exit_code == 0);
  }

  None
}

/// Evaluate a parsed condition predicate against an observed value (from either
/// a stored `$var`, a scalar literal, or an executed diagnostic operation).
///
/// Fails closed (`false`) whenever:
/// - `actual_value` is `None` (unset variable)
/// - A boolean comparison on a non-exit-code diagnostic op has empty/unrecognized output
/// - A non-boolean comparison on a diagnostic operation has empty normalized output
/// - A numeric comparison receives non-numeric or non-finite input
pub fn evaluate_predicate_comparison(
  op_name: Option<&str>,
  actual_value: Option<&str>,
  exit_code: Option<i32>,
  predicate: &ParsedConditionPredicate,
) -> bool {
  evaluate_predicate_comparison_with_disk_threshold(
    op_name,
    actual_value,
    exit_code,
    None,
    predicate,
  )
}

/// Variant of [`evaluate_predicate_comparison`] accepting an optional `CHECK_DISK`
/// minimum-GiB threshold (`min_gb`) extracted from the operation AST.
pub fn evaluate_predicate_comparison_with_disk_threshold(
  op_name: Option<&str>,
  actual_value: Option<&str>,
  exit_code: Option<i32>,
  disk_min_gb: Option<f64>,
  predicate: &ParsedConditionPredicate,
) -> bool {
  let Some(operator) = predicate.operator else {
    return match op_name {
      None => actual_value.is_some_and(|v| !v.is_empty()),
      Some(diag_op) => {
        let Some(code) = exit_code else {
          return false;
        };
        resolve_diagnostic_boolean(diag_op, actual_value.unwrap_or(""), code, disk_min_gb)
          == Some(true)
      }
    };
  };

  match operator {
    ComparisonOperator::Eq | ComparisonOperator::Ne => {
      let Some(rhs) = predicate.scalar_rhs.as_deref() else {
        return false;
      };

      // Boolean predicate on a diagnostic operation (`CHECK_PROCESS ... == true/false`)
      if let Some(diag_op) = op_name {
        if !predicate.rhs_quoted
          && (rhs.eq_ignore_ascii_case("true") || rhs.eq_ignore_ascii_case("false"))
        {
          let Some(code) = exit_code else {
            return false;
          };
          let Some(actual_bool) =
            resolve_diagnostic_boolean(diag_op, actual_value.unwrap_or(""), code, disk_min_gb)
          else {
            return false;
          };
          let expected_bool = rhs.eq_ignore_ascii_case("true");
          return if operator == ComparisonOperator::Eq {
            actual_bool == expected_bool
          } else {
            actual_bool != expected_bool
          };
        }
      }

      let Some(actual) = actual_value else {
        return false;
      };
      if op_name.is_some() && actual.is_empty() {
        return false;
      }

      let matches = actual == rhs;
      if operator == ComparisonOperator::Eq {
        matches
      } else {
        !matches
      }
    }
    ComparisonOperator::In | ComparisonOperator::NotIn => {
      let Some(list) = predicate.list_rhs.as_ref() else {
        return false;
      };
      let Some(actual) = actual_value else {
        return false;
      };
      if op_name.is_some() && actual.is_empty() {
        return false;
      }
      let matches = list.iter().any(|item| item == actual);
      if operator == ComparisonOperator::In {
        matches
      } else {
        !matches
      }
    }
    ComparisonOperator::Gt
    | ComparisonOperator::Ge
    | ComparisonOperator::Lt
    | ComparisonOperator::Le => {
      let (Some(rhs_num), Some(actual)) = (predicate.numeric_rhs, actual_value) else {
        return false;
      };
      let Some(actual_num) = parse_strict_finite_number(actual) else {
        return false;
      };
      match operator {
        ComparisonOperator::Gt => actual_num > rhs_num,
        ComparisonOperator::Ge => actual_num >= rhs_num,
        ComparisonOperator::Lt => actual_num < rhs_num,
        ComparisonOperator::Le => actual_num <= rhs_num,
        _ => false,
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_equality_inequality_in_and_numeric_predicates() {
    let eq = parse_condition_predicate("CHECK_SERVICE status 'WinDefend' == 'running'").unwrap();
    assert_eq!(eq.lhs, "CHECK_SERVICE status 'WinDefend'");
    assert_eq!(eq.operator, Some(ComparisonOperator::Eq));
    assert_eq!(eq.scalar_rhs.as_deref(), Some("running"));
    assert!(eq.rhs_quoted);

    let ne = parse_condition_predicate("CHECK_SERVICE status 'Spooler' != 'stopped'").unwrap();
    assert_eq!(ne.operator, Some(ComparisonOperator::Ne));
    assert_eq!(ne.scalar_rhs.as_deref(), Some("stopped"));

    let membership =
      parse_condition_predicate("GET_OS_VERSION in ['macos-14', 'macos-15']").unwrap();
    assert_eq!(membership.lhs, "GET_OS_VERSION");
    assert_eq!(membership.operator, Some(ComparisonOperator::In));
    assert_eq!(
      membership.list_rhs,
      Some(vec!["macos-14".to_string(), "macos-15".to_string()])
    );

    let not_in =
      parse_condition_predicate("CHECK_SERVICE status 'Spooler' not in ['stopped', 'failed']")
        .unwrap();
    assert_eq!(not_in.operator, Some(ComparisonOperator::NotIn));
    assert_eq!(
      not_in.list_rhs,
      Some(vec!["stopped".to_string(), "failed".to_string()])
    );

    let gt = parse_condition_predicate("CHECK_DISK space / > 5.5").unwrap();
    assert_eq!(gt.lhs, "CHECK_DISK space /");
    assert_eq!(gt.operator, Some(ComparisonOperator::Gt));
    assert_eq!(gt.numeric_rhs, Some(5.5));
  }

  #[test]
  fn rejects_unsafe_rhs_and_non_numeric_ordered_comparisons() {
    assert!(
      parse_condition_predicate("CHECK_SERVICE status 'x' == running THEN DELETE_FILE /tmp/a")
        .is_err()
    );
    assert!(parse_condition_predicate("CHECK_DNS example.com == $(id)").is_err());
    assert!(parse_condition_predicate("CHECK_DISK free / > /etc/passwd").is_err());
    assert!(parse_condition_predicate("GET_OS_VERSION in []").is_err());
    assert!(parse_condition_predicate("CHECK_SERVICE status 'unterminated == 'running'").is_err());
  }

  #[test]
  fn normalizes_windows_linux_and_macos_service_outputs() {
    let win = normalize_diagnostic_value(
      "CHECK_SERVICE",
      DiagnosticCommandOutput {
        exit_code: 0,
        stdout: "SERVICE_NAME: WinDefend\n        STATE              : 4  RUNNING\n",
        stderr: "",
      },
    );
    assert_eq!(win, "running");

    let linux_active = normalize_diagnostic_value(
      "CHECK_SERVICE",
      DiagnosticCommandOutput {
        exit_code: 0,
        stdout: "active\n",
        stderr: "",
      },
    );
    assert_eq!(linux_active, "running");

    let linux_inactive = normalize_diagnostic_value(
      "CHECK_SERVICE",
      DiagnosticCommandOutput {
        exit_code: 3,
        stdout: "inactive\n",
        stderr: "",
      },
    );
    assert_eq!(linux_inactive, "stopped");

    let mac_running = normalize_diagnostic_value(
      "CHECK_SERVICE",
      DiagnosticCommandOutput {
        exit_code: 0,
        stdout: "{\n\t\"Label\" = \"com.apple.bluetoothd\";\n\t\"PID\" = 412;\n};",
        stderr: "",
      },
    );
    assert_eq!(mac_running, "running");
  }

  #[test]
  fn numeric_comparison_fails_closed_on_empty_or_non_numeric_output() {
    let pred = parse_condition_predicate("CHECK_DISK free / < 10").unwrap();
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_DISK"),
      Some(""),
      Some(0),
      &pred
    ));
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_DISK"),
      Some("not-a-number"),
      Some(0),
      &pred
    ));
    assert!(evaluate_predicate_comparison(
      Some("CHECK_DISK"),
      Some("5"),
      Some(0),
      &pred
    ));
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_DISK"),
      Some("15"),
      Some(0),
      &pred
    ));
  }

  #[test]
  fn check_dns_empty_stdout_and_errors_fail_closed_even_on_exit_zero() {
    assert_eq!(
      normalize_diagnostic_value(
        "CHECK_DNS",
        DiagnosticCommandOutput {
          exit_code: 0,
          stdout: "",
          stderr: "",
        },
      ),
      "unresolved"
    );
    assert_eq!(
      normalize_diagnostic_value(
        "CHECK_DNS",
        DiagnosticCommandOutput {
          exit_code: 0,
          stdout: ";; connection timed out; no servers could be reached\n",
          stderr: "",
        },
      ),
      "unresolved"
    );
    assert_eq!(
      normalize_diagnostic_value(
        "CHECK_DNS",
        DiagnosticCommandOutput {
          exit_code: 0,
          stdout: "NXDOMAIN",
          stderr: "",
        },
      ),
      "unresolved"
    );
    assert_eq!(
      normalize_diagnostic_value(
        "CHECK_DNS",
        DiagnosticCommandOutput {
          exit_code: 0,
          stdout: "142.250.80.4\n",
          stderr: "",
        },
      ),
      "resolved"
    );

    let pred = parse_condition_predicate("CHECK_DNS resolves 'bad.example' == true").unwrap();
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_DNS"),
      Some("unresolved"),
      Some(0),
      &pred
    ));
    assert!(evaluate_predicate_comparison(
      Some("CHECK_DNS"),
      Some("resolved"),
      Some(0),
      &pred
    ));
  }

  #[test]
  fn check_disk_parses_real_df_table_and_fails_closed_on_malformed_or_non_exit_code_ops() {
    let mac_df = "Filesystem     1G-blocks Used Available Capacity iused ifree %iused  Mounted on\n\
                  /dev/disk3s1s1       460   10       215     5%    404k  2.2G    0%   /";
    assert_eq!(parse_df_available_gb(mac_df), Some(215.0));

    let linux_df = "Filesystem     1G-blocks  Used Available Use% Mounted on\n\
                    /dev/nvme0n1p2      468G  462G        3G  99% /";
    assert_eq!(parse_df_available_gb(linux_df), Some(3.0));
    assert_eq!(parse_df_available_gb("Filesystem 1G-blocks\n"), None);

    let disk_true = parse_condition_predicate("CHECK_DISK space / 10 == true").unwrap();
    let disk_false = parse_condition_predicate("CHECK_DISK space / 10 == false").unwrap();
    assert!(evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some("215"),
      Some(0),
      Some(10.0),
      &disk_true
    ));
    assert!(!evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some("3"),
      Some(0),
      Some(10.0),
      &disk_true
    ));
    assert!(!evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some(""),
      Some(0),
      Some(10.0),
      &disk_true
    ));
    assert!(!evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some(""),
      Some(0),
      Some(10.0),
      &disk_false
    ));

    let svc_true = parse_condition_predicate("CHECK_SERVICE status 'WinDefend' == true").unwrap();
    let svc_false = parse_condition_predicate("CHECK_SERVICE status 'WinDefend' == false").unwrap();
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_SERVICE"),
      Some("unrecognized output"),
      Some(0),
      &svc_true
    ));
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_SERVICE"),
      Some("unrecognized output"),
      Some(0),
      &svc_false
    ));
  }

  #[test]
  fn bare_diagnostic_predicates_fail_closed_for_non_exit_code_ops() {
    let bare_dns = parse_condition_predicate("CHECK_DNS resolves 'bad.example'").unwrap();
    let bare_disk = parse_condition_predicate("CHECK_DISK space / 50").unwrap();
    let bare_svc = parse_condition_predicate("CHECK_SERVICE status 'Spooler'").unwrap();
    let bare_file = parse_condition_predicate("CHECK_FILE exists '/tmp/ok'").unwrap();

    // Bare CHECK_DNS with empty stdout (normalized "unresolved") and exit 0 MUST fail closed
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_DNS"),
      Some("unresolved"),
      Some(0),
      &bare_dns
    ));
    assert!(evaluate_predicate_comparison(
      Some("CHECK_DNS"),
      Some("resolved"),
      Some(0),
      &bare_dns
    ));

    // Bare CHECK_DISK below threshold or empty output with exit 0 MUST fail closed
    assert!(!evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some("2"),
      Some(0),
      Some(50.0),
      &bare_disk
    ));
    assert!(!evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some(""),
      Some(0),
      Some(50.0),
      &bare_disk
    ));
    assert!(evaluate_predicate_comparison_with_disk_threshold(
      Some("CHECK_DISK"),
      Some("215"),
      Some(0),
      Some(50.0),
      &bare_disk
    ));

    // Bare CHECK_SERVICE with stopped or unrecognized output and exit 0 MUST fail closed
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_SERVICE"),
      Some("stopped"),
      Some(0),
      &bare_svc
    ));
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_SERVICE"),
      Some("ok"),
      Some(0),
      &bare_svc
    ));
    assert!(evaluate_predicate_comparison(
      Some("CHECK_SERVICE"),
      Some("running"),
      Some(0),
      &bare_svc
    ));

    // Exit-code-contract ops keep exit_code == 0 contract
    assert!(evaluate_predicate_comparison(
      Some("CHECK_FILE"),
      Some("exists"),
      Some(0),
      &bare_file
    ));
    assert!(!evaluate_predicate_comparison(
      Some("CHECK_FILE"),
      Some("missing"),
      Some(1),
      &bare_file
    ));
  }
}
