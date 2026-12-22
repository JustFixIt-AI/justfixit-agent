//! Unified security policy loaded from the canonical `security-policy.v1.json`.
//!
//! This module embeds `policy/security-policy.v1.json` (which CI verifies to be
//! byte-identical to `packages/jfx-lang/src/config/security-policy.v1.json`) and
//! implements the shared fail-closed validation and normalization state machine
//! across `justfixit-jfx` and `justfixit-agent`.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;

/// Raw canonical security policy JSON embedded at compile time.
pub const RAW_SECURITY_POLICY_V1_JSON: &str = include_str!("../policy/security-policy.v1.json");

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathNormalizationPolicy {
  pub max_alias_iterations: usize,
  pub system_blocked_env_prefixes: Vec<String>,
  pub profile_env_prefixes: Vec<String>,
  pub env_expansions: BTreeMap<String, String>,
  pub exact_denied_roots: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServicePolicy {
  pub unit_type_suffixes: Vec<String>,
  pub critical_services: Vec<String>,
  pub critical_service_prefixes: Vec<String>,
  pub transient_stop_exempt_services: Vec<String>,
  pub blocked_systemd_unit_suffixes: Vec<String>,
  pub blocked_systemd_units: Vec<String>,
  pub systemd_shut_down_aliases: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SocketfilterfwPolicy {
  pub canonical_path: String,
  pub readonly_single_flags: Vec<String>,
  pub on_only_flags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessPolicy {
  pub max_name_length: usize,
  pub critical_processes: Vec<String>,
  pub banned_regex_metachars: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryPolicy {
  pub min_delete_segments_default: usize,
  pub min_delete_segments_hklm_software_system: usize,
  pub av_disable_values_allow_zero: Vec<String>,
  pub sensitive_read_full_paths: Vec<String>,
  pub sensitive_read_subtree_contains: Vec<String>,
  pub sensitive_read_segment_names: Vec<String>,
  pub mutating_denied_hive_prefixes: Vec<String>,
  pub mutating_denied_patterns: Vec<String>,
  pub mutating_allowed_exact_targets: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityPolicyV1 {
  pub schema_version: u32,
  pub max_path_length: usize,
  pub path_normalization: PathNormalizationPolicy,
  pub denied_write_paths: Vec<String>,
  pub denied_read_paths: Vec<String>,
  pub denied_read_path_suffixes: Vec<String>,
  pub denied_read_extensions: Vec<String>,
  pub denied_read_filenames: Vec<String>,
  pub denied_read_filename_prefixes: Vec<String>,
  pub services: ServicePolicy,
  pub socketfilterfw: SocketfilterfwPolicy,
  pub processes: ProcessPolicy,
  pub registry: RegistryPolicy,
}

static PARSED_POLICY: LazyLock<Result<SecurityPolicyV1, String>> = LazyLock::new(|| {
  let parsed: SecurityPolicyV1 = serde_json::from_str(RAW_SECURITY_POLICY_V1_JSON)
    .map_err(|e| format!("failed to parse embedded security-policy.v1.json: {e}"))?;
  if parsed.schema_version != 1 {
    return Err(format!(
      "unsupported security policy schemaVersion {}",
      parsed.schema_version
    ));
  }
  Ok(parsed)
});

/// Return the parsed embedded security policy.
pub fn policy() -> Result<&'static SecurityPolicyV1, &'static str> {
  PARSED_POLICY
    .as_ref()
    .map_err(|_| "embedded security policy v1 failed to initialize")
}

/// Result of analyzing and fixed-point-unwrapping a filesystem path operand.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PathAnalysis {
  pub syntax_error: Option<String>,
  pub is_unc: bool,
  pub is_bare_drive_root: bool,
  pub is_non_c_drive: bool,
  pub has_system_env_prefix: bool,
  pub is_bare_profile_env: bool,
  pub had_trailing_dot_or_space: bool,
  pub candidates: Vec<String>,
}

fn push_unique(out: &mut Vec<String>, value: String) {
  if !value.is_empty() && !out.contains(&value) {
    out.push(value);
  }
}

fn is_windows_short_name_segment(seg_lower: &str) -> bool {
  let check_part = |part: &str| -> bool {
    if let Some((_prefix, digits)) = part.rsplit_once('~') {
      !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    } else {
      false
    }
  };
  if check_part(seg_lower) {
    return true;
  }
  if let Some((stem, _ext)) = seg_lower.rsplit_once('.') {
    if check_part(stem) {
      return true;
    }
  }
  false
}

fn parse_unc_share_alias(s: &str) -> Option<String> {
  let without_prefix = s.strip_prefix("//")?;
  let (host, after_host) = without_prefix.split_once('/')?;
  if host.is_empty() {
    return None;
  }
  let (share, tail) = match after_host.split_once('/') {
    Some((sh, rest)) => (sh, Some(rest)),
    None => (after_host, None),
  };
  if share == "admin$" {
    return Some(match tail {
      Some(t) if !t.is_empty() => format!("c:/windows/{t}"),
      _ => "c:/windows".to_string(),
    });
  }
  let sb = share.as_bytes();
  if sb.len() == 2 && sb[0].is_ascii_alphabetic() && sb[1] == b'$' {
    let drive = sb[0] as char;
    return Some(match tail {
      Some(t) if !t.is_empty() => format!("{drive}:/{t}"),
      _ => format!("{drive}:/"),
    });
  }
  None
}

fn canonicalize_clean_segments(
  raw_candidate: &str,
  syntax_error: &mut Option<String>,
  had_trailing_dot_or_space: &mut bool,
  is_bare_drive_root: &mut bool,
  is_non_c_drive: &mut bool,
) -> String {
  let bytes = raw_candidate.as_bytes();
  let (prefix, rest) = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
    if bytes[0] != b'c' {
      *is_non_c_drive = true;
    }
    if bytes.len() == 2 {
      *is_bare_drive_root = true;
      return raw_candidate.to_string();
    }
    if bytes[2] != b'/' {
      if syntax_error.is_none() {
        *syntax_error = Some(format!(
          "Drive-relative Windows path rejected: '{raw_candidate}'"
        ));
      }
      return raw_candidate.to_string();
    }
    (format!("{}:/", bytes[0] as char), &raw_candidate[3..])
  } else if let Some(after_slash) = raw_candidate.strip_prefix('/') {
    ("/".to_string(), after_slash)
  } else {
    (String::new(), raw_candidate)
  };

  let mut stack: Vec<String> = Vec::new();
  for seg in rest.split('/') {
    if seg.is_empty() || seg == "." {
      continue;
    }
    if seg == ".." {
      if syntax_error.is_none() {
        *syntax_error = Some("Path parent traversal ('..') is not allowed".to_string());
      }
      return raw_candidate.to_string();
    }
    if seg.contains(':') {
      if syntax_error.is_none() {
        *syntax_error = Some(format!(
          "Windows alternate data stream syntax (':') is not allowed in '{raw_candidate}'"
        ));
      }
      return raw_candidate.to_string();
    }
    let cleaned = seg.trim_end_matches(['.', ' ']);
    if cleaned.len() != seg.len() {
      *had_trailing_dot_or_space = true;
    }
    if cleaned.is_empty() || cleaned == "." {
      continue;
    }
    if cleaned == ".." {
      if syntax_error.is_none() {
        *syntax_error = Some("Path parent traversal ('..') is not allowed".to_string());
      }
      return raw_candidate.to_string();
    }
    if is_windows_short_name_segment(cleaned) {
      if syntax_error.is_none() {
        *syntax_error = Some(format!(
          "Windows 8.3 short-name path segment '{cleaned}' is not allowed"
        ));
      }
      return raw_candidate.to_string();
    }
    stack.push(cleaned.to_string());
  }

  format!("{prefix}{}", stack.join("/"))
}

fn step_alias_unwrap(cur: &str, pol: &SecurityPolicyV1) -> Option<String> {
  // Collapse non-leading duplicate slashes while preserving a single leading `//` if present.
  if let Some(after_unc) = cur.strip_prefix("//") {
    if after_unc.contains("//") {
      let mut collapsed = String::from("//");
      let mut prev_slash = false;
      for ch in after_unc.chars() {
        if ch == '/' {
          if !prev_slash {
            collapsed.push('/');
            prev_slash = true;
          }
        } else {
          collapsed.push(ch);
          prev_slash = false;
        }
      }
      return Some(collapsed);
    }
    if let Some(mapped) = parse_unc_share_alias(cur) {
      return Some(mapped);
    }
  } else if cur.contains("//") {
    let mut collapsed = String::with_capacity(cur.len());
    let mut prev_slash = false;
    for ch in cur.chars() {
      if ch == '/' {
        if !prev_slash {
          collapsed.push('/');
          prev_slash = true;
        }
      } else {
        collapsed.push(ch);
        prev_slash = false;
      }
    }
    return Some(collapsed);
  }

  // Env prefix expansion (`%WINDIR%`, `%USERPROFILE%`, etc.).
  let (first_seg, rest_after_seg) = match cur.split_once('/') {
    Some((first, rest)) => (first, Some(rest)),
    None => (cur, None),
  };
  if let Some(replacement) = pol.path_normalization.env_expansions.get(first_seg) {
    return Some(match rest_after_seg {
      Some(tail) if !tail.is_empty() => {
        if replacement == "c:" {
          format!("c:/{tail}")
        } else {
          format!("{replacement}/{tail}")
        }
      }
      _ => replacement.clone(),
    });
  }

  // Non-C Windows drive normalization (`<x>:/...` -> `c:/...`).
  let b = cur.as_bytes();
  if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[0] != b'c' && b[1] == b':' {
    if b.len() == 2 {
      return Some("c:".to_string());
    }
    if b[2] == b'/' {
      return Some(format!("c:{}", &cur[2..]));
    }
  }

  // `/System/Volumes/Data` APFS firmlink unwrapping.
  if cur == "/system/volumes/data" {
    return Some("/".to_string());
  }
  if let Some(tail) = cur.strip_prefix("/system/volumes/data/") {
    return Some(format!("/{tail}"));
  }

  // `/Volumes/<vol>` / `/Volumes/<vol>/<tail>` unwrapping.
  if let Some(after_volumes) = cur.strip_prefix("/volumes/") {
    if !after_volumes.is_empty() {
      return Some(match after_volumes.split_once('/') {
        Some((_, tail)) if !tail.is_empty() => format!("/{tail}"),
        _ => "/".to_string(),
      });
    }
  }

  // `/private/<tail>` -> `/<tail>` unwrapping (covers `/private/etc`, `/private/var`, `/private/tmp`).
  if let Some(tail) = cur.strip_prefix("/private/") {
    if !tail.is_empty() {
      return Some(format!("/{tail}"));
    }
  }

  // `/proc/<pid|self|thread-self>/root/...` -> `/...` unwrapping.
  if let Some(after_proc) = cur.strip_prefix("/proc/") {
    if let Some((pid_seg, after_pid)) = after_proc.split_once('/') {
      let valid_proc_id = pid_seg == "self"
        || pid_seg == "thread-self"
        || pid_seg.bytes().all(|c| c.is_ascii_digit());
      if valid_proc_id && !pid_seg.is_empty() {
        if after_pid == "root" {
          return Some("/".to_string());
        }
        if let Some(tail) = after_pid.strip_prefix("root/") {
          return Some(format!("/{tail}"));
        }
      }
    }
  }

  // `c:/documents and settings/<u|*>/...` -> `~/...`.
  if let Some(after_ds) = cur.strip_prefix("c:/documents and settings/") {
    if !after_ds.is_empty() {
      return Some(match after_ds.split_once('/') {
        Some((_, tail)) if !tail.is_empty() => format!("~/{tail}"),
        _ => "~".to_string(),
      });
    }
  }

  // `c:/users/<any>/...` -> `~/...`.
  if let Some(after_win_users) = cur.strip_prefix("c:/users/") {
    if !after_win_users.is_empty() {
      return Some(match after_win_users.split_once('/') {
        Some((_, tail)) if !tail.is_empty() => format!("~/{tail}"),
        _ => "~".to_string(),
      });
    }
  }

  // `/root/...` and `/var/root/...` -> `~/...`.
  if cur == "/root" || cur == "/var/root" {
    return Some("~".to_string());
  }
  for root_prefix in ["/root/", "/var/root/"] {
    if let Some(tail) = cur.strip_prefix(root_prefix) {
      return Some(if tail.is_empty() {
        "~".to_string()
      } else {
        format!("~/{tail}")
      });
    }
  }

  // `/users/<any>/...` and `/home/<any>/...` -> `~/...`.
  for prefix in ["/users/", "/home/"] {
    if let Some(after_root) = cur.strip_prefix(prefix) {
      if !after_root.is_empty() {
        return Some(match after_root.split_once('/') {
          Some((_, tail)) if !tail.is_empty() => format!("~/{tail}"),
          _ => "~".to_string(),
        });
      }
    }
  }

  // `~<user>/...` -> `~/...`.
  if cur.starts_with('~') && cur.len() > 1 && !cur.starts_with("~/") {
    return Some(match cur.split_once('/') {
      Some((_, tail)) if !tail.is_empty() => format!("~/{tail}"),
      _ => "~".to_string(),
    });
  }

  None
}

/// Analyze a path operand with full syntax checks and fixed-point alias unwrapping.
pub fn analyze_path(raw: &str) -> PathAnalysis {
  let max_len = policy().map_or(4096, |p| p.max_path_length);
  let max_iters = policy().map_or(16, |p| p.path_normalization.max_alias_iterations);

  if raw.len() > max_len {
    return PathAnalysis {
      syntax_error: Some(format!(
        "Path exceeds maximum length ({} > {max_len})",
        raw.len()
      )),
      is_unc: false,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: Vec::new(),
    };
  }
  if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return PathAnalysis {
      syntax_error: Some("Path contains control characters".to_string()),
      is_unc: false,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: Vec::new(),
    };
  }
  if !raw.is_ascii() {
    return PathAnalysis {
      syntax_error: Some("Path contains non-ASCII characters".to_string()),
      is_unc: false,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: Vec::new(),
    };
  }

  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return PathAnalysis {
      syntax_error: Some("Path cannot be empty".to_string()),
      is_unc: false,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: Vec::new(),
    };
  }

  let s = trimmed.replace('\\', "/").to_ascii_lowercase();
  if s.bytes().all(|b| b == b'/') {
    return PathAnalysis {
      syntax_error: None,
      is_unc: false,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: vec!["/".to_string()],
    };
  }

  if s.starts_with("//?/") || s.starts_with("//./") {
    return PathAnalysis {
      syntax_error: Some(format!("Win32 device/verbatim prefix rejected: '{raw}'")),
      is_unc: true,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: vec![s],
    };
  }

  let Ok(pol) = policy() else {
    return PathAnalysis {
      syntax_error: Some("Security policy unavailable".to_string()),
      is_unc: false,
      is_bare_drive_root: false,
      is_non_c_drive: false,
      has_system_env_prefix: false,
      is_bare_profile_env: false,
      had_trailing_dot_or_space: false,
      candidates: Vec::new(),
    };
  };

  let is_unc = s.starts_with("//");
  let first_seg = s.split('/').next().unwrap_or("");
  let has_system_env_prefix = pol
    .path_normalization
    .system_blocked_env_prefixes
    .iter()
    .any(|p| p == first_seg);
  let is_bare_profile_env = !s.contains('/')
    && pol
      .path_normalization
      .profile_env_prefixes
      .iter()
      .any(|p| p == first_seg);

  let mut syntax_error: Option<String> = None;
  let mut had_trailing_dot_or_space = false;
  let mut is_bare_drive_root = false;
  let mut is_non_c_drive = false;
  let mut candidates: Vec<String> = Vec::new();
  let mut queue: Vec<String> = Vec::new();

  if is_unc {
    if let Some(unc_mapped) = parse_unc_share_alias(&s) {
      queue.push(unc_mapped);
    }
    let collapsed = format!("/{}", s.trim_start_matches('/'));
    queue.push(collapsed);
  } else {
    queue.push(s);
  }

  for seed in queue {
    let mut cur = canonicalize_clean_segments(
      &seed,
      &mut syntax_error,
      &mut had_trailing_dot_or_space,
      &mut is_bare_drive_root,
      &mut is_non_c_drive,
    );
    push_unique(&mut candidates, cur.clone());

    let mut converged = false;
    for _ in 0..max_iters {
      let Some(next) = step_alias_unwrap(&cur, pol) else {
        converged = true;
        break;
      };
      let cleaned_next = canonicalize_clean_segments(
        &next,
        &mut syntax_error,
        &mut had_trailing_dot_or_space,
        &mut is_bare_drive_root,
        &mut is_non_c_drive,
      );
      if cleaned_next == cur {
        converged = true;
        break;
      }
      cur = cleaned_next;
      push_unique(&mut candidates, cur.clone());
    }
    if !converged && syntax_error.is_none() {
      syntax_error = Some("Path alias expansion exceeded iteration limit".to_string());
    }
  }

  PathAnalysis {
    syntax_error,
    is_unc,
    is_bare_drive_root,
    is_non_c_drive,
    has_system_env_prefix,
    is_bare_profile_env,
    had_trailing_dot_or_space,
    candidates,
  }
}

/// Normalize a single path to its primary cleaned form (lowercase, forward slashes).
pub fn normalize_path_for_denied_check(raw: &str) -> String {
  let analysis = analyze_path(raw);
  analysis
    .candidates
    .into_iter()
    .next()
    .unwrap_or_else(|| raw.trim().replace('\\', "/").to_ascii_lowercase())
}

/// Produce all cleaned alias-unwrapped candidates for deny/sensitivity matching.
pub fn denied_path_candidates(raw: &str) -> Vec<String> {
  analyze_path(raw).candidates
}

/// Match a single segment pattern supporting `*` and `?` wildcards.
const fn wildcard_match_segment(text: &str, pattern: &str) -> bool {
  let t = text.as_bytes();
  let p = pattern.as_bytes();
  let (mut ti, mut pi) = (0usize, 0usize);
  let (mut star_idx, mut match_idx) = (None, 0usize);

  while ti < t.len() {
    if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
      ti += 1;
      pi += 1;
    } else if pi < p.len() && p[pi] == b'*' {
      star_idx = Some(pi);
      match_idx = ti;
      pi += 1;
    } else if let Some(s) = star_idx {
      pi = s + 1;
      match_idx += 1;
      ti = match_idx;
    } else {
      return false;
    }
  }
  while pi < p.len() && p[pi] == b'*' {
    pi += 1;
  }
  pi == p.len()
}

fn split_normalized_pattern(pattern: &str) -> Vec<String> {
  let norm = pattern.trim().replace('\\', "/").to_ascii_lowercase();
  if norm == "/" {
    return vec!["/".to_string()];
  }
  norm
    .trim_end_matches('/')
    .split('/')
    .filter(|s| !s.is_empty())
    .map(str::to_string)
    .collect()
}

/// Match `candidate` against a configured pattern (exact, subtree, or segment-wildcard + subtree).
pub fn path_matches_pattern(candidate: &str, raw_pattern: &str) -> bool {
  let pat_norm = raw_pattern.trim().replace('\\', "/").to_ascii_lowercase();
  if pat_norm == "/" {
    return candidate == "/";
  }
  let pat_trimmed = pat_norm.trim_end_matches('/');
  let cand_trimmed = if candidate == "/" {
    "/"
  } else {
    candidate.trim_end_matches('/')
  };

  if !pat_trimmed.contains('*') && !pat_trimmed.contains('?') {
    if !pat_trimmed.contains('/') && !pat_trimmed.starts_with('~') && !pat_trimmed.contains(':') {
      return cand_trimmed.split('/').any(|seg| seg == pat_trimmed);
    }
    return cand_trimmed == pat_trimmed
      || cand_trimmed
        .strip_prefix(pat_trimmed)
        .is_some_and(|rest| rest.starts_with('/'));
  }

  let cand_is_abs = cand_trimmed.starts_with('/');
  let pat_is_abs = pat_trimmed.starts_with('/');
  if cand_is_abs != pat_is_abs {
    return false;
  }

  let pat_segs = split_normalized_pattern(pat_trimmed);
  let cand_segs: Vec<&str> = cand_trimmed.split('/').filter(|s| !s.is_empty()).collect();
  if cand_segs.len() < pat_segs.len() {
    return false;
  }
  for (i, pseg) in pat_segs.iter().enumerate() {
    if !wildcard_match_segment(cand_segs[i], pseg) {
      return false;
    }
  }
  true
}

/// Returns `true` if `raw_path` must NEVER be written, deleted, moved, copied to,
/// or have permissions changed.
pub fn is_denied_path(raw_path: &str) -> bool {
  let analysis = analyze_path(raw_path);
  if analysis.syntax_error.is_some()
    || analysis.is_unc
    || analysis.is_bare_drive_root
    || analysis.is_non_c_drive
    || analysis.has_system_env_prefix
    || analysis.is_bare_profile_env
  {
    return true;
  }
  let Ok(pol) = policy() else {
    return true;
  };

  for cand in &analysis.candidates {
    let trimmed = if cand == "/" {
      "/"
    } else {
      cand.trim_end_matches('/')
    };
    if pol
      .path_normalization
      .exact_denied_roots
      .iter()
      .any(|r| r == trimmed)
    {
      return true;
    }
    if pol
      .denied_write_paths
      .iter()
      .any(|pat| path_matches_pattern(trimmed, pat))
    {
      return true;
    }
  }
  false
}

/// Returns `true` if `raw_path` targets credentials, secrets, or auth files.
///
/// Blocked paths must not be queried even via metadata/existence stat ops (`CHECK_FILE`,
/// `CHECK_DISK`, `CHECK_PERMISSION`). Intentionally permits non-credential OS directories
/// (`/usr`, `/System`, `/Library/LaunchAgents`, `C:\Windows`) when `CHECK_FILE` / `CHECK_DISK`
/// inspects OS availability.
pub fn is_sensitive_stat_path(raw_path: &str) -> bool {
  let analysis = analyze_path(raw_path);
  if analysis.syntax_error.is_some() || analysis.is_unc {
    return true;
  }
  let Ok(pol) = policy() else {
    return true;
  };

  for cand in &analysis.candidates {
    let trimmed = if cand == "/" {
      "/"
    } else {
      cand.trim_end_matches('/')
    };
    if pol
      .denied_read_paths
      .iter()
      .any(|pat| path_matches_pattern(trimmed, pat))
    {
      return true;
    }
    if pol
      .denied_read_path_suffixes
      .iter()
      .any(|suf| trimmed == suf || trimmed.ends_with(suf.as_str()))
    {
      return true;
    }
    let filename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if !filename.is_empty() {
      if pol.denied_read_filenames.iter().any(|f| f == filename) {
        return true;
      }
      if pol
        .denied_read_filename_prefixes
        .iter()
        .any(|pref| filename.starts_with(pref))
      {
        return true;
      }
      if pol
        .denied_read_extensions
        .iter()
        .any(|ext| filename.ends_with(ext))
      {
        return true;
      }
    }
  }
  false
}

/// Returns `true` if `raw_path` must be blocked for file content reads (`READ_FILE_CONTENT`),
/// combining write-denied protections and credential/secret read protections.
pub fn is_sensitive_read_path(raw_path: &str) -> bool {
  is_denied_path(raw_path) || is_sensitive_stat_path(raw_path)
}

/// Validate a mutating file path operand (fail-closed across syntax, UNC, non-C, env, denied paths).
pub fn validate_mutating_path_arg(raw_path: &str) -> Result<String, String> {
  let analysis = analyze_path(raw_path);
  if let Some(err) = analysis.syntax_error {
    return Err(err);
  }
  if analysis.is_unc {
    return Err(format!("UNC paths are not allowed: '{raw_path}'"));
  }
  if analysis.is_non_c_drive {
    return Err(format!(
      "Non-C: Windows drive letters are not allowed: '{raw_path}'"
    ));
  }
  if analysis.is_bare_drive_root {
    return Err(format!(
      "Bare Windows drive root is not allowed: '{raw_path}'"
    ));
  }
  if analysis.has_system_env_prefix || analysis.is_bare_profile_env {
    return Err(format!(
      "Blocked sensitive unexpanded Windows environment prefix in '{raw_path}'"
    ));
  }
  if is_denied_path(raw_path) {
    return Err(format!("Denied system or sensitive path: '{raw_path}'"));
  }
  Ok(raw_path.trim().to_string())
}

/// Validate a readonly stat/existence path operand (`CHECK_FILE`, `CHECK_PERMISSION`).
pub fn validate_readonly_path_arg(raw_path: &str) -> Result<String, String> {
  let analysis = analyze_path(raw_path);
  if let Some(err) = analysis.syntax_error {
    return Err(err);
  }
  if analysis.is_unc {
    return Err(format!("UNC paths are not allowed: '{raw_path}'"));
  }
  if is_sensitive_stat_path(raw_path) {
    return Err(format!("Denied sensitive path: '{raw_path}'"));
  }
  Ok(raw_path.trim().to_string())
}

/// Validate a file content read operand (`READ_FILE_CONTENT`).
pub fn validate_read_content_path_arg(raw_path: &str) -> Result<String, String> {
  let analysis = analyze_path(raw_path);
  if let Some(err) = analysis.syntax_error {
    return Err(err);
  }
  if analysis.is_unc {
    return Err(format!("UNC paths are not allowed: '{raw_path}'"));
  }
  if analysis.is_non_c_drive {
    return Err(format!(
      "Non-C: Windows drive letters are not allowed: '{raw_path}'"
    ));
  }
  if analysis.has_system_env_prefix || analysis.is_bare_profile_env {
    return Err(format!(
      "Blocked sensitive unexpanded Windows environment prefix in '{raw_path}'"
    ));
  }
  if is_sensitive_read_path(raw_path) {
    return Err(format!(
      "Denied system or sensitive path for content read: '{raw_path}'"
    ));
  }
  Ok(raw_path.trim().to_string())
}

/// Strip launchd domain prefix (`system/` or `gui/<uid>/`) once or repeatedly.
fn strip_service_domain_prefix(mut s: &str) -> &str {
  loop {
    if let Some(rest) = s.strip_prefix("system/") {
      s = rest;
      continue;
    }
    if let Some(after_gui) = s.strip_prefix("gui/") {
      if let Some((uid, rest)) = after_gui.split_once('/') {
        if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
          s = rest;
          continue;
        }
      }
    }
    break;
  }
  s
}

/// Normalize a service or systemd/launchd unit name for policy matching:
/// trim, lowercase, strip `system/` & `gui/<uid>/`, strip unit type suffix, strip `@instance`.
pub fn normalize_service_name(name: &str) -> String {
  let lower = name.trim().to_ascii_lowercase();
  let mut base = strip_service_domain_prefix(&lower);
  if let Ok(pol) = policy() {
    for suffix in &pol.services.unit_type_suffixes {
      if let Some(stripped) = base.strip_suffix(suffix.as_str()) {
        base = stripped;
        break;
      }
    }
  }
  if let Some((prefix, _)) = base.split_once('@') {
    base = prefix;
  }
  base.to_string()
}

/// Returns `true` if `name` is in the critical-service set (including `cryptsvc` & `wuauserv`).
pub fn is_critical_service(name: &str) -> bool {
  let Ok(pol) = policy() else {
    return true;
  };
  let norm = normalize_service_name(name);
  pol.services.critical_services.iter().any(|s| s == &norm)
    || pol
      .services
      .critical_service_prefixes
      .iter()
      .any(|pref| norm.starts_with(pref.as_str()))
}

/// Returns `true` if `name` is eligible for transient paired `STOP_SERVICE` + `START_SERVICE`.
pub fn is_transient_stop_exempt_service(name: &str) -> bool {
  let Ok(pol) = policy() else {
    return false;
  };
  let norm = normalize_service_name(name);
  pol
    .services
    .transient_stop_exempt_services
    .iter()
    .any(|s| s == &norm)
}

/// Returns `true` if `name` is unconditionally critical (never stoppable even when paired).
pub fn is_unconditionally_critical_service(name: &str) -> bool {
  is_critical_service(name) && !is_transient_stop_exempt_service(name)
}

/// Returns `true` if `unit` is a forbidden systemd target, slice, shutdown unit, or `debug-shell`.
pub fn is_forbidden_systemd_target(unit: &str) -> bool {
  let Ok(pol) = policy() else {
    return true;
  };
  let lower = unit.trim().to_ascii_lowercase();
  let domain_stripped = strip_service_domain_prefix(&lower);
  if pol
    .services
    .blocked_systemd_unit_suffixes
    .iter()
    .any(|suf| domain_stripped.ends_with(suf.as_str()))
  {
    return true;
  }
  let norm = normalize_service_name(unit);
  pol
    .services
    .blocked_systemd_units
    .iter()
    .any(|u| u == &norm)
    || pol
      .services
      .systemd_shut_down_aliases
      .iter()
      .any(|u| u == &norm)
}

/// Returns `true` if `unit` is either a critical service or a forbidden systemd unit/target/slice.
pub fn is_protected_systemd_unit(unit: &str) -> bool {
  is_critical_service(unit) || is_forbidden_systemd_target(unit)
}

/// Validate a typed `*_SERVICE` operand (rejects `--*` flags, URLs, `./*`, slashes, control chars).
pub fn validate_service_operand(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > 256 || !trimmed.is_ascii() {
    return Err(format!("Invalid service name: '{raw}'"));
  }
  if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err(format!("Control characters in service name: '{raw}'"));
  }
  if trimmed.starts_with('-') {
    return Err(format!(
      "Invalid service operand (leading '-' flag rejected): '{raw}'"
    ));
  }
  if trimmed.contains("://") {
    return Err(format!(
      "Invalid service operand (URLs are not valid service names): '{raw}'"
    ));
  }
  if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
    return Err(format!(
      "Invalid service operand (slashes or path traversal not allowed): '{raw}'"
    ));
  }
  if !trimmed
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b' '))
  {
    return Err(format!("Invalid characters in service name: '{raw}'"));
  }
  if trimmed == "." || trimmed.ends_with('.') {
    return Err(format!("Invalid service name: '{raw}'"));
  }
  Ok(trimmed.to_string())
}

/// Validate a package operand (`INSTALL_PACKAGE`, `UNINSTALL_PACKAGE`, `UPDATE_PACKAGE`, `REPAIR_PACKAGE`).
/// Rejects `--*` flags, URLs, `./*`, slashes, `..`, and shell metacharacters.
pub fn validate_package_operand(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > 256 || !trimmed.is_ascii() {
    return Err(format!("Invalid package name: '{raw}'"));
  }
  if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err(format!("Control characters in package name: '{raw}'"));
  }
  if trimmed.starts_with('-') {
    return Err(format!(
      "Invalid package operand (leading '-' flag rejected): '{raw}'"
    ));
  }
  if trimmed.contains("://") {
    return Err(format!(
      "Invalid package operand (URLs are not valid package names): '{raw}'"
    ));
  }
  if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
    return Err(format!(
      "Invalid package operand (slashes or path traversal not allowed): '{raw}'"
    ));
  }
  let bytes = trimmed.as_bytes();
  if !bytes[0].is_ascii_alphanumeric() {
    return Err(format!(
      "Invalid package name (must start with alphanumeric character): '{raw}'"
    ));
  }
  if !bytes
    .iter()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b':'))
  {
    return Err(format!("Invalid characters in package name: '{raw}'"));
  }
  Ok(trimmed.to_string())
}

/// Validate an optional package version operand.
pub fn validate_package_version_operand(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > 128 || !trimmed.is_ascii() {
    return Err(format!("Invalid package version: '{raw}'"));
  }
  if trimmed.starts_with('-')
    || trimmed.contains("://")
    || trimmed.contains('/')
    || trimmed.contains('\\')
    || trimmed.contains("..")
  {
    return Err(format!("Invalid package version syntax: '{raw}'"));
  }
  if !trimmed
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
  {
    return Err(format!("Invalid characters in package version: '{raw}'"));
  }
  Ok(trimmed.to_string())
}

/// Validate `socketfilterfw` arguments against the unified allowlist (`on` only for setters).
/// Returns `Ok(requires_admin)`.
pub fn validate_socketfilterfw_args(args: &[&str]) -> Result<bool, String> {
  let Ok(pol) = policy() else {
    return Err("Security policy unavailable".to_string());
  };
  let lower_args: Vec<String> = args.iter().map(|a| a.trim().to_ascii_lowercase()).collect();
  if lower_args.iter().any(|a| a.contains('=')) {
    return Err(format!(
      "Blocked getopt '=' syntax in socketfilterfw flag: '{}'",
      args.join(" ")
    ));
  }
  if lower_args.len() == 1
    && pol
      .socketfilterfw
      .readonly_single_flags
      .iter()
      .any(|f| f == &lower_args[0])
  {
    return Ok(false);
  }
  if lower_args.len() == 2
    && pol
      .socketfilterfw
      .on_only_flags
      .iter()
      .any(|f| f == &lower_args[0])
    && lower_args[1] == "on"
  {
    return Ok(true);
  }
  Err(format!(
    "Blocked non-allowlisted socketfilterfw arguments: '{}'",
    args.join(" ")
  ))
}

/// Validate a process name (`KILL_PROCESS`, `STOP_PROCESS`, `CHECK_PROCESS`, `WAIT_FOR_PROCESS`),
/// explicitly rejecting regex metacharacters (`+ * ? [ ] ( ) ^ $ | \`) and trailing/bare `.`.
pub fn validate_process_name(raw: &str) -> Result<String, String> {
  let max_len = policy().map_or(128, |p| p.processes.max_name_length);
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > max_len || !trimmed.is_ascii() {
    return Err(format!("Invalid process name: '{raw}'"));
  }
  if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err(format!("Control characters in process name: '{raw}'"));
  }
  if trimmed.starts_with('-') || trimmed.contains("..") {
    return Err(format!("Invalid process name: '{raw}'"));
  }
  if trimmed == "." || trimmed.ends_with('.') {
    return Err(format!(
      "Bare or trailing '.' is not allowed in process name: '{raw}'"
    ));
  }
  if trimmed.contains('/') || trimmed.contains('\\') {
    return Err(format!(
      "Path separators are not allowed in process name: '{raw}'"
    ));
  }
  let pol = policy().map_err(str::to_string)?;
  for meta in &pol.processes.banned_regex_metachars {
    if trimmed.contains(meta.as_str()) {
      return Err(format!(
        "Regex metacharacter '{meta}' is not allowed in process name: '{raw}'"
      ));
    }
  }
  if !trimmed
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
  {
    return Err(format!("Invalid characters in process name: '{raw}'"));
  }
  Ok(trimmed.to_string())
}

/// Returns `true` if `name` matches a critical OS/security process (ignoring trailing `.exe`).
pub fn is_critical_process(name: &str) -> bool {
  let Ok(pol) = policy() else {
    return true;
  };
  let lower = name.trim().to_ascii_lowercase();
  let norm = lower.strip_suffix(".exe").unwrap_or(&lower);
  pol.processes.critical_processes.iter().any(|p| p == norm)
}

/// Validate strict Unix octal permission mode (`0000..=0777`, rejecting setuid/setgid/sticky).
pub fn validate_unix_octal_mode(raw: &str) -> Result<u32, String> {
  let trimmed = raw.trim();
  if trimmed.len() < 3 || trimmed.len() > 4 || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
  {
    return Err(format!(
      "Invalid Unix octal permission mode (expected 3-4 octal digits 0000..=0777): '{raw}'"
    ));
  }
  let mode = u32::from_str_radix(trimmed, 8)
    .map_err(|_| format!("Invalid Unix octal permission mode: '{raw}'"))?;
  if mode > 0o0777 {
    return Err(format!(
      "Refusing special permission bits (setuid/setgid/sticky) in mode: '{raw}'"
    ));
  }
  Ok(mode)
}

fn canonicalize_hive(raw_hive: &str) -> Option<&'static str> {
  match raw_hive.to_ascii_uppercase().as_str() {
    "HKLM" | "HKEY_LOCAL_MACHINE" => Some("HKLM"),
    "HKCU" | "HKEY_CURRENT_USER" => Some("HKCU"),
    "HKCR" | "HKEY_CLASSES_ROOT" => Some("HKCR"),
    "HKU" | "HKEY_USERS" => Some("HKU"),
    "HKCC" | "HKEY_CURRENT_CONFIG" => Some("HKCC"),
    _ => None,
  }
}

fn normalize_control_set_segment(seg_upper: &str) -> String {
  let b = seg_upper.as_bytes();
  if b.len() == 13 && seg_upper.starts_with("CONTROLSET") && b[10..].iter().all(u8::is_ascii_digit)
  {
    "CURRENTCONTROLSET".to_string()
  } else {
    seg_upper.to_string()
  }
}

/// Parse and normalize a Windows registry path (`ControlSet001..999` -> `CURRENTCONTROLSET`),
/// returning `(canonical_uppercase_full_path, uppercase_segments)`.
pub fn normalize_registry_path(raw: &str) -> Result<(String, Vec<String>), String> {
  let max_len = policy().map_or(4096, |p| p.max_path_length);
  if raw.len() > max_len {
    return Err(format!("Registry path exceeds maximum length ({max_len})"));
  }
  if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err("Registry path contains control characters".to_string());
  }
  if !raw.is_ascii() {
    return Err("Registry path contains non-ASCII characters".to_string());
  }
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("Registry path cannot be empty".to_string());
  }
  if trimmed.contains('/') {
    return Err(format!(
      "Invalid Windows registry path separator '/': '{raw}'"
    ));
  }
  if trimmed.contains("..") {
    return Err(format!(
      "Parent traversal '..' is not allowed in registry path: '{raw}'"
    ));
  }

  let parts: Vec<&str> = trimmed.split('\\').collect();
  if parts.len() < 2 || (parts.len() == 2 && parts[1].trim().is_empty()) {
    return Err(format!(
      "Windows registry path must include hive and non-empty subkey: '{raw}'"
    ));
  }
  if parts.iter().any(|seg| seg.trim().is_empty()) {
    return Err(format!(
      "Empty or whitespace Windows registry path segment rejected: '{raw}'"
    ));
  }
  let hive = canonicalize_hive(parts[0].trim()).ok_or_else(|| {
    format!("Invalid Windows registry hive in '{raw}' (expected HKLM/HKCU/HKCR/HKU/HKCC)")
  })?;

  let mut norm_segs = Vec::with_capacity(parts.len());
  norm_segs.push(hive.to_string());
  for seg in &parts[1..] {
    norm_segs.push(normalize_control_set_segment(
      &seg.trim().to_ascii_uppercase(),
    ));
  }
  let full = norm_segs.join("\\");
  Ok((full, norm_segs))
}

fn reg_prefix_matches(full_upper: &str, prefix_upper: &str) -> bool {
  full_upper == prefix_upper
    || full_upper
      .strip_prefix(prefix_upper)
      .is_some_and(|rest| rest.starts_with('\\'))
}

fn contains_registry_segment_pattern(haystack_upper: &str, pattern_upper: &str) -> bool {
  let bytes = haystack_upper.as_bytes();
  let mut search_start = 0usize;
  while let Some(rel_idx) = haystack_upper[search_start..].find(pattern_upper) {
    let idx = search_start + rel_idx;
    let end = idx + pattern_upper.len();
    let left_ok = pattern_upper.starts_with('\\') || idx == 0 || bytes[idx - 1] == b'\\';
    let right_ok = end == bytes.len() || bytes[end] == b'\\';
    if left_ok && right_ok {
      return true;
    }
    search_start = idx + 1;
  }
  false
}

/// Returns `true` if `raw_path` touches a sensitive registry hive or subtree.
///
/// Covers `SAM`, `SECURITY`, `Control\LSA`, `Services\NTDS`,
/// `*Protected Storage System Provider*`, `*\Credentials`, and `*\Vault`.
/// Applies to ALL registry operations including `READ_REGISTRY` and `CHECK_REGISTRY`.
pub fn is_sensitive_registry_path(raw_path: &str) -> bool {
  let Ok((full_upper, segs)) = normalize_registry_path(raw_path) else {
    return true;
  };
  let Ok(pol) = policy() else {
    return true;
  };
  if pol
    .registry
    .sensitive_read_full_paths
    .iter()
    .any(|p| reg_prefix_matches(&full_upper, p))
  {
    return true;
  }
  if pol
    .registry
    .sensitive_read_subtree_contains
    .iter()
    .any(|sub| full_upper.contains(sub.as_str()))
  {
    return true;
  }
  if segs.iter().skip(1).any(|seg| {
    pol
      .registry
      .sensitive_read_segment_names
      .iter()
      .any(|s| s == seg)
  }) {
    return true;
  }
  false
}

fn is_reg_type_keyword(token: &str) -> bool {
  matches!(
    token.trim().to_ascii_uppercase().as_str(),
    "REG_SZ" | "REG_EXPAND_SZ" | "REG_DWORD" | "REG_QWORD" | "REG_MULTI_SZ" | "REG_BINARY"
  )
}

fn is_zero_dword_value(val: &str) -> bool {
  let t = val.trim().to_ascii_lowercase();
  t == "0"
    || t
      .strip_prefix("0x")
      .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b == b'0'))
}

fn is_ancestor_of_protected_subtree(full_upper: &str, pol: &SecurityPolicyV1) -> bool {
  let check_list = pol
    .registry
    .sensitive_read_full_paths
    .iter()
    .chain(pol.registry.mutating_denied_hive_prefixes.iter());
  for prot in check_list {
    if let Some(rest) = prot.strip_prefix(full_upper) {
      if rest.starts_with('\\') {
        return true;
      }
    }
  }
  false
}

/// Validate a Windows registry target for `SET_REGISTRY` or `DELETE_REGISTRY`.
pub fn validate_mutating_registry_target(
  raw_path: &str,
  value_name: Option<&str>,
  write_value: Option<&str>,
  is_delete: bool,
) -> Result<(String, Vec<String>), String> {
  let (full_upper, segs) = normalize_registry_path(raw_path)?;
  if is_sensitive_registry_path(raw_path) {
    return Err(format!(
      "Denied sensitive Windows registry hive or credential subtree: '{raw_path}'"
    ));
  }
  let Ok(pol) = policy() else {
    return Err("Security policy unavailable".to_string());
  };

  let mut combined_upper = full_upper.clone();
  let mut effective_val_lower: Option<String> = None;
  if let Some(val) = value_name {
    let val_trim = val.trim();
    if !val_trim.is_empty() && !is_reg_type_keyword(val_trim) {
      let val_upper = val_trim.to_ascii_uppercase();
      combined_upper = format!("{full_upper}\\{val_upper}");
      effective_val_lower = Some(val_trim.to_ascii_lowercase());
    }
  }
  if effective_val_lower.is_none() {
    if let Some(last) = segs.last() {
      effective_val_lower = Some(last.to_ascii_lowercase());
    }
  }

  // Allowlist explicit benign System/Session Manager tunables and Defender re-enablement (= 0).
  let is_allowed_exact = pol
    .registry
    .mutating_allowed_exact_targets
    .iter()
    .any(|allowed| allowed == &combined_upper);

  let is_defender_policy_reenable = !is_delete
    && (full_upper == "HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER"
      || full_upper
        == "HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER\\REAL-TIME PROTECTION")
    && effective_val_lower.as_deref().is_some_and(|v| {
      pol
        .registry
        .av_disable_values_allow_zero
        .iter()
        .any(|a| a == v)
    })
    && write_value.is_some_and(is_zero_dword_value);

  if !is_allowed_exact && !is_defender_policy_reenable {
    if pol
      .registry
      .mutating_denied_hive_prefixes
      .iter()
      .any(|pref| {
        reg_prefix_matches(&combined_upper, pref) || reg_prefix_matches(&full_upper, pref)
      })
    {
      return Err(format!(
        "Protected Windows registry prefix cannot be mutated: '{raw_path}'"
      ));
    }
    if pol.registry.mutating_denied_patterns.iter().any(|pat| {
      let pat_upper = pat.to_ascii_uppercase();
      contains_registry_segment_pattern(&combined_upper, &pat_upper)
    }) {
      return Err(format!(
        "Protected persistence or security Windows registry target cannot be mutated: '{raw_path}'"
      ));
    }
  }

  if is_delete {
    let min_segs = if (segs[0] == "HKLM")
      && matches!(segs.get(1).map(String::as_str), Some("SOFTWARE" | "SYSTEM"))
    {
      pol.registry.min_delete_segments_hklm_software_system
    } else {
      pol.registry.min_delete_segments_default
    };
    if segs.len() < min_segs {
      return Err(format!(
        "DELETE_REGISTRY path '{raw_path}' must have at least {min_segs} segments"
      ));
    }
    if is_ancestor_of_protected_subtree(&full_upper, pol) {
      return Err(format!(
        "DELETE_REGISTRY cannot delete ancestor of protected registry subtree: '{raw_path}'"
      ));
    }
  }

  Ok((full_upper, segs))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn embedded_policy_loads_successfully() {
    let pol = policy().expect("embedded policy must parse");
    assert_eq!(pol.schema_version, 1);
    assert_eq!(pol.max_path_length, 4096);
  }
}
