//! Pure log-content analysis — no filesystem access. Fixture-tested on all OSes.
//!
//! Classifies fatal application crashes, NVIDIA driver / NVAPI errors
//! (`CRITICAL!`, `NvAPI_`, `Failed to enumerate GPUs`), and high-volume error
//! logs while filtering known benign MSI internal table-lookup lines.

use crate::scanner::Issue;

/// Maximum evidence lines attached to a single app-log issue.
pub const MAX_EVIDENCE_LINES: usize = 5;

/// Maximum characters preserved per evidence line.
pub const MAX_EVIDENCE_CHARS: usize = 200;

/// Minimum error-marker line count before raising a generic high-volume issue.
pub const ERROR_VOLUME_THRESHOLD: usize = 25;

const FATAL_PATTERNS: &[&str] = &[
  "OutOfMemoryError",
  "EXCEPTION_ACCESS_VIOLATION",
  "StackOverflowError",
  "FATAL",
  "MixinApplyError",
  "UnsupportedClassVersionError",
];

const ERROR_MARKERS: &[&str] = &["ERROR", "SEVERE", "Exception", "Traceback"];

/// Unconditional NVIDIA GPU error signature mapped to
/// `com.nvidia.driver.container-and-nvapi-repair`.
const NVIDIA_UNCONDITIONAL_PATTERNS: &[&str] = &["Failed to enumerate GPUs"];

/// Error/failure markers required alongside `NvAPI_` (after stripping `NvAPI_<Fn>`
/// symbol names) so benign informational or lookup symbol names never false-positive.
const NVAPI_ERROR_MARKERS: &[&str] = &[
  "error",
  "fail",
  "critical",
  "returned -",
  "status -",
  "exception",
];

/// Preceding context keywords required before an 8-digit `0x8...`–`0xf...`
/// hex code so memory addresses or capability masks do not trigger GPU error FPs.
const NVAPI_HEX_ERROR_CONTEXT: &[&str] = &[
  "status",
  "hr",
  "hresult",
  "ntstatus",
  "err",
  "error",
  "fail",
  "failed",
  "failure",
  "code",
  "rc",
  "ret",
  "returned",
  "result",
  "resultcode",
  "exception",
  "critical",
];

fn truncate(line: &str) -> String {
  let t = line.trim();
  if t.len() <= MAX_EVIDENCE_CHARS {
    t.to_string()
  } else {
    let mut end = MAX_EVIDENCE_CHARS;
    while !t.is_char_boundary(end) {
      end -= 1;
    }
    t[..end].to_string()
  }
}

fn slug(s: &str) -> String {
  s.to_ascii_lowercase()
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect()
}

/// Returns `true` when `line` is a documented benign log entry that must be
/// ignored before error counting (for example, Windows Installer MSI internal
/// `SELECT \`Message\` FROM \`Error\`` lookup queries).
pub fn is_benign_app_log_line(line: &str) -> bool {
  line
    .to_ascii_lowercase()
    .contains("select `message` from `error`")
}

fn is_nvidia_context(app: &str, path: &str) -> bool {
  let a = app.to_ascii_lowercase();
  let p = path.to_ascii_lowercase();
  a.contains("nvidia")
    || a.contains("nvtopps")
    || a.contains("nvcontainer")
    || p.contains("nvidia")
    || p.contains("nvtopps")
}

/// Returns `true` when `line` is an informational/diagnostic-level log line
/// (`[INFO]`, `[DEBUG]`, `[TRACE]`, `INFO:`, etc.) that must be excluded before
/// error scanning.
pub fn is_informational_log_line(line: &str) -> bool {
  let lower = line.to_ascii_lowercase();
  if lower.contains("[info]")
    || lower.contains("[debug]")
    || lower.contains("[trace]")
    || lower.contains("/info]")
    || lower.contains("/debug]")
    || lower.contains("/trace]")
  {
    return true;
  }

  let bytes = lower.as_bytes();
  for prefix in ["info:", "debug:", "trace:"] {
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(prefix) {
      let start = search_from + rel;
      let left_ok = start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b']' | b')');
      if left_ok {
        let before = &lower[..start];
        if !before.contains("error") && !before.contains("fatal") && !before.contains("critical") {
          return true;
        }
      }
      search_from = start + prefix.len();
    }
  }
  false
}

fn contains_ascii_word(haystack_lower: &str, word_lower: &str) -> bool {
  if word_lower.is_empty() || word_lower.len() > haystack_lower.len() {
    return false;
  }
  let bytes = haystack_lower.as_bytes();
  let mut search_from = 0usize;
  while let Some(rel) = haystack_lower[search_from..].find(word_lower) {
    let start = search_from + rel;
    let end = start + word_lower.len();
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if left_ok && right_ok {
      return true;
    }
    search_from = start + 1;
    while search_from < haystack_lower.len() && !haystack_lower.is_char_boundary(search_from) {
      search_from += 1;
    }
  }
  false
}

/// Strip `NvAPI_<Fn>` symbol names so function identifiers such as
/// `NvAPI_GetErrorMessage` or `NvAPI_Failover` do not match `NVAPI_ERROR_MARKERS`.
fn strip_nvapi_symbols(line: &str) -> String {
  let mut out = String::with_capacity(line.len());
  let mut rest = line;
  while let Some(idx) = rest.find("NvAPI_") {
    out.push_str(&rest[..idx]);
    out.push(' ');
    let after = &rest[idx + "NvAPI_".len()..];
    let sym_len = after
      .bytes()
      .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
      .count();
    rest = &after[sym_len..];
  }
  out.push_str(rest);
  out
}

fn has_benign_nvapi_success(stripped_lower: &str) -> bool {
  if contains_ascii_word(stripped_lower, "succeeded") || contains_ascii_word(stripped_lower, "ok") {
    return true;
  }
  let bytes = stripped_lower.as_bytes();
  let mut search_from = 0usize;
  while let Some(rel) = stripped_lower[search_from..].find("returned 0") {
    let start = search_from + rel;
    let end = start + "returned 0".len();
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if left_ok && right_ok {
      return true;
    }
    search_from = start + 1;
  }
  false
}

fn has_nvapi_error_marker(line: &str) -> bool {
  let stripped = strip_nvapi_symbols(line);
  let lower = stripped.to_ascii_lowercase();
  if has_benign_nvapi_success(&lower) {
    return false;
  }
  if NVAPI_ERROR_MARKERS.iter().any(|m| lower.contains(m)) {
    return true;
  }
  // Match 8-digit Windows HRESULT / NTSTATUS failure codes (0x8.. - 0xf..) ONLY
  // when preceded by an explicit error/status keyword so memory pointers and
  // capability masks never false-positive.
  let bytes = lower.as_bytes();
  if bytes.len() >= 10 {
    for i in 0..=bytes.len() - 10 {
      let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
      let right_ok = i + 10 == bytes.len() || !bytes[i + 10].is_ascii_alphanumeric();
      if left_ok
        && right_ok
        && bytes[i] == b'0'
        && bytes[i + 1] == b'x'
        && matches!(bytes[i + 2], b'8' | b'9' | b'a'..=b'f')
        && bytes[i + 2..i + 10].iter().all(u8::is_ascii_hexdigit)
      {
        let mut ctx_start = i.saturating_sub(32);
        while ctx_start < i && !lower.is_char_boundary(ctx_start) {
          ctx_start += 1;
        }
        let ctx = &lower[ctx_start..i];
        if NVAPI_HEX_ERROR_CONTEXT
          .iter()
          .any(|kw| contains_ascii_word(ctx, kw))
        {
          return true;
        }
      }
    }
  }
  false
}

fn is_nvidia_error_line(line: &str, nvidia_ctx: bool) -> bool {
  if NVIDIA_UNCONDITIONAL_PATTERNS
    .iter()
    .any(|p| line.contains(p))
  {
    return true;
  }
  if line.contains("NvAPI_") && has_nvapi_error_marker(line) {
    return true;
  }
  nvidia_ctx && line.contains("CRITICAL!")
}

/// Analyze the tail content of an application log file and return an [`Issue`]
/// if NVIDIA driver/NVAPI errors, fatal crash markers, or high-volume errors
/// are detected.
pub fn analyze_log(app: &str, path: &str, content: &str) -> Option<Issue> {
  let nvidia_ctx = is_nvidia_context(app, path);
  let mut nvidia_lines: Vec<String> = Vec::new();
  let mut fatal_lines: Vec<String> = Vec::new();
  let mut error_count = 0usize;

  for line in content.lines() {
    if is_benign_app_log_line(line) || is_informational_log_line(line) {
      continue;
    }
    if is_nvidia_error_line(line, nvidia_ctx) {
      if nvidia_lines.len() < MAX_EVIDENCE_LINES {
        nvidia_lines.push(truncate(line));
      }
      error_count += 1;
    } else if FATAL_PATTERNS.iter().any(|p| line.contains(p)) {
      if fatal_lines.len() < MAX_EVIDENCE_LINES {
        fatal_lines.push(truncate(line));
      }
      error_count += 1;
    } else if ERROR_MARKERS.iter().any(|p| line.contains(p)) {
      error_count += 1;
    }
  }

  if !nvidia_lines.is_empty() {
    return Some(Issue {
      id: "applog-nvidia-gpu".into(),
      title: "NVIDIA driver or NVAPI errors detected".into(),
      description: format!(
        "NVIDIA logs for \"{app}\" contain GPU/NVAPI failure markers. Repairing the NVIDIA driver container and NVAPI stack can restore GPU health."
      ),
      severity: 1,
      category: "app_logs".into(),
      fix_package_id: Some("com.nvidia.driver.container-and-nvapi-repair".into()),
      evidence: {
        let mut ev = vec![truncate(path)];
        ev.extend(nvidia_lines);
        ev.truncate(MAX_EVIDENCE_LINES);
        ev
      },
      local_details: Vec::new(),
    });
  }

  if !fatal_lines.is_empty() {
    return Some(Issue {
      id: format!("applog-{}-fatal", slug(app)),
      title: format!("\"{app}\" hit a fatal error"),
      description: format!(
        "The log for \"{app}\" contains a crash-level error (out of memory, access violation, or similar). The application is likely crashing or failing to start."
      ),
      severity: 1,
      category: "app_logs".into(),
      fix_package_id: None,
      evidence: {
        let mut ev = vec![truncate(path)];
        ev.extend(fatal_lines);
        ev.truncate(MAX_EVIDENCE_LINES);
        ev
      },
      local_details: Vec::new(),
    });
  }

  if error_count >= ERROR_VOLUME_THRESHOLD {
    return Some(Issue {
      id: format!("applog-{}-errors", slug(app)),
      title: format!("\"{app}\" is logging many errors"),
      description: format!(
        "The log for \"{app}\" contains {error_count} error lines. Something is repeatedly failing."
      ),
      severity: 2,
      category: "app_logs".into(),
      fix_package_id: None,
      evidence: vec![truncate(path)],
      local_details: Vec::new(),
    });
  }

  None
}

#[cfg(test)]
mod tests {
  use super::*;

  fn mc_fatal_log() -> String {
    let mut s = String::from("[12:00:00] [main/INFO]: Loading Minecraft 1.21.4\n");
    s.push_str("[12:00:05] [main/ERROR]: java.lang.OutOfMemoryError: Java heap space\n");
    s
  }

  #[test]
  fn fatal_pattern_yields_warning_issue() {
    let issue = analyze_log("minecraft", "C:\\x\\latest.log", &mc_fatal_log()).expect("issue");
    assert_eq!(issue.severity, 1);
    assert_eq!(issue.category, "app_logs");
    assert!(issue.id.starts_with("applog-minecraft-"));
    assert!(
      issue
        .evidence
        .iter()
        .any(|e| e.contains("OutOfMemoryError"))
    );
  }

  #[test]
  fn error_volume_yields_info_issue() {
    let mut s = String::new();
    for i in 0..30 {
      s.push_str(&format!("[12:00:{i:02}] [main/ERROR]: request failed\n"));
    }
    let issue = analyze_log("discord", "/x/app.log", &s).expect("issue");
    assert_eq!(issue.severity, 2);
    assert!(issue.description.contains("30"));
  }

  #[test]
  fn quiet_log_yields_nothing() {
    assert!(analyze_log("steam", "/x/ok.log", "[INFO] all good\n[WARN] meh\n").is_none());
  }

  #[test]
  fn evidence_is_bounded() {
    // FATAL lines land in evidence — verify truncation and line cap.
    let long_line = format!("FATAL: {}\n", "x".repeat(1000));
    let content = long_line.repeat(40);
    let issue = analyze_log("app", "/x/a.log", &content).expect("issue");
    assert!(issue.evidence.len() <= MAX_EVIDENCE_LINES);
    assert!(issue.evidence.iter().all(|e| e.len() <= MAX_EVIDENCE_CHARS));
  }

  #[test]
  fn nvidia_critical_nvapi_and_enumerate_gpus_map_to_nvidia_repair() {
    let nvtopps_path = r"C:\ProgramData\NVIDIA Corporation\nvtopps\nvtopps.log";

    let crit = analyze_log(
      "nvidia",
      nvtopps_path,
      "[2026-12-09] CRITICAL! Container telemetry loop crashed\n",
    )
    .expect("CRITICAL! in NVIDIA log should trigger issue");
    assert_eq!(crit.id, "applog-nvidia-gpu");
    assert_eq!(
      crit.fix_package_id.as_deref(),
      Some("com.nvidia.driver.container-and-nvapi-repair")
    );

    let nvapi = analyze_log(
      "nvidia",
      r"C:\ProgramData\NVIDIA\nvcontainer.log",
      "ERROR: NvAPI_EnumPhysicalGPUs returned -6\n",
    )
    .expect("NvAPI_ error should trigger issue");
    assert_eq!(
      nvapi.fix_package_id.as_deref(),
      Some("com.nvidia.driver.container-and-nvapi-repair")
    );

    let enum_fail = analyze_log(
      "nvtopps",
      nvtopps_path,
      "2026-12-09 Failed to enumerate GPUs on adapter 0\n",
    )
    .expect("Failed to enumerate GPUs should trigger issue");
    assert_eq!(
      enum_fail.fix_package_id.as_deref(),
      Some("com.nvidia.driver.container-and-nvapi-repair")
    );

    let nvapi_hresult = analyze_log(
      "nvidia",
      nvtopps_path,
      "NvAPI_Initialize status 0x80070005\n",
    )
    .expect("NvAPI_ with non-zero HRESULT failure code should trigger issue");
    assert_eq!(
      nvapi_hresult.fix_package_id.as_deref(),
      Some("com.nvidia.driver.container-and-nvapi-repair")
    );
  }

  #[test]
  fn benign_nvapi_info_lines_never_false_positive() {
    let healthy_log = "\
[INFO] NvAPI_Initialize succeeded
[INFO] NvAPI_DRS_LoadSettings returned 0 (OK)
[INFO] NvAPI_GPU_GetFullName handle=0x00001234 completed
";
    assert!(
      analyze_log(
        "nvidia",
        r"C:\ProgramData\NVIDIA Corporation\nvtopps\nvtopps.log",
        healthy_log
      )
      .is_none(),
      "healthy informational NvAPI_ lines must not trigger an issue"
    );
  }

  #[test]
  fn benign_msi_error_table_lookup_lines_are_filtered() {
    let mut msi = String::new();
    for i in 0..40 {
      msi.push_str(&format!(
        "MSI (s) (1A:2B) [12:00:{i:02}]: Note: 1: 2205 2:  3: Error SELECT `Message` FROM `Error` WHERE `Error` = 1707\n"
      ));
    }
    assert!(
      analyze_log("msiexec", r"C:\Windows\Temp\MSI1234.log", &msi).is_none(),
      "benign MSI SELECT `Message` FROM `Error` lookup lines must not trigger false positives"
    );
  }

  #[test]
  fn info_debug_trace_nvapi_symbols_success_strings_and_bare_hex_do_not_false_positive() {
    let nvtopps_path = r"C:\ProgramData\NVIDIA Corporation\nvtopps\nvtopps.log";
    let benign_lines = "\
[INFO] NvAPI_GetErrorMessage status 0x80070005
[DEBUG] NvAPI_Initialize failed check skipped in debug probe
[TRACE] Failed to enumerate GPUs during mock unit trace
2026-12-09T12:00:00Z INFO: NvAPI_EnumPhysicalGPUs returned -6 (dry probe)
NvAPI_GetErrorMessage called
NvAPI_FailoverCheck completed
NvAPI_GetErrorInfo completed OK, mask=0x80000001
NvAPI_DRS_LoadSettings returned 0 ptr=0x8a4f0010
NvAPI_Initialize succeeded with handle=0xf0001234
NvAPI_GPU_GetDisplayIds ptr=0x8a4f0010 mask=0xffffffff
NvAPI_GetSupportedViews caps=0x80000001
NvAPI_Alloc addr=0x8000000012345678
";
    assert!(
      analyze_log("nvidia", nvtopps_path, benign_lines).is_none(),
      "informational lines, NvAPI_<Fn> names, benign success strings, and bare hex addresses/masks must not trigger GPU errors"
    );

    // 30 [INFO]/[DEBUG]/[TRACE]/INFO: lines containing ERROR must also be excluded from error volume.
    let mut info_errors = String::new();
    for i in 0..30 {
      info_errors.push_str(&format!(
        "[INFO] checking ERROR handler #{i}\n[DEBUG] Traceback sample #{i}\n2026-12-09 INFO: ERROR count=0\n"
      ));
    }
    assert!(analyze_log("someapp", "/x/app.log", &info_errors).is_none());

    // Real non-info NvAPI failure with error-context hex code still triggers.
    let real_err = analyze_log(
      "nvidia",
      nvtopps_path,
      "WARN: NvAPI_GetErrorMessage hr=0x80070005\n",
    )
    .expect("NvAPI error-context HRESULT must still trigger");
    assert_eq!(real_err.id, "applog-nvidia-gpu");
  }
}
