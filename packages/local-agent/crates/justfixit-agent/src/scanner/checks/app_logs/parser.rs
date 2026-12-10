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

/// Error/failure markers required alongside `NvAPI_` so benign informational
/// lines such as `[INFO] NvAPI_Initialize succeeded` never false-positive.
const NVAPI_ERROR_MARKERS: &[&str] = &[
  "error",
  "fail",
  "critical",
  "returned -",
  "status -",
  "exception",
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

fn has_nvapi_error_marker(line: &str) -> bool {
  let lower = line.to_ascii_lowercase();
  if NVAPI_ERROR_MARKERS.iter().any(|m| lower.contains(m)) {
    return true;
  }
  // Match 8-digit Windows HRESULT / NTSTATUS failure codes (high bit set: 0x8.. / 0xC.. / 0xE..).
  let bytes = lower.as_bytes();
  if bytes.len() >= 10 {
    for i in 0..=bytes.len() - 10 {
      if bytes[i] == b'0'
        && bytes[i + 1] == b'x'
        && matches!(bytes[i + 2], b'8' | b'9' | b'a'..=b'f')
        && bytes[i + 2..i + 10].iter().all(u8::is_ascii_hexdigit)
      {
        return true;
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
    if is_benign_app_log_line(line) {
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
}
