//! Running-application awareness for safe fix execution.
//!
//! Before executing a fix, the agent checks what applications are running
//! to avoid disrupting the user. Key scenarios:
//!   - User is on a video call (Zoom, Teams, FaceTime) and fix affects network
//!   - User has unsaved work in a document editor and fix requires restart
//!   - User is in a presentation and fix would trigger a reboot

#[cfg(target_os = "macos")]
use tracing::debug;

#[cfg(any(target_os = "windows", target_os = "linux"))]
use tracing::info;

#[derive(Debug, Clone)]
pub struct RunningApp {
  pub name: String,
  pub pid: u32,
  pub has_unsaved_work: bool,
  pub category: AppCategory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppCategory {
  Communication,
  Document,
  Media,
  Development,
  Browser,
  System,
  Other,
}

impl std::fmt::Display for AppCategory {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      AppCategory::Communication => write!(f, "Communication"),
      AppCategory::Document => write!(f, "Document"),
      AppCategory::Media => write!(f, "Media"),
      AppCategory::Development => write!(f, "Development"),
      AppCategory::Browser => write!(f, "Browser"),
      AppCategory::System => write!(f, "System"),
      AppCategory::Other => write!(f, "Other"),
    }
  }
}

#[derive(Debug, thiserror::Error)]
pub enum RunningAppsError {
  #[error("command execution failed: {0}")]
  CommandFailed(String),

  #[error("unsupported platform")]
  UnsupportedPlatform,
}

/// Detect running applications on the current platform.
pub fn detect_running_apps() -> Result<Vec<RunningApp>, RunningAppsError> {
  #[cfg(target_os = "macos")]
  {
    detect_apps_macos()
  }
  #[cfg(target_os = "windows")]
  {
    detect_apps_windows()
  }
  #[cfg(target_os = "linux")]
  {
    detect_apps_linux()
  }
  #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
  {
    Err(RunningAppsError::UnsupportedPlatform)
  }
}

/// Detect running applications on macOS using `ps`.
#[cfg(target_os = "macos")]
pub fn detect_apps_macos() -> Result<Vec<RunningApp>, RunningAppsError> {
  let output = std::process::Command::new("ps")
    .args(["-eo", "pid,comm"])
    .output()
    .map_err(|e| RunningAppsError::CommandFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(RunningAppsError::CommandFailed(format!(
      "ps command failed: {}",
      stderr
    )));
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  Ok(parse_ps_output(&stdout))
}

/// Detect running applications on Windows via `tasklist /FO CSV`.
///
/// Runs `tasklist /FO CSV /NH` to get a machine-parseable list of all running
/// processes, then categorizes each by name using the shared `categorize_app` function.
#[cfg(target_os = "windows")]
pub fn detect_apps_windows() -> Result<Vec<RunningApp>, RunningAppsError> {
  info!("Windows app detection: querying tasklist");

  let output = std::process::Command::new("tasklist")
    .args(["/FO", "CSV", "/NH"])
    .output()
    .map_err(|e| RunningAppsError::CommandFailed(format!("tasklist failed: {e}")))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(RunningAppsError::CommandFailed(format!(
      "tasklist command failed: {stderr}"
    )));
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  Ok(parse_tasklist_csv_output(&stdout))
}

/// Detect running applications on Linux by scanning `/proc/<pid>/comm`
/// (with `ps -eo pid,comm` fallback if `/proc` is unavailable).
#[cfg(target_os = "linux")]
pub fn detect_apps_linux() -> Result<Vec<RunningApp>, RunningAppsError> {
  info!("Linux app detection: scanning /proc");
  let proc_path = std::path::Path::new("/proc");
  if proc_path.is_dir() {
    let from_proc = detect_apps_from_proc_dir(proc_path);
    if !from_proc.is_empty() {
      return Ok(from_proc);
    }
  }

  let output = std::process::Command::new("ps")
    .args(["-eo", "pid,comm"])
    .output()
    .map_err(|e| RunningAppsError::CommandFailed(format!("ps failed: {e}")))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(RunningAppsError::CommandFailed(format!(
      "ps command failed: {stderr}"
    )));
  }

  Ok(parse_ps_output(&String::from_utf8_lossy(&output.stdout)))
}

/// Platform-neutral `/proc` process scanner (unit-testable on all OSes).
///
/// Walks numeric `<pid>` subdirectories under `proc_root`, reads `<pid>/comm`,
/// deduplicates by process name, and classifies each entry via `categorize_app`.
pub fn detect_apps_from_proc_dir(proc_root: &std::path::Path) -> Vec<RunningApp> {
  let Ok(entries) = std::fs::read_dir(proc_root) else {
    return Vec::new();
  };

  let mut seen = std::collections::HashSet::new();
  let mut apps = Vec::new();

  for entry in entries.flatten() {
    let file_name = entry.file_name();
    let Some(pid_str) = file_name.to_str() else {
      continue;
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
      continue;
    };

    let comm_path = entry.path().join("comm");
    let Ok(raw_comm) = std::fs::read_to_string(&comm_path) else {
      continue;
    };
    let name = raw_comm.trim().to_string();
    if name.is_empty() || !seen.insert(name.clone()) {
      continue;
    }

    let category = categorize_app(&name);
    let has_unsaved_work =
      category == AppCategory::Document || category == AppCategory::Development;

    apps.push(RunningApp {
      name,
      pid,
      has_unsaved_work,
      category,
    });
  }

  apps
}

/// Parse `tasklist /FO CSV /NH` output into `RunningApp` entries.
///
/// Each line of tasklist CSV output looks like:
/// ```text
/// "Image Name","PID","Session Name","Session#","Mem Usage"
/// "System Idle Process","0","Services","0","8 K"
/// "chrome.exe","1234","Console","1","120,000 K"
/// ```
///
/// With `/NH` flag, the header row is suppressed. We parse each CSV line
/// to extract the process name and PID, then categorize the app.
pub fn parse_tasklist_csv_output(output: &str) -> Vec<RunningApp> {
  let mut seen = std::collections::HashSet::new();
  let mut apps = Vec::new();

  for line in output.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty() {
      continue;
    }

    let fields = parse_csv_line(trimmed);
    if fields.len() < 2 {
      continue;
    }

    let image_name = &fields[0];
    let pid_str = &fields[1];

    // Strip the .exe suffix for categorization
    let name = image_name
      .strip_suffix(".exe")
      .or_else(|| image_name.strip_suffix(".EXE"))
      .unwrap_or(image_name)
      .to_string();

    if name.is_empty() {
      continue;
    }

    let pid: u32 = pid_str.parse().unwrap_or(0);

    // Deduplicate by name (many processes have multiple PIDs)
    if !seen.insert(name.clone()) {
      continue;
    }

    let category = categorize_app(&name);
    let has_unsaved_work =
      category == AppCategory::Document || category == AppCategory::Development;

    apps.push(RunningApp {
      name,
      pid,
      has_unsaved_work,
      category,
    });
  }

  apps
}

/// Parse a single CSV line, handling quoted fields.
///
/// Handles fields like `"chrome.exe"` and `"120,000 K"` where commas
/// appear inside quoted strings.
fn parse_csv_line(line: &str) -> Vec<String> {
  let mut fields = Vec::new();
  let mut current = String::new();
  let mut in_quotes = false;

  for ch in line.chars() {
    match ch {
      '"' => in_quotes = !in_quotes,
      ',' if !in_quotes => {
        fields.push(current.trim().to_string());
        current.clear();
      }
      _ => current.push(ch),
    }
  }

  if !current.is_empty() {
    fields.push(current.trim().to_string());
  }

  fields
}

/// Parse `ps -eo pid,comm` output into `RunningApp` entries.
pub fn parse_ps_output(output: &str) -> Vec<RunningApp> {
  output
        .lines()
        .skip(1) // skip header
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            let pid_str = parts.next()?.trim();
            let comm = parts.next()?.trim();

            let pid: u32 = pid_str.parse().ok()?;

            // Extract the binary name from the full path
            let name = comm
                .rsplit('/')
                .next()
                .unwrap_or(comm)
                .to_string();

            if name.is_empty() {
                return None;
            }

            let category = categorize_app(&name);
            let has_unsaved_work = category == AppCategory::Document
                || category == AppCategory::Development;

            Some(RunningApp {
                name,
                pid,
                has_unsaved_work,
                category,
            })
        })
        .collect()
}

/// Categorize an application by name.
pub fn categorize_app(name: &str) -> AppCategory {
  let lower = name.to_lowercase();

  // Communication apps (video/audio calls)
  const COMMUNICATION: &[&str] = &[
    "zoom",
    "teams",
    "facetime",
    "discord",
    "slack",
    "skype",
    "webex",
    "gotomeeting",
    "ringcentral",
    "meet",
    "microsoft teams",
    "zoom.us",
  ];

  // Document editors
  const DOCUMENT: &[&str] = &[
    "word",
    "pages",
    "libreoffice",
    "textedit",
    "notes",
    "numbers",
    "excel",
    "powerpoint",
    "keynote",
    "google docs",
    "openoffice",
    "writer",
    "calc",
    "microsoftword",
    "microsoftexcel",
  ];

  // Media production
  const MEDIA: &[&str] = &[
    "final cut",
    "premiere",
    "audacity",
    "garageband",
    "logic pro",
    "imovie",
    "davinci",
    "obs",
    "handbrake",
    "vlc",
    "photoshop",
    "gimp",
    "blender",
    "aftereffects",
    "lightroom",
    "finalcutpro",
    "adobepremiere",
  ];

  // Development tools
  const DEVELOPMENT: &[&str] = &[
    "code",
    "xcode",
    "intellij",
    "webstorm",
    "pycharm",
    "clion",
    "goland",
    "rustrover",
    "fleet",
    "sublime",
    "atom",
    "vim",
    "nvim",
    "emacs",
    "android studio",
    "visual studio",
  ];

  // Browsers
  const BROWSER: &[&str] = &[
    "chrome",
    "safari",
    "firefox",
    "edge",
    "brave",
    "arc",
    "opera",
    "vivaldi",
    "chromium",
    "tor browser",
    "google chrome",
    "microsoft edge",
  ];

  // System processes
  const SYSTEM: &[&str] = &[
    "finder",
    "explorer",
    "systemsettings",
    "system preferences",
    "systemuiserver",
    "dock",
    "windowserver",
    "loginwindow",
    "launchd",
    "kernel_task",
    "activitymonitor",
    "systemd",
    "init",
    "taskmanager",
  ];

  for &app in COMMUNICATION {
    if lower.contains(app) {
      return AppCategory::Communication;
    }
  }
  for &app in DOCUMENT {
    if lower.contains(app) {
      return AppCategory::Document;
    }
  }
  for &app in MEDIA {
    if lower.contains(app) {
      return AppCategory::Media;
    }
  }
  for &app in DEVELOPMENT {
    if lower.contains(app) {
      return AppCategory::Development;
    }
  }
  for &app in BROWSER {
    if lower.contains(app) {
      return AppCategory::Browser;
    }
  }
  for &app in SYSTEM {
    if lower.contains(app) {
      return AppCategory::System;
    }
  }

  AppCategory::Other
}

/// Detect if the user is currently in an active video/audio call.
///
/// On macOS, checks for camera usage via `VDCAssistant` or `AppleCamera`
/// processes, and whether known call apps are running.
pub fn has_active_call() -> Result<bool, RunningAppsError> {
  #[cfg(target_os = "macos")]
  {
    has_active_call_macos()
  }
  #[cfg(not(target_os = "macos"))]
  {
    // On other platforms, fall back to checking if call apps are running
    let apps = detect_running_apps()?;
    Ok(
      apps
        .iter()
        .any(|a| a.category == AppCategory::Communication),
    )
  }
}

/// macOS-specific active call detection.
///
/// Checks if the camera is in use (VDCAssistant or AppleCameraAssistant process),
/// which strongly indicates a video call is active.
#[cfg(target_os = "macos")]
fn has_active_call_macos() -> Result<bool, RunningAppsError> {
  // Check for camera-related processes
  let output = std::process::Command::new("ps")
    .args(["-eo", "comm"])
    .output()
    .map_err(|e| RunningAppsError::CommandFailed(e.to_string()))?;

  let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();

  let camera_active = stdout.contains("vdcassistant")
    || stdout.contains("applecameraassistant")
    || stdout.contains("applecamera");

  if camera_active {
    debug!("camera process detected — likely in a video call");
    return Ok(true);
  }

  // Fallback: check if any communication apps are running
  let apps = detect_apps_macos()?;
  let call_app_running = apps
    .iter()
    .any(|a| a.category == AppCategory::Communication);

  if call_app_running {
    debug!("communication app detected (no camera confirmation)");
  }

  Ok(call_app_running)
}

/// Filter apps that might have unsaved work the user could lose.
pub fn apps_that_might_lose_work(apps: &[RunningApp]) -> Vec<&RunningApp> {
  apps
    .iter()
    .filter(|a| {
      a.category == AppCategory::Communication
        || a.category == AppCategory::Document
        || a.category == AppCategory::Media
        || a.category == AppCategory::Development
    })
    .collect()
}

/// Determine if the user should be warned about potential conflicts between
/// running apps and the fix being applied.
///
/// `fix_affects` is a list of system areas the fix will touch, e.g.:
///   - "network" — affects network configuration
///   - "display" — affects display settings
///   - "audio" — affects audio configuration
///   - "restart" — requires system restart
///   - "disk" — affects disk configuration
pub fn should_warn_user(apps: &[RunningApp], fix_affects: &[&str]) -> Option<String> {
  if apps.is_empty() || fix_affects.is_empty() {
    return None;
  }

  let mut warnings: Vec<String> = Vec::new();

  let comm_apps: Vec<&RunningApp> = apps
    .iter()
    .filter(|a| a.category == AppCategory::Communication)
    .collect();

  let doc_apps: Vec<&RunningApp> = apps
    .iter()
    .filter(|a| a.category == AppCategory::Document || a.category == AppCategory::Development)
    .collect();

  let media_apps: Vec<&RunningApp> = apps
    .iter()
    .filter(|a| a.category == AppCategory::Media)
    .collect();

  for &affect in fix_affects {
    match affect {
      "network" if !comm_apps.is_empty() => {
        let names: Vec<&str> = comm_apps.iter().map(|a| a.name.as_str()).collect();
        warnings.push(format!(
          "This fix affects network settings. You appear to be using: {}. \
                         Your call may be interrupted.",
          names.join(", ")
        ));
      }
      "audio" if (!comm_apps.is_empty() || !media_apps.is_empty()) => {
        let all: Vec<&str> = comm_apps
          .iter()
          .chain(media_apps.iter())
          .map(|a| a.name.as_str())
          .collect();
        warnings.push(format!(
          "This fix affects audio settings. Running audio apps: {}.",
          all.join(", ")
        ));
      }
      "display" if (!comm_apps.is_empty() || !media_apps.is_empty()) => {
        warnings.push(
          "This fix affects display settings. Screen sharing or media \
                         playback may be interrupted."
            .into(),
        );
      }
      "restart" => {
        let at_risk = apps_that_might_lose_work(apps);
        if !at_risk.is_empty() {
          let names: Vec<&str> = at_risk.iter().map(|a| a.name.as_str()).collect();
          warnings.push(format!(
            "This fix requires a system restart. The following apps may have \
                         unsaved work: {}. Please save your work before continuing.",
            names.join(", ")
          ));
        }
      }
      "disk" if !doc_apps.is_empty() => {
        let names: Vec<&str> = doc_apps.iter().map(|a| a.name.as_str()).collect();
        warnings.push(format!(
          "This fix modifies disk configuration. Apps with open files: {}.",
          names.join(", ")
        ));
      }
      _ => {}
    }
  }

  if warnings.is_empty() {
    None
  } else {
    Some(warnings.join("\n"))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn make_app(name: &str, category: AppCategory) -> RunningApp {
    RunningApp {
      name: name.into(),
      pid: 1234,
      has_unsaved_work: category == AppCategory::Document || category == AppCategory::Development,
      category,
    }
  }

  #[test]
  fn categorize_known_communication_apps() {
    assert_eq!(categorize_app("zoom.us"), AppCategory::Communication);
    assert_eq!(
      categorize_app("Microsoft Teams"),
      AppCategory::Communication
    );
    assert_eq!(categorize_app("FaceTime"), AppCategory::Communication);
    assert_eq!(categorize_app("Discord"), AppCategory::Communication);
    assert_eq!(categorize_app("Slack"), AppCategory::Communication);
  }

  #[test]
  fn categorize_known_document_apps() {
    assert_eq!(categorize_app("Microsoft Word"), AppCategory::Document);
    assert_eq!(categorize_app("Pages"), AppCategory::Document);
    assert_eq!(categorize_app("TextEdit"), AppCategory::Document);
    assert_eq!(categorize_app("LibreOffice Writer"), AppCategory::Document);
  }

  #[test]
  fn categorize_known_development_apps() {
    assert_eq!(categorize_app("Code"), AppCategory::Development);
    assert_eq!(categorize_app("Xcode"), AppCategory::Development);
    assert_eq!(categorize_app("IntelliJ IDEA"), AppCategory::Development);
  }

  #[test]
  fn categorize_known_browser_apps() {
    assert_eq!(categorize_app("Google Chrome"), AppCategory::Browser);
    assert_eq!(categorize_app("Safari"), AppCategory::Browser);
    assert_eq!(categorize_app("Firefox"), AppCategory::Browser);
  }

  #[test]
  fn categorize_known_system_apps() {
    assert_eq!(categorize_app("Finder"), AppCategory::System);
    assert_eq!(categorize_app("Dock"), AppCategory::System);
    assert_eq!(categorize_app("WindowServer"), AppCategory::System);
  }

  #[test]
  fn categorize_unknown_app() {
    assert_eq!(categorize_app("MyCustomApp"), AppCategory::Other);
    assert_eq!(categorize_app("randomprocess"), AppCategory::Other);
  }

  #[test]
  fn should_warn_network_during_call() {
    let apps = vec![make_app("Zoom", AppCategory::Communication)];
    let warning = should_warn_user(&apps, &["network"]);
    assert!(warning.is_some());
    let text = warning.unwrap();
    assert!(text.contains("Zoom"));
    assert!(text.contains("network"));
  }

  #[test]
  fn should_warn_restart_with_unsaved_work() {
    let apps = vec![
      make_app("Microsoft Word", AppCategory::Document),
      make_app("Code", AppCategory::Development),
    ];
    let warning = should_warn_user(&apps, &["restart"]);
    assert!(warning.is_some());
    let text = warning.unwrap();
    assert!(text.contains("restart"));
    assert!(text.contains("Microsoft Word"));
  }

  #[test]
  fn should_warn_returns_none_when_no_conflicts() {
    let apps = vec![make_app("Finder", AppCategory::System)];
    let warning = should_warn_user(&apps, &["network"]);
    assert!(warning.is_none());
  }

  #[test]
  fn should_warn_returns_none_for_empty_apps() {
    let warning = should_warn_user(&[], &["network", "restart"]);
    assert!(warning.is_none());
  }

  #[test]
  fn should_warn_returns_none_for_empty_affects() {
    let apps = vec![make_app("Zoom", AppCategory::Communication)];
    let warning = should_warn_user(&apps, &[]);
    assert!(warning.is_none());
  }

  #[test]
  fn apps_that_might_lose_work_filters_correctly() {
    let apps = vec![
      make_app("Zoom", AppCategory::Communication),
      make_app("Finder", AppCategory::System),
      make_app("Word", AppCategory::Document),
      make_app("Chrome", AppCategory::Browser),
      make_app("Code", AppCategory::Development),
    ];
    let at_risk = apps_that_might_lose_work(&apps);
    assert_eq!(at_risk.len(), 3); // Zoom, Word, Code
    let names: Vec<&str> = at_risk.iter().map(|a| a.name.as_str()).collect();
    assert!(names.contains(&"Zoom"));
    assert!(names.contains(&"Word"));
    assert!(names.contains(&"Code"));
  }

  #[test]
  fn parse_ps_output_parses_entries() {
    let output = "  PID COMM\n  123 /Applications/Zoom.app/Contents/MacOS/zoom.us\n  456 /usr/bin/vim\n  789 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\n";
    let apps = parse_ps_output(output);
    assert_eq!(apps.len(), 3);
    assert_eq!(apps[0].name, "zoom.us");
    assert_eq!(apps[0].pid, 123);
    assert_eq!(apps[0].category, AppCategory::Communication);
    assert_eq!(apps[1].name, "vim");
    assert_eq!(apps[1].category, AppCategory::Development);
    assert_eq!(apps[2].name, "Finder");
    assert_eq!(apps[2].category, AppCategory::System);
  }

  #[test]
  fn parse_ps_output_handles_empty() {
    let output = "  PID COMM\n";
    let apps = parse_ps_output(output);
    assert!(apps.is_empty());
  }

  #[test]
  fn should_warn_audio_during_call() {
    let apps = vec![make_app("Teams", AppCategory::Communication)];
    let warning = should_warn_user(&apps, &["audio"]);
    assert!(warning.is_some());
    assert!(warning.unwrap().contains("audio"));
  }

  #[test]
  fn should_warn_display_during_media() {
    let apps = vec![make_app("Final Cut Pro", AppCategory::Media)];
    let warning = should_warn_user(&apps, &["display"]);
    assert!(warning.is_some());
    assert!(warning.unwrap().contains("display"));
  }

  // --- Windows tasklist CSV parsing tests ---

  #[test]
  fn parse_tasklist_csv_basic() {
    let output = r#""chrome.exe","1234","Console","1","120,000 K"
"explorer.exe","5678","Console","1","80,000 K"
"Zoom.exe","9012","Console","1","200,000 K"
"#;
    let apps = parse_tasklist_csv_output(output);
    assert_eq!(apps.len(), 3);
    assert_eq!(apps[0].name, "chrome");
    assert_eq!(apps[0].pid, 1234);
    assert_eq!(apps[0].category, AppCategory::Browser);
    assert_eq!(apps[1].name, "explorer");
    assert_eq!(apps[1].category, AppCategory::System);
    assert_eq!(apps[2].name, "Zoom");
    assert_eq!(apps[2].category, AppCategory::Communication);
  }

  #[test]
  fn parse_tasklist_csv_deduplicates() {
    let output = r#""chrome.exe","1234","Console","1","100 K"
"chrome.exe","5678","Console","1","200 K"
"chrome.exe","9012","Console","1","300 K"
"#;
    let apps = parse_tasklist_csv_output(output);
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].name, "chrome");
    assert_eq!(apps[0].pid, 1234); // first PID
  }

  #[test]
  fn parse_tasklist_csv_empty() {
    assert!(parse_tasklist_csv_output("").is_empty());
    assert!(parse_tasklist_csv_output("   \n  \n").is_empty());
  }

  #[test]
  fn parse_tasklist_csv_categorizes_dev_apps() {
    let output = r#""Code.exe","1111","Console","1","500,000 K"
"devenv.exe","2222","Console","1","300,000 K"
"WINWORD.EXE","3333","Console","1","200,000 K"
"#;
    let apps = parse_tasklist_csv_output(output);
    assert_eq!(apps.len(), 3);
    assert_eq!(apps[0].name, "Code");
    assert_eq!(apps[0].category, AppCategory::Development);
    assert!(apps[0].has_unsaved_work);
    // devenv is not in our known list, falls to Other
    assert_eq!(apps[1].name, "devenv");
    // WINWORD is Word
    assert_eq!(apps[2].name, "WINWORD");
    assert_eq!(apps[2].category, AppCategory::Document);
    assert!(apps[2].has_unsaved_work);
  }

  #[test]
  fn parse_csv_line_quoted_fields() {
    let line = r#""chrome.exe","1234","Console","1","120,000 K""#;
    let fields = parse_csv_line(line);
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[0], "chrome.exe");
    assert_eq!(fields[1], "1234");
    assert_eq!(fields[4], "120,000 K");
  }

  #[test]
  fn parse_csv_line_empty() {
    assert!(parse_csv_line("").is_empty());
  }

  #[test]
  fn detect_apps_from_proc_dir_reads_and_deduplicates() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    std::fs::create_dir_all(tmp.path().join("101")).unwrap();
    std::fs::write(tmp.path().join("101/comm"), "firefox\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("102")).unwrap();
    std::fs::write(tmp.path().join("102/comm"), "firefox\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("205")).unwrap();
    std::fs::write(tmp.path().join("205/comm"), "code\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("not-a-pid")).unwrap();

    let apps = detect_apps_from_proc_dir(tmp.path());
    assert_eq!(apps.len(), 2);
    let code = apps.iter().find(|a| a.name == "code").expect("code found");
    assert_eq!(code.category, AppCategory::Development);
    assert!(code.has_unsaved_work);
    let ff = apps
      .iter()
      .find(|a| a.name == "firefox")
      .expect("firefox found");
    assert_eq!(ff.category, AppCategory::Browser);
  }
}
