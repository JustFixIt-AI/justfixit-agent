//! Individual scanner checks — each finds a specific class of breakage.
//!
//! Rules:
//! - Only report things that are ACTUALLY BROKEN
//! - If there's no error, it's not a problem
//! - Never flag configuration preferences as problems

pub mod app_logs;
pub mod browser_extensions;
#[cfg(target_os = "macos")]
pub mod crash_reports;
pub mod event_log;
#[cfg(target_os = "macos")]
pub mod launch_agents;
pub mod linux_journal;
#[cfg(target_os = "macos")]
pub mod log_errors;
pub mod macos_health;
pub mod malware_indicators;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod process_health;
pub mod startup_items_windows;
pub mod wer_crashes;
pub mod windows_health;

use super::Issue;

#[derive(Debug, Clone, PartialEq)]
pub enum CheckStatus {
  Ran,
  Unsupported,
  Error(String),
}

#[derive(Debug, Clone)]
pub struct CheckOutcome {
  pub name: &'static str,
  pub status: CheckStatus,
  pub issues: Vec<Issue>,
}

impl CheckOutcome {
  pub fn ran(name: &'static str, issues: Vec<Issue>) -> Self {
    Self {
      name,
      status: CheckStatus::Ran,
      issues,
    }
  }
  pub fn unsupported(name: &'static str) -> Self {
    Self {
      name,
      status: CheckStatus::Unsupported,
      issues: Vec::new(),
    }
  }
  pub fn error(name: &'static str, msg: impl Into<String>) -> Self {
    Self {
      name,
      status: CheckStatus::Error(msg.into()),
      issues: Vec::new(),
    }
  }
}

fn crash_reports_outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("crash_reports", crash_reports::check())
  }
  #[cfg(windows)]
  {
    wer_crashes::outcome()
  }
  #[cfg(not(any(target_os = "macos", windows)))]
  {
    CheckOutcome::unsupported("crash_reports")
  }
}

fn log_errors_outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("log_errors", log_errors::check())
  }
  #[cfg(windows)]
  {
    event_log::outcome()
  }
  #[cfg(target_os = "linux")]
  {
    linux_journal::outcome()
  }
  #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
  {
    CheckOutcome::unsupported("log_errors")
  }
}

fn startup_outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("launch_agents", launch_agents::check())
  }
  #[cfg(windows)]
  {
    startup_items_windows::outcome()
  }
  #[cfg(not(any(target_os = "macos", windows)))]
  {
    CheckOutcome::unsupported("launch_agents")
  }
}

fn process_health_outcome() -> CheckOutcome {
  #[cfg(any(target_os = "macos", target_os = "linux"))]
  {
    CheckOutcome::ran("process_health", process_health::check())
  }
  #[cfg(windows)]
  {
    windows_health::outcome()
  }
  #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
  {
    CheckOutcome::unsupported("process_health")
  }
}

pub fn run_all_outcomes() -> Vec<CheckOutcome> {
  vec![
    crash_reports_outcome(),
    log_errors_outcome(),
    startup_outcome(),
    CheckOutcome::ran("browser_extensions", browser_extensions::check()),
    process_health_outcome(),
    macos_health::outcome(),
    CheckOutcome::ran("malware_indicators", malware_indicators::check()),
    app_logs::outcome(),
  ]
}

pub fn run_category_outcomes(category: &str) -> Vec<CheckOutcome> {
  match category {
    "crashes" | "stability" => vec![crash_reports_outcome()],
    "errors" | "logs" => vec![log_errors_outcome(), app_logs::outcome()],
    "startup" | "unwanted" => vec![startup_outcome()],
    "browser" => vec![CheckOutcome::ran(
      "browser_extensions",
      browser_extensions::check(),
    )],
    "performance" | "slow" => {
      #[cfg(target_os = "macos")]
      {
        vec![process_health_outcome(), macos_health::outcome()]
      }
      #[cfg(not(target_os = "macos"))]
      {
        vec![process_health_outcome()]
      }
    }
    "network" | "wifi" | "internet" | "dns" => {
      #[cfg(target_os = "macos")]
      {
        vec![macos_health::outcome()]
      }
      #[cfg(windows)]
      {
        vec![windows_health::outcome(), event_log::outcome()]
      }
      #[cfg(not(any(target_os = "macos", windows)))]
      {
        vec![CheckOutcome::unsupported("network_health")]
      }
    }
    "malware" | "security" => {
      #[cfg(windows)]
      {
        vec![
          CheckOutcome::ran("malware_indicators", malware_indicators::check()),
          windows_health::outcome(),
          event_log::outcome(),
        ]
      }
      #[cfg(not(windows))]
      {
        vec![CheckOutcome::ran(
          "malware_indicators",
          malware_indicators::check(),
        )]
      }
    }
    _ => run_all_outcomes(),
  }
}
