//! Individual scanner checks — each finds a specific class of breakage.
//!
//! Rules:
//! - Only report things that are ACTUALLY BROKEN
//! - If there's no error, it's not a problem
//! - Never flag configuration preferences as problems

pub mod app_logs;
#[cfg(target_os = "macos")]
pub mod browser_extensions;
#[cfg(target_os = "macos")]
pub mod crash_reports;
pub mod event_log;
#[cfg(target_os = "macos")]
pub mod launch_agents;
#[cfg(target_os = "macos")]
pub mod log_errors;
#[cfg(target_os = "macos")]
pub mod malware_indicators;
#[cfg(target_os = "macos")]
pub mod process_health;
pub mod startup_items_windows;
pub mod wer_crashes;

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

/// Wrap a macOS-only check: run it on macOS, report Unsupported elsewhere.
macro_rules! macos_only {
  ($name:literal, $module:ident) => {{
    #[cfg(target_os = "macos")]
    {
      CheckOutcome::ran($name, $module::check())
    }
    #[cfg(not(target_os = "macos"))]
    {
      CheckOutcome::unsupported($name)
    }
  }};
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
  #[cfg(not(any(target_os = "macos", windows)))]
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

pub fn run_all_outcomes() -> Vec<CheckOutcome> {
  vec![
    crash_reports_outcome(),
    log_errors_outcome(),
    startup_outcome(),
    macos_only!("browser_extensions", browser_extensions),
    macos_only!("process_health", process_health),
    macos_only!("malware_indicators", malware_indicators),
    app_logs::outcome(),
  ]
}

pub fn run_category_outcomes(category: &str) -> Vec<CheckOutcome> {
  match category {
    "crashes" | "stability" => vec![crash_reports_outcome()],
    "errors" | "logs" => vec![log_errors_outcome(), app_logs::outcome()],
    "startup" | "unwanted" => vec![startup_outcome()],
    "browser" => vec![macos_only!("browser_extensions", browser_extensions)],
    "performance" | "slow" => vec![macos_only!("process_health", process_health)],
    "malware" | "security" => vec![macos_only!("malware_indicators", malware_indicators)],
    _ => run_all_outcomes(),
  }
}
