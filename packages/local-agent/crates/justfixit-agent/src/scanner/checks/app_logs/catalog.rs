//! Known application log locations. Paths resolve from env vars at runtime;
//! entries whose roots don't exist are skipped silently.

use std::path::PathBuf;

pub struct LogSource {
  pub app: &'static str,
  pub roots: Vec<PathBuf>,
  pub relative_globs: &'static [&'static str],
}

fn env_path(var: &str) -> Option<PathBuf> {
  std::env::var_os(var).map(PathBuf::from)
}

pub fn log_sources() -> Vec<LogSource> {
  let mut v = Vec::new();
  if let Some(appdata) = env_path("APPDATA") {
    v.push(LogSource {
      app: "minecraft",
      roots: vec![appdata.join(".minecraft")],
      relative_globs: &["logs/latest.log", "crash-reports", "logs"],
    });
    v.push(LogSource {
      app: "modrinth",
      roots: vec![appdata.join("ModrinthApp").join("profiles")],
      relative_globs: &["*/logs/latest.log"],
    });
    v.push(LogSource {
      app: "prismlauncher",
      roots: vec![appdata.join("PrismLauncher").join("instances")],
      relative_globs: &["*/.minecraft/logs/latest.log"],
    });
  }
  if let Some(profile) = env_path("USERPROFILE") {
    v.push(LogSource {
      app: "curseforge",
      roots: vec![
        profile
          .join("curseforge")
          .join("minecraft")
          .join("Instances"),
      ],
      relative_globs: &["*/logs/latest.log", "*/crash-reports"],
    });
  }
  if let Some(home) = dirs::home_dir() {
    // macOS analog so the sweep is cross-platform from day one
    v.push(LogSource {
      app: "minecraft",
      roots: vec![home.join("Library/Application Support/minecraft")],
      relative_globs: &["logs/latest.log", "crash-reports", "logs"],
    });
  }
  v
}

/// Roots for generic discovery of recently-modified log files.
pub fn generic_roots() -> Vec<PathBuf> {
  ["LOCALAPPDATA", "APPDATA", "ProgramData"]
    .iter()
    .filter_map(|v| env_path(v))
    .collect()
}
