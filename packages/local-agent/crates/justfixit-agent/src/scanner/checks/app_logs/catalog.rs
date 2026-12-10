//! Known application log locations.
//!
//! Paths resolve from environment variables at runtime; entries whose roots
//! do not exist on the current machine are skipped silently.

use std::path::{Path, PathBuf};

/// A cataloged application log source and its relative log/glob patterns.
#[derive(Debug, Clone)]
pub struct LogSource {
  /// Canonical application identifier used for issue slugs and matching.
  pub app: &'static str,
  /// Candidate root directories for this application's logs.
  pub roots: Vec<PathBuf>,
  /// Relative file paths or directory patterns under each root.
  pub relative_globs: &'static [&'static str],
}

fn env_path(var: &str) -> Option<PathBuf> {
  std::env::var_os(var).map(PathBuf::from)
}

/// Build the NVIDIA Windows log source entries under a `ProgramData` base path.
///
/// Covers `C:\ProgramData\NVIDIA Corporation\nvtopps` and
/// `C:\ProgramData\NVIDIA` for NVAPI / driver container diagnostics.
pub fn nvidia_log_source(program_data: &Path) -> LogSource {
  LogSource {
    app: "nvidia",
    roots: vec![
      program_data.join("NVIDIA Corporation").join("nvtopps"),
      program_data.join("NVIDIA"),
    ],
    relative_globs: &["", "logs", "*/logs"],
  }
}

/// Return all curated application log sources for the current environment.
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
  #[cfg(windows)]
  {
    let pd = env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    v.push(nvidia_log_source(&pd));
  }
  #[cfg(not(windows))]
  {
    if let Some(pd) = env_path("ProgramData") {
      v.push(nvidia_log_source(&pd));
    }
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

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn nvidia_log_source_includes_nvtopps_and_nvidia_programdata_dirs() {
    let base = Path::new(r"C:\ProgramData");
    let src = nvidia_log_source(base);
    assert_eq!(src.app, "nvidia");
    assert_eq!(src.roots.len(), 2);
    assert_eq!(
      src.roots[0],
      base.join("NVIDIA Corporation").join("nvtopps")
    );
    assert_eq!(src.roots[1], base.join("NVIDIA"));
  }
}
