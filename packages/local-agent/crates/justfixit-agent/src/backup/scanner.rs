//! File scanner for backup size estimation.
//!
//! Scans user data directories (Documents, Pictures, Desktop) and reports
//! file counts and total sizes using only metadata (stat calls). Never reads
//! file contents. Includes depth limiting and symlink loop protection.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

const MAX_DEPTH: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ScanPriority {
  Critical = 1,
  High = 2,
  Medium = 3,
  Low = 4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryScan {
  pub name: String,
  pub path: PathBuf,
  pub file_count: u64,
  pub total_bytes: u64,
  pub priority: ScanPriority,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
  pub total_files: u64,
  pub total_bytes: u64,
  pub categories: Vec<CategoryScan>,
  pub skipped_dirs: Vec<String>,
  pub scan_duration_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
  #[error("home directory not found")]
  HomeDirNotFound,

  #[error("scan error: {0}")]
  IoError(#[from] std::io::Error),
}

pub fn scan_user_data() -> Result<ScanResult, ScanError> {
  let start = Instant::now();
  let dirs = get_user_data_dirs()?;
  let mut categories = Vec::new();
  let mut skipped_dirs = Vec::new();

  for (path, priority, name) in &dirs {
    match scan_directory(path, *priority, name) {
      Ok((cat, mut skipped)) => {
        categories.push(cat);
        skipped_dirs.append(&mut skipped);
      }
      Err(ScanError::IoError(e)) if e.kind() == std::io::ErrorKind::NotFound => {
        debug!(path = %path.display(), "directory not found, skipping");
      }
      Err(e) => return Err(e),
    }
  }

  categories.sort_by_key(|c| c.priority);

  let total_files = categories.iter().map(|c| c.file_count).sum();
  let total_bytes = categories.iter().map(|c| c.total_bytes).sum();
  let scan_duration_ms = start.elapsed().as_millis() as u64;

  Ok(ScanResult {
    total_files,
    total_bytes,
    categories,
    skipped_dirs,
    scan_duration_ms,
  })
}

pub fn scan_directory(
  path: &Path,
  priority: ScanPriority,
  name: &str,
) -> Result<(CategoryScan, Vec<String>), ScanError> {
  let canonical = path.canonicalize()?;
  let mut visited = HashSet::new();
  visited.insert(canonical.clone());

  let mut file_count: u64 = 0;
  let mut total_bytes: u64 = 0;
  let mut skipped_dirs = Vec::new();

  walk_dir(
    &canonical,
    0,
    &mut visited,
    &mut file_count,
    &mut total_bytes,
    &mut skipped_dirs,
  )?;

  Ok((
    CategoryScan {
      name: name.to_string(),
      path: path.to_path_buf(),
      file_count,
      total_bytes,
      priority,
    },
    skipped_dirs,
  ))
}

fn walk_dir(
  dir: &Path,
  depth: u32,
  visited: &mut HashSet<PathBuf>,
  file_count: &mut u64,
  total_bytes: &mut u64,
  skipped_dirs: &mut Vec<String>,
) -> Result<(), ScanError> {
  if depth >= MAX_DEPTH {
    debug!(path = %dir.display(), depth, "max depth reached, stopping");
    return Ok(());
  }

  let entries = match std::fs::read_dir(dir) {
    Ok(entries) => entries,
    Err(e) => {
      warn!(path = %dir.display(), error = %e, "cannot read directory");
      return Ok(());
    }
  };

  for entry in entries {
    let entry = match entry {
      Ok(e) => e,
      Err(e) => {
        warn!(error = %e, "skipping unreadable dir entry");
        continue;
      }
    };

    let ft = match entry.file_type() {
      Ok(ft) => ft,
      Err(e) => {
        warn!(path = %entry.path().display(), error = %e, "cannot read file type");
        continue;
      }
    };

    if ft.is_file() {
      match entry.metadata() {
        Ok(meta) => {
          *file_count += 1;
          *total_bytes += meta.len();
        }
        Err(e) => {
          warn!(path = %entry.path().display(), error = %e, "cannot stat file");
        }
      }
    } else if ft.is_dir() {
      let dir_name = entry.file_name();
      let name_str = dir_name.to_string_lossy();

      if should_skip_dir(&name_str) {
        debug!(dir = %name_str, "skipping excluded directory");
        skipped_dirs.push(entry.path().display().to_string());
        continue;
      }

      walk_dir(
        &entry.path(),
        depth + 1,
        visited,
        file_count,
        total_bytes,
        skipped_dirs,
      )?;
    } else if ft.is_symlink() {
      match entry.path().canonicalize() {
        Ok(target) => {
          if target.is_dir() {
            if visited.contains(&target) {
              debug!(link = %entry.path().display(), target = %target.display(), "skipping visited symlink");
              continue;
            }
            visited.insert(target.clone());

            let target_name = target
              .file_name()
              .map(|n| n.to_string_lossy().to_string())
              .unwrap_or_default();

            if should_skip_dir(&target_name) {
              skipped_dirs.push(entry.path().display().to_string());
              continue;
            }

            walk_dir(
              &target,
              depth + 1,
              visited,
              file_count,
              total_bytes,
              skipped_dirs,
            )?;
          } else if target.is_file() {
            match std::fs::metadata(&target) {
              Ok(meta) => {
                *file_count += 1;
                *total_bytes += meta.len();
              }
              Err(e) => {
                warn!(path = %target.display(), error = %e, "cannot stat symlink target");
              }
            }
          }
        }
        Err(e) => {
          debug!(link = %entry.path().display(), error = %e, "broken symlink, skipping");
        }
      }
    }
  }

  Ok(())
}

pub fn get_user_data_dirs() -> Result<Vec<(PathBuf, ScanPriority, &'static str)>, ScanError> {
  let home = dirs::home_dir().ok_or(ScanError::HomeDirNotFound)?;

  let mut result = Vec::new();

  #[cfg(target_os = "windows")]
  {
    if let Some(profile) = std::env::var_os("USERPROFILE") {
      let base = PathBuf::from(profile);
      result.push((base.join("Documents"), ScanPriority::Critical, "Documents"));
      result.push((base.join("Pictures"), ScanPriority::High, "Pictures"));
      result.push((base.join("Desktop"), ScanPriority::Medium, "Desktop"));
    } else {
      result.push((home.join("Documents"), ScanPriority::Critical, "Documents"));
      result.push((home.join("Pictures"), ScanPriority::High, "Pictures"));
      result.push((home.join("Desktop"), ScanPriority::Medium, "Desktop"));
    }
  }

  #[cfg(not(target_os = "windows"))]
  {
    result.push((home.join("Documents"), ScanPriority::Critical, "Documents"));
    result.push((home.join("Pictures"), ScanPriority::High, "Pictures"));
    result.push((home.join("Desktop"), ScanPriority::Medium, "Desktop"));
  }

  Ok(result)
}

pub fn should_skip_dir(name: &str) -> bool {
  matches!(
    name,
    "node_modules"
      | ".git"
      | "__pycache__"
      | ".cache"
      | "target"
      | ".Trash"
      | "$RECYCLE.BIN"
      | "System Volume Information"
      | ".DS_Store"
      | ".Spotlight-V100"
      | ".fseventsd"
  )
}

pub fn format_bytes(bytes: u64) -> String {
  const KB: f64 = 1024.0;
  const MB: f64 = 1024.0 * 1024.0;
  const GB: f64 = 1024.0 * 1024.0 * 1024.0;
  const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

  let b = bytes as f64;

  if b >= TB {
    format!("{:.1} TB", b / TB)
  } else if b >= GB {
    format!("{:.1} GB", b / GB)
  } else if b >= MB {
    format!("{:.1} MB", b / MB)
  } else if b >= KB {
    format!("{:.1} KB", b / KB)
  } else {
    format!("{} B", bytes)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;
  use tempfile::TempDir;

  #[test]
  fn scan_empty_dir() {
    let tmp = TempDir::new().unwrap();
    let (cat, skipped) = scan_directory(tmp.path(), ScanPriority::Critical, "Empty").unwrap();
    assert_eq!(cat.file_count, 0);
    assert_eq!(cat.total_bytes, 0);
    assert!(skipped.is_empty());
  }

  #[test]
  fn scan_single_file() {
    let tmp = TempDir::new().unwrap();
    let file_path = tmp.path().join("test.txt");
    fs::write(&file_path, "hello world").unwrap();

    let (cat, _) = scan_directory(tmp.path(), ScanPriority::High, "Single").unwrap();
    assert_eq!(cat.file_count, 1);
    assert_eq!(cat.total_bytes, 11); // "hello world" = 11 bytes
  }

  #[test]
  fn scan_nested_dirs() {
    let tmp = TempDir::new().unwrap();
    let sub = tmp.path().join("a").join("b").join("c");
    fs::create_dir_all(&sub).unwrap();
    fs::write(tmp.path().join("root.txt"), "r").unwrap();
    fs::write(tmp.path().join("a").join("a.txt"), "aa").unwrap();
    fs::write(sub.join("deep.txt"), "deep").unwrap();

    let (cat, _) = scan_directory(tmp.path(), ScanPriority::Medium, "Nested").unwrap();
    assert_eq!(cat.file_count, 3);
    assert_eq!(cat.total_bytes, 1 + 2 + 4); // "r" + "aa" + "deep"
  }

  #[test]
  fn skips_node_modules() {
    let tmp = TempDir::new().unwrap();
    let nm = tmp.path().join("node_modules");
    fs::create_dir_all(nm.join("pkg")).unwrap();
    fs::write(nm.join("pkg").join("index.js"), "module.exports = {}").unwrap();
    fs::write(tmp.path().join("app.js"), "const x = 1;").unwrap();

    let (cat, skipped) = scan_directory(tmp.path(), ScanPriority::Low, "Project").unwrap();
    assert_eq!(cat.file_count, 1); // only app.js
    assert!(!skipped.is_empty());
    assert!(skipped[0].contains("node_modules"));
  }

  #[test]
  fn skips_git_dir() {
    let tmp = TempDir::new().unwrap();
    let git = tmp.path().join(".git");
    fs::create_dir_all(git.join("objects")).unwrap();
    fs::write(git.join("HEAD"), "ref: refs/heads/main").unwrap();
    fs::write(tmp.path().join("readme.md"), "# hello").unwrap();

    let (cat, skipped) = scan_directory(tmp.path(), ScanPriority::Low, "Repo").unwrap();
    assert_eq!(cat.file_count, 1); // only readme.md
    assert!(skipped.iter().any(|s| s.contains(".git")));
  }

  #[test]
  fn format_bytes_gb() {
    assert_eq!(format_bytes(15_000_000_000), "14.0 GB");
  }

  #[test]
  fn format_bytes_mb() {
    assert_eq!(format_bytes(900_000_000), "858.3 MB");
  }

  #[test]
  fn format_bytes_kb() {
    assert_eq!(format_bytes(2100), "2.1 KB");
  }

  #[test]
  fn format_bytes_bytes() {
    assert_eq!(format_bytes(500), "500 B");
  }

  #[test]
  fn categories_sorted_by_priority() {
    let tmp = TempDir::new().unwrap();
    let docs = tmp.path().join("docs");
    let pics = tmp.path().join("pics");
    let desk = tmp.path().join("desk");
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&pics).unwrap();
    fs::create_dir_all(&desk).unwrap();

    let dirs = vec![
      (desk.clone(), ScanPriority::Medium, "Desktop"),
      (docs.clone(), ScanPriority::Critical, "Documents"),
      (pics.clone(), ScanPriority::High, "Pictures"),
    ];

    let mut categories = Vec::new();
    for (path, priority, name) in &dirs {
      let (cat, _) = scan_directory(path, *priority, name).unwrap();
      categories.push(cat);
    }
    categories.sort_by_key(|c| c.priority);

    assert_eq!(categories[0].priority, ScanPriority::Critical);
    assert_eq!(categories[1].priority, ScanPriority::High);
    assert_eq!(categories[2].priority, ScanPriority::Medium);
  }

  #[test]
  fn should_skip_known_dirs() {
    assert!(should_skip_dir("node_modules"));
    assert!(should_skip_dir(".git"));
    assert!(should_skip_dir("__pycache__"));
    assert!(should_skip_dir(".cache"));
    assert!(should_skip_dir("target"));
    assert!(should_skip_dir(".Trash"));
    assert!(should_skip_dir("$RECYCLE.BIN"));
    assert!(should_skip_dir("System Volume Information"));
    assert!(!should_skip_dir("Documents"));
    assert!(!should_skip_dir("my_project"));
  }

  #[test]
  fn platform_data_dirs_exist() {
    let dirs = get_user_data_dirs().unwrap();
    assert!(!dirs.is_empty());
    assert!(dirs.len() >= 3);

    let priorities: Vec<ScanPriority> = dirs.iter().map(|(_, p, _)| *p).collect();
    assert!(priorities.contains(&ScanPriority::Critical));
    assert!(priorities.contains(&ScanPriority::High));
    assert!(priorities.contains(&ScanPriority::Medium));
  }

  #[test]
  fn scan_directory_nonexistent_returns_error() {
    let result = scan_directory(
      Path::new("/nonexistent/path/that/does/not/exist"),
      ScanPriority::Low,
      "Ghost",
    );
    assert!(result.is_err());
  }

  #[test]
  fn format_bytes_zero() {
    assert_eq!(format_bytes(0), "0 B");
  }

  #[test]
  fn format_bytes_tb() {
    assert_eq!(format_bytes(2_000_000_000_000), "1.8 TB");
  }

  #[test]
  fn format_bytes_exact_boundary() {
    assert_eq!(format_bytes(1024), "1.0 KB");
    assert_eq!(format_bytes(1_048_576), "1.0 MB");
    assert_eq!(format_bytes(1_073_741_824), "1.0 GB");
  }

  #[cfg(unix)]
  #[test]
  fn handles_symlink_to_file() {
    let tmp = TempDir::new().unwrap();
    let real_file = tmp.path().join("real.txt");
    fs::write(&real_file, "symlinked content").unwrap();
    std::os::unix::fs::symlink(&real_file, tmp.path().join("link.txt")).unwrap();

    let (cat, _) = scan_directory(tmp.path(), ScanPriority::Low, "Symlinks").unwrap();
    assert_eq!(cat.file_count, 2); // real.txt + link.txt
  }

  #[cfg(unix)]
  #[test]
  fn handles_symlink_loop() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("a");
    fs::create_dir_all(&dir_a).unwrap();
    fs::write(dir_a.join("file.txt"), "data").unwrap();

    // Create a symlink inside 'a' that points back to the parent
    std::os::unix::fs::symlink(tmp.path(), dir_a.join("loop_back")).unwrap();

    let (cat, _) = scan_directory(tmp.path(), ScanPriority::Low, "Loop").unwrap();
    // Should complete without infinite recursion. Exact count depends on
    // traversal order but the important thing is it terminates.
    assert!(cat.file_count >= 1);
  }
}
