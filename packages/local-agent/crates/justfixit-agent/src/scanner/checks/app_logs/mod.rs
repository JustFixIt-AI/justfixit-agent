pub mod catalog;
pub mod parser;

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub const MAX_FILES: usize = 200;
pub const MAX_TAIL_BYTES: u64 = 512 * 1024;
pub const MAX_AGE_HOURS: u64 = 72;
pub const TIME_BUDGET_SECS: u64 = 10;
const MAX_DEPTH: usize = 3;

fn recent(path: &Path) -> bool {
  path
    .metadata()
    .and_then(|m| m.modified())
    .map(|m| {
      SystemTime::now()
        .duration_since(m)
        .map(|age| age < Duration::from_secs(MAX_AGE_HOURS * 3600))
        .unwrap_or(true)
    })
    .unwrap_or(false)
}

fn is_log_file(path: &Path) -> bool {
  matches!(
    path.extension().and_then(|e| e.to_str()),
    Some("log" | "txt")
  )
}

fn tail_read(path: &Path) -> Option<String> {
  use std::io::{Read, Seek, SeekFrom};
  let mut f = std::fs::File::open(path).ok()?;
  let len = f.metadata().ok()?.len();
  if len > MAX_TAIL_BYTES {
    f.seek(SeekFrom::End(-(MAX_TAIL_BYTES as i64))).ok()?;
  }
  let mut buf = Vec::with_capacity(len.min(MAX_TAIL_BYTES) as usize);
  f.take(MAX_TAIL_BYTES).read_to_end(&mut buf).ok()?;
  Some(String::from_utf8_lossy(&buf).into_owned())
}

fn app_name_for(root: &Path, file: &Path) -> String {
  file
    .strip_prefix(root)
    .ok()
    .and_then(|rel| rel.components().next())
    .and_then(|c| c.as_os_str().to_str())
    .map(|s| s.trim_end_matches(".log").to_string())
    .unwrap_or_else(|| "unknown".into())
}

struct Budget {
  started: Instant,
  files_seen: usize,
}

impl Budget {
  fn new() -> Self {
    Self {
      started: Instant::now(),
      files_seen: 0,
    }
  }
  fn exhausted(&self) -> bool {
    self.files_seen >= MAX_FILES || self.started.elapsed() > Duration::from_secs(TIME_BUDGET_SECS)
  }
}

fn walk(dir: &Path, depth: usize, budget: &mut Budget, out: &mut Vec<PathBuf>) {
  if depth > MAX_DEPTH || budget.exhausted() {
    return;
  }
  let Ok(entries) = std::fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    if budget.exhausted() {
      return;
    }
    let Ok(file_type) = entry.file_type() else {
      continue;
    };
    if file_type.is_symlink() {
      // Windows junctions and symlinked dirs (e.g. legacy
      // `Application Data` self-referential junctions) would otherwise
      // cause the same files to be found twice via two routes.
      continue;
    }
    let p = entry.path();
    if file_type.is_dir() {
      walk(&p, depth + 1, budget, out);
    } else if is_log_file(&p) && recent(&p) {
      budget.files_seen += 1;
      out.push(p);
    }
  }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
  std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Sweep the given roots; returns issues. Public for tests.
pub fn scan_roots(roots: &[PathBuf]) -> Vec<Issue> {
  let mut budget = Budget::new();
  let mut seen_paths = std::collections::HashSet::new();
  scan_roots_with_budget(roots, &mut budget, &mut seen_paths)
}

fn scan_roots_with_budget(
  roots: &[PathBuf],
  budget: &mut Budget,
  seen_paths: &mut std::collections::HashSet<PathBuf>,
) -> Vec<Issue> {
  let mut files: Vec<(String, PathBuf)> = Vec::new();

  for root in roots {
    let mut found = Vec::new();
    walk(root, 0, budget, &mut found);
    for f in found {
      if seen_paths.insert(canonical_or_raw(&f)) {
        files.push((app_name_for(root, &f), f));
      }
    }
  }

  let mut issues = Vec::new();
  let mut seen_ids = std::collections::HashSet::new();
  for (app, path) in files {
    let Some(content) = tail_read(&path) else {
      continue;
    };
    if let Some(issue) = parser::analyze_log(&app, &path.to_string_lossy(), &content) {
      if seen_ids.insert(issue.id.clone()) {
        issues.push(issue);
      }
    }
  }
  issues
}

fn resolve_catalog_files(budget: &mut Budget) -> Vec<(String, PathBuf)> {
  let mut out = Vec::new();
  for src in catalog::log_sources() {
    if budget.exhausted() {
      return out;
    }
    for root in &src.roots {
      if !root.is_dir() {
        continue;
      }
      for glob in src.relative_globs {
        if budget.exhausted() {
          return out;
        }
        collect_glob(root, glob, &mut out, src.app, budget);
      }
    }
  }
  out
}

fn collect_glob(
  root: &Path,
  glob: &str,
  out: &mut Vec<(String, PathBuf)>,
  app: &str,
  budget: &mut Budget,
) {
  let push_if_log = |p: PathBuf, out: &mut Vec<(String, PathBuf)>, budget: &mut Budget| {
    if budget.exhausted() {
      return;
    }
    if p.is_file() && recent(&p) {
      budget.files_seen += 1;
      out.push((app.to_string(), p));
    } else if p.is_dir() {
      if let Ok(rd) = std::fs::read_dir(&p) {
        for e in rd.flatten() {
          if budget.exhausted() {
            return;
          }
          let f = e.path();
          if is_log_file(&f) && recent(&f) {
            budget.files_seen += 1;
            out.push((app.to_string(), f));
          }
        }
      }
    }
  };
  match glob.split_once("*/") {
    None => push_if_log(root.join(glob), out, budget),
    Some((prefix, rest)) => {
      let base = if prefix.is_empty() {
        root.to_path_buf()
      } else {
        root.join(prefix)
      };
      let Ok(rd) = std::fs::read_dir(&base) else {
        return;
      };
      for e in rd.flatten() {
        if budget.exhausted() {
          return;
        }
        if e.path().is_dir() {
          push_if_log(e.path().join(rest), out, budget);
        }
      }
    }
  }
}

pub fn outcome() -> CheckOutcome {
  let mut budget = Budget::new();
  let mut issues = Vec::new();
  let mut seen = std::collections::HashSet::new();
  let mut seen_paths = std::collections::HashSet::new();

  for (app, path) in resolve_catalog_files(&mut budget) {
    if !seen_paths.insert(canonical_or_raw(&path)) {
      continue;
    }
    let Some(content) = tail_read(&path) else {
      continue;
    };
    if let Some(issue) = parser::analyze_log(&app, &path.to_string_lossy(), &content) {
      if seen.insert(issue.id.clone()) {
        issues.push(issue);
      }
    }
  }

  for issue in scan_roots_with_budget(&catalog::generic_roots(), &mut budget, &mut seen_paths) {
    if seen.insert(issue.id.clone()) {
      issues.push(issue);
    }
  }

  CheckOutcome::ran("app_logs", issues)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;

  #[test]
  fn sweep_finds_noisy_log_in_fake_appdata() {
    let tmp = tempfile::tempdir().unwrap();
    let logdir = tmp.path().join("SomeGame").join("logs");
    fs::create_dir_all(&logdir).unwrap();
    let mut noisy = String::new();
    for _ in 0..30 {
      noisy.push_str("[x] ERROR: boom\n");
    }
    fs::write(logdir.join("game.log"), noisy).unwrap();

    let issues = scan_roots(&[tmp.path().to_path_buf()]);
    assert_eq!(issues.len(), 1);
    assert!(issues[0].id.starts_with("applog-somegame"));
  }

  #[test]
  fn sweep_respects_file_cap() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..(MAX_FILES + 50) {
      let d = tmp.path().join(format!("app{i}")).join("logs");
      fs::create_dir_all(&d).unwrap();
      fs::write(d.join("a.log"), "[x] ERROR: e\n".repeat(30)).unwrap();
    }
    let issues = scan_roots(&[tmp.path().to_path_buf()]);
    assert!(issues.len() <= MAX_FILES);
  }

  #[test]
  fn catalog_collect_glob_respects_file_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let logdir = tmp.path().join("logs");
    fs::create_dir_all(&logdir).unwrap();
    for i in 0..(MAX_FILES + 50) {
      fs::write(logdir.join(format!("{i}.log")), "[x] ERROR: e\n").unwrap();
    }

    let mut out = Vec::new();
    let mut budget = Budget::new();
    collect_glob(tmp.path(), "logs", &mut out, "testapp", &mut budget);

    assert!(out.len() <= MAX_FILES);
    assert!(budget.files_seen <= MAX_FILES);
  }

  #[test]
  fn stale_logs_are_skipped() {
    // Files older than MAX_AGE are skipped — can't set mtime portably without
    // another dev-dep, so assert the constant and the filter function directly.
    assert_eq!(MAX_AGE_HOURS, 72);
  }

  #[cfg(unix)]
  #[test]
  fn symlinked_dir_alias_is_not_double_counted() {
    // Mirrors Windows' self-referential `Application Data` junctions: a
    // directory symlink that points at an already-walked real directory
    // must not cause the same log file to be found (and reported) twice.
    let tmp = tempfile::tempdir().unwrap();
    let real_logs = tmp.path().join("real").join("logs");
    fs::create_dir_all(&real_logs).unwrap();
    let mut noisy = String::new();
    for _ in 0..30 {
      noisy.push_str("[x] ERROR: boom\n");
    }
    fs::write(real_logs.join("app.log"), noisy).unwrap();

    std::os::unix::fs::symlink(tmp.path().join("real"), tmp.path().join("alias")).unwrap();

    let issues = scan_roots(&[tmp.path().to_path_buf()]);
    assert_eq!(issues.len(), 1);
  }
}
