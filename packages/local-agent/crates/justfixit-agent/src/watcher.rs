//! Filesystem watcher infrastructure using the `notify` crate.
//!
//! Watches key directories for changes:
//! - `~/.justfixit/diagnostics/` — new JFX diagnostic packages
//! - `~/.justfixit/config/` — configuration file changes
//!
//! This module provides the skeleton infrastructure; event handling
//! logic will be wired in as the agent matures.

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

/// Paths the agent watches for changes.
#[derive(Debug, Clone)]
pub struct WatchPaths {
  pub diagnostics_dir: PathBuf,
  pub config_dir: PathBuf,
}

impl Default for WatchPaths {
  fn default() -> Self {
    let base = dirs::home_dir()
      .map(|h| h.join(".justfixit"))
      .unwrap_or_else(|| PathBuf::from("/nonexistent-justfixit-no-home"));
    Self {
      diagnostics_dir: base.join("diagnostics"),
      config_dir: base.join("config"),
    }
  }
}

/// Events emitted by the filesystem watcher.
#[derive(Debug, Clone)]
pub enum WatchEvent {
  /// A new JFX package was added to the diagnostics directory.
  NewDiagnosticPackage(PathBuf),
  /// A configuration file was modified.
  ConfigChanged(PathBuf),
  /// A watched file or directory was removed.
  Removed(PathBuf),
}

/// Filesystem watcher that monitors JFX package and config directories.
///
/// Call `start()` to begin watching; events are sent to the returned
/// `mpsc::Receiver<WatchEvent>`.
pub struct FsWatcher {
  paths: WatchPaths,
}

impl FsWatcher {
  pub fn new(paths: WatchPaths) -> Self {
    Self { paths }
  }

  /// Start watching and return a receiver for filesystem events.
  ///
  /// The watcher runs until the returned `WatchHandle` is dropped.
  pub fn start(&self) -> Result<(WatchHandle, mpsc::Receiver<WatchEvent>), WatcherError> {
    let (event_tx, event_rx) = mpsc::channel(64);
    let (notify_tx, mut notify_rx) = mpsc::channel(256);

    let diagnostics_dir = self.paths.diagnostics_dir.clone();
    let config_dir = self.paths.config_dir.clone();

    // Ensure watched directories exist
    ensure_dir(&diagnostics_dir);
    ensure_dir(&config_dir);

    let mut watcher = RecommendedWatcher::new(
      move |result: Result<Event, notify::Error>| {
        let _ = notify_tx.blocking_send(result);
      },
      Config::default(),
    )
    .map_err(|e| WatcherError::Init(e.to_string()))?;

    watcher
      .watch(&diagnostics_dir, RecursiveMode::NonRecursive)
      .map_err(|e| WatcherError::Watch(diagnostics_dir.clone(), e.to_string()))?;

    watcher
      .watch(&config_dir, RecursiveMode::NonRecursive)
      .map_err(|e| WatcherError::Watch(config_dir.clone(), e.to_string()))?;

    info!(
        diagnostics = %diagnostics_dir.display(),
        config = %config_dir.display(),
        "filesystem watcher started"
    );

    let diag_dir = self.paths.diagnostics_dir.clone();
    let cfg_dir = self.paths.config_dir.clone();

    // Spawn event processing task
    let handle = tokio::spawn(async move {
      while let Some(result) = notify_rx.recv().await {
        match result {
          Ok(event) => {
            for path in &event.paths {
              if let Some(watch_event) = classify_event(&event.kind, path, &diag_dir, &cfg_dir) {
                debug!(?watch_event, "filesystem event");
                if event_tx.send(watch_event).await.is_err() {
                  return; // receiver dropped
                }
              }
            }
          }
          Err(e) => {
            warn!(error = %e, "filesystem watcher error");
          }
        }
      }
    });

    Ok((
      WatchHandle {
        _watcher: watcher,
        _task: handle,
      },
      event_rx,
    ))
  }
}

/// Handle that keeps the watcher alive. Drop to stop watching.
pub struct WatchHandle {
  _watcher: RecommendedWatcher,
  _task: tokio::task::JoinHandle<()>,
}

/// Classify a raw notify event into a `WatchEvent`.
fn classify_event(
  kind: &notify::EventKind,
  path: &Path,
  diagnostics_dir: &Path,
  config_dir: &Path,
) -> Option<WatchEvent> {
  use notify::EventKind;

  match kind {
    EventKind::Create(_) | EventKind::Modify(_) => {
      if path.starts_with(diagnostics_dir) {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "jfx" || ext == "json" || ext == "yaml" || ext == "yml" {
          return Some(WatchEvent::NewDiagnosticPackage(path.to_path_buf()));
        }
      }
      if path.starts_with(config_dir) {
        return Some(WatchEvent::ConfigChanged(path.to_path_buf()));
      }
      None
    }
    EventKind::Remove(_) => Some(WatchEvent::Removed(path.to_path_buf())),
    _ => None,
  }
}

fn ensure_dir(path: &Path) {
  if !path.exists() {
    if let Err(e) = std::fs::create_dir_all(path) {
      error!(path = %path.display(), error = %e, "failed to create watch directory");
    }
  }
}

#[derive(Debug, thiserror::Error)]
pub enum WatcherError {
  #[error("failed to initialize watcher: {0}")]
  Init(String),
  #[error("failed to watch {0}: {1}")]
  Watch(PathBuf, String),
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::path::PathBuf;

  #[test]
  fn default_watch_paths_use_home_dir() {
    let paths = WatchPaths::default();
    assert!(
      paths
        .diagnostics_dir
        .to_string_lossy()
        .contains(".justfixit")
    );
    assert!(paths.config_dir.to_string_lossy().contains(".justfixit"));
  }

  #[test]
  fn classify_jfx_create_in_diagnostics() {
    let diag = PathBuf::from("/home/user/.justfixit/diagnostics");
    let cfg = PathBuf::from("/home/user/.justfixit/config");
    let path = diag.join("disk-full.jfx");

    let result = classify_event(
      &notify::EventKind::Create(notify::event::CreateKind::File),
      &path,
      &diag,
      &cfg,
    );
    assert!(matches!(result, Some(WatchEvent::NewDiagnosticPackage(_))));
  }

  #[test]
  fn classify_config_modify() {
    let diag = PathBuf::from("/home/user/.justfixit/diagnostics");
    let cfg = PathBuf::from("/home/user/.justfixit/config");
    let path = cfg.join("agent.toml");

    let result = classify_event(
      &notify::EventKind::Modify(notify::event::ModifyKind::Data(
        notify::event::DataChange::Content,
      )),
      &path,
      &diag,
      &cfg,
    );
    assert!(matches!(result, Some(WatchEvent::ConfigChanged(_))));
  }

  #[test]
  fn classify_remove_event() {
    let diag = PathBuf::from("/home/user/.justfixit/diagnostics");
    let cfg = PathBuf::from("/home/user/.justfixit/config");
    let path = diag.join("old-package.jfx");

    let result = classify_event(
      &notify::EventKind::Remove(notify::event::RemoveKind::File),
      &path,
      &diag,
      &cfg,
    );
    assert!(matches!(result, Some(WatchEvent::Removed(_))));
  }

  #[test]
  fn classify_ignores_non_jfx_files_in_diagnostics() {
    let diag = PathBuf::from("/home/user/.justfixit/diagnostics");
    let cfg = PathBuf::from("/home/user/.justfixit/config");
    let path = diag.join("readme.txt");

    let result = classify_event(
      &notify::EventKind::Create(notify::event::CreateKind::File),
      &path,
      &diag,
      &cfg,
    );
    assert!(result.is_none());
  }

  #[tokio::test]
  async fn watcher_starts_and_stops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = WatchPaths {
      diagnostics_dir: dir.path().join("diag"),
      config_dir: dir.path().join("cfg"),
    };
    let watcher = FsWatcher::new(paths);
    let result = watcher.start();
    assert!(result.is_ok(), "watcher should start successfully");
    // Drop the handle to stop watching
    drop(result);
  }
}
