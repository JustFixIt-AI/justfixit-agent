//! Guards against the "blank window" launch failure.
//!
//! Two independent defenses:
//!
//! 1. **Stale web cache after an upgrade.** WKWebView can keep a cached
//!    `index.html` that names Vite-hashed JS/CSS from the PREVIOUS build. Those
//!    files don't exist in the new bundle, no script runs, and the window stays
//!    blank with nothing in any log. `build-desktop.sh --install` always cleared
//!    this cache, but an auto-update never did. Now the shell clears it itself
//!    the first time a new version launches, before any webview exists. Only
//!    caches are removed. LocalStorage/IndexedDB (sign-in state, consent,
//!    preferences) are left alone.
//!
//! 2. **Frontend-ready watchdog.** The frontend calls `frontend_ready` as soon
//!    as it mounts. If that hasn't happened after [`READY_TIMEOUT`], the shell
//!    reloads the page once. If it still hasn't happened, it logs an ERROR,
//!    which the SentryLogger turns into an event, so a blank window is
//!    reported instead of being invisible.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::Manager;

/// How long the frontend gets to call `frontend_ready` before a reload.
pub const READY_TIMEOUT: Duration = Duration::from_secs(20);

const BUNDLE_ID: &str = "ai.justfixit.desktop";
const VERSION_MARKER: &str = "last_shell_version";

/// Cache directory names WebKit uses under the app's WebKit data dir.
/// Everything else in there (LocalStorage, IndexedDB, cookies) is kept.
const WEBKIT_CACHE_DIRS: &[&str] = &["NetworkCache", "CacheStorage", "ServiceWorkers", "Cache"];

/// Remove web caches if this is the first launch of a new shell version.
/// Returns the directories that were removed. Never fails the launch.
pub fn clear_stale_web_cache_on_upgrade() -> Vec<PathBuf> {
  let Some(home) = dirs::home_dir() else {
    return Vec::new();
  };
  clear_stale_web_cache_at(&home, env!("CARGO_PKG_VERSION"))
}

/// Testable core: `home` stands in for `$HOME`.
pub fn clear_stale_web_cache_at(home: &Path, version: &str) -> Vec<PathBuf> {
  let marker = home.join(".justfixit").join(VERSION_MARKER);
  let previous = std::fs::read_to_string(&marker).unwrap_or_default();
  if previous.trim() == version {
    return Vec::new();
  }

  let mut removed = Vec::new();
  let caches = home.join("Library").join("Caches").join(BUNDLE_ID);
  if caches.is_dir() && std::fs::remove_dir_all(&caches).is_ok() {
    removed.push(caches);
  }
  let webkit = home.join("Library").join("WebKit").join(BUNDLE_ID);
  collect_cache_dirs(&webkit, 0, &mut |dir| {
    if std::fs::remove_dir_all(dir).is_ok() {
      removed.push(dir.to_path_buf());
    }
  });

  if let Some(parent) = marker.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  let _ = std::fs::write(&marker, version);
  removed
}

fn collect_cache_dirs(dir: &Path, depth: usize, f: &mut dyn FnMut(&Path)) {
  if depth > 4 {
    return;
  }
  let Ok(entries) = std::fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let path = entry.path();
    if !path.is_dir() {
      continue;
    }
    let name = entry.file_name();
    if WEBKIT_CACHE_DIRS.iter().any(|c| name == *c) {
      f(&path);
    } else {
      collect_cache_dirs(&path, depth + 1, f);
    }
  }
}

/// Set by the `frontend_ready` command.
#[derive(Debug, Default, Clone)]
pub struct FrontendReady(pub Arc<AtomicBool>);

#[tauri::command]
#[allow(clippy::needless_pass_by_value)] // tauri::State must be taken by value
pub fn frontend_ready(state: tauri::State<'_, FrontendReady>) {
  if !state.0.swap(true, Ordering::SeqCst) {
    log::info!("[webview] frontend ready");
  }
}

/// Spawn the watchdog. Call from `setup`.
pub fn spawn_watchdog(app: &tauri::AppHandle) {
  let ready = app.state::<FrontendReady>().0.clone();
  let app = app.clone();
  tauri::async_runtime::spawn(async move {
    tokio::time::sleep(READY_TIMEOUT).await;
    if ready.load(Ordering::SeqCst) {
      return;
    }
    log::warn!(
      "[webview] frontend not ready after {}s; reloading the page once",
      READY_TIMEOUT.as_secs()
    );
    for window in app.webview_windows().values() {
      let _ = window.eval("window.location.reload()");
    }
    tokio::time::sleep(READY_TIMEOUT).await;
    if !ready.load(Ordering::SeqCst) {
      // ERROR -> Sentry event via SentryLogger (main.rs).
      log::error!(
        "[webview] blank window: frontend never became ready (waited {}s, reloaded once)",
        READY_TIMEOUT.as_secs() * 2
      );
    }
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn clears_caches_once_per_version_and_keeps_local_storage() {
    let home = tempfile::TempDir::new().unwrap();
    let h = home.path();
    let caches = h
      .join("Library/Caches")
      .join(BUNDLE_ID)
      .join("WebKit/NetworkCache");
    let webkit = h.join("Library/WebKit").join(BUNDLE_ID).join("WebsiteData");
    std::fs::create_dir_all(&caches).unwrap();
    std::fs::create_dir_all(webkit.join("CacheStorage/x")).unwrap();
    std::fs::create_dir_all(webkit.join("LocalStorage")).unwrap();
    std::fs::write(webkit.join("LocalStorage/file.localstorage"), b"keep").unwrap();

    let removed = clear_stale_web_cache_at(h, "0.1.3");
    assert_eq!(removed.len(), 2, "{removed:?}");
    assert!(!h.join("Library/Caches").join(BUNDLE_ID).exists());
    assert!(!webkit.join("CacheStorage").exists());
    assert!(webkit.join("LocalStorage/file.localstorage").exists());

    // Same version again: nothing to do.
    std::fs::create_dir_all(&caches).unwrap();
    assert!(clear_stale_web_cache_at(h, "0.1.3").is_empty());
    assert!(caches.exists());

    // Upgrade: cleared again.
    assert!(!clear_stale_web_cache_at(h, "0.1.4").is_empty());
  }
}
