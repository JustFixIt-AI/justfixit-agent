//! Process-level memory protection (RSS kill switch).
//!
//! Monitors the agent's own RSS (resident set size) and takes escalating
//! action to prevent runaway memory consumption:
//!
//!   1. Log warnings at configurable % thresholds (50%, 75%, 90%)
//!   2. Emergency model unload when RSS exceeds `warn_rss_mb`
//!   3. `process::exit(1)` when RSS exceeds `max_rss_mb` — let the
//!      service manager (launchd/systemd) restart us cleanly
//!
//! This exists because the system-wide memory guard (`llm::memory_guard`)
//! only watches available system RAM — on machines with 64GB+ RAM, the
//! agent could consume 80GB before system-wide thresholds trigger.
//!
//! The RSS monitor watches the agent's OWN footprint, not system-wide.

use crate::hardware;
use std::collections::HashSet;
use std::time::Duration;
use tracing::{error, info, warn};

/// Get the current process RSS in bytes.
///
/// Uses platform-specific APIs:
/// - macOS: `mach_task_basic_info`
/// - Linux: `/proc/self/statm`
/// - Fallback: `sysinfo` crate (works everywhere but slightly slower)
pub fn current_rss_bytes() -> u64 {
  #[cfg(target_os = "macos")]
  {
    macos_rss_bytes().unwrap_or_else(|| fallback_rss_bytes())
  }

  #[cfg(target_os = "linux")]
  {
    linux_rss_bytes().unwrap_or_else(|| fallback_rss_bytes())
  }

  #[cfg(not(any(target_os = "macos", target_os = "linux")))]
  {
    fallback_rss_bytes()
  }
}

#[cfg(target_os = "macos")]
fn macos_rss_bytes() -> Option<u64> {
  use std::mem;
  // mach_task_basic_info gives us resident_size directly
  #[allow(deprecated)] // libc::mach_task_self is deprecated in favor of mach2 crate
  unsafe {
    let task = libc::mach_task_self();
    let mut info: libc::mach_task_basic_info_data_t = mem::zeroed();
    let mut count = (mem::size_of::<libc::mach_task_basic_info_data_t>()
      / mem::size_of::<libc::natural_t>()) as libc::mach_msg_type_number_t;

    let kr = libc::task_info(
      task,
      libc::MACH_TASK_BASIC_INFO,
      &mut info as *mut _ as libc::task_info_t,
      &mut count,
    );

    if kr == libc::KERN_SUCCESS {
      Some(info.resident_size as u64)
    } else {
      None
    }
  }
}

#[cfg(target_os = "linux")]
fn linux_rss_bytes() -> Option<u64> {
  let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
  let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
  let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
  if page_size > 0 {
    Some(rss_pages * page_size as u64)
  } else {
    None
  }
}

fn fallback_rss_bytes() -> u64 {
  use sysinfo::{Pid, System};
  let pid = std::process::id();
  let mut sys = System::new();
  sys.refresh_processes(
    sysinfo::ProcessesToUpdate::Some(&[Pid::from_u32(pid)]),
    true,
  );
  sys
    .process(Pid::from_u32(pid))
    .map(|p| p.memory())
    .unwrap_or(0)
}

/// Set an OS-level RSS soft limit as a backstop.
///
/// On macOS/Linux, calls `setrlimit(RLIMIT_RSS)`. This is advisory on
/// modern kernels but provides a defense-in-depth signal.
#[cfg(unix)]
pub fn set_rss_limit(max_bytes: u64) -> Result<(), String> {
  use libc::{RLIMIT_RSS, rlimit, setrlimit};
  let limit = rlimit {
    rlim_cur: max_bytes,
    rlim_max: max_bytes,
  };
  let result = unsafe { setrlimit(RLIMIT_RSS, &limit) };
  if result == 0 {
    info!(
      max_mb = max_bytes / 1_048_576,
      "RSS soft limit set via setrlimit"
    );
    Ok(())
  } else {
    let err = std::io::Error::last_os_error();
    warn!(error = %err, "setrlimit(RLIMIT_RSS) failed (non-fatal)");
    Err(err.to_string())
  }
}

#[cfg(not(unix))]
pub fn set_rss_limit(_max_bytes: u64) -> Result<(), String> {
  info!("setrlimit not available on this platform");
  Ok(())
}

/// RSS pressure level — drives escalating responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RssPressure {
  Normal,
  Warning,
  Critical,
}

/// Classify current RSS against configured thresholds.
pub fn classify_rss(rss_mb: u64, warn_mb: u64, max_mb: u64) -> RssPressure {
  if max_mb > 0 && rss_mb >= max_mb {
    RssPressure::Critical
  } else if warn_mb > 0 && rss_mb >= warn_mb {
    RssPressure::Warning
  } else {
    RssPressure::Normal
  }
}

/// Handle returned by `spawn_monitor` to control the background task.
pub struct RssGuard {
  pub task_handle: tokio::task::JoinHandle<()>,
}

/// Callback trait for the RSS monitor to request emergency actions.
pub trait RssCallback: Send + Sync + 'static {
  /// Called when RSS exceeds warn threshold — should unload models.
  fn emergency_unload(&self);
}

/// Spawn the RSS monitoring background task.
///
/// Returns an `RssGuard` whose `task_handle` can be aborted on shutdown.
///
/// When RSS exceeds `max_rss_mb`, the process exits with code 1.
/// When RSS exceeds `warn_rss_mb`, the callback's `emergency_unload` is invoked.
pub fn spawn_monitor<C: RssCallback>(callback: C) -> RssGuard {
  let cfg = hardware::config();
  let max_rss_mb = cfg.memory_protection.max_rss_mb;
  let warn_rss_mb = cfg.memory_protection.warn_rss_mb;
  let poll_interval = Duration::from_secs(cfg.memory_protection.poll_interval_secs);
  let log_thresholds: Vec<u8> = cfg.memory_protection.log_at_percent.clone();

  // Set OS-level RSS limit as defense-in-depth
  if max_rss_mb > 0 {
    let _ = set_rss_limit(max_rss_mb * 1_048_576);
  }

  let handle = tokio::spawn(async move {
    let mut interval = tokio::time::interval(poll_interval);
    interval.tick().await; // skip first immediate tick

    let mut logged_thresholds: HashSet<u8> = HashSet::new();
    let mut warned = false;

    loop {
      interval.tick().await;

      let rss_bytes = current_rss_bytes();
      let rss_mb = rss_bytes / 1_048_576;

      let pressure = classify_rss(rss_mb, warn_rss_mb, max_rss_mb);

      // Log at percentage thresholds (once per threshold)
      if max_rss_mb > 0 {
        let pct = ((rss_mb as f64 / max_rss_mb as f64) * 100.0) as u8;
        for &threshold in &log_thresholds {
          if pct >= threshold && !logged_thresholds.contains(&threshold) {
            warn!(
              rss_mb,
              max_rss_mb,
              percent = pct,
              "agent RSS at {}% of limit",
              threshold
            );
            logged_thresholds.insert(threshold);
          }
        }
      }

      match pressure {
        RssPressure::Normal => {
          // Reset warning state if we dropped back below warn threshold
          if warned {
            info!(rss_mb, "RSS dropped below warning threshold");
            warned = false;
          }
        }
        RssPressure::Warning => {
          if !warned {
            warn!(
              rss_mb,
              warn_rss_mb, "RSS exceeds warning threshold — requesting emergency model unload"
            );
            callback.emergency_unload();
            warned = true;
          }
        }
        RssPressure::Critical => {
          error!(
            rss_mb,
            max_rss_mb, "RSS EXCEEDS HARD LIMIT — terminating to protect user's system"
          );

          // Flush logs before exit
          tokio::time::sleep(Duration::from_millis(100)).await;
          std::process::exit(1);
        }
      }
    }
  });

  RssGuard {
    task_handle: handle,
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn current_rss_is_nonzero() {
    let rss = current_rss_bytes();
    assert!(rss > 0, "process RSS should be non-zero, got {}", rss);
  }

  #[test]
  fn current_rss_is_reasonable() {
    let rss_mb = current_rss_bytes() / 1_048_576;
    // Test process should be under 2GB
    assert!(
      rss_mb < 2000,
      "test RSS {} MB seems unreasonably high",
      rss_mb
    );
  }

  #[test]
  fn classify_normal() {
    assert_eq!(classify_rss(500, 2048, 4096), RssPressure::Normal);
  }

  #[test]
  fn classify_warning() {
    assert_eq!(classify_rss(2048, 2048, 4096), RssPressure::Warning);
    assert_eq!(classify_rss(3000, 2048, 4096), RssPressure::Warning);
  }

  #[test]
  fn classify_critical() {
    assert_eq!(classify_rss(4096, 2048, 4096), RssPressure::Critical);
    assert_eq!(classify_rss(5000, 2048, 4096), RssPressure::Critical);
  }

  #[test]
  fn classify_disabled_max() {
    // max_rss_mb = 0 disables kill switch
    assert_eq!(classify_rss(99999, 2048, 0), RssPressure::Warning);
  }

  #[test]
  fn classify_disabled_warn() {
    // warn_rss_mb = 0 disables warning
    assert_eq!(classify_rss(3000, 0, 4096), RssPressure::Normal);
  }

  #[test]
  fn classify_both_disabled() {
    assert_eq!(classify_rss(99999, 0, 0), RssPressure::Normal);
  }

  #[test]
  fn classify_boundary_exact_max() {
    assert_eq!(classify_rss(4096, 2048, 4096), RssPressure::Critical);
  }

  #[test]
  fn classify_boundary_just_below_max() {
    assert_eq!(classify_rss(4095, 2048, 4096), RssPressure::Warning);
  }

  #[test]
  fn classify_boundary_exact_warn() {
    assert_eq!(classify_rss(2048, 2048, 4096), RssPressure::Warning);
  }

  #[test]
  fn classify_boundary_just_below_warn() {
    assert_eq!(classify_rss(2047, 2048, 4096), RssPressure::Normal);
  }

  #[cfg(unix)]
  #[test]
  fn set_rss_limit_does_not_panic() {
    // setrlimit(RLIMIT_RSS) is advisory and may return EINVAL on macOS.
    // We just verify it doesn't panic — the result is logged, not fatal.
    let _ = set_rss_limit(8 * 1024 * 1024 * 1024); // 8GB
  }

  #[test]
  fn fallback_rss_works() {
    let rss = fallback_rss_bytes();
    assert!(rss > 0, "fallback RSS should be non-zero");
  }

  struct MockCallback {
    unloaded: std::sync::Arc<std::sync::atomic::AtomicBool>,
  }

  impl RssCallback for MockCallback {
    fn emergency_unload(&self) {
      self
        .unloaded
        .store(true, std::sync::atomic::Ordering::SeqCst);
    }
  }

  #[tokio::test]
  async fn spawn_monitor_starts() {
    let unloaded = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cb = MockCallback {
      unloaded: unloaded.clone(),
    };
    let guard = spawn_monitor(cb);
    // Should start without panicking
    tokio::time::sleep(Duration::from_millis(50)).await;
    guard.task_handle.abort();
  }

  #[test]
  fn rss_pressure_equality() {
    assert_eq!(RssPressure::Normal, RssPressure::Normal);
    assert_ne!(RssPressure::Normal, RssPressure::Warning);
    assert_ne!(RssPressure::Warning, RssPressure::Critical);
  }

  #[test]
  fn default_config_values() {
    let cfg = hardware::MemoryProtectionConfig::default();
    assert_eq!(cfg.max_rss_mb, 4096);
    assert_eq!(cfg.warn_rss_mb, 2048);
    assert_eq!(cfg.poll_interval_secs, 10);
    assert_eq!(cfg.log_at_percent, vec![50, 75, 90]);
  }
}
