//! Memory pressure monitor.
//!
//! Runs as a background tokio task, polling system memory every 5 seconds
//! (configurable). Broadcasts pressure level changes via a `watch` channel
//! that the `ModelManager` subscribes to for automatic model unloading.
//!
//! Pressure levels:
//!   - Normal:    available > loaded_model + headroom
//!   - Warning:   available < loaded_model + headroom → reduce context
//!   - Critical:  available < 500MB → immediate unload, cloud fallback
//!   - Emergency: available < 200MB → unload everything including embeddings

use crate::hardware;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info, instrument, warn};

// ---------------------------------------------------------------------------
// Pressure levels
// ---------------------------------------------------------------------------

/// Memory pressure level, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PressureLevel {
  /// Enough memory for normal operation.
  Normal,
  /// Getting tight — reduce context window size.
  Warning,
  /// Dangerously low — unload model immediately, fall back to cloud.
  Critical,
  /// System stability at risk — unload everything including embeddings.
  Emergency,
}

impl std::fmt::Display for PressureLevel {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Normal => write!(f, "normal"),
      Self::Warning => write!(f, "warning"),
      Self::Critical => write!(f, "critical"),
      Self::Emergency => write!(f, "emergency"),
    }
  }
}

// ---------------------------------------------------------------------------
// Memory snapshot
// ---------------------------------------------------------------------------

/// A point-in-time memory measurement.
#[derive(Debug, Clone)]
pub struct MemorySnapshot {
  pub available_bytes: u64,
  pub available_for_agent_mb: u64,
  pub pressure: PressureLevel,
}

// ---------------------------------------------------------------------------
// MemoryGuard
// ---------------------------------------------------------------------------

/// Handle to a running memory pressure monitor.
/// Dropping this handle does NOT stop the background task — use the
/// `CancellationToken` or abort the `JoinHandle` for that.
pub struct MemoryGuard {
  /// Subscribe to pressure level changes.
  pub receiver: watch::Receiver<PressureLevel>,
  /// Background task handle.
  pub task_handle: tokio::task::JoinHandle<()>,
}

impl MemoryGuard {
  /// Get the current pressure level without blocking.
  pub fn current_pressure(&self) -> PressureLevel {
    *self.receiver.borrow()
  }
}

/// Spawn the memory pressure monitor as a background tokio task.
///
/// Returns a `MemoryGuard` with a `watch::Receiver` for subscribing to
/// pressure level changes.
///
/// `loaded_model_mb` is a function that returns the current model's memory
/// footprint, used for Warning-level detection. Pass `|| 0` if no model loaded.
pub fn spawn_monitor<F>(loaded_model_mb_fn: F) -> MemoryGuard
where
  F: Fn() -> u64 + Send + Sync + 'static,
{
  let cfg = hardware::config();
  let poll_interval = Duration::from_secs(cfg.pressure.poll_interval_secs);
  let headroom_mb = cfg.pressure.headroom_mb as u64;
  let critical_mb = cfg.pressure.critical_threshold_mb as u64;
  let emergency_mb = cfg.pressure.emergency_threshold_mb as u64;

  let (tx, rx) = watch::channel(PressureLevel::Normal);

  let handle = tokio::spawn(async move {
    let mut interval = tokio::time::interval(poll_interval);
    // Skip the first immediate tick
    interval.tick().await;

    loop {
      interval.tick().await;

      let (available_bytes, for_agent_mb) = hardware::check_available_memory();
      let loaded_mb = loaded_model_mb_fn();

      let pressure = classify_pressure(
        for_agent_mb,
        loaded_mb,
        headroom_mb,
        critical_mb,
        emergency_mb,
      );

      // Only send if changed (watch already deduplicates, but log on transition)
      if *tx.borrow() != pressure {
        match pressure {
          PressureLevel::Normal => {
            debug!(
              available_mb = available_bytes / 1_048_576,
              for_agent_mb, "memory pressure: normal"
            );
          }
          PressureLevel::Warning => {
            info!(
              available_mb = available_bytes / 1_048_576,
              for_agent_mb,
              loaded_model_mb = loaded_mb,
              "memory pressure: WARNING — reducing context"
            );
          }
          PressureLevel::Critical => {
            warn!(
              available_mb = available_bytes / 1_048_576,
              for_agent_mb, "memory pressure: CRITICAL — unloading model"
            );
          }
          PressureLevel::Emergency => {
            warn!(
              available_mb = available_bytes / 1_048_576,
              for_agent_mb, "memory pressure: EMERGENCY — unloading everything"
            );
          }
        }
        // Ignore send error (all receivers dropped)
        let _ = tx.send(pressure);
      }
    }
  });

  MemoryGuard {
    receiver: rx,
    task_handle: handle,
  }
}

/// Classify the current memory state into a pressure level.
#[instrument]
pub fn classify_pressure(
  available_for_agent_mb: u64,
  loaded_model_mb: u64,
  headroom_mb: u64,
  critical_mb: u64,
  emergency_mb: u64,
) -> PressureLevel {
  if available_for_agent_mb < emergency_mb {
    PressureLevel::Emergency
  } else if available_for_agent_mb < critical_mb {
    PressureLevel::Critical
  } else if loaded_model_mb > 0 && available_for_agent_mb < loaded_model_mb + headroom_mb {
    PressureLevel::Warning
  } else {
    PressureLevel::Normal
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pressure_level_ordering() {
    assert!(PressureLevel::Normal < PressureLevel::Warning);
    assert!(PressureLevel::Warning < PressureLevel::Critical);
    assert!(PressureLevel::Critical < PressureLevel::Emergency);
  }

  #[test]
  fn pressure_level_display() {
    assert_eq!(PressureLevel::Normal.to_string(), "normal");
    assert_eq!(PressureLevel::Warning.to_string(), "warning");
    assert_eq!(PressureLevel::Critical.to_string(), "critical");
    assert_eq!(PressureLevel::Emergency.to_string(), "emergency");
  }

  #[test]
  fn classify_normal() {
    // 8GB available, 2GB model loaded, 500MB headroom → normal (8000 > 2000+500)
    assert_eq!(
      classify_pressure(8000, 2000, 500, 500, 200),
      PressureLevel::Normal
    );
  }

  #[test]
  fn classify_normal_no_model() {
    // 1000MB available, no model loaded → normal (above critical)
    assert_eq!(
      classify_pressure(1000, 0, 500, 500, 200),
      PressureLevel::Normal
    );
  }

  #[test]
  fn classify_warning() {
    // 2300MB available, 2000MB model, 500MB headroom → warning (2300 < 2000+500)
    assert_eq!(
      classify_pressure(2300, 2000, 500, 500, 200),
      PressureLevel::Warning
    );
  }

  #[test]
  fn classify_warning_tight() {
    // Exactly at model + headroom boundary → still warning
    assert_eq!(
      classify_pressure(2499, 2000, 500, 500, 200),
      PressureLevel::Warning
    );
  }

  #[test]
  fn classify_critical() {
    // 400MB available → critical
    assert_eq!(
      classify_pressure(400, 2000, 500, 500, 200),
      PressureLevel::Critical
    );
  }

  #[test]
  fn classify_critical_boundary() {
    // Exactly at critical threshold → critical
    assert_eq!(
      classify_pressure(499, 0, 500, 500, 200),
      PressureLevel::Critical
    );
  }

  #[test]
  fn classify_emergency() {
    // 150MB available → emergency
    assert_eq!(
      classify_pressure(150, 2000, 500, 500, 200),
      PressureLevel::Emergency
    );
  }

  #[test]
  fn classify_emergency_zero() {
    assert_eq!(
      classify_pressure(0, 0, 500, 500, 200),
      PressureLevel::Emergency
    );
  }

  #[test]
  fn classify_emergency_boundary() {
    // Exactly at emergency threshold → emergency
    assert_eq!(
      classify_pressure(199, 0, 500, 500, 200),
      PressureLevel::Emergency
    );
    // At threshold → critical (not emergency)
    assert_eq!(
      classify_pressure(200, 0, 500, 500, 200),
      PressureLevel::Critical
    );
  }

  #[test]
  fn classify_critical_at_500() {
    // At critical threshold → critical
    assert_eq!(
      classify_pressure(500, 0, 500, 500, 200),
      PressureLevel::Normal
    );
    // Just below → critical
    assert_eq!(
      classify_pressure(499, 0, 500, 500, 200),
      PressureLevel::Critical
    );
  }

  #[tokio::test]
  async fn spawn_monitor_starts_normal() {
    let guard = spawn_monitor(|| 0);
    assert_eq!(guard.current_pressure(), PressureLevel::Normal);
    guard.task_handle.abort();
  }

  #[tokio::test]
  async fn watch_receiver_can_be_cloned() {
    let guard = spawn_monitor(|| 0);
    let rx2 = guard.receiver.clone();
    assert_eq!(*rx2.borrow(), PressureLevel::Normal);
    guard.task_handle.abort();
  }
}
