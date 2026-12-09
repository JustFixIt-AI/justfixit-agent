//! Global emergency halt mechanism.
//!
//! The kill switch is a belt-and-suspenders safety mechanism that immediately
//! halts all fix execution when activated. It persists state to disk so that
//! the agent respects the halt even after a restart.
//!
//! Activation triggers:
//!   - Fix failure rate > 50% in last 10 fixes
//!   - Rollback rate > 30% in last 10 fixes
//!   - Health score drops below 20 (critical)
//!   - Manual activation via API or CLI

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{error, info, warn};

const KILL_FILE_NAME: &str = "KILL_SWITCH";

#[derive(Debug, thiserror::Error)]
pub enum KillSwitchError {
  #[error("I/O error: {0}")]
  Io(#[from] std::io::Error),
}

#[derive(Clone)]
pub struct KillSwitch {
  kill_file: PathBuf,
  killed: Arc<AtomicBool>,
}

impl KillSwitch {
  pub fn new(base_dir: &Path) -> Self {
    Self {
      kill_file: base_dir.join(KILL_FILE_NAME),
      killed: Arc::new(AtomicBool::new(false)),
    }
  }

  /// Create a kill switch that shares state with another instance.
  /// Used when multiple components need to observe the same kill state.
  pub fn shared(&self) -> Self {
    Self {
      kill_file: self.kill_file.clone(),
      killed: Arc::clone(&self.killed),
    }
  }

  /// Activate the kill switch. Sets the atomic flag and writes reason + timestamp to disk.
  pub fn activate(&self, reason: &str) -> Result<(), KillSwitchError> {
    self.killed.store(true, Ordering::SeqCst);

    let timestamp = chrono::Utc::now().to_rfc3339();
    let content = format!("activated: {}\nreason: {}\n", timestamp, reason);

    if let Some(parent) = self.kill_file.parent() {
      std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&self.kill_file, content)?;

    error!(
        reason = %reason,
        kill_file = %self.kill_file.display(),
        "KILL SWITCH ACTIVATED"
    );

    Ok(())
  }

  /// Deactivate the kill switch. Clears the atomic flag and removes the kill file.
  pub fn deactivate(&self) -> Result<(), KillSwitchError> {
    self.killed.store(false, Ordering::SeqCst);

    if self.kill_file.exists() {
      std::fs::remove_file(&self.kill_file)?;
    }

    info!("kill switch deactivated");
    Ok(())
  }

  /// Check if the kill switch is active. Checks both the atomic flag and the
  /// on-disk kill file (belt + suspenders).
  pub fn is_active(&self) -> bool {
    if self.killed.load(Ordering::SeqCst) {
      return true;
    }
    if self.kill_file.exists() {
      self.killed.store(true, Ordering::SeqCst);
      return true;
    }
    false
  }

  /// Read the kill file on startup and restore the atomic flag if present.
  pub fn check_on_startup(&self) -> Result<(), KillSwitchError> {
    if self.kill_file.exists() {
      let content = std::fs::read_to_string(&self.kill_file)?;
      self.killed.store(true, Ordering::SeqCst);
      warn!(
          kill_file = %self.kill_file.display(),
          content = %content.trim(),
          "kill switch was active on startup — agent will not execute fixes"
      );
    } else {
      self.killed.store(false, Ordering::SeqCst);
    }
    Ok(())
  }

  /// Read the activation reason from the kill file, if present.
  pub fn reason(&self) -> Option<String> {
    if !self.kill_file.exists() {
      return None;
    }
    let content = std::fs::read_to_string(&self.kill_file).ok()?;
    for line in content.lines() {
      if let Some(reason) = line.strip_prefix("reason: ") {
        return Some(reason.to_string());
      }
    }
    None
  }
}

/// Evaluate recent fix outcomes and activate the kill switch if thresholds are breached.
///
/// - `outcomes`: the last N execution outcomes (most recent last)
/// - `health_score`: current system health score (0-100)
///
/// Returns `Ok(true)` if the kill switch was activated, `Ok(false)` if no trigger.
/// Returns `Err` if activation was needed but disk persistence failed — the caller
/// MUST treat this as fatal and halt the agent, because a restart would lose the
/// kill state.
pub fn evaluate_auto_trigger(
  kill_switch: &KillSwitch,
  outcomes: &[FixOutcomeSummary],
  health_score: u8,
) -> Result<bool, KillSwitchError> {
  // Critical health score threshold
  if health_score < 20 {
    let reason = format!("health score critically low: {}", health_score);
    kill_switch.activate(&reason)?;
    return Ok(true);
  }

  // Need at least some outcomes to evaluate rates
  let window = if outcomes.len() > 10 {
    &outcomes[outcomes.len() - 10..]
  } else {
    outcomes
  };

  if window.is_empty() {
    return Ok(false);
  }

  let total = window.len() as f64;
  let failures = window.iter().filter(|o| o.failed).count() as f64;
  let rollbacks = window.iter().filter(|o| o.rolled_back).count() as f64;

  let failure_rate = failures / total;
  let rollback_rate = rollbacks / total;

  if failure_rate > 0.5 {
    let reason = format!(
      "fix failure rate {:.0}% exceeds 50% threshold ({} of {} recent fixes)",
      failure_rate * 100.0,
      failures as u32,
      total as u32,
    );
    kill_switch.activate(&reason)?;
    return Ok(true);
  }

  if rollback_rate > 0.3 {
    let reason = format!(
      "rollback rate {:.0}% exceeds 30% threshold ({} of {} recent fixes)",
      rollback_rate * 100.0,
      rollbacks as u32,
      total as u32,
    );
    kill_switch.activate(&reason)?;
    return Ok(true);
  }

  Ok(false)
}

/// Minimal summary of a fix execution outcome for kill switch evaluation.
#[derive(Debug, Clone)]
pub struct FixOutcomeSummary {
  pub failed: bool,
  pub rolled_back: bool,
}

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  fn setup() -> (TempDir, KillSwitch) {
    let dir = TempDir::new().unwrap();
    let ks = KillSwitch::new(dir.path());
    (dir, ks)
  }

  #[test]
  fn activate_deactivate_roundtrip() {
    let (_dir, ks) = setup();
    assert!(!ks.is_active());

    ks.activate("test reason").unwrap();
    assert!(ks.is_active());

    ks.deactivate().unwrap();
    assert!(!ks.is_active());
  }

  #[test]
  fn is_active_checks_atomic_flag() {
    let (_dir, ks) = setup();
    ks.killed.store(true, Ordering::SeqCst);
    assert!(ks.is_active());
  }

  #[test]
  fn is_active_checks_kill_file() {
    let (_dir, ks) = setup();
    // Write kill file directly (simulating external activation)
    std::fs::write(&ks.kill_file, "activated: now\nreason: external\n").unwrap();
    assert!(ks.is_active());
    // Also sets the atomic flag
    assert!(ks.killed.load(Ordering::SeqCst));
  }

  #[test]
  fn check_on_startup_restores_state() {
    let (_dir, ks) = setup();
    std::fs::write(
      &ks.kill_file,
      "activated: 2026-01-01T00:00:00Z\nreason: prior crash\n",
    )
    .unwrap();

    ks.check_on_startup().unwrap();
    assert!(ks.killed.load(Ordering::SeqCst));
  }

  #[test]
  fn check_on_startup_clears_when_no_file() {
    let (_dir, ks) = setup();
    ks.killed.store(true, Ordering::SeqCst);

    ks.check_on_startup().unwrap();
    assert!(!ks.killed.load(Ordering::SeqCst));
  }

  #[test]
  fn reason_returns_correct_string() {
    let (_dir, ks) = setup();
    ks.activate("disk on fire").unwrap();
    assert_eq!(ks.reason(), Some("disk on fire".to_string()));
  }

  #[test]
  fn reason_returns_none_when_inactive() {
    let (_dir, ks) = setup();
    assert_eq!(ks.reason(), None);
  }

  #[test]
  fn auto_trigger_activates_on_low_health() {
    let (_dir, ks) = setup();
    let triggered = evaluate_auto_trigger(&ks, &[], 15).unwrap();
    assert!(triggered);
    assert!(ks.is_active());
  }

  #[test]
  fn auto_trigger_activates_on_high_failure_rate() {
    let (_dir, ks) = setup();
    // 6 out of 10 failed = 60% > 50% threshold
    let outcomes: Vec<FixOutcomeSummary> = (0..10)
      .map(|i| FixOutcomeSummary {
        failed: i < 6,
        rolled_back: false,
      })
      .collect();

    let triggered = evaluate_auto_trigger(&ks, &outcomes, 80).unwrap();
    assert!(triggered);
    assert!(ks.is_active());
  }

  #[test]
  fn auto_trigger_activates_on_high_rollback_rate() {
    let (_dir, ks) = setup();
    // 4 out of 10 rolled back = 40% > 30% threshold
    let outcomes: Vec<FixOutcomeSummary> = (0..10)
      .map(|i| FixOutcomeSummary {
        failed: false,
        rolled_back: i < 4,
      })
      .collect();

    let triggered = evaluate_auto_trigger(&ks, &outcomes, 80).unwrap();
    assert!(triggered);
    assert!(ks.is_active());
  }

  #[test]
  fn auto_trigger_does_not_activate_on_healthy_outcomes() {
    let (_dir, ks) = setup();
    let outcomes: Vec<FixOutcomeSummary> = (0..10)
      .map(|_| FixOutcomeSummary {
        failed: false,
        rolled_back: false,
      })
      .collect();

    let triggered = evaluate_auto_trigger(&ks, &outcomes, 80).unwrap();
    assert!(!triggered);
    assert!(!ks.is_active());
  }

  #[test]
  fn auto_trigger_handles_empty_outcomes() {
    let (_dir, ks) = setup();
    let triggered = evaluate_auto_trigger(&ks, &[], 80).unwrap();
    assert!(!triggered);
  }

  #[test]
  fn auto_trigger_returns_error_on_disk_failure() {
    // Point at a path that cannot be written to (nonexistent deep path with
    // a file as an intermediate component, so create_dir_all will fail).
    let dir = TempDir::new().unwrap();
    let blocker = dir.path().join("blocker");
    // Create a regular file where the kill switch expects a directory
    std::fs::write(&blocker, "not a directory").unwrap();
    let ks = KillSwitch::new(&blocker.join("nested"));

    let result = evaluate_auto_trigger(&ks, &[], 15);
    assert!(
      result.is_err(),
      "expected Err when disk write fails, got Ok"
    );
    // The atomic flag should still be set (in-memory activation happened)
    assert!(ks.killed.load(Ordering::SeqCst));
  }

  #[test]
  fn shared_instance_observes_activation() {
    let (_dir, ks) = setup();
    let shared = ks.shared();
    ks.activate("shared test").unwrap();
    assert!(shared.is_active());
  }

  #[test]
  fn concurrent_access_safety() {
    let (_dir, ks) = setup();
    let kill_file = ks.kill_file.clone();
    let killed = Arc::clone(&ks.killed);

    let handles: Vec<_> = (0..10)
      .map(|i| {
        let kf = kill_file.clone();
        let k = Arc::clone(&killed);
        std::thread::spawn(move || {
          let ks = KillSwitch {
            kill_file: kf,
            killed: k,
          };
          ks.activate(&format!("thread {}", i)).unwrap();
          assert!(ks.is_active());
        })
      })
      .collect();

    for h in handles {
      h.join().unwrap();
    }

    assert!(ks.killed.load(Ordering::SeqCst));
    assert!(ks.kill_file.exists());
  }
}
