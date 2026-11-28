//! Tracks the last time the local `justfixit-agent` daemon was confirmed
//! alive, so `auth.rs` can avoid forcing a sign-in just because a token
//! refresh hit a transient network error while the agent (and therefore the
//! user's machine) is known-good.
//!
//! Reuses the existing liveness signal: the desktop UI already polls the
//! agent's `health` IPC method every 5s while the Dashboard is mounted
//! (`HealthStore` in `health.svelte.ts` -> `get_health` Tauri command ->
//! `AgentIpc::call("health", ...)`). We don't build a second heartbeat
//! channel — `record_agent_liveness()` is called from `commands::get_health`
//! on every successful round-trip.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const GRACE_PERIOD_DAYS: u64 = 30;

fn last_seen_path() -> Option<PathBuf> {
  dirs::home_dir().map(|h| h.join(".justfixit").join("agent_last_seen"))
}

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// Record that the agent daemon just responded to a health check.
pub fn record_agent_liveness() {
  let Some(path) = last_seen_path() else {
    return;
  };
  if let Some(dir) = path.parent() {
    let _ = crate::logging::ensure_private_dir(dir);
  }
  let _ = crate::logging::write_private_atomic(&path, now_secs().to_string().as_bytes());
}

/// True if the agent has been confirmed alive within the grace period.
pub fn agent_liveness_within_grace_period() -> bool {
  let Some(path) = last_seen_path() else {
    return false;
  };
  let Ok(content) = crate::logging::read_private_string(&path, 64) else {
    return false;
  };
  let Ok(last_seen) = content.trim().parse::<u64>() else {
    return false;
  };
  liveness_still_valid(last_seen, now_secs(), GRACE_PERIOD_DAYS)
}

/// Pure time-window check, split out so it's testable without touching disk.
fn liveness_still_valid(last_seen_secs: u64, now_secs: u64, grace_days: u64) -> bool {
  let grace_secs = grace_days.saturating_mul(24 * 60 * 60);
  now_secs.saturating_sub(last_seen_secs) <= grace_secs
}

#[cfg(test)]
mod tests {
  use super::*;

  const DAY: u64 = 24 * 60 * 60;

  #[test]
  fn within_grace_period_is_valid() {
    let now = 1_000_000_000;
    let last_seen = now - 10 * DAY;
    assert!(liveness_still_valid(last_seen, now, 30));
  }

  #[test]
  fn exactly_at_boundary_is_valid() {
    let now = 1_000_000_000;
    let last_seen = now - 30 * DAY;
    assert!(liveness_still_valid(last_seen, now, 30));
  }

  #[test]
  fn past_grace_period_is_invalid() {
    let now = 1_000_000_000;
    let last_seen = now - 31 * DAY;
    assert!(!liveness_still_valid(last_seen, now, 30));
  }

  #[test]
  fn last_seen_in_future_is_valid() {
    // Clock skew: never treat a future timestamp as stale.
    let now = 1_000_000_000;
    let last_seen = now + DAY;
    assert!(liveness_still_valid(last_seen, now, 30));
  }
}
