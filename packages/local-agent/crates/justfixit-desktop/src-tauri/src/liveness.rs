//! Tracks the last time the local `justfixit-agent` daemon was confirmed
//! alive (diagnostics only). It is NOT used to extend the offline sign-in
//! grace: that window is measured from the last server-confirmed auth in
//! `auth.rs` (BUG-017).
//!
//! Reuses the existing liveness signal: the desktop UI already polls the
//! agent's `health` IPC method every 5s while the Dashboard is mounted
//! (`HealthStore` in `health.svelte.ts` -> `get_health` Tauri command ->
//! `AgentIpc::call("health", ...)`). We don't build a second heartbeat
//! channel — `record_agent_liveness()` is called from `commands::get_health`
//! on every successful round-trip.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Offline auth grace window, reused by `auth.rs` (measured from the last
/// server-confirmed auth, not from agent liveness).
pub(crate) const GRACE_PERIOD_DAYS: u64 = 30;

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

// NOTE (BUG-017): `agent_last_seen` is no longer an auth signal. It is
// rewritten on every local health ping and is user-writable, so it must never
// extend the offline sign-in grace. `auth.rs` measures grace from the token's
// `last_auth_confirmed_at` instead.

/// Pure time-window check, split out so it's testable without touching disk.
pub(crate) fn liveness_still_valid(last_seen_secs: u64, now_secs: u64, grace_days: u64) -> bool {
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
