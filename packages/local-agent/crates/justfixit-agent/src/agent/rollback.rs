//! Auto-rollback on health degradation.
//!
//! After a fix is applied the agent monitors system health for a configurable
//! window (default 5 minutes). If the health score drops below a threshold
//! relative to the pre-fix baseline, an automatic rollback is triggered.

use crate::HealthScore;
use crate::agent::health;
use crate::agent::snapshot::{self, SnapshotHandle};
use std::time::Duration;
use tracing::{debug, error, info, instrument, warn};

/// Default post-fix monitoring duration.
pub const POST_FIX_MONITOR_DURATION: Duration = Duration::from_secs(300); // 5 minutes

/// How often to check health during post-fix monitoring.
pub const POST_FIX_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum acceptable health degradation (points) before auto-rollback.
pub const MAX_HEALTH_DEGRADATION: u8 = 15;

/// Result of post-fix monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostFixResult {
  /// Health remained stable — fix is considered successful.
  Stable,
  /// Health degraded and rollback was triggered.
  RolledBack,
  /// Health degraded but rollback failed.
  RollbackFailed(String),
}

/// Monitor system health after a fix and auto-rollback if degradation exceeds
/// the threshold.
///
/// # Arguments
/// * `snapshot_handle` — the snapshot to rollback to if needed
/// * `baseline_score` — the health score recorded before the fix was applied
/// * `duration` — how long to monitor (defaults to 5 minutes)
/// * `check_interval` — how often to sample (defaults to 30 seconds)
/// * `changed_paths` — absolute file paths modified during fix execution
#[instrument(
    skip(snapshot_handle, changed_paths),
    fields(
        snapshot_id = %snapshot_handle.info.id,
        baseline = baseline_score.value(),
    )
)]
pub async fn monitor_and_rollback(
  snapshot_handle: &SnapshotHandle,
  baseline_score: HealthScore,
  duration: Option<Duration>,
  check_interval: Option<Duration>,
  changed_paths: &[String],
) -> PostFixResult {
  let duration = duration.unwrap_or(POST_FIX_MONITOR_DURATION);
  let interval = check_interval.unwrap_or(POST_FIX_CHECK_INTERVAL);

  info!(
    baseline = baseline_score.value(),
    duration_secs = duration.as_secs(),
    "starting post-fix health monitoring"
  );
  debug!(
    check_interval_secs = interval.as_secs(),
    max_degradation = MAX_HEALTH_DEGRADATION,
    "monitoring parameters"
  );

  let start = tokio::time::Instant::now();

  while start.elapsed() < duration {
    tokio::time::sleep(interval).await;

    // Fresh, not the shared snapshot: this decides whether to roll back a fix.
    let current_score = match crate::agent::diagnostics::collect_system_state().await {
      Ok(state) => health::compute_health_score(&state),
      Err(e) => {
        warn!(error = %e, "failed to collect health during post-fix monitor");
        continue;
      }
    };

    let degradation = baseline_score.value().saturating_sub(current_score.value());

    info!(
      current = current_score.value(),
      baseline = baseline_score.value(),
      degradation,
      elapsed_secs = start.elapsed().as_secs(),
      "post-fix health check"
    );

    if degradation > MAX_HEALTH_DEGRADATION {
      warn!(
        degradation,
        threshold = MAX_HEALTH_DEGRADATION,
        "health degradation exceeds threshold — triggering rollback"
      );

      match snapshot::rollback(snapshot_handle, changed_paths).await {
        Ok(()) => {
          info!("auto-rollback completed successfully");
          return PostFixResult::RolledBack;
        }
        Err(e) => {
          error!(error = %e, "auto-rollback failed");
          return PostFixResult::RollbackFailed(e.to_string());
        }
      }
    }
  }

  info!(
    duration_secs = duration.as_secs(),
    "post-fix monitoring complete — system healthy"
  );
  PostFixResult::Stable
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn post_fix_result_equality() {
    assert_eq!(PostFixResult::Stable, PostFixResult::Stable);
    assert_eq!(PostFixResult::RolledBack, PostFixResult::RolledBack);
    assert_ne!(PostFixResult::Stable, PostFixResult::RolledBack);
  }
}
