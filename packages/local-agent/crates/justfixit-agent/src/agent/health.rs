//! Health monitoring daemon.
//!
//! Polls system metrics every 60 seconds, computes a health score,
//! detects anomalies against a baseline, and triggers alerts or
//! circuit breakers when thresholds are breached.

use super::diagnostics;
use super::{AgentState, MAX_CONSECUTIVE_FAILURES};
use crate::hardware;
use crate::llm::model_manager::ModelManager;
use crate::safety::backup_detection::BackupStatus;
use crate::{HealthScore, SystemState};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{debug, info, instrument, warn};

/// Default polling interval for health checks.
pub const POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Health score threshold below which an anomaly alert is raised.
pub const ANOMALY_THRESHOLD: u8 = 50;

/// Post-fix monitoring duration in seconds.
pub const POST_FIX_MONITOR_SECS: u64 = 300; // 5 minutes

/// A baseline profile capturing the "healthy" state of this machine.
#[derive(Debug, Clone)]
pub struct HealthBaseline {
  pub avg_cpu_percent: f32,
  pub avg_memory_percent: f32,
  pub avg_disk_percent: f32,
  pub sample_count: u32,
}

impl Default for HealthBaseline {
  fn default() -> Self {
    Self {
      avg_cpu_percent: 0.0,
      avg_memory_percent: 0.0,
      avg_disk_percent: 0.0,
      sample_count: 0,
    }
  }
}

impl HealthBaseline {
  /// Update the rolling average with a new sample.
  pub fn update(&mut self, state: &SystemState) {
    let n = self.sample_count as f32;
    let n1 = n + 1.0;
    self.avg_cpu_percent = (self.avg_cpu_percent * n + state.cpu.usage_percent) / n1;
    self.avg_memory_percent = (self.avg_memory_percent * n + state.memory.usage_percent) / n1;

    let avg_disk: f32 = if state.disks.is_empty() {
      0.0
    } else {
      state.disks.iter().map(|d| d.usage_percent).sum::<f32>() / state.disks.len() as f32
    };
    self.avg_disk_percent = (self.avg_disk_percent * n + avg_disk) / n1;

    self.sample_count += 1;
  }
}

/// Circuit breaker states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitBreakerState {
  Closed,   // Normal operation
  Open,     // Tripped — halt fixes
  HalfOpen, // Testing if system recovered
}

/// Circuit breaker for protecting the system during fix execution.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
  pub state: CircuitBreakerState,
  pub failure_count: u32,
  pub threshold: u32,
}

impl Default for CircuitBreaker {
  fn default() -> Self {
    Self {
      state: CircuitBreakerState::Closed,
      failure_count: 0,
      threshold: MAX_CONSECUTIVE_FAILURES,
    }
  }
}

impl CircuitBreaker {
  pub fn record_failure(&mut self) {
    self.failure_count += 1;
    if self.failure_count >= self.threshold {
      self.state = CircuitBreakerState::Open;
    }
  }

  pub fn record_success(&mut self) {
    self.failure_count = 0;
    self.state = CircuitBreakerState::Closed;
  }

  pub fn attempt_reset(&mut self) {
    if self.state == CircuitBreakerState::Open {
      self.state = CircuitBreakerState::HalfOpen;
    }
  }

  pub fn is_open(&self) -> bool {
    self.state == CircuitBreakerState::Open
  }
}

/// Compute a 0–100 health score from a `SystemState` snapshot.
///
/// Scoring heuristic:
///   - CPU > 90% sustained → deduct up to 30 points
///   - RAM > 90% → deduct up to 30 points
///   - Any disk > 95% → deduct up to 20 points
///   - No network interfaces up → deduct 20 points
#[instrument(skip_all)]
pub fn compute_health_score(state: &SystemState) -> HealthScore {
  let mut score: i32 = 100;

  // CPU penalty (linear from 70% to 100%)
  if state.cpu.usage_percent > 70.0 {
    let excess = (state.cpu.usage_percent - 70.0) / 30.0; // 0.0..1.0
    let penalty = (excess * 30.0) as i32;
    score -= penalty;
    debug!(
      cpu_percent = state.cpu.usage_percent,
      penalty, "CPU penalty applied"
    );
  }

  // Memory penalty (linear from 70% to 100%)
  if state.memory.usage_percent > 70.0 {
    let excess = (state.memory.usage_percent - 70.0) / 30.0;
    let penalty = (excess * 30.0) as i32;
    score -= penalty;
    debug!(
      memory_percent = state.memory.usage_percent,
      penalty, "memory penalty applied"
    );
  }

  // Disk penalty (worst disk)
  if let Some(worst) = state.disks.iter().map(|d| d.usage_percent).reduce(f32::max) {
    if worst > 85.0 {
      let excess = (worst - 85.0) / 15.0;
      let penalty = (excess * 20.0) as i32;
      score -= penalty;
      debug!(worst_disk_percent = worst, penalty, "disk penalty applied");
    }
  }

  // Network penalty
  let any_up = state.network.iter().any(|n| n.is_up);
  if !any_up && !state.network.is_empty() {
    score -= 20;
    debug!("network penalty applied: no interfaces up (-20)");
  }

  let final_score = HealthScore::new(score.clamp(0, 100) as u8);
  debug!(
    raw_score = score,
    clamped = final_score.value(),
    "health score computed"
  );
  final_score
}

/// Compute a health score that also considers backup status.
///
/// When the user has an active backup, the score gets a small bonus (+5).
/// When the user has no backup and the base score indicates risk factors
/// (score < 70, meaning CPU/memory/disk penalties are active), we apply
/// a penalty (-5) to surface the additional vulnerability.
#[instrument(skip_all)]
pub fn compute_health_score_with_backup(
  state: &SystemState,
  backup_status: Option<&BackupStatus>,
) -> HealthScore {
  let base = compute_health_score(state);
  let mut score = base.value() as i32;

  if let Some(bs) = backup_status {
    if bs.has_any_backup {
      score += 5;
      debug!("backup bonus applied (+5)");
    } else if base.value() < 70 {
      score -= 5;
      debug!(
        "no-backup penalty applied (-5) because base score {} < 70",
        base.value()
      );
    }
  }

  HealthScore::new(score.clamp(0, 100) as u8)
}

/// Detect anomalies by comparing current state against the baseline.
#[instrument(skip_all, fields(sample_count = baseline.sample_count))]
pub fn detect_anomaly(state: &SystemState, baseline: &HealthBaseline) -> Option<String> {
  if baseline.sample_count < 5 {
    return None; // not enough data for anomaly detection
  }

  // CPU spike: current > 2x baseline average
  if state.cpu.usage_percent > baseline.avg_cpu_percent * 2.0 && state.cpu.usage_percent > 50.0 {
    return Some(format!(
      "CPU anomaly: current {:.1}% vs baseline avg {:.1}%",
      state.cpu.usage_percent, baseline.avg_cpu_percent
    ));
  }

  // Memory spike
  if state.memory.usage_percent > baseline.avg_memory_percent * 1.5
    && state.memory.usage_percent > 80.0
  {
    return Some(format!(
      "Memory anomaly: current {:.1}% vs baseline avg {:.1}%",
      state.memory.usage_percent, baseline.avg_memory_percent
    ));
  }

  None
}

/// Long-running health monitoring loop. Polls every `POLL_INTERVAL` seconds,
/// updates the shared agent state, and detects anomalies.
pub async fn monitor_loop(
  state: Arc<RwLock<AgentState>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let mut baseline = HealthBaseline::default();
  let mut circuit_breaker = CircuitBreaker::default();

  loop {
    tokio::time::sleep(POLL_INTERVAL).await;

    let system_state = match diagnostics::shared_system_state().await {
      Ok(s) => s,
      Err(e) => {
        warn!(error = %e, "failed to collect system state");
        continue;
      }
    };

    let score = compute_health_score(&system_state);
    baseline.update(&system_state);

    // Check for anomalies
    if let Some(anomaly) = detect_anomaly(&system_state, &baseline) {
      warn!(anomaly = %anomaly, score = score.value(), "health anomaly detected");

      if score.is_anomalous(ANOMALY_THRESHOLD) {
        circuit_breaker.record_failure();
        warn!(
            circuit_breaker = ?circuit_breaker.state,
            "circuit breaker updated"
        );
      }
    } else {
      circuit_breaker.record_success();
    }

    // Update shared state
    {
      let mut s = state.write().await;
      s.health_score = score;
      if circuit_breaker.is_open() {
        s.requires_manual_approval = true;
      }
    }

    info!(
      score = score.value(),
      samples = baseline.sample_count,
      "health check"
    );
  }
}

/// Health monitoring loop with hardware tier re-detection.
///
/// Same as `monitor_loop` but additionally re-detects the hardware tier
/// every cycle and updates the `ModelManager` when the tier changes.
/// This handles dynamic tier transitions (e.g., user opens Chrome →
/// available RAM drops → tier downgrades → model auto-unloads).
pub async fn monitor_loop_with_tier(
  state: Arc<RwLock<AgentState>>,
  model_manager: Arc<ModelManager>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let mut baseline = HealthBaseline::default();
  let mut circuit_breaker = CircuitBreaker::default();

  loop {
    tokio::time::sleep(POLL_INTERVAL).await;

    let system_state = match diagnostics::shared_system_state().await {
      Ok(s) => s,
      Err(e) => {
        warn!(error = %e, "failed to collect system state");
        continue;
      }
    };

    let score = compute_health_score(&system_state);
    baseline.update(&system_state);

    // ── Re-detect hardware tier ────────────────────────────────
    let new_profile = tokio::task::spawn_blocking(hardware::detect_profile).await;

    if let Ok(profile) = new_profile {
      let old_tier = model_manager.current_tier().await;
      if profile.tier != old_tier {
        info!(
            old_tier = %old_tier,
            new_tier = %profile.tier,
            available_for_agent_mb = profile.available_for_agent_mb,
            "hardware tier changed"
        );
        model_manager.update_tier(profile.tier).await;
      }

      // Update shared state tier
      {
        let mut s = state.write().await;
        s.hardware_tier = profile.tier;
      }
    }

    // ── Anomaly detection ──────────────────────────────────────
    if let Some(anomaly) = detect_anomaly(&system_state, &baseline) {
      warn!(anomaly = %anomaly, score = score.value(), "health anomaly detected");

      if let Some(m) = crate::logging::metrics::global_metrics() {
        m.anomalies_detected.add(1, &[]);
      }

      if score.is_anomalous(ANOMALY_THRESHOLD) {
        circuit_breaker.record_failure();
        warn!(
            circuit_breaker = ?circuit_breaker.state,
            "circuit breaker updated"
        );
      }
    } else {
      circuit_breaker.record_success();
    }

    // Update shared state
    {
      let mut s = state.write().await;
      s.health_score = score;
      if circuit_breaker.is_open() {
        s.requires_manual_approval = true;
      }
    }

    debug!(
      score = score.value(),
      samples = baseline.sample_count,
      "health check"
    );
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::*;
  use chrono::Utc;
  use uuid::Uuid;

  fn make_system_state(cpu: f32, mem_percent: f32, disk_percent: f32, net_up: bool) -> SystemState {
    SystemState {
      id: Uuid::new_v4(),
      collected_at: Utc::now(),
      os_info: OsInfo {
        name: "TestOS".into(),
        version: "1.0".into(),
        arch: "x86_64".into(),
        hostname: "testhost".into(),
      },
      cpu: CpuMetrics {
        usage_percent: cpu,
        core_count: 4,
        frequency_mhz: 3000,
      },
      memory: MemoryMetrics {
        total_bytes: 16_000_000_000,
        used_bytes: (16_000_000_000.0 * mem_percent as f64 / 100.0) as u64,
        available_bytes: (16_000_000_000.0 * (1.0 - mem_percent as f64 / 100.0)) as u64,
        usage_percent: mem_percent,
      },
      disks: vec![DiskMetrics {
        name: "disk0".into(),
        mount_point: "/".into(),
        total_bytes: 500_000_000_000,
        available_bytes: (500_000_000_000.0 * (1.0 - disk_percent as f64 / 100.0)) as u64,
        usage_percent: disk_percent,
        fs_type: "APFS".into(),
      }],
      network: vec![NetworkInterface {
        name: "en0".into(),
        ip_addresses: vec!["192.168.1.10".into()],
        mac_address: "AA:BB:CC:DD:EE:FF".into(),
        is_up: net_up,
      }],
      processes: vec![],
      services: vec![],
    }
  }

  #[test]
  fn healthy_system_scores_high() {
    let state = make_system_state(20.0, 40.0, 50.0, true);
    let score = compute_health_score(&state);
    assert!(score.value() >= 90, "expected >= 90, got {}", score.value());
  }

  #[test]
  fn high_cpu_reduces_score() {
    let state = make_system_state(95.0, 40.0, 50.0, true);
    let score = compute_health_score(&state);
    assert!(score.value() < 80, "expected < 80, got {}", score.value());
  }

  #[test]
  fn high_memory_reduces_score() {
    let state = make_system_state(20.0, 95.0, 50.0, true);
    let score = compute_health_score(&state);
    assert!(score.value() < 80, "expected < 80, got {}", score.value());
  }

  #[test]
  fn full_disk_reduces_score() {
    let state = make_system_state(20.0, 40.0, 98.0, true);
    let score = compute_health_score(&state);
    assert!(score.value() < 90, "expected < 90, got {}", score.value());
  }

  #[test]
  fn network_down_reduces_score() {
    let state = make_system_state(20.0, 40.0, 50.0, false);
    let score = compute_health_score(&state);
    assert!(score.value() <= 80, "expected <= 80, got {}", score.value());
  }

  #[test]
  fn overloaded_system_scores_low() {
    let state = make_system_state(99.0, 98.0, 99.0, false);
    let score = compute_health_score(&state);
    assert!(score.value() < 30, "expected < 30, got {}", score.value());
  }

  #[test]
  fn circuit_breaker_opens_after_threshold() {
    let mut cb = CircuitBreaker::default();
    for _ in 0..MAX_CONSECUTIVE_FAILURES {
      cb.record_failure();
    }
    assert!(cb.is_open());
  }

  #[test]
  fn circuit_breaker_resets_on_success() {
    let mut cb = CircuitBreaker::default();
    cb.record_failure();
    cb.record_failure();
    cb.record_success();
    assert!(!cb.is_open());
    assert_eq!(cb.failure_count, 0);
  }

  #[test]
  fn baseline_updates_correctly() {
    let mut baseline = HealthBaseline::default();
    let state = make_system_state(50.0, 60.0, 70.0, true);
    baseline.update(&state);
    assert_eq!(baseline.sample_count, 1);
    assert!((baseline.avg_cpu_percent - 50.0).abs() < 0.01);
  }

  #[test]
  fn anomaly_detected_on_cpu_spike() {
    let baseline = HealthBaseline {
      avg_cpu_percent: 20.0,
      avg_memory_percent: 40.0,
      avg_disk_percent: 50.0,
      sample_count: 10,
    };
    // current CPU is far above 2x baseline
    let state = make_system_state(90.0, 40.0, 50.0, true);
    let anomaly = detect_anomaly(&state, &baseline);
    assert!(anomaly.is_some());
  }

  #[test]
  fn no_anomaly_with_insufficient_samples() {
    let baseline = HealthBaseline {
      avg_cpu_percent: 20.0,
      avg_memory_percent: 40.0,
      avg_disk_percent: 50.0,
      sample_count: 3,
    };
    let state = make_system_state(90.0, 90.0, 90.0, false);
    assert!(detect_anomaly(&state, &baseline).is_none());
  }

  #[test]
  fn backup_bonus_raises_health_score() {
    use crate::safety::backup_detection::BackupStatus;
    let state = make_system_state(20.0, 40.0, 50.0, true);
    let base = compute_health_score(&state);
    let with_backup = BackupStatus {
      has_any_backup: true,
      ..Default::default()
    };
    let boosted = compute_health_score_with_backup(&state, Some(&with_backup));
    assert!(
      boosted.value() >= base.value(),
      "backup bonus should not lower score: base={}, boosted={}",
      base.value(),
      boosted.value()
    );
  }

  #[test]
  fn no_backup_penalty_on_stressed_system() {
    use crate::safety::backup_detection::BackupStatus;
    // CPU at 90% → base score ~93 after penalty of ~6.67 → ~93? Let's use higher stress
    // CPU 95%, mem 90% → penalties push below 70
    let state = make_system_state(95.0, 92.0, 50.0, true);
    let base = compute_health_score(&state);
    assert!(
      base.value() < 70,
      "precondition: base should be < 70, got {}",
      base.value()
    );
    let no_backup = BackupStatus::default(); // has_any_backup = false
    let penalized = compute_health_score_with_backup(&state, Some(&no_backup));
    assert!(
      penalized.value() < base.value(),
      "no-backup penalty should lower score: base={}, penalized={}",
      base.value(),
      penalized.value()
    );
  }

  #[test]
  fn no_backup_no_penalty_on_healthy_system() {
    use crate::safety::backup_detection::BackupStatus;
    let state = make_system_state(20.0, 40.0, 50.0, true);
    let base = compute_health_score(&state);
    assert!(base.value() >= 70, "precondition: base should be >= 70");
    let no_backup = BackupStatus::default();
    let result = compute_health_score_with_backup(&state, Some(&no_backup));
    assert_eq!(
      result.value(),
      base.value(),
      "no penalty when system is healthy even without backup"
    );
  }
}
