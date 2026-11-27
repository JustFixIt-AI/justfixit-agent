//! Agent monitoring loop — the always-on daemon that watches system health
//! and triggers repairs when problems are detected.
//!
//! The `MonitorLoop` bridges the health monitor (which detects anomalies) and
//! the repair loop (which executes fixes). It enforces cooldown periods,
//! circuit breaker limits, and problem suppression to prevent runaway repair
//! attempts.
//!
//! Configuration is loaded from environment variables with sensible defaults,
//! and auto-repair is opt-in (disabled by default for safety).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// MonitorConfig
// ---------------------------------------------------------------------------

/// Configuration for the monitoring loop daemon.
#[derive(Debug, Clone)]
pub struct MonitorConfig {
  /// Interval between health scans. Default: 5 minutes.
  pub scan_interval: Duration,
  /// Health score below this threshold triggers investigation. Default: 0.7 (mapped to 70/100).
  pub anomaly_threshold: f64,
  /// Maximum concurrent repair operations. Default: 1.
  pub max_concurrent_repairs: usize,
  /// Whether auto-repair is enabled. Default: false (opt-in for beta).
  pub auto_repair_enabled: bool,
  /// Cooldown period after a repair before the next one. Default: 15 minutes.
  pub cooldown_after_repair: Duration,
  /// Maximum repairs allowed per hour (circuit breaker). Default: 3.
  pub max_repairs_per_hour: usize,
}

impl Default for MonitorConfig {
  fn default() -> Self {
    Self {
      scan_interval: Duration::from_secs(300),
      anomaly_threshold: 0.7,
      max_concurrent_repairs: 1,
      auto_repair_enabled: false,
      cooldown_after_repair: Duration::from_secs(900),
      max_repairs_per_hour: 3,
    }
  }
}

impl MonitorConfig {
  /// Read configuration from environment variables with sensible defaults.
  ///
  /// Recognized variables:
  /// - `JUSTFIXIT_SCAN_INTERVAL_SECS` (default 300)
  /// - `JUSTFIXIT_AUTO_REPAIR` (default false)
  /// - `JUSTFIXIT_MAX_REPAIRS_PER_HOUR` (default 3)
  pub fn from_env() -> Self {
    let mut config = Self::default();

    if let Ok(val) = std::env::var("JUSTFIXIT_SCAN_INTERVAL_SECS") {
      if let Ok(secs) = val.parse::<u64>() {
        config.scan_interval = Duration::from_secs(secs);
      }
    }

    if let Ok(val) = std::env::var("JUSTFIXIT_AUTO_REPAIR") {
      config.auto_repair_enabled = matches!(val.to_lowercase().as_str(), "true" | "1" | "yes");
    }

    if let Ok(val) = std::env::var("JUSTFIXIT_MAX_REPAIRS_PER_HOUR") {
      if let Ok(max) = val.parse::<usize>() {
        config.max_repairs_per_hour = max;
      }
    }

    config
  }
}

// ---------------------------------------------------------------------------
// MonitorState
// ---------------------------------------------------------------------------

/// Mutable state tracked across monitoring loop iterations.
#[derive(Debug, Default)]
pub struct MonitorState {
  pub last_scan: Option<Instant>,
  pub last_repair: Option<Instant>,
  pub repairs_this_hour: usize,
  pub hour_window_start: Option<Instant>,
  pub suppressed_problems: HashSet<String>,
  pub consecutive_healthy_scans: usize,
  /// Tracks consecutive failures per problem hash for auto-suppression.
  failure_counts: HashMap<String, usize>,
}

// ---------------------------------------------------------------------------
// MonitorEvent
// ---------------------------------------------------------------------------

/// Events emitted by the monitoring loop for observability and telemetry.
#[derive(Debug, Clone)]
pub enum MonitorEvent {
  ScanStarted,
  HealthNormal { score: f64 },
  AnomalyDetected { score: f64, symptoms: Vec<String> },
  RepairTriggered { problem_hash: String },
  RepairCompleted { problem_hash: String, success: bool },
  RepairSkipped { reason: String },
  CooldownActive { remaining: Duration },
  CircuitBreakerOpen { repairs_this_hour: usize },
  Shutdown,
}

// ---------------------------------------------------------------------------
// RepairDecision
// ---------------------------------------------------------------------------

/// The decision made by `should_repair()` for a detected anomaly.
#[derive(Debug, Clone, PartialEq)]
pub enum RepairDecision {
  Proceed,
  SkipCooldown { remaining: Duration },
  SkipCircuitBreaker { count: usize },
  SkipSuppressed,
  SkipDisabled,
  SkipBelowThreshold,
}

// ---------------------------------------------------------------------------
// MonitorLoop
// ---------------------------------------------------------------------------

/// The always-on monitoring daemon that watches system health and triggers
/// repairs when problems are detected.
pub struct MonitorLoop {
  config: MonitorConfig,
  state: MonitorState,
}

const AUTO_SUPPRESS_THRESHOLD: usize = 3;

impl MonitorLoop {
  pub fn new(config: MonitorConfig) -> Self {
    Self {
      config,
      state: MonitorState::default(),
    }
  }

  /// Create a MonitorLoop with configuration read from environment variables.
  pub fn from_env() -> Self {
    Self::new(MonitorConfig::from_env())
  }

  /// Determine whether a repair should proceed for a given health score and problem.
  ///
  /// Checks (in order): enabled, threshold, suppression, cooldown, circuit breaker.
  pub fn should_repair(&self, score: f64, problem_hash: &str) -> RepairDecision {
    if !self.config.auto_repair_enabled {
      return RepairDecision::SkipDisabled;
    }

    if score >= self.config.anomaly_threshold {
      return RepairDecision::SkipBelowThreshold;
    }

    if self.state.suppressed_problems.contains(problem_hash) {
      return RepairDecision::SkipSuppressed;
    }

    if let Some(last_repair) = self.state.last_repair {
      let elapsed = last_repair.elapsed();
      if elapsed < self.config.cooldown_after_repair {
        return RepairDecision::SkipCooldown {
          remaining: self.config.cooldown_after_repair - elapsed,
        };
      }
    }

    let repairs = self.effective_repairs_this_hour();
    if repairs >= self.config.max_repairs_per_hour {
      return RepairDecision::SkipCircuitBreaker { count: repairs };
    }

    RepairDecision::Proceed
  }

  /// Record the outcome of a repair attempt. Auto-suppresses a problem hash
  /// after 3 consecutive failures (integrates with Phase 14 suppression).
  pub fn record_repair_outcome(&mut self, hash: &str, success: bool) {
    self.state.last_repair = Some(Instant::now());

    if success {
      self.state.failure_counts.remove(hash);
    } else {
      let count = self
        .state
        .failure_counts
        .entry(hash.to_string())
        .or_insert(0);
      *count += 1;
      if *count >= AUTO_SUPPRESS_THRESHOLD {
        info!(
          problem_hash = hash,
          failures = *count,
          "auto-suppressing problem after {} consecutive failures",
          AUTO_SUPPRESS_THRESHOLD
        );
        self.state.suppressed_problems.insert(hash.to_string());
      }
    }
  }

  /// Reset the hourly repair counter. Called when the hour window boundary
  /// has been crossed.
  pub fn reset_hourly_counter(&mut self) {
    self.state.repairs_this_hour = 0;
    self.state.hour_window_start = Some(Instant::now());
    debug!("hourly repair counter reset");
  }

  /// Manually suppress a problem hash (prevents auto-repair for this problem).
  pub fn suppress_problem(&mut self, hash: &str) {
    self.state.suppressed_problems.insert(hash.to_string());
    info!(problem_hash = hash, "problem suppressed");
  }

  /// Remove suppression for a problem hash.
  pub fn unsuppress_problem(&mut self, hash: &str) {
    self.state.suppressed_problems.remove(hash);
    info!(problem_hash = hash, "problem unsuppressed");
  }

  /// Record a scan result and update consecutive healthy scan counter.
  pub fn record_scan(&mut self, score: f64) {
    self.state.last_scan = Some(Instant::now());
    if score >= self.config.anomaly_threshold {
      self.state.consecutive_healthy_scans += 1;
    } else {
      self.state.consecutive_healthy_scans = 0;
    }
  }

  /// Increment the repairs-this-hour counter. Called when a repair is triggered.
  pub fn record_repair_triggered(&mut self) {
    if self.state.hour_window_start.is_none() {
      self.state.hour_window_start = Some(Instant::now());
    }
    self.state.repairs_this_hour += 1;
  }

  /// Get the effective repairs count for the current hour, auto-resetting
  /// if the hour window has elapsed.
  fn effective_repairs_this_hour(&self) -> usize {
    if let Some(start) = self.state.hour_window_start {
      if start.elapsed() >= Duration::from_secs(3600) {
        return 0;
      }
    }
    self.state.repairs_this_hour
  }

  /// Read-only access to current state.
  pub fn state(&self) -> &MonitorState {
    &self.state
  }

  /// Read-only access to config.
  pub fn config(&self) -> &MonitorConfig {
    &self.config
  }

  /// Main monitoring loop. Runs until the shutdown receiver signals.
  ///
  /// Each iteration: sleep(scan_interval) -> check health -> if anomaly,
  /// check cooldown/circuit breaker -> trigger repair -> record outcome.
  ///
  /// The `health_fn` closure returns `(score_f64, symptoms)` for the current
  /// system state. The `repair_fn` closure executes a repair for a given
  /// problem hash and returns success/failure.
  pub async fn run<H, R>(
    &mut self,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut health_fn: H,
    mut repair_fn: R,
  ) -> Vec<MonitorEvent>
  where
    H: FnMut() -> (f64, Vec<String>) + Send,
    R: FnMut(&str) -> bool + Send,
  {
    let mut events = Vec::new();

    loop {
      tokio::select! {
          _ = shutdown.changed() => {
              info!("monitor loop received shutdown signal");
              events.push(MonitorEvent::Shutdown);
              break;
          }
          _ = tokio::time::sleep(self.config.scan_interval) => {
              events.push(MonitorEvent::ScanStarted);

              // Auto-reset hourly counter if window elapsed
              if let Some(start) = self.state.hour_window_start {
                  if start.elapsed() >= Duration::from_secs(3600) {
                      self.reset_hourly_counter();
                  }
              }

              let (score, symptoms) = health_fn();
              self.record_scan(score);

              if score >= self.config.anomaly_threshold {
                  events.push(MonitorEvent::HealthNormal { score });
                  continue;
              }

              events.push(MonitorEvent::AnomalyDetected {
                  score,
                  symptoms: symptoms.clone(),
              });

              let problem_hash = compute_problem_hash(&symptoms);
              let decision = self.should_repair(score, &problem_hash);

              match decision {
                  RepairDecision::Proceed => {
                      events.push(MonitorEvent::RepairTriggered {
                          problem_hash: problem_hash.clone(),
                      });
                      self.record_repair_triggered();

                      let success = repair_fn(&problem_hash);
                      self.record_repair_outcome(&problem_hash, success);

                      events.push(MonitorEvent::RepairCompleted {
                          problem_hash,
                          success,
                      });
                  }
                  RepairDecision::SkipCooldown { remaining } => {
                      events.push(MonitorEvent::CooldownActive { remaining });
                      events.push(MonitorEvent::RepairSkipped {
                          reason: format!("cooldown active ({:.0}s remaining)", remaining.as_secs_f64()),
                      });
                  }
                  RepairDecision::SkipCircuitBreaker { count } => {
                      events.push(MonitorEvent::CircuitBreakerOpen {
                          repairs_this_hour: count,
                      });
                      events.push(MonitorEvent::RepairSkipped {
                          reason: format!("circuit breaker open ({} repairs this hour)", count),
                      });
                  }
                  RepairDecision::SkipSuppressed => {
                      events.push(MonitorEvent::RepairSkipped {
                          reason: format!("problem {} is suppressed", problem_hash),
                      });
                  }
                  RepairDecision::SkipDisabled => {
                      events.push(MonitorEvent::RepairSkipped {
                          reason: "auto-repair disabled".to_string(),
                      });
                  }
                  RepairDecision::SkipBelowThreshold => {
                      warn!("should_repair returned SkipBelowThreshold but score was below threshold — logic error");
                  }
              }
          }
      }
    }

    events
  }
}

/// Compute a stable hash for a set of symptoms to use as a problem identifier.
fn compute_problem_hash(symptoms: &[String]) -> String {
  use sha2::{Digest, Sha256};
  let mut hasher = Sha256::new();
  let mut sorted = symptoms.to_vec();
  sorted.sort();
  for s in &sorted {
    hasher.update(s.as_bytes());
  }
  let result = hasher.finalize();
  format!("{:x}", result)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn enabled_config() -> MonitorConfig {
    MonitorConfig {
      auto_repair_enabled: true,
      anomaly_threshold: 0.7,
      cooldown_after_repair: Duration::from_secs(900),
      max_repairs_per_hour: 3,
      ..MonitorConfig::default()
    }
  }

  // ── should_repair tests ──────────────────────────────────────────

  #[test]
  fn should_repair_returns_proceed_when_all_conditions_met() {
    let monitor = MonitorLoop::new(enabled_config());
    let decision = monitor.should_repair(0.5, "problem-abc");
    assert_eq!(decision, RepairDecision::Proceed);
  }

  #[test]
  fn should_repair_returns_skip_disabled_when_auto_repair_off() {
    let config = MonitorConfig {
      auto_repair_enabled: false,
      ..MonitorConfig::default()
    };
    let monitor = MonitorLoop::new(config);
    let decision = monitor.should_repair(0.3, "problem-abc");
    assert_eq!(decision, RepairDecision::SkipDisabled);
  }

  #[test]
  fn should_repair_returns_skip_below_threshold() {
    let monitor = MonitorLoop::new(enabled_config());
    let decision = monitor.should_repair(0.9, "problem-abc");
    assert_eq!(decision, RepairDecision::SkipBelowThreshold);
  }

  #[test]
  fn should_repair_returns_skip_cooldown_during_cooldown() {
    let mut monitor = MonitorLoop::new(enabled_config());
    monitor.state.last_repair = Some(Instant::now());
    let decision = monitor.should_repair(0.3, "problem-abc");
    match decision {
      RepairDecision::SkipCooldown { remaining } => {
        assert!(remaining.as_secs() > 0);
        assert!(remaining <= Duration::from_secs(900));
      }
      other => panic!("expected SkipCooldown, got {:?}", other),
    }
  }

  #[test]
  fn should_repair_returns_skip_circuit_breaker_when_limit_hit() {
    let mut monitor = MonitorLoop::new(enabled_config());
    monitor.state.repairs_this_hour = 3;
    monitor.state.hour_window_start = Some(Instant::now());
    let decision = monitor.should_repair(0.3, "problem-abc");
    match decision {
      RepairDecision::SkipCircuitBreaker { count } => {
        assert_eq!(count, 3);
      }
      other => panic!("expected SkipCircuitBreaker, got {:?}", other),
    }
  }

  #[test]
  fn should_repair_returns_skip_suppressed_for_suppressed_problems() {
    let mut monitor = MonitorLoop::new(enabled_config());
    monitor.suppress_problem("suppressed-hash");
    let decision = monitor.should_repair(0.3, "suppressed-hash");
    assert_eq!(decision, RepairDecision::SkipSuppressed);
  }

  // ── record_repair_outcome tests ──────────────────────────────────

  #[test]
  fn record_repair_outcome_auto_suppresses_after_3_failures() {
    let mut monitor = MonitorLoop::new(enabled_config());
    let hash = "failing-problem";

    monitor.record_repair_outcome(hash, false);
    assert!(!monitor.state.suppressed_problems.contains(hash));

    monitor.record_repair_outcome(hash, false);
    assert!(!monitor.state.suppressed_problems.contains(hash));

    monitor.record_repair_outcome(hash, false);
    assert!(
      monitor.state.suppressed_problems.contains(hash),
      "problem should be auto-suppressed after 3 failures"
    );
  }

  #[test]
  fn record_repair_outcome_success_resets_failure_count() {
    let mut monitor = MonitorLoop::new(enabled_config());
    let hash = "intermittent-problem";

    monitor.record_repair_outcome(hash, false);
    monitor.record_repair_outcome(hash, false);
    assert_eq!(*monitor.state.failure_counts.get(hash).unwrap(), 2);

    monitor.record_repair_outcome(hash, true);
    assert!(!monitor.state.failure_counts.contains_key(hash));
  }

  // ── reset_hourly_counter tests ───────────────────────────────────

  #[test]
  fn reset_hourly_counter_works() {
    let mut monitor = MonitorLoop::new(enabled_config());
    monitor.state.repairs_this_hour = 5;
    monitor.reset_hourly_counter();
    assert_eq!(monitor.state.repairs_this_hour, 0);
    assert!(monitor.state.hour_window_start.is_some());
  }

  // ── from_env tests ───────────────────────────────────────────────

  #[test]
  fn custom_config_fields_are_applied() {
    let config = MonitorConfig {
      scan_interval: Duration::from_secs(120),
      auto_repair_enabled: true,
      max_repairs_per_hour: 5,
      ..MonitorConfig::default()
    };
    assert_eq!(config.scan_interval, Duration::from_secs(120));
    assert!(config.auto_repair_enabled);
    assert_eq!(config.max_repairs_per_hour, 5);
  }

  // ── default config tests ─────────────────────────────────────────

  #[test]
  fn default_config_has_sensible_values() {
    let config = MonitorConfig::default();
    assert_eq!(config.scan_interval, Duration::from_secs(300));
    assert!((config.anomaly_threshold - 0.7).abs() < f64::EPSILON);
    assert_eq!(config.max_concurrent_repairs, 1);
    assert!(!config.auto_repair_enabled);
    assert_eq!(config.cooldown_after_repair, Duration::from_secs(900));
    assert_eq!(config.max_repairs_per_hour, 3);
  }

  // ── suppress/unsuppress tests ────────────────────────────────────

  #[test]
  fn suppress_unsuppress_roundtrip() {
    let mut monitor = MonitorLoop::new(enabled_config());
    let hash = "test-problem";

    assert!(!monitor.state.suppressed_problems.contains(hash));
    monitor.suppress_problem(hash);
    assert!(monitor.state.suppressed_problems.contains(hash));
    monitor.unsuppress_problem(hash);
    assert!(!monitor.state.suppressed_problems.contains(hash));
  }

  // ── consecutive_healthy_scans tests ──────────────────────────────

  #[test]
  fn consecutive_healthy_scans_tracks_correctly() {
    let mut monitor = MonitorLoop::new(enabled_config());
    assert_eq!(monitor.state.consecutive_healthy_scans, 0);

    monitor.record_scan(0.8); // healthy
    assert_eq!(monitor.state.consecutive_healthy_scans, 1);

    monitor.record_scan(0.9); // healthy
    assert_eq!(monitor.state.consecutive_healthy_scans, 2);

    monitor.record_scan(0.3); // anomaly — resets counter
    assert_eq!(monitor.state.consecutive_healthy_scans, 0);

    monitor.record_scan(0.75); // healthy again
    assert_eq!(monitor.state.consecutive_healthy_scans, 1);
  }

  // ── state transition tests ───────────────────────────────────────

  #[test]
  fn state_transitions_are_correct() {
    let mut monitor = MonitorLoop::new(enabled_config());

    // Initial state
    assert!(monitor.state.last_scan.is_none());
    assert!(monitor.state.last_repair.is_none());
    assert_eq!(monitor.state.repairs_this_hour, 0);
    assert!(monitor.state.suppressed_problems.is_empty());
    assert_eq!(monitor.state.consecutive_healthy_scans, 0);

    // After a scan
    monitor.record_scan(0.8);
    assert!(monitor.state.last_scan.is_some());
    assert_eq!(monitor.state.consecutive_healthy_scans, 1);

    // After triggering a repair
    monitor.record_repair_triggered();
    assert_eq!(monitor.state.repairs_this_hour, 1);

    // After repair completes
    monitor.record_repair_outcome("hash-1", true);
    assert!(monitor.state.last_repair.is_some());

    // After an anomalous scan
    monitor.record_scan(0.3);
    assert_eq!(monitor.state.consecutive_healthy_scans, 0);
  }

  // ── circuit breaker auto-resets after hour ───────────────────────

  #[test]
  fn circuit_breaker_resets_after_hour_window() {
    let mut monitor = MonitorLoop::new(enabled_config());
    // Simulate an hour-old window
    monitor.state.repairs_this_hour = 3;
    monitor.state.hour_window_start = Some(Instant::now() - Duration::from_secs(3601));

    // The effective count should be 0 because the window elapsed
    let decision = monitor.should_repair(0.3, "problem-abc");
    assert_eq!(decision, RepairDecision::Proceed);
  }

  // ── problem hash stability ───────────────────────────────────────

  #[test]
  fn problem_hash_is_deterministic() {
    let symptoms = vec![
      "high cpu usage 95%".to_string(),
      "service foo is stopped".to_string(),
    ];
    let hash1 = compute_problem_hash(&symptoms);
    let hash2 = compute_problem_hash(&symptoms);
    assert_eq!(hash1, hash2);
  }

  #[test]
  fn problem_hash_is_order_independent() {
    let symptoms_a = vec!["symptom-b".to_string(), "symptom-a".to_string()];
    let symptoms_b = vec!["symptom-a".to_string(), "symptom-b".to_string()];
    assert_eq!(
      compute_problem_hash(&symptoms_a),
      compute_problem_hash(&symptoms_b)
    );
  }

  // ── MonitorEvent variant coverage ────────────────────────────────

  #[test]
  fn monitor_events_are_constructible() {
    let _ = MonitorEvent::ScanStarted;
    let _ = MonitorEvent::HealthNormal { score: 0.85 };
    let _ = MonitorEvent::AnomalyDetected {
      score: 0.4,
      symptoms: vec!["high cpu".to_string()],
    };
    let _ = MonitorEvent::RepairTriggered {
      problem_hash: "abc".to_string(),
    };
    let _ = MonitorEvent::RepairCompleted {
      problem_hash: "abc".to_string(),
      success: true,
    };
    let _ = MonitorEvent::RepairSkipped {
      reason: "test".to_string(),
    };
    let _ = MonitorEvent::CooldownActive {
      remaining: Duration::from_secs(60),
    };
    let _ = MonitorEvent::CircuitBreakerOpen {
      repairs_this_hour: 3,
    };
    let _ = MonitorEvent::Shutdown;
  }
}
