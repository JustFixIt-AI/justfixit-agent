#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
#![allow(
  clippy::cast_possible_truncation,
  clippy::cast_sign_loss,
  clippy::cast_lossless
)]
#![allow(clippy::cast_precision_loss, clippy::single_char_pattern)]
#![allow(clippy::manual_string_new, clippy::redundant_closure)]
#![allow(clippy::stable_sort_primitive, clippy::format_collect)]
#![allow(unused_variables, unused_imports, dead_code)]
#![allow(unused_qualifications, clippy::assertions_on_constants)]
#![allow(
  clippy::absurd_extreme_comparisons,
  clippy::used_underscore_binding,
  unused_comparisons
)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::field_reassign_with_default, clippy::unreadable_literal)]
#![allow(clippy::or_fun_call, clippy::map_unwrap_or)]
#![allow(clippy::items_after_statements, clippy::map_clone)]
#![allow(clippy::disallowed_types, clippy::ignore_without_reason)]
#![allow(clippy::expect_fun_call, clippy::manual_let_else)]
#![allow(clippy::single_match_else, clippy::used_underscore_items)]
#![allow(clippy::redundant_closure_for_method_calls)]
//! FEATURE 10: Health scoring.
//!
//! Verifies the health monitor produces 0-100 scores that change
//! based on system state inputs (CPU, memory, disk, network).

use chrono::Utc;
use justfixit_agent::agent::health::{
  ANOMALY_THRESHOLD, CircuitBreaker, CircuitBreakerState, HealthBaseline, compute_health_score,
  compute_health_score_with_backup, detect_anomaly,
};
use justfixit_agent::safety::backup_detection::BackupStatus;
use justfixit_agent::{
  CpuMetrics, DiskMetrics, HealthScore, MemoryMetrics, NetworkInterface, OsInfo, SystemState,
};
use uuid::Uuid;

fn make_state(cpu: f32, mem: f32, disk: f32, net_up: bool) -> SystemState {
  SystemState {
    id: Uuid::new_v4(),
    collected_at: Utc::now(),
    os_info: OsInfo {
      name: "macOS".into(),
      version: "15.0".into(),
      arch: "arm64".into(),
      hostname: "test".into(),
    },
    cpu: CpuMetrics {
      usage_percent: cpu,
      core_count: 8,
      frequency_mhz: 3200,
    },
    memory: MemoryMetrics {
      total_bytes: 16_000_000_000,
      used_bytes: (16_000_000_000.0 * mem as f64 / 100.0) as u64,
      available_bytes: (16_000_000_000.0 * (1.0 - mem as f64 / 100.0)) as u64,
      usage_percent: mem,
    },
    disks: vec![DiskMetrics {
      name: "Macintosh HD".into(),
      mount_point: "/".into(),
      total_bytes: 500_000_000_000,
      available_bytes: (500_000_000_000.0 * (1.0 - disk as f64 / 100.0)) as u64,
      usage_percent: disk,
      fs_type: "apfs".into(),
    }],
    network: vec![NetworkInterface {
      name: "en0".into(),
      ip_addresses: vec!["192.168.1.100".into()],
      mac_address: "AA:BB:CC:DD:EE:FF".into(),
      is_up: net_up,
    }],
    processes: vec![],
    services: vec![],
  }
}

// ---------------------------------------------------------------------------
// Perfect system = 100
// ---------------------------------------------------------------------------

#[test]
fn perfect_system_scores_100() {
  let state = make_state(10.0, 30.0, 40.0, true);
  let score = compute_health_score(&state);
  assert_eq!(
    score.value(),
    100,
    "Low CPU/mem/disk with network up should be 100"
  );
}

// ---------------------------------------------------------------------------
// High CPU reduces score
// ---------------------------------------------------------------------------

#[test]
fn high_cpu_reduces_score() {
  let state = make_state(95.0, 30.0, 40.0, true);
  let score = compute_health_score(&state);
  assert!(score.value() < 100, "High CPU should reduce score");
  assert!(
    score.value() < 80,
    "95% CPU should significantly reduce score, got: {}",
    score.value()
  );
}

#[test]
fn cpu_70_percent_no_penalty() {
  let state = make_state(70.0, 30.0, 40.0, true);
  let score = compute_health_score(&state);
  assert_eq!(score.value(), 100, "70% CPU should not incur penalty");
}

#[test]
fn cpu_100_percent_max_penalty() {
  let state = make_state(100.0, 30.0, 40.0, true);
  let score = compute_health_score(&state);
  assert!(
    score.value() <= 70,
    "100% CPU should deduct ~30 points, got: {}",
    score.value()
  );
}

// ---------------------------------------------------------------------------
// High memory reduces score
// ---------------------------------------------------------------------------

#[test]
fn high_memory_reduces_score() {
  let state = make_state(10.0, 95.0, 40.0, true);
  let score = compute_health_score(&state);
  assert!(
    score.value() < 80,
    "95% memory should reduce score significantly, got: {}",
    score.value()
  );
}

#[test]
fn memory_70_percent_no_penalty() {
  let state = make_state(10.0, 70.0, 40.0, true);
  let score = compute_health_score(&state);
  assert_eq!(score.value(), 100, "70% memory should not incur penalty");
}

// ---------------------------------------------------------------------------
// High disk reduces score
// ---------------------------------------------------------------------------

#[test]
fn high_disk_reduces_score() {
  let state = make_state(10.0, 30.0, 98.0, true);
  let score = compute_health_score(&state);
  assert!(
    score.value() < 90,
    "98% disk should reduce score, got: {}",
    score.value()
  );
}

#[test]
fn disk_85_percent_no_penalty() {
  let state = make_state(10.0, 30.0, 85.0, true);
  let score = compute_health_score(&state);
  assert_eq!(score.value(), 100, "85% disk should not incur penalty");
}

// ---------------------------------------------------------------------------
// Network down reduces score
// ---------------------------------------------------------------------------

#[test]
fn network_down_reduces_score() {
  let state = make_state(10.0, 30.0, 40.0, false);
  let score = compute_health_score(&state);
  assert_eq!(score.value(), 80, "Network down should deduct 20 points");
}

// ---------------------------------------------------------------------------
// Multiple penalties stack
// ---------------------------------------------------------------------------

#[test]
fn all_bad_scores_low() {
  let state = make_state(100.0, 100.0, 100.0, false);
  let score = compute_health_score(&state);
  assert!(
    score.value() <= 20,
    "All maxed out should score very low, got: {}",
    score.value()
  );
}

// ---------------------------------------------------------------------------
// Score is always in 0-100 range
// ---------------------------------------------------------------------------

#[test]
fn score_never_exceeds_100() {
  let state = make_state(0.0, 0.0, 0.0, true);
  let score = compute_health_score(&state);
  assert!(score.value() <= 100);
}

#[test]
fn score_never_below_0() {
  let state = make_state(100.0, 100.0, 100.0, false);
  let score = compute_health_score(&state);
  assert!(score.value() >= 0);
}

// ---------------------------------------------------------------------------
// HealthScore type behavior
// ---------------------------------------------------------------------------

#[test]
fn health_score_clamps_at_100() {
  let score = HealthScore::new(200);
  assert_eq!(score.value(), 100);
}

#[test]
fn health_score_default_is_100() {
  let score = HealthScore::default();
  assert_eq!(score.value(), 100);
}

#[test]
fn health_score_anomalous_detection() {
  let score = HealthScore::new(40);
  assert!(
    score.is_anomalous(50),
    "40 should be anomalous with threshold 50"
  );
  assert!(
    !score.is_anomalous(30),
    "40 should NOT be anomalous with threshold 30"
  );
}

// ---------------------------------------------------------------------------
// Backup-aware scoring
// ---------------------------------------------------------------------------

#[test]
fn backup_bonus_applied() {
  let state = make_state(10.0, 30.0, 40.0, true);
  let backup = BackupStatus {
    has_any_backup: true,
    ..Default::default()
  };
  let score = compute_health_score_with_backup(&state, Some(&backup));
  assert_eq!(score.value(), 100, "Backup bonus should not exceed 100");
}

#[test]
fn no_backup_penalty_when_risky() {
  let state = make_state(90.0, 90.0, 40.0, true);
  let no_backup = BackupStatus {
    has_any_backup: false,
    ..Default::default()
  };
  let base = compute_health_score(&state);
  let with_no_backup = compute_health_score_with_backup(&state, Some(&no_backup));
  if base.value() < 70 {
    assert!(
      with_no_backup.value() < base.value(),
      "No-backup penalty should apply when risky"
    );
  }
}

// ---------------------------------------------------------------------------
// Anomaly detection
// ---------------------------------------------------------------------------

#[test]
fn anomaly_not_detected_with_few_samples() {
  let state = make_state(95.0, 30.0, 40.0, true);
  let baseline = HealthBaseline {
    avg_cpu_percent: 20.0,
    avg_memory_percent: 30.0,
    avg_disk_percent: 40.0,
    sample_count: 3, // fewer than 5
  };
  assert!(
    detect_anomaly(&state, &baseline).is_none(),
    "Should not detect anomaly with few samples"
  );
}

#[test]
fn anomaly_detected_cpu_spike() {
  let state = make_state(95.0, 30.0, 40.0, true);
  let baseline = HealthBaseline {
    avg_cpu_percent: 20.0,
    avg_memory_percent: 30.0,
    avg_disk_percent: 40.0,
    sample_count: 10,
  };
  let anomaly = detect_anomaly(&state, &baseline);
  assert!(
    anomaly.is_some(),
    "95% CPU vs 20% baseline should be anomalous"
  );
  assert!(anomaly.unwrap().contains("CPU"));
}

// ---------------------------------------------------------------------------
// Circuit breaker
// ---------------------------------------------------------------------------

#[test]
fn circuit_breaker_opens_after_threshold() {
  let mut cb = CircuitBreaker::default();
  assert_eq!(cb.state, CircuitBreakerState::Closed);
  assert!(!cb.is_open());

  for _ in 0..cb.threshold {
    cb.record_failure();
  }
  assert_eq!(cb.state, CircuitBreakerState::Open);
  assert!(cb.is_open());
}

#[test]
fn circuit_breaker_resets_on_success() {
  let mut cb = CircuitBreaker::default();
  cb.record_failure();
  cb.record_failure();
  cb.record_success();
  assert_eq!(cb.state, CircuitBreakerState::Closed);
  assert_eq!(cb.failure_count, 0);
}

#[test]
fn circuit_breaker_half_open() {
  let mut cb = CircuitBreaker::default();
  for _ in 0..cb.threshold {
    cb.record_failure();
  }
  assert!(cb.is_open());
  cb.attempt_reset();
  assert_eq!(cb.state, CircuitBreakerState::HalfOpen);
}

// ---------------------------------------------------------------------------
// Baseline update
// ---------------------------------------------------------------------------

#[test]
fn baseline_tracks_rolling_average() {
  let mut baseline = HealthBaseline::default();
  assert_eq!(baseline.sample_count, 0);

  let s1 = make_state(50.0, 60.0, 70.0, true);
  baseline.update(&s1);
  assert_eq!(baseline.sample_count, 1);
  assert!((baseline.avg_cpu_percent - 50.0).abs() < 0.1);

  let s2 = make_state(30.0, 40.0, 50.0, true);
  baseline.update(&s2);
  assert_eq!(baseline.sample_count, 2);
  assert!((baseline.avg_cpu_percent - 40.0).abs() < 0.1);
}
