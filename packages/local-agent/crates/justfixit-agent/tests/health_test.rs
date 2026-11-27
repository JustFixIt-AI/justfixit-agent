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
//! Integration tests for the health monitoring module.

use chrono::Utc;
use justfixit_agent::agent::health::*;
use justfixit_agent::*;
use uuid::Uuid;

/// Helper to build a SystemState with specified metrics.
fn make_state(cpu: f32, mem: f32, disk: f32, net_up: bool) -> SystemState {
  SystemState {
    id: Uuid::new_v4(),
    collected_at: Utc::now(),
    os_info: OsInfo {
      name: "TestOS".into(),
      version: "1.0".into(),
      arch: "x86_64".into(),
      hostname: "test-host".into(),
    },
    cpu: CpuMetrics {
      usage_percent: cpu,
      core_count: 8,
      frequency_mhz: 2400,
    },
    memory: MemoryMetrics {
      total_bytes: 32_000_000_000,
      used_bytes: (32_000_000_000.0 * mem as f64 / 100.0) as u64,
      available_bytes: (32_000_000_000.0 * (1.0 - mem as f64 / 100.0)) as u64,
      usage_percent: mem,
    },
    disks: vec![DiskMetrics {
      name: "sda1".into(),
      mount_point: "/".into(),
      total_bytes: 1_000_000_000_000,
      available_bytes: (1_000_000_000_000.0 * (1.0 - disk as f64 / 100.0)) as u64,
      usage_percent: disk,
      fs_type: "ext4".into(),
    }],
    network: vec![NetworkInterface {
      name: "eth0".into(),
      ip_addresses: vec!["10.0.0.5".into()],
      mac_address: "00:11:22:33:44:55".into(),
      is_up: net_up,
    }],
    processes: vec![],
    services: vec![],
  }
}

#[test]
fn idle_system_is_healthy() {
  let state = make_state(5.0, 30.0, 40.0, true);
  let score = compute_health_score(&state);
  assert!(
    score.value() >= 95,
    "idle system should score >= 95, got {}",
    score.value()
  );
}

#[test]
fn moderate_load_still_healthy() {
  let state = make_state(50.0, 60.0, 70.0, true);
  let score = compute_health_score(&state);
  assert!(
    score.value() >= 80,
    "moderate load should score >= 80, got {}",
    score.value()
  );
}

#[test]
fn critical_load_scores_low() {
  let state = make_state(99.0, 99.0, 99.0, false);
  let score = compute_health_score(&state);
  assert!(
    score.value() < 30,
    "critical load should score < 30, got {}",
    score.value()
  );
}

#[test]
fn baseline_rolling_average_works() {
  let mut baseline = HealthBaseline::default();

  let s1 = make_state(20.0, 40.0, 50.0, true);
  baseline.update(&s1);
  assert_eq!(baseline.sample_count, 1);
  assert!((baseline.avg_cpu_percent - 20.0).abs() < 0.1);

  let s2 = make_state(40.0, 60.0, 70.0, true);
  baseline.update(&s2);
  assert_eq!(baseline.sample_count, 2);
  assert!((baseline.avg_cpu_percent - 30.0).abs() < 0.1);
}

#[test]
fn anomaly_requires_minimum_samples() {
  let baseline = HealthBaseline {
    avg_cpu_percent: 10.0,
    avg_memory_percent: 30.0,
    avg_disk_percent: 40.0,
    sample_count: 2, // below minimum of 5
  };
  let state = make_state(99.0, 99.0, 99.0, false);
  assert!(
    detect_anomaly(&state, &baseline).is_none(),
    "should not detect anomaly with < 5 samples"
  );
}

#[test]
fn anomaly_detected_on_cpu_spike() {
  let baseline = HealthBaseline {
    avg_cpu_percent: 15.0,
    avg_memory_percent: 40.0,
    avg_disk_percent: 50.0,
    sample_count: 20,
  };
  // CPU at 80% is > 2x baseline avg of 15%
  let state = make_state(80.0, 40.0, 50.0, true);
  let anomaly = detect_anomaly(&state, &baseline);
  assert!(anomaly.is_some(), "should detect CPU anomaly");
  assert!(
    anomaly.unwrap().contains("CPU"),
    "anomaly message should mention CPU"
  );
}

#[test]
fn anomaly_detected_on_memory_spike() {
  let baseline = HealthBaseline {
    avg_cpu_percent: 20.0,
    avg_memory_percent: 40.0,
    avg_disk_percent: 50.0,
    sample_count: 20,
  };
  // Memory at 85% is > 1.5x baseline of 40% and > 80%
  let state = make_state(20.0, 85.0, 50.0, true);
  let anomaly = detect_anomaly(&state, &baseline);
  assert!(anomaly.is_some(), "should detect memory anomaly");
}

#[test]
fn no_anomaly_when_within_normal_range() {
  let baseline = HealthBaseline {
    avg_cpu_percent: 30.0,
    avg_memory_percent: 50.0,
    avg_disk_percent: 60.0,
    sample_count: 20,
  };
  let state = make_state(35.0, 55.0, 65.0, true);
  assert!(
    detect_anomaly(&state, &baseline).is_none(),
    "slight increase should not trigger anomaly"
  );
}

#[test]
fn circuit_breaker_lifecycle() {
  let mut cb = CircuitBreaker::default();
  assert!(!cb.is_open());

  // Record failures up to threshold
  cb.record_failure();
  cb.record_failure();
  assert!(!cb.is_open());

  cb.record_failure(); // 3rd failure = threshold
  assert!(cb.is_open());

  // Attempt reset
  cb.attempt_reset();
  assert_eq!(cb.state, CircuitBreakerState::HalfOpen);

  // Success resets
  cb.record_success();
  assert!(!cb.is_open());
  assert_eq!(cb.failure_count, 0);
}

#[test]
fn health_score_bounds() {
  // Score should never exceed 100
  let score = HealthScore::new(150);
  assert_eq!(score.value(), 100);

  // Score of 0 is valid
  let score = HealthScore::new(0);
  assert_eq!(score.value(), 0);
}

#[test]
fn health_score_anomaly_detection() {
  let score = HealthScore::new(45);
  assert!(score.is_anomalous(50));
  assert!(!score.is_anomalous(40));
}
