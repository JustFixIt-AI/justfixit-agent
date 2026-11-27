//! System state collection.
//!
//! Gathers OS information, running processes, services, disk metrics,
//! network configuration, and more into a structured `SystemState` JSON
//! blob suitable for sending to the cloud Repair API.

use crate::{CpuMetrics, MemoryMetrics, NetworkInterface, OsInfo, ProcessInfo, SystemState};
use chrono::Utc;
use std::future::Future;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use sysinfo::System;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{debug, instrument};
use uuid::Uuid;

/// How long a shared snapshot is served before the next caller re-collects.
///
/// Below the 60s poll interval of the health monitor and the repair loop, so
/// neither loop ever sees the same snapshot twice, while the two loops and
/// the desktop's 5s `health` poll share one collection instead of each doing
/// a full `refresh_all()` + 200ms CPU sample + volume enumeration.
pub const SHARED_STATE_TTL: Duration = Duration::from_secs(30);

static SHARED_STATE: LazyLock<SharedSnapshot<SystemState>> =
  LazyLock::new(|| SharedSnapshot::new(SHARED_STATE_TTL));

/// A `SystemState` at most `SHARED_STATE_TTL` old, shared by all callers.
///
/// For periodic observers (health monitor, repair loop, IPC `health`).
/// Anything that compares before/after a change it just made, or answers an
/// explicit user request, must call `collect_system_state()` instead.
pub async fn shared_system_state() -> Result<Arc<SystemState>, DiagnosticsError> {
  SHARED_STATE.get_or_collect(collect_system_state).await
}

/// Short-TTL single-flight cache: callers arriving while a collection is in
/// flight wait on the lock and then get that same result.
#[derive(Debug)]
pub struct SharedSnapshot<T> {
  ttl: Duration,
  slot: Mutex<Option<(Instant, Arc<T>)>>,
}

impl<T> SharedSnapshot<T> {
  pub fn new(ttl: Duration) -> Self {
    Self {
      ttl,
      slot: Mutex::new(None),
    }
  }

  pub async fn get_or_collect<F, Fut, E>(&self, collect: F) -> Result<Arc<T>, E>
  where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, E>>,
  {
    let mut slot = self.slot.lock().await;
    if let Some((at, value)) = slot.as_ref() {
      if at.elapsed() < self.ttl {
        return Ok(Arc::clone(value));
      }
    }
    let value = Arc::new(collect().await?);
    *slot = Some((Instant::now(), Arc::clone(&value)));
    Ok(value)
  }
}

/// Collect a fresh `SystemState` snapshot from the current machine, bypassing
/// the shared cache.
#[instrument(skip_all)]
pub async fn collect_system_state() -> Result<SystemState, DiagnosticsError> {
  debug!("starting system state collection");

  // sysinfo is not async but fast enough for our purposes; run in blocking task
  let state = tokio::task::spawn_blocking(collect_blocking)
    .await
    .map_err(|e| DiagnosticsError::CollectionFailed(e.to_string()))?;

  debug!(
    cpu_percent = state.cpu.usage_percent,
    memory_percent = state.memory.usage_percent,
    disk_count = state.disks.len(),
    network_count = state.network.len(),
    process_count = state.processes.len(),
    service_count = state.services.len(),
    "system state collected successfully"
  );
  Ok(state)
}

/// Blocking helper that uses the `sysinfo` crate.
fn collect_blocking() -> SystemState {
  let mut sys = System::new();
  sys.refresh_all();

  // sysinfo derives CPU% from the DELTA between two samples. After a single
  // refresh there is no predecessor to diff against, so `cpu_usage()` returns a
  // meaningless first reading — on Windows it reads 100%.
  //
  // That surfaced as a real user-facing bug (P1, reproduced twice on a Windows test host):
  // at daemon uptime ~12s, `health`/`diagnose` reported cpu_percent=100.0 and
  // raised a CRITICAL "High CPU usage" problem at confidence 0.9, while real
  // load measured by Win32_Processor LoadPercentage was 29%. An agent aimed at
  // someone's grandmother must not open with a false emergency.
  //
  // The second sample must be at least MINIMUM_CPU_UPDATE_INTERVAL later or
  // sysinfo returns the previous value unchanged. This runs inside
  // `spawn_blocking`, so the wait costs latency on a blocking thread, never the
  // async runtime.
  std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
  sys.refresh_cpu_all();
  // Processes carry their own per-process CPU deltas with the same requirement.
  sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

  let os_info = OsInfo {
    name: System::name().unwrap_or_else(|| "Unknown".into()),
    version: System::os_version().unwrap_or_else(|| "Unknown".into()),
    arch: std::env::consts::ARCH.to_string(),
    hostname: System::host_name().unwrap_or_else(|| "Unknown".into()),
  };

  let cpu = {
    let cpus = sys.cpus();
    let usage: f32 = if cpus.is_empty() {
      0.0
    } else {
      cpus.iter().map(|c| c.cpu_usage()).sum::<f32>() / cpus.len() as f32
    };
    let freq = cpus.first().map(|c| c.frequency()).unwrap_or(0);
    CpuMetrics {
      usage_percent: usage,
      core_count: cpus.len(),
      frequency_mhz: freq,
    }
  };

  let memory = {
    let total = sys.total_memory();
    let used = sys.used_memory();
    let available = sys.available_memory();
    let pct = if total > 0 {
      (used as f32 / total as f32) * 100.0
    } else {
      0.0
    };
    MemoryMetrics {
      total_bytes: total,
      used_bytes: used,
      available_bytes: available,
      usage_percent: pct,
    }
  };

  let disks = crate::platform::disks::list_disks();

  let network = {
    let networks = sysinfo::Networks::new_with_refreshed_list();
    networks
      .iter()
      .map(|(name, data)| {
        let mac = data.mac_address().to_string();
        NetworkInterface {
          name: name.clone(),
          ip_addresses: vec![], // sysinfo doesn't directly expose IPs per-interface
          mac_address: mac,
          is_up: data.total_received() > 0 || data.total_transmitted() > 0,
        }
      })
      .collect()
  };

  let processes: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .take(200) // cap to avoid huge payloads
        .map(|(pid, proc_info)| ProcessInfo {
            pid: pid.as_u32(),
            name: proc_info.name().to_string_lossy().to_string(),
            cpu_usage: proc_info.cpu_usage(),
            memory_bytes: proc_info.memory(),
        })
        .collect();

  // Platform-specific service enumeration is stubbed here; platform modules
  // will provide real implementations.
  let services = crate::platform::list_services();

  SystemState {
    id: Uuid::new_v4(),
    collected_at: Utc::now(),
    os_info,
    cpu,
    memory,
    disks,
    network,
    processes,
    services,
  }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum DiagnosticsError {
  #[error("diagnostics collection failed: {0}")]
  CollectionFailed(String),
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::{AtomicUsize, Ordering};

  async fn counted(calls: &AtomicUsize, delay: Duration) -> Result<usize, String> {
    tokio::time::sleep(delay).await;
    Ok(calls.fetch_add(1, Ordering::SeqCst) + 1)
  }

  #[tokio::test]
  async fn shared_snapshot_serves_the_same_result_within_ttl() {
    let cache = SharedSnapshot::new(Duration::from_secs(30));
    let calls = AtomicUsize::new(0);
    let a = cache
      .get_or_collect(|| counted(&calls, Duration::ZERO))
      .await
      .unwrap();
    let b = cache
      .get_or_collect(|| counted(&calls, Duration::ZERO))
      .await
      .unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn shared_snapshot_recollects_after_ttl() {
    let cache = SharedSnapshot::new(Duration::from_millis(50));
    let calls = AtomicUsize::new(0);
    let a = cache
      .get_or_collect(|| counted(&calls, Duration::ZERO))
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let b = cache
      .get_or_collect(|| counted(&calls, Duration::ZERO))
      .await
      .unwrap();
    assert_eq!((*a, *b), (1, 2));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
  }

  #[tokio::test]
  async fn concurrent_callers_share_one_in_flight_collection() {
    let cache = SharedSnapshot::new(Duration::from_secs(30));
    let calls = AtomicUsize::new(0);
    let results = futures::future::join_all(
      (0..8).map(|_| cache.get_or_collect(|| counted(&calls, Duration::from_millis(100)))),
    )
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let first = results[0].as_ref().unwrap();
    assert!(
      results
        .iter()
        .all(|r| Arc::ptr_eq(r.as_ref().unwrap(), first))
    );
  }

  #[tokio::test]
  async fn failed_collections_are_not_cached() {
    let cache: SharedSnapshot<usize> = SharedSnapshot::new(Duration::from_secs(30));
    let first: Result<_, String> = cache.get_or_collect(|| async { Err("boom".into()) }).await;
    assert!(first.is_err());
    let second: Result<_, String> = cache.get_or_collect(|| async { Ok(7) }).await;
    assert_eq!(*second.unwrap(), 7);
  }

  #[tokio::test]
  async fn bypass_always_collects_while_shared_reuses() {
    let shared_a = shared_system_state().await.unwrap();
    let shared_b = shared_system_state().await.unwrap();
    assert_eq!(shared_a.id, shared_b.id);
    let fresh = collect_system_state().await.unwrap();
    assert_ne!(fresh.id, shared_a.id);
    let fresh_again = collect_system_state().await.unwrap();
    assert_ne!(fresh_again.id, fresh.id);
  }

  /// Regression test for the startup CPU false-positive (P1, reproduced twice
  /// on a Windows test host): at daemon uptime ~12s `diagnose` reported cpu_percent=100.0 and
  /// raised a CRITICAL "High CPU usage" problem while real load was 29%.
  ///
  /// The cause is structural, so the test is too. sysinfo derives CPU% from the
  /// delta between two samples taken at least `MINIMUM_CPU_UPDATE_INTERVAL`
  /// apart; a single `refresh_all()` has nothing to diff against. Asserting on
  /// the VALUE would be flaky — the test host may run other heavy workloads,
  /// so a genuinely high reading there is possible — so this asserts the second
  /// sample actually happened, which is the thing that was missing.
  #[test]
  fn cpu_sampling_takes_two_readings_so_the_first_is_never_reported() {
    let started = std::time::Instant::now();
    let state = collect_blocking();
    let elapsed = started.elapsed();

    assert!(
      elapsed >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
      "collection finished in {elapsed:?}, faster than sysinfo's minimum CPU \
       sampling interval ({:?}) — that means only ONE sample was taken and the \
       reported CPU percentage is the meaningless first reading",
      sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
    );

    let cpu = state.cpu.usage_percent;
    assert!(
      cpu.is_finite(),
      "cpu usage must be a real number, got {cpu}"
    );
    assert!(
      (0.0..=100.0).contains(&cpu),
      "cpu usage out of range: {cpu}"
    );
  }
}
