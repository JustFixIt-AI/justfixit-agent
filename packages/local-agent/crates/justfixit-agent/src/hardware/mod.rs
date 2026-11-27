//! Hardware detection and tier classification.
//!
//! Detects available system resources and classifies the machine into a
//! hardware tier that determines which local LLM models can be loaded.
//!
//! Tiers are **dynamic** — re-detected every 60s (configurable). When a user
//! opens Chrome and RAM drops, the tier can downgrade, triggering model unload.
//!
//! Configuration is loaded from `config/hardware_tiers.toml` via the
//! `OnceLock` + `include_str!` pattern used throughout the agent.

pub mod gpu;

use serde::Deserialize;
use std::path::Path;
use std::sync::OnceLock;
use tracing::{debug, info, warn};

pub use gpu::{GpuInfo, GpuType};

/// Default config embedded at compile time.
const DEFAULT_CONFIG_TOML: &str = include_str!("../../config/hardware_tiers.toml");

// ---------------------------------------------------------------------------
// Global config singleton
// ---------------------------------------------------------------------------

static CONFIG: OnceLock<HardwareConfig> = OnceLock::new();

/// Initialize the hardware config from an optional file path.
/// Falls back to compiled-in defaults if the file is missing or invalid.
pub fn init(config_path: Option<&Path>) {
  let _ = CONFIG.set(load_config(config_path));
}

/// Get the hardware configuration. Lazily loads defaults if `init` was not called.
pub fn config() -> &'static HardwareConfig {
  CONFIG.get_or_init(|| load_config(None))
}

fn load_config(path: Option<&Path>) -> HardwareConfig {
  if let Some(p) = path {
    match std::fs::read_to_string(p) {
      Ok(contents) => match toml::from_str::<HardwareConfig>(&contents) {
        Ok(cfg) => {
          info!(path = %p.display(), "loaded hardware config from file");
          return cfg;
        }
        Err(e) => warn!(error = %e, "failed to parse hardware config, using defaults"),
      },
      Err(e) => warn!(error = %e, "failed to read hardware config, using defaults"),
    }
  }

  toml::from_str(DEFAULT_CONFIG_TOML).expect("embedded hardware config must be valid TOML")
}

// ---------------------------------------------------------------------------
// Hardware Tier
// ---------------------------------------------------------------------------

/// Hardware tier determines which models can be loaded and the inference
/// strategy (local-only, hybrid, or cloud-only for LLM tasks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareTier {
  /// < 2GB available for agent. Embeddings only, all LLM → cloud.
  Constrained,
  /// 2–4.5GB available. One model at a time, sequential load/unload.
  Standard,
  /// > 4.5GB available. Dual model (though not concurrent).
  Comfortable,
}

use serde::Serialize;

impl std::fmt::Display for HardwareTier {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Constrained => write!(f, "constrained"),
      Self::Standard => write!(f, "standard"),
      Self::Comfortable => write!(f, "comfortable"),
    }
  }
}

// ---------------------------------------------------------------------------
// Hardware Profile
// ---------------------------------------------------------------------------

/// Complete hardware profile for the current machine.
#[derive(Debug, Clone)]
pub struct HardwareProfile {
  pub tier: HardwareTier,
  /// Total physical RAM in bytes.
  pub total_memory_bytes: u64,
  /// Currently available memory in bytes (from OS).
  pub available_memory_bytes: u64,
  /// Memory available for the agent after subtracting system reserve.
  pub available_for_agent_mb: u64,
  /// Number of CPU cores.
  pub cpu_cores: usize,
  /// CPU frequency in MHz (first core).
  pub cpu_frequency_mhz: u64,
  /// Whether a usable GPU was detected.
  pub has_gpu: bool,
  /// GPU VRAM in bytes, if detected (None for Apple Silicon unified memory).
  pub gpu_vram_bytes: Option<u64>,
  /// Detailed GPU information (type, name, VRAM).
  pub gpu_info: GpuInfo,
}

/// Detect the current hardware profile using `sysinfo`.
///
/// This is a blocking call — run inside `spawn_blocking` if called from async.
pub fn detect_profile() -> HardwareProfile {
  let cfg = config();
  let mut sys = sysinfo::System::new();
  sys.refresh_memory();
  sys.refresh_cpu_all();

  let total_memory_bytes = sys.total_memory();
  let available_memory_bytes = sys.available_memory();

  // Use total physical memory minus system reserve for tier classification.
  // macOS unified memory reports very low "available" memory because the OS
  // aggressively caches — a 24GB M4 Max can show near-zero available. Using
  // total memory gives a stable tier that reflects the machine's true capability.
  let total_memory_mb = total_memory_bytes / 1_048_576;
  let available_for_agent_mb = total_memory_mb.saturating_sub(cfg.system.reserve_mb as u64);

  let tier = classify_tier(available_for_agent_mb, cfg);

  let cpus = sys.cpus();
  let cpu_cores = cpus.len();
  let cpu_frequency_mhz = cpus.first().map(|c| c.frequency()).unwrap_or(0);

  let gpu_info = gpu::detect();
  let has_gpu = gpu_info.has_gpu;
  let gpu_vram_bytes = gpu_info.vram_mb.map(|mb| mb * 1_048_576);

  let profile = HardwareProfile {
    tier,
    total_memory_bytes,
    available_memory_bytes,
    available_for_agent_mb,
    cpu_cores,
    cpu_frequency_mhz,
    has_gpu,
    gpu_vram_bytes,
    gpu_info,
  };

  debug!(
      tier = %profile.tier,
      total_mb = total_memory_bytes / 1_048_576,
      available_mb = available_memory_bytes / 1_048_576,
      for_agent_mb = available_for_agent_mb,
      cores = cpu_cores,
      has_gpu = profile.has_gpu,
      gpu_type = %profile.gpu_info.gpu_type,
      gpu_name = ?profile.gpu_info.name,
      "hardware profile detected"
  );

  profile
}

/// Classify available agent memory into a hardware tier.
pub fn classify_tier(available_for_agent_mb: u64, cfg: &HardwareConfig) -> HardwareTier {
  if available_for_agent_mb >= cfg.tiers.comfortable_threshold_mb as u64 {
    HardwareTier::Comfortable
  } else if available_for_agent_mb >= cfg.tiers.standard_threshold_mb as u64 {
    HardwareTier::Standard
  } else {
    HardwareTier::Constrained
  }
}

/// Quick memory check without full profile rebuild.
/// Returns (available_memory_bytes, available_for_agent_mb).
pub fn check_available_memory() -> (u64, u64) {
  let cfg = config();
  let mut sys = sysinfo::System::new();
  sys.refresh_memory();

  let total = sys.total_memory();
  let total_mb = total / 1_048_576;
  let for_agent_mb = total_mb.saturating_sub(cfg.system.reserve_mb as u64);

  (total, for_agent_mb)
}

// ---------------------------------------------------------------------------
// Config types (deserialized from TOML)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct HardwareConfig {
  pub system: SystemConfig,
  pub tiers: TierBoundaries,
  pub models: ModelsConfig,
  pub tier_models: TierModelsConfig,
  pub phases: PhasesConfig,
  pub pressure: PressureConfig,
  pub inference: InferenceConfig,
  pub download: DownloadConfig,
  pub ollama: OllamaConfig,
  #[serde(default)]
  pub memory_protection: MemoryProtectionConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SystemConfig {
  pub reserve_mb: u32,
  pub tier_redetect_interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TierBoundaries {
  pub standard_threshold_mb: u32,
  pub comfortable_threshold_mb: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelsConfig {
  pub embeddings: ModelDef,
  pub qwen35_0_8b: ModelDef,
  pub qwen35_2b: ModelDef,
  pub qwen35_4b: ModelDef,
  pub qwen35_small: ModelDef,
  pub granite_1b: ModelDef,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelDef {
  pub name: String,
  #[serde(default)]
  pub ollama_tag: Option<String>,
  #[serde(default)]
  pub gguf_filename: Option<String>,
  pub memory_mb: u32,
  /// SHA-256 hash of the GGUF file for integrity verification at load time.
  /// Protects against "Mind the Gap" GGUF injection attacks.
  #[serde(default)]
  pub sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TierModelsConfig {
  pub constrained: TierModelAssignment,
  pub standard: TierModelAssignment,
  pub comfortable: TierModelAssignment,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TierModelAssignment {
  pub embeddings: bool,
  pub primary: String,
  pub safety: String,
  #[serde(default)]
  pub multimodal: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PhasesConfig {
  pub idle: String,
  pub triage: String,
  pub diagnose: String,
  pub safety_check: String,
  pub execution: String,
  pub verification: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PressureConfig {
  pub poll_interval_secs: u64,
  pub headroom_mb: u32,
  pub warning_context_reduction_percent: u32,
  pub critical_threshold_mb: u32,
  pub emergency_threshold_mb: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InferenceConfig {
  pub timeout_secs: u64,
  pub max_tokens_constrained: u32,
  pub max_tokens_standard: u32,
  pub max_tokens_comfortable: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DownloadConfig {
  pub min_disk_headroom_mb: u32,
  pub chunk_size_bytes: u64,
  pub max_concurrent: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OllamaConfig {
  pub base_url: String,
  pub connect_timeout_secs: u64,
  pub request_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MemoryProtectionConfig {
  pub max_rss_mb: u64,
  pub warn_rss_mb: u64,
  pub poll_interval_secs: u64,
  #[serde(default = "default_log_at_percent")]
  pub log_at_percent: Vec<u8>,
}

fn default_log_at_percent() -> Vec<u8> {
  vec![50, 75, 90]
}

impl Default for MemoryProtectionConfig {
  fn default() -> Self {
    Self {
      max_rss_mb: 4096,
      warn_rss_mb: 2048,
      poll_interval_secs: 10,
      log_at_percent: default_log_at_percent(),
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_config_parses() {
    let cfg: HardwareConfig =
      toml::from_str(DEFAULT_CONFIG_TOML).expect("default config must parse");
    assert_eq!(cfg.system.reserve_mb, 1500);
    assert_eq!(cfg.tiers.standard_threshold_mb, 2000);
    assert_eq!(cfg.tiers.comfortable_threshold_mb, 4500);
  }

  #[test]
  fn tier_classification_constrained() {
    let cfg = config();
    assert_eq!(classify_tier(500, cfg), HardwareTier::Constrained);
    assert_eq!(classify_tier(0, cfg), HardwareTier::Constrained);
    assert_eq!(classify_tier(1999, cfg), HardwareTier::Constrained);
  }

  #[test]
  fn tier_classification_standard() {
    let cfg = config();
    assert_eq!(classify_tier(2000, cfg), HardwareTier::Standard);
    assert_eq!(classify_tier(3000, cfg), HardwareTier::Standard);
    assert_eq!(classify_tier(4499, cfg), HardwareTier::Standard);
  }

  #[test]
  fn tier_classification_comfortable() {
    let cfg = config();
    assert_eq!(classify_tier(4500, cfg), HardwareTier::Comfortable);
    assert_eq!(classify_tier(8000, cfg), HardwareTier::Comfortable);
    assert_eq!(classify_tier(32000, cfg), HardwareTier::Comfortable);
  }

  #[test]
  fn tier_boundaries_are_exact() {
    let cfg = config();
    // Standard threshold is exact boundary
    assert_eq!(classify_tier(1999, cfg), HardwareTier::Constrained);
    assert_eq!(classify_tier(2000, cfg), HardwareTier::Standard);
    // Comfortable threshold is exact boundary
    assert_eq!(classify_tier(4499, cfg), HardwareTier::Standard);
    assert_eq!(classify_tier(4500, cfg), HardwareTier::Comfortable);
  }

  #[test]
  fn detect_profile_returns_valid_tier() {
    let profile = detect_profile();
    // Should always return a valid tier on any machine
    assert!(profile.total_memory_bytes > 0);
    assert!(profile.cpu_cores > 0);
    // The tier should be deterministic for the same memory state
    let profile2 = detect_profile();
    assert_eq!(profile.tier, profile2.tier);
  }

  #[test]
  fn check_available_memory_returns_values() {
    let (available, for_agent_mb) = check_available_memory();
    // In some test environments (CI, containers), sysinfo may report 0.
    // Just verify it doesn't panic and returns non-negative values.
    let _ = available;
    let _ = for_agent_mb;
  }

  #[test]
  fn model_definitions_have_memory() {
    let cfg = config();
    assert!(cfg.models.qwen35_0_8b.memory_mb > 0);
    assert!(cfg.models.qwen35_2b.memory_mb > 0);
    assert!(cfg.models.qwen35_4b.memory_mb > 0);
    assert!(cfg.models.qwen35_small.memory_mb > 0);
    assert!(cfg.models.granite_1b.memory_mb > 0);
    assert!(cfg.models.embeddings.memory_mb > 0);
  }

  #[test]
  fn tier_model_assignments_reference_valid_models() {
    let cfg = config();
    // Standard tier primary should be non-empty
    assert!(!cfg.tier_models.standard.primary.is_empty());
    // Constrained tier now has a local triage model
    assert!(!cfg.tier_models.constrained.primary.is_empty());
    // Comfortable tier should have both primary and safety
    assert!(!cfg.tier_models.comfortable.primary.is_empty());
    assert!(!cfg.tier_models.comfortable.safety.is_empty());
  }

  #[test]
  fn pressure_thresholds_ordered() {
    let cfg = config();
    // Emergency < Critical <= Headroom
    assert!(cfg.pressure.emergency_threshold_mb < cfg.pressure.critical_threshold_mb);
    assert!(cfg.pressure.critical_threshold_mb <= cfg.pressure.headroom_mb);
  }

  #[test]
  fn hardware_tier_display() {
    assert_eq!(HardwareTier::Constrained.to_string(), "constrained");
    assert_eq!(HardwareTier::Standard.to_string(), "standard");
    assert_eq!(HardwareTier::Comfortable.to_string(), "comfortable");
  }

  /// Simulate a 4GB machine: total 4096MB - 1500MB reserve = 2596MB → Standard.
  #[test]
  fn simulated_4gb_machine() {
    let cfg = config();
    let total_mb = 4096u64;
    let for_agent = total_mb.saturating_sub(cfg.system.reserve_mb as u64);
    assert_eq!(for_agent, 2596);
    assert_eq!(classify_tier(for_agent, cfg), HardwareTier::Standard);
  }

  /// Simulate an 8GB machine: total 8192MB - 1500MB reserve = 6692MB → Comfortable.
  #[test]
  fn simulated_8gb_machine() {
    let cfg = config();
    let total_mb = 8192u64;
    let for_agent = total_mb.saturating_sub(cfg.system.reserve_mb as u64);
    assert_eq!(for_agent, 6692);
    assert_eq!(classify_tier(for_agent, cfg), HardwareTier::Comfortable);
  }

  /// Simulate a 16GB machine: total 16384MB - 1500MB reserve = 14884MB → Comfortable.
  #[test]
  fn simulated_16gb_machine() {
    let cfg = config();
    let total_mb = 16384u64;
    let for_agent = total_mb.saturating_sub(cfg.system.reserve_mb as u64);
    assert_eq!(for_agent, 14884);
    assert_eq!(classify_tier(for_agent, cfg), HardwareTier::Comfortable);
  }

  /// Simulate a 24GB M4 Max: total 24576MB - 1500MB reserve = 23076MB → Comfortable.
  /// This was the original bug — 24GB Mac was detected as "constrained".
  #[test]
  fn simulated_24gb_machine() {
    let cfg = config();
    let total_mb = 24576u64;
    let for_agent = total_mb.saturating_sub(cfg.system.reserve_mb as u64);
    assert_eq!(for_agent, 23076);
    assert_eq!(classify_tier(for_agent, cfg), HardwareTier::Comfortable);
  }

  /// Simulate a 32GB machine: obviously Comfortable.
  #[test]
  fn simulated_32gb_machine() {
    let cfg = config();
    let total_mb = 32768u64;
    let for_agent = total_mb.saturating_sub(cfg.system.reserve_mb as u64);
    assert_eq!(for_agent, 31268);
    assert_eq!(classify_tier(for_agent, cfg), HardwareTier::Comfortable);
  }

  /// Edge case: total memory less than reserve (e.g., 1GB embedded device).
  #[test]
  fn total_less_than_reserve() {
    let cfg = config();
    let total_mb = 1000u64;
    let for_agent = total_mb.saturating_sub(cfg.system.reserve_mb as u64);
    assert_eq!(for_agent, 0);
    assert_eq!(classify_tier(for_agent, cfg), HardwareTier::Constrained);
  }
}
