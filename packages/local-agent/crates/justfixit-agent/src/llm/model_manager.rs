//! Phase-aware model lifecycle manager.
//!
//! The `ModelManager` is the brain of local LLM management. It:
//!   1. Decides which model to load based on hardware tier + repair phase
//!   2. Loads/unloads models on phase transitions
//!   3. Subscribes to `MemoryGuard` for automatic unload on pressure
//!   4. Falls back to cloud when local inference is impossible
//!   5. Provides `infer()` as the single entry point for all local inference
//!
//! No two models are ever loaded concurrently. The execution phase is a
//! guaranteed memory relief window (no model needed for pure Rust JFX).

use super::memory_guard::PressureLevel;
use super::ollama::OllamaProvider;
use super::{CompletionRequest, CompletionResponse, LlmError, LlmProvider, ModelRole, RepairPhase};
use crate::hardware::{self, HardwareConfig, HardwareTier};
use std::sync::Arc;
use tokio::sync::{Mutex, watch};
use tracing::{debug, info, instrument, warn};

// ---------------------------------------------------------------------------
// ModelManager
// ---------------------------------------------------------------------------

/// Manages the lifecycle of local LLM models across repair phases.
pub struct ModelManager {
  /// The active LLM provider (currently Ollama; future: embedded GGUF).
  provider: Arc<dyn LlmProvider>,
  /// Whether the provider uses GGUF filenames (vs Ollama tags).
  use_gguf_tags: bool,
  /// Current hardware tier (re-detected periodically).
  current_tier: Mutex<HardwareTier>,
  /// Current repair phase.
  current_phase: Mutex<RepairPhase>,
  /// Currently loaded model role (None if no model loaded).
  loaded_role: Mutex<Option<ModelRole>>,
  /// Memory pressure receiver from MemoryGuard.
  pressure_rx: watch::Receiver<PressureLevel>,
}

impl ModelManager {
  /// Create a new ModelManager with the given provider and pressure channel.
  pub fn new(
    provider: Arc<dyn LlmProvider>,
    tier: HardwareTier,
    pressure_rx: watch::Receiver<PressureLevel>,
  ) -> Self {
    Self {
      provider,
      use_gguf_tags: false,
      current_tier: Mutex::new(tier),
      current_phase: Mutex::new(RepairPhase::Idle),
      loaded_role: Mutex::new(None),
      pressure_rx,
    }
  }

  /// Create a ModelManager with Ollama as the provider.
  pub fn with_ollama(tier: HardwareTier, pressure_rx: watch::Receiver<PressureLevel>) -> Self {
    let provider = Arc::new(OllamaProvider::from_config());
    Self::new(provider, tier, pressure_rx)
  }

  /// Create a ModelManager with embedded GGUF inference (no external process).
  ///
  /// Registers expected SHA-256 hashes from hardware config into the
  /// GgufProvider so that every model load verifies file integrity.
  pub fn with_gguf(
    models_dir: std::path::PathBuf,
    tier: HardwareTier,
    pressure_rx: watch::Receiver<PressureLevel>,
  ) -> Self {
    let provider = super::gguf::GgufProvider::new(models_dir, 4096, -1);

    // Register expected hashes from config for load-time verification
    let cfg = hardware::config();
    let all_models: &[&hardware::ModelDef] = &[
      &cfg.models.qwen35_0_8b,
      &cfg.models.qwen35_2b,
      &cfg.models.qwen35_4b,
      &cfg.models.qwen35_small,
      &cfg.models.granite_1b,
    ];
    for model_def in all_models {
      if let (Some(filename), Some(hash)) = (&model_def.gguf_filename, &model_def.sha256) {
        provider.set_expected_hash(filename, hash);
        debug!(
            model = %model_def.name,
            filename = %filename,
            "registered expected SHA-256 for GGUF model"
        );
      }
    }

    let mut mgr = Self::new(Arc::new(provider), tier, pressure_rx);
    mgr.use_gguf_tags = true;
    mgr
  }

  /// Update the hardware tier (called from health monitor on re-detection).
  #[instrument(skip(self))]
  pub async fn update_tier(&self, new_tier: HardwareTier) {
    let mut tier = self.current_tier.lock().await;
    if *tier != new_tier {
      info!(
          old_tier = %*tier,
          new_tier = %new_tier,
          "hardware tier changed"
      );

      let old_tier = *tier;
      *tier = new_tier;
      drop(tier);

      // If we downgraded and have a model loaded that no longer fits,
      // unload immediately
      if new_tier < old_tier {
        if let Some(role) = self.loaded_role.lock().await.as_ref() {
          let model_tag = self.resolve_model_tag(new_tier, *role);
          if model_tag.is_none() {
            info!(
                role = %role,
                "tier downgrade: model no longer fits, unloading"
            );
            let _ = self.unload_current().await;
          }
        }
      }
    }
  }

  /// Transition to a new repair phase.
  ///
  /// This is the primary orchestration point. It determines what model
  /// (if any) is needed for the new phase, loads/unloads accordingly.
  #[instrument(skip(self))]
  pub async fn enter_phase(&self, phase: RepairPhase) -> Result<(), LlmError> {
    let tier = *self.current_tier.lock().await;
    let old_phase = {
      let mut p = self.current_phase.lock().await;
      let old = *p;
      *p = phase;
      old
    };

    if old_phase == phase {
      return Ok(());
    }

    info!(
        phase = %phase,
        old_phase = %old_phase,
        tier = %tier,
        "entering repair phase"
    );

    // Check memory pressure first
    let pressure = *self.pressure_rx.borrow();
    if pressure >= PressureLevel::Critical {
      warn!(
          pressure = %pressure,
          "memory pressure too high, ensuring model unloaded"
      );
      self.unload_current().await?;
      return Ok(());
    }

    let needed_role = self.role_for_phase(phase);

    match needed_role {
      None => {
        // Phase needs no model (Idle, Execution) — unload for memory relief
        if self.provider.is_loaded() {
          info!(phase = %phase, "unloading model for memory relief");
          self.unload_current().await?;
        }
      }
      Some(role) => {
        let current_role = *self.loaded_role.lock().await;

        if current_role == Some(role) {
          // Correct model already loaded
          debug!(role = %role, "model already loaded for phase");
          return Ok(());
        }

        // Need a different model — unload current first
        if self.provider.is_loaded() {
          self.unload_current().await?;
        }

        // Check if tier supports local inference for this role
        let model_tag = self.resolve_model_tag(tier, role);
        match model_tag {
          Some(tag) => {
            // Verify we have enough memory before loading
            let (_, for_agent_mb) = hardware::check_available_memory();
            let cfg = hardware::config();
            let model_mb = self.model_memory_mb(&tag, cfg);

            if for_agent_mb < model_mb as u64 + cfg.pressure.headroom_mb as u64 {
              info!(
                available_mb = for_agent_mb,
                model_mb, "insufficient memory for model, will use cloud"
              );
              return Ok(());
            }

            self.provider.load(&tag).await?;
            *self.loaded_role.lock().await = Some(role);
            if let Some(m) = crate::logging::metrics::global_metrics() {
              m.model_load_events.add(1, &[]);
            }
          }
          None => {
            // Tier doesn't support this role locally — cloud fallback
            debug!(
                tier = %tier,
                role = %role,
                "no local model for this tier/role, cloud fallback"
            );
          }
        }
      }
    }

    Ok(())
  }

  /// Run inference for the current phase.
  ///
  /// If a local model is loaded, uses it. Otherwise, returns
  /// `CloudFallbackRequired` so the caller can route to cloud.
  #[instrument(skip(self, request), fields(phase = %request.phase, max_tokens = request.max_tokens))]
  pub async fn infer(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError> {
    // Check memory pressure
    let pressure = *self.pressure_rx.borrow();
    if pressure >= PressureLevel::Critical {
      self.unload_current().await?;
      return Err(LlmError::CloudFallbackRequired(
        "memory pressure critical".into(),
      ));
    }

    if !self.provider.is_loaded() {
      return Err(LlmError::CloudFallbackRequired(
        "no local model loaded".into(),
      ));
    }

    // Apply tier-appropriate token limits
    let mut adjusted_req = request.clone();
    let cfg = hardware::config();
    let tier = *self.current_tier.lock().await;
    let max_tokens = match tier {
      HardwareTier::Constrained => cfg.inference.max_tokens_constrained,
      HardwareTier::Standard => cfg.inference.max_tokens_standard,
      HardwareTier::Comfortable => cfg.inference.max_tokens_comfortable,
    };

    if max_tokens == 0 {
      return Err(LlmError::CloudFallbackRequired(
        "tier does not support local inference".into(),
      ));
    }

    adjusted_req.max_tokens = adjusted_req.max_tokens.min(max_tokens);

    // Apply warning-level context reduction
    if pressure == PressureLevel::Warning {
      let reduction = cfg.pressure.warning_context_reduction_percent;
      adjusted_req.max_tokens = adjusted_req.max_tokens * (100 - reduction) / 100;
      debug!(
        original = request.max_tokens,
        reduced = adjusted_req.max_tokens,
        "reduced max_tokens due to memory warning"
      );
    }

    let infer_start = std::time::Instant::now();
    let response = self.provider.complete(&adjusted_req).await?;
    let infer_elapsed_ms = infer_start.elapsed().as_millis();

    if let Some(m) = crate::logging::metrics::global_metrics() {
      m.inference_duration_ms.record(infer_elapsed_ms as f64, &[]);
      m.inference_tokens_total.add(
        (response.prompt_tokens + response.completion_tokens) as u64,
        &[],
      );
    }

    debug!(
        model = %response.model_name,
        prompt_tokens = response.prompt_tokens,
        completion_tokens = response.completion_tokens,
        duration_ms = response.duration_ms,
        wall_time_ms = infer_elapsed_ms,
        source = ?response.source,
        "inference completed"
    );

    Ok(response)
  }

  /// Unload the current model, clearing all state.
  #[instrument(skip(self))]
  pub async fn unload_current(&self) -> Result<(), LlmError> {
    if self.provider.is_loaded() {
      let model_name = self.provider.loaded_model_name();
      let memory_bytes = self.provider.memory_bytes();
      debug!(
          model = ?model_name,
          memory_bytes,
          "unloading current model"
      );
      self.provider.unload().await?;
      if let Some(m) = crate::logging::metrics::global_metrics() {
        m.model_unload_events.add(1, &[]);
      }
      info!(
          model = ?model_name,
          freed_bytes = memory_bytes,
          "model unloaded"
      );
    }
    *self.loaded_role.lock().await = None;
    Ok(())
  }

  /// Handle a memory pressure event from the MemoryGuard.
  ///
  /// Call this from a task that watches the pressure channel.
  #[instrument(skip(self))]
  pub async fn handle_pressure(&self, level: PressureLevel) {
    match level {
      PressureLevel::Normal => {}
      PressureLevel::Warning => {
        // Context reduction happens in infer(), nothing to do here
        debug!("memory warning acknowledged — context will be reduced");
      }
      PressureLevel::Critical | PressureLevel::Emergency => {
        warn!(level = %level, "memory pressure: unloading model");
        if let Err(e) = self.unload_current().await {
          warn!(error = %e, "failed to unload on memory pressure");
        }
      }
    }
  }

  /// Check if the provider backend is available.
  pub async fn is_provider_available(&self) -> bool {
    self.provider.is_available().await
  }

  /// Get the currently loaded model name (for telemetry/logging).
  pub fn loaded_model_name(&self) -> Option<String> {
    self.provider.loaded_model_name()
  }

  /// Whether a model is currently loaded.
  pub fn is_model_loaded(&self) -> bool {
    self.provider.is_loaded()
  }

  /// Memory bytes used by the loaded model.
  pub fn loaded_memory_bytes(&self) -> u64 {
    self.provider.memory_bytes()
  }

  /// Current tier.
  pub async fn current_tier(&self) -> HardwareTier {
    *self.current_tier.lock().await
  }

  // -----------------------------------------------------------------------
  // Internal helpers
  // -----------------------------------------------------------------------

  /// Determine which model role (if any) is needed for a given phase.
  fn role_for_phase(&self, phase: RepairPhase) -> Option<ModelRole> {
    let cfg = hardware::config();
    let phase_role = match phase {
      RepairPhase::Idle => &cfg.phases.idle,
      RepairPhase::Triage => &cfg.phases.triage,
      RepairPhase::Diagnose => &cfg.phases.diagnose,
      RepairPhase::SafetyCheck => &cfg.phases.safety_check,
      RepairPhase::Execution => &cfg.phases.execution,
      RepairPhase::Verification => &cfg.phases.verification,
    };

    match phase_role.as_str() {
      "none" => None,
      "primary" => Some(ModelRole::Primary),
      "safety" => Some(ModelRole::Safety),
      "multimodal" => Some(ModelRole::Multimodal),
      other => {
        warn!(
          role = other,
          "unknown phase role in config, treating as none"
        );
        None
      }
    }
  }

  /// Resolve the model tag for a given tier + role.
  ///
  /// Returns GGUF filename if the provider is GGUF-based, otherwise Ollama tag.
  fn resolve_model_tag(&self, tier: HardwareTier, role: ModelRole) -> Option<String> {
    let cfg = hardware::config();

    let assignment = match tier {
      HardwareTier::Constrained => &cfg.tier_models.constrained,
      HardwareTier::Standard => &cfg.tier_models.standard,
      HardwareTier::Comfortable => &cfg.tier_models.comfortable,
    };

    let model_key = match role {
      ModelRole::Primary => &assignment.primary,
      ModelRole::Safety => &assignment.safety,
      ModelRole::Multimodal => assignment.multimodal.as_deref().unwrap_or(""),
    };

    if model_key.is_empty() {
      return None;
    }

    let def = self.model_def_by_key(model_key, cfg)?;

    // Prefer GGUF filename if a GgufProvider is in use, otherwise Ollama tag
    if self.is_gguf_provider() {
      def.gguf_filename.clone().or_else(|| def.ollama_tag.clone())
    } else {
      def.ollama_tag.clone()
    }
  }

  /// Check if the provider uses GGUF filenames (vs Ollama tags).
  fn is_gguf_provider(&self) -> bool {
    self.use_gguf_tags
  }

  /// Look up a model definition by its config key name.
  fn model_def_by_key<'a>(
    &self,
    key: &str,
    cfg: &'a HardwareConfig,
  ) -> Option<&'a super::super::hardware::ModelDef> {
    match key {
      "qwen35_0_8b" => Some(&cfg.models.qwen35_0_8b),
      "qwen35_2b" => Some(&cfg.models.qwen35_2b),
      "qwen35_4b" => Some(&cfg.models.qwen35_4b),
      "qwen35_small" => Some(&cfg.models.qwen35_small),
      "granite_1b" => Some(&cfg.models.granite_1b),
      "embeddings" => Some(&cfg.models.embeddings),
      _ => {
        warn!(key, "unknown model key in config");
        None
      }
    }
  }

  /// Get the estimated memory (MB) for a model by its Ollama tag.
  fn model_memory_mb(&self, tag: &str, cfg: &HardwareConfig) -> u32 {
    // Search all model definitions for matching tag
    let models = [
      &cfg.models.qwen35_0_8b,
      &cfg.models.qwen35_2b,
      &cfg.models.qwen35_4b,
      &cfg.models.qwen35_small,
      &cfg.models.granite_1b,
    ];

    for model in &models {
      if let Some(ref model_tag) = model.ollama_tag {
        if model_tag == tag {
          return model.memory_mb;
        }
      }
    }

    // Fallback: unknown model, assume 2GB
    warn!(tag, "unknown model tag, assuming 2GB memory");
    2000
  }
}

// ---------------------------------------------------------------------------
// Pressure watcher task
// ---------------------------------------------------------------------------

/// Spawn a background task that watches the pressure channel and
/// notifies the ModelManager on transitions.
pub fn spawn_pressure_watcher(
  manager: Arc<ModelManager>,
  mut pressure_rx: watch::Receiver<PressureLevel>,
) -> tokio::task::JoinHandle<()> {
  tokio::spawn(async move {
    while pressure_rx.changed().await.is_ok() {
      let level = *pressure_rx.borrow();
      manager.handle_pressure(level).await;
    }
  })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  /// Create a ModelManager with a mock pressure channel for testing.
  fn test_manager(tier: HardwareTier) -> (ModelManager, watch::Sender<PressureLevel>) {
    let (tx, rx) = watch::channel(PressureLevel::Normal);
    let provider = Arc::new(OllamaProvider::new(
      "http://127.0.0.1:19999", // non-existent server
      std::time::Duration::from_millis(50),
      std::time::Duration::from_millis(50),
    ));
    (ModelManager::new(provider, tier, rx), tx)
  }

  #[test]
  fn role_for_idle_is_none() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert!(mgr.role_for_phase(RepairPhase::Idle).is_none());
  }

  #[test]
  fn role_for_execution_is_none() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert!(mgr.role_for_phase(RepairPhase::Execution).is_none());
  }

  #[test]
  fn role_for_diagnose_is_primary() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert_eq!(
      mgr.role_for_phase(RepairPhase::Diagnose),
      Some(ModelRole::Primary)
    );
  }

  #[test]
  fn role_for_safety_check() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert_eq!(
      mgr.role_for_phase(RepairPhase::SafetyCheck),
      Some(ModelRole::Safety)
    );
  }

  #[test]
  fn role_for_triage_is_primary() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert_eq!(
      mgr.role_for_phase(RepairPhase::Triage),
      Some(ModelRole::Primary)
    );
  }

  #[test]
  fn role_for_verification_is_primary() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert_eq!(
      mgr.role_for_phase(RepairPhase::Verification),
      Some(ModelRole::Primary)
    );
  }

  #[test]
  fn constrained_has_triage_model() {
    let (mgr, _) = test_manager(HardwareTier::Constrained);
    let tag = mgr.resolve_model_tag(HardwareTier::Constrained, ModelRole::Primary);
    assert!(tag.is_some(), "constrained tier should have triage model");
    assert!(tag.unwrap().contains("0.8b"));
  }

  #[test]
  fn constrained_has_no_safety_model() {
    let (mgr, _) = test_manager(HardwareTier::Constrained);
    assert!(
      mgr
        .resolve_model_tag(HardwareTier::Constrained, ModelRole::Safety)
        .is_none()
    );
  }

  #[test]
  fn standard_has_qwen4b_primary() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    let tag = mgr.resolve_model_tag(HardwareTier::Standard, ModelRole::Primary);
    assert!(tag.is_some(), "standard tier should have a primary model");
    assert!(tag.unwrap().contains("4b"));
  }

  #[test]
  fn comfortable_has_qwen9b_primary() {
    let (mgr, _) = test_manager(HardwareTier::Comfortable);
    let tag = mgr.resolve_model_tag(HardwareTier::Comfortable, ModelRole::Primary);
    assert!(tag.is_some());
    assert!(tag.unwrap().contains("9b"));
  }

  #[test]
  fn comfortable_has_qwen2b_safety() {
    let (mgr, _) = test_manager(HardwareTier::Comfortable);
    let tag = mgr.resolve_model_tag(HardwareTier::Comfortable, ModelRole::Safety);
    assert!(tag.is_some());
    assert!(tag.unwrap().contains("2b"));
  }

  #[test]
  fn initial_state_no_model() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    assert!(!mgr.is_model_loaded());
    assert!(mgr.loaded_model_name().is_none());
    assert_eq!(mgr.loaded_memory_bytes(), 0);
  }

  #[tokio::test]
  async fn enter_execution_phase_unloads() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    // No model loaded, so entering execution should be a no-op
    let result = mgr.enter_phase(RepairPhase::Execution).await;
    assert!(result.is_ok());
  }

  #[tokio::test]
  async fn enter_idle_phase_unloads() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    let result = mgr.enter_phase(RepairPhase::Idle).await;
    assert!(result.is_ok());
  }

  #[tokio::test]
  async fn infer_without_model_returns_fallback() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };
    let result = mgr.infer(&req).await;
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::CloudFallbackRequired(_) => {} // expected
      other => panic!("expected CloudFallbackRequired, got: {:?}", other),
    }
  }

  #[tokio::test]
  async fn infer_under_critical_pressure_returns_fallback() {
    let (tx, rx) = watch::channel(PressureLevel::Critical);
    let provider = Arc::new(OllamaProvider::new(
      "http://127.0.0.1:19999",
      std::time::Duration::from_millis(50),
      std::time::Duration::from_millis(50),
    ));
    let mgr = ModelManager::new(provider, HardwareTier::Standard, rx);

    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };

    let result = mgr.infer(&req).await;
    assert!(matches!(
      result.unwrap_err(),
      LlmError::CloudFallbackRequired(_)
    ));
    drop(tx);
  }

  #[tokio::test]
  async fn constrained_tier_infer_returns_fallback() {
    let (mgr, _) = test_manager(HardwareTier::Constrained);
    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Constrained,
      grammar: None,
      grammar_root: None,
    };
    let result = mgr.infer(&req).await;
    assert!(matches!(
      result.unwrap_err(),
      LlmError::CloudFallbackRequired(_)
    ));
  }

  #[tokio::test]
  async fn update_tier_no_change() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    mgr.update_tier(HardwareTier::Standard).await;
    assert_eq!(mgr.current_tier().await, HardwareTier::Standard);
  }

  #[tokio::test]
  async fn update_tier_upgrade() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    mgr.update_tier(HardwareTier::Comfortable).await;
    assert_eq!(mgr.current_tier().await, HardwareTier::Comfortable);
  }

  #[tokio::test]
  async fn update_tier_downgrade() {
    let (mgr, _) = test_manager(HardwareTier::Comfortable);
    mgr.update_tier(HardwareTier::Constrained).await;
    assert_eq!(mgr.current_tier().await, HardwareTier::Constrained);
  }

  #[tokio::test]
  async fn handle_normal_pressure_is_noop() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    mgr.handle_pressure(PressureLevel::Normal).await;
    // Should not panic or change state
  }

  #[tokio::test]
  async fn handle_critical_pressure_unloads() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    mgr.handle_pressure(PressureLevel::Critical).await;
    assert!(!mgr.is_model_loaded());
  }

  #[tokio::test]
  async fn enter_same_phase_is_noop() {
    let (mgr, _) = test_manager(HardwareTier::Standard);
    mgr.enter_phase(RepairPhase::Idle).await.unwrap();
    // Entering same phase again should be quick no-op
    mgr.enter_phase(RepairPhase::Idle).await.unwrap();
  }

  #[tokio::test]
  async fn critical_pressure_prevents_model_load() {
    let (_tx, rx) = watch::channel(PressureLevel::Critical);
    let provider = Arc::new(OllamaProvider::new(
      "http://127.0.0.1:19999",
      std::time::Duration::from_millis(50),
      std::time::Duration::from_millis(50),
    ));
    let mgr = ModelManager::new(provider, HardwareTier::Standard, rx);

    // Entering diagnose phase should not attempt load under critical pressure
    let result = mgr.enter_phase(RepairPhase::Diagnose).await;
    assert!(result.is_ok());
    assert!(!mgr.is_model_loaded());
  }
}
