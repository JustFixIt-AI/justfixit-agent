//! Config-driven multi-model router for local LLM inference.
//!
//! Routes diagnostic requests to the best available local model based on:
//!   - **Platform:** macOS, Windows, Linux (some models are platform-specific)
//!   - **Size tier:** tiny (<1B), small (1-3B), standard (3-9B)
//!   - **Task type:** triage (fast classification), diagnosis (full reasoning),
//!     safety (Layer 3 pipeline analysis)
//!   - **Backend:** Ollama, Apple MLX, Windows Copilot Runtime
//!
//! Configuration is loaded from a TOML file listing available models,
//! their capabilities, and routing rules. The router selects the best
//! model that fits in available memory and supports the requested task.
//!
//! This is the P1 skeleton — routing logic and config parsing.
//! Full wiring into DiagnosticRouter and ModelManager is P2.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Config types
// ---------------------------------------------------------------------------

/// Top-level model router configuration, loaded from TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRouterConfig {
  /// Available model definitions keyed by model ID.
  pub models: HashMap<String, ModelEntry>,
  /// Routing rules: which model to prefer for each (platform, tier, task).
  #[serde(default)]
  pub routing_rules: Vec<RoutingRule>,
  /// Default model ID when no rule matches.
  #[serde(default = "default_fallback")]
  pub fallback_model: String,
}

fn default_fallback() -> String {
  "qwen35_0_8b".to_string()
}

/// A model available for routing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEntry {
  /// Human-readable name.
  pub name: String,
  /// Ollama tag (e.g., "qwen3.5:0.8b").
  #[serde(default)]
  pub ollama_tag: Option<String>,
  /// GGUF filename for embedded inference.
  #[serde(default)]
  pub gguf_filename: Option<String>,
  /// MLX model ID for Apple Silicon (e.g., "mlx-community/Qwen3.5-0.8B-4bit").
  #[serde(default)]
  pub mlx_model_id: Option<String>,
  /// Memory requirement in MB when loaded.
  pub memory_mb: u32,
  /// Which inference backends this model supports.
  pub backends: Vec<Backend>,
  /// Which platforms this model is available on.
  #[serde(default = "default_platforms")]
  pub platforms: Vec<Platform>,
  /// Size tier classification.
  pub size_tier: SizeTier,
  /// Task capabilities (what this model is good at).
  pub capabilities: Vec<TaskType>,
  /// Relative quality score for ranking (higher = better). 0-100.
  #[serde(default = "default_quality")]
  pub quality_score: u8,
}

fn default_platforms() -> Vec<Platform> {
  vec![Platform::MacOS, Platform::Windows, Platform::Linux]
}

fn default_quality() -> u8 {
  50
}

/// Inference backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
  Ollama,
  Gguf,
  Mlx,
  CopilotRuntime,
}

impl std::fmt::Display for Backend {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Ollama => write!(f, "ollama"),
      Self::Gguf => write!(f, "gguf"),
      Self::Mlx => write!(f, "mlx"),
      Self::CopilotRuntime => write!(f, "copilot_runtime"),
    }
  }
}

/// Target platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
  #[serde(alias = "macos")]
  MacOS,
  Windows,
  Linux,
}

impl Platform {
  pub fn current() -> Self {
    match std::env::consts::OS {
      "macos" => Self::MacOS,
      "windows" => Self::Windows,
      _ => Self::Linux,
    }
  }
}

impl std::fmt::Display for Platform {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::MacOS => write!(f, "macos"),
      Self::Windows => write!(f, "windows"),
      Self::Linux => write!(f, "linux"),
    }
  }
}

/// Model size classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeTier {
  /// < 1B parameters (e.g., Qwen 0.8B, SmolLM 360M)
  Tiny,
  /// 1-3B parameters (e.g., Granite 1B, Qwen 2B)
  Small,
  /// 3-9B parameters (e.g., Qwen 4B, Phi-4 Mini)
  Standard,
}

impl std::fmt::Display for SizeTier {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Tiny => write!(f, "tiny"),
      Self::Small => write!(f, "small"),
      Self::Standard => write!(f, "standard"),
    }
  }
}

/// Task type that determines model selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskType {
  /// Quick classification: is this a known problem?
  Triage,
  /// Full diagnostic reasoning.
  Diagnosis,
  /// Safety pipeline Layer 3 (LLM semantic analysis).
  Safety,
}

impl std::fmt::Display for TaskType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Triage => write!(f, "triage"),
      Self::Diagnosis => write!(f, "diagnosis"),
      Self::Safety => write!(f, "safety"),
    }
  }
}

/// An explicit routing rule: for a given (platform, size, task), prefer this model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
  /// Platform filter (None = any platform).
  #[serde(default)]
  pub platform: Option<Platform>,
  /// Size tier filter (None = any size).
  #[serde(default)]
  pub size_tier: Option<SizeTier>,
  /// Task type filter (None = any task).
  #[serde(default)]
  pub task: Option<TaskType>,
  /// Preferred backend (None = any backend).
  #[serde(default)]
  pub backend: Option<Backend>,
  /// Model ID to route to.
  pub model_id: String,
  /// Priority (higher = checked first). Default: 0.
  #[serde(default)]
  pub priority: i32,
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Selection result from the model router.
#[derive(Debug, Clone)]
pub struct ModelSelection {
  /// Model ID from config.
  pub model_id: String,
  /// The model entry.
  pub entry: ModelEntry,
  /// Which backend to use.
  pub backend: Backend,
  /// Why this model was selected (for logging).
  pub reason: String,
}

/// Config-driven multi-model router.
///
/// Selects the best local model based on platform, available memory,
/// task type, and configured routing rules.
pub struct ModelRouter {
  config: ModelRouterConfig,
}

impl ModelRouter {
  /// Create from a parsed config.
  pub fn new(config: ModelRouterConfig) -> Self {
    info!(
        models = config.models.len(),
        rules = config.routing_rules.len(),
        fallback = %config.fallback_model,
        "model router initialized"
    );
    Self { config }
  }

  /// Load config from a TOML file, with fallback to defaults.
  pub fn from_file(path: &Path) -> Result<Self, String> {
    let contents = std::fs::read_to_string(path)
      .map_err(|e| format!("failed to read model router config: {e}"))?;
    let config: ModelRouterConfig =
      toml::from_str(&contents).map_err(|e| format!("failed to parse model router config: {e}"))?;
    Ok(Self::new(config))
  }

  /// Select the best model for the given constraints.
  ///
  /// Matching order:
  /// 1. Check explicit routing rules (sorted by priority descending)
  /// 2. Score all compatible models by (quality_score, memory fit)
  /// 3. Fall back to the configured fallback model
  pub fn select(
    &self,
    platform: Platform,
    available_memory_mb: u32,
    task: TaskType,
    preferred_backend: Option<Backend>,
  ) -> Option<ModelSelection> {
    // Phase 1: Check explicit routing rules
    let mut rules: Vec<&RoutingRule> = self
      .config
      .routing_rules
      .iter()
      .filter(|r| {
        r.platform.map_or(true, |p| p == platform)
          && r.task.map_or(true, |t| t == task)
          && r
            .backend
            .map_or(true, |b| preferred_backend.map_or(true, |pb| pb == b))
      })
      .collect();
    rules.sort_by_key(|b| std::cmp::Reverse(b.priority));

    for rule in &rules {
      if let Some(entry) = self.config.models.get(&rule.model_id) {
        if entry.memory_mb <= available_memory_mb
          && entry.platforms.contains(&platform)
          && entry.capabilities.contains(&task)
          && self.has_compatible_backend(entry, preferred_backend)
        {
          let backend = self.pick_backend(entry, preferred_backend, platform);
          debug!(
              model = %rule.model_id,
              backend = %backend,
              "selected via routing rule (priority {})",
              rule.priority,
          );
          return Some(ModelSelection {
            model_id: rule.model_id.clone(),
            entry: entry.clone(),
            backend,
            reason: format!("routing rule (priority {})", rule.priority),
          });
        }
      }
    }

    // Phase 2: Score all compatible models
    let mut candidates: Vec<(&String, &ModelEntry)> = self
      .config
      .models
      .iter()
      .filter(|(_, entry)| {
        entry.memory_mb <= available_memory_mb
          && entry.platforms.contains(&platform)
          && entry.capabilities.contains(&task)
          && self.has_compatible_backend(entry, preferred_backend)
      })
      .collect();

    // Sort by quality_score descending, then memory ascending (prefer smaller on tie)
    candidates.sort_by(|a, b| {
      b.1
        .quality_score
        .cmp(&a.1.quality_score)
        .then(a.1.memory_mb.cmp(&b.1.memory_mb))
    });

    if let Some((id, entry)) = candidates.first() {
      let backend = self.pick_backend(entry, preferred_backend, platform);
      debug!(
          model = %id,
          quality = entry.quality_score,
          memory_mb = entry.memory_mb,
          backend = %backend,
          "selected by quality score"
      );
      return Some(ModelSelection {
        model_id: (*id).clone(),
        entry: (*entry).clone(),
        backend,
        reason: format!("best quality score ({})", entry.quality_score),
      });
    }

    // Phase 3: Fallback
    if let Some(entry) = self.config.models.get(&self.config.fallback_model) {
      let backend = self.pick_backend(entry, preferred_backend, platform);
      warn!(
          model = %self.config.fallback_model,
          "no compatible model found, using fallback"
      );
      return Some(ModelSelection {
        model_id: self.config.fallback_model.clone(),
        entry: entry.clone(),
        backend,
        reason: "fallback (no compatible model found)".to_string(),
      });
    }

    None
  }

  /// List all model IDs in the config.
  pub fn available_models(&self) -> Vec<&str> {
    self.config.models.keys().map(|k| k.as_str()).collect()
  }

  /// Get a model entry by ID.
  pub fn get_model(&self, model_id: &str) -> Option<&ModelEntry> {
    self.config.models.get(model_id)
  }

  fn has_compatible_backend(&self, entry: &ModelEntry, preferred: Option<Backend>) -> bool {
    match preferred {
      Some(b) => entry.backends.contains(&b),
      None => !entry.backends.is_empty(),
    }
  }

  fn pick_backend(
    &self,
    entry: &ModelEntry,
    preferred: Option<Backend>,
    platform: Platform,
  ) -> Backend {
    if let Some(b) = preferred {
      if entry.backends.contains(&b) {
        return b;
      }
    }
    // Platform-aware backend preference
    let preference = match platform {
      Platform::MacOS => [
        Backend::Mlx,
        Backend::Gguf,
        Backend::Ollama,
        Backend::CopilotRuntime,
      ],
      Platform::Windows => [
        Backend::CopilotRuntime,
        Backend::Ollama,
        Backend::Gguf,
        Backend::Mlx,
      ],
      Platform::Linux => [
        Backend::Gguf,
        Backend::Ollama,
        Backend::Mlx,
        Backend::CopilotRuntime,
      ],
    };
    for b in &preference {
      if entry.backends.contains(b) {
        return *b;
      }
    }
    entry.backends.first().copied().unwrap_or(Backend::Ollama)
  }
}

// ---------------------------------------------------------------------------
// Default config (embedded)
// ---------------------------------------------------------------------------

/// Generate a default ModelRouterConfig with our known models.
pub fn default_config() -> ModelRouterConfig {
  let mut models = HashMap::new();

  models.insert(
    "qwen35_0_8b".to_string(),
    ModelEntry {
      name: "Qwen 3.5 Small 0.8B Q4_K_M".to_string(),
      ollama_tag: Some("qwen3.5:0.8b".to_string()),
      gguf_filename: Some("qwen3.5-small-0.8b-q4_k_m.gguf".to_string()),
      mlx_model_id: Some("mlx-community/Qwen3.5-0.8B-4bit".to_string()),
      memory_mb: 533,
      backends: vec![Backend::Ollama, Backend::Gguf, Backend::Mlx],
      platforms: vec![Platform::MacOS, Platform::Windows, Platform::Linux],
      size_tier: SizeTier::Tiny,
      capabilities: vec![TaskType::Triage, TaskType::Diagnosis],
      quality_score: 45,
    },
  );

  models.insert(
    "granite_1b".to_string(),
    ModelEntry {
      name: "Granite 4.0 H 1B Q4_K_M".to_string(),
      ollama_tag: Some("granite4.0:1b".to_string()),
      gguf_filename: Some("granite-4.0-h-1b-q4_k_m.gguf".to_string()),
      mlx_model_id: None,
      memory_mb: 900,
      backends: vec![Backend::Ollama, Backend::Gguf],
      platforms: vec![Platform::MacOS, Platform::Windows, Platform::Linux],
      size_tier: SizeTier::Small,
      capabilities: vec![TaskType::Triage, TaskType::Diagnosis, TaskType::Safety],
      quality_score: 55,
    },
  );

  models.insert(
    "qwen35_2b".to_string(),
    ModelEntry {
      name: "Qwen 3.5 Small 2B Q4_K_M".to_string(),
      ollama_tag: Some("qwen3.5:2b-q4_K_M".to_string()),
      gguf_filename: Some("qwen3.5-small-2b-q4_k_m.gguf".to_string()),
      mlx_model_id: Some("mlx-community/Qwen3.5-2B-4bit".to_string()),
      memory_mb: 1280,
      backends: vec![Backend::Ollama, Backend::Gguf, Backend::Mlx],
      platforms: vec![Platform::MacOS, Platform::Windows, Platform::Linux],
      size_tier: SizeTier::Small,
      capabilities: vec![TaskType::Triage, TaskType::Diagnosis, TaskType::Safety],
      quality_score: 60,
    },
  );

  models.insert(
    "qwen35_4b".to_string(),
    ModelEntry {
      name: "Qwen 3.5 Small 4B Q4_K_M".to_string(),
      ollama_tag: Some("qwen3.5:4b-q4_K_M".to_string()),
      gguf_filename: Some("qwen3.5-small-4b-q4_k_m.gguf".to_string()),
      mlx_model_id: Some("mlx-community/Qwen3.5-4B-4bit".to_string()),
      memory_mb: 2740,
      backends: vec![Backend::Ollama, Backend::Gguf, Backend::Mlx],
      platforms: vec![Platform::MacOS, Platform::Windows, Platform::Linux],
      size_tier: SizeTier::Standard,
      capabilities: vec![TaskType::Triage, TaskType::Diagnosis, TaskType::Safety],
      quality_score: 70,
    },
  );

  models.insert(
    "qwen35_9b".to_string(),
    ModelEntry {
      name: "Qwen 3.5 Small 9B Q4_K_M".to_string(),
      ollama_tag: Some("qwen3.5:9b-q4_K_M".to_string()),
      gguf_filename: Some("qwen3.5-small-9b-q4_k_m.gguf".to_string()),
      mlx_model_id: Some("mlx-community/Qwen3.5-9B-4bit".to_string()),
      memory_mb: 6000,
      backends: vec![Backend::Ollama, Backend::Gguf, Backend::Mlx],
      platforms: vec![Platform::MacOS, Platform::Windows, Platform::Linux],
      size_tier: SizeTier::Standard,
      capabilities: vec![TaskType::Triage, TaskType::Diagnosis, TaskType::Safety],
      quality_score: 85,
    },
  );

  ModelRouterConfig {
    models,
    routing_rules: vec![
      // macOS MLX preference is handled by pick_backend(), no rule needed.
      // Windows: prefer Copilot Runtime when available (future)
      RoutingRule {
        platform: Some(Platform::Windows),
        size_tier: None,
        task: Some(TaskType::Triage),
        backend: Some(Backend::CopilotRuntime),
        model_id: "granite_1b".to_string(),
        priority: 10,
      },
      // Safety tasks: prefer Granite (better function calling / tool use)
      RoutingRule {
        platform: None,
        size_tier: None,
        task: Some(TaskType::Safety),
        backend: None,
        model_id: "granite_1b".to_string(),
        priority: 5,
      },
    ],
    fallback_model: "qwen35_0_8b".to_string(),
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn test_config() -> ModelRouterConfig {
    default_config()
  }

  #[test]
  fn default_config_is_valid() {
    let cfg = test_config();
    assert!(!cfg.models.is_empty());
    assert!(cfg.models.contains_key("qwen35_0_8b"));
    assert!(cfg.models.contains_key("granite_1b"));
    assert!(cfg.models.contains_key("qwen35_4b"));
  }

  #[test]
  fn select_tiny_model_for_constrained_memory() {
    let router = ModelRouter::new(test_config());
    let selection = router
      .select(Platform::MacOS, 600, TaskType::Triage, None)
      .expect("should find a model");
    assert_eq!(selection.model_id, "qwen35_0_8b");
    assert!(selection.entry.memory_mb <= 600);
  }

  #[test]
  fn select_best_model_for_standard_memory() {
    let router = ModelRouter::new(test_config());
    let selection = router
      .select(Platform::Linux, 3000, TaskType::Diagnosis, None)
      .expect("should find a model");
    // Should pick highest quality that fits in 3000MB
    assert!(selection.entry.memory_mb <= 3000);
    assert!(selection.entry.quality_score >= 55);
  }

  #[test]
  fn select_9b_for_comfortable_memory() {
    let router = ModelRouter::new(test_config());
    let selection = router
      .select(Platform::MacOS, 8000, TaskType::Diagnosis, None)
      .expect("should find a model");
    assert_eq!(selection.model_id, "qwen35_9b");
  }

  #[test]
  fn routing_rule_overrides_quality_score() {
    let router = ModelRouter::new(test_config());
    // Safety task should prefer granite_1b per routing rule
    let selection = router
      .select(Platform::Linux, 1000, TaskType::Safety, None)
      .expect("should find a model");
    assert_eq!(selection.model_id, "granite_1b");
    assert!(selection.reason.contains("routing rule"));
  }

  #[test]
  fn no_model_fits_returns_fallback() {
    let router = ModelRouter::new(test_config());
    // 100MB — nothing fits
    let selection = router.select(Platform::MacOS, 100, TaskType::Diagnosis, None);
    // Fallback model is qwen35_0_8b but it's 533MB, so it may not fit either
    // The fallback is returned even if it doesn't fit (caller handles this)
    if let Some(sel) = selection {
      assert_eq!(sel.model_id, "qwen35_0_8b");
      assert!(sel.reason.contains("fallback"));
    }
  }

  #[test]
  fn preferred_backend_is_respected() {
    let router = ModelRouter::new(test_config());
    let selection = router
      .select(
        Platform::MacOS,
        8000,
        TaskType::Diagnosis,
        Some(Backend::Ollama),
      )
      .expect("should find a model");
    assert_eq!(selection.backend, Backend::Ollama);
  }

  #[test]
  fn macos_prefers_mlx_backend() {
    let router = ModelRouter::new(test_config());
    let selection = router
      .select(Platform::MacOS, 8000, TaskType::Diagnosis, None)
      .expect("should find a model");
    // qwen35_9b supports MLX and macOS prefers it
    if selection.entry.backends.contains(&Backend::Mlx) {
      assert_eq!(selection.backend, Backend::Mlx);
    }
  }

  #[test]
  fn platform_current_returns_valid() {
    let p = Platform::current();
    // Just verify it doesn't panic
    let _ = p.to_string();
  }

  #[test]
  fn available_models_lists_all() {
    let router = ModelRouter::new(test_config());
    let models = router.available_models();
    assert!(models.len() >= 5);
    assert!(models.contains(&"qwen35_0_8b"));
    assert!(models.contains(&"granite_1b"));
  }

  #[test]
  fn get_model_returns_entry() {
    let router = ModelRouter::new(test_config());
    let entry = router.get_model("granite_1b").expect("should exist");
    assert_eq!(entry.memory_mb, 900);
    assert!(entry.capabilities.contains(&TaskType::Safety));
  }

  #[test]
  fn get_model_returns_none_for_unknown() {
    let router = ModelRouter::new(test_config());
    assert!(router.get_model("nonexistent").is_none());
  }

  #[test]
  fn config_serialization_roundtrip() {
    let cfg = test_config();
    let toml_str = toml::to_string_pretty(&cfg).expect("serialize");
    let parsed: ModelRouterConfig = toml::from_str(&toml_str).expect("deserialize");
    assert_eq!(parsed.models.len(), cfg.models.len());
    assert_eq!(parsed.fallback_model, cfg.fallback_model);
  }

  #[test]
  fn size_tier_ordering() {
    assert!(SizeTier::Tiny < SizeTier::Small);
    assert!(SizeTier::Small < SizeTier::Standard);
  }

  #[test]
  fn backend_display() {
    assert_eq!(Backend::Ollama.to_string(), "ollama");
    assert_eq!(Backend::Mlx.to_string(), "mlx");
    assert_eq!(Backend::CopilotRuntime.to_string(), "copilot_runtime");
  }

  #[test]
  fn task_type_display() {
    assert_eq!(TaskType::Triage.to_string(), "triage");
    assert_eq!(TaskType::Diagnosis.to_string(), "diagnosis");
    assert_eq!(TaskType::Safety.to_string(), "safety");
  }
}
