//! Routing configuration with TOML deserialization.

use serde::{Deserialize, Serialize};

/// Configuration for the diagnostic routing engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
  /// Minimum similarity for signature match (Stage 1). Default: 0.75
  #[serde(default = "default_signature_threshold")]
  pub signature_threshold: f32,

  /// Minimum confidence from local LLM (Stage 2). Default: 0.70
  #[serde(default = "default_llm_confidence_threshold")]
  pub llm_confidence_threshold: f32,

  /// Minimum RAG confidence to short-circuit to a JFX index match before the
  /// LLM (SRCH-02). The top result must also be a fix/signature doc carrying a
  /// `fix_package_id`. Default: 0.5
  #[serde(default = "default_rag_match_threshold")]
  pub rag_match_threshold: f32,

  /// Whether cloud escalation (Stage 3) is enabled. Default: true
  #[serde(default = "default_cloud_enabled")]
  pub cloud_enabled: bool,

  /// Cloud API URL for escalation. Default: "https://api.justfixit.ai"
  #[serde(default = "default_cloud_api_url")]
  pub cloud_api_url: String,

  /// Cloud API timeout in seconds. Default: 30
  #[serde(default = "default_cloud_timeout_secs")]
  pub cloud_timeout_secs: u64,
}

fn default_signature_threshold() -> f32 {
  0.75
}
fn default_llm_confidence_threshold() -> f32 {
  0.70
}
fn default_rag_match_threshold() -> f32 {
  0.5
}
fn default_cloud_enabled() -> bool {
  true
}
fn default_cloud_api_url() -> String {
  "https://api.justfixit.ai".to_string()
}
fn default_cloud_timeout_secs() -> u64 {
  30
}

impl Default for RoutingConfig {
  fn default() -> Self {
    Self {
      signature_threshold: default_signature_threshold(),
      llm_confidence_threshold: default_llm_confidence_threshold(),
      rag_match_threshold: default_rag_match_threshold(),
      cloud_enabled: default_cloud_enabled(),
      cloud_api_url: default_cloud_api_url(),
      cloud_timeout_secs: default_cloud_timeout_secs(),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_config_values() {
    let cfg = RoutingConfig::default();
    assert!((cfg.signature_threshold - 0.75).abs() < f32::EPSILON);
    assert!((cfg.llm_confidence_threshold - 0.70).abs() < f32::EPSILON);
    assert!(cfg.cloud_enabled);
    assert_eq!(cfg.cloud_api_url, "https://api.justfixit.ai");
    assert_eq!(cfg.cloud_timeout_secs, 30);
  }

  #[test]
  fn config_serialization_roundtrip() {
    let cfg = RoutingConfig {
      signature_threshold: 0.80,
      llm_confidence_threshold: 0.65,
      rag_match_threshold: 0.55,
      cloud_enabled: false,
      cloud_api_url: "https://custom.api.dev".to_string(),
      cloud_timeout_secs: 15,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let deserialized: RoutingConfig = serde_json::from_str(&json).unwrap();
    assert!((deserialized.signature_threshold - 0.80).abs() < f32::EPSILON);
    assert!((deserialized.llm_confidence_threshold - 0.65).abs() < f32::EPSILON);
    assert!(!deserialized.cloud_enabled);
    assert_eq!(deserialized.cloud_api_url, "https://custom.api.dev");
    assert_eq!(deserialized.cloud_timeout_secs, 15);
  }

  #[test]
  fn toml_deserialization() {
    let toml_str = r#"
            signature_threshold = 0.75
            llm_confidence_threshold = 0.70
            cloud_enabled = true
            cloud_api_url = "https://api.justfixit.ai"
            cloud_timeout_secs = 30
        "#;
    let cfg: RoutingConfig = toml::from_str(toml_str).unwrap();
    assert!((cfg.signature_threshold - 0.75).abs() < f32::EPSILON);
    assert!((cfg.llm_confidence_threshold - 0.70).abs() < f32::EPSILON);
    assert!(cfg.cloud_enabled);
    assert_eq!(cfg.cloud_api_url, "https://api.justfixit.ai");
    assert_eq!(cfg.cloud_timeout_secs, 30);
  }

  #[test]
  fn partial_toml_uses_defaults() {
    let toml_str = r#"
            signature_threshold = 0.90
        "#;
    let cfg: RoutingConfig = toml::from_str(toml_str).unwrap();
    assert!((cfg.signature_threshold - 0.90).abs() < f32::EPSILON);
    // Rest should be defaults
    assert!((cfg.llm_confidence_threshold - 0.70).abs() < f32::EPSILON);
    assert!(cfg.cloud_enabled);
    assert_eq!(cfg.cloud_api_url, "https://api.justfixit.ai");
    assert_eq!(cfg.cloud_timeout_secs, 30);
  }
}
