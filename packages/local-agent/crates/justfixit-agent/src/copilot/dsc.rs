//! DSC v3 (Desired State Configuration) connector for justfixit-agent.
//!
//! Maps Windows DSC v3 drift detection results to JFX fix packages.
//! DSC v3 is Microsoft's configuration management system that defines
//! "desired state" and detects when a machine drifts from it.
//!
//! ## Architecture
//!
//! 1. DSC v3 runs a configuration test (via `dsc resource test`)
//! 2. justfixit reads the drift results (JSON output)
//! 3. `drift_to_jfx()` maps each drift item to a candidate JFX package
//! 4. The safety pipeline decides which fixes to execute
//!
//! ## Status
//!
//! Design stub — DSC v3 is in preview. Types compile and are tested,
//! but runtime behavior requires Windows + DSC v3 installed.

use serde::{Deserialize, Serialize};

/// Configuration for the DSC v3 connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscConfig {
  /// Whether DSC integration is enabled.
  pub enabled: bool,
  /// Path to the DSC v3 binary (default: "dsc" in PATH).
  pub dsc_binary: String,
  /// Path to the DSC configuration document (YAML/JSON).
  pub config_path: Option<String>,
  /// How often to run drift detection (in minutes, 0 = manual only).
  pub poll_interval_minutes: u32,
  /// Whether to auto-fix drift when detected.
  pub auto_remediate: bool,
}

impl Default for DscConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      dsc_binary: "dsc".into(),
      config_path: None,
      poll_interval_minutes: 0,
      auto_remediate: false,
    }
  }
}

/// A single DSC drift result from `dsc resource test`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscDriftItem {
  /// The DSC resource type (e.g., "Microsoft.Windows/Registry").
  pub resource_type: String,
  /// The resource instance name.
  pub name: String,
  /// Whether the resource is in desired state.
  pub in_desired_state: bool,
  /// Properties that differ from desired state.
  pub diff_properties: Vec<DscPropertyDiff>,
}

/// A single property difference in a DSC drift result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscPropertyDiff {
  /// Property name (e.g., "Value", "Ensure", "State").
  pub property: String,
  /// Expected (desired) value.
  pub expected: String,
  /// Actual (current) value.
  pub actual: String,
}

/// A candidate JFX fix mapped from a DSC drift item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DscFixCandidate {
  /// The DSC drift item that triggered this candidate.
  pub drift_item: DscDriftItem,
  /// The JFX package ID to apply (if a mapping exists).
  pub jfx_package_id: Option<String>,
  /// Confidence that this JFX package will resolve the drift (0.0-1.0).
  pub confidence: f64,
  /// Human-readable reason for the mapping.
  pub reason: String,
}

/// Errors from the DSC connector.
#[derive(Debug, thiserror::Error)]
pub enum DscError {
  #[error("DSC integration is disabled")]
  Disabled,
  #[error("DSC binary not found: {0}")]
  BinaryNotFound(String),
  #[error("DSC configuration not found: {0}")]
  ConfigNotFound(String),
  #[error("DSC test failed: {0}")]
  TestFailed(String),
  #[error("failed to parse DSC output: {0}")]
  ParseError(String),
  #[error("not running on Windows")]
  NotWindows,
}

/// Known DSC resource type to JFX package mappings.
///
/// These are the well-known mappings between DSC v3 resource types
/// and their corresponding JFX fix packages. When a drift is detected
/// for one of these resource types, we can suggest a specific fix.
const DSC_TO_JFX_MAPPINGS: &[(&str, &str, &str)] = &[
  (
    "Microsoft.Windows.Update",
    "com.microsoft.windows-update.reset",
    "Windows Update service drift detected",
  ),
  (
    "Microsoft.Windows.Defender",
    "com.microsoft.defender.repair",
    "Windows Defender configuration drift detected",
  ),
  (
    "Microsoft.Windows.Service/Spooler",
    "com.generic.printer-spooler.fix",
    "Print Spooler service drift detected",
  ),
  (
    "Microsoft.Windows.Service/Dnscache",
    "com.generic.dns-cache.flush",
    "DNS Client service drift detected",
  ),
  (
    "Microsoft.Windows.Service/wuauserv",
    "com.microsoft.windows-update.reset",
    "Windows Update service not running",
  ),
  (
    "Microsoft.Windows.Service/BITS",
    "com.microsoft.windows-update.reset",
    "BITS service drift affects Windows Update",
  ),
  (
    "Microsoft.Windows.Store",
    "com.microsoft.store.reset",
    "Microsoft Store configuration drift detected",
  ),
];

/// Map DSC drift detection results to candidate JFX fix packages.
///
/// For each drift item that is NOT in desired state, this function
/// attempts to find a matching JFX package from the known mappings.
/// Items without a known mapping get `jfx_package_id: None` — the
/// diagnostic engine can still attempt to find a fix via RAG search.
pub fn drift_to_jfx(drift_items: &[DscDriftItem]) -> Vec<DscFixCandidate> {
  drift_items
    .iter()
    .filter(|item| !item.in_desired_state)
    .map(|item| {
      let mapping = DSC_TO_JFX_MAPPINGS.iter().find(|(resource, _, _)| {
        item.resource_type == *resource
          || item.resource_type.starts_with(&format!("{resource}/"))
          || item.name.contains(resource)
      });

      match mapping {
        Some((_, jfx_id, reason)) => DscFixCandidate {
          drift_item: item.clone(),
          jfx_package_id: Some((*jfx_id).to_string()),
          confidence: 0.85,
          reason: (*reason).to_string(),
        },
        None => DscFixCandidate {
          drift_item: item.clone(),
          jfx_package_id: None,
          confidence: 0.0,
          reason: format!(
            "no known JFX mapping for DSC resource '{}'",
            item.resource_type
          ),
        },
      }
    })
    .collect()
}

/// Parse DSC v3 JSON output into drift items.
///
/// DSC v3 outputs JSON from `dsc resource test` commands. This function
/// parses that output into our internal `DscDriftItem` representation.
pub fn parse_dsc_output(json_str: &str) -> Result<Vec<DscDriftItem>, DscError> {
  let value: serde_json::Value =
    serde_json::from_str(json_str).map_err(|e| DscError::ParseError(e.to_string()))?;

  if let Some(results) = value.get("results").and_then(|r| r.as_array()) {
    let items: Vec<DscDriftItem> = results
      .iter()
      .filter_map(|r| {
        let resource_type = r.get("type")?.as_str()?.to_string();
        let name = r
          .get("name")
          .and_then(|n| n.as_str())
          .unwrap_or("unknown")
          .to_string();
        let in_desired_state = r
          .get("inDesiredState")
          .and_then(|v| v.as_bool())
          .unwrap_or(true);

        let diff_properties = r
          .get("differingProperties")
          .and_then(|p| p.as_array())
          .map(|props| {
            props
              .iter()
              .filter_map(|p| {
                Some(DscPropertyDiff {
                  property: p.get("property")?.as_str()?.to_string(),
                  expected: p.get("expected").map(|v| v.to_string()).unwrap_or_default(),
                  actual: p.get("actual").map(|v| v.to_string()).unwrap_or_default(),
                })
              })
              .collect()
          })
          .unwrap_or_default();

        Some(DscDriftItem {
          resource_type,
          name,
          in_desired_state,
          diff_properties,
        })
      })
      .collect();

    Ok(items)
  } else if let Some(resource_type) = value.get("type").and_then(|t| t.as_str()) {
    // Single resource result (not wrapped in "results" array)
    let name = value
      .get("name")
      .and_then(|n| n.as_str())
      .unwrap_or("unknown")
      .to_string();
    let in_desired_state = value
      .get("inDesiredState")
      .and_then(|v| v.as_bool())
      .unwrap_or(true);

    Ok(vec![DscDriftItem {
      resource_type: resource_type.to_string(),
      name,
      in_desired_state,
      diff_properties: vec![],
    }])
  } else {
    Err(DscError::ParseError(
      "DSC output has no 'results' array or 'type' field".into(),
    ))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_dsc_config() {
    let config = DscConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.dsc_binary, "dsc");
    assert!(config.config_path.is_none());
    assert_eq!(config.poll_interval_minutes, 0);
    assert!(!config.auto_remediate);
  }

  #[test]
  fn dsc_config_round_trip() {
    let config = DscConfig {
      enabled: true,
      dsc_binary: "C:\\Program Files\\dsc\\dsc.exe".into(),
      config_path: Some("C:\\config\\desired-state.yaml".into()),
      poll_interval_minutes: 60,
      auto_remediate: false,
    };
    let json = serde_json::to_string(&config).expect("serialize");
    let deserialized: DscConfig = serde_json::from_str(&json).expect("deserialize");
    assert!(deserialized.enabled);
    assert_eq!(deserialized.poll_interval_minutes, 60);
  }

  #[test]
  fn drift_to_jfx_filters_desired_state() {
    let items = vec![
      DscDriftItem {
        resource_type: "Microsoft.Windows.Update".into(),
        name: "WindowsUpdate".into(),
        in_desired_state: true,
        diff_properties: vec![],
      },
      DscDriftItem {
        resource_type: "Microsoft.Windows.Defender".into(),
        name: "Defender".into(),
        in_desired_state: false,
        diff_properties: vec![],
      },
    ];

    let candidates = drift_to_jfx(&items);
    assert_eq!(candidates.len(), 1);
    assert_eq!(
      candidates[0].jfx_package_id.as_deref(),
      Some("com.microsoft.defender.repair")
    );
    assert!(candidates[0].confidence > 0.0);
  }

  #[test]
  fn drift_to_jfx_unknown_resource() {
    let items = vec![DscDriftItem {
      resource_type: "Custom.Unknown.Resource".into(),
      name: "something".into(),
      in_desired_state: false,
      diff_properties: vec![],
    }];

    let candidates = drift_to_jfx(&items);
    assert_eq!(candidates.len(), 1);
    assert!(candidates[0].jfx_package_id.is_none());
    assert_eq!(candidates[0].confidence, 0.0);
  }

  #[test]
  fn drift_to_jfx_empty_input() {
    let candidates = drift_to_jfx(&[]);
    assert!(candidates.is_empty());
  }

  #[test]
  fn drift_to_jfx_service_mapping() {
    let items = vec![DscDriftItem {
      resource_type: "Microsoft.Windows.Service/Spooler".into(),
      name: "Spooler".into(),
      in_desired_state: false,
      diff_properties: vec![DscPropertyDiff {
        property: "State".into(),
        expected: "Running".into(),
        actual: "Stopped".into(),
      }],
    }];

    let candidates = drift_to_jfx(&items);
    assert_eq!(candidates.len(), 1);
    assert_eq!(
      candidates[0].jfx_package_id.as_deref(),
      Some("com.generic.printer-spooler.fix")
    );
  }

  #[test]
  fn parse_dsc_output_multi_result() {
    let json = r#"{
            "results": [
                {
                    "type": "Microsoft.Windows.Service/Spooler",
                    "name": "Spooler",
                    "inDesiredState": false,
                    "differingProperties": [
                        {
                            "property": "State",
                            "expected": "Running",
                            "actual": "Stopped"
                        }
                    ]
                },
                {
                    "type": "Microsoft.Windows.Update",
                    "name": "WindowsUpdate",
                    "inDesiredState": true
                }
            ]
        }"#;

    let items = parse_dsc_output(json).expect("parse");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].resource_type, "Microsoft.Windows.Service/Spooler");
    assert!(!items[0].in_desired_state);
    assert_eq!(items[0].diff_properties.len(), 1);
    assert_eq!(items[0].diff_properties[0].property, "State");
    assert!(items[1].in_desired_state);
  }

  #[test]
  fn parse_dsc_output_single_result() {
    let json = r#"{
            "type": "Microsoft.Windows.Defender",
            "name": "Defender",
            "inDesiredState": false
        }"#;

    let items = parse_dsc_output(json).expect("parse");
    assert_eq!(items.len(), 1);
    assert!(!items[0].in_desired_state);
  }

  #[test]
  fn parse_dsc_output_invalid_json() {
    let result = parse_dsc_output("not json");
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), DscError::ParseError(_)));
  }

  #[test]
  fn parse_dsc_output_missing_fields() {
    let json = r#"{"foo": "bar"}"#;
    let result = parse_dsc_output(json);
    assert!(result.is_err());
  }

  #[test]
  fn end_to_end_drift_detection_to_fix() {
    let dsc_json = r#"{
            "results": [
                {
                    "type": "Microsoft.Windows.Service/Dnscache",
                    "name": "DNS Client",
                    "inDesiredState": false,
                    "differingProperties": [
                        {
                            "property": "State",
                            "expected": "Running",
                            "actual": "Stopped"
                        }
                    ]
                },
                {
                    "type": "Custom.App.Config",
                    "name": "MyApp",
                    "inDesiredState": false,
                    "differingProperties": []
                },
                {
                    "type": "Microsoft.Windows.Update",
                    "name": "WU",
                    "inDesiredState": true
                }
            ]
        }"#;

    let items = parse_dsc_output(dsc_json).expect("parse");
    assert_eq!(items.len(), 3);

    let candidates = drift_to_jfx(&items);
    // Only 2 candidates because the WU item is in desired state
    assert_eq!(candidates.len(), 2);

    // DNS drift maps to dns-cache.flush
    assert_eq!(
      candidates[0].jfx_package_id.as_deref(),
      Some("com.generic.dns-cache.flush")
    );
    assert!(candidates[0].confidence > 0.0);

    // Unknown resource has no mapping
    assert!(candidates[1].jfx_package_id.is_none());
  }

  #[test]
  fn error_messages_dsc() {
    assert_eq!(
      DscError::Disabled.to_string(),
      "DSC integration is disabled"
    );
    assert_eq!(DscError::NotWindows.to_string(), "not running on Windows");
    assert_eq!(
      DscError::BinaryNotFound("dsc.exe".into()).to_string(),
      "DSC binary not found: dsc.exe"
    );
  }

  #[test]
  fn dsc_drift_item_serialization() {
    let item = DscDriftItem {
      resource_type: "Microsoft.Windows.Service/Spooler".into(),
      name: "Spooler".into(),
      in_desired_state: false,
      diff_properties: vec![DscPropertyDiff {
        property: "State".into(),
        expected: "Running".into(),
        actual: "Stopped".into(),
      }],
    };

    let json = serde_json::to_string(&item).expect("serialize");
    let deserialized: DscDriftItem = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(
      deserialized.resource_type,
      "Microsoft.Windows.Service/Spooler"
    );
    assert!(!deserialized.in_desired_state);
    assert_eq!(deserialized.diff_properties.len(), 1);
  }

  #[test]
  fn dsc_fix_candidate_serialization() {
    let candidate = DscFixCandidate {
      drift_item: DscDriftItem {
        resource_type: "Test".into(),
        name: "test".into(),
        in_desired_state: false,
        diff_properties: vec![],
      },
      jfx_package_id: Some("com.test.fix".into()),
      confidence: 0.85,
      reason: "test mapping".into(),
    };

    let json = serde_json::to_string(&candidate).expect("serialize");
    assert!(json.contains("com.test.fix"));
    assert!(json.contains("0.85"));
  }
}
