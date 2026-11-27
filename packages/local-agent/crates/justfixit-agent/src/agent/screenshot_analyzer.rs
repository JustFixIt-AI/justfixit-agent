//! Screenshot analysis module for visual error detection.
//!
//! Builds prompts for vision models and parses structured responses.
//! The actual LLM call is NOT in this module — callers handle model
//! loading and inference. This module is pure prompt engineering and
//! response parsing.

use serde::{Deserialize, Serialize};
use std::fmt;

// ---------------------------------------------------------------------------
// ErrorType
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorType {
  ErrorDialog,
  CrashReport,
  BlueScreen,
  UpdateFailure,
  PermissionDenied,
  NetworkError,
  DiskFull,
  ApplicationHang,
  Unknown,
}

impl fmt::Display for ErrorType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::ErrorDialog => write!(f, "error_dialog"),
      Self::CrashReport => write!(f, "crash_report"),
      Self::BlueScreen => write!(f, "blue_screen"),
      Self::UpdateFailure => write!(f, "update_failure"),
      Self::PermissionDenied => write!(f, "permission_denied"),
      Self::NetworkError => write!(f, "network_error"),
      Self::DiskFull => write!(f, "disk_full"),
      Self::ApplicationHang => write!(f, "application_hang"),
      Self::Unknown => write!(f, "unknown"),
    }
  }
}

// ---------------------------------------------------------------------------
// DetectedError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedError {
  pub error_type: ErrorType,
  pub description: String,
  pub confidence: f64,
  pub location: Option<String>,
}

// ---------------------------------------------------------------------------
// ScreenshotAnalysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenshotAnalysis {
  pub detected_errors: Vec<DetectedError>,
  pub confidence: f64,
  pub raw_description: String,
}

// ---------------------------------------------------------------------------
// ScreenshotAnalyzer
// ---------------------------------------------------------------------------

pub struct ScreenshotAnalyzer {
  enabled: bool,
}

impl ScreenshotAnalyzer {
  pub fn from_env() -> Self {
    let enabled = std::env::var("JUSTFIXIT_SCREENSHOT_ANALYSIS")
      .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
      .unwrap_or(false);
    Self { enabled }
  }

  pub fn new(enabled: bool) -> Self {
    Self { enabled }
  }

  pub fn is_enabled(&self) -> bool {
    self.enabled
  }

  pub fn build_analysis_prompt(image_description: &str) -> String {
    format!(
      r#"You are a computer repair diagnostic AI. Analyze the following screenshot description and identify any error conditions visible on screen.

Screenshot description: {image_description}

Respond with a JSON object containing:
- "detected_errors": array of objects, each with:
  - "error_type": one of "error_dialog", "crash_report", "blue_screen", "update_failure", "permission_denied", "network_error", "disk_full", "application_hang", "unknown"
  - "description": string describing the error
  - "confidence": float 0.0-1.0
  - "location": optional string like "dialog box", "notification", "status bar", or null
- "confidence": float 0.0-1.0 overall confidence
- "raw_description": string summarizing what you see

If no errors are detected, return an empty detected_errors array with confidence 1.0."#
    )
  }

  pub fn parse_analysis_response(response: &str) -> Result<ScreenshotAnalysis, String> {
    let trimmed = response.trim();

    // Try to extract JSON from markdown code blocks
    let json_str = if let Some(start) = trimmed.find("```json") {
      let after = &trimmed[start + 7..];
      if let Some(end) = after.find("```") {
        after[..end].trim()
      } else {
        trimmed
      }
    } else if let Some(start) = trimmed.find("```") {
      let after = &trimmed[start + 3..];
      if let Some(end) = after.find("```") {
        after[..end].trim()
      } else {
        trimmed
      }
    } else {
      trimmed
    };

    serde_json::from_str::<ScreenshotAnalysis>(json_str)
      .map_err(|e| format!("failed to parse screenshot analysis JSON: {e}"))
  }

  pub fn should_trigger_repair(analysis: &ScreenshotAnalysis) -> bool {
    analysis.detected_errors.iter().any(|e| e.confidence > 0.8)
  }

  pub fn analysis_to_symptoms(analysis: &ScreenshotAnalysis) -> Vec<String> {
    analysis
      .detected_errors
      .iter()
      .filter(|e| e.confidence > 0.5)
      .map(|e| {
        let location_suffix = e
          .location
          .as_ref()
          .map(|l| format!(" (visible in {l})"))
          .unwrap_or_default();
        format!(
          "screenshot detected {}: {}{}",
          e.error_type, e.description, location_suffix
        )
      })
      .collect()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_analysis() -> ScreenshotAnalysis {
    ScreenshotAnalysis {
      detected_errors: vec![
        DetectedError {
          error_type: ErrorType::ErrorDialog,
          description: "Application has stopped working".into(),
          confidence: 0.95,
          location: Some("dialog box".into()),
        },
        DetectedError {
          error_type: ErrorType::DiskFull,
          description: "Low disk space warning".into(),
          confidence: 0.60,
          location: Some("notification".into()),
        },
      ],
      confidence: 0.90,
      raw_description: "Desktop with error dialog and notification".into(),
    }
  }

  #[test]
  fn default_is_disabled() {
    let analyzer = ScreenshotAnalyzer::new(false);
    assert!(!analyzer.is_enabled());
  }

  #[test]
  fn new_with_enabled() {
    let analyzer = ScreenshotAnalyzer::new(true);
    assert!(analyzer.is_enabled());
    let analyzer = ScreenshotAnalyzer::new(false);
    assert!(!analyzer.is_enabled());
  }

  #[test]
  fn build_prompt_contains_description() {
    let prompt =
      ScreenshotAnalyzer::build_analysis_prompt("A blue screen with stop code 0x0000007E");
    assert!(prompt.contains("A blue screen with stop code 0x0000007E"));
    assert!(prompt.contains("detected_errors"));
    assert!(prompt.contains("error_type"));
    assert!(prompt.contains("blue_screen"));
  }

  #[test]
  fn parse_valid_json_response() {
    let json = r#"{
            "detected_errors": [
                {
                    "error_type": "blue_screen",
                    "description": "BSOD with IRQL_NOT_LESS_OR_EQUAL",
                    "confidence": 0.98,
                    "location": "full screen"
                }
            ],
            "confidence": 0.98,
            "raw_description": "Blue screen of death"
        }"#;

    let analysis = ScreenshotAnalyzer::parse_analysis_response(json).unwrap();
    assert_eq!(analysis.detected_errors.len(), 1);
    assert_eq!(
      analysis.detected_errors[0].error_type,
      ErrorType::BlueScreen
    );
    assert!((analysis.confidence - 0.98).abs() < f64::EPSILON);
  }

  #[test]
  fn parse_json_in_code_block() {
    let response = r#"Here is my analysis:
```json
{
    "detected_errors": [],
    "confidence": 1.0,
    "raw_description": "Clean desktop"
}
```"#;

    let analysis = ScreenshotAnalyzer::parse_analysis_response(response).unwrap();
    assert!(analysis.detected_errors.is_empty());
    assert!((analysis.confidence - 1.0).abs() < f64::EPSILON);
  }

  #[test]
  fn parse_invalid_json_returns_error() {
    let result = ScreenshotAnalyzer::parse_analysis_response("not json at all");
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("failed to parse"));
  }

  #[test]
  fn parse_empty_response_returns_error() {
    let result = ScreenshotAnalyzer::parse_analysis_response("");
    assert!(result.is_err());
  }

  #[test]
  fn should_trigger_repair_high_confidence() {
    let analysis = sample_analysis();
    assert!(ScreenshotAnalyzer::should_trigger_repair(&analysis));
  }

  #[test]
  fn should_trigger_repair_no_high_confidence() {
    let analysis = ScreenshotAnalysis {
      detected_errors: vec![DetectedError {
        error_type: ErrorType::Unknown,
        description: "Maybe an issue".into(),
        confidence: 0.50,
        location: None,
      }],
      confidence: 0.50,
      raw_description: "Unclear".into(),
    };
    assert!(!ScreenshotAnalyzer::should_trigger_repair(&analysis));
  }

  #[test]
  fn should_trigger_repair_empty_errors() {
    let analysis = ScreenshotAnalysis {
      detected_errors: vec![],
      confidence: 1.0,
      raw_description: "Clean desktop".into(),
    };
    assert!(!ScreenshotAnalyzer::should_trigger_repair(&analysis));
  }

  #[test]
  fn should_trigger_repair_boundary_not_triggered() {
    let analysis = ScreenshotAnalysis {
      detected_errors: vec![DetectedError {
        error_type: ErrorType::NetworkError,
        description: "Connection timeout".into(),
        confidence: 0.8, // Exactly 0.8 — threshold is > 0.8
        location: None,
      }],
      confidence: 0.8,
      raw_description: "Network error".into(),
    };
    assert!(!ScreenshotAnalyzer::should_trigger_repair(&analysis));
  }

  #[test]
  fn analysis_to_symptoms_filters_low_confidence() {
    let analysis = ScreenshotAnalysis {
      detected_errors: vec![
        DetectedError {
          error_type: ErrorType::CrashReport,
          description: "App crashed".into(),
          confidence: 0.90,
          location: Some("dialog box".into()),
        },
        DetectedError {
          error_type: ErrorType::Unknown,
          description: "Something odd".into(),
          confidence: 0.30, // Below 0.5 threshold
          location: None,
        },
      ],
      confidence: 0.70,
      raw_description: "Mixed signals".into(),
    };

    let symptoms = ScreenshotAnalyzer::analysis_to_symptoms(&analysis);
    assert_eq!(symptoms.len(), 1);
    assert!(symptoms[0].contains("crash_report"));
    assert!(symptoms[0].contains("App crashed"));
    assert!(symptoms[0].contains("dialog box"));
  }

  #[test]
  fn analysis_to_symptoms_includes_location() {
    let analysis = sample_analysis();
    let symptoms = ScreenshotAnalyzer::analysis_to_symptoms(&analysis);
    assert_eq!(symptoms.len(), 2);
    assert!(symptoms[0].contains("(visible in dialog box)"));
    assert!(symptoms[1].contains("(visible in notification)"));
  }

  #[test]
  fn analysis_to_symptoms_no_location() {
    let analysis = ScreenshotAnalysis {
      detected_errors: vec![DetectedError {
        error_type: ErrorType::ApplicationHang,
        description: "App not responding".into(),
        confidence: 0.85,
        location: None,
      }],
      confidence: 0.85,
      raw_description: "Frozen app".into(),
    };

    let symptoms = ScreenshotAnalyzer::analysis_to_symptoms(&analysis);
    assert_eq!(symptoms.len(), 1);
    assert!(!symptoms[0].contains("visible in"));
  }

  #[test]
  fn error_type_display() {
    assert_eq!(ErrorType::ErrorDialog.to_string(), "error_dialog");
    assert_eq!(ErrorType::CrashReport.to_string(), "crash_report");
    assert_eq!(ErrorType::BlueScreen.to_string(), "blue_screen");
    assert_eq!(ErrorType::UpdateFailure.to_string(), "update_failure");
    assert_eq!(ErrorType::PermissionDenied.to_string(), "permission_denied");
    assert_eq!(ErrorType::NetworkError.to_string(), "network_error");
    assert_eq!(ErrorType::DiskFull.to_string(), "disk_full");
    assert_eq!(ErrorType::ApplicationHang.to_string(), "application_hang");
    assert_eq!(ErrorType::Unknown.to_string(), "unknown");
  }

  #[test]
  fn error_type_serde_roundtrip() {
    let error_type = ErrorType::BlueScreen;
    let json = serde_json::to_string(&error_type).unwrap();
    assert_eq!(json, "\"blue_screen\"");
    let deserialized: ErrorType = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized, ErrorType::BlueScreen);
  }

  #[test]
  fn screenshot_analysis_serde_roundtrip() {
    let analysis = sample_analysis();
    let json = serde_json::to_string(&analysis).unwrap();
    let deserialized: ScreenshotAnalysis = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.detected_errors.len(), 2);
    assert!((deserialized.confidence - 0.90).abs() < f64::EPSILON);
  }
}
