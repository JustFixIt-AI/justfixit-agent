use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
pub struct FixOutcome {
  pub timestamp: String,
  pub issue_id: String,
  pub fix_summary: String,
  pub success: bool,
  pub steps_completed: u32,
  pub snapshot_name: Option<String>,
  /// Absolute file paths modified during fix execution.
  /// Used for targeted APFS rollback on macOS.
  #[serde(default)]
  pub changed_paths: Vec<String>,
  pub verified: Option<bool>,
  pub verification_note: Option<String>,
  pub error: Option<String>,
}

fn outcomes_path() -> Result<PathBuf, String> {
  let home = dirs::home_dir().ok_or_else(|| "Unable to resolve home directory".to_string())?;
  Ok(home.join(".justfixit").join("audit").join("outcomes.jsonl"))
}

pub fn record_outcome(outcome: &FixOutcome) -> Result<(), String> {
  let path = outcomes_path()?;
  if let Some(parent) = path.parent() {
    crate::logging::ensure_private_dir(parent)
      .map_err(|e| format!("Failed to create private audit dir: {e}"))?;
  }

  let json =
    serde_json::to_string(outcome).map_err(|e| format!("Failed to serialize outcome: {e}"))?;

  use std::io::Write;
  let mut file = crate::logging::open_private_append(&path)
    .map_err(|e| format!("Failed to open outcomes.jsonl: {e}"))?;

  writeln!(file, "{json}").map_err(|e| format!("Failed to write outcome: {e}"))?;

  Ok(())
}

#[tauri::command]
pub async fn record_fix_outcome(
  issue_id: String,
  fix_summary: String,
  success: bool,
  steps_completed: u32,
  snapshot_name: Option<String>,
  changed_paths: Option<Vec<String>>,
  verified: Option<bool>,
  verification_note: Option<String>,
  error: Option<String>,
) -> Result<(), String> {
  let outcome = FixOutcome {
    timestamp: chrono::Utc::now().to_rfc3339(),
    issue_id,
    fix_summary,
    success,
    steps_completed,
    snapshot_name,
    changed_paths: changed_paths.unwrap_or_default(),
    verified,
    verification_note,
    error,
  };

  record_outcome(&outcome)
}
