use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentData {
  pub accepted: bool,
  pub accepted_at: Option<String>,
  pub version: String,
}

fn consent_path() -> PathBuf {
  let home = dirs::home_dir().unwrap_or_else(|| "/tmp".into());
  home.join(".justfixit").join("consent.json")
}

#[tauri::command]
pub async fn save_consent(version: String, accepted_at: String) -> Result<(), String> {
  let data = ConsentData {
    accepted: true,
    accepted_at: Some(accepted_at),
    version,
  };

  let path = consent_path();
  if let Some(parent) = path.parent() {
    std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create ~/.justfixit/: {e}"))?;
  }

  let json =
    serde_json::to_string_pretty(&data).map_err(|e| format!("Failed to serialize consent: {e}"))?;

  std::fs::write(&path, json).map_err(|e| format!("Failed to write consent.json: {e}"))?;

  Ok(())
}

#[tauri::command]
pub async fn get_consent() -> Result<Option<ConsentData>, String> {
  let path = consent_path();
  if !path.exists() {
    return Ok(None);
  }

  let contents =
    std::fs::read_to_string(&path).map_err(|e| format!("Failed to read consent.json: {e}"))?;

  let data: ConsentData =
    serde_json::from_str(&contents).map_err(|e| format!("Failed to parse consent.json: {e}"))?;

  Ok(Some(data))
}
