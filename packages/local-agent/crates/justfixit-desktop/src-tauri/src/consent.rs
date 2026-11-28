use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentData {
  pub accepted: bool,
  pub accepted_at: Option<String>,
  pub version: String,
}

fn consent_path() -> Result<PathBuf, String> {
  let home = dirs::home_dir().ok_or_else(|| "Unable to resolve home directory".to_string())?;
  Ok(home.join(".justfixit").join("consent.json"))
}

#[tauri::command]
pub async fn save_consent(version: String, accepted_at: String) -> Result<(), String> {
  let data = ConsentData {
    accepted: true,
    accepted_at: Some(accepted_at),
    version,
  };

  let path = consent_path()?;
  let json =
    serde_json::to_string_pretty(&data).map_err(|e| format!("Failed to serialize consent: {e}"))?;

  crate::logging::write_private_atomic(&path, json.as_bytes())
    .map_err(|e| format!("Failed to write consent.json: {e}"))?;

  Ok(())
}

#[tauri::command]
pub async fn get_consent() -> Result<Option<ConsentData>, String> {
  let path = consent_path()?;
  let contents = match crate::logging::read_private_string(&path, 64 * 1024) {
    Ok(c) => c,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(format!("Failed to read consent.json: {e}")),
  };

  let data: ConsentData =
    serde_json::from_str(&contents).map_err(|e| format!("Failed to parse consent.json: {e}"))?;

  Ok(Some(data))
}
