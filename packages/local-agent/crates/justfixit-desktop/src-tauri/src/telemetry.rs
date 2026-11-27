//! Crash/error reporting opt-out, shared by the shell's Rust side and (via the
//! `telemetry_enabled` command) its frontend. The agent applies the same rules
//! in its own `main.rs`, so one switch turns off all three.
//!
//! Reporting is OFF when any of these is true:
//!   - `JUSTFIXIT_TELEMETRY` is `0`, `off`, `false` or `no`
//!   - `DO_NOT_TRACK` is set to anything but `0`/empty (consoledonottrack.com)
//!   - `~/.justfixit/settings.json` has `"telemetry": false`
//!
//! Only crash and error reports are affected; nothing else is sent by Sentry.

use std::path::Path;

fn env_disables(telemetry: Option<&str>, do_not_track: Option<&str>) -> bool {
  let off = |v: &str| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "0" | "off" | "false" | "no"
    )
  };
  if telemetry.is_some_and(off) {
    return true;
  }
  do_not_track.is_some_and(|v| {
    let v = v.trim();
    !v.is_empty() && v != "0"
  })
}

fn settings_disables(settings_json: &Path) -> bool {
  std::fs::read_to_string(settings_json)
    .ok()
    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
    .and_then(|v| v.get("telemetry").and_then(serde_json::Value::as_bool))
    == Some(false)
}

/// Pure core, for tests.
pub fn enabled_with(
  telemetry: Option<&str>,
  do_not_track: Option<&str>,
  settings_json: Option<&Path>,
) -> bool {
  !(env_disables(telemetry, do_not_track) || settings_json.is_some_and(settings_disables))
}

/// Whether crash/error reports may be sent from this machine.
pub fn enabled() -> bool {
  let settings = dirs::home_dir().map(|h| h.join(".justfixit").join("settings.json"));
  enabled_with(
    std::env::var("JUSTFIXIT_TELEMETRY").ok().as_deref(),
    std::env::var("DO_NOT_TRACK").ok().as_deref(),
    settings.as_deref(),
  )
}

/// Frontend asks before initializing `@sentry/svelte`.
#[tauri::command]
pub fn telemetry_enabled() -> bool {
  enabled()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn on_by_default() {
    assert!(enabled_with(None, None, None));
  }

  #[test]
  fn env_switches_turn_it_off() {
    for v in ["0", "off", "FALSE", "no"] {
      assert!(!enabled_with(Some(v), None, None), "{v}");
    }
    assert!(enabled_with(Some("1"), None, None));
    assert!(!enabled_with(None, Some("1"), None));
    assert!(enabled_with(None, Some("0"), None));
  }

  #[test]
  fn settings_file_turns_it_off() {
    let dir = tempfile::TempDir::new().unwrap();
    let p = dir.path().join("settings.json");
    std::fs::write(&p, r#"{"auto_start":true,"telemetry":false}"#).unwrap();
    assert!(!enabled_with(None, None, Some(&p)));
    std::fs::write(&p, r#"{"telemetry":true}"#).unwrap();
    assert!(enabled_with(None, None, Some(&p)));
    std::fs::write(&p, "not json").unwrap();
    assert!(enabled_with(None, None, Some(&p)));
  }
}
