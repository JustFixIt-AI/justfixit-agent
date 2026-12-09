//! Crash/error reporting opt-in, shared by the shell's Rust side and (via the
//! `telemetry_enabled` command) its frontend.
//!
//! Reporting is **OFF by default** (true opt-in matching Onboarding and About
//! copy). Reporting is enabled ONLY when:
//!   - NOT disabled by `JUSTFIXIT_TELEMETRY` (`0`, `off`, `false`, `no`)
//!   - NOT disabled by `DO_NOT_TRACK` (set to anything other than `0`/empty)
//!   - AND explicitly opted in via `JUSTFIXIT_TELEMETRY` (`1`, `on`, `true`,
//!     `yes`) OR `~/.justfixit/settings.json` containing `"telemetry": true`
//!
//! Missing, unreadable, or malformed settings files fail closed (`false`).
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

fn env_enables(telemetry: Option<&str>) -> bool {
  telemetry.is_some_and(|v| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "1" | "on" | "true" | "yes"
    )
  })
}

fn settings_enables(settings_json: &Path) -> bool {
  std::fs::read_to_string(settings_json)
    .ok()
    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
    .and_then(|v| v.get("telemetry").and_then(serde_json::Value::as_bool))
    == Some(true)
}

fn settings_local_only(settings_json: &Path) -> bool {
  std::fs::read_to_string(settings_json)
    .ok()
    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
    .and_then(|v| v.get("local_only").and_then(serde_json::Value::as_bool))
    == Some(true)
}

/// Pure core, for tests. Fails closed (`false`) unless explicitly opted in and
/// not suppressed by environment opt-out flags or `local_only` mode.
pub fn enabled_with(
  telemetry: Option<&str>,
  do_not_track: Option<&str>,
  settings_json: Option<&Path>,
) -> bool {
  if settings_json.is_some_and(settings_local_only) {
    return false;
  }
  if env_disables(telemetry, do_not_track) {
    return false;
  }
  if env_enables(telemetry) {
    return true;
  }
  settings_json.is_some_and(settings_enables)
}

/// Whether crash/error reports may be sent from this machine.
pub fn enabled() -> bool {
  if crate::settings::is_local_only_active() {
    return false;
  }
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
  fn off_by_default_opt_in() {
    assert!(!enabled_with(None, None, None));
  }

  #[test]
  fn env_switches_control_opt_in_and_opt_out() {
    for v in ["0", "off", "FALSE", "no"] {
      assert!(!enabled_with(Some(v), None, None), "{v}");
    }
    for v in ["1", "on", "TRUE", "yes"] {
      assert!(enabled_with(Some(v), None, None), "{v}");
    }
    // DO_NOT_TRACK overrides an explicit JUSTFIXIT_TELEMETRY=1 opt-in.
    assert!(!enabled_with(Some("1"), Some("1"), None));
    assert!(!enabled_with(None, Some("1"), None));
    // DO_NOT_TRACK=0 does not itself opt in without settings/env opt-in.
    assert!(!enabled_with(None, Some("0"), None));
    assert!(enabled_with(Some("1"), Some("0"), None));
  }

  #[test]
  fn settings_file_requires_explicit_true_opt_in() {
    let dir = tempfile::TempDir::new().unwrap();
    let p = dir.path().join("settings.json");

    // Missing file fails closed (false).
    assert!(!enabled_with(None, None, Some(&p)));

    std::fs::write(&p, r#"{"auto_start":true}"#).unwrap();
    assert!(!enabled_with(None, None, Some(&p)));

    std::fs::write(&p, r#"{"auto_start":true,"telemetry":false}"#).unwrap();
    assert!(!enabled_with(None, None, Some(&p)));

    std::fs::write(&p, r#"{"telemetry":true}"#).unwrap();
    assert!(enabled_with(None, None, Some(&p)));
    // Env opt-out overrides settings.json opt-in.
    assert!(!enabled_with(Some("0"), None, Some(&p)));
    assert!(!enabled_with(None, Some("1"), Some(&p)));
    // DO_NOT_TRACK=0 permits settings.json opt-in.
    assert!(enabled_with(None, Some("0"), Some(&p)));

    // Malformed JSON fails closed (false).
    std::fs::write(&p, "not json").unwrap();
    assert!(!enabled_with(None, None, Some(&p)));

    // local_only: true suppresses telemetry even when telemetry: true or env opt-in is set.
    std::fs::write(&p, r#"{"telemetry":true,"local_only":true}"#).unwrap();
    assert!(!enabled_with(None, None, Some(&p)));
    assert!(!enabled_with(Some("1"), None, Some(&p)));
  }
}
