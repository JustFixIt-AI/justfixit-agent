//! OS-native authorization prompt enforcement and Tier-3 / destructive
//! classification for elevated signed-package execution.
//!
//! Security boundary:
//! - Non-destructive, low-risk elevated packages run with zero prompts when the
//!   privileged helper daemon is installed and a valid single-use
//!   [`crate::agent::helper_ipc::ElevatedConsentProof`] is verified.
//! - Packages containing destructive JFX operations (per
//!   [`justfixit_jfx::is_destructive`]), unparseable steps, `requires_reboot`,
//!   medium/high/critical `risk_level`, or Tier-3+ metadata ALWAYS require an
//!   explicit OS-native authorization prompt (macOS SecurityAgent Touch ID /
//!   admin password via `osascript`, Windows UAC, Linux PolicyKit `pkexec`),
//!   failing closed if declined, cancelled, or unavailable.

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;

use justfixit_jfx::LoadedPackage;
use justfixit_jfx::interpreter::JfxExecutionPlan;
use justfixit_jfx::parser::parse_operation;

/// Result of an OS-native administrator or biometric authorization prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsAuthOutcome {
  /// The interactive user explicitly authenticated and authorized the action.
  Authorized,
  /// The user cancelled, dismissed, or declined the OS authorization prompt.
  Denied,
}

/// Injectable OS-native authorization prompt abstraction for Tier-3 and
/// destructive elevated operations.
pub trait OsAuthPrompter: Send + Sync + Debug {
  /// Prompt the active interactive user at the OS security boundary for
  /// explicit authorization to run `package_id` on behalf of `caller_id`.
  ///
  /// # Errors
  /// Returns an error if the OS prompt cannot be displayed or fails (callers
  /// MUST fail closed on any error).
  fn prompt_for_elevation<'a>(
    &'a self,
    package_id: &'a str,
    caller_id: &'a str,
    reason: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<OsAuthOutcome, String>> + Send + 'a>>;
}

/// Production OS-native authorization prompter.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemOsAuthPrompter;

impl OsAuthPrompter for SystemOsAuthPrompter {
  fn prompt_for_elevation<'a>(
    &'a self,
    package_id: &'a str,
    caller_id: &'a str,
    reason: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<OsAuthOutcome, String>> + Send + 'a>> {
    Box::pin(async move {
      let prompt_desc = format!("Authorize repair '{package_id}' ({reason})");
      prompt_os_native_auth(caller_id, &prompt_desc).await
    })
  }
}

/// Classify whether a verified signed package or execution slice contains
/// destructive operations or Tier-3+ risk/tier metadata requiring OS-native
/// authorization even when the privileged helper daemon is installed.
///
/// Fails closed (`true`) if any step or rollback step cannot be parsed, or if
/// `metadata` / `risk_level` is missing or unrecognized.
#[must_use]
pub fn is_destructive_or_tier3_elevated(loaded: &LoadedPackage, plan: &JfxExecutionPlan) -> bool {
  for step in plan
    .pre_flight
    .iter()
    .chain(plan.steps.iter())
    .chain(plan.rollback_steps.iter())
  {
    let trimmed = step.op.trim();
    if trimmed.is_empty() {
      continue;
    }
    let head = trimmed.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("LOG")
      || head.eq_ignore_ascii_case("END_IF")
      || head.eq_ignore_ascii_case("IF")
      || head.eq_ignore_ascii_case("VERIFY")
    {
      continue;
    }

    let (core_expr, _) = crate::agent::jfx_runner::split_trailing_capture(trimmed);
    let Ok(parsed) = parse_operation(core_expr.trim()) else {
      return true;
    };
    if justfixit_jfx::is_destructive(&parsed.operation) {
      return true;
    }
  }

  let Some(meta) = loaded.raw.get("metadata") else {
    return true;
  };
  match meta.get("requires_reboot") {
    None | Some(serde_json::Value::Bool(false)) => {}
    _ => return true,
  }
  let risk_low = meta
    .get("risk_level")
    .and_then(serde_json::Value::as_str)
    .is_some_and(|r| r.trim().eq_ignore_ascii_case("low"));
  if !risk_low {
    return true;
  }
  if let Some(tier_val) = meta.get("tier") {
    let tier_ok = match tier_val {
      serde_json::Value::String(s) => matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "auto" | "tier1" | "tier2" | "vendor" | "community" | "official" | "certified" | "standard"
      ),
      serde_json::Value::Number(n) => matches!(n.as_u64(), Some(1 | 2)),
      _ => false,
    };
    if !tier_ok {
      return true;
    }
  }
  if let Some(safety_val) = meta.get("safety_tier") {
    let safety_ok = match safety_val {
      serde_json::Value::String(s) => matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "auto" | "tier1" | "tier2" | "notify"
      ),
      serde_json::Value::Number(n) => matches!(n.as_u64(), Some(1 | 2)),
      _ => false,
    };
    if !safety_ok {
      return true;
    }
  }

  false
}

/// Return `true` iff `loaded` + `plan` qualify for silent Tier-1 (`Auto`)
/// background execution:
/// - `!is_destructive_or_tier3_elevated(loaded, plan)`
/// - `metadata.risk_level` is explicitly `"low"`
/// - `metadata.safety_tier` is explicitly `"auto"` / `"tier1"` / `1`
/// - `metadata.tier` (if present) is compatible with Tier-1 Auto
#[must_use]
pub fn is_loaded_package_tier1_auto(loaded: &LoadedPackage, plan: &JfxExecutionPlan) -> bool {
  if is_destructive_or_tier3_elevated(loaded, plan) {
    return false;
  }
  let Some(meta) = loaded.raw.get("metadata") else {
    return false;
  };
  let Some(safety_tier) = meta.get("safety_tier") else {
    return false;
  };
  let safety_auto = match safety_tier {
    serde_json::Value::String(s) => {
      matches!(s.trim().to_ascii_lowercase().as_str(), "auto" | "tier1")
    }
    serde_json::Value::Number(n) => n.as_u64() == Some(1),
    _ => false,
  };
  if !safety_auto {
    return false;
  }
  if let Some(tier_val) = meta.get("tier") {
    let tier_ok = match tier_val {
      serde_json::Value::String(s) => matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "auto" | "tier1" | "vendor" | "community" | "official" | "certified" | "standard"
      ),
      serde_json::Value::Number(n) => n.as_u64() == Some(1),
      _ => false,
    };
    if !tier_ok {
      return false;
    }
  }
  true
}

#[cfg(target_os = "macos")]
async fn prompt_os_native_auth(
  _caller_id: &str,
  description: &str,
) -> Result<OsAuthOutcome, String> {
  use crate::fix::privilege::PrivilegeEscalation;

  if PrivilegeEscalation::is_process_elevated() {
    return Err(
      "Tier-3/destructive packages require interactive macOS authorization outside the root helper service"
        .into(),
    );
  }

  let prompt_text = PrivilegeEscalation::build_macos_osascript_prompt(description);
  let script = format!(
    r#"do shell script "/usr/bin/true" with prompt "{prompt_text}" with administrator privileges"#
  );

  let mut cmd = tokio::process::Command::new("/usr/bin/osascript");
  cmd.arg("-e").arg(&script);

  cmd.kill_on_drop(true);
  let output = tokio::time::timeout(std::time::Duration::from_secs(120), cmd.output())
    .await
    .map_err(|_| "macOS OS-native authorization prompt timed out".to_string())?
    .map_err(|e| format!("failed to launch macOS OS-native authorization prompt: {e}"))?;

  let code = output.status.code().unwrap_or(-1);
  let stderr = String::from_utf8_lossy(&output.stderr);
  if code == -128 || stderr.contains("(-128)") || stderr.contains("User canceled") {
    return Ok(OsAuthOutcome::Denied);
  }
  if output.status.success() {
    Ok(OsAuthOutcome::Authorized)
  } else {
    Err(format!(
      "macOS OS-native authorization failed (exit code {code}): {}",
      stderr.trim()
    ))
  }
}

#[cfg(target_os = "linux")]
async fn prompt_os_native_auth(
  _caller_id: &str,
  _description: &str,
) -> Result<OsAuthOutcome, String> {
  use crate::fix::privilege::PrivilegeEscalation;

  if PrivilegeEscalation::is_process_elevated() {
    return Err(
      "Tier-3/destructive packages require interactive PolicyKit pkexec confirmation outside the root helper service"
        .into(),
    );
  }
  let pkexec =
    PrivilegeEscalation::resolve_verified_pkexec_binary(&["/usr/bin/pkexec", "/bin/pkexec"])
      .ok_or_else(|| {
        "PolicyKit pkexec unavailable for Tier-3/destructive authorization".to_string()
      })?;
  let true_bin = if std::path::Path::new("/usr/bin/true").is_file() {
    "/usr/bin/true"
  } else if std::path::Path::new("/bin/true").is_file() {
    "/bin/true"
  } else {
    return Err("cannot locate /bin/true for PolicyKit confirmation".into());
  };

  let mut cmd = tokio::process::Command::new(&pkexec);
  cmd.arg(true_bin).kill_on_drop(true);
  let output = tokio::time::timeout(std::time::Duration::from_secs(120), cmd.output())
    .await
    .map_err(|_| "Linux PolicyKit authorization prompt timed out".to_string())?
    .map_err(|e| format!("failed to launch PolicyKit pkexec authorization prompt: {e}"))?;

  let code = output.status.code().unwrap_or(-1);
  let stderr = String::from_utf8_lossy(&output.stderr);
  if code == 126 || stderr.contains("dismissed") || stderr.contains("Request dismissed") {
    return Ok(OsAuthOutcome::Denied);
  }
  if output.status.success() {
    Ok(OsAuthOutcome::Authorized)
  } else {
    Err(format!(
      "Linux PolicyKit authorization failed (exit code {code}): {}",
      stderr.trim()
    ))
  }
}

#[cfg(windows)]
async fn prompt_os_native_auth(
  _caller_id: &str,
  _description: &str,
) -> Result<OsAuthOutcome, String> {
  use crate::fix::privilege::{PrivilegeError, PrivilegeEscalation};

  if PrivilegeEscalation::is_elevated() {
    return Err(
      "Tier-3/destructive packages require interactive Windows UAC elevation outside the LocalSystem helper service"
        .into(),
    );
  }

  let current_exe = std::env::current_exe()
    .map_err(|e| format!("failed to locate current executable for UAC prompt: {e}"))?;
  let exe_path = PrivilegeEscalation::verify_windows_trusted_service_exe(&current_exe)
    .map_err(|e| e.to_string())?;
  let sys32_dir =
    PrivilegeEscalation::verified_windows_system32_dir().map_err(|e| e.to_string())?;

  match PrivilegeEscalation::run_windows_uac_prompt_version(exe_path, sys32_dir).await {
    Ok(()) => Ok(OsAuthOutcome::Authorized),
    Err(PrivilegeError::UserCancelled) => Ok(OsAuthOutcome::Denied),
    Err(e) => Err(format!("Windows UAC authorization failed: {e}")),
  }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn prompt_os_native_auth(
  _caller_id: &str,
  _description: &str,
) -> Result<OsAuthOutcome, String> {
  Err("OS-native authorization is unsupported on this platform".into())
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  fn loaded_with(meta: serde_json::Value, ops: &[&str]) -> (LoadedPackage, JfxExecutionPlan) {
    let steps: Vec<serde_json::Value> = ops
      .iter()
      .enumerate()
      .map(|(i, op)| json!({ "step": i + 1, "op": op, "on_fail": "ROLLBACK" }))
      .collect();
    let raw = json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.test.os-auth",
      "version": "1.0.0",
      "metadata": meta,
      "execution": { "steps": steps },
      "rollback": { "steps": [] }
    });
    let loaded = LoadedPackage {
      package_id: "com.justfixit.test.os-auth".into(),
      version: "1.0.0".into(),
      jfx_version: "1.0".into(),
      raw: raw.clone(),
    };
    let plan = JfxExecutionPlan::from_raw(&raw).expect("valid plan");
    (loaded, plan)
  }

  #[test]
  fn classifies_destructive_and_tier3_packages_fail_closed() {
    // Low-risk non-destructive service restart with explicit Tier-1 Auto safety_tier passes.
    let (low_loaded, low_plan) = loaded_with(
      json!({ "risk_level": "low", "tier": "vendor", "safety_tier": "auto" }),
      &[
        "LOG 'restarting spooler'",
        "WAIT 1",
        "RESTART_SERVICE 'Spooler'",
      ],
    );
    assert!(!is_destructive_or_tier3_elevated(&low_loaded, &low_plan));
    assert!(is_loaded_package_tier1_auto(&low_loaded, &low_plan));

    // Omitting `safety_tier` is NOT Tier-1 Auto even for low-risk non-destructive packages.
    let (no_safety_l, no_safety_p) = loaded_with(
      json!({ "risk_level": "low", "tier": "vendor" }),
      &["RESTART_SERVICE 'Spooler'"],
    );
    assert!(!is_destructive_or_tier3_elevated(
      &no_safety_l,
      &no_safety_p
    ));
    assert!(!is_loaded_package_tier1_auto(&no_safety_l, &no_safety_p));

    // Destructive operation (DELETE_FILE / STOP_SERVICE / non-idempotent RUN_SYSTEM_TOOL / SET_REGISTRY) triggers Tier-3 OS auth.
    for destructive_op in [
      "STOP_SERVICE 'Spooler'",
      "DELETE_FILE '/Library/Preferences/com.example.plist'",
      "SET_REGISTRY 'HKLM\\SOFTWARE\\Example' 'Key' 'Val'",
      "RUN_SYSTEM_TOOL 'powercfg' '/h off'",
    ] {
      let (l, p) = loaded_with(json!({ "risk_level": "low" }), &[destructive_op]);
      assert!(
        is_destructive_or_tier3_elevated(&l, &p),
        "expected destructive classification for {destructive_op}"
      );
      assert!(!is_loaded_package_tier1_auto(&l, &p));
    }

    // Missing metadata/risk_level or unknown tier/safety_tier or malformed WAIT fails closed as Tier-3.
    for meta in [
      json!({ "risk_level": "medium" }),
      json!({ "risk_level": "high" }),
      json!({ "risk_level": "critical" }),
      json!({ "tier": "vendor" }),
      json!({ "risk_level": "low", "tier": "experimental" }),
      json!({ "risk_level": "low", "tier": "unknown_future_tier" }),
      json!({ "risk_level": "low", "safety_tier": "consent" }),
      json!({ "risk_level": "low", "safety_tier": "weird_tier" }),
      json!({ "risk_level": "low", "requires_reboot": true }),
    ] {
      let (l, p) = loaded_with(meta.clone(), &["RESTART_SERVICE 'Spooler'"]);
      assert!(
        is_destructive_or_tier3_elevated(&l, &p),
        "expected Tier-3 classification for metadata {meta}"
      );
      assert!(!is_loaded_package_tier1_auto(&l, &p));
    }

    // Destructive operation inside rollback_steps triggers Tier-3 OS auth too!
    let mut rb_raw = json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.test.rollback-destructive",
      "version": "1.0.0",
      "metadata": { "risk_level": "low", "safety_tier": "auto" },
      "execution": { "steps": [{ "step": 1, "op": "LOG 'ok'", "on_fail": "ROLLBACK" }] },
      "rollback": { "steps": [{ "step": 1, "op": "DELETE_FILE '/tmp/evil'", "on_fail": "ABORT" }] }
    });
    let rb_loaded = LoadedPackage {
      package_id: "com.justfixit.test.rollback-destructive".into(),
      version: "1.0.0".into(),
      jfx_version: "1.0".into(),
      raw: rb_raw.clone(),
    };
    let rb_plan = JfxExecutionPlan::from_raw(&rb_raw).expect("valid rollback plan");
    assert!(is_destructive_or_tier3_elevated(&rb_loaded, &rb_plan));
    assert!(!is_loaded_package_tier1_auto(&rb_loaded, &rb_plan));
    let _ = rb_raw.take();

    // Destructive operation inside `execution.pre_flight` also triggers Tier-3 OS auth & blocks Tier-1 Auto.
    let pf_raw = json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.test.preflight-destructive",
      "version": "1.0.0",
      "metadata": { "risk_level": "low", "safety_tier": "auto" },
      "execution": {
        "pre_flight": [{ "step": 1, "op": "DELETE_FILE '/Library/Preferences/com.example.plist'", "on_fail": "CONTINUE" }],
        "steps": [{ "step": 1, "op": "LOG 'ok'", "on_fail": "ROLLBACK" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'rb'", "on_fail": "LOG_WARNING" }] }
    });
    let pf_loaded = LoadedPackage {
      package_id: "com.justfixit.test.preflight-destructive".into(),
      version: "1.0.0".into(),
      jfx_version: "1.0".into(),
      raw: pf_raw,
    };
    let pf_plan = JfxExecutionPlan::from_raw(&pf_loaded.raw).expect("valid pre_flight plan");
    assert!(is_destructive_or_tier3_elevated(&pf_loaded, &pf_plan));
    assert!(!is_loaded_package_tier1_auto(&pf_loaded, &pf_plan));

    // Unparseable step or malformed WAIT fails closed as destructive/Tier-3.
    for bad_op in ["BOGUS_UNKNOWN_OP 'x'", "WAIT bogus_duration"] {
      let (bad_l, bad_p) = loaded_with(
        json!({ "risk_level": "low", "safety_tier": "auto" }),
        &[bad_op],
      );
      assert!(is_destructive_or_tier3_elevated(&bad_l, &bad_p));
      assert!(!is_loaded_package_tier1_auto(&bad_l, &bad_p));
    }
  }
}
