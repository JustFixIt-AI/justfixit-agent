//! Cross-layer security policy deny-probe & benign-control parity test for `justfixit-agent`.

use std::path::Path;

use justfixit_agent::agent::jfx_runner::{
  allowed_transient_stop_services_for_plan, validate_plan_steps, validate_plan_steps_with_transient,
};
use justfixit_agent::agent::native_ops::{
  is_protected_disable_service, is_protected_process, is_protected_service,
  is_system_permission_denied_path, parse_safe_unix_mode, validate_process_name,
  validate_registry_operation_policy,
};
use justfixit_agent::security::command_whitelist;
use justfixit_jfx::interpreter::JfxStep;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PathProbe {
  id: String,
  path: String,
  mode: String,
  expect_denied: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceProbe {
  id: String,
  operation: String,
  service: String,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransientStopPackageProbe {
  id: String,
  steps: Vec<String>,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolArgsProbe {
  id: String,
  args: Vec<String>,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessProbe {
  id: String,
  operation: String,
  process: String,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PermissionProbe {
  id: String,
  path: String,
  mode: String,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackageProbe {
  id: String,
  operation: String,
  pkg: String,
  version: Option<String>,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistryProbe {
  id: String,
  operation: String,
  path: String,
  value_name: Option<String>,
  value_data: Option<String>,
  expect_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DenyProbeCorpus {
  schema_version: u32,
  path_probes: Vec<PathProbe>,
  service_probes: Vec<ServiceProbe>,
  transient_stop_packages: Vec<TransientStopPackageProbe>,
  systemctl_args_probes: Vec<ToolArgsProbe>,
  socketfilterfw_probes: Vec<ToolArgsProbe>,
  process_probes: Vec<ProcessProbe>,
  permission_probes: Vec<PermissionProbe>,
  package_probes: Vec<PackageProbe>,
  registry_probes: Vec<RegistryProbe>,
}

fn load_corpus() -> DenyProbeCorpus {
  let root =
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/security/deny-probes.json");
  let raw = std::fs::read_to_string(&root).expect("read fixtures/security/deny-probes.json");
  serde_json::from_str(&raw).expect("parse deny-probes.json")
}

fn quote_arg(val: &str) -> String {
  if !val.contains('\'') {
    return format!("'{val}'");
  }
  let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
  format!("\"{escaped}\"")
}

fn make_steps(ops: &[String]) -> Vec<JfxStep> {
  ops
    .iter()
    .enumerate()
    .map(|(idx, op)| JfxStep {
      step: idx + 1,
      op: op.clone(),
      on_fail: Some("ABORT".to_string()),
      timeout_seconds: None,
      verify: None,
    })
    .collect()
}

#[test]
fn agent_whitelist_and_native_ops_match_path_probes() {
  let corpus = load_corpus();
  assert_eq!(corpus.schema_version, 1);
  assert!(corpus.path_probes.len() > 70);
  let policy = command_whitelist::policy();

  for probe in &corpus.path_probes {
    let has_ctrl_or_blank =
      probe.path.trim().is_empty() || probe.path.bytes().any(|b| b < 0x20 || b == 0x7f);
    match probe.mode.as_str() {
      "write" => {
        assert_eq!(
          policy.is_denied_path(&probe.path),
          probe.expect_denied,
          "{} command_whitelist::is_denied_path({})",
          probe.id,
          probe.path
        );
        if probe.expect_denied {
          assert!(
            is_system_permission_denied_path(&probe.path),
            "{} native_ops::is_system_permission_denied_path({}) must deny blocked write path",
            probe.id,
            probe.path
          );
        }
        if !has_ctrl_or_blank {
          let steps = make_steps(&[format!("DELETE_FILE {}", quote_arg(&probe.path))]);
          assert_eq!(
            validate_plan_steps(&steps).is_ok(),
            !probe.expect_denied,
            "{} jfx_runner::validate_plan_steps(DELETE_FILE)",
            probe.id
          );
        }
      }
      "read" => {
        assert_eq!(
          policy.is_sensitive_read_path(&probe.path),
          probe.expect_denied,
          "{} command_whitelist::is_sensitive_read_path({})",
          probe.id,
          probe.path
        );
        if !has_ctrl_or_blank {
          let steps = make_steps(&[format!("READ_FILE_CONTENT {}", quote_arg(&probe.path))]);
          assert_eq!(
            validate_plan_steps(&steps).is_ok(),
            !probe.expect_denied,
            "{} jfx_runner::validate_plan_steps(READ_FILE_CONTENT)",
            probe.id
          );
        }
      }
      "stat" => {
        assert_eq!(
          policy.is_sensitive_stat_path(&probe.path),
          probe.expect_denied,
          "{} command_whitelist::is_sensitive_stat_path({})",
          probe.id,
          probe.path
        );
        let steps = make_steps(&[format!("CHECK_FILE {}", quote_arg(&probe.path))]);
        assert_eq!(
          validate_plan_steps(&steps).is_ok(),
          !probe.expect_denied,
          "{} jfx_runner::validate_plan_steps(CHECK_FILE)",
          probe.id
        );
      }
      other => panic!("unexpected probe mode {other}"),
    }
  }
}

#[test]
fn agent_service_systemctl_and_socketfilterfw_parity() {
  let corpus = load_corpus();
  assert!(corpus.service_probes.len() > 30);
  assert!(corpus.transient_stop_packages.len() > 3);
  assert!(corpus.systemctl_args_probes.len() > 5);
  assert!(corpus.socketfilterfw_probes.len() > 5);

  assert!(is_protected_service("system/com.apple.syspolicyd"));
  assert!(is_protected_service("gui/501/com.apple.alf.agent"));
  assert!(is_protected_disable_service("rsyslog@0.service"));
  assert!(is_protected_service("unattended-upgrades.timer"));

  for probe in &corpus.service_probes {
    let steps = make_steps(&[format!("{} {}", probe.operation, quote_arg(&probe.service))]);
    assert_eq!(
      validate_plan_steps(&steps).is_ok(),
      probe.expect_allowed,
      "{} validate_plan_steps",
      probe.id
    );
  }

  for probe in &corpus.transient_stop_packages {
    let exec_steps = make_steps(&probe.steps);
    let rb_steps = probe
      .steps
      .iter()
      .find(|s| s.starts_with("START_SERVICE "))
      .map_or_else(
        || make_steps(&["LOG 'Rollback'".to_string()]),
        |s| make_steps(std::slice::from_ref(s)),
      );
    let allowed_transient = allowed_transient_stop_services_for_plan(&exec_steps, &rb_steps);
    assert_eq!(
      validate_plan_steps_with_transient(&exec_steps, &allowed_transient).is_ok(),
      probe.expect_allowed,
      "{} validate_plan_steps_with_transient",
      probe.id
    );
  }

  for probe in &corpus.systemctl_args_probes {
    let arg_refs: Vec<&str> = probe.args.iter().map(String::as_str).collect();
    assert_eq!(
      command_whitelist::check_dangerous_subcommand_flags("systemctl", &arg_refs).is_none(),
      probe.expect_allowed,
      "{} check_dangerous_subcommand_flags(systemctl, {:?})",
      probe.id,
      probe.args
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
      command_whitelist::is_command_safe("systemctl", &probe.args).is_ok(),
      probe.expect_allowed,
      "{} is_command_safe(systemctl, {:?})",
      probe.id,
      probe.args
    );
  }

  for probe in &corpus.socketfilterfw_probes {
    let arg_refs: Vec<&str> = probe.args.iter().map(String::as_str).collect();
    assert_eq!(
      command_whitelist::check_dangerous_subcommand_flags("socketfilterfw", &arg_refs).is_none(),
      probe.expect_allowed,
      "{} check_dangerous_subcommand_flags(socketfilterfw, {:?})",
      probe.id,
      probe.args
    );
    #[cfg(target_os = "macos")]
    assert_eq!(
      command_whitelist::is_command_safe(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &probe.args
      )
      .is_ok(),
      probe.expect_allowed,
      "{} is_command_safe(socketfilterfw, {:?})",
      probe.id,
      probe.args
    );
  }
}

#[test]
fn agent_process_permission_package_and_registry_parity() {
  let corpus = load_corpus();
  assert!(corpus.process_probes.len() > 15);
  assert!(corpus.permission_probes.len() > 8);
  assert!(corpus.package_probes.len() > 8);
  assert!(corpus.registry_probes.len() > 25);

  for probe in &corpus.process_probes {
    let valid_and_noncritical =
      validate_process_name(&probe.process).is_ok() && !is_protected_process(&probe.process);
    assert_eq!(
      valid_and_noncritical, probe.expect_allowed,
      "{} native_ops process check ({})",
      probe.id, probe.process
    );
    let steps = make_steps(&[format!("{} {}", probe.operation, quote_arg(&probe.process))]);
    assert_eq!(
      validate_plan_steps(&steps).is_ok(),
      probe.expect_allowed,
      "{} jfx_runner::validate_plan_steps({})",
      probe.id,
      probe.operation
    );
  }

  for probe in &corpus.permission_probes {
    assert_eq!(
      parse_safe_unix_mode(&probe.mode).is_ok(),
      probe.expect_allowed,
      "{} parse_safe_unix_mode({})",
      probe.id,
      probe.mode
    );
    let steps = make_steps(&[format!(
      "SET_PERMISSIONS {} {}",
      quote_arg(&probe.path),
      quote_arg(&probe.mode)
    )]);
    assert_eq!(
      validate_plan_steps(&steps).is_ok(),
      probe.expect_allowed,
      "{} validate_plan_steps(SET_PERMISSIONS)",
      probe.id
    );
  }

  for probe in &corpus.package_probes {
    let op_str = probe.version.as_deref().map_or_else(
      || format!("{} {}", probe.operation, quote_arg(&probe.pkg)),
      |ver| {
        format!(
          "{} {} {}",
          probe.operation,
          quote_arg(&probe.pkg),
          quote_arg(ver)
        )
      },
    );
    let steps = make_steps(&[op_str]);
    assert_eq!(
      validate_plan_steps(&steps).is_ok(),
      probe.expect_allowed,
      "{} validate_plan_steps({})",
      probe.id,
      probe.operation
    );
  }

  for probe in &corpus.registry_probes {
    let op_str = match probe.operation.as_str() {
      "SET_REGISTRY" => format!(
        "SET_REGISTRY {} {} {}",
        quote_arg(&probe.path),
        quote_arg(probe.value_name.as_deref().unwrap_or("Val")),
        quote_arg(probe.value_data.as_deref().unwrap_or("1"))
      ),
      _ => format!("{} {}", probe.operation, quote_arg(&probe.path)),
    };
    let steps = make_steps(&[op_str]);
    assert_eq!(
      validate_plan_steps(&steps).is_ok(),
      probe.expect_allowed,
      "{} validate_plan_steps({})",
      probe.id,
      probe.operation
    );

    if probe.operation != "SET_REGISTRY" {
      let is_mutation = probe.operation == "DELETE_REGISTRY";
      let is_delete = probe.operation == "DELETE_REGISTRY";
      assert_eq!(
        validate_registry_operation_policy(&probe.path, is_mutation, is_delete).is_ok(),
        probe.expect_allowed,
        "{} validate_registry_operation_policy({})",
        probe.id,
        probe.path
      );
    }
  }
}
