//! Cross-layer security policy deny-probe & benign-control parity test for `justfixit-jfx`.

use std::path::Path;

use justfixit_jfx::operations::JfxOperation;
use justfixit_jfx::platform::PlatformTranslator;
use justfixit_jfx::platform::linux::LinuxTranslator;
use justfixit_jfx::platform::macos::MacosTranslator;
use justfixit_jfx::platform::windows::WindowsTranslator;
use justfixit_jfx::policy::{
  is_critical_service, is_denied_path, is_sensitive_read_path, is_sensitive_stat_path,
  normalize_service_name,
};
use justfixit_jfx::security::denied_paths::DeniedPathsConfig;
use justfixit_jfx::validator::validate_package;
use serde::Deserialize;
use serde_json::json;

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

fn validate_steps(
  steps: &[String],
  rollback_ops: &[String],
  platform: &[&str],
) -> justfixit_jfx::validator::ValidationResult {
  let exec_steps: Vec<_> = steps
    .iter()
    .enumerate()
    .map(|(idx, op)| json!({ "step": idx + 1, "op": op, "on_fail": "ABORT" }))
    .collect();
  let rb_steps: Vec<_> = rollback_ops
    .iter()
    .enumerate()
    .map(|(idx, op)| json!({ "step": idx + 1, "op": op, "on_fail": "CONTINUE" }))
    .collect();
  let pkg = json!({
    "jfx_version": "1.0",
    "package_id": "io.justfixit.test.security-parity",
    "version": "1.0.0",
    "metadata": {
      "name": "Security Policy Parity Test",
      "description": "Validates shared security policy corpus against Rust validators.",
      "author": "JustFixIt CI",
      "platform": platform,
      "category": "security",
      "risk_level": "medium",
      "estimated_time_minutes": 3,
      "requires_reboot": false,
      "tags": ["security", "parity"]
    },
    "signatures": {
      "vendor": { "signer": "justfixit-ci", "signature": "0".repeat(128), "certificate": "" },
      "platform": { "signer": "platform.justfixit.ai", "signature": "0".repeat(128), "certificate": "" },
      "content_hash": format!("sha256:{}", "0".repeat(64))
    },
    "diagnostics": {
      "detection_rules": ["CHECK_DISK space '/' 0 == true"],
      "applies_when": "ANY"
    },
    "prerequisites": [],
    "execution": { "steps": exec_steps },
    "rollback": { "steps": rb_steps },
    "verification": {
      "success_criteria": ["CHECK_DISK space '/' 0 == true"],
      "timeout_minutes": 1
    }
  });
  validate_package(&pkg).expect("validate_package should not error")
}

#[test]
fn path_probes_match_policy_and_validator() {
  let corpus = load_corpus();
  assert_eq!(corpus.schema_version, 1);
  assert!(corpus.path_probes.len() > 70);
  let denied_cfg = DeniedPathsConfig::default();

  for probe in &corpus.path_probes {
    let has_ctrl_or_blank =
      probe.path.trim().is_empty() || probe.path.bytes().any(|b| b < 0x20 || b == 0x7f);
    match probe.mode.as_str() {
      "write" => {
        assert_eq!(
          is_denied_path(&probe.path),
          probe.expect_denied,
          "{} is_denied_path({})",
          probe.id,
          probe.path
        );
        assert_eq!(
          denied_cfg.is_denied_path(&probe.path),
          probe.expect_denied,
          "{} DeniedPathsConfig::is_denied_path({})",
          probe.id,
          probe.path
        );
        if !has_ctrl_or_blank {
          let op = format!("DELETE_FILE {}", quote_arg(&probe.path));
          let res = validate_steps(
            &[op],
            &["CREATE_DIRECTORY '/tmp/justfixit-restore'".into()],
            &["linux", "macos", "windows"],
          );
          assert_eq!(
            res.is_valid, !probe.expect_denied,
            "{} DELETE_FILE validate_package errors={:?}",
            probe.id, res.errors
          );
        }
      }
      "read" => {
        assert_eq!(
          is_sensitive_read_path(&probe.path),
          probe.expect_denied,
          "{} is_sensitive_read_path({})",
          probe.id,
          probe.path
        );
        if !has_ctrl_or_blank {
          let op = format!("READ_FILE_CONTENT {}", quote_arg(&probe.path));
          let res = validate_steps(
            &[op],
            &["LOG 'Rollback test'".into()],
            &["linux", "macos", "windows"],
          );
          assert_eq!(
            res.is_valid, !probe.expect_denied,
            "{} READ_FILE_CONTENT validate_package errors={:?}",
            probe.id, res.errors
          );
        }
      }
      "stat" => {
        assert_eq!(
          is_sensitive_stat_path(&probe.path),
          probe.expect_denied,
          "{} is_sensitive_stat_path({})",
          probe.id,
          probe.path
        );
        let op = format!("CHECK_FILE {}", quote_arg(&probe.path));
        let res = validate_steps(
          &[op],
          &["LOG 'Rollback test'".into()],
          &["linux", "macos", "windows"],
        );
        assert_eq!(
          res.is_valid, !probe.expect_denied,
          "{} CHECK_FILE validate_package errors={:?}",
          probe.id, res.errors
        );
      }
      other => panic!("unexpected probe mode {other}"),
    }
  }

  let overlong = format!("/tmp/{}", "a".repeat(4100));
  assert!(is_denied_path(&overlong));
  assert!(is_sensitive_read_path(&overlong));
  assert!(is_sensitive_stat_path(&overlong));
}

#[test]
fn service_systemctl_and_socketfilterfw_probes() {
  let corpus = load_corpus();
  assert!(corpus.service_probes.len() > 30);
  assert!(corpus.transient_stop_packages.len() > 3);
  assert!(corpus.systemctl_args_probes.len() > 5);
  assert!(corpus.socketfilterfw_probes.len() > 5);
  assert_eq!(
    normalize_service_name("system/com.apple.syspolicyd"),
    "com.apple.syspolicyd"
  );
  assert_eq!(
    normalize_service_name("gui/501/com.apple.alf.agent"),
    "com.apple.alf.agent"
  );
  assert_eq!(normalize_service_name("rsyslog@0.service"), "rsyslog");
  assert_eq!(
    normalize_service_name("unattended-upgrades.timer"),
    "unattended-upgrades"
  );
  assert!(is_critical_service("system/com.apple.syspolicyd"));
  assert!(is_critical_service("gui/501/com.apple.alf.agent"));
  assert!(is_critical_service("rsyslog@0.service"));
  assert!(is_critical_service("unattended-upgrades.timer"));

  let translators: [&dyn PlatformTranslator; 3] =
    [&WindowsTranslator, &MacosTranslator, &LinuxTranslator];

  for probe in &corpus.service_probes {
    let op_str = format!("{} {}", probe.operation, quote_arg(&probe.service));
    let rollback = match probe.operation.as_str() {
      "RESTART_SERVICE" => vec![format!("RESTART_SERVICE {}", quote_arg("Spooler"))],
      "STOP_SERVICE" | "DISABLE_SERVICE" => {
        vec![format!("START_SERVICE {}", quote_arg(&probe.service))]
      }
      _ => vec!["LOG 'Rollback test'".into()],
    };
    let res = validate_steps(&[op_str], &rollback, &["linux", "macos", "windows"]);
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
    let parsed_op = match probe.operation.as_str() {
      "RESTART_SERVICE" => JfxOperation::RestartService {
        name: probe.service.clone(),
      },
      "STOP_SERVICE" => JfxOperation::StopService {
        name: probe.service.clone(),
      },
      "DISABLE_SERVICE" => JfxOperation::DisableService {
        name: probe.service.clone(),
      },
      "ENABLE_SERVICE" => JfxOperation::EnableService {
        name: probe.service.clone(),
      },
      "START_SERVICE" => JfxOperation::StartService {
        name: probe.service.clone(),
      },
      other => panic!("unexpected service operation {other}"),
    };
    for tr_impl in translators {
      let tr = tr_impl.translate(&parsed_op);
      if probe.operation == "STOP_SERVICE"
        && justfixit_jfx::policy::is_transient_stop_exempt_service(&probe.service)
        && tr_impl.platform_name() == "windows"
      {
        assert!(
          tr.is_ok(),
          "{} windows translator allows transient-stop step when package validator gates pairing",
          probe.id
        );
      } else {
        assert_eq!(
          tr.is_ok(),
          probe.expect_allowed,
          "{} {} translate={:?}",
          probe.id,
          tr_impl.platform_name(),
          tr
        );
      }
    }
  }

  for probe in &corpus.transient_stop_packages {
    let start_op = probe
      .steps
      .iter()
      .find(|s| s.starts_with("START_SERVICE "))
      .cloned();
    let rollback = start_op.map_or_else(|| vec!["LOG 'Rollback test'".into()], |s| vec![s]);
    let res = validate_steps(&probe.steps, &rollback, &["windows"]);
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
  }

  for probe in &corpus.systemctl_args_probes {
    let op = JfxOperation::RunSystemTool {
      tool: "systemctl".into(),
      args: probe.args.clone(),
    };
    assert_eq!(
      LinuxTranslator.translate(&op).is_ok(),
      probe.expect_allowed,
      "{} linux.translate",
      probe.id
    );
    let joined = probe
      .args
      .iter()
      .map(|a| quote_arg(a))
      .collect::<Vec<_>>()
      .join(" ");
    let op_str = format!("RUN_SYSTEM_TOOL 'systemctl' {joined}");
    let res = validate_steps(&[op_str], &["RESTART_SERVICE 'cups'".into()], &["linux"]);
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
  }

  for probe in &corpus.socketfilterfw_probes {
    let op = JfxOperation::RunSystemTool {
      tool: "socketfilterfw".into(),
      args: probe.args.clone(),
    };
    assert_eq!(
      MacosTranslator.translate(&op).is_ok(),
      probe.expect_allowed,
      "{} macos.translate",
      probe.id
    );
    let joined = probe
      .args
      .iter()
      .map(|a| quote_arg(a))
      .collect::<Vec<_>>()
      .join(" ");
    let op_str = format!("RUN_SYSTEM_TOOL 'socketfilterfw' {joined}");
    let res = validate_steps(
      &[op_str],
      &["RUN_SYSTEM_TOOL 'socketfilterfw' '--setglobalstate' 'on'".into()],
      &["macos"],
    );
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
  }
}

#[test]
fn process_permission_package_and_registry_probes() {
  let corpus = load_corpus();
  assert!(corpus.process_probes.len() > 15);
  assert!(corpus.permission_probes.len() > 8);
  assert!(corpus.package_probes.len() > 8);
  assert!(corpus.registry_probes.len() > 25);
  let translators: [&dyn PlatformTranslator; 3] =
    [&WindowsTranslator, &MacosTranslator, &LinuxTranslator];

  for probe in &corpus.process_probes {
    let op_str = format!("{} {}", probe.operation, quote_arg(&probe.process));
    let res = validate_steps(
      &[op_str],
      &["RESTART_SERVICE 'Spooler'".into()],
      &["linux", "macos", "windows"],
    );
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
    let parsed_op = match probe.operation.as_str() {
      "KILL_PROCESS" => JfxOperation::KillProcess {
        name: probe.process.clone(),
      },
      "STOP_PROCESS" => JfxOperation::StopProcess {
        name: probe.process.clone(),
      },
      other => panic!("unexpected process operation {other}"),
    };
    for tr_impl in translators {
      assert_eq!(
        tr_impl.translate(&parsed_op).is_ok(),
        probe.expect_allowed,
        "{} {}",
        probe.id,
        tr_impl.platform_name()
      );
    }
  }

  let dot_stop = JfxOperation::StopProcess {
    name: "s.stemd".into(),
  };
  let linux_cmd = LinuxTranslator
    .translate(&dot_stop)
    .expect("linux StopProcess translate");
  assert_eq!(linux_cmd.executable, "pkill");
  assert_eq!(linux_cmd.args, ["-TERM", "-x", "--", "s\\.stemd"]);
  let macos_cmd = MacosTranslator
    .translate(&dot_stop)
    .expect("macos StopProcess translate");
  assert_eq!(macos_cmd.executable, "pkill");
  assert_eq!(macos_cmd.args, ["-TERM", "-x", "--", "s\\.stemd"]);
  let win_cmd = WindowsTranslator
    .translate(&JfxOperation::StopProcess {
      name: "notepad.exe".into(),
    })
    .expect("windows StopProcess translate");
  assert_eq!(win_cmd.executable, "taskkill.exe");
  assert_eq!(win_cmd.args, ["/IM", "notepad.exe"]);

  for probe in &corpus.permission_probes {
    for kw in ["SET_PERMISSIONS", "SET_PERMISSION"] {
      let op_str = format!("{kw} {} {}", quote_arg(&probe.path), quote_arg(&probe.mode));
      let rollback = format!("{kw} {} '0644'", quote_arg(&probe.path));
      let res = validate_steps(&[op_str], &[rollback], &["macos", "linux"]);
      assert_eq!(
        res.is_valid, probe.expect_allowed,
        "{} {kw} validate_package errors={:?}",
        probe.id, res.errors
      );
    }
    let op = JfxOperation::SetPermissions {
      path: probe.path.clone(),
      mode: probe.mode.clone(),
    };
    for tr_impl in [
      &MacosTranslator as &dyn PlatformTranslator,
      &LinuxTranslator,
    ] {
      assert_eq!(
        tr_impl.translate(&op).is_ok(),
        probe.expect_allowed,
        "{} {}",
        probe.id,
        tr_impl.platform_name()
      );
    }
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
    let res = validate_steps(
      &[op_str],
      &["REPAIR_PACKAGE 'curl'".into()],
      &["linux", "macos", "windows"],
    );
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
    let op = match probe.operation.as_str() {
      "INSTALL_PACKAGE" => JfxOperation::InstallPackage {
        name: probe.pkg.clone(),
        version: probe.version.clone(),
      },
      "UPDATE_PACKAGE" => JfxOperation::UpdatePackage {
        name: probe.pkg.clone(),
        version: probe.version.clone(),
      },
      "UNINSTALL_PACKAGE" => JfxOperation::UninstallPackage {
        name: probe.pkg.clone(),
      },
      "REPAIR_PACKAGE" => JfxOperation::RepairPackage {
        name: probe.pkg.clone(),
      },
      other => panic!("unexpected package operation {other}"),
    };
    for tr_impl in translators {
      assert_eq!(
        tr_impl.translate(&op).is_ok(),
        probe.expect_allowed,
        "{} {}",
        probe.id,
        tr_impl.platform_name()
      );
    }
  }

  for probe in &corpus.registry_probes {
    let (op_str, op, rollback) = match probe.operation.as_str() {
      "READ_REGISTRY" => (
        format!("READ_REGISTRY {}", quote_arg(&probe.path)),
        JfxOperation::ReadRegistry {
          path: probe.path.clone(),
        },
        vec!["LOG 'Rollback test'".into()],
      ),
      "CHECK_REGISTRY" => (
        format!("CHECK_REGISTRY {}", quote_arg(&probe.path)),
        JfxOperation::CheckRegistry {
          path: probe.path.clone(),
        },
        vec!["LOG 'Rollback test'".into()],
      ),
      "SET_REGISTRY" => {
        let vn = probe.value_name.as_deref().unwrap_or("Val").to_string();
        let vd = probe.value_data.as_deref().unwrap_or("1").to_string();
        (
          format!(
            "SET_REGISTRY {} {} {}",
            quote_arg(&probe.path),
            quote_arg(&vn),
            quote_arg(&vd)
          ),
          JfxOperation::SetRegistry {
            path: probe.path.clone(),
            key: vn,
            value: vd,
          },
          vec!["SET_REGISTRY 'HKCU\\Software\\JustFixItTest\\Prefs' 'Theme' 'light'".into()],
        )
      }
      "DELETE_REGISTRY" => (
        format!("DELETE_REGISTRY {}", quote_arg(&probe.path)),
        JfxOperation::DeleteRegistry {
          path: probe.path.clone(),
        },
        vec!["SET_REGISTRY 'HKCU\\Software\\JustFixItTest\\Prefs' 'Theme' 'light'".into()],
      ),
      other => panic!("unexpected registry operation {other}"),
    };
    let res = validate_steps(&[op_str], &rollback, &["windows"]);
    assert_eq!(
      res.is_valid, probe.expect_allowed,
      "{} validate_package errors={:?}",
      probe.id, res.errors
    );
    assert_eq!(
      WindowsTranslator.translate(&op).is_ok(),
      probe.expect_allowed,
      "{} windows.translate",
      probe.id
    );
  }
}
