//! Pre-flight validation tests.
//! Written BEFORE implementation — tests define the expected behavior.

use justfixit_jfx::platform::detect_platform;
use justfixit_jfx::{LoadedPackage, preflight};

// A "valid" package must declare the host platform, otherwise preflight
// correctly fails with PLATFORM_MISMATCH on non-macOS hosts (Windows CI).
fn make_package(steps_json: &str) -> LoadedPackage {
  make_package_with_platform(steps_json, detect_platform().platform_name())
}

fn make_package_with_platform(steps_json: &str, platform: &str) -> LoadedPackage {
  let raw: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test","version":"1.0.0","jfx_version":"1.0",
            "name":"test","author":"test",
            "metadata":{{"platform":["{platform}"]}},
            "execution":{{"steps":{steps_json}}},
            "rollback":{{"steps":[]}}}}"#
  ))
  .expect("valid JSON");
  LoadedPackage {
    package_id: "test".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw,
  }
}

// -- Step completeness --

#[test]
fn preflight_rejects_empty_action() {
  let pkg = make_package(r#"[{"step":1,"action":"","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(report.errors.iter().any(|e| e.code == "EMPTY_ACTION"));
}

#[test]
fn preflight_rejects_missing_on_fail() {
  let pkg = make_package(r#"[{"step":1,"action":"LOG hello"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(report.errors.iter().any(|e| e.code == "MISSING_ON_FAIL"));
}

// -- Placeholder detection --

#[test]
fn preflight_rejects_placeholder_in_action() {
  let pkg = make_package(r#"[{"step":1,"action":"EXECUTE {{COMMAND}}","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLACEHOLDER_DETECTED")
  );
}

#[test]
fn preflight_rejects_todo_in_action() {
  let pkg = make_package(r#"[{"step":1,"action":"TODO fix this","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLACEHOLDER_DETECTED")
  );
}

#[test]
fn preflight_rejects_changeme() {
  let pkg = make_package(r#"[{"step":1,"action":"WRITE_FILE /tmp/x CHANGEME","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLACEHOLDER_DETECTED")
  );
}

// -- Platform match --

#[test]
fn preflight_rejects_wrong_platform() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"LOG hello","on_fail":"CONTINUE"}]"#,
    "windows",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  // On macOS CI, a windows package should fail
  if cfg!(target_os = "macos") {
    assert!(!report.passed);
    assert!(report.errors.iter().any(|e| e.code == "PLATFORM_MISMATCH"));
  }
}

// -- Rollback coverage (fail-closed error matching validator VAL-02) --

#[test]
fn preflight_rejects_destructive_without_rollback() {
  for op in [
    "DELETE_FILE /tmp/important.txt",
    "STOP_SERVICE Spooler",
    "DISABLE_SERVICE SysMain",
    "SET_DNS_SERVER Wi-Fi 1.1.1.1",
  ] {
    let pkg = make_package(&format!(
      r#"[{{"step":1,"action":"{op}","on_fail":"ABORT"}}]"#
    ));
    let report = preflight(&pkg, detect_platform().as_ref());
    assert!(
      !report.passed,
      "expected destructive op '{op}' without rollback to fail preflight"
    );
    assert!(
      report.errors.iter().any(|e| e.code == "MISSING_ROLLBACK"),
      "expected MISSING_ROLLBACK error for '{op}', got: {:?}",
      report.errors
    );
  }
}

#[test]
fn preflight_passes_destructive_with_restorative_rollback() {
  let platform = detect_platform().platform_name();
  let raw: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test.rb","version":"1.0.0","jfx_version":"1.0",
         "name":"test","author":"test",
         "metadata":{{"platform":["{platform}"]}},
         "execution":{{"steps":[{{"step":1,"action":"STOP_SERVICE Spooler","on_fail":"ROLLBACK"}}]}},
         "rollback":{{"steps":[{{"step":1,"action":"START_SERVICE Spooler","on_fail":"CONTINUE"}}]}}}}"#
  ))
  .expect("valid JSON");
  let pkg = LoadedPackage {
    package_id: "test.rb".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw,
  };
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report.passed,
    "destructive op with restorative rollback should pass preflight: {:?}",
    report.errors
  );
}

// -- Valid packages pass --

#[test]
fn preflight_passes_valid_package() {
  let pkg = make_package(r#"[{"step":1,"action":"LOG hello world","on_fail":"CONTINUE"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(report.passed);
  assert!(report.errors.is_empty());
}

#[test]
fn preflight_passes_flush_dns() {
  let pkg = make_package(r#"[{"step":1,"action":"FLUSH_DNS","on_fail":"CONTINUE"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(report.passed);
}

// -- Platform confusion (adversarial) --

#[test]
fn preflight_rejects_windows_pkg_with_macos_commands() {
  // A package declaring "windows" but using launchctl (macOS)
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL launchctl unload /System/Library","on_fail":"ABORT"}]"#,
    "windows",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_rejects_macos_pkg_with_windows_commands() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL netsh advfirewall set","on_fail":"ABORT"}]"#,
    "macos",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_rejects_windows_pkg_with_linux_commands() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL systemctl restart cups","on_fail":"ABORT"}]"#,
    "windows",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_rejects_linux_pkg_with_macos_commands() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL defaults write com.apple.test key val","on_fail":"ABORT"}]"#,
    "linux",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_allows_correct_platform_commands() {
  // macOS package using macOS commands — should pass
  let pkg = make_package(r#"[{"step":1,"action":"LOG running repair","on_fail":"CONTINUE"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    !report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH")
  );
}

#[test]
fn preflight_allows_cross_platform_any_commands() {
  // cross-platform package — should not flag any commands
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL launchctl list","on_fail":"ABORT"}]"#,
    "cross-platform",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    !report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH")
  );
}

// -- preflight admin classification & fail-closed coverage --

#[test]
fn bug027_preflight_detects_raw_string_pre_post_flight_and_rollback_admin_steps() {
  let platform = detect_platform().platform_name();
  let raw_pre: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test.preflight.str","version":"1.0.0","jfx_version":"1.0",
         "name":"test","author":"test",
         "metadata":{{"platform":["{platform}"]}},
         "execution":{{
           "pre_flight":["RESTART_SERVICE 'cups'"],
           "steps":[{{"step":1,"action":"LOG 'ok'","on_fail":"CONTINUE"}}],
           "post_flight":[]
         }},
         "rollback":{{"steps":[]}}}}"#
  ))
  .expect("valid JSON");
  let pkg_pre = LoadedPackage {
    package_id: "test.preflight.str".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: raw_pre,
  };
  let rep_pre = preflight(&pkg_pre, detect_platform().as_ref());
  assert!(
    rep_pre.requires_admin,
    "raw string pre_flight admin step must set requires_admin"
  );
  assert_eq!(rep_pre.admin_step_count, 1);

  let raw_rb: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test.preflight.rb","version":"1.0.0","jfx_version":"1.0",
         "name":"test","author":"test",
         "metadata":{{"platform":["{platform}"]}},
         "execution":{{
           "steps":[{{"step":1,"action":"LOG 'ok'","on_fail":"CONTINUE"}}]
         }},
         "rollback":{{
           "steps":[{{"step":1,"action":"RESTORE_FILE '/Library/Preferences/com.example.plist'","on_fail":"CONTINUE"}}]
         }}}}"#
  ))
  .expect("valid JSON");
  let pkg_rb = LoadedPackage {
    package_id: "test.preflight.rb".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: raw_rb,
  };
  let rep_rb = preflight(&pkg_rb, detect_platform().as_ref());
  assert!(
    rep_rb.requires_admin,
    "rollback.steps system RESTORE_FILE must set requires_admin"
  );
  assert_eq!(rep_rb.admin_step_count, 1);
}

#[test]
fn bug027_preflight_handles_unicode_arrow_system_file_ops_var_tmp_and_fail_closed_parse() {
  // Unicode `→` capture stripping on non-admin read vs admin op
  let pkg_unicode =
    make_package(r#"[{"step":1,"action":"CHECK_FILE '/tmp/foo' → $exists","on_fail":"CONTINUE"}]"#);
  let rep_unicode = preflight(&pkg_unicode, detect_platform().as_ref());
  assert!(
    !rep_unicode.requires_admin,
    "unicode arrow on read-only CHECK_FILE should not force admin"
  );

  // Covered system-path file mutations: SET_PERMISSIONS, CREATE_DIRECTORY, COPY_FILE, RESTORE_FILE
  for op in [
    "SET_PERMISSIONS '/etc/example.conf' '0644'",
    "CREATE_DIRECTORY '/Library/Application Support/JustFixIt'",
    "COPY_FILE '/tmp/a.conf' '/etc/example.conf'",
    "RESTORE_FILE '/etc/example.conf.bak' '/etc/example.conf'",
  ] {
    let pkg = make_package(&format!(
      r#"[{{"step":1,"action":"{op}","on_fail":"ROLLBACK"}}]"#
    ));
    let rep = preflight(&pkg, detect_platform().as_ref());
    assert!(rep.requires_admin, "expected requires_admin=true for {op}");
  }

  // World/user-writable /var/tmp and /var/folders must NOT be treated as system-owned
  for tmp_op in [
    "DELETE_FILE '/var/tmp/cache.tmp'",
    "CREATE_DIRECTORY '/private/var/folders/xx/abc/T/app'",
  ] {
    let pkg = make_package(&format!(
      r#"[{{"step":1,"action":"{tmp_op}","on_fail":"CONTINUE"}}]"#
    ));
    let rep = preflight(&pkg, detect_platform().as_ref());
    assert!(
      !rep.requires_admin,
      "expected requires_admin=false for {tmp_op}"
    );
  }

  // Unparseable step fails closed to requires_admin=true instead of silently dropping
  let pkg_bad = make_package(r#"[{"step":1,"action":"NOT_A_KNOWN_OP 'x'","on_fail":"ABORT"}]"#);
  let rep_bad = preflight(&pkg_bad, detect_platform().as_ref());
  assert!(
    rep_bad.requires_admin,
    "unparseable step must fail closed to requires_admin=true"
  );
  assert_eq!(rep_bad.admin_step_count, 1);
}

#[test]
fn preflight_handles_bare_string_steps_and_direct_array_rollback() {
  let platform = detect_platform().platform_name();
  // Bare string destructive op in pre_flight without restorative rollback must fail closed
  let raw_missing: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test.bare.fail","version":"1.0.0","jfx_version":"1.0",
         "name":"test","author":"test",
         "metadata":{{"platform":["{platform}"]}},
         "execution":{{
           "pre_flight":["DELETE_FILE '/tmp/foo.tmp'"],
           "steps":[{{"step":1,"action":"LOG 'ok'","on_fail":"CONTINUE"}}]
         }},
         "rollback":["LOG 'noop'"]}}"#
  ))
  .expect("valid JSON");
  let pkg_missing = LoadedPackage {
    package_id: "test.bare.fail".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: raw_missing,
  };
  let rep_missing = preflight(&pkg_missing, detect_platform().as_ref());
  assert!(
    !rep_missing.passed
      && rep_missing
        .errors
        .iter()
        .any(|e| e.code == "MISSING_ROLLBACK"),
    "bare-string destructive pre_flight step without restorative rollback must fail: {:?}",
    rep_missing.errors
  );

  // Direct-array rollback with restorative bare string step passes preflight
  let raw_ok: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test.bare.ok","version":"1.0.0","jfx_version":"1.0",
         "name":"test","author":"test",
         "metadata":{{"platform":["{platform}"]}},
         "execution":{{
           "pre_flight":["DELETE_FILE '/tmp/foo.tmp'"],
           "steps":[{{"step":1,"action":"LOG 'ok'","on_fail":"CONTINUE"}}]
         }},
         "rollback":["RESTORE_FILE '/tmp/foo.tmp'"]}}"#
  ))
  .expect("valid JSON");
  let pkg_ok = LoadedPackage {
    package_id: "test.bare.ok".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: raw_ok,
  };
  let rep_ok = preflight(&pkg_ok, detect_platform().as_ref());
  assert!(
    rep_ok.passed,
    "direct-array restorative rollback should satisfy preflight: {:?}",
    rep_ok.errors
  );
}
