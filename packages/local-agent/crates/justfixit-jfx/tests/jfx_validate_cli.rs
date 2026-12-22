//! Integration tests for the standalone `jfx-validate` Rust CLI binary.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

fn repo_root() -> std::path::PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .to_path_buf()
}

#[test]
fn jfx_validate_passes_production_signed_fixture_in_json_mode() {
  let root = repo_root();
  let fixture =
    root.join("fixtures/structured/vendor/com.microsoft/windows-update.reset/1.0.0.jfx");
  let pub_key = root.join("config/trust/jfx-production-public-key.hex");

  let output = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--public-key")
    .arg(&pub_key)
    .arg("--format")
    .arg("json")
    .arg("--dry-run")
    .output()
    .expect("run jfx-validate");

  assert!(
    output.status.success(),
    "expected exit 0, got {:?}: stdout={}, stderr={}",
    output.status.code(),
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );

  let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");
  assert_eq!(json["total"], 1);
  assert_eq!(json["passed"], 1);
  assert_eq!(json["failed"], 0);
  assert_eq!(json["results"][0]["signature_verified"], true);
  assert_eq!(json["results"][0]["valid"], true);
}

#[test]
fn jfx_validate_fails_closed_on_wrong_key_and_passes_with_dev_key() {
  let root = repo_root();
  let fixture = root.join("fixtures/packages/com.generic.dns-cache.flush.json");
  let prod_key = root.join("config/trust/jfx-production-public-key.hex");
  let dev_key = root.join("fixtures/dev-trusted-pubkey.hex");

  // Production key must reject a dev-signed package (fail closed).
  let fail_out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--public-key")
    .arg(&prod_key)
    .output()
    .expect("run jfx-validate");
  assert_eq!(fail_out.status.code(), Some(1));

  // Matching dev public key passes.
  let pass_out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--public-key")
    .arg(&dev_key)
    .output()
    .expect("run jfx-validate");
  assert!(
    pass_out.status.success(),
    "expected exit 0 with dev key: {}",
    String::from_utf8_lossy(&pass_out.stdout)
  );
}

#[test]
fn jfx_validate_exits_2_on_missing_arguments() {
  let output = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .output()
    .expect("run jfx-validate");
  assert_eq!(output.status.code(), Some(2));
}

#[test]
fn jfx_validate_exits_2_on_unreadable_public_key_or_conflicting_flags() {
  let root = repo_root();
  let fixture = root.join("fixtures/packages/com.generic.dns-cache.flush.json");

  let bad_key = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--public-key")
    .arg("/nonexistent/path/to/key.hex")
    .output()
    .expect("run jfx-validate");
  assert_eq!(bad_key.status.code(), Some(2));

  let conflict = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--unsigned")
    .arg("--public-key")
    .arg("aa".repeat(32))
    .output()
    .expect("run jfx-validate");
  assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn jfx_validate_unsigned_and_platform_filter_work_and_skip_symlink_cycles() {
  let root = repo_root();
  let fixture =
    root.join("fixtures/structured/vendor/com.microsoft/windows-update.reset/1.0.0.jfx");

  let out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--unsigned")
    .arg("--platform")
    .arg("windows")
    .output()
    .expect("run jfx-validate");
  assert!(out.status.success());

  #[cfg(unix)]
  {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::copy(&fixture, tmp.path().join("sample.jfx")).unwrap();
    std::os::unix::fs::symlink(tmp.path(), tmp.path().join("loop")).unwrap();
    let dir_out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
      .arg(tmp.path())
      .arg("--unsigned")
      .output()
      .expect("run jfx-validate on dir with symlink cycle");
    assert!(dir_out.status.success());
  }
}

#[test]
fn jfx_validate_rejects_oversized_and_symlink_public_key_files() {
  let root = repo_root();
  let fixture = root.join("fixtures/packages/com.generic.dns-cache.flush.json");
  let dev_key = root.join("fixtures/dev-trusted-pubkey.hex");
  let tmp = tempfile::tempdir().unwrap();

  // Key file exceeding 1 KiB must fail closed with exit code 2.
  let big_key = tmp.path().join("oversized.hex");
  std::fs::write(&big_key, "a".repeat(2048)).unwrap();
  let big_out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&fixture)
    .arg("--public-key")
    .arg(&big_key)
    .output()
    .expect("run jfx-validate with oversized key");
  assert_eq!(big_out.status.code(), Some(2));
  let big_stderr = String::from_utf8_lossy(&big_out.stderr);
  assert!(
    big_stderr.contains("exceeds maximum allowed size"),
    "expected size cap error in stderr, got: {big_stderr}"
  );

  // Symlinked key file must be rejected on Unix with exit code 2.
  #[cfg(unix)]
  {
    let link_key = tmp.path().join("link.hex");
    std::os::unix::fs::symlink(&dev_key, &link_key).unwrap();
    let link_out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
      .arg(&fixture)
      .arg("--public-key")
      .arg(&link_key)
      .output()
      .expect("run jfx-validate with symlink key");
    assert_eq!(link_out.status.code(), Some(2));
    let link_stderr = String::from_utf8_lossy(&link_out.stderr);
    assert!(
      link_stderr.contains("symlink"),
      "expected symlink rejection in stderr, got: {link_stderr}"
    );
  }
  #[cfg(not(unix))]
  let _ = dev_key;
}

#[test]
fn jfx_validate_rejects_oversized_and_symlink_package_files() {
  let tmp = tempfile::tempdir().unwrap();

  // Package exceeding 4 MiB must fail closed without OOM.
  let oversized_pkg = tmp.path().join("oversized.jfx");
  std::fs::write(&oversized_pkg, vec![b' '; 4 * 1024 * 1024 + 64]).unwrap();
  let out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&oversized_pkg)
    .arg("--unsigned")
    .arg("--format")
    .arg("json")
    .output()
    .expect("run jfx-validate on oversized package");
  assert_eq!(out.status.code(), Some(1));
  let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
  assert_eq!(json["failed"], 1);
  let errs = json["results"][0]["errors"].as_array().unwrap();
  assert!(
    errs.iter().any(|e| e
      .as_str()
      .unwrap_or("")
      .contains("exceeds maximum allowed size")),
    "expected size cap error, got: {errs:?}"
  );

  // Direct symlink input must fail closed with exit code 2.
  #[cfg(unix)]
  {
    let root = repo_root();
    let fixture = root.join("fixtures/packages/com.generic.dns-cache.flush.json");
    let link_pkg = tmp.path().join("link.jfx");
    std::os::unix::fs::symlink(&fixture, &link_pkg).unwrap();
    let link_out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
      .arg(&link_pkg)
      .arg("--unsigned")
      .output()
      .expect("run jfx-validate on symlink package");
    assert_eq!(link_out.status.code(), Some(2));
  }
}

#[test]
fn jfx_validate_deduplicates_declared_platforms_in_order() {
  let root = repo_root();
  let fixture =
    root.join("fixtures/structured/vendor/com.microsoft/windows-update.reset/1.0.0.jfx");
  let mut pkg: serde_json::Value =
    serde_json::from_str(&std::fs::read_to_string(&fixture).unwrap()).unwrap();

  // Declare duplicate platforms (including case variants and duplicate unsupported platform).
  pkg["metadata"]["platform"] = serde_json::json!(["windows", "Windows", "solaris", "SOLARIS"]);

  let tmp = tempfile::tempdir().unwrap();
  let dup_pkg = tmp.path().join("dup-platforms.jfx");
  std::fs::write(&dup_pkg, serde_json::to_string_pretty(&pkg).unwrap()).unwrap();

  let out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(&dup_pkg)
    .arg("--unsigned")
    .arg("--dry-run")
    .arg("--format")
    .arg("json")
    .output()
    .expect("run jfx-validate on duplicate platforms");
  assert_eq!(out.status.code(), Some(1));

  let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
  let errs = json["results"][0]["errors"].as_array().unwrap();
  let solaris_err_count = errs
    .iter()
    .filter_map(|e| e.as_str())
    .filter(|s| s.contains("unsupported platform 'solaris'"))
    .count();
  assert_eq!(
    solaris_err_count, 1,
    "duplicate platform entries must be deduplicated; got errors: {errs:?}"
  );
}

#[test]
fn jfx_validate_rejects_duplicate_object_keys_in_unsigned_and_signed_modes() {
  let root = repo_root();
  let pub_key = root.join("config/trust/jfx-production-public-key.hex");
  let tmp = tempfile::tempdir().unwrap();
  let dup_pkg = tmp.path().join("dup-keys.jfx");
  std::fs::write(
    &dup_pkg,
    r#"{"package_id":"com.test.dup","version":"1.0.0","jfx_version":"1.0","execution":{"steps":[]},"\u0065xecution":{"steps":[]}}"#,
  )
  .unwrap();

  for extra_args in [
    vec!["--unsigned"],
    vec!["--public-key", pub_key.to_str().unwrap()],
  ] {
    let out = Command::new(env!("CARGO_BIN_EXE_jfx-validate"))
      .arg(&dup_pkg)
      .args(extra_args)
      .arg("--format")
      .arg("json")
      .output()
      .expect("run jfx-validate on duplicate key json");
    assert_eq!(out.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(json["failed"], 1);
    let errs = json["results"][0]["errors"].as_array().unwrap();
    assert!(
      errs
        .iter()
        .filter_map(|e| e.as_str())
        .any(|s| s.contains("duplicate object key")),
      "expected duplicate object key error, got: {errs:?}"
    );
  }
}
