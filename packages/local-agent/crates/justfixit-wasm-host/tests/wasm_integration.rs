#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]

use ed25519_dalek::{Signer, SigningKey};
use justfixit_wasm_host::{WasmDiagnosticRuntime, WasmHostError};
use std::path::{Path, PathBuf};

fn wasm_module_path() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../justfixit-minecraft-wasm/target/wasm32-wasip1/release/justfixit_minecraft_wasm.wasm")
}

fn load_signed_test_module<'a>(
  runtime: &'a WasmDiagnosticRuntime,
  wasm_path: &Path,
) -> justfixit_wasm_host::WasmModule<'a> {
  let bytes = std::fs::read(wasm_path).expect("read wasm module");
  let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
  let sig_hex = hex::encode(signing_key.sign(&bytes).to_bytes());
  let pubkey = signing_key.verifying_key().to_bytes();
  runtime
    .load_verified_module(&bytes, &sig_hex, &pubkey)
    .expect("load verified test module")
}

#[test]
fn sec190_unsigned_or_tampered_wasm_component_is_rejected() {
  let runtime = WasmDiagnosticRuntime::new().expect("create runtime");
  let minimal_component = b"\0asm\x0d\x00\x01\x00";
  let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
  let pubkey = signing_key.verifying_key().to_bytes();

  // Empty signature rejected.
  assert!(matches!(
    runtime.load_verified_module(minimal_component, "", &pubkey),
    Err(WasmHostError::InvalidSignature(_))
  ));

  // Wrong signature rejected.
  assert!(matches!(
    runtime.load_verified_module(minimal_component, &"ab".repeat(64), &pubkey),
    Err(WasmHostError::InvalidSignature(_))
  ));

  // Valid signature accepted.
  let sig_hex = hex::encode(signing_key.sign(minimal_component).to_bytes());
  assert!(
    runtime
      .load_verified_module(minimal_component, &sig_hex, &pubkey)
      .is_ok()
  );
}

#[test]
fn sec190_diagnose_rejects_symlink_or_non_dir_instance_root() {
  let runtime = WasmDiagnosticRuntime::new().expect("create runtime");
  let minimal_component = b"\0asm\x0d\x00\x01\x00";
  let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
  let sig_hex = hex::encode(signing_key.sign(minimal_component).to_bytes());
  let pubkey = signing_key.verifying_key().to_bytes();
  let module = runtime
    .load_verified_module(minimal_component, &sig_hex, &pubkey)
    .expect("load minimal component");

  let tmp = tempfile::tempdir().expect("tempdir");
  let file_path = tmp.path().join("not-a-dir.txt");
  std::fs::write(&file_path, b"hi").expect("write");

  assert!(matches!(
    module.diagnose(&file_path.display().to_string(), 1024),
    Err(WasmHostError::InvalidInstanceRoot { .. })
  ));

  #[cfg(unix)]
  {
    let target_dir = tmp.path().join("real-dir");
    std::fs::create_dir(&target_dir).expect("mkdir");
    let link_dir = tmp.path().join("link-dir");
    std::os::unix::fs::symlink(&target_dir, &link_dir).expect("symlink");
    assert!(matches!(
      module.diagnose(&link_dir.display().to_string(), 1024),
      Err(WasmHostError::InvalidInstanceRoot { .. })
    ));
  }
}

#[test]
fn test_load_minecraft_wasm_module() {
  let wasm_path = wasm_module_path();
  if !wasm_path.exists() {
    eprintln!(
      "WASM module not found at {}, skipping integration test. \
             Build with: cd crates/justfixit-minecraft-wasm && cargo component build --release",
      wasm_path.display()
    );
    return;
  }

  let runtime = WasmDiagnosticRuntime::new().expect("create runtime");
  let module = load_signed_test_module(&runtime, &wasm_path);

  let name = module.module_name().expect("get module name");
  assert_eq!(name, "minecraft-diagnostics");

  let version = module.module_version().expect("get module version");
  assert_eq!(version, "0.1.0");
}

#[test]
fn test_diagnose_empty_instance() {
  let wasm_path = wasm_module_path();
  if !wasm_path.exists() {
    eprintln!("WASM module not found, skipping");
    return;
  }

  let tmp = tempfile::TempDir::new().expect("create temp dir");
  let runtime = WasmDiagnosticRuntime::new().expect("create runtime");
  let module = load_signed_test_module(&runtime, &wasm_path);

  let report = module
    .diagnose(&tmp.path().display().to_string(), 16 * 1024 * 1024 * 1024)
    .expect("run diagnose");

  assert_eq!(report.crash_reports_analyzed, 0);
  assert_eq!(report.mods_scanned, 0);
  assert!(report.issues.is_empty());
}

#[test]
fn test_diagnose_with_crash_report() {
  let wasm_path = wasm_module_path();
  if !wasm_path.exists() {
    eprintln!("WASM module not found, skipping");
    return;
  }

  let tmp = tempfile::TempDir::new().expect("create temp dir");
  let crash_dir = tmp.path().join("crash-reports");
  std::fs::create_dir(&crash_dir).expect("create crash dir");

  let crash_content = r#"---- Minecraft Crash Report ----
// I blame Alarm Clock

Time: 2026-03-21 01:00:00
Description: Ticking entity

java.lang.OutOfMemoryError: Java heap space
    at net.minecraft.world.level.Level.tick(Level.java:123)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.21.10
    Java Version: 21.0.1, Oracle Corporation
    Memory: 1234567890 bytes / 2147483648 bytes up to 2147483648 bytes
    JVM Flags: 2 total; -Xmx2G -Xms2G
"#;
  std::fs::write(
    crash_dir.join("crash-2026-03-21_01.00.00-client.txt"),
    crash_content,
  )
  .expect("write crash file");

  let runtime = WasmDiagnosticRuntime::new().expect("create runtime");
  let module = load_signed_test_module(&runtime, &wasm_path);

  let report = module
    .diagnose(&tmp.path().display().to_string(), 16 * 1024 * 1024 * 1024)
    .expect("run diagnose");

  assert_eq!(report.crash_reports_analyzed, 1);
  assert!(
    report
      .issues
      .iter()
      .any(|i| i.category == justfixit_minecraft_core::IssueCategory::CrashDetected)
  );
  assert!(
    report
      .suggestions
      .iter()
      .any(|s| s.category == justfixit_minecraft_core::IssueCategory::OutOfMemory)
  );
}
