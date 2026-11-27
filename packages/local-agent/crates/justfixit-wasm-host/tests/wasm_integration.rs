#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]

use justfixit_wasm_host::WasmDiagnosticRuntime;
use std::path::PathBuf;

fn wasm_module_path() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../justfixit-minecraft-wasm/target/wasm32-wasip1/release/justfixit_minecraft_wasm.wasm")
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
  let module = runtime
    .load_module_from_file(&wasm_path.display().to_string())
    .expect("load module");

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
  let module = runtime
    .load_module_from_file(&wasm_path.display().to_string())
    .expect("load module");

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
  let module = runtime
    .load_module_from_file(&wasm_path.display().to_string())
    .expect("load module");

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
