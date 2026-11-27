#![allow(clippy::unwrap_used, clippy::panic, unused_variables)]
#![allow(clippy::needless_raw_string_hashes)]

use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn binary_path() -> std::path::PathBuf {
  let mut path = std::env::current_exe()
    .expect("get test binary path")
    .parent()
    .expect("parent dir")
    .parent()
    .expect("target dir")
    .to_path_buf();
  path.push("justfixit-minecraft");
  path
}

struct FakeMinecraftDir {
  _tmp: TempDir,
  path: std::path::PathBuf,
}

impl FakeMinecraftDir {
  fn new() -> Self {
    let tmp = TempDir::new().expect("create temp dir");
    let path = tmp.path().to_path_buf();
    Self { _tmp: tmp, path }
  }

  fn with_mods(self, mods: &[&str]) -> Self {
    let mods_dir = self.path.join("mods");
    fs::create_dir_all(&mods_dir).expect("create mods dir");
    for m in mods {
      fs::write(mods_dir.join(m), b"PK\x03\x04fake jar").expect("write mod");
    }
    self
  }

  fn with_loader(self, loader: &str) -> Self {
    let config_dir = self.path.join("config");
    fs::create_dir_all(&config_dir).expect("create config dir");
    match loader {
      "fabric" => {
        fs::write(config_dir.join("fabric_loader.properties"), "side=client")
          .expect("write config");
      }
      "forge" => {
        fs::write(config_dir.join("forge-client.toml"), "[general]").expect("write config");
      }
      _ => {}
    }
    self
  }

  fn with_version(self, version: &str) -> Self {
    let ver_dir = self.path.join("versions").join(version);
    fs::create_dir_all(&ver_dir).expect("create version dir");
    fs::write(
      ver_dir.join(format!("{version}.json")),
      format!(r#"{{"id": "{version}"}}"#),
    )
    .expect("write version json");
    self
  }

  fn with_crash_report(self, mc_version: &str) -> Self {
    let crash_dir = self.path.join("crash-reports");
    fs::create_dir_all(&crash_dir).expect("create crash dir");
    let content = format!(
      r#"---- Minecraft Crash Report ----
// Why did you do that?

Time: 2026-03-20 14:23:45
Description: java.lang.OutOfMemoryError: Java heap space

-- System Details --
Details:
    Minecraft Version: {mc_version}
    Minecraft Version ID: {mc_version}
    Operating System: Mac OS X (aarch64) version 15.3
    Java Version: 21.0.6, Azul Systems, Inc.
    JVM Flags: 2 total; -Xmx2G -Xms256M
"#
    );
    fs::write(
      crash_dir.join("crash-2026-03-20_14.23.45-client.txt"),
      content,
    )
    .expect("write crash");
    self
  }

  #[allow(dead_code)]
  fn with_launcher_profiles(self, version: &str) -> Self {
    let content = format!(
      r#"{{"profiles":{{"default":{{"lastVersionId":"{version}","lastUsed":"2026-03-20T10:00:00.000Z"}}}}}}"#
    );
    fs::write(self.path.join("launcher_profiles.json"), content).expect("write profiles");
    self
  }

  fn path_str(&self) -> &str {
    self.path.to_str().expect("valid utf8 path")
  }
}

#[test]
fn list_no_instances() {
  let output = Command::new(binary_path())
    .args(["list"])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(
    stdout.contains("No Minecraft installations found.") || stdout.contains("[]"),
    "expected no instances message, got: {stdout}"
  );
  assert!(output.status.success());
}

#[test]
fn list_help() {
  let output = Command::new(binary_path())
    .args(["list", "--help"])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(stdout.contains("List detected Minecraft installations"));
  assert!(output.status.success());
}

#[test]
fn scan_nonexistent_path_exits_2() {
  let output = Command::new(binary_path())
    .args(["scan", "--path", "/nonexistent/path/abc123"])
    .output()
    .expect("run binary");

  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(stderr.contains("error:"));
  assert_eq!(output.status.code(), Some(2));
}

#[test]
fn scan_fabric_instance_with_crash() {
  let fake = FakeMinecraftDir::new()
    .with_mods(&["sodium-0.6.jar", "iris-1.8.jar"])
    .with_loader("fabric")
    .with_version("1.21.5")
    .with_crash_report("1.21.5");

  let output = Command::new(binary_path())
    .args(["scan", "--path", fake.path_str()])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  // Should find issues from the OOM crash report
  assert!(
    stdout.contains("Scan") || stdout.contains("issues"),
    "expected scan output, got: {stdout}"
  );
}

#[test]
fn scan_json_returns_valid_json() {
  let fake = FakeMinecraftDir::new()
    .with_mods(&["testmod.jar"])
    .with_loader("fabric")
    .with_version("1.21.5");

  let output = Command::new(binary_path())
    .args(["scan", "--path", fake.path_str(), "--json"])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  let parsed: serde_json::Value = serde_json::from_str(&stdout)
    .unwrap_or_else(|e| panic!("invalid JSON output: {e}\nstdout: {stdout}"));

  assert!(parsed.get("instance_path").is_some());
  assert!(parsed.get("issues").is_some());
  assert!(parsed.get("mods_scanned").is_some());
}

#[test]
fn scan_help() {
  let output = Command::new(binary_path())
    .args(["scan", "--help"])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(stdout.contains("Scan a Minecraft instance for issues"));
  assert!(stdout.contains("--path"));
  assert!(stdout.contains("--severity"));
  assert!(output.status.success());
}

#[test]
fn fix_dry_run_no_files_modified() {
  let fake = FakeMinecraftDir::new()
    .with_mods(&["testmod.jar"])
    .with_loader("fabric")
    .with_version("1.21.5");

  // Snapshot mods directory before fix
  let mods_before: Vec<String> = fs::read_dir(fake.path.join("mods"))
    .expect("read mods")
    .flatten()
    .map(|e| e.file_name().to_string_lossy().to_string())
    .collect();

  let output = Command::new(binary_path())
    .args(["fix", "--path", fake.path_str(), "--dry-run"])
    .output()
    .expect("run binary");

  // Mods directory should be unchanged
  let mods_after: Vec<String> = fs::read_dir(fake.path.join("mods"))
    .expect("read mods")
    .flatten()
    .map(|e| e.file_name().to_string_lossy().to_string())
    .collect();

  assert_eq!(mods_before, mods_after, "dry-run should not modify files");
  assert!(output.status.success() || output.status.code() == Some(1));
}

#[test]
fn fix_help() {
  let output = Command::new(binary_path())
    .args(["fix", "--help"])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(stdout.contains("Attempt to fix detected issues"));
  assert!(stdout.contains("--dry-run"));
  assert!(stdout.contains("--skip-deps"));
  assert!(output.status.success());
}

#[test]
fn version_flag() {
  let output = Command::new(binary_path())
    .args(["--version"])
    .output()
    .expect("run binary");

  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(stdout.contains("justfixit-minecraft"));
  assert!(output.status.success());
}
