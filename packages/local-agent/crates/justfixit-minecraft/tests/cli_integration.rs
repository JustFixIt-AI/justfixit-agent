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

#[test]
fn undo_help_and_error_codes() {
  let help = Command::new(binary_path())
    .args(["undo", "--help"])
    .output()
    .expect("run undo --help");
  assert!(help.status.success());
  let stdout = String::from_utf8_lossy(&help.stdout);
  assert!(stdout.contains("Undo the most recent repair"));
  assert!(stdout.contains("--path"));

  let missing = Command::new(binary_path())
    .args(["undo", "--path", "/nonexistent/path/xyz123"])
    .output()
    .expect("run undo missing");
  assert_eq!(missing.status.code(), Some(2));

  let clean = FakeMinecraftDir::new().with_version("1.20.4");
  let nothing = Command::new(binary_path())
    .args(["undo", "--path", clean.path_str()])
    .output()
    .expect("run undo clean");
  assert_eq!(nothing.status.code(), Some(1));
}

fn repo_root() -> std::path::PathBuf {
  std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
    .ancestors()
    .nth(4)
    .expect("repo root")
    .to_path_buf()
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
  fs::create_dir_all(dst).expect("create dst dir");
  for entry in fs::read_dir(src).expect("read src dir") {
    let entry = entry.expect("dir entry");
    let from = entry.path();
    let to = dst.join(entry.file_name());
    if from.is_dir() {
      copy_dir(&from, &to);
    } else {
      fs::copy(&from, &to).expect("copy file");
    }
  }
}

fn sha256_hex(path: &std::path::Path) -> String {
  use sha2::Digest;
  use std::fmt::Write;
  let bytes = fs::read(path).expect("read file");
  sha2::Sha256::digest(&bytes)
    .iter()
    .fold(String::with_capacity(64), |mut acc, b| {
      let _ = write!(acc, "{b:02x}");
      acc
    })
}

fn collect_instance_files(root: &std::path::Path) -> std::collections::BTreeMap<String, String> {
  fn walk(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<String, String>,
  ) {
    for entry in fs::read_dir(dir).expect("read dir") {
      let entry = entry.expect("dir entry");
      let p = entry.path();
      let rel = p
        .strip_prefix(root)
        .expect("strip prefix")
        .to_string_lossy()
        .replace('\\', "/");
      if rel == ".justfixit-backups" {
        continue;
      }
      if p.is_dir() {
        walk(root, &p, out);
      } else {
        out.insert(rel, sha256_hex(&p));
      }
    }
  }
  let mut out = std::collections::BTreeMap::new();
  walk(root, root, &mut out);
  out
}

fn assert_matches_manifest(inst: &std::path::Path, manifest_path: &std::path::Path) {
  let raw = fs::read_to_string(manifest_path).expect("read sha256manifest.txt");
  let mut expected = std::collections::BTreeMap::new();
  for line in raw.lines() {
    let line = line.trim();
    if line.is_empty() {
      continue;
    }
    let (hash, rel) = line
      .split_once("  ")
      .unwrap_or_else(|| panic!("bad manifest line: {line}"));
    expected.insert(rel.to_string(), hash.to_string());
  }
  assert_eq!(collect_instance_files(inst), expected);
}

#[test]
fn cli_fixes_rescans_clean_and_undoes_mc02_03_04_05_06_07() {
  // Mock Java 21 runtime for MC-06 passed via JAVA_HOME to the child process.
  let java21_dir = TempDir::new().expect("java21 dir");
  fs::write(
    java21_dir.path().join("release"),
    "JAVA_VERSION=\"21.0.5\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\nIMAGE_TYPE=\"JDK\"\n",
  )
  .expect("write release");
  fs::create_dir_all(java21_dir.path().join("bin")).expect("create bin");
  let java_exe = if cfg!(windows) {
    java21_dir.path().join("bin").join("java.exe")
  } else {
    java21_dir.path().join("bin").join("java")
  };
  fs::write(&java_exe, b"stub").expect("write stub java");

  for case_id in ["MC-02", "MC-03", "MC-04", "MC-05", "MC-06", "MC-07"] {
    let tmp = TempDir::new().expect("temp dir");
    let case_dir = repo_root().join("fixtures/minecraft-cases").join(case_id);
    let inst = tmp.path().join("instance");
    copy_dir(&case_dir.join("instance"), &inst);
    let inst_str = inst.to_str().expect("utf8 path");

    // 1. Pre-fix scan finds issue(s) and exits 1.
    let pre_scan = Command::new(binary_path())
      .args(["scan", "--path", inst_str, "--json"])
      .output()
      .expect("run pre-scan");
    assert_eq!(
      pre_scan.status.code(),
      Some(1),
      "{case_id} pre-scan should exit 1"
    );

    // 2. Fix (--skip-deps) exits 0 and resolves all issues.
    let mut fix_cmd = Command::new(binary_path());
    fix_cmd.args(["fix", "--path", inst_str, "--skip-deps"]);
    if case_id == "MC-06" {
      fix_cmd.env("JAVA_HOME", java21_dir.path());
    }
    let fix_out = fix_cmd.output().expect("run fix");
    let fix_stdout = String::from_utf8_lossy(&fix_out.stdout);
    let fix_stderr = String::from_utf8_lossy(&fix_out.stderr);
    assert_eq!(
      fix_out.status.code(),
      Some(0),
      "{case_id} fix failed (code={:?}):\nstdout:\n{fix_stdout}\nstderr:\n{fix_stderr}",
      fix_out.status.code()
    );
    assert!(
      fix_stdout.contains("All issues resolved"),
      "{case_id} fix stdout missing resolution summary:\n{fix_stdout}"
    );

    // 3. Immediate post-fix scan exits 0 with 0 issues.
    let post_scan = Command::new(binary_path())
      .args(["scan", "--path", inst_str, "--json"])
      .output()
      .expect("run post-scan");
    assert_eq!(
      post_scan.status.code(),
      Some(0),
      "{case_id} post-scan should exit 0: {}",
      String::from_utf8_lossy(&post_scan.stdout)
    );
    let post_json: serde_json::Value =
      serde_json::from_slice(&post_scan.stdout).expect("parse post-scan json");
    assert_eq!(
      post_json["issues"].as_array().map(Vec::len),
      Some(0),
      "{case_id} post-scan still has issues: {post_json}"
    );

    // 4. Undo exits 0, verifies clean restore, and restores byte-for-byte.
    let undo_out = Command::new(binary_path())
      .args(["undo", "--path", inst_str, "--json"])
      .output()
      .expect("run undo");
    assert_eq!(
      undo_out.status.code(),
      Some(0),
      "{case_id} undo failed: {}",
      String::from_utf8_lossy(&undo_out.stderr)
    );
    let undo_json: serde_json::Value =
      serde_json::from_slice(&undo_out.stdout).expect("parse undo json");
    assert_eq!(undo_json["verified_clean"], serde_json::json!(true));
    assert_matches_manifest(&inst, &case_dir.join("sha256manifest.txt"));

    // 5. Second undo has nothing left to restore (exits 1).
    let undo_again = Command::new(binary_path())
      .args(["undo", "--path", inst_str])
      .output()
      .expect("run second undo");
    assert_eq!(undo_again.status.code(), Some(1), "{case_id} second undo");
  }
}
