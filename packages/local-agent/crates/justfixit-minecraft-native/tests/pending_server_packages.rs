// eprintln! is intentional: a failed execution prints the executor error for CI readers.
#![allow(clippy::print_stderr)]
//! Batch-1 Minecraft server/plugin packages staged in
//! `fixtures/pending-signature/com.minecraft/` (unsigned, so outside
//! `fixtures/structured/` and the catalog).
//!
//! Per package, against copies of `fixtures/minecraft-server-broken/<slug>/`
//! and `fixtures/minecraft-server-healthy/<slug>/` (QA's healthy set):
//!   - broken: dry-run changes nothing; apply repairs; undo restores the exact
//!     original tree (paths + SHA-256 of every file, directories included);
//!   - healthy (no signal): dry-run and apply both abort in pre-flight and
//!     change nothing (dry-run matches apply on a missing precondition);
//!   - forced failure after the change: on_fail ROLLBACK leaves no residue;
//!   - undo with nothing to restore fails and changes nothing.

use justfixit_minecraft_core::jfx_executor::{ExecutionOutcome, JfxExecutor};
use justfixit_minecraft_core::jfx_ops::parse_gzip_nbt;
use justfixit_minecraft_native::repair::{MinecraftRepairOps, parse_jfx_package};
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const SLUGS: [&str; 3] = [
  "server-properties-corrupt",
  "server-level-dat-restore-old",
  "paper-plugins-update-stale",
];

fn repo_root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR"))
    .ancestors()
    .nth(4)
    .expect("repo root")
    .to_path_buf()
}

fn copy_dir(src: &Path, dst: &Path) {
  std::fs::create_dir_all(dst).expect("create dst");
  for e in std::fs::read_dir(src).expect("read src") {
    let e = e.expect("entry");
    let (from, to) = (e.path(), dst.join(e.file_name()));
    if from.is_dir() {
      copy_dir(&from, &to);
    } else {
      std::fs::copy(&from, &to).expect("copy");
    }
  }
}

fn read(p: &Path) -> String {
  std::fs::read_to_string(p).unwrap_or_default()
}

fn package_json(slug: &str) -> String {
  let s = read(
    &repo_root()
      .join("fixtures/pending-signature/com.minecraft")
      .join(format!("{slug}.fix/1.0.0.jfx")),
  );
  assert!(!s.is_empty(), "{slug}: package file missing");
  s
}

/// The package's `rollback.steps` run as main steps (on_fail as authored),
/// i.e. a standalone Undo through the public executor API.
fn undo_package(json: &str) -> String {
  let mut v: serde_json::Value = serde_json::from_str(json).expect("json");
  let rb = v["rollback"]["steps"].clone();
  v["execution"]["pre_flight"] = serde_json::json!([
    {"step": 1, "op": "DETECT_MC_DIR", "capture": "mc_dir", "on_fail": "ABORT"}
  ]);
  v["execution"]["steps"] = rb;
  v["execution"]["post_flight"] = serde_json::json!([]);
  v["verification"]["steps"] = serde_json::json!([]);
  v.to_string()
}

/// The package with a final main step that always fails with on_fail
/// ROLLBACK, to prove the automatic rollback after a failed apply.
fn failing_package(json: &str) -> String {
  let mut v: serde_json::Value = serde_json::from_str(json).expect("json");
  let steps = v["execution"]["steps"].as_array_mut().expect("steps");
  let n = steps.len() + 1;
  steps.push(serde_json::json!({
    "step": n, "op": "REQUIRE_FILE",
    "args": {"path": "$mc_dir/__forced_failure_for_test__"}, "on_fail": "ROLLBACK"
  }));
  v.to_string()
}

fn run(json: &str, instance: &Path, dry_run: bool) -> ExecutionOutcome {
  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  let ops = MinecraftRepairOps::new(dry_run);
  let pkg = parse_jfx_package(json).expect("parse");
  let inst = instance.to_string_lossy().to_string();
  let mut ex = JfxExecutor::new(&fs, &ar, &inst, 8 * 1024 * 1024 * 1024)
    .with_dry_run(dry_run)
    .with_native_handler(&ops);
  let v = ex.pre_validate(&pkg);
  assert!(v.valid, "pre_validate failed: {:?}", v.errors);
  let out = ex.execute(&pkg);
  if !out.success {
    eprintln!("execution did not succeed: {:?}", out.error);
  }
  out
}

/// Full tree listing: every directory and file (relative path), files with
/// the SHA-256 of their bytes.
fn snapshot(root: &Path) -> Vec<String> {
  fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).expect("read") {
      let p = e.expect("entry").path();
      let rel = p
        .strip_prefix(base)
        .expect("under base")
        .to_string_lossy()
        .to_string();
      if p.is_dir() {
        out.push(format!("{rel}/"));
        walk(base, &p, out);
      } else {
        let h = Sha256::digest(std::fs::read(&p).expect("read file"));
        out.push(format!("{rel} {h:x}"));
      }
    }
  }
  let mut v = Vec::new();
  walk(root, root, &mut v);
  v.sort();
  v
}

fn scratch(set: &str, slug: &str, tag: &str) -> PathBuf {
  let d = std::env::temp_dir().join(format!(
    "jfx-pending-{set}-{slug}-{tag}-{}",
    std::process::id()
  ));
  let _ = std::fs::remove_dir_all(&d);
  copy_dir(
    &repo_root()
      .join(format!("fixtures/minecraft-server-{set}"))
      .join(slug),
    &d,
  );
  d
}

fn assert_repaired(slug: &str, d: &Path) {
  match slug {
    "server-properties-corrupt" => {
      assert!(!d.join("server.properties").exists());
      assert!(read(&d.join("server.properties.corrupt-aside")).contains("25565x"));
      assert!(read(&d.join("server.properties.justfixit-backup")).contains("25565x"));
    }
    "server-level-dat-restore-old" => {
      let src = repo_root()
        .join("fixtures/minecraft-server-broken")
        .join(slug);
      let bytes = |p: &Path| std::fs::read(p).expect("read");
      assert_eq!(
        bytes(&d.join("world/level.dat")),
        bytes(&src.join("world/level.dat_old"))
      );
      assert_eq!(
        bytes(&d.join("world/level.dat.corrupt-backup")),
        bytes(&src.join("world/level.dat"))
      );
      assert!(parse_gzip_nbt(&bytes(&d.join("world/level.dat"))).is_ok());
    }
    "paper-plugins-update-stale" => {
      assert!(!d.join("plugins/update").exists());
      assert!(
        d.join("plugins/update.disabled-by-justfixit/LuckPerms-Bukkit-5.5.53.jar")
          .exists()
      );
      assert!(d.join("plugins/LuckPerms-Bukkit-5.5.71.jar").exists());
      assert!(!d.join("plugins/.justfixit-backups").exists());
    }
    _ => unreachable!(),
  }
}

#[test]
fn broken_server_dry_run_changes_nothing_apply_repairs_undo_restores_exact_tree() {
  for slug in SLUGS {
    let json = package_json(slug);

    let d = scratch("broken", slug, "dry");
    let before = snapshot(&d);
    assert!(
      run(&json, &d, true).success,
      "{slug}: dry-run should succeed"
    );
    assert_eq!(before, snapshot(&d), "{slug}: dry-run modified files");
    let _ = std::fs::remove_dir_all(&d);

    let d = scratch("broken", slug, "apply");
    let original = snapshot(&d);
    assert!(
      run(&json, &d, false).success,
      "{slug}: apply should succeed"
    );
    assert_repaired(slug, &d);
    assert!(
      run(&undo_package(&json), &d, false).success,
      "{slug}: undo should succeed"
    );
    assert_eq!(original, snapshot(&d), "{slug}: undo left a different tree");
    let _ = std::fs::remove_dir_all(&d);
  }
}

#[test]
fn healthy_server_dry_run_and_apply_both_abort_with_no_changes() {
  for slug in SLUGS {
    let json = package_json(slug);
    for dry in [true, false] {
      let d = scratch("healthy", slug, if dry { "dry" } else { "apply" });
      let before = snapshot(&d);
      let out = run(&json, &d, dry);
      assert!(
        !out.success,
        "{slug} (dry={dry}): must not succeed on a healthy server"
      );
      assert!(
        out.preflight_failed,
        "{slug} (dry={dry}): must stop in pre-flight"
      );
      assert!(
        !out.changes_attempted,
        "{slug} (dry={dry}): attempted changes"
      );
      assert_eq!(
        before,
        snapshot(&d),
        "{slug} (dry={dry}): healthy tree modified"
      );
      let _ = std::fs::remove_dir_all(&d);
    }
  }
}

#[test]
fn plugins_update_missing_fails_identically_in_dry_run_and_apply() {
  let json = package_json("paper-plugins-update-stale");
  let mut results = Vec::new();
  for dry in [true, false] {
    let d = scratch("broken", "paper-plugins-update-stale", "noupdate");
    std::fs::remove_dir_all(d.join("plugins/update")).expect("remove update");
    let before = snapshot(&d);
    let out = run(&json, &d, dry);
    assert_eq!(before, snapshot(&d));
    results.push((out.success, out.preflight_failed));
    let _ = std::fs::remove_dir_all(&d);
  }
  assert_eq!(results[0], (false, true), "dry-run must fail in pre-flight");
  assert_eq!(results[0], results[1], "dry-run must match apply");
}

#[test]
fn failed_apply_rolls_back_and_leaves_no_residue() {
  for slug in SLUGS {
    let json = failing_package(&package_json(slug));
    let d = scratch("broken", slug, "fail");
    let original = snapshot(&d);
    let out = run(&json, &d, false);
    assert!(!out.success, "{slug}: forced failure must fail");
    assert!(
      out.rollback_performed,
      "{slug}: rollback must complete cleanly"
    );
    assert_eq!(original, snapshot(&d), "{slug}: failed apply left residue");
    let _ = std::fs::remove_dir_all(&d);
  }
}

#[test]
fn undo_with_nothing_to_restore_fails_and_changes_nothing() {
  for slug in SLUGS {
    let json = undo_package(&package_json(slug));
    for set in ["broken", "healthy"] {
      let d = scratch(set, slug, "undo-nothing");
      let before = snapshot(&d);
      let out = run(&json, &d, false);
      assert!(
        !out.success,
        "{slug}/{set}: undo with nothing to restore must fail"
      );
      assert_eq!(
        before,
        snapshot(&d),
        "{slug}/{set}: failed undo modified files"
      );
      let _ = std::fs::remove_dir_all(&d);
    }
  }
}

#[test]
fn pending_packages_are_not_in_the_signed_catalog_dir() {
  let signed = repo_root().join("fixtures/minecraft-dsl/experimental/com.minecraft");
  for slug in SLUGS {
    assert!(
      !signed.join(format!("{slug}.fix")).exists(),
      "{slug} moved without signing?"
    );
  }
}

/// The executor's validate phase (`validate_applicability`: pre_validate +
/// read-only pre-flight gates) refuses a healthy server and accepts a broken
/// one, without touching disk.
#[test]
fn validate_refuses_healthy_and_accepts_broken() {
  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  for slug in SLUGS {
    let pkg = parse_jfx_package(&package_json(slug)).expect("parse");
    for (set, want) in [("healthy", false), ("broken", true)] {
      let d = scratch(set, slug, "validate");
      let before = snapshot(&d);
      let ops = MinecraftRepairOps::new(false);
      let inst = d.to_string_lossy().to_string();
      let mut ex =
        JfxExecutor::new(&fs, &ar, &inst, 8 * 1024 * 1024 * 1024).with_native_handler(&ops);
      let v = ex.validate_applicability(&pkg);
      assert_eq!(v.valid, want, "{slug}/{set}: {:?}", v.errors);
      assert_eq!(
        before,
        snapshot(&d),
        "{slug}/{set}: validate modified files"
      );
      let _ = std::fs::remove_dir_all(&d);
    }
  }
}

/// Runs `slug` on a broken copy after `mutate`, expecting a pre-flight
/// refusal with no changes in both dry-run and apply.
fn assert_refused(slug: &str, tag: &str, mutate: impl Fn(&Path)) {
  let json = package_json(slug);
  for dry in [true, false] {
    let d = scratch("broken", slug, tag);
    mutate(&d);
    let before = snapshot(&d);
    let out = run(&json, &d, dry);
    assert!(
      !out.success && out.preflight_failed,
      "{slug}/{tag} (dry={dry}): must refuse"
    );
    assert!(
      !out.changes_attempted,
      "{slug}/{tag} (dry={dry}): attempted changes"
    );
    assert_eq!(
      before,
      snapshot(&d),
      "{slug}/{tag} (dry={dry}): modified files"
    );
    let _ = std::fs::remove_dir_all(&d);
  }
}

const LEVEL: &str = "server-level-dat-restore-old";

#[test]
fn level_dat_refuses_healthy_level_dat_with_old_error_before_restart() {
  // QA case: healthy level.dat, an old error before the restart, then Done.
  // Covered by the healthy fixture; also prove each gate alone refuses.
  let healthy = repo_root()
    .join("fixtures/minecraft-server-healthy")
    .join(LEVEL);
  let log = read(&healthy.join("logs/latest.log"));
  assert!(log.contains("Failed to load level.dat") && log.trim_end().ends_with("type \"help\""));
  assert_refused(LEVEL, "healthy-dat", |d| {
    std::fs::copy(healthy.join("world/level.dat"), d.join("world/level.dat")).expect("copy");
  });
  assert_refused(LEVEL, "old-error-then-done", |d| {
    std::fs::copy(healthy.join("logs/latest.log"), d.join("logs/latest.log")).expect("copy");
  });
}

#[test]
fn level_dat_refuses_when_level_dat_old_is_missing() {
  assert_refused(LEVEL, "no-old", |d| {
    std::fs::remove_file(d.join("world/level.dat_old")).expect("rm");
  });
}

#[test]
fn level_dat_refuses_when_level_dat_old_does_not_parse() {
  assert_refused(LEVEL, "bad-old", |d| {
    std::fs::write(d.join("world/level.dat_old"), b"\x1f\x8b garbage").expect("w");
  });
}

#[test]
fn level_dat_repairs_a_real_corrupt_gzip_nbt_level_dat() {
  let src = repo_root()
    .join("fixtures/minecraft-server-broken")
    .join(LEVEL);
  let dat = std::fs::read(src.join("world/level.dat")).expect("read");
  assert_eq!(
    &dat[..2],
    &[0x1f, 0x8b],
    "fixture must be real (truncated) gzip"
  );
  assert!(parse_gzip_nbt(&dat).is_err());
  assert!(parse_gzip_nbt(&std::fs::read(src.join("world/level.dat_old")).expect("read")).is_ok());
  let d = scratch("broken", LEVEL, "repair");
  let original = snapshot(&d);
  assert!(run(&package_json(LEVEL), &d, false).success);
  assert_repaired(LEVEL, &d);
  assert!(run(&undo_package(&package_json(LEVEL)), &d, false).success);
  assert_eq!(original, snapshot(&d));
  let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn plugins_refuses_normal_pending_update_with_clean_log() {
  assert_refused("paper-plugins-update-stale", "clean-log", |d| {
    std::fs::write(
      d.join("logs/latest.log"),
      "[12:00:00] [Server thread/INFO]: Starting minecraft server version 1.21.4\n[12:00:05] [Server thread/INFO]: Done (4.2s)! For help, type \"help\"\n",
    )
    .expect("w");
  });
  // An Ambiguous error from before the last restart does not count either.
  assert_refused("paper-plugins-update-stale", "stale-error", |d| {
    let old = read(&d.join("logs/latest.log"));
    std::fs::write(
      d.join("logs/latest.log"),
      format!("{old}[12:10:00] [Server thread/INFO]: Starting minecraft server version 1.21.4\n[12:10:05] [Server thread/INFO]: Done (4.2s)!\n"),
    )
    .expect("w");
  });
}

/// QA round 3: a log with no "Starting minecraft server" line cannot be tied
/// to the current run, so the props and plugins modules refuse even when the
/// error text is present.
#[test]
fn no_startup_marker_in_log_refuses_props_and_plugins() {
  let strip_marker = |d: &Path| {
    let log = d.join("logs/latest.log");
    let kept: String = read(&log)
      .lines()
      .filter(|l| !l.contains("Starting minecraft server"))
      .fold(String::new(), |mut acc, l| {
        acc.push_str(l);
        acc.push('\n');
        acc
      });
    assert!(!kept.is_empty());
    std::fs::write(&log, kept).expect("w");
  };
  let healthy_props =
    repo_root().join("fixtures/minecraft-server-healthy/server-properties-corrupt");
  // Healthy server.properties, error text in a marker-less log.
  assert_refused("server-properties-corrupt", "nomarker-healthy", |d| {
    std::fs::copy(
      healthy_props.join("server.properties"),
      d.join("server.properties"),
    )
    .expect("copy");
    strip_marker(d);
  });
  // Even the broken file is refused without a marker (log gate).
  assert_refused("server-properties-corrupt", "nomarker-broken", strip_marker);
  // Healthy server with a pending plugins/update and a marker-less Ambiguous log.
  assert_refused("paper-plugins-update-stale", "nomarker", strip_marker);
}

/// server.properties itself must fail a basic parse (or the bind error must
/// be in the log since the last start): a healthy file plus a load-error
/// line in the current run is refused.
#[test]
fn props_refuses_well_formed_file_without_bind_error() {
  let healthy = repo_root().join("fixtures/minecraft-server-healthy/server-properties-corrupt");
  assert_refused("server-properties-corrupt", "wellformed", |d| {
    std::fs::copy(
      healthy.join("server.properties"),
      d.join("server.properties"),
    )
    .expect("copy");
    std::fs::write(
      d.join("logs/latest.log"),
      "[12:00:00] [main/INFO]: Starting minecraft server version 1.21.4\n[12:00:01] [Server thread/WARN]: Failed to load properties from file: server.properties\n",
    )
    .expect("w");
  });
}

/// A well-formed server.properties whose server-ip cannot be bound is still
/// repaired when the bind error is in the log since the last start.
#[test]
fn props_repairs_well_formed_file_with_bind_error_since_last_start() {
  let json = package_json("server-properties-corrupt");
  let d = scratch("broken", "server-properties-corrupt", "bind");
  std::fs::write(
    d.join("server.properties"),
    "server-port=25565\nserver-ip=203.0.113.77\n",
  )
  .expect("w");
  std::fs::write(
    d.join("logs/latest.log"),
    "[12:00:00] [main/INFO]: Starting minecraft server version 1.21.4\n[12:00:01] [Server thread/WARN]: The exception was: java.net.BindException: Cannot assign requested address\n",
  )
  .expect("w");
  let original = snapshot(&d);
  assert!(run(&json, &d, false).success);
  assert!(d.join("server.properties.corrupt-aside").exists());
  assert!(run(&undo_package(&json), &d, false).success);
  assert_eq!(original, snapshot(&d));
  let _ = std::fs::remove_dir_all(&d);
}
