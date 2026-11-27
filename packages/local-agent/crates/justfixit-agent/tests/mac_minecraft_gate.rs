//! #25 clean-profile Mac Minecraft gate: the cases behind CI job `qa:mac-minecraft`.
//!
//! Every test here drives the REAL shipping agent binary over its JSON-RPC IPC socket, exactly
//! like the desktop app does (scan → consent → apply_fix → rollback consent → rollback_fix), on a
//! copy of a fixture instance inside an isolated HOME. They automate QA's manual 0.1.7 run
//! (`case.py`, `same_second.py`) so it runs without a human.
//!
//! All tests are `#[ignore]`d: they need a built agent, network (signed packages / Modrinth) and an
//! isolated profile, so they never run in a plain `cargo test`. Run them through
//! `scripts/qa/mac-minecraft-gate.sh`, which builds the agent, sets up the isolated home, runs
//! each case on its own, checks host isolation and writes the JUnit + summary table.
//!
//! Required environment (the gate script sets all of it):
//!   JFX_GATE_HOME       isolated profile; also HOME / CFFIXED_USER_HOME / JUSTFIXIT_HOME
//!   JFX_GATE_REAL_HOME  the runner user's real home (guard only, never written)
//!   JFX_GATE_AGENT_BIN  agent binary built WITHOUT the `dev` feature
//!   JFX_GATE_OUT        per-run artifact dir (IPC responses, sha manifests)
//!   JFX_GATE_CASE       only for `fixture_case`: case ID such as MC-02
//!
//! Case IDs follow QA's fixture IDs on #25: MC-01 missing dependency (Fabric 1.20.4, cloth-config
//! missing, resolved from Modrinth), MC-01N its negative (dependency with no Modrinth project),
//! MC-08 mods.backup / mods.jfx-safe-mode edge cases. SAFE-MODE, UNDO and SAME-SECOND run on the
//! shared BROKEN-BASE instance (fixtures/minecraft-broken, the old flywheel MC-01). Fixtures are looked up by ID under
//! `fixtures/minecraft-cases/<ID>/case.json` (see fixtures/minecraft-cases/README.md).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::expect_used, clippy::too_many_lines)]
#![allow(
  clippy::map_unwrap_or,
  clippy::or_fun_call,
  clippy::format_collect,
  clippy::needless_pass_by_value,
  clippy::case_sensitive_file_extension_comparisons,
  clippy::float_cmp,
  clippy::while_float,
  clippy::needless_range_loop
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

const DEFAULT_CATALOG_URL: &str = "https://updates.justfixit.ai/releases/catalog-v2026.10.03";

// ── environment + guards ────────────────────────────────────────────────────────────────────────

fn env_path(name: &str) -> PathBuf {
  let v = std::env::var(name)
    .unwrap_or_else(|_| panic!("{name} is not set; run scripts/qa/mac-minecraft-gate.sh"));
  let p = PathBuf::from(v);
  assert!(p.is_absolute(), "{name} must be an absolute path");
  p
}

fn repo_root() -> PathBuf {
  std::env::var("JFX_GATE_REPO")
    .map(PathBuf::from)
    .unwrap_or_else(|_| {
      Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../..")
        .canonicalize()
        .unwrap()
    })
}

/// Refuse to run anywhere near the real profile.
fn gate_home() -> PathBuf {
  let home = env_path("JFX_GATE_HOME");
  let real = env_path("JFX_GATE_REAL_HOME");
  let home_c = home.canonicalize().expect("JFX_GATE_HOME must exist");
  let real_c = real.canonicalize().unwrap_or(real);
  assert_ne!(home_c, real_c, "JFX_GATE_HOME is the real home");
  assert!(
    !home_c.starts_with(real_c.join(".justfixit")) && !home_c.starts_with(real_c.join("Library")),
    "JFX_GATE_HOME is inside the real ~/.justfixit or ~/Library"
  );
  assert!(
    real_c.join(".justfixit") != home_c.join(".justfixit"),
    "isolated .justfixit would be the real one"
  );
  home_c
}

fn case_out(case: &str) -> PathBuf {
  let d = env_path("JFX_GATE_OUT").join(case);
  fs::create_dir_all(&d).unwrap();
  d
}

// ── fixture lookup by case ID ───────────────────────────────────────────────────────────────────

#[derive(Debug)]
struct CaseFixture {
  id: String,
  instance: PathBuf,
  spec: Value,
}

fn load_case(id: &str) -> CaseFixture {
  let root = repo_root();
  let dir = root.join("fixtures/minecraft-cases").join(id);
  let file = dir.join("case.json");
  let spec: Value = serde_json::from_str(
    &fs::read_to_string(&file).unwrap_or_else(|e| panic!("{id}: no {}: {e}", file.display())),
  )
  .unwrap_or_else(|e| panic!("{id}: bad case.json: {e}"));
  assert_eq!(spec["id"].as_str(), Some(id), "{id}: case.json id mismatch");
  let instance = match spec["instance"].as_str() {
    Some(rel) => root.join(rel),
    None => dir.join("instance"),
  };
  assert!(
    instance.is_dir(),
    "{id}: fixture instance {} missing",
    instance.display()
  );
  CaseFixture {
    id: id.to_string(),
    instance,
    spec,
  }
}

fn copy_tree(src: &Path, dst: &Path) {
  if dst.exists() {
    fs::remove_dir_all(dst).unwrap();
  }
  fs::create_dir_all(dst).unwrap();
  for e in fs::read_dir(src).unwrap() {
    let e = e.unwrap();
    let to = dst.join(e.file_name());
    let ft = e.file_type().unwrap();
    if ft.is_dir() {
      copy_tree(&e.path(), &to);
    } else if ft.is_symlink() {
      std::os::unix::fs::symlink(fs::read_link(e.path()).unwrap(), &to).unwrap();
    } else {
      fs::copy(e.path(), &to).unwrap();
    }
  }
}

/// Fresh copy of a fixture under the isolated home, without a stale `logs/latest.log`
/// (same preparation as QA's manual run) unless case.json sets `stage.keep_latest_log: true`
/// (MC-01/MC-01N: the fixture's latest.log is the evidence, and a stale pre-fix log on rescan is
/// exactly what the case must surface).
fn stage_instance(fx: &CaseFixture, name: &str) -> PathBuf {
  let inst = gate_home().join("instances").join(name);
  copy_tree(&fx.instance, &inst);
  if fx.spec["stage"]["keep_latest_log"] != json!(true) {
    let _ = fs::remove_file(inst.join("logs/latest.log"));
  }
  inst
}

// ── sha manifests ───────────────────────────────────────────────────────────────────────────────

type Manifest = BTreeMap<String, String>;

/// Every entry under `root` → "D", "L <target>" or "F <sha256>"; skips the agent's own
/// `.justfixit-backups/` (kept by design after Undo).
fn manifest(root: &Path) -> Manifest {
  fn walk(root: &Path, dir: &Path, out: &mut Manifest) {
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
      let p = e.path();
      let rel = p.strip_prefix(root).unwrap().to_string_lossy().to_string();
      if rel == ".justfixit-backups" {
        continue;
      }
      let ft = fs::symlink_metadata(&p).unwrap().file_type();
      if ft.is_symlink() {
        out.insert(rel, format!("L {}", fs::read_link(&p).unwrap().display()));
      } else if ft.is_dir() {
        out.insert(rel, "D".into());
        walk(root, &p, out);
      } else {
        out.insert(rel, format!("F {}", sha_file(&p)));
      }
    }
  }
  let mut m = Manifest::new();
  walk(root, root, &mut m);
  m
}

fn sha_file(p: &Path) -> String {
  hex(&Sha256::digest(fs::read(p).unwrap()))
}

fn hex(b: &[u8]) -> String {
  b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest(m: &Manifest) -> String {
  hex(&Sha256::digest(serde_json::to_vec(m).unwrap()))[..16].to_string()
}

fn diff(a: &Manifest, b: &Manifest) -> Vec<String> {
  let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
  keys.sort();
  keys.dedup();
  keys
    .into_iter()
    .filter(|k| a.get(*k) != b.get(*k))
    .map(|k| {
      let s = |v: Option<&String>| v.map_or("-".to_string(), |x| x.chars().take(20).collect());
      format!("{k}: {} -> {}", s(a.get(k)), s(b.get(k)))
    })
    .collect()
}

fn save_manifest(out: &Path, name: &str, m: &Manifest) {
  let mut f = fs::File::create(out.join(format!("{name}.sha256.txt"))).unwrap();
  for (k, v) in m {
    writeln!(f, "{v}  {k}").unwrap();
  }
}

// ── the real agent over IPC ─────────────────────────────────────────────────────────────────────

struct Agent {
  child: Child,
  sock: PathBuf,
  secret: String,
  log: fs::File,
  next_id: u64,
}

impl Agent {
  fn start(out: &Path) -> Self {
    let home = gate_home();
    let jfx = home.join(".justfixit");
    fs::create_dir_all(jfx.join("logs")).unwrap();
    fs::create_dir_all(home.join("tmp")).unwrap();
    if !jfx.join("settings.json").exists() {
      fs::write(
        jfx.join("settings.json"),
        r#"{"auto_start": false, "notifications": false, "telemetry": false}"#,
      )
      .unwrap();
    }
    let sock = jfx.join("agent.sock");
    let secret_path = jfx.join("agent.secret");
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_file(&secret_path);
    let bin = env_path("JFX_GATE_AGENT_BIN");
    let mut cmd = Command::new(&bin);
    cmd
      .arg("--ipc")
      .arg(&sock)
      .current_dir(&home)
      .stdin(Stdio::null());
    for (k, _) in std::env::vars() {
      if k.starts_with("JUSTFIXIT_") {
        cmd.env_remove(k);
      }
    }
    let catalog =
      std::env::var("JFX_GATE_CATALOG_URL").unwrap_or_else(|_| DEFAULT_CATALOG_URL.to_string());
    cmd
      .env("HOME", &home)
      .env("CFFIXED_USER_HOME", &home)
      .env("JUSTFIXIT_HOME", &jfx)
      .env("TMPDIR", format!("{}/", home.join("tmp").display()))
      .env("JUSTFIXIT_CATALOG_URL", catalog)
      .env("JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT", "1")
      .env("JUSTFIXIT_SCAN_INTERVAL_SECS", "86400")
      .env("JUSTFIXIT_TELEMETRY", "0")
      .env("JUSTFIXIT_ENV", "ci-qa")
      .env("DO_NOT_TRACK", "1")
      .env("RUST_LOG", "info")
      .stdout(fs::File::create(out.join("agent.stdout.log")).unwrap())
      .stderr(fs::File::create(out.join("agent.stderr.log")).unwrap())
      .process_group(0);
    let child = cmd.spawn().expect("spawn agent");
    let log = fs::File::create(out.join("ipc.jsonl")).unwrap();
    let mut a = Agent {
      child,
      sock,
      secret: String::new(),
      log,
      next_id: 0,
    };
    let t0 = Instant::now();
    loop {
      if let Ok(Some(st)) = a.child.try_wait() {
        panic!("agent exited during startup: {st}; see agent.stderr.log");
      }
      if let Ok(s) = fs::read_to_string(&secret_path) {
        a.secret = s.trim().to_string();
        if !a.secret.is_empty() && a.try_call("health", json!({}), 5).is_ok() {
          break;
        }
      }
      assert!(
        t0.elapsed() < Duration::from_secs(120),
        "agent IPC not ready after 120s"
      );
      std::thread::sleep(Duration::from_millis(500));
    }
    a
  }

  fn try_call(&mut self, method: &str, params: Value, timeout_s: u64) -> Result<Value, String> {
    self.next_id += 1;
    let mut p = params.clone();
    p["__ipc_secret"] = json!(self.secret);
    let req = json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": p});
    let mut s = UnixStream::connect(&self.sock).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(timeout_s)))
      .unwrap();
    s.write_all(format!("{req}\n").as_bytes())
      .map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s)
      .read_line(&mut line)
      .map_err(|e| format!("{method}: {e}"))?;
    let resp: Value = serde_json::from_str(&line).map_err(|e| format!("{method}: {e}"))?;
    // Record request + response with the IPC secret and consent tokens redacted.
    let redact = |v: &Value| {
      let mut v = v.clone();
      if let Some(o) = v.as_object_mut() {
        o.remove("__ipc_secret");
        if o.contains_key("consent_token") {
          o.insert("consent_token".into(), json!("<redacted>"));
        }
      }
      v
    };
    let mut r = resp.clone();
    if let Some(res) = r.get_mut("result") {
      *res = redact(res);
    }
    let rec = json!({"method": method, "params": redact(&params), "response": r});
    let text = rec.to_string();
    assert!(
      self.secret.is_empty() || !text.contains(&self.secret),
      "secret leaked into log"
    );
    writeln!(self.log, "{text}").unwrap();
    if let Some(e) = resp.get("error") {
      return Err(format!("{method}: {e}"));
    }
    Ok(resp["result"].clone())
  }

  fn call(&mut self, method: &str, params: Value) -> Value {
    self
      .try_call(method, params, 300)
      .unwrap_or_else(|e| panic!("IPC {e}"))
  }

  fn scan(&mut self, inst: &Path) -> Value {
    self.call("minecraft_scan_issues", json!({"instance_path": inst}))
  }

  fn apply(&mut self, inst: &Path) -> Value {
    let tok = self.call("request_minecraft_consent", json!({}))["consent_token"]
      .as_str()
      .expect("consent token")
      .to_string();
    self.call(
      "minecraft_apply_fix",
      json!({"consent_token": tok, "instance_path": inst, "dry_run": false}),
    )
  }

  fn undo(&mut self, applied: &Value) -> Value {
    let handle = applied["snapshot_name"]
      .as_str()
      .expect("apply returned no snapshot_name");
    let changed = applied["outcome"]["changed_paths"].clone();
    let changed = if changed.is_array() {
      changed
    } else {
      json!([])
    };
    let tok = self.call(
      "request_rollback_consent",
      json!({"snapshot_name": handle, "changed_paths": changed}),
    )["consent_token"]
      .as_str()
      .expect("rollback consent token")
      .to_string();
    self.call(
      "rollback_fix",
      json!({"snapshot_name": handle, "changed_paths": changed, "consent_token": tok}),
    )
  }
}

impl Drop for Agent {
  fn drop(&mut self) {
    // SIGTERM the agent's whole process group, then SIGKILL; the gate script also checks that
    // nothing is left behind.
    let pgid = self.child.id();
    let _ = Command::new("kill")
      .args(["-TERM", &format!("-{pgid}")])
      .status();
    for _ in 0..20 {
      if matches!(self.child.try_wait(), Ok(Some(_))) {
        return;
      }
      std::thread::sleep(Duration::from_millis(250));
    }
    let _ = Command::new("kill")
      .args(["-KILL", &format!("-{pgid}")])
      .status();
    let _ = self.child.wait();
  }
}

// ── helpers on results ──────────────────────────────────────────────────────────────────────────

fn categories(scan: &Value) -> Vec<String> {
  scan["problems"]
    .as_array()
    .map(|ps| {
      ps.iter()
        .filter_map(|p| p["category"].as_str().map(String::from))
        .collect()
    })
    .unwrap_or_default()
}

fn per_package(applied: &Value) -> Vec<(String, String)> {
  applied["outcome"]["per_package"]
    .as_array()
    .map(|ps| {
      ps.iter()
        .map(|p| {
          (
            p["package_id"].as_str().unwrap_or("?").to_string(),
            p["status"]
              .as_str()
              .map_or_else(|| p["status"].to_string(), String::from),
          )
        })
        .collect()
    })
    .unwrap_or_default()
}

fn save_json(out: &Path, name: &str, v: &Value) {
  fs::write(out.join(name), serde_json::to_string_pretty(v).unwrap()).unwrap();
}

/// Agent log lines written since `mark` (byte offsets per daily log file).
fn log_mark() -> BTreeMap<PathBuf, u64> {
  let dir = gate_home().join(".justfixit/logs");
  fs::read_dir(&dir)
    .map(|rd| {
      rd.filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .map(|p| {
          let n = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
          (p, n)
        })
        .collect()
    })
    .unwrap_or_default()
}

fn log_since(mark: &BTreeMap<PathBuf, u64>) -> String {
  let mut s = String::new();
  for p in log_mark().keys() {
    let all = fs::read(p).unwrap_or_default();
    let from = usize::try_from(*mark.get(p).unwrap_or(&0))
      .unwrap()
      .min(all.len());
    s.push_str(&String::from_utf8_lossy(&all[from..]));
  }
  s
}

fn now_f64() -> f64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap()
    .as_secs_f64()
}

fn mods_jars(inst: &Path) -> Vec<String> {
  fs::read_dir(inst.join("mods"))
    .map(|rd| {
      let mut v: Vec<String> = rd
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".jar"))
        .collect();
      v.sort();
      v
    })
    .unwrap_or_default()
}

/// Apply → Undo on one instance, asserting the instance is restored byte for byte.
fn apply_then_undo_exact(
  agent: &mut Agent,
  inst: &Path,
  out: &Path,
  tag: &str,
) -> (Value, Manifest) {
  let before = manifest(inst);
  save_manifest(out, &format!("{tag}.before"), &before);
  let applied = agent.apply(inst);
  save_json(out, &format!("{tag}.apply.json"), &applied);
  let after_apply = manifest(inst);
  save_manifest(out, &format!("{tag}.after-apply"), &after_apply);
  assert!(
    applied["snapshot_name"].is_string(),
    "{tag}: apply returned no undo handle: {applied}"
  );
  let undone = agent.undo(&applied);
  save_json(out, &format!("{tag}.undo.json"), &undone);
  let after = manifest(inst);
  save_manifest(out, &format!("{tag}.after-undo"), &after);
  let d = diff(&before, &after);
  assert!(
    d.is_empty(),
    "{tag}: Undo did not restore byte for byte ({} != {}): {:?}",
    digest(&before),
    digest(&after),
    &d[..d.len().min(20)]
  );
  assert_eq!(
    undone["success"],
    json!(true),
    "{tag}: rollback_fix not successful: {undone}"
  );
  (applied, after_apply)
}

// ── MC-01: the fix really works (cloth-config on Fabric 1.20.4) ────────────────────────────────

const MC01_SHA512: &str = "3863fb95cc57526c6876cb60600f2e4282a5fa8d997d981e984da48f34be654cd0c5fc09e7d77079a393b2d7e3e48baabb756ad84ea58881b22ea771f43baa4a";
const MC01_JAR: &str = "mods/cloth-config-13.0.138-fabric.jar";
const MC01_MODRINTH_VERSION: &str = "2deYQULk";

fn sha512_file(p: &Path) -> String {
  hex(&Sha512::digest(fs::read(p).unwrap()))
}

/// Fabric mod id (+ `provides`) from a jar's `fabric.mod.json`.
fn fabric_mod_ids(jar: &Path) -> Vec<String> {
  let Ok(file) = fs::File::open(jar) else {
    return vec![];
  };
  let Ok(mut archive) = zip::ZipArchive::new(file) else {
    return vec![];
  };
  let Ok(mut entry) = archive.by_name("fabric.mod.json") else {
    return vec![];
  };
  let mut text = String::new();
  let _ = std::io::Read::read_to_string(&mut entry, &mut text);
  let Ok(meta) = serde_json::from_str::<Value>(&text) else {
    return vec![];
  };
  let mut ids: Vec<String> = meta["id"].as_str().map(String::from).into_iter().collect();
  if let Some(provides) = meta["provides"].as_array() {
    ids.extend(provides.iter().filter_map(|x| x.as_str().map(String::from)));
  }
  ids
}

/// sha512 Modrinth publishes for the primary file of `version_id` (fetched at run time).
fn modrinth_published_sha512(version_id: &str) -> Result<(String, String), String> {
  let curl = Command::new("curl")
    .args([
      "-fsS",
      "--max-time",
      "30",
      "-A",
      "justfixit-qa-gate",
      &format!("https://api.modrinth.com/v2/version/{version_id}"),
    ])
    .output()
    .map_err(|err| format!("curl: {err}"))?;
  if !curl.status.success() {
    return Err(format!(
      "curl exit {}: {}",
      curl.status,
      String::from_utf8_lossy(&curl.stderr)
    ));
  }
  let ver: Value = serde_json::from_slice(&curl.stdout).map_err(|err| err.to_string())?;
  let files = ver["files"].as_array().ok_or("no files[]")?;
  let file = files
    .iter()
    .find(|x| x["primary"] == json!(true))
    .or(files.first())
    .ok_or("empty files[]")?;
  Ok((
    file["filename"].as_str().unwrap_or("").to_string(),
    file["hashes"]["sha512"].as_str().unwrap_or("").to_string(),
  ))
}

/// The per-package outcome of the missing-dependency fix, if it ran.
fn dep_package(applied: &Value) -> Option<(String, String)> {
  per_package(applied)
    .into_iter()
    .find(|(id, _)| id.contains("missing-dependency"))
}

/// Files (not dirs) added between two manifests.
fn added_files(before: &Manifest, after: &Manifest) -> Vec<String> {
  after
    .iter()
    .filter(|(k, v)| v.starts_with("F ") && !before.contains_key(*k))
    .map(|(k, _)| k.clone())
    .collect()
}

/// Missing-dependency problems naming `dep` (by serialized content, like QA's manual check).
fn names_missing(scan: &Value, dep: &str) -> bool {
  scan["problems"].as_array().is_some_and(|ps| {
    ps.iter()
      .any(|p| p["category"] == "missing_dependency" && p.to_string().to_lowercase().contains(dep))
  })
}

/// `<n> resolved` / `Resolved: <n>` counts from the agent log.
fn resolved_counts(log: &str) -> Vec<u64> {
  regex::Regex::new(r"(?:Resolved: (\d+)|(\d+) resolved, \d+ failed)")
    .unwrap()
    .captures_iter(log)
    .filter_map(|c| c.get(1).or(c.get(2)).and_then(|m| m.as_str().parse().ok()))
    .collect()
}

/// MC-01 (QA spec, mc01-replacement.md): a Fabric 1.20.4 mod requires cloth-config, which is
/// missing. Asserts on per_package + the resolution, NEVER on the top-level `status` string:
///   - the missing-dependency package's status == Success
///   - at least one resolved entry with mod_id = cloth-config: outcome.resolution.resolved[] when
///     the IPC exposes it; today it does not, so the log shows `<n> resolved` with n at least 1 AND
///     the added jar's fabric.mod.json id is cloth-config
///   - outcome.changed_paths non-empty and under the instance
///   - exactly mods/cloth-config-13.0.138-fabric.jar added; its sha512 == Modrinth's published
///     hash for version 2deYQULk AND the pinned value
///   - rescan no longer reports cloth-config missing
///   - Undo restores the instance byte for byte
#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn mc01_missing_dependency_resolved() {
  let fx = load_case("MC-01");
  let out = case_out("MC-01");
  let inst = stage_instance(&fx, "mc01");
  let mut agent = Agent::start(&out);

  let scan = agent.scan(&inst);
  save_json(&out, "scan-before.json", &scan);
  let cats = categories(&scan);
  assert!(
    names_missing(&scan, "cloth-config"),
    "fixture precondition: no missing_dependency naming cloth-config (got {cats:?}): {scan}"
  );
  assert!(
    !inst.join(MC01_JAR).exists(),
    "fixture precondition: cloth-config already present"
  );
  let mut failures = Vec::new();
  let mut notes = Vec::new();
  if cats.iter().any(|c| c == "crash_detected") {
    failures.push("pre-scan reports crash_detected (no crash report is written for a Fabric resolution failure)".into());
  }
  if cats.iter().any(|c| c == "version_incompatibility") {
    // Known-wrong, tolerated: 'Incompatible mods found!' is mapped to VersionIncompatibility.
    notes.push("KNOWN-WRONG tolerated: pre-scan also reports version_incompatibility".to_string());
  }

  let before = manifest(&inst);
  save_manifest(&out, "before", &before);
  let mark = log_mark();
  let applied = agent.apply(&inst);
  save_json(&out, "apply.json", &applied);
  let after_apply = manifest(&inst);
  save_manifest(&out, "after-apply", &after_apply);
  let log = log_since(&mark);
  fs::write(out.join("apply-agent-log.txt"), &log).unwrap();

  // 1. package status (not the top-level status string)
  match dep_package(&applied) {
    Some((_, st)) if st == "Success" => {}
    Some((id, st)) => failures.push(format!("{id} status {st}, want Success")),
    None => failures.push(format!(
      "no missing-dependency package in per_package ({:?})",
      per_package(&applied)
    )),
  }

  // 2. resolved entry mod_id = cloth-config
  let jar = inst.join(MC01_JAR);
  if let Some(res) = applied["outcome"]["resolution"]["resolved"].as_array() {
    if !res.iter().any(|r| r["mod_id"] == "cloth-config") {
      failures.push(format!(
        "resolution.resolved has no mod_id=cloth-config: {res:?}"
      ));
    }
  } else {
    notes.push("outcome.resolution not exposed over IPC; used log + jar metadata".into());
    match resolved_counts(&log).into_iter().max() {
      None => failures.push("agent log has no '<n> resolved' line for this apply".into()),
      Some(0) => failures.push("missing-dependency fix resolved 0".into()),
      Some(_) => {}
    }
    if !fabric_mod_ids(&jar).iter().any(|i| i == "cloth-config") {
      failures.push(format!(
        "{MC01_JAR} missing or its fabric.mod.json id is not cloth-config"
      ));
    }
  }

  // 3. changed_paths
  let changed: Vec<String> = applied["outcome"]["changed_paths"]
    .as_array()
    .map(|a| {
      a.iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
    })
    .unwrap_or_default();
  let inst_c = inst.canonicalize().unwrap();
  if changed.is_empty() {
    failures.push("outcome.changed_paths is empty".into());
  } else if let Some(bad) = changed.iter().find(|p| {
    !Path::new(p)
      .canonicalize()
      .unwrap_or_else(|_| PathBuf::from(p))
      .starts_with(&inst_c)
  }) {
    failures.push(format!("changed_paths entry outside the instance: {bad}"));
  }

  // 4. filesystem: exactly the cloth-config jar added, sha512 verified twice
  let added = added_files(&before, &after_apply);
  if added != vec![MC01_JAR.to_string()] {
    failures.push(format!("added files {added:?}, want exactly [{MC01_JAR}]"));
  }
  let modified: Vec<&String> = before
    .iter()
    .filter(|(k, v)| after_apply.get(*k).is_some_and(|a| a != *v))
    .map(|(k, _)| k)
    .collect();
  let removed: Vec<&String> = before
    .keys()
    .filter(|k| !after_apply.contains_key(*k))
    .collect();
  if !modified.is_empty() || !removed.is_empty() {
    failures.push(format!(
      "existing entries modified {modified:?} / removed {removed:?}"
    ));
  }
  if jar.is_file() {
    let got = sha512_file(&jar);
    if got != MC01_SHA512 {
      failures.push(format!("{MC01_JAR} sha512 {got} != pinned {MC01_SHA512}"));
    }
    match modrinth_published_sha512(MC01_MODRINTH_VERSION) {
      Ok((name, published)) => {
        if published != got {
          failures.push(format!(
            "sha512 != Modrinth's published hash for {MC01_MODRINTH_VERSION} ({name}: {published})"
          ));
        }
      }
      Err(e) => failures.push(format!(
        "could not fetch Modrinth version {MC01_MODRINTH_VERSION}: {e}"
      )),
    }
  }

  // 5. rescan. The harness does not relaunch Minecraft, so the fixture's
  // pre-fix logs/latest.log would still name cloth-config. A real relaunch
  // replaces latest.log; emulate that by setting the pre-fix log aside for the
  // gating rescan, then put it back so the Undo byte-for-byte check still
  // compares the original tree. The stale-log rescan is recorded as a note
  // (scanner gap: it trusts a log older than the last mods/ change).
  let stale = agent.scan(&inst);
  save_json(&out, "scan-after-stale-log.json", &stale);
  if names_missing(&stale, "cloth-config") {
    notes.push("SCANNER GAP (not gating): rescan with the stale pre-fix latest.log still reports cloth-config missing".into());
  }
  let aside = set_aside_prefix_evidence(&inst);
  let rescan = agent.scan(&inst);
  restore_prefix_evidence(&aside);
  save_json(&out, "scan-after.json", &rescan);
  if names_missing(&rescan, "cloth-config") {
    failures.push(
      "rescan (post-relaunch view, pre-fix log set aside) still reports cloth-config missing"
        .into(),
    );
  }

  // 6. Undo byte for byte
  if applied["snapshot_name"].is_string() {
    let u = agent.undo(&applied);
    save_json(&out, "undo.json", &u);
    let after_undo = manifest(&inst);
    save_manifest(&out, "after-undo", &after_undo);
    let d = diff(&before, &after_undo);
    if !d.is_empty() {
      failures.push(format!(
        "Undo not byte for byte: {:?}",
        &d[..d.len().min(10)]
      ));
    }
    if u["success"] != json!(true) {
      failures.push(format!("rollback_fix not successful: {u}"));
    }
  } else {
    failures.push("apply returned no undo handle".into());
  }
  fs::write(out.join("notes.txt"), notes.join("\n")).unwrap();
  assert!(failures.is_empty(), "MC-01 FAILED: {}", failures.join("; "));
}

/// MC-01N (negative): the required dependency `jfx-no-such-dep-7f3a` has no Modrinth project.
/// The missing-dependency package must report NothingResolved (never Success), the run must
/// summarise as nothing_fixed, nothing may change on disk and changed_paths must be empty.
/// NothingResolved / nothing_fixed are implemented on main (justfixit !67), so this case is
/// expected to PASS; it is not in JFX_GATE_EXPECTED_FAIL.
#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn mc01n_unresolvable_dependency_nothing_fixed() {
  const DEP: &str = "jfx-no-such-dep-7f3a";
  let fx = load_case("MC-01N");
  let out = case_out("MC-01N");
  let inst = stage_instance(&fx, "mc01n");
  let mut agent = Agent::start(&out);
  let scan = agent.scan(&inst);
  save_json(&out, "scan-before.json", &scan);
  assert!(
    names_missing(&scan, DEP),
    "fixture precondition: no missing_dependency naming {DEP}: {scan}"
  );
  let before = manifest(&inst);
  save_manifest(&out, "before", &before);
  let mark = log_mark();
  let applied = agent.apply(&inst);
  save_json(&out, "apply.json", &applied);
  let after_apply = manifest(&inst);
  save_manifest(&out, "after-apply", &after_apply);
  fs::write(out.join("apply-agent-log.txt"), log_since(&mark)).unwrap();

  let mut failures = Vec::new();
  match dep_package(&applied) {
    Some((_, st)) if st == "NothingResolved" => {}
    Some((id, st)) => failures.push(format!(
      "{id} status {st}, want NothingResolved (never Success)"
    )),
    None => failures.push(format!(
      "no missing-dependency package in per_package ({:?})",
      per_package(&applied)
    )),
  }
  let summary = applied["outcome"]["run_summary"]
    .as_str()
    .or(applied["status"].as_str())
    .unwrap_or("")
    .to_string();
  if summary != "nothing_fixed" {
    failures.push(format!("run summary {summary:?}, want nothing_fixed"));
  }
  if let Some(res) = applied["outcome"]["resolution"]["resolved"].as_array() {
    if !res.is_empty() {
      failures.push(format!("resolution.resolved not empty: {res:?}"));
    }
  }
  let changed = &applied["outcome"]["changed_paths"];
  if changed.as_array().is_some_and(|a| !a.is_empty()) {
    failures.push(format!("changed_paths not empty: {changed}"));
  }
  let d = diff(&before, &after_apply);
  if !d.is_empty() {
    failures.push(format!(
      "filesystem changed (unrelated mod installed?): {:?}",
      &d[..d.len().min(10)]
    ));
  }
  let rescan = agent.scan(&inst);
  save_json(&out, "scan-after.json", &rescan);
  if !names_missing(&rescan, DEP) {
    failures.push(format!(
      "rescan no longer reports {DEP} missing although nothing was fixed"
    ));
  }
  if applied["snapshot_name"].is_string() {
    let u = agent.undo(&applied);
    save_json(&out, "undo.json", &u);
    let d = diff(&before, &manifest(&inst));
    if !d.is_empty() {
      failures.push(format!(
        "Undo not byte for byte: {:?}",
        &d[..d.len().min(10)]
      ));
    }
  }
  assert!(
    failures.is_empty(),
    "MC-01N FAILED: {}",
    failures.join("; ")
  );
}

// ── Safe Mode never empties mods/ and runs last ─────────────────────────────────────────────────

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn safe_mode_keeps_mods_and_runs_last() {
  let fx = load_case("BROKEN-BASE");
  let out = case_out("SAFE-MODE");
  let inst = stage_instance(&fx, "safe-mode");
  let jars_before = mods_jars(&inst);
  let mut agent = Agent::start(&out);
  let scan = agent.scan(&inst);
  save_json(&out, "scan-before.json", &scan);
  let applied = agent.apply(&inst);
  save_json(&out, "apply.json", &applied);
  save_manifest(&out, "after-apply", &manifest(&inst));
  let jars_after = mods_jars(&inst);
  let pkgs = per_package(&applied);
  let sm = pkgs
    .iter()
    .position(|(id, _)| id.contains("mods-safe-mode"));
  if applied["snapshot_name"].is_string() {
    save_json(&out, "undo.json", &agent.undo(&applied));
  }

  let mut failures = Vec::new();
  if sm.is_none() {
    failures.push(format!(
      "fixture precondition: Safe Mode not in the batch ({pkgs:?})"
    ));
  }
  if jars_after.is_empty() {
    failures.push(format!(
      "mods/ has no jars after Apply All (before: {})",
      jars_before.len()
    ));
  }
  if let Some(i) = sm {
    if i + 1 != pkgs.len() {
      failures.push(format!(
        "Safe Mode ran at position {} of {}: {pkgs:?}",
        i + 1,
        pkgs.len()
      ));
    }
  }
  assert!(
    failures.is_empty(),
    "SAFE-MODE FAILED: {}",
    failures.join("; ")
  );
}

// ── Undo restores byte for byte ─────────────────────────────────────────────────────────────────

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn undo_restores_byte_for_byte() {
  let fx = load_case("BROKEN-BASE");
  let out = case_out("UNDO");
  let inst = stage_instance(&fx, "undo");
  let mut agent = Agent::start(&out);
  let before = manifest(&inst);
  let (applied, after_apply) = apply_then_undo_exact(&mut agent, &inst, &out, "std");
  // A fix that changes nothing would make this case vacuous.
  assert!(
    !diff(&before, &after_apply).is_empty(),
    "Apply changed nothing, so Undo was not exercised: {applied}"
  );
}

// ── Two applies in the same second ──────────────────────────────────────────────────────────────

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn same_second_applies_get_distinct_handles() {
  let fx = load_case("BROKEN-BASE");
  let out = case_out("SAME-SECOND");
  let mut agent = Agent::start(&out);
  let mut attempt = 0;
  let (insts, before, applied) = loop {
    attempt += 1;
    let insts = [stage_instance(&fx, "ss-1"), stage_instance(&fx, "ss-2")];
    let before: Vec<Manifest> = insts.iter().map(|i| manifest(i)).collect();
    // Start just after a second boundary so both applies land in the same wall-clock second.
    while now_f64().fract() > 0.02 {
      std::thread::sleep(Duration::from_millis(2));
    }
    let t0 = now_f64();
    let applied: Vec<Value> = insts.iter().map(|i| agent.apply(i)).collect();
    let t1 = now_f64();
    if t0.floor() == t1.floor() {
      break (insts, before, applied);
    }
    // Not in one second: undo both and retry, so the case is never vacuous.
    for a in &applied {
      if a["snapshot_name"].is_string() {
        agent.undo(a);
      }
    }
    assert!(
      attempt < 5,
      "could not land two applies in one second after 5 attempts"
    );
  };
  for (n, a) in applied.iter().enumerate() {
    save_json(&out, &format!("ss-{}.apply.json", n + 1), a);
    save_manifest(&out, &format!("ss-{}.before", n + 1), &before[n]);
  }
  let after_apply: Vec<Manifest> = insts.iter().map(|i| manifest(i)).collect();
  let h: Vec<String> = applied
    .iter()
    .map(|a| a["snapshot_name"].as_str().unwrap_or("").to_string())
    .collect();
  let mut failures = Vec::new();
  if h.iter().any(String::is_empty) {
    failures.push(format!("an apply returned no handle: {h:?}"));
  }
  if h[0] == h[1] {
    failures.push(format!("both applies got the same undo handle {}", h[0]));
  }
  for (n, a) in applied.iter().enumerate() {
    if diff(&before[n], &after_apply[n]).is_empty() {
      failures.push(format!("apply {} changed nothing ({})", n + 1, a["status"]));
    }
  }
  // Undo #1: only instance 1 goes back; instance 2 keeps its applied state. Then undo #2.
  if failures.is_empty() {
    for step in 0..2 {
      let u = agent.undo(&applied[step]);
      save_json(&out, &format!("ss-{}.undo.json", step + 1), &u);
      for n in 0..2 {
        let m = manifest(&insts[n]);
        save_manifest(&out, &format!("ss-{}.after-undo{}", n + 1, step + 1), &m);
        let want = if n <= step {
          &before[n]
        } else {
          &after_apply[n]
        };
        let d = diff(want, &m);
        if !d.is_empty() {
          failures.push(format!(
            "after Undo #{}: instance {} is not {} ({:?})",
            step + 1,
            n + 1,
            if n <= step { "restored" } else { "untouched" },
            &d[..d.len().min(5)]
          ));
        }
      }
    }
  }
  assert!(
    failures.is_empty(),
    "SAME-SECOND FAILED: {}",
    failures.join("; ")
  );
}

// ── MC-08: mods.backup / mods.jfx-safe-mode edge cases ──────────────────────────────────────────

/// The user's own entry must be byte-identical before, after Apply and after Undo; the whole
/// instance must be restored exactly; no JustFixIt artifact may be left behind.
fn mc08_edge(sub: &str, setup: impl Fn(&Path) -> &'static str) {
  let fx = load_case("MC-08");
  let id = format!("MC-08{sub}");
  let out = case_out(&id);
  let inst = stage_instance(&fx, &format!("mc08{sub}"));
  let user_entry = setup(&inst);
  let pick = |m: &Manifest| -> Manifest {
    m.iter()
      .filter(|(k, _)| *k == user_entry || k.starts_with(&format!("{user_entry}/")))
      .map(|(k, v)| (k.clone(), v.clone()))
      .collect()
  };
  let user_before = pick(&manifest(&inst));
  assert!(!user_before.is_empty(), "setup did not create {user_entry}");
  let mut agent = Agent::start(&out);
  let before = manifest(&inst);
  save_manifest(&out, "before", &before);
  let applied = agent.apply(&inst);
  save_json(&out, "apply.json", &applied);
  let after_apply = manifest(&inst);
  save_manifest(&out, "after-apply", &after_apply);
  let mut failures = Vec::new();
  let d = diff(&user_before, &pick(&after_apply));
  if !d.is_empty() {
    failures.push(format!("Apply touched the user's {user_entry}: {d:?}"));
  }
  if applied["snapshot_name"].is_string() {
    let u = agent.undo(&applied);
    save_json(&out, "undo.json", &u);
    let after = manifest(&inst);
    save_manifest(&out, "after-undo", &after);
    let d = diff(&before, &after);
    if !d.is_empty() {
      failures.push(format!(
        "Undo not byte for byte: {:?}",
        &d[..d.len().min(10)]
      ));
    }
    let left: Vec<String> = fs::read_dir(&inst)
      .unwrap()
      .filter_map(Result::ok)
      .map(|e| e.file_name().to_string_lossy().to_string())
      .filter(|n| {
        n.starts_with("mods.backup.jfx-")
          || n.starts_with(".jfx-prev")
          || n.starts_with("mods.jfx-removed")
          || n.ends_with(".backup") && n != "mods.backup"
      })
      .collect();
    if !left.is_empty() {
      failures.push(format!("artifacts left after Undo: {left:?}"));
    }
  } else {
    failures.push(format!(
      "apply returned no undo handle: {}",
      applied["status"]
    ));
  }
  assert!(failures.is_empty(), "{id} FAILED: {}", failures.join("; "));
}

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn mc08a_mods_backup_is_a_user_file() {
  mc08_edge("a", |inst| {
    fs::write(
      inst.join("mods.backup"),
      "USER-MODS-BACKUP-FILE known content\n",
    )
    .unwrap();
    "mods.backup"
  });
}

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn mc08b_mods_backup_is_an_existing_folder() {
  mc08_edge("b", |inst| {
    fs::create_dir_all(inst.join("mods.backup")).unwrap();
    fs::write(
      inst.join("mods.backup/user-note.txt"),
      "user's own backup folder\n",
    )
    .unwrap();
    "mods.backup"
  });
}

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn mc08c_safe_mode_dir_is_a_user_file() {
  mc08_edge("c", |inst| {
    fs::write(
      inst.join("mods.jfx-safe-mode"),
      "USER-SAFE-MODE-FILE known content\n",
    )
    .unwrap();
    "mods.jfx-safe-mode"
  });
}

#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn mc08d_safe_mode_dir_is_an_existing_folder() {
  mc08_edge("d", |inst| {
    fs::create_dir_all(inst.join("mods.jfx-safe-mode")).unwrap();
    fs::write(
      inst.join("mods.jfx-safe-mode/preexisting-marker.txt"),
      "leftover marker\n",
    )
    .unwrap();
    fs::set_permissions(
      inst.join("mods.jfx-safe-mode"),
      fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    "mods.jfx-safe-mode"
  });
}

// ── MC-02..MC-07 and later: generic fixture-driven case ─────────────────────────────────────────

/// Runs the case named by JFX_GATE_CASE from its fixtures/minecraft-cases/<ID>/case.json:
/// the scan must report every `expect.scan_categories`, Apply must succeed, a rescan must no
/// longer report any `expect.fixed_categories`, and Undo must restore byte for byte.
#[test]
#[ignore = "mac gate: run via scripts/qa/mac-minecraft-gate.sh"]
fn fixture_case() {
  let id = std::env::var("JFX_GATE_CASE").expect("JFX_GATE_CASE not set");
  let fx = load_case(&id);
  let out = case_out(&id);
  let expect = &fx.spec["expect"];
  let list = |k: &str| -> Vec<String> {
    expect[k]
      .as_array()
      .map(|a| {
        a.iter()
          .filter_map(|v| v.as_str().map(String::from))
          .collect()
      })
      .unwrap_or_default()
  };
  let (want_scan, want_fixed) = (list("scan_categories"), list("fixed_categories"));
  assert!(
    !want_scan.is_empty() && !want_fixed.is_empty(),
    "{}: case.json needs expect.scan_categories and expect.fixed_categories",
    fx.id
  );
  let inst = stage_instance(&fx, &id.to_lowercase());
  let mut agent = Agent::start(&out);
  let scan = agent.scan(&inst);
  save_json(&out, "scan-before.json", &scan);
  let got = categories(&scan);
  let missing: Vec<&String> = want_scan.iter().filter(|c| !got.contains(c)).collect();
  assert!(
    missing.is_empty(),
    "{id}: scan did not report {missing:?} (got {got:?})"
  );
  let before = manifest(&inst);
  save_manifest(&out, "before", &before);
  let applied = agent.apply(&inst);
  save_json(&out, "apply.json", &applied);
  save_manifest(&out, "after-apply", &manifest(&inst));
  // A real relaunch replaces logs/latest.log and only adds new crash reports, so the pre-fix
  // evidence must not decide the rescan (same reasoning as MC-01). Set it aside, rescan, restore
  // it before Undo so the byte-for-byte check still sees the original tree.
  let aside = set_aside_prefix_evidence(&inst);
  let rescan = agent.scan(&inst);
  restore_prefix_evidence(&aside);
  save_json(&out, "scan-after.json", &rescan);
  let still: Vec<String> = categories(&rescan)
    .into_iter()
    .filter(|c| want_fixed.contains(c))
    .collect();
  let mut failures = Vec::new();
  if applied["status"] != "success" {
    failures.push(format!(
      "apply status {} ({:?})",
      applied["status"],
      per_package(&applied)
    ));
  }
  if !still.is_empty() {
    failures.push(format!("rescan still reports {still:?}"));
  }
  if applied["snapshot_name"].is_string() {
    let u = agent.undo(&applied);
    save_json(&out, "undo.json", &u);
    let d = diff(&before, &manifest(&inst));
    if !d.is_empty() {
      failures.push(format!(
        "Undo not byte for byte: {:?}",
        &d[..d.len().min(10)]
      ));
    }
  } else {
    failures.push("apply returned no undo handle".into());
  }
  assert!(failures.is_empty(), "{id} FAILED: {}", failures.join("; "));
}

/// Move `logs/latest.log` and every `crash-reports/*.txt` aside (suffix `.jfx-gate-prefix`) to
/// emulate a relaunch after Fix. Returns the moved (from, to) pairs for `restore_prefix_evidence`.
fn set_aside_prefix_evidence(inst: &Path) -> Vec<(PathBuf, PathBuf)> {
  let mut moved = Vec::new();
  let mut candidates = vec![inst.join("logs").join("latest.log")];
  if let Ok(rd) = fs::read_dir(inst.join("crash-reports")) {
    for e in rd.flatten() {
      let p = e.path();
      if p.extension().is_some_and(|x| x == "txt") {
        candidates.push(p);
      }
    }
  }
  for from in candidates {
    if from.is_file() {
      let mut to = from.clone().into_os_string();
      to.push(".jfx-gate-prefix");
      let to = PathBuf::from(to);
      fs::rename(&from, &to).unwrap();
      moved.push((from, to));
    }
  }
  moved
}

fn restore_prefix_evidence(moved: &[(PathBuf, PathBuf)]) {
  for (from, to) in moved {
    fs::rename(to, from).unwrap();
  }
}
