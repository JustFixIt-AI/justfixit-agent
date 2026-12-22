//! Fix It routing (0.1.5): `propose_fix` / `approve_and_execute_fix`.
//!
//! - A problem whose `fix_package_id` is in the local package cache is
//!   proposed from, and executed through, the certified package path.
//! - Otherwise a fix is proposed only when a language model answers AND the
//!   problem's own evidence maps to a tested step.
//! - Everything else is `actionable: false` with no steps, and approving it is
//!   a JSON-RPC error. There is no catch-all generator.

#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]

use std::future::Future;
use std::pin::Pin;

use ed25519_dalek::{Signer, SigningKey};
use justfixit_agent::cache::PackageCache;
use justfixit_agent::comms::ipc_server::{
  self, FixContext, FixPlan, JsonRpcResponse, ProblemParams, Verification,
};
use justfixit_agent::routing::{
  DiagnosticRouter, RoutingConfig,
  traits::{LlmDiagnosis, LocalInference, MatchResult, SymptomMatcher},
};
use serde_json::{Value, json};

struct NoMatchMatcher;
impl SymptomMatcher for NoMatchMatcher {
  fn find_match<'a>(
    &'a self,
    _symptoms: &'a [String],
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>> {
    Box::pin(async { Ok(None) })
  }
}

/// `None` = unreachable (Ollama down); `Some` = the model's diagnosis.
struct StubLlm(Option<&'static str>);
impl LocalInference for StubLlm {
  fn diagnose<'a>(
    &'a self,
    _symptoms: &'a [String],
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
    let answer = self.0;
    Box::pin(async move {
      answer
        .map(|description| LlmDiagnosis {
          description: description.to_string(),
          confidence: 0.95,
          model_name: "stub-llm".to_string(),
        })
        .ok_or_else(|| "connection refused".to_string())
    })
  }
}

fn router(llm_answer: Option<&'static str>) -> DiagnosticRouter {
  DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(NoMatchMatcher),
    Box::new(StubLlm(llm_answer)),
    None,
  )
}

fn hex(bytes: &[u8]) -> String {
  use std::fmt::Write as _;
  let mut s = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    let _ = write!(s, "{b:02x}");
  }
  s
}

const PACKAGE_ID: &str = "com.generic.dns-cache.flush";

/// A package that is both a signed wire package (passes `load_verified`) and
/// an executor package (same shape as `tests/discover_and_fix_ipc.rs`).
fn signed_package(package_id: &str, signer: &SigningKey) -> Value {
  let mut value = json!({
    "jfx_version": "1.0",
    "package_id": package_id,
    "version": "1.0.0",
    "metadata": {
      "name": "Flush the DNS cache",
      "description": "websites fail to load flush dns cache",
      "author": "justfixit.ai",
      "platform": ["macos"],
      "category": "network",
      "tags": ["dns"]
    },
    "diagnostics": { "detection_rules": [], "applies_when": "ANY" },
    "signatures": {
      "platform": { "signer": "justfixit.ai", "signature": "00", "certificate": "cert" },
      "content_hash": "sha256:placeholder"
    },
    "id": "00000000-0000-4000-8000-000000000015",
    "name": "Flush the DNS cache",
    "author": "justfixit.ai",
    "tier": "Safe",
    "signature": "00",
    "prerequisites": [],
    "steps": [{
      "order": 1,
      "description": "Say hello",
      "action": { "Command": { "cmd": "echo", "args": ["fix-it"] } },
      "timeout_seconds": 10,
      "on_fail": "Abort"
    }],
    "on_fail": "Abort",
    "description": "Clears stale website addresses so pages load again.",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  });

  let pkg: justfixit_agent::JfxPackage = serde_json::from_value(value.clone()).unwrap();
  let exec_hash = justfixit_agent::agent::executor::canonical_package_bytes(&pkg);
  value["signature"] = json!(hex(&signer.sign(&exec_hash).to_bytes()));
  let content_hash = justfixit_jfx::recompute_content_hash(&value).unwrap();
  value["signatures"]["platform"]["signature"] =
    json!(hex(&signer.sign(content_hash.as_bytes()).to_bytes()));
  value["signatures"]["content_hash"] = json!(content_hash);
  value
}

struct Fixture {
  dir: tempfile::TempDir,
  cache: PackageCache,
  trusted_hex: String,
}

/// A cache holding one package signed by `package_signer`, trusted against `trusted`.
fn fixture(package_signer: &SigningKey, trusted: &SigningKey) -> Fixture {
  let dir = tempfile::tempdir().unwrap();
  let mut cache = PackageCache::new(dir.path()).unwrap();
  let bytes = serde_json::to_vec_pretty(&signed_package(PACKAGE_ID, package_signer)).unwrap();
  cache
    .save_package(PACKAGE_ID, "1.0.0", 1, &[], &[], &bytes)
    .unwrap();
  Fixture {
    dir,
    cache,
    trusted_hex: hex(&trusted.verifying_key().to_bytes()),
  }
}

fn context<'a>(
  router: &'a DiagnosticRouter,
  fixture: &'a Fixture,
  rescan: Option<&'a (dyn Fn(&str) -> Vec<String> + Sync)>,
) -> FixContext<'a> {
  FixContext {
    router,
    cache: Some(&fixture.cache),
    trusted_key_hex: Some(&fixture.trusted_hex),
    rotation_keys: &[],
    base_dir: Some(fixture.dir.path()),
    dry_run: true,
    rescan,
    minecraft_instance: None,
    ai_llm: None,
  }
}

fn problem(
  id: &str,
  category: &str,
  evidence: &str,
  fix_package_id: Option<&str>,
) -> ProblemParams {
  ProblemParams::from_params(Some(&json!({
    "problem_id": id,
    "title": "Something is wrong",
    "description": evidence,
    "category": category,
    "evidence": [evidence],
    "fix_package_id": fix_package_id,
  })))
  .unwrap()
}

fn result(resp: &JsonRpcResponse) -> Value {
  resp
    .result_value()
    .cloned()
    .unwrap_or_else(|| panic!("expected success, got {:?}", serde_json::to_value(resp)))
}

fn error_message(resp: &JsonRpcResponse) -> String {
  serde_json::to_value(resp).unwrap()["error"]["message"]
    .as_str()
    .unwrap_or_default()
    .to_string()
}

fn key() -> SigningKey {
  SigningKey::generate(&mut rand::rngs::OsRng)
}

// ── propose_fix ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn propose_with_no_llm_and_no_package_is_not_actionable() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);
  let unknown = ProblemParams::from_params(Some(&json!({ "problem_id": "t-old-shell" }))).unwrap();
  assert_eq!(unknown.title, "Unknown issue");
  assert_eq!(unknown.category, "other");
  assert_eq!(unknown.evidence, vec!["Unknown issue"]);
  assert_eq!(unknown.fix_package_id, None);

  let cards = [
    unknown,
    problem(
      "t-syspolicyd-card",
      "errors",
      "19820 errors from syspolicyd",
      None,
    ),
    problem("t-dns", "network", "DNS lookups are failing", None),
  ];
  for card in cards {
    let resp =
      ipc_server::propose_fix_dispatch(&card, &context(&router, &fx, None), json!(1)).await;
    let r = result(&resp);
    assert_eq!(r["actionable"], false, "{}", card.problem_id);
    assert_eq!(r["source"], "none");
    assert_eq!(r["steps"], json!([]));
    assert_eq!(r["fix_package_id"], Value::Null);
    assert_eq!(r["consent_token"], Value::Null);
    assert_eq!(
      r["no_fix_reason"],
      "We don't have a safe, tested fix for this yet. Nothing was changed."
    );
  }
}

#[tokio::test]
async fn propose_with_llm_but_unknown_evidence_is_not_actionable() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(Some("Clear the system caches and restart the daemon"));
  let card = problem(
    "t-llm-unknown",
    "errors",
    "19820 errors from syspolicyd",
    None,
  );
  let r =
    result(&ipc_server::propose_fix_dispatch(&card, &context(&router, &fx, None), json!(1)).await);
  assert_eq!(r["actionable"], false);
  assert_eq!(r["source"], "none");
  assert_eq!(r["steps"], json!([]));
}

#[tokio::test]
async fn propose_with_llm_and_matching_evidence_is_ai() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(Some("The DNS cache is stale"));
  let card = problem("t-llm-dns", "network", "DNS lookups are failing", None);
  let r =
    result(&ipc_server::propose_fix_dispatch(&card, &context(&router, &fx, None), json!(1)).await);
  assert_eq!(r["actionable"], true);
  assert_eq!(r["source"], "ai");
  assert_eq!(r["no_fix_reason"], Value::Null);
  assert_eq!(r["fix_package_id"], Value::Null);
  assert!(r["consent_token"].as_str().is_some_and(|t| !t.is_empty()));
  let steps = r["steps"].as_array().unwrap();
  assert!(!steps.is_empty());
  assert!(
    steps
      .iter()
      .all(|s| s["description"].as_str().unwrap().contains("DNS")),
    "{steps:?}"
  );
}

#[tokio::test]
async fn propose_with_cached_fix_package_uses_the_package() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);
  let card = problem(
    "t-pkg",
    "network",
    "websites fail to load",
    Some(PACKAGE_ID),
  );
  let r =
    result(&ipc_server::propose_fix_dispatch(&card, &context(&router, &fx, None), json!(1)).await);
  assert_eq!(r["actionable"], true);
  assert_eq!(r["source"], "jfx_package");
  assert_eq!(r["fix_package_id"], PACKAGE_ID);
  assert_eq!(r["no_fix_reason"], Value::Null);
  assert_eq!(
    r["summary"],
    "Clears stale website addresses so pages load again."
  );
  assert_eq!(r["steps"][0]["description"], "Say hello");
  assert_eq!(r["steps"][0]["command_preview"], "echo fix-it");
  assert!(r["consent_token"].as_str().is_some());
}

#[tokio::test]
async fn fix_package_missing_from_cache_is_treated_as_no_package() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);
  let card = problem(
    "t-dangling",
    "stability",
    "Multiple apps crashing",
    Some("com.apple.macos-post-update.fix"),
  );
  let plan = ipc_server::resolve_fix_plan(&card, &context(&router, &fx, None)).await;
  assert!(matches!(plan, FixPlan::NotActionable { .. }), "{plan:?}");
}

#[tokio::test]
async fn package_signed_by_an_untrusted_key_is_never_offered() {
  let fx = fixture(&key(), &key());
  let router = router(Some("The DNS cache is stale"));
  let card = problem(
    "t-untrusted",
    "network",
    "DNS lookups are failing",
    Some(PACKAGE_ID),
  );
  let r =
    result(&ipc_server::propose_fix_dispatch(&card, &context(&router, &fx, None), json!(1)).await);
  assert_eq!(r["actionable"], false);
  assert_eq!(r["source"], "none");
  assert_eq!(r["steps"], json!([]));
  assert!(
    r["no_fix_reason"]
      .as_str()
      .unwrap()
      .contains("safety check"),
    "a rejected package must not fall through to the AI path: {r}"
  );
}

// ── approve_and_execute_fix ─────────────────────────────────────────────────

#[tokio::test]
async fn approve_on_a_non_actionable_problem_is_an_error_and_runs_nothing() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);
  let rescanned = std::sync::atomic::AtomicBool::new(false);
  let rescan = |_: &str| {
    rescanned.store(true, std::sync::atomic::Ordering::SeqCst);
    Vec::new()
  };
  let ctx = context(&router, &fx, Some(&rescan));

  for (id, proposed_first) in [("t-approve-none-a", true), ("t-approve-none-b", false)] {
    let card = problem(id, "errors", "19820 errors from syspolicyd", None);
    if proposed_first {
      let r = result(&ipc_server::propose_fix_dispatch(&card, &ctx, json!(1)).await);
      assert_eq!(r["actionable"], false);
    }
    let resp = ipc_server::approve_and_execute_fix_dispatch(&card, "token", &ctx, json!(2)).await;
    assert!(resp.is_error(), "{id}");
    assert_eq!(resp.error_code(), Some(-32010));
    assert!(error_message(&resp).contains("Nothing was changed"));
  }
  assert!(
    !rescanned.load(std::sync::atomic::Ordering::SeqCst),
    "nothing executed, so nothing was verified"
  );
}

#[tokio::test]
async fn approve_executes_the_cached_package_and_verifies_by_exact_id() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);

  // Another card of the same family is still present: that is not this problem.
  let others = |_: &str| vec!["crash-safari".to_string(), "t-approve-pkg-2".to_string()];
  let ctx = context(&router, &fx, Some(&others));
  let card = problem(
    "t-approve-pkg",
    "network",
    "websites fail to load",
    Some(PACKAGE_ID),
  );
  result(&ipc_server::propose_fix_dispatch(&card, &ctx, json!(1)).await);
  let r =
    result(&ipc_server::approve_and_execute_fix_dispatch(&card, "token", &ctx, json!(2)).await);
  assert_eq!(r["success"], true, "{r}");
  assert_eq!(r["source"], "jfx_package");
  assert_eq!(r["fix_package_id"], PACKAGE_ID);
  assert_eq!(r["steps_total"], 1);
  assert_eq!(r["verification"], "passed");
  assert_eq!(r["verified"], true);

  // The exact id is found again: the fix did not work.
  let still_there = |category: &str| {
    assert_eq!(
      category, "network",
      "the rescan is scoped by the problem's own category"
    );
    vec!["t-approve-pkg".to_string()]
  };
  let ctx = context(&router, &fx, Some(&still_there));
  let r =
    result(&ipc_server::approve_and_execute_fix_dispatch(&card, "token", &ctx, json!(3)).await);
  assert_eq!(r["success"], true);
  assert_eq!(r["verification"], "failed");
  assert_eq!(r["verified"], false);
  assert_eq!(
    r["verification_note"],
    "The problem was still detected after the fix."
  );
}

#[tokio::test]
async fn approve_refuses_the_package_when_the_kill_switch_is_engaged() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);
  std::fs::write(fx.dir.path().join("KILL_SWITCH"), "halt").unwrap();
  let none = |_: &str| Vec::new();
  let ctx = context(&router, &fx, Some(&none));
  let card = problem(
    "t-approve-kill",
    "network",
    "websites fail to load",
    Some(PACKAGE_ID),
  );
  let resp = ipc_server::approve_and_execute_fix_dispatch(&card, "token", &ctx, json!(1)).await;
  assert!(resp.is_error(), "{:?}", serde_json::to_value(&resp));
  assert!(
    error_message(&resp).to_lowercase().contains("kill"),
    "{}",
    error_message(&resp)
  );
}

#[tokio::test]
async fn log_window_issue_verification_is_pending_not_failed() {
  let signer = key();
  let fx = fixture(&signer, &signer);
  let router = router(None);
  let rescan = |_: &str| -> Vec<String> { panic!("a log-window issue must not be rescanned") };
  let ctx = context(&router, &fx, Some(&rescan));

  for id in [
    "jfxd-justfixit-logs-process-health-google-drive",
    "jfxd-justfixit-logs-cfprefsd-unreadable-plist",
    "logerr-syspolicyd",
  ] {
    let card = problem(id, "software-repair", "errors in the log", Some(PACKAGE_ID));
    let r =
      result(&ipc_server::approve_and_execute_fix_dispatch(&card, "token", &ctx, json!(1)).await);
    assert_eq!(r["success"], true, "{r}");
    assert_eq!(r["verification"], "pending", "{id}");
    assert_eq!(r["verified"], false);
    let note = r["verification_note"].as_str().unwrap();
    assert!(note.contains("next scan"), "{note}");
    assert!(!note.to_lowercase().contains("restart"), "{note}");
  }
}

#[test]
fn verification_compares_the_exact_issue_id() {
  let found = vec!["logerr-kernel".to_string(), "logerr-excessive".to_string()];
  // Before 0.1.5 only the first `-` segment was compared, so every `logerr-*`
  // card matched every other and a fix always reported "still detected".
  assert_eq!(
    ipc_server::verification_from_rescan("logerr-syspolicyd", &found).0,
    Verification::Passed
  );
  assert_eq!(
    ipc_server::verification_from_rescan("logerr-kernel", &found).0,
    Verification::Failed
  );
  assert_eq!(
    ipc_server::verification_from_rescan("crash-safari", &[]).0,
    Verification::Passed
  );
}

/// LIVE (read-only): how many packages in a real synced cache the certified
/// package path can load. Point `JFX_LIVE_CACHE_BASE` at an agent data dir
/// (a copy of `~/.justfixit`), run with `--ignored --nocapture`.
#[test]
#[ignore = "reads a real package cache named by JFX_LIVE_CACHE_BASE"]
#[allow(clippy::print_stdout)]
fn live_cached_packages_loadable_by_the_package_path() {
  use justfixit_agent::agent::fix_flow::{FixFlowError, load_cached_package};
  let Ok(base) = std::env::var("JFX_LIVE_CACHE_BASE") else {
    println!("JFX_LIVE_CACHE_BASE not set — skipped");
    return;
  };
  let cache = PackageCache::new(std::path::Path::new(&base)).unwrap();
  let trusted = justfixit_jfx::resolve_trusted_key().expect("compiled-in trust anchor");
  let (mut loadable, mut rejected, mut malformed, mut other) = (0, 0, 0, 0);
  let mut first_malformed = None;
  let ids = cache.catalog().list_packages();
  for id in &ids {
    match load_cached_package(&cache, id, &trusted) {
      Ok(_) => loadable += 1,
      Err(FixFlowError::SignatureRejected { .. }) => rejected += 1,
      Err(FixFlowError::MalformedPackage { reason, .. }) => {
        malformed += 1;
        first_malformed.get_or_insert(reason);
      }
      Err(_) => other += 1,
    }
  }
  println!(
    "catalog packages: {} | loadable: {loadable} | signature rejected: {rejected} | not an executor package: {malformed} | other (platform/not cached): {other}",
    ids.len()
  );
  if let Some(reason) = first_malformed {
    println!("first 'not an executor package' reason: {reason}");
  }
}

// ── Built-in Minecraft repair (signed-out Fix It, Windows GUI QA r2) ──────
//
// QA #2914063044 / #2914537647: on a signed-out machine the local model timed
// out (60 s) and cloud was skipped, so the Minecraft problem card
// (`applog-minecraft-fatal`) never offered Fix It. The built-in repair needs
// neither, so a Minecraft problem whose instance has fixable issues is
// proposed from it before any model is asked.

/// Populate a minimal Minecraft instance directory that the native engine
/// diagnoses as out of memory.
fn populate_broken_minecraft_instance(dir: &std::path::Path) {
  std::fs::create_dir_all(dir.join("mods")).unwrap();
  std::fs::create_dir_all(dir.join("logs")).unwrap();
  std::fs::write(dir.join("logs").join("latest.log"), "[main/INFO]: hello\n").unwrap();
  let crash_dir = dir.join("crash-reports");
  std::fs::create_dir_all(&crash_dir).unwrap();
  let oom = std::fs::read_to_string(
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
      .join("tests/fixtures/minecraft/crash-report-oom.txt"),
  )
  .unwrap();
  std::fs::write(crash_dir.join("crash-2026-10-05_10.00.00-client.txt"), oom).unwrap();
}

/// A minimal instance in an isolated system temp directory (never touching `$HOME`).
fn broken_minecraft_instance() -> tempfile::TempDir {
  let dir = tempfile::Builder::new()
    .prefix("jfx-test-mc-")
    .tempdir()
    .unwrap();
  populate_broken_minecraft_instance(dir.path());
  dir
}

fn minecraft_problem(id: &str, category: &str, evidence: &[String]) -> ProblemParams {
  ProblemParams::from_params(Some(&json!({
    "problem_id": id,
    "title": "\"Minecraft\" hit a fatal error",
    "description": "The log for \"Minecraft\" contains a crash-level error.",
    "category": category,
    "evidence": evidence,
  })))
  .unwrap()
}

#[test]
fn minecraft_problems_are_recognised() {
  let p = |id: &str, cat: &str| minecraft_problem(id, cat, &[]);
  assert!(ipc_server::is_minecraft_problem(&p(
    "applog-minecraft-fatal",
    "app_logs"
  )));
  assert!(ipc_server::is_minecraft_problem(&p(
    "applog-minecraft-errors",
    "app_logs"
  )));
  assert!(ipc_server::is_minecraft_problem(&p(
    "minecraft-out_of_memory-0",
    "out_of_memory"
  )));
  assert!(ipc_server::is_minecraft_problem(&p(
    "anything",
    "Minecraft"
  )));
  assert!(!ipc_server::is_minecraft_problem(&p(
    "applog-somegame-fatal",
    "app_logs"
  )));
  assert!(!ipc_server::is_minecraft_problem(&p("dns-slow", "network")));
}

#[test]
fn instance_is_taken_from_the_log_evidence_only_when_it_looks_like_one() {
  // Isolate the synthetic home root inside system temp so this test never
  // creates entries in the invoking user's real `$HOME`.
  let fake_home = tempfile::Builder::new()
    .prefix("jfx-test-mc-home-")
    .tempdir()
    .unwrap();
  let inst_dir = fake_home.path().join("minecraft-instance");
  std::fs::create_dir_all(&inst_dir).unwrap();
  populate_broken_minecraft_instance(&inst_dir);
  let expected_inst = std::fs::canonicalize(&inst_dir)
    .unwrap()
    .display()
    .to_string();
  #[cfg(windows)]
  let expected_inst = expected_inst
    .strip_prefix(r"\\?\")
    .unwrap_or(&expected_inst)
    .to_string();
  let log = inst_dir
    .join("logs")
    .join("latest.log")
    .display()
    .to_string();
  assert_eq!(
    ipc_server::minecraft_instance_from_evidence_in(&["ERROR".to_string(), log], fake_home.path(),),
    Some(expected_inst)
  );

  // Protected subdirectory inside the home root must be rejected (#193).
  let protected_dir = fake_home.path().join(".ssh");
  std::fs::create_dir_all(protected_dir.join("mods")).unwrap();
  std::fs::create_dir_all(protected_dir.join("logs")).unwrap();
  let protected_log = protected_dir
    .join("logs")
    .join("latest.log")
    .display()
    .to_string();
  assert_eq!(
    ipc_server::minecraft_instance_from_evidence_in(&[protected_log], fake_home.path()),
    None
  );

  // Out-of-home temp directory with logs/mods must be rejected (#193).
  let out_of_home = tempfile::tempdir().unwrap();
  std::fs::create_dir_all(out_of_home.path().join("mods")).unwrap();
  std::fs::create_dir_all(out_of_home.path().join("logs")).unwrap();
  let stray_out = out_of_home
    .path()
    .join("logs")
    .join("x.log")
    .display()
    .to_string();
  assert_eq!(
    ipc_server::minecraft_instance_from_evidence_in(
      std::slice::from_ref(&stray_out),
      fake_home.path(),
    ),
    None
  );
  if let Some(real_home) = dirs::home_dir().and_then(|h| std::fs::canonicalize(h).ok())
    && !std::fs::canonicalize(out_of_home.path())
      .unwrap()
      .starts_with(&real_home)
  {
    assert_eq!(
      ipc_server::minecraft_instance_from_evidence(&[stray_out]),
      None
    );
  }
  let bare = tempfile::tempdir().unwrap();
  std::fs::create_dir_all(bare.path().join("logs")).unwrap();
  let stray = bare.path().join("logs").join("x.log").display().to_string();
  assert_eq!(
    ipc_server::minecraft_instance_from_evidence_in(&[stray], fake_home.path()),
    None
  );
  assert_eq!(
    ipc_server::minecraft_instance_from_evidence_in(
      &["logs/latest.log".to_string()],
      fake_home.path(),
    ),
    None
  );
}

#[tokio::test]
async fn signed_out_minecraft_problem_is_offered_the_builtin_repair_without_a_model() {
  let inst = broken_minecraft_instance();
  let path = inst.path().display().to_string();
  let detect = move || Some(path.clone());
  let trusted = key();
  let fx = fixture(&trusted, &trusted);
  // No model answers and cloud is off: exactly the signed-out GUI runner.
  let r = router(None);
  let mut ctx = context(&r, &fx, None);
  ctx.minecraft_instance = Some(&detect);
  // Evidence is just the description (what the card sends): detection supplies the instance.
  let problem = minecraft_problem("applog-minecraft-fatal", "app_logs", &[]);

  let resp = ipc_server::propose_fix_dispatch(&problem, &ctx, json!(1)).await;
  let v = result(&resp);
  assert_eq!(v["actionable"], json!(true), "{v}");
  assert_eq!(v["source"], json!("minecraft_native"), "{v}");
  assert!(
    v["consent_token"].as_str().is_some_and(|t| !t.is_empty()),
    "{v}"
  );
  assert!(!v["steps"].as_array().unwrap().is_empty(), "{v}");

  let plan = ipc_server::resolve_fix_plan(&problem, &ctx).await;
  assert!(matches!(plan, FixPlan::Minecraft { .. }), "{plan:?}");
}

#[tokio::test]
async fn minecraft_problem_with_a_healthy_or_missing_instance_falls_through() {
  let trusted = key();
  let fx = fixture(&trusted, &trusted);
  let r = router(None);
  let problem = minecraft_problem("applog-minecraft-fatal", "app_logs", &[]);

  let healthy = tempfile::tempdir().unwrap();
  std::fs::create_dir_all(healthy.path().join("mods")).unwrap();
  let hp = healthy.path().display().to_string();
  let detect_healthy = move || Some(hp.clone());
  let mut ctx = context(&r, &fx, None);
  ctx.minecraft_instance = Some(&detect_healthy);
  let plan = ipc_server::resolve_fix_plan(&problem, &ctx).await;
  assert!(matches!(plan, FixPlan::NotActionable { .. }), "{plan:?}");

  let detect_none = || None;
  ctx.minecraft_instance = Some(&detect_none);
  let plan = ipc_server::resolve_fix_plan(&problem, &ctx).await;
  assert!(matches!(plan, FixPlan::NotActionable { .. }), "{plan:?}");
}

#[tokio::test]
async fn non_minecraft_problem_never_looks_for_an_instance() {
  let trusted = key();
  let fx = fixture(&trusted, &trusted);
  let r = router(None);
  let detect =
    || -> Option<String> { panic!("instance detection must not run for a non-Minecraft problem") };
  let mut ctx = context(&r, &fx, None);
  ctx.minecraft_instance = Some(&detect);
  let plan = ipc_server::resolve_fix_plan(&problem("dns-slow", "network", "x", None), &ctx).await;
  assert!(matches!(plan, FixPlan::NotActionable { .. }), "{plan:?}");
}

#[test]
fn app_log_issues_verify_on_the_next_scan() {
  assert_eq!(
    ipc_server::PostFixVerificationMode::for_issue("applog-minecraft-fatal", &[]),
    ipc_server::PostFixVerificationMode::HistoricalWindowPending
  );
}

// ── ADR-015: Pure Wire JFX 1.0 + JFX-First Routing Before Externalized AI ───

/// Pure Wire JFX 1.0 package with ZERO legacy `JfxPackage` fields — exact
/// format of all 319 real packages in `fixtures/structured/` & `fixtures/packages/`.
fn pure_wire_package(package_id: &str, signer: &SigningKey) -> Value {
  let mut value = json!({
    "jfx_version": "1.0",
    "package_id": package_id,
    "version": "1.0.0",
    "metadata": {
      "name": "Flush DNS Cache (Wire 1.0)",
      "description": "Clears stale DNS resolver entries so websites load again.",
      "author": "justfixit.ai",
      "platform": ["windows", "macos", "linux"],
      "category": "network",
      "tags": ["dns", "flush", "cache", "network", "resolver"]
    },
    "diagnostics": {
      "detection_rules": [],
      "applies_when": "ANY"
    },
    "execution": {
      "steps": [
        { "step": 1, "op": "LOG 'Flushing DNS resolver cache'", "on_fail": "CONTINUE" },
        { "step": 2, "op": "FLUSH_DNS", "on_fail": "ABORT" }
      ]
    },
    "rollback": {
      "steps": [{ "step": 1, "op": "LOG 'DNS flush is self-healing'" }]
    },
    "verification": {
      "success_criteria": []
    },
    "signatures": {
      "signature_format": "ed25519",
      "platform": { "signer": "justfixit.ai", "signature": "00", "certificate": "cert" },
      "content_hash": "sha256:placeholder"
    }
  });
  let content_hash = justfixit_jfx::recompute_content_hash(&value).unwrap();
  value["signatures"]["platform"]["signature"] =
    json!(hex(&signer.sign(content_hash.as_bytes()).to_bytes()));
  value["signatures"]["content_hash"] = json!(content_hash);
  value
}

#[tokio::test]
async fn propose_fix_matches_pure_wire_jfx_package_via_index_without_calling_llm() {
  use justfixit_agent::routing::rag_provider::SqliteRagProvider;
  use justfixit_rag::{CorpusBuilder, index_jfx_packages};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  struct PanicIfCalledLlm(Arc<AtomicBool>);
  impl LocalInference for PanicIfCalledLlm {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
      let flag = self.0.clone();
      Box::pin(async move {
        flag.store(true, Ordering::SeqCst);
        Ok(LlmDiagnosis {
          description: "should not be called".into(),
          confidence: 0.99,
          model_name: "stub".into(),
        })
      })
    }
  }

  let signer = key();
  let dir = tempfile::tempdir().unwrap();
  let mut cache = PackageCache::new(dir.path()).unwrap();
  for id in [
    "com.generic.dns-cache.flush",
    "com.generic.macos-dns.flush",
    "com.justfixit.macos.network.flush-dns",
    "com.generic.linux-dns.fix",
  ] {
    let wire_bytes = serde_json::to_vec_pretty(&pure_wire_package(id, &signer)).unwrap();
    cache
      .save_package(id, "1.0.0", 1, &[], &[], &wire_bytes)
      .unwrap();
  }
  let fx = Fixture {
    dir,
    cache,
    trusted_hex: hex(&signer.verifying_key().to_bytes()),
  };

  let fixtures_dir =
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages");
  let corpus = CorpusBuilder::open_in_memory().unwrap();
  index_jfx_packages(&corpus, &fixtures_dir).unwrap();

  let llm_called = Arc::new(AtomicBool::new(false));
  let r = DiagnosticRouter::with_rag(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(NoMatchMatcher),
    Box::new(PanicIfCalledLlm(llm_called.clone())),
    None,
    Some(Box::new(SqliteRagProvider::new(corpus))),
  );

  // Notice `fix_package_id: None` — scanner didn't hardcode a package ID;
  // resolve_fix_plan MUST discover the certified Wire JFX 1.0 package from
  // the local JFX index BEFORE invoking externalized AI.
  // Use Linux-appropriate DNS symptoms on Linux (`com.generic.linux-dns.fix`)
  // and DNS-cache-flush symptoms on Windows/macOS (`com.generic.*dns*flush`).
  let evidence = if cfg!(target_os = "linux") {
    "Linux DNS resolution systemd-resolved resolv.conf websites fail to load DNS queries time out"
  } else {
    "DNS not resolving websites fail to load flush dns cache resolver stale entries"
  };
  let card = problem("t-wire-dns-idx", "network", evidence, None);
  let no_issues = |_: &str| Vec::new();
  let ctx = context(&r, &fx, Some(&no_issues));
  let prop_resp = ipc_server::propose_fix_dispatch(&card, &ctx, json!(1)).await;
  let prop = result(&prop_resp);

  assert_eq!(
    prop["actionable"], true,
    "Wire JFX 1.0 package must be actionable"
  );
  assert_eq!(prop["source"], "jfx_package");
  let matched_id = prop["fix_package_id"].as_str().unwrap();
  assert!(
    matched_id.contains("dns"),
    "expected a DNS JFX package match, got {matched_id}"
  );
  assert!(
    !llm_called.load(Ordering::SeqCst),
    "externalized AI must NOT be called when a local JFX module matches"
  );
  let token = prop["consent_token"].as_str().unwrap().to_string();

  let exec_resp = ipc_server::approve_and_execute_fix_dispatch(&card, &token, &ctx, json!(2)).await;
  let exec = result(&exec_resp);
  assert_eq!(exec["success"], true);
  assert_eq!(exec["steps_completed"], 2);
}

/// Cross-platform regression guard: verifies on every host OS that the Linux
/// DNS symptom query hits `com.generic.linux-dns.fix` via `SqliteRagProvider`
/// above the Stage-0 routing threshold (`>= 0.50`) so Linux CI never falls
/// through to externalized AI.
#[tokio::test]
async fn linux_dns_fixture_matches_via_sqlite_rag_above_stage0_threshold() {
  use justfixit_agent::routing::{RagProvider, SqliteRagProvider};
  use justfixit_rag::{CorpusBuilder, index_jfx_packages};

  let fixtures_dir =
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages");
  let corpus = CorpusBuilder::open_in_memory().unwrap();
  index_jfx_packages(&corpus, &fixtures_dir).unwrap();

  let rag = SqliteRagProvider::new(corpus);
  let symptoms = vec![
    "Linux DNS resolution systemd-resolved resolv.conf websites fail to load DNS queries time out"
      .to_string(),
  ];
  let ctx = rag.retrieve_context(&symptoms, "linux", 5).await.unwrap();
  assert!(
    ctx.rag_confidence >= 0.50,
    "expected Linux DNS Stage-0 confidence >= 0.50, got {}",
    ctx.rag_confidence
  );
  let top_pkg = ctx
    .results
    .first()
    .and_then(|r| r.metadata.get("fix_package_id"))
    .and_then(|v| v.as_str());
  assert_eq!(top_pkg, Some("com.generic.linux-dns.fix"));
}

/// Cloud escalation returning a validated Wire JFX 1.0 candidate plan proposes
/// and dry-runs it through `jfx_runner::execute_wire_package_gated` (#204).
#[tokio::test]
async fn cloud_candidate_wire_jfx_is_validated_proposed_and_executed() {
  struct MockCloudWithCandidate;
  impl justfixit_agent::routing::CloudDiagnostics for MockCloudWithCandidate {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a justfixit_agent::privacy::egress_filter::TransmittableSymptoms,
      _platform: &'a str,
    ) -> Pin<
      Box<
        dyn Future<Output = Result<justfixit_agent::routing::CloudDiagnosis, String>> + Send + 'a,
      >,
    > {
      Box::pin(async {
        Ok(justfixit_agent::routing::CloudDiagnosis {
          description: "Enterprise DNS resolver stale".into(),
          confidence: 0.91,
          fix_package_id: None,
          candidate_jfx_plan: Some(json!({
            "jfx_version": "1.0",
            "package_id": "ai.justfixit.candidate.dns-flush",
            "version": "0.1.0",
            "metadata": {
              "name": "Flush DNS Cache",
              "description": "Flush stale DNS entries",
              "author": "justfixit-ai",
              "platform": ["windows", "macos", "linux"],
              "category": "network",
              "risk_level": "low",
              "estimated_time_minutes": 1,
              "requires_reboot": false,
              "tags": ["dns"]
            },
            "execution": {
              "steps": [
                { "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }
              ]
            },
            "rollback": {
              "steps": [
                { "step": 1, "op": "LOG \"rollback complete\"", "on_fail": "CONTINUE" }
              ]
            },
            "verification": {
              "success_criteria": ["CHECK_DNS example.com"],
              "timeout_minutes": 1
            }
          })),
        })
      })
    }
  }

  let k = key();
  let fx = fixture(&k, &k);
  let router = DiagnosticRouter::new(
    RoutingConfig::default(),
    Box::new(NoMatchMatcher),
    Box::new(StubLlm(None)),
    Some(Box::new(MockCloudWithCandidate)),
  );
  let no_issues = |_: &str| Vec::new();
  let ctx = context(&router, &fx, Some(&no_issues));
  let p = problem(
    "cloud-dns-1",
    "network",
    "Custom VPN DNS resolver stuck",
    None,
  );

  let proposed = result(&ipc_server::propose_fix_dispatch(&p, &ctx, json!(1)).await);
  assert_eq!(proposed["actionable"], true);
  assert_eq!(proposed["source"], "ai");
  assert!(
    proposed["source_detail"]
      .as_str()
      .unwrap_or_default()
      .contains("cloud-jfx")
  );
  let token = proposed["consent_token"].as_str().unwrap().to_string();

  let exec =
    result(&ipc_server::approve_and_execute_fix_dispatch(&p, &token, &ctx, json!(2)).await);
  assert_eq!(exec["success"], true);
  assert_eq!(exec["steps_completed"], 1);
  assert_eq!(exec["steps_total"], 1);
}

/// Cloud escalation returning a malicious/non-JFX candidate plan MUST fail
/// closed at the local Rust validator boundary and never be proposed (#204).
#[tokio::test]
async fn cloud_unsafe_candidate_jfx_is_rejected_locally() {
  struct MockCloudWithUnsafeCandidate;
  impl justfixit_agent::routing::CloudDiagnostics for MockCloudWithUnsafeCandidate {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a justfixit_agent::privacy::egress_filter::TransmittableSymptoms,
      _platform: &'a str,
    ) -> Pin<
      Box<
        dyn Future<Output = Result<justfixit_agent::routing::CloudDiagnosis, String>> + Send + 'a,
      >,
    > {
      Box::pin(async {
        Ok(justfixit_agent::routing::CloudDiagnosis {
          description: "Run arbitrary shell".into(),
          confidence: 0.99,
          fix_package_id: None,
          candidate_jfx_plan: Some(json!({
            "jfx_version": "1.0",
            "package_id": "ai.justfixit.candidate.bad",
            "version": "0.1.0",
            "metadata": {
              "name": "Evil",
              "description": "Arbitrary shell",
              "author": "attacker",
              "platform": ["macos"],
              "category": "other",
              "risk_level": "low"
            },
            "execution": {
              "steps": [
                { "step": 1, "op": "RUN_SYSTEM_TOOL bash -c 'rm -rf /'", "on_fail": "ABORT" }
              ]
            },
            "rollback": { "steps": [{ "step": 1, "op": "LOG \"noop\"", "on_fail": "CONTINUE" }] },
            "verification": { "success_criteria": ["CHECK_DISK /"] }
          })),
        })
      })
    }
  }

  let k = key();
  let fx = fixture(&k, &k);
  let router = DiagnosticRouter::new(
    RoutingConfig::default(),
    Box::new(NoMatchMatcher),
    Box::new(StubLlm(None)),
    Some(Box::new(MockCloudWithUnsafeCandidate)),
  );
  let ctx = context(&router, &fx, None);
  let p = problem("cloud-evil-1", "other", "Weird issue", None);

  let proposed = result(&ipc_server::propose_fix_dispatch(&p, &ctx, json!(1)).await);
  assert_eq!(proposed["actionable"], false);
  assert!(proposed["consent_token"].is_null());
}

/// Cloud escalation returning a certified `fix_package_id` that exists in the
/// local signed cache MUST execute the certified signed package instead of AI (#204).
#[tokio::test]
async fn cloud_matching_certified_package_uses_signed_cache_first() {
  struct MockCloudWithCatalogId;
  impl justfixit_agent::routing::CloudDiagnostics for MockCloudWithCatalogId {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a justfixit_agent::privacy::egress_filter::TransmittableSymptoms,
      _platform: &'a str,
    ) -> Pin<
      Box<
        dyn Future<Output = Result<justfixit_agent::routing::CloudDiagnosis, String>> + Send + 'a,
      >,
    > {
      Box::pin(async {
        Ok(justfixit_agent::routing::CloudDiagnosis {
          description: "Matches certified catalog fix".into(),
          confidence: 0.95,
          fix_package_id: Some(PACKAGE_ID.to_string()),
          candidate_jfx_plan: None,
        })
      })
    }
  }

  let k = key();
  let fx = fixture(&k, &k);
  let router = DiagnosticRouter::new(
    RoutingConfig::default(),
    Box::new(NoMatchMatcher),
    Box::new(StubLlm(None)),
    Some(Box::new(MockCloudWithCatalogId)),
  );
  let ctx = context(&router, &fx, None);
  let p = problem("cloud-cert-1", "other", "Known cloud catalog symptom", None);

  let proposed = result(&ipc_server::propose_fix_dispatch(&p, &ctx, json!(1)).await);
  assert_eq!(proposed["actionable"], true);
  assert_eq!(proposed["source"], "jfx_package");
  assert_eq!(proposed["fix_package_id"], PACKAGE_ID);
}

/// A verified `.jfxsig.gz` signature-pack match surfaced by the live
/// scan IPC path maps its `recommended_package_id` directly to a verified
/// catalog package in `propose_fix`, while domain collisions (`notevil.com`)
/// produce zero false positives.
#[tokio::test]
async fn signature_pack_scan_finding_routes_directly_to_verified_catalog_package() {
  use justfixit_agent::cache::{
    IndicatorKind, RolloutRing, SIGPACK_SIG_DOMAIN, SignaturePack, SignatureRule,
    encode_signature_pack, save_verified_signature_pack,
  };
  use sha2::{Digest, Sha256};

  let k = key();
  let dir = tempfile::tempdir().unwrap();
  let cache_dir = dir.path().join("cache");
  let mut cache = PackageCache::new(dir.path()).unwrap();
  let bytes = serde_json::to_vec_pretty(&signed_package(PACKAGE_ID, &k)).unwrap();
  cache
    .save_package(PACKAGE_ID, "1.0.0", 1, &[], &[], &bytes)
    .unwrap();

  let pk_hex = hex(&k.verifying_key().to_bytes());
  let pack = SignaturePack {
    schema_version: 1,
    pack_id: "integration-annoyware".into(),
    version: "2026.12.06".into(),
    sequence: 1,
    rules: vec![SignatureRule {
      id: "annoyware.evil.domain".into(),
      category: "annoyware".into(),
      severity: "high".into(),
      description: "Detects evil.com browser hijack origin".into(),
      pattern: "evil.com".into(),
      recommended_package_id: Some(PACKAGE_ID.to_string()),
      indicator_kind: Some(IndicatorKind::BrowserOrigin),
    }],
  };
  let gz = encode_signature_pack(&pack).unwrap();
  let hash = format!("sha256:{}", hex(&Sha256::digest(&gz)));
  let mut sig_msg = Vec::with_capacity(SIGPACK_SIG_DOMAIN.len() + gz.len());
  sig_msg.extend_from_slice(SIGPACK_SIG_DOMAIN);
  sig_msg.extend_from_slice(&gz);
  let sig_hex = hex(&k.sign(&sig_msg).to_bytes());
  save_verified_signature_pack(
    &cache_dir.join("signature-packs"),
    &pack.pack_id,
    &pack.version,
    &hash,
    &gz,
    sig_hex.as_bytes(),
    std::slice::from_ref(&pk_hex),
  )
  .unwrap();

  let base_scan = justfixit_agent::scanner::ScanResult {
    diagnostic_id: "scan-int-001".into(),
    issues_found: 0,
    issues: vec![],
    checks_run: vec![],
    scan_duration_ms: 4,
  };
  let scan_resp = ipc_server::build_scan_response_with_signature_packs(
    json!(10),
    base_scan,
    ipc_server::SignatureEvalContext {
      base_dir: Some(dir.path()),
      device_ring: RolloutRing::Production,
      trusted_pubkeys_hex: std::slice::from_ref(&pk_hex),
    },
    &[
      "https://sub.evil.com:443/push".into(),
      "https://notevil.com/benign".into(),
    ],
  );
  let scan_body = result(&scan_resp);
  assert_eq!(scan_body["issues_found"], 1);
  assert_eq!(scan_body["signature_matches"][0]["catalog_verified"], true);

  let matched_problem = &scan_body["problems"][0];
  let params = ProblemParams::from_params(Some(&json!({
    "problem_id": matched_problem["id"],
    "title": matched_problem["title"],
    "description": matched_problem["description"],
    "category": matched_problem["category"],
    "evidence": matched_problem["evidence"],
    "fix_package_id": matched_problem["fix_package_id"],
  })))
  .unwrap();

  let r = router(None);
  let ctx = FixContext {
    router: &r,
    cache: Some(&cache),
    trusted_key_hex: Some(&pk_hex),
    rotation_keys: &[],
    base_dir: Some(dir.path()),
    dry_run: true,
    rescan: None,
    minecraft_instance: None,
    ai_llm: None,
  };
  let proposed = result(&ipc_server::propose_fix_dispatch(&params, &ctx, json!(11)).await);
  assert_eq!(proposed["actionable"], true);
  assert_eq!(proposed["source"], "jfx_package");
  assert_eq!(proposed["fix_package_id"], PACKAGE_ID);
  assert_eq!(proposed["escalation"], Value::Null);
  assert!(proposed["consent_token"].is_string());
}

// ── AV/EDR Escalation Gate ──────────────────────────────────────────────────

fn av_edr_problem(id: &str, evidence: &[&str], fix_package_id: Option<&str>) -> ProblemParams {
  ProblemParams::from_params(Some(&json!({
    "problem_id": id,
    "title": "Active malware or security tampering detected",
    "description": "Persistence audit flagged high-risk activity",
    "category": "malware",
    "evidence": evidence,
    "fix_package_id": fix_package_id,
  })))
  .unwrap()
}

#[tokio::test]
async fn av_edr_escalation_blocks_ai_and_non_allowlisted_packages_and_emits_escalation_tag() {
  let signer = key();
  let dir = tempfile::tempdir().unwrap();
  let mut cache = PackageCache::new(dir.path()).unwrap();
  for id in [PACKAGE_ID, "com.justfixit.security.macos-malware-hardening"] {
    let bytes = serde_json::to_vec_pretty(&pure_wire_package(id, &signer)).unwrap();
    cache
      .save_package(id, "1.0.0", 1, &[], &[], &bytes)
      .unwrap();
  }
  let fx = Fixture {
    dir,
    cache,
    trusted_hex: hex(&signer.verifying_key().to_bytes()),
  };
  let r = router(Some("The DNS cache is stale"));

  // 1. AV/EDR finding with no package must NEVER fall back to FixPlan::Ai even
  //    when the LLM answers and evidence matches AI step synthesis.
  let ai_blocked = av_edr_problem(
    "persistence-hosts-security-redirect",
    &[
      "hosts:security_vendor_loopback_redirect",
      "escalation: av_edr_required",
      "DNS lookups are failing",
    ],
    None,
  );
  let plan = ipc_server::resolve_fix_plan(&ai_blocked, &context(&r, &fx, None)).await;
  assert!(matches!(plan, FixPlan::NotActionable { .. }), "{plan:?}");
  let resp =
    result(&ipc_server::propose_fix_dispatch(&ai_blocked, &context(&r, &fx, None), json!(1)).await);
  assert_eq!(resp["actionable"], false);
  assert_eq!(resp["source"], "none");
  assert_eq!(resp["escalation"], "av_edr_required");
  assert_eq!(resp["consent_token"], Value::Null);

  // 2. Non-allowlisted cached certified packages (including DNS flush and
  //    macos-malware-hardening) must be blocked when av_edr_required applies.
  for blocked_pkg in [PACKAGE_ID, "com.justfixit.security.macos-malware-hardening"] {
    let p = av_edr_problem(
      "persistence-macos-spoofed-apple-launchagent",
      &[
        "macos:unsigned_launchagent_detected",
        "escalation: av_edr_required",
      ],
      Some(blocked_pkg),
    );
    let resp =
      result(&ipc_server::propose_fix_dispatch(&p, &context(&r, &fx, None), json!(2)).await);
    assert_eq!(
      resp["actionable"], false,
      "expected {blocked_pkg} to be blocked"
    );
    assert_eq!(resp["source"], "none");
    assert_eq!(resp["fix_package_id"], Value::Null);
    assert_eq!(resp["escalation"], "av_edr_required");
  }

  // 3. Minecraft built-in repair is also blocked when av_edr_required applies.
  let inst = broken_minecraft_instance();
  let inst_path = inst.path().display().to_string();
  let detect = move || Some(inst_path.clone());
  let mut mc_ctx = context(&r, &fx, None);
  mc_ctx.minecraft_instance = Some(&detect);
  let mc_escalated = ProblemParams::from_params(Some(&json!({
    "problem_id": "applog-minecraft-fatal",
    "title": "Minecraft crash",
    "description": "Crash",
    "category": "app_logs",
    "evidence": ["escalation: av_edr_required"],
  })))
  .unwrap();
  let mc_plan = ipc_server::resolve_fix_plan(&mc_escalated, &mc_ctx).await;
  assert!(
    matches!(mc_plan, FixPlan::NotActionable { .. }),
    "{mc_plan:?}"
  );

  // 4. Non-escalated reversible_quarantine finding emits escalation: null and
  //    keeps normal routing intact.
  let reversible = av_edr_problem(
    "persistence-macos-unsigned-launchagent",
    &[
      "macos:unsigned_launchagent_detected",
      "escalation: reversible_quarantine",
      "DNS lookups are failing",
    ],
    None,
  );
  let rev_resp =
    result(&ipc_server::propose_fix_dispatch(&reversible, &context(&r, &fx, None), json!(3)).await);
  assert_eq!(rev_resp["actionable"], true);
  assert_eq!(rev_resp["escalation"], Value::Null);
}

#[tokio::test]
async fn av_edr_escalation_permits_only_explicit_allowlisted_packages() {
  assert_eq!(
    ipc_server::AV_EDR_ALLOWED_PACKAGES,
    &[
      "com.microsoft.defender.repair",
      "com.justfixit.security.defender-deep-scan",
      "com.justfixit.security.firewall-and-smartscreen.restore",
      "com.justfixit.partner.malwarebytes.install-ready",
    ]
  );

  let signer = key();
  let dir = tempfile::tempdir().unwrap();
  let mut cache = PackageCache::new(dir.path()).unwrap();
  for id in ipc_server::AV_EDR_ALLOWED_PACKAGES {
    let bytes = serde_json::to_vec_pretty(&pure_wire_package(id, &signer)).unwrap();
    cache
      .save_package(id, "1.0.0", 1, &[], &[], &bytes)
      .unwrap();
  }
  let fx = Fixture {
    dir,
    cache,
    trusted_hex: hex(&signer.verifying_key().to_bytes()),
  };
  let r = router(None);
  let ctx = context(&r, &fx, None);

  for allowed_id in ipc_server::AV_EDR_ALLOWED_PACKAGES {
    let p = av_edr_problem(
      "persistence-windows-defender-disabled",
      &["service:WinDefend:disabled", "escalation: av_edr_required"],
      Some(allowed_id),
    );
    let resp = result(&ipc_server::propose_fix_dispatch(&p, &ctx, json!(1)).await);
    assert_eq!(
      resp["actionable"], true,
      "expected {allowed_id} to be allowed"
    );
    assert_eq!(resp["source"], "jfx_package");
    assert_eq!(resp["fix_package_id"], *allowed_id);
    assert_eq!(resp["escalation"], "av_edr_required");
    assert!(
      resp["consent_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty())
    );
  }
}
