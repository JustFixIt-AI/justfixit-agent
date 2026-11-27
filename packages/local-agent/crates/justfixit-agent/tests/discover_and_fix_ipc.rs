//! AGNT-03 hookup: `discover_and_fix` IPC command.
//!
//! Proves the generic, package-agnostic fix flow (`fix_flow::diagnose_and_fix`)
//! is REACHABLE through the agent's JSON-RPC IPC boundary — and that the #46
//! safety gating (consent + kill switch + load-time SignatureGate) is preserved
//! at that boundary. NO Minecraft / problem-specific code.
//!
//! Asserts:
//!   1. `discover_and_fix` for a signed, indexed, cached package returns an
//!      `executed` JSON-RPC result via the gated path (consent enforced).
//!   2. Missing / invalid consent → a JSON-RPC error, and NOTHING executes.
//!   3. No index match → an `llm_fallback` JSON-RPC result (existing AI path).
//!   4. The dispatch `match` routes the `discover_and_fix` method (not
//!      "method not found").

#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use justfixit_agent::agent::executor::{ConsentGate, ExecutionGates};
use justfixit_agent::agent::fix_flow::TrustContext;
use justfixit_agent::cache::PackageCache;
use justfixit_agent::comms::ipc_server;
use justfixit_agent::routing::rag_provider::SqliteRagProvider;
use justfixit_agent::routing::{
  DiagnosticRouter, RoutingConfig,
  traits::{LlmDiagnosis, LocalInference, MatchResult, SymptomMatcher},
};
use justfixit_rag::{CorpusBuilder, index_jfx_packages};
use serde_json::json;

// --------------------------------------------------------------------------
// Test doubles (mirrors the keystone test).
// --------------------------------------------------------------------------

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

struct RecordingLlm {
  called: Arc<AtomicBool>,
}
impl LocalInference for RecordingLlm {
  fn diagnose<'a>(
    &'a self,
    _symptoms: &'a [String],
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
    let called = self.called.clone();
    Box::pin(async move {
      called.store(true, Ordering::SeqCst);
      Ok(LlmDiagnosis {
        description: "LLM fallback diagnosis".to_string(),
        confidence: 0.99,
        model_name: "stub-llm".to_string(),
      })
    })
  }
}

// --------------------------------------------------------------------------
// Fixture helpers (mirrors agnt03_discover_execute_keystone.rs).
// --------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
  use std::fmt::Write as _;
  let mut s = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    let _ = write!(s, "{b:02x}");
  }
  s
}

/// Sixth and last hand-copy of the executor canonical hash, now delegating.
fn executor_canonical_hash(pkg: &justfixit_agent::JfxPackage) -> Vec<u8> {
  justfixit_agent::agent::executor::canonical_package_bytes(pkg)
}

fn generic_package_value(
  package_id: &str,
  wire_signer: &SigningKey,
  exec_signer: &SigningKey,
) -> serde_json::Value {
  let name = "Generic Indexed Fix";
  let version = "1.0.0";
  let description = "A generic certified fix discovered from the local cache index.";

  let mut value = json!({
    "jfx_version": "1.0",
    "package_id": package_id,
    "version": version,
    "metadata": {
      "name": name,
      "description": "websites fail to load flush dns cache resolver stale entries connectivity",
      "author": "justfixit.ai",
      "platform": ["windows"],
      "category": "network",
      "tags": ["dns", "flush", "cache", "network", "connectivity", "resolver"]
    },
    "diagnostics": {
      "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"],
      "applies_when": "ANY"
    },
    "signatures": {
      "platform": { "signer": "justfixit.ai", "signature": "00", "certificate": "cert" },
      "content_hash": "sha256:placeholder"
    },
    "id": "00000000-0000-4000-8000-000000000003",
    "name": name,
    "author": "justfixit.ai",
    "tier": "Safe",
    "signature": "00",
    "prerequisites": [],
    "steps": [{
      "order": 1,
      "description": "no-op echo",
      "action": { "Command": { "cmd": "echo", "args": ["agnt-03"] } },
      "timeout_seconds": 10,
      "on_fail": "Abort"
    }],
    "on_fail": "Abort",
    "description": description,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  });

  let pkg: justfixit_agent::JfxPackage =
    serde_json::from_value(value.clone()).expect("package must deserialize as JfxPackage");

  // Finalize the executor `signature` body field BEFORE computing the wire
  // content_hash, since it is part of the body the hash binds to.
  let exec_sig = hex(&exec_signer.sign(&executor_canonical_hash(&pkg)).to_bytes());
  value["signature"] = json!(exec_sig);

  // Bind the wire content_hash to the actual body (sans signatures) via the
  // shared canonicalizer, so the gate's content_hash↔body check accepts it.
  let content_hash =
    justfixit_jfx::recompute_content_hash(&value).expect("recompute wire content hash");
  let wire_sig = hex(&wire_signer.sign(content_hash.as_bytes()).to_bytes());

  value["signatures"]["content_hash"] = json!(content_hash);
  value["signatures"]["platform"]["signature"] = json!(wire_sig);
  value
}

fn seed_cache_and_dir(
  package_id: &str,
  value: &serde_json::Value,
) -> (PackageCache, tempfile::TempDir) {
  let dir = tempfile::tempdir().expect("tempdir");
  let bytes = serde_json::to_vec_pretty(value).expect("serialize package");
  let mut cache = PackageCache::new(dir.path()).expect("open cache");
  cache
    .save_package(package_id, "1.0.0", 1, &[], &[], &bytes)
    .expect("save package to cache");
  (cache, dir)
}

fn fixtures_packages_dir() -> std::path::PathBuf {
  std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages")
}

fn router_over_fixtures(llm_called: Arc<AtomicBool>) -> DiagnosticRouter {
  let corpus = CorpusBuilder::open_in_memory().expect("open corpus");
  let count = index_jfx_packages(&corpus, &fixtures_packages_dir()).expect("index");
  assert!(
    count >= 35,
    "fixtures should index >= 35 signatures, got {count}"
  );
  DiagnosticRouter::with_rag(
    RoutingConfig::default(),
    Box::new(NoMatchMatcher),
    Box::new(RecordingLlm { called: llm_called }),
    None,
    Some(Box::new(SqliteRagProvider::new(corpus))),
  )
}

fn empty_router(llm_called: Arc<AtomicBool>) -> DiagnosticRouter {
  let corpus = CorpusBuilder::open_in_memory().expect("open corpus");
  DiagnosticRouter::with_rag(
    RoutingConfig::default(),
    Box::new(NoMatchMatcher),
    Box::new(RecordingLlm { called: llm_called }),
    None,
    Some(Box::new(SqliteRagProvider::new(corpus))),
  )
}

fn dns_symptoms() -> Vec<String> {
  vec![
    "DNS not resolving".to_string(),
    "websites fail to load flush dns cache resolver stale entries".to_string(),
  ]
}

const PACKAGE_ID: &str = "com.generic.dns-cache.flush";

// --------------------------------------------------------------------------
// 1. Indexed + signed + consented -> executed via the gated path.
// --------------------------------------------------------------------------

#[tokio::test]
async fn discover_and_fix_ipc_executes_indexed_package_via_gated_path() {
  let signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&signer.verifying_key().to_bytes());
  let exec_pubkey: [u8; 32] = signer.verifying_key().to_bytes();

  let value = generic_package_value(PACKAGE_ID, &signer, &signer);
  let (cache, cache_dir) = seed_cache_and_dir(PACKAGE_ID, &value);

  let llm_called = Arc::new(AtomicBool::new(false));
  let router = router_over_fixtures(llm_called.clone());

  // Consent token enforced (constant-time) + kill switch present (inactive).
  let gates = ExecutionGates::new(
    Some(justfixit_agent::safety::kill_switch::KillSwitch::new(
      cache_dir.path(),
    )),
    ConsentGate::token("yes-please".into(), "yes-please".into()),
  );

  let resp = ipc_server::discover_and_fix_dispatch(
    &router,
    &cache,
    &dns_symptoms(),
    "windows",
    &TrustContext {
      trusted_key_hex: &trusted_hex,
      executor_pubkey: &exec_pubkey,
    },
    &gates,
    true,
    json!(1),
  )
  .await;

  let result = resp.result_value().expect("expected a success result");
  assert_eq!(
    result["outcome"], "executed",
    "gated execution must succeed"
  );
  assert_eq!(result["fix_package_id"], PACKAGE_ID);
  assert_eq!(result["decision"]["source"], "jfx-index");
  assert_eq!(
    result["execution"]["package_id"],
    "00000000-0000-4000-8000-000000000003"
  );
  assert_eq!(result["execution"]["rolled_back"], false);
  assert!(
    !llm_called.load(Ordering::SeqCst),
    "the LLM must NOT be invoked when a certified package is discovered"
  );
}

// --------------------------------------------------------------------------
// 2. Invalid consent -> refused at the gate, NOTHING executes.
// --------------------------------------------------------------------------

#[tokio::test]
async fn discover_and_fix_ipc_refuses_on_invalid_consent() {
  let signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&signer.verifying_key().to_bytes());
  let exec_pubkey: [u8; 32] = signer.verifying_key().to_bytes();

  let value = generic_package_value(PACKAGE_ID, &signer, &signer);
  let (cache, _cache_dir) = seed_cache_and_dir(PACKAGE_ID, &value);

  let llm_called = Arc::new(AtomicBool::new(false));
  let router = router_over_fixtures(llm_called.clone());

  // Provided token does NOT match expected -> the executor consent gate refuses.
  let gates = ExecutionGates::new(
    None,
    ConsentGate::token("expected-token".into(), "WRONG-token".into()),
  );

  let resp = ipc_server::discover_and_fix_dispatch(
    &router,
    &cache,
    &dns_symptoms(),
    "windows",
    &TrustContext {
      trusted_key_hex: &trusted_hex,
      executor_pubkey: &exec_pubkey,
    },
    &gates,
    true,
    json!(2),
  )
  .await;

  assert!(
    resp.result_value().is_none(),
    "invalid consent must NOT produce a success result"
  );
  assert!(
    resp.is_error(),
    "invalid consent must produce a JSON-RPC error (refused, nothing executed)"
  );
}

// --------------------------------------------------------------------------
// 3. No index match -> llm_fallback result (existing AI path unchanged).
// --------------------------------------------------------------------------

#[tokio::test]
async fn discover_and_fix_ipc_falls_back_to_llm_on_no_match() {
  let signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&signer.verifying_key().to_bytes());
  let exec_pubkey: [u8; 32] = signer.verifying_key().to_bytes();

  let value = generic_package_value(PACKAGE_ID, &signer, &signer);
  let (cache, _cache_dir) = seed_cache_and_dir(PACKAGE_ID, &value);

  let llm_called = Arc::new(AtomicBool::new(false));
  let router = empty_router(llm_called.clone());

  let symptoms = vec![
    "bluetooth headphones keep disconnecting".to_string(),
    "audio stutter pairing failure".to_string(),
  ];

  let resp = ipc_server::discover_and_fix_dispatch(
    &router,
    &cache,
    &symptoms,
    "windows",
    &TrustContext {
      trusted_key_hex: &trusted_hex,
      executor_pubkey: &exec_pubkey,
    },
    &ExecutionGates::none(),
    true,
    json!(3),
  )
  .await;

  let result = resp.result_value().expect("expected a success result");
  assert_eq!(result["outcome"], "llm_fallback");
  assert!(
    llm_called.load(Ordering::SeqCst),
    "the LLM must be invoked on the fallback path"
  );
}

// --------------------------------------------------------------------------
// 4. Dispatch routes the `discover_and_fix` method name (not "method not found").
// --------------------------------------------------------------------------

#[tokio::test]
async fn dispatch_routes_discover_and_fix_method() {
  // Missing params -> the handler's own INVALID_PARAMS error, NOT the
  // dispatch-level METHOD_NOT_FOUND (-32601). Proves the method is registered.
  let resp = ipc_server::dispatch_for_test("discover_and_fix", Some(&json!({})), json!(9)).await;
  let code = resp
    .error_code()
    .expect("expected an error for empty params");
  assert_ne!(code, -32601, "discover_and_fix must be a routed method");
}
