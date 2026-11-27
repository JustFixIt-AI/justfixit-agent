//! AGNT-03 keystone: generic discover -> load_verified -> execute_package_gated.
//!
//! Proves the product keystone end-to-end with NO Minecraft / problem-specific
//! code: an arbitrary signed JFX package, seeded into the local cache and the
//! FTS5 index, is discovered by `diagnose_and_fix`, accepted by the load-time
//! SignatureGate (`load_verified`), and executed through the gated executor
//! (`execute_package_gated`).
//!
//! Asserts:
//!   1. Discover -> verify -> execute chain works for a generic indexed package.
//!   2. A problem with no index match falls back to the LLM path.
//!   3. An unsigned / wrong-key cached package is rejected (fail-closed).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use justfixit_agent::agent::executor::{ConsentGate, ExecutionGates};
use justfixit_agent::agent::fix_flow::{self, FixFlowError, FixFlowOutcome, TrustContext};
use justfixit_agent::cache::PackageCache;
use justfixit_agent::routing::rag_provider::SqliteRagProvider;
use justfixit_agent::routing::{
  DiagnosticRouter, RoutingConfig,
  traits::{LlmDiagnosis, LocalInference, MatchResult, SymptomMatcher},
};
use justfixit_rag::{CorpusBuilder, index_jfx_packages};
use serde_json::json;

// ---------------------------------------------------------------------------
// Test doubles for the non-RAG routing stages.
//
// The keystone exercises the JFX-index fast path, so the signature matcher
// never matches and the LLM must NOT be invoked for the indexed problem. A
// recording flag proves the short-circuit.
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
  use std::fmt::Write as _;
  let mut s = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    let _ = write!(s, "{b:02x}");
  }
  s
}

/// Executor canonical hash over the *deserialized* `JfxPackage` — the real
/// `FixStep` Serialize output, not the source JSON value (the two can differ
/// in field order / number formatting). Deserializing first guarantees the
/// signed bytes match what the executor recomputes at verify time.
///
/// Delegates rather than reimplementing: this comment used to say "exactly as
/// `executor::canonical_package_bytes` does", and it stopped being true the
/// moment that digest was widened (P1-7). A keystone test that signs with a
/// stale digest proves nothing about the gate it claims to exercise.
fn executor_canonical_hash(pkg: &justfixit_agent::JfxPackage) -> Vec<u8> {
  justfixit_agent::agent::executor::canonical_package_bytes(pkg)
}

/// A single generic JFX package value that satisfies BOTH trust gates:
///   * wire format (`package_id`, `metadata`, `diagnostics`, `signatures`) so
///     it indexes (SRCH-01) AND passes `load_verified` (AGNT-02), and
///   * executor `JfxPackage` fields so it deserializes for the gated executor.
///
/// `wire_signer` signs the wire `content_hash`; `exec_signer` signs the
/// executor canonical bytes. Passing different keys lets a test break a gate.
fn generic_package_value(
  package_id: &str,
  wire_signer: &SigningKey,
  exec_signer: &SigningKey,
) -> serde_json::Value {
  let name = "Generic Indexed Fix";
  let version = "1.0.0";
  let description = "A generic certified fix discovered from the local cache index.";

  // Build the value with a placeholder executor signature first, so we can
  // deserialize it into a real JfxPackage and compute the executor canonical
  // hash over the actual FixStep serialization.
  let mut value = json!({
    // ── wire format (indexer + load_verified) ──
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
    // ── executor JfxPackage fields (StepAction::Command echo; dry-run only) ──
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

/// Seed a fresh cache (tier 1 / vendor) with the given package value and return
/// (`cache`, `tempdir`). The tempdir backs the cache root (kept alive by the
/// caller so the on-disk package file survives the test).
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

/// Path to the committed JFX package fixtures (35+ real signatures). Indexing
/// the full corpus gives BM25 the statistics it needs to score a confident
/// match — a single-document index scores ~0 and never crosses the threshold.
/// The fixtures include `com.generic.dns-cache.flush`, the id the cache is
/// seeded under, so the index points at the package whose signed bytes the
/// cache returns.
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

fn dns_symptoms() -> Vec<String> {
  vec![
    "DNS not resolving".to_string(),
    "websites fail to load flush dns cache resolver stale entries".to_string(),
  ]
}

// ---------------------------------------------------------------------------
// KEYSTONE: discover -> load_verified -> execute_package_gated
// ---------------------------------------------------------------------------

#[tokio::test]
async fn keystone_generic_discover_load_verify_execute() {
  let package_id = "com.generic.dns-cache.flush";

  // One key acts as the trust root for BOTH gates (production: same KMS root).
  let signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&signer.verifying_key().to_bytes());
  let exec_pubkey: [u8; 32] = signer.verifying_key().to_bytes();

  let value = generic_package_value(package_id, &signer, &signer);
  let (cache, cache_dir) = seed_cache_and_dir(package_id, &value);

  let llm_called = Arc::new(AtomicBool::new(false));
  let router = router_over_fixtures(llm_called.clone());

  // Gates: kill-switch present (a clean temp .justfixit, so inactive) + consent
  // token enforced (constant-time) — proving the gated path, not an ungated one.
  let gates = ExecutionGates::new(
    Some(justfixit_agent::safety::kill_switch::KillSwitch::new(
      cache_dir.path(),
    )),
    ConsentGate::token("yes-please".into(), "yes-please".into()),
  );

  let outcome = fix_flow::diagnose_and_fix(
    &router,
    &cache,
    &dns_symptoms(),
    "windows",
    &TrustContext {
      trusted_key_hex: &trusted_hex,
      executor_pubkey: &exec_pubkey,
    },
    &gates,
    /* dry_run */ true,
  )
  .await
  .expect("generic flow must succeed");

  match outcome {
    FixFlowOutcome::Executed {
      fix_package_id,
      decision,
      outcome,
    } => {
      assert_eq!(fix_package_id, package_id, "discovered the indexed package");
      assert_eq!(decision.source, "jfx-index", "resolved from the JFX index");
      assert_eq!(
        outcome.package_id.to_string(),
        "00000000-0000-4000-8000-000000000003",
        "executor ran the discovered package"
      );
      // dry-run completes without rollback / failure.
      assert!(!outcome.rolled_back, "dry-run must not roll back");
    }
    FixFlowOutcome::LlmFallback { .. } => {
      panic!("indexed package must execute, not fall back to the LLM");
    }
  }

  assert!(
    !llm_called.load(Ordering::SeqCst),
    "the LLM must NOT be invoked when a certified package is discovered"
  );
}

// ---------------------------------------------------------------------------
// No index match -> LLM fallback (existing AI path unchanged).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn no_index_match_falls_back_to_llm() {
  let package_id = "com.generic.dns-cache.flush";
  let signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&signer.verifying_key().to_bytes());
  let exec_pubkey: [u8; 32] = signer.verifying_key().to_bytes();

  let value = generic_package_value(package_id, &signer, &signer);
  let (cache, _cache_dir) = seed_cache_and_dir(package_id, &value);

  // Empty index → no JFX-index match is possible → the flow MUST fall back to
  // the LLM path regardless of symptoms (deterministic, no BM25 ambiguity).
  let llm_called = Arc::new(AtomicBool::new(false));
  let corpus = CorpusBuilder::open_in_memory().expect("open corpus");
  let router = DiagnosticRouter::with_rag(
    RoutingConfig::default(),
    Box::new(NoMatchMatcher),
    Box::new(RecordingLlm {
      called: llm_called.clone(),
    }),
    None,
    Some(Box::new(SqliteRagProvider::new(corpus))),
  );

  let symptoms = vec![
    "bluetooth headphones keep disconnecting".to_string(),
    "audio stutter pairing failure".to_string(),
  ];

  let outcome = fix_flow::diagnose_and_fix(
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
  )
  .await
  .expect("flow must succeed");

  assert!(
    matches!(outcome, FixFlowOutcome::LlmFallback { .. }),
    "an unmatched problem must fall back to the LLM path"
  );
  assert!(
    llm_called.load(Ordering::SeqCst),
    "the LLM must be invoked on the fallback path"
  );
}

// ---------------------------------------------------------------------------
// Fail-closed: a cached package signed by the WRONG key is rejected at load.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wrong_key_cached_package_is_rejected_fail_closed() {
  let package_id = "com.generic.dns-cache.flush";

  // Trusted root the flow verifies against.
  let trusted_signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&trusted_signer.verifying_key().to_bytes());
  let exec_pubkey: [u8; 32] = trusted_signer.verifying_key().to_bytes();

  // Attacker key actually used to sign the wire signature on the cached file.
  let attacker = SigningKey::generate(&mut rand::rngs::OsRng);
  // Executor signature is valid (trusted) so the ONLY failing gate is the
  // load-time wire SignatureGate — proving load_verified is the trust boundary.
  let value = generic_package_value(package_id, &attacker, &trusted_signer);
  let (cache, _cache_dir) = seed_cache_and_dir(package_id, &value);

  let llm_called = Arc::new(AtomicBool::new(false));
  let router = router_over_fixtures(llm_called.clone());

  let err = fix_flow::diagnose_and_fix(
    &router,
    &cache,
    &dns_symptoms(),
    "windows",
    &TrustContext {
      trusted_key_hex: &trusted_hex,
      executor_pubkey: &exec_pubkey,
    },
    &ExecutionGates::none(),
    true,
  )
  .await
  .expect_err("a wrong-key package must be rejected");

  assert!(
    matches!(err, FixFlowError::SignatureRejected { .. }),
    "expected load-time SignatureGate rejection, got: {err:?}"
  );
}
