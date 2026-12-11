//! Resolves the compiled-in JFX trust anchor and refuses to produce a release
//! build that would ship the demo trust root.
//!
//! Sources, first match wins (all optional, none needs a code change):
//!   1. `JUSTFIXIT_BUILD_TRUSTED_KEY`       — the 64-hex public key itself
//!   2. `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`  — path to a file holding it
//!   3. `config/trust/jfx-production-public-key.hex` committed at the repo root
//!
//! The winner is exported to the crate as `JUSTFIXIT_RESOLVED_TRUSTED_KEY`;
//! with no winner `trust.rs` falls back to the committed demo anchor, which is
//! only acceptable for debug/test builds.
//!
//! Release gate (`PROFILE=release`): no production key, or a "production" key
//! equal to the demo anchor, fails the build — unless
//! `JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1` is set for a local, never-distributed
//! QA build, in which case `cfg(jfx_demo_anchor_allowed)` is set and the
//! runtime demo-key rejection in `trust.rs` is relaxed for that binary only.

use std::path::PathBuf;

const DEMO_KEY_REL: &str =
  "../../../../fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex";
const DEV_KEY_REL: &str = "../../../../fixtures/dev-trusted-pubkey.hex";
const RETIRED_DEV_FIXTURE_KEY_HEXES: &[&str] = &[
  "2e2995f974ae60c1ab0250e8ef8598aabd2c1293c7ed88ed8515c5a5fd092383",
  "72f8a0433dbc8c6603d87b3bc85fcc38fb1fba1dc76d9ab944ca77dc3a30dc00",
  "e15313af7da27bdb32b05cc11fb125c0c4380878541bacb942509b7e6791bfa5",
  "b3d3c0a91c008ea2ade8bd81844e89b58df69ba5e64c656d803c51b1eb1170a7",
  "23515ed0e6361dc8f30259d50ae6818534a6f1166f92fdb91b7d7db7b1a50c85",
  "68cdbbbb03cbfa106280766b1be667b65ba845d01c8a42b9901a34d00048f9f4",
];
const COMMITTED_PROD_KEY_REL: &str = "../../../../config/trust/jfx-production-public-key.hex";

fn is_hex64(s: &str) -> bool {
  s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn main() {
  println!("cargo::rustc-check-cfg=cfg(jfx_demo_anchor_allowed)");
  for var in [
    "JUSTFIXIT_BUILD_TRUSTED_KEY",
    "JUSTFIXIT_BUILD_TRUSTED_KEY_FILE",
    "JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR",
  ] {
    println!("cargo::rerun-if-env-changed={var}");
  }

  let manifest_dir =
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
  let demo_path = manifest_dir.join(DEMO_KEY_REL);
  let dev_path = manifest_dir.join(DEV_KEY_REL);
  let committed_path = manifest_dir.join(COMMITTED_PROD_KEY_REL);
  println!("cargo::rerun-if-changed={}", demo_path.display());
  println!("cargo::rerun-if-changed={}", dev_path.display());
  println!("cargo::rerun-if-changed={}", committed_path.display());

  let demo = std::fs::read_to_string(&demo_path)
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  let dev_fixture = std::fs::read_to_string(&dev_path).map_or_else(
    |_| RETIRED_DEV_FIXTURE_KEY_HEXES[0].to_string(),
    |s| s.trim().to_ascii_lowercase(),
  );

  let from_env = std::env::var("JUSTFIXIT_BUILD_TRUSTED_KEY")
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .map(|k| (k, "JUSTFIXIT_BUILD_TRUSTED_KEY".to_string()));
  let from_file = || {
    std::env::var("JUSTFIXIT_BUILD_TRUSTED_KEY_FILE")
      .ok()
      .filter(|p| !p.trim().is_empty())
      .map(|p| {
        println!("cargo::rerun-if-changed={p}");
        let key = std::fs::read_to_string(&p)
          .unwrap_or_else(|e| panic!("JUSTFIXIT_BUILD_TRUSTED_KEY_FILE={p}: {e}"));
        (
          key.trim().to_string(),
          format!("JUSTFIXIT_BUILD_TRUSTED_KEY_FILE ({p})"),
        )
      })
  };
  let from_committed = || {
    std::fs::read_to_string(&committed_path)
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty())
      .map(|k| (k, committed_path.display().to_string()))
  };

  let resolved = from_env.or_else(from_file).or_else(from_committed);

  if let Some((key, source)) = &resolved {
    assert!(
      is_hex64(key),
      "JFX trust anchor from {source} must be exactly 64 hex chars (32-byte Ed25519 public key)"
    );
    println!("cargo::rustc-env=JUSTFIXIT_RESOLVED_TRUSTED_KEY={key}");
  }

  let is_release = std::env::var("PROFILE").is_ok_and(|p| p == "release");
  let ships_demo = match &resolved {
    None => true,
    // A repeated single digit ("000…0", "aaa…a") is a placeholder, not a key.
    Some((key, _)) => {
      let k = key.to_ascii_lowercase();
      k == demo
        || k == dev_fixture
        || RETIRED_DEV_FIXTURE_KEY_HEXES.contains(&k.as_str())
        || k
          .chars()
          .next()
          .is_some_and(|first| k.chars().all(|c| c == first))
    }
  };
  let allow_demo =
    std::env::var("JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR").is_ok_and(|v| v.trim() == "1");

  if is_release && ships_demo {
    if allow_demo {
      println!("cargo::rustc-cfg=jfx_demo_anchor_allowed");
      println!(
        "cargo::warning=JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1: this release build trusts the DEMO JFX key. Local QA only — never publish it."
      );
    } else {
      panic!(
        "\n\nRefusing to build a release with the demo JFX trust anchor.\n\
         Provide the production Ed25519 public key (64 hex) via one of:\n\
         \x20 JUSTFIXIT_BUILD_TRUSTED_KEY=<hex>\n\
         \x20 JUSTFIXIT_BUILD_TRUSTED_KEY_FILE=<path to .hex>\n\
         \x20 commit config/trust/jfx-production-public-key.hex\n\
         For a local, never-distributed QA build only: JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1\n\
         (see docs/public/SETUP.md, section 5)\n"
      );
    }
  }
}
