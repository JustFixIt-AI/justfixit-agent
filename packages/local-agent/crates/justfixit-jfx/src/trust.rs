//! Trust-anchor resolution — the single source of truth for the trusted
//! Ed25519 public key that gates every JFX package (pick-list #6, Phases 1–2
//! of docs/plans/2026-07-02-trust-anchor-provisioning.md).
//!
//! Precedence: **env override > (Phase 3: signed remote config) > compiled-in
//! default > fail-closed.** The anchor is a build/release-time constant for a
//! given channel, not user config: it ships with the app so a fresh install
//! can verify certified fixes with zero manual setup, is overridable by
//! [`TRUSTED_KEY_ENV_VAR`] for dev/test, and (Phase 3, planned) by signed
//! remote config for rotation. `None` — the fail-closed backstop — is only
//! possible if every source is absent, which cannot happen in a normal build
//! because the default is baked in at compile time.

/// Environment variable that overrides the compiled-in trust anchor
/// (dev/test). Highest precedence.
pub const TRUSTED_KEY_ENV_VAR: &str = "JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX";

/// Compiled-in channel trust anchor, raw (may carry surrounding whitespace —
/// use [`default_trusted_key_hex`] for the trimmed value).
///
/// `build.rs` resolves the production anchor (first of: env
/// `JUSTFIXIT_BUILD_TRUSTED_KEY`, env `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`, the
/// committed `config/trust/jfx-production-public-key.hex`) and exports it as
/// `JUSTFIXIT_RESOLVED_TRUSTED_KEY`. Without one, the committed demo anchor
/// (`fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex`) is
/// baked in so dev/test builds verify demo-signed packages out of the box —
/// and `build.rs` refuses to produce a RELEASE build in that state.
const DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW: &str = match option_env!("JUSTFIXIT_RESOLVED_TRUSTED_KEY")
{
  Some(key) => key,
  None => DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW,
};

/// The committed demo anchor. Never a valid trust root for a release build.
const DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW: &str =
  include_str!("../../../../../fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex");

/// The committed fixture dev public key (`fixtures/dev-trusted-pubkey.hex`).
/// Never a valid trust root for a release build (#189).
const DEV_FIXTURE_PUBLIC_KEY_HEX_RAW: &str =
  include_str!("../../../../../fixtures/dev-trusted-pubkey.hex");

/// Historical retired dev fixture public keys (always rejected in release builds
/// even after dev fixture key rotation).
const RETIRED_DEV_FIXTURE_PUBLIC_KEYS: &[&str] = &[
  "2e2995f974ae60c1ab0250e8ef8598aabd2c1293c7ed88ed8515c5a5fd092383",
  "72f8a0433dbc8c6603d87b3bc85fcc38fb1fba1dc76d9ab944ca77dc3a30dc00",
  "e15313af7da27bdb32b05cc11fb125c0c4380878541bacb942509b7e6791bfa5",
  "b3d3c0a91c008ea2ade8bd81844e89b58df69ba5e64c656d803c51b1eb1170a7",
];

/// Return `true` for keys that must never verify anything in a release build.
///
/// Matches the committed demo anchor, the committed `fixtures/dev-trusted-pubkey.hex`
/// key (plus any retired dev keys), and degenerate placeholders (a single repeated
/// hex digit such as all-zeros).
pub fn is_demo_or_placeholder_key(key_hex: &str) -> bool {
  let key = key_hex.trim().to_ascii_lowercase();
  if key == DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim().to_ascii_lowercase()
    || key == DEV_FIXTURE_PUBLIC_KEY_HEX_RAW.trim().to_ascii_lowercase()
    || RETIRED_DEV_FIXTURE_PUBLIC_KEYS.contains(&key.as_str())
  {
    return true;
  }
  let mut chars = key.chars();
  match chars.next() {
    Some(first) => chars.all(|c| c == first),
    None => true,
  }
}

/// Whether this binary may trust demo/placeholder keys: always in debug/test
/// builds; in release builds only when `build.rs` was given the explicit local
/// QA opt-in (`JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1`).
const fn demo_keys_permitted() -> bool {
  cfg!(debug_assertions) || cfg!(jfx_demo_anchor_allowed)
}

/// Apply the release-build demo-key policy to a resolved key.
fn enforce_release_policy(key: String) -> Option<String> {
  if !demo_keys_permitted() && is_demo_or_placeholder_key(&key) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
      tracing::warn!(
        "JFX trust anchor is the demo/placeholder key; release builds refuse it — \
         no certified fix will verify until a production key is configured"
      );
    });
    return None;
  }
  Some(key)
}

/// Length of `bytes` after dropping trailing `\n`/`\r` bytes (const-evaluable
/// — the fixture file, like most text files, ends with a trailing newline).
const fn trimmed_end_len(bytes: &[u8]) -> usize {
  let mut len = bytes.len();
  while len > 0 && (bytes[len - 1] == b'\n' || bytes[len - 1] == b'\r') {
    len -= 1;
  }
  len
}

/// Returns `true` iff `s`, after trimming a single trailing newline/carriage
/// return, is exactly 64 ASCII hex characters (a 32-byte Ed25519 public key
/// encoded as hex). Const-evaluable so it can gate a compile-time assertion
/// on [`DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW`] below.
const fn is_valid_hex_64(s: &str) -> bool {
  let bytes = s.as_bytes();
  let len = trimmed_end_len(bytes);
  if len != 64 {
    return false;
  }
  let mut i = 0;
  while i < len {
    if !bytes[i].is_ascii_hexdigit() {
      return false;
    }
    i += 1;
  }
  true
}

/// Compile-time guarantee: the compiled-in trust anchor (the key `build.rs`
/// resolved, or the demo fixture when it resolved none) is exactly a
/// 64-char hex string once a trailing newline is trimmed. A malformed value —
/// wrong length, non-hex characters, CI injecting garbage, a corrupted
/// fixture — fails `cargo build` outright instead of silently compiling into
/// a binary that fail-closed-rejects every JFX package for the whole channel.
const _: () = assert!(
  is_valid_hex_64(DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW),
  "compiled-in JFX trust anchor must be exactly 64 ASCII hex chars (32-byte \
   Ed25519 key, after trimming a trailing newline) — check \
   JUSTFIXIT_BUILD_TRUSTED_KEY[_FILE], config/trust/, or the demo fixture"
);

/// The compiled-in trust anchor, trimmed to the bare 64-char hex value.
pub fn default_trusted_key_hex() -> &'static str {
  DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW.trim()
}

/// Resolve the trusted Ed25519 public key (64-char hex) for JFX signature
/// verification.
///
/// Precedence:
/// - In debug/test builds: [`TRUSTED_KEY_ENV_VAR`] (trimmed, non-empty) → compiled-in default.
/// - In release builds (#189): [`TRUSTED_KEY_ENV_VAR`] is ignored (logged at warn if set)
///   so an unprivileged local process cannot substitute an attacker-controlled Ed25519 key;
///   only the compiled-in production trust anchor is honored.
///
/// Returns `None` only if every source is absent/blank or rejected by release policy.
///
/// This resolves the *key value* only — the algorithm (Ed25519) is fixed and
/// never selected from package data.
pub fn resolve_trusted_key() -> Option<String> {
  #[cfg(any(debug_assertions, test))]
  {
    if let Ok(value) = std::env::var(TRUSTED_KEY_ENV_VAR) {
      let value = value.trim();
      if !value.is_empty() {
        return enforce_release_policy(value.to_string());
      }
    }
  }
  #[cfg(not(any(debug_assertions, test)))]
  {
    if std::env::var_os(TRUSTED_KEY_ENV_VAR).is_some() {
      static WARNED_ENV: std::sync::Once = std::sync::Once::new();
      WARNED_ENV.call_once(|| {
        tracing::warn!(
          env_var = TRUSTED_KEY_ENV_VAR,
          "ignoring runtime JFX trust-anchor env override in release build"
        );
      });
    }
  }

  // Phase 3 (planned): consult signed remote config here, endorsed by the
  // compiled-in key or shipped in a signed binary update.

  let default = default_trusted_key_hex();
  if default.is_empty() {
    None
  } else {
    enforce_release_policy(default.to_string())
  }
}

#[cfg(test)]
// Locally allow `unsafe` (workspace denies it): `std::env::set_var`/`remove_var`
// are `unsafe` in edition 2024. Mutation is test-only and serialized by ENV_LOCK.
#[allow(unsafe_code)]
mod tests {
  use super::*;
  use std::sync::Mutex;

  /// Serializes the env-mutating tests in this module — `std::env::set_var` /
  /// `remove_var` are process-global and would otherwise race under the
  /// parallel test harness.
  static ENV_LOCK: Mutex<()> = Mutex::new(());

  fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
  }

  #[test]
  fn compiled_default_is_a_valid_32_byte_hex_key() {
    let key = default_trusted_key_hex();
    assert_eq!(key.len(), 64, "trust anchor must be 32-byte hex (64 chars)");
    assert!(
      key.chars().all(|c| c.is_ascii_hexdigit()),
      "trust anchor must be pure hex, got: {key}"
    );
  }

  #[test]
  fn resolver_returns_compiled_default_when_env_unset() {
    let _guard = lock_env();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(default_trusted_key_hex()),
      "with no env override the compiled-in default must win (fresh-install path)"
    );
  }

  #[test]
  fn resolver_env_override_wins_over_compiled_default() {
    let _guard = lock_env();
    let override_key = "ab".repeat(32);
    assert_ne!(override_key, default_trusted_key_hex());
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, format!("  {override_key}\n")) };
    let resolved = resolve_trusted_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolved.as_deref(),
      Some(override_key.as_str()),
      "env override must take precedence (and be trimmed)"
    );
  }

  #[test]
  fn resolver_blank_env_falls_back_to_compiled_default() {
    let _guard = lock_env();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, "   ") };
    let resolved = resolve_trusted_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolved.as_deref(),
      Some(default_trusted_key_hex()),
      "a blank env value counts as unset"
    );
  }

  #[test]
  fn compiled_default_matches_committed_demo_anchor_when_not_injected() {
    // When build.rs resolves no production key, the default must be
    // exactly the committed demo anchor (rotation = edit that one file).
    if option_env!("JUSTFIXIT_RESOLVED_TRUSTED_KEY").is_none() {
      let committed = include_str!(
        "../../../../../fixtures/structured/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex"
      );
      assert_eq!(default_trusted_key_hex(), committed.trim());
    }
  }

  #[test]
  fn demo_and_placeholder_keys_are_recognised() {
    assert!(is_demo_or_placeholder_key(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW));
    assert!(is_demo_or_placeholder_key(
      &DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.to_uppercase()
    ));
    assert!(is_demo_or_placeholder_key(DEV_FIXTURE_PUBLIC_KEY_HEX_RAW));
    assert!(is_demo_or_placeholder_key(
      &DEV_FIXTURE_PUBLIC_KEY_HEX_RAW.to_uppercase()
    ));
    for retired in RETIRED_DEV_FIXTURE_PUBLIC_KEYS {
      assert!(is_demo_or_placeholder_key(retired));
      assert!(is_demo_or_placeholder_key(&retired.to_uppercase()));
    }
    assert!(is_demo_or_placeholder_key(&"0".repeat(64)));
    assert!(is_demo_or_placeholder_key(""));
    assert!(!is_demo_or_placeholder_key(&"ab".repeat(32)));
  }

  #[test]
  fn debug_builds_still_accept_the_demo_anchor() {
    // Tests run with debug_assertions; the release refusal is exercised by
    // build.rs (compile-time) and `enforce_release_policy` (runtime).
    assert!(demo_keys_permitted());
    assert_eq!(
      enforce_release_policy(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim().to_string()).as_deref(),
      Some(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim())
    );
  }
}
