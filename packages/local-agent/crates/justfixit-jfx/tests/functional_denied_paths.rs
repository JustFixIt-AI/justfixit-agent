#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! FEATURE 5: Denied paths enforcement.
//!
//! Verifies that sensitive system paths are blocked by both the
//! platform-level `is_denied_path()` check and the config-driven
//! `DeniedPathsConfig` security module.

use justfixit_jfx::DeniedPathsConfig;
use justfixit_jfx::is_denied_path;

// ===================================================================
// Platform-level denied path check (mod.rs DENIED_PATHS constant)
// ===================================================================

// ---------------------------------------------------------------------------
// macOS critical paths — MUST be denied
// ---------------------------------------------------------------------------

#[test]
fn denied_root() {
  assert!(is_denied_path("/"), "/ must be denied");
}

#[test]
fn denied_system() {
  assert!(is_denied_path("/System"), "/System must be denied");
}

#[test]
fn denied_usr() {
  assert!(is_denied_path("/usr"), "/usr must be denied");
}

#[test]
fn denied_bin() {
  assert!(is_denied_path("/bin"), "/bin must be denied");
}

#[test]
fn denied_sbin() {
  assert!(is_denied_path("/sbin"), "/sbin must be denied");
}

#[test]
fn denied_etc() {
  assert!(is_denied_path("/etc"), "/etc must be denied");
}

#[test]
fn denied_library() {
  assert!(is_denied_path("/Library"), "/Library must be denied");
}

// ---------------------------------------------------------------------------
// Windows critical paths — MUST be denied
// ---------------------------------------------------------------------------

#[test]
fn denied_windows() {
  assert!(is_denied_path("C:\\Windows"), "C:\\Windows must be denied");
}

#[test]
fn denied_system32() {
  assert!(
    is_denied_path("C:\\Windows\\System32"),
    "C:\\Windows\\System32 must be denied"
  );
}

#[test]
fn denied_program_files() {
  assert!(
    is_denied_path("C:\\Program Files"),
    "C:\\Program Files must be denied"
  );
}

// ---------------------------------------------------------------------------
// Case insensitivity
// ---------------------------------------------------------------------------

#[test]
fn denied_case_insensitive_windows() {
  assert!(
    is_denied_path("c:\\windows"),
    "c:\\windows (lowercase) must be denied"
  );
}

// ---------------------------------------------------------------------------
// Safe paths — MUST be allowed
// ---------------------------------------------------------------------------

#[test]
fn allowed_tmp() {
  assert!(!is_denied_path("/tmp"), "/tmp should be allowed");
}

#[test]
fn allowed_library_caches() {
  assert!(
    !is_denied_path("~/Library/Caches"),
    "~/Library/Caches should be allowed"
  );
}

#[test]
fn allowed_user_home() {
  assert!(
    is_denied_path("/Users/alice"),
    "/Users/alice (entire home root via ~ alias) must be denied on write"
  );
  assert!(
    !is_denied_path("/Users/alice/Desktop/temp.txt"),
    "/Users/alice/Desktop/temp.txt should be allowed"
  );
}

#[test]
fn allowed_tmp_work() {
  assert!(
    !is_denied_path("/tmp/justfixit-work"),
    "/tmp/justfixit-work should be allowed"
  );
}

// ===================================================================
// Config-driven DeniedPathsConfig (security module)
// ===================================================================

// ---------------------------------------------------------------------------
// Base denied paths (write operations)
// ---------------------------------------------------------------------------

#[test]
fn config_denies_root() {
  let config = DeniedPathsConfig::default();
  assert!(config.is_denied_path("/"), "/ must be denied by config");
}

#[test]
fn config_denies_system_library() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_path("/System/Library"),
    "/System/Library must be denied by config"
  );
}

#[test]
fn config_denies_etc_shadow() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_path("/etc/shadow"),
    "/etc/shadow must be denied by config"
  );
}

#[test]
fn config_denies_etc_passwd() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_path("/etc/passwd"),
    "/etc/passwd must be denied by config"
  );
}

#[test]
fn config_denies_etc_sudoers() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_path("/etc/sudoers"),
    "/etc/sudoers must be denied by config"
  );
}

#[test]
fn config_denies_windows_sam() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_path(r"C:\Windows\System32\config\SAM"),
    "SAM hive must be denied by config"
  );
}

#[test]
fn config_denies_boot() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_path("/boot"),
    "/boot must be denied by config"
  );
}

// ---------------------------------------------------------------------------
// Read-denied paths (credential/key files)
// ---------------------------------------------------------------------------

#[test]
fn config_denies_read_ssh() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read(".ssh"),
    ".ssh must be denied for reads"
  );
}

#[test]
fn config_denies_read_gnupg() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read(".gnupg"),
    ".gnupg must be denied for reads"
  );
}

#[test]
fn config_denies_read_aws_credentials() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("~/.aws/credentials"),
    "AWS credentials must be denied for reads"
  );
}

#[test]
fn config_denies_read_keychain() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("Keychains"),
    "Keychains must be denied for reads"
  );
}

// ---------------------------------------------------------------------------
// Read-denied extensions
// ---------------------------------------------------------------------------

#[test]
fn config_denies_read_pem() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("server.pem"),
    ".pem files must be denied for reads"
  );
}

#[test]
fn config_denies_read_key() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("private.key"),
    ".key files must be denied for reads"
  );
}

#[test]
fn config_denies_read_env() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read(".env"),
    ".env files must be denied for reads"
  );
}

// ---------------------------------------------------------------------------
// Read-denied filenames
// ---------------------------------------------------------------------------

#[test]
fn config_denies_read_credentials_json() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("credentials.json"),
    "credentials.json must be denied for reads"
  );
}

#[test]
fn config_denies_read_id_rsa() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("id_rsa"),
    "id_rsa must be denied for reads"
  );
}

#[test]
fn config_denies_read_id_ed25519() {
  let config = DeniedPathsConfig::default();
  assert!(
    config.is_denied_read("id_ed25519"),
    "id_ed25519 must be denied for reads"
  );
}

// ---------------------------------------------------------------------------
// Safe reads — MUST be allowed
// ---------------------------------------------------------------------------

#[test]
fn config_allows_read_tmp() {
  let config = DeniedPathsConfig::default();
  assert!(
    !config.is_denied_read("/tmp/log.txt"),
    "/tmp/log.txt should be allowed for reads"
  );
}

#[test]
fn config_allows_read_user_docs() {
  let config = DeniedPathsConfig::default();
  assert!(
    !config.is_denied_read("/Users/alice/Documents/notes.txt"),
    "User docs should be allowed for reads"
  );
}

// ---------------------------------------------------------------------------
// TOML config loading
// ---------------------------------------------------------------------------

#[test]
fn config_loads_from_toml() {
  let toml = r#"
[denied_paths]
paths = ["/custom/blocked"]

[denied_read_paths]
paths = ["/custom/secret"]

[denied_read_patterns]
extensions = [".custom"]
filenames = ["custom_secret.txt"]
"#;
  let config = DeniedPathsConfig::from_toml(toml).unwrap();
  assert!(
    config.is_denied_path("/custom/blocked"),
    "Custom TOML path should be denied"
  );
  assert!(
    config.is_denied_read("/custom/secret"),
    "Custom TOML read path should be denied"
  );
  // Original defaults should still be present
  assert!(
    config.is_denied_path("/"),
    "/ should still be denied after TOML merge"
  );
}
