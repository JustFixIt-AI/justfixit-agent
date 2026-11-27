//! Denied paths security module.
//!
//! Loads deny-lists from TOML config or embedded defaults.
//! Prevents JFX operations from accessing sensitive system paths,
//! credential files, and private keys.

use std::path::Path;

#[derive(Debug, Clone)]
pub struct DeniedPathsConfig {
  pub denied_paths: Vec<String>,
  pub denied_read_paths: Vec<String>,
  pub denied_read_extensions: Vec<String>,
  pub denied_read_filenames: Vec<String>,
}

impl Default for DeniedPathsConfig {
  fn default() -> Self {
    Self {
      denied_paths: vec![
        "/".into(),
        "/System".into(),
        "/usr".into(),
        "/bin".into(),
        "/sbin".into(),
        "/Library/Apple".into(),
        "/var/db".into(),
        "/etc/shadow".into(),
        "/etc/passwd".into(),
        "/etc/sudoers".into(),
        "/boot".into(),
        "/boot/grub".into(),
        "/boot/efi".into(),
        "/System/Library".into(),
        r"C:\Windows".into(),
        r"C:\Program Files".into(),
        r"C:\Windows\System32\config\SAM".into(),
        r"C:\Windows\System32\config\SYSTEM".into(),
        r"C:\Windows\System32\config\SECURITY".into(),
        r"C:\bootmgr".into(),
        r"C:\Boot".into(),
      ],
      denied_read_paths: vec![
        ".ssh".into(),
        ".gnupg".into(),
        "Keychain".into(),
        "Keychains".into(),
        ".aws".into(),
        ".azure".into(),
        ".gcloud".into(),
        "~/.ssh".into(),
        "/root/.ssh".into(),
        "~/.gnupg".into(),
        "~/.aws/credentials".into(),
        "~/.aws/config".into(),
        "~/.config/gcloud".into(),
        "~/.kube/config".into(),
        "~/.docker/config.json".into(),
        "~/Library/Keychains".into(),
        "/Library/Keychains".into(),
        r"C:\Users\*\AppData\Local\Microsoft\Credentials".into(),
        r"C:\Users\*\AppData\Roaming\Microsoft\Credentials".into(),
        r"C:\Users\*\.ssh".into(),
        r"C:\Users\*\.aws\credentials".into(),
      ],
      denied_read_extensions: vec![
        ".pem".into(),
        ".key".into(),
        ".p12".into(),
        ".pfx".into(),
        ".jks".into(),
        ".keystore".into(),
        ".keychain".into(),
        ".keychain-db".into(),
        ".env".into(),
      ],
      denied_read_filenames: vec![
        ".env".into(),
        "credentials.json".into(),
        "id_rsa".into(),
        "id_ed25519".into(),
        "id_ecdsa".into(),
        "id_dsa".into(),
        "service-account.json".into(),
        ".netrc".into(),
        ".npmrc".into(),
        ".pypirc".into(),
      ],
    }
  }
}

impl DeniedPathsConfig {
  /// Load config from a TOML file, falling back to defaults for missing sections.
  pub fn from_toml(content: &str) -> Result<Self, toml::de::Error> {
    let raw: toml::Value = content.parse()?;
    let mut config = Self::default();

    if let Some(dp) = raw.get("denied_paths").and_then(|v| v.get("paths")) {
      if let Some(arr) = dp.as_array() {
        let mut paths: Vec<String> = config.denied_paths.clone();
        for v in arr {
          if let Some(s) = v.as_str() {
            if !paths.contains(&s.to_string()) {
              paths.push(s.to_string());
            }
          }
        }
        config.denied_paths = paths;
      }
    }

    if let Some(drp) = raw.get("denied_read_paths").and_then(|v| v.get("paths")) {
      if let Some(arr) = drp.as_array() {
        let mut paths = config.denied_read_paths.clone();
        for v in arr {
          if let Some(s) = v.as_str() {
            if !paths.contains(&s.to_string()) {
              paths.push(s.to_string());
            }
          }
        }
        config.denied_read_paths = paths;
      }
    }

    if let Some(drpat) = raw.get("denied_read_patterns") {
      if let Some(exts) = drpat.get("extensions").and_then(|v| v.as_array()) {
        let mut extensions = config.denied_read_extensions.clone();
        for v in exts {
          if let Some(s) = v.as_str() {
            if !extensions.contains(&s.to_string()) {
              extensions.push(s.to_string());
            }
          }
        }
        config.denied_read_extensions = extensions;
      }
      if let Some(fns) = drpat.get("filenames").and_then(|v| v.as_array()) {
        let mut filenames = config.denied_read_filenames.clone();
        for v in fns {
          if let Some(s) = v.as_str() {
            if !filenames.contains(&s.to_string()) {
              filenames.push(s.to_string());
            }
          }
        }
        config.denied_read_filenames = filenames;
      }
    }

    Ok(config)
  }

  /// Load from the standard config file path, falling back to defaults.
  pub fn load() -> Self {
    let config_path = Path::new(env!("CARGO_MANIFEST_DIR"))
      .join("config")
      .join("security_policy.toml");

    if let Ok(content) = std::fs::read_to_string(&config_path) {
      Self::from_toml(&content).unwrap_or_default()
    } else {
      Self::default()
    }
  }

  /// Check if a path is on the base deny list (applies to all operations).
  /// Resolves `..` segments lexically and follows symlinks when the path exists on disk.
  pub fn is_denied_path(&self, path: &str) -> bool {
    let normalized = normalize_path(path);
    for denied in &self.denied_paths {
      let denied_norm = normalize_path(denied);
      if path_matches(&normalized, &denied_norm) {
        return true;
      }
    }

    // If the path exists, resolve symlinks and re-check
    if let Some(resolved) = resolve_symlinks_if_exists(path) {
      let resolved_norm = normalize_path(&resolved);
      if resolved_norm != normalized {
        for denied in &self.denied_paths {
          let denied_norm = normalize_path(denied);
          if path_matches(&resolved_norm, &denied_norm) {
            return true;
          }
        }
      }
    }

    false
  }

  /// Check if a path is denied for read operations.
  /// This includes both base denied paths AND read-specific deny patterns.
  /// Resolves symlinks when the path exists on disk.
  pub fn is_denied_read(&self, path: &str) -> bool {
    if self.is_denied_path(path) {
      return true;
    }

    let normalized = normalize_path(path);

    if self.check_read_deny_patterns(&normalized) {
      return true;
    }

    // If the path exists, resolve symlinks and re-check read patterns
    if let Some(resolved) = resolve_symlinks_if_exists(path) {
      let resolved_norm = normalize_path(&resolved);
      if resolved_norm != normalized {
        if self.check_read_deny_patterns(&resolved_norm) {
          return true;
        }
      }
    }

    false
  }

  /// Internal helper: check read-specific deny patterns against a normalized path.
  fn check_read_deny_patterns(&self, normalized: &str) -> bool {
    for denied in &self.denied_read_paths {
      let denied_norm = normalize_path(denied);
      if path_matches(normalized, &denied_norm) {
        return true;
      }
    }

    let filename = extract_filename(normalized);
    if !filename.is_empty() {
      for ext in &self.denied_read_extensions {
        if filename.ends_with(&ext.to_lowercase()) {
          return true;
        }
      }

      for denied_fn in &self.denied_read_filenames {
        if filename == denied_fn.to_lowercase() {
          return true;
        }
      }
    }

    false
  }

  /// Check if an operation string references any denied path.
  /// Extracts path-like tokens from the operation.
  pub fn operation_references_denied_path(&self, operation: &str) -> bool {
    for token in extract_path_tokens(operation) {
      if self.is_denied_path(&token) {
        return true;
      }
    }
    false
  }

  /// Check if an operation references denied read paths.
  pub fn operation_references_denied_read(&self, operation: &str) -> bool {
    for token in extract_path_tokens(operation) {
      if self.is_denied_read(&token) {
        return true;
      }
    }
    false
  }
}

/// Errors from path validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathValidationError {
  #[error("path contains non-ASCII characters: {0}")]
  NonAsciiPath(String),
  #[error("path exceeds maximum length of {max} characters")]
  PathTooLong { max: usize },
}

/// Maximum allowed path length (matches Linux PATH_MAX).
pub const MAX_PATH_LENGTH: usize = 4096;

/// Validate that a path contains only ASCII characters.
/// Non-ASCII paths are rejected to prevent Unicode homoglyph attacks.
pub fn validate_path_ascii(path: &str) -> Result<(), PathValidationError> {
  if !path.is_ascii() {
    return Err(PathValidationError::NonAsciiPath(path.to_string()));
  }
  Ok(())
}

/// Validate path length.
pub const fn validate_path_length(path: &str) -> Result<(), PathValidationError> {
  if path.len() > MAX_PATH_LENGTH {
    return Err(PathValidationError::PathTooLong {
      max: MAX_PATH_LENGTH,
    });
  }
  Ok(())
}

fn normalize_path(path: &str) -> String {
  let trimmed = path.trim().trim_end_matches('/').trim_end_matches('\\');
  if trimmed.is_empty() && (path.trim() == "/" || path.trim() == "\\") {
    return "/".to_string();
  }
  let with_forward_slashes = trimmed.replace('\\', "/");
  let resolved = resolve_dot_segments(&with_forward_slashes);
  let result = resolved.trim_end_matches('/').to_lowercase();
  if result.is_empty() && !with_forward_slashes.is_empty() {
    return "/".to_string();
  }
  result
}

/// Iteratively resolve `.` and `..` segments in a path without touching the filesystem.
/// Works like RFC 3986 remove_dot_segments — purely lexical resolution.
fn resolve_dot_segments(path: &str) -> String {
  let mut segments: Vec<&str> = Vec::new();
  let is_absolute = path.starts_with('/');

  // Detect Windows drive prefix like "c:"
  let (prefix, path_part) = if path.len() >= 2 && path.as_bytes()[1] == b':' {
    (&path[..2], &path[2..])
  } else {
    ("", path)
  };

  for segment in path_part.split('/') {
    match segment {
      "" | "." => {}
      ".." => {
        segments.pop();
      }
      s => segments.push(s),
    }
  }

  let joined = segments.join("/");
  if !prefix.is_empty() {
    if joined.is_empty() {
      format!("{prefix}/")
    } else {
      format!("{prefix}/{joined}")
    }
  } else if is_absolute {
    format!("/{joined}")
  } else {
    joined
  }
}

/// Attempt to resolve symlinks for a path if it exists on the filesystem.
/// Returns `Some(resolved_path)` if the path is a symlink or can be canonicalized,
/// `None` if the path doesn't exist (e.g., target of FILE_WRITE for new files).
fn resolve_symlinks_if_exists(path: &str) -> Option<String> {
  let p = Path::new(path.trim());

  // First try canonicalize (resolves all components including symlinks).
  // This works when the target exists.
  if let Ok(resolved) = std::fs::canonicalize(p) {
    return Some(resolved.to_string_lossy().to_string());
  }

  // If canonicalize fails (target doesn't exist), try read_link directly.
  // This catches symlinks to non-existent targets like /etc/shadow on macOS.
  if let Ok(target) = std::fs::read_link(p) {
    return Some(target.to_string_lossy().to_string());
  }

  None
}

fn extract_filename(normalized_path: &str) -> String {
  normalized_path.rsplit('/').next().unwrap_or("").to_string()
}

/// Match a path against a deny pattern.
/// Supports:
/// - Exact match (after normalization)
/// - Prefix match (path starts with denied + /)
/// - Wildcard (*) matching in patterns
/// - Component matching (e.g. ".ssh" matches any path containing "/.ssh")
fn path_matches(path: &str, pattern: &str) -> bool {
  if path == pattern {
    return true;
  }

  if pattern == "/" && path == "/" {
    return true;
  }

  if pattern.contains('*') {
    return wildcard_match(path, pattern);
  }

  if path.starts_with(pattern) && path[pattern.len()..].starts_with('/') {
    return true;
  }

  if !pattern.starts_with('/') && !pattern.starts_with("c:") && !pattern.starts_with('~') {
    let component = format!("/{pattern}");
    if path.contains(&component) {
      return true;
    }
    if path.ends_with(&format!("/{pattern}")) {
      return true;
    }
  }

  false
}

/// Wildcard matching using the `globset` crate (standard Rust glob library).
fn wildcard_match(text: &str, pattern: &str) -> bool {
  match globset::GlobBuilder::new(pattern)
    .case_insensitive(true)
    .literal_separator(false)
    .build()
  {
    Ok(glob) => glob.compile_matcher().is_match(text),
    Err(_) => false,
  }
}

/// Extract path-like tokens from an operation string.
/// Looks for quoted strings and tokens starting with / or drive letters.
pub fn extract_path_tokens(operation: &str) -> Vec<String> {
  let mut tokens = Vec::new();
  let chars: Vec<char> = operation.chars().collect();
  let mut i = 0;

  while i < chars.len() {
    if chars[i] == '\'' || chars[i] == '"' {
      let quote = chars[i];
      i += 1;
      let start = i;
      while i < chars.len() && chars[i] != quote {
        i += 1;
      }
      if i > start {
        let token: String = chars[start..i].iter().collect();
        tokens.push(token);
      }
      if i < chars.len() {
        i += 1;
      }
    } else if chars[i] == '/'
      || (i + 2 < chars.len() && chars[i + 1] == ':' && chars[i + 2] == '\\')
    {
      let start = i;
      while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '\'' && chars[i] != '"' {
        i += 1;
      }
      let token: String = chars[start..i].iter().collect();
      tokens.push(token);
    } else {
      i += 1;
    }
  }

  tokens
}

#[cfg(test)]
mod tests {
  use super::*;

  fn config() -> DeniedPathsConfig {
    DeniedPathsConfig::default()
  }

  // ─── is_denied_path tests ────────────────────────────────────

  #[test]
  fn jfx_security_root_path_denied() {
    assert!(config().is_denied_path("/"));
  }

  #[test]
  fn jfx_security_system_path_denied() {
    assert!(config().is_denied_path("/System"));
  }

  #[test]
  fn jfx_security_system_subpath_denied() {
    assert!(config().is_denied_path("/System/Library/Extensions"));
  }

  #[test]
  fn jfx_security_usr_denied() {
    assert!(config().is_denied_path("/usr"));
  }

  #[test]
  fn jfx_security_bin_denied() {
    assert!(config().is_denied_path("/bin"));
  }

  #[test]
  fn jfx_security_sbin_denied() {
    assert!(config().is_denied_path("/sbin"));
  }

  #[test]
  fn jfx_security_library_apple_denied() {
    assert!(config().is_denied_path("/Library/Apple"));
  }

  #[test]
  fn jfx_security_var_db_denied() {
    assert!(config().is_denied_path("/var/db"));
  }

  #[test]
  fn jfx_security_windows_denied() {
    assert!(config().is_denied_path(r"C:\Windows"));
  }

  #[test]
  fn jfx_security_program_files_denied() {
    assert!(config().is_denied_path(r"C:\Program Files"));
  }

  #[test]
  fn jfx_security_windows_subpath_denied() {
    assert!(config().is_denied_path(r"C:\Windows\System32\drivers"));
  }

  #[test]
  fn jfx_security_safe_path_allowed() {
    assert!(!config().is_denied_path("/tmp/fixme.txt"));
  }

  #[test]
  fn jfx_security_user_home_allowed() {
    assert!(!config().is_denied_path("/Users/alice/Desktop/file.txt"));
  }

  #[test]
  fn jfx_security_library_prefs_allowed() {
    assert!(!config().is_denied_path(
      "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"
    ));
  }

  #[test]
  fn jfx_security_etc_shadow_denied() {
    assert!(config().is_denied_path("/etc/shadow"));
  }

  #[test]
  fn jfx_security_boot_denied() {
    assert!(config().is_denied_path("/boot"));
  }

  // ─── is_denied_read tests ────────────────────────────────────

  #[test]
  fn jfx_security_read_ssh_denied() {
    assert!(config().is_denied_read("/home/user/.ssh/id_rsa"));
  }

  #[test]
  fn jfx_security_read_gnupg_denied() {
    assert!(config().is_denied_read("/home/user/.gnupg/trustdb.gpg"));
  }

  #[test]
  fn jfx_security_read_keychain_denied() {
    assert!(config().is_denied_read("/Users/alice/Library/Keychains/login.keychain-db"));
  }

  #[test]
  fn jfx_security_read_aws_denied() {
    assert!(config().is_denied_read("/home/user/.aws/credentials"));
  }

  #[test]
  fn jfx_security_read_gcloud_denied() {
    assert!(config().is_denied_read("/home/user/.gcloud/config"));
  }

  #[test]
  fn jfx_security_read_pem_extension_denied() {
    assert!(config().is_denied_read("/tmp/server.pem"));
  }

  #[test]
  fn jfx_security_read_key_extension_denied() {
    assert!(config().is_denied_read("/tmp/private.key"));
  }

  #[test]
  fn jfx_security_read_p12_extension_denied() {
    assert!(config().is_denied_read("/tmp/cert.p12"));
  }

  #[test]
  fn jfx_security_read_pfx_extension_denied() {
    assert!(config().is_denied_read("/tmp/cert.pfx"));
  }

  #[test]
  fn jfx_security_read_jks_extension_denied() {
    assert!(config().is_denied_read("/tmp/keystore.jks"));
  }

  #[test]
  fn jfx_security_read_keystore_extension_denied() {
    assert!(config().is_denied_read("/tmp/my.keystore"));
  }

  #[test]
  fn jfx_security_read_env_filename_denied() {
    assert!(config().is_denied_read("/app/.env"));
  }

  #[test]
  fn jfx_security_read_credentials_json_denied() {
    assert!(config().is_denied_read("/tmp/credentials.json"));
  }

  #[test]
  fn jfx_security_read_id_rsa_denied() {
    assert!(config().is_denied_read("/tmp/id_rsa"));
  }

  #[test]
  fn jfx_security_read_id_ed25519_denied() {
    assert!(config().is_denied_read("/tmp/id_ed25519"));
  }

  #[test]
  fn jfx_security_read_netrc_denied() {
    assert!(config().is_denied_read("/home/user/.netrc"));
  }

  #[test]
  fn jfx_security_read_normal_file_allowed() {
    assert!(!config().is_denied_read("/tmp/safe_file.txt"));
  }

  #[test]
  fn jfx_security_read_log_file_allowed() {
    assert!(!config().is_denied_read("/var/log/system.log"));
  }

  // ─── Wildcard and edge cases ─────────────────────────────────

  #[test]
  fn jfx_security_windows_wildcard_match() {
    assert!(config().is_denied_read(r"C:\Users\Admin\AppData\Local\Microsoft\Credentials"));
  }

  #[test]
  fn jfx_security_case_insensitive_windows() {
    assert!(config().is_denied_path(r"c:\windows\system32"));
  }

  #[test]
  fn jfx_security_trailing_slash_ignored() {
    assert!(config().is_denied_path("/System/"));
  }

  #[test]
  fn jfx_security_unicode_path_allowed() {
    assert!(!config().is_denied_path("/Users/用户/Desktop/文件.txt"));
  }

  #[test]
  fn jfx_security_very_long_path_handled() {
    let long_path = format!("/tmp/{}", "a".repeat(1000));
    assert!(!config().is_denied_path(&long_path));
  }

  #[test]
  fn jfx_security_empty_path_not_denied() {
    assert!(!config().is_denied_path(""));
  }

  // ─── Operation string scanning ──────────────────────────────

  #[test]
  fn jfx_security_operation_delete_root_denied() {
    assert!(config().operation_references_denied_path("DELETE_FILE '/'"));
  }

  #[test]
  fn jfx_security_operation_copy_to_system_denied() {
    assert!(config().operation_references_denied_path("COPY_FILE '/tmp/x' '/System/test'"));
  }

  #[test]
  fn jfx_security_operation_safe_copy_allowed() {
    assert!(
      !config()
        .operation_references_denied_path("COPY_FILE '/tmp/a' '/Library/Preferences/test.plist'")
    );
  }

  #[test]
  fn jfx_security_operation_read_ssh_denied() {
    assert!(
      config().operation_references_denied_read("READ_FILE_CONTENT '/home/user/.ssh/id_rsa'")
    );
  }

  // ─── TOML loading ───────────────────────────────────────────

  #[test]
  fn jfx_security_toml_loads_defaults_on_empty() {
    let config = DeniedPathsConfig::from_toml("").unwrap();
    assert!(!config.denied_paths.is_empty());
  }

  #[test]
  fn jfx_security_toml_merges_custom_paths() {
    let toml = r#"
[denied_paths]
paths = ["/custom/deny"]
"#;
    let config = DeniedPathsConfig::from_toml(toml).unwrap();
    assert!(config.is_denied_path("/custom/deny"));
    assert!(config.is_denied_path("/System"));
  }

  #[test]
  fn jfx_security_toml_merges_read_patterns() {
    let toml = r#"
[denied_read_patterns]
extensions = [".secret"]
filenames = ["master.key"]
"#;
    let config = DeniedPathsConfig::from_toml(toml).unwrap();
    assert!(config.is_denied_read("/tmp/data.secret"));
    assert!(config.is_denied_read("/tmp/master.key"));
    assert!(config.is_denied_read("/tmp/server.pem"));
  }

  #[test]
  fn jfx_security_azure_denied_read() {
    assert!(config().is_denied_read("/home/user/.azure/credentials"));
  }

  // ─── extract_path_tokens ────────────────────────────────────

  #[test]
  fn jfx_security_extract_quoted_paths() {
    let tokens = extract_path_tokens("COPY_FILE '/src/a' '/dst/b'");
    assert_eq!(tokens, vec!["/src/a", "/dst/b"]);
  }

  #[test]
  fn jfx_security_extract_unquoted_paths() {
    let tokens = extract_path_tokens("DELETE_FILE /tmp/test.txt");
    assert_eq!(tokens, vec!["/tmp/test.txt"]);
  }

  #[test]
  fn jfx_security_extract_windows_paths() {
    let tokens = extract_path_tokens(r"DELETE_FILE C:\Windows\temp.txt");
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].contains("Windows"));
  }

  // ─── ADVERSARIAL: Path traversal via .. segments ──────────────

  #[test]
  fn adversarial_path_traversal_etc_shadow() {
    assert!(config().is_denied_path("/tmp/../etc/shadow"));
  }

  #[test]
  fn adversarial_path_traversal_etc_passwd() {
    assert!(config().is_denied_path("/tmp/../../etc/passwd"));
  }

  #[test]
  fn adversarial_path_traversal_system() {
    assert!(config().is_denied_path("/tmp/../System/Library"));
  }

  #[test]
  fn adversarial_path_traversal_windows_sam() {
    assert!(config().is_denied_path(r"C:\Users\Admin\..\..\\Windows\System32\config\SAM"));
  }

  #[test]
  fn adversarial_path_traversal_boot() {
    assert!(config().is_denied_path("/var/log/../../boot"));
  }

  #[test]
  fn adversarial_path_traversal_root() {
    assert!(config().is_denied_path("/tmp/.."));
  }

  #[test]
  fn adversarial_path_traversal_deep() {
    assert!(config().is_denied_path("/home/user/../../../../../../etc/shadow"));
  }

  #[test]
  fn adversarial_path_traversal_safe_still_works() {
    // After resolving .., this is /home/user/file.txt — should be allowed
    assert!(!config().is_denied_path("/home/user/subdir/../file.txt"));
  }

  #[test]
  fn adversarial_dot_segments_single_dot() {
    // /usr/./bin should resolve to /usr/bin (under /usr, denied)
    assert!(config().is_denied_path("/usr/./bin"));
  }

  // ─── ADVERSARIAL: Unicode homoglyph validation ────────────────

  #[test]
  fn adversarial_unicode_cyrillic_path_rejected() {
    // Cyrillic у (U+0443) looks like Latin 'y'
    let path = "/S\u{0443}stem/Library";
    let result = validate_path_ascii(path);
    assert!(result.is_err());
  }

  #[test]
  fn adversarial_unicode_cyrillic_admin_rejected() {
    let path = "/Users/\u{0430}\u{0434}\u{043C}\u{0438}\u{043D}/.ssh";
    let result = validate_path_ascii(path);
    assert!(result.is_err());
  }

  #[test]
  fn adversarial_unicode_ascii_path_accepted() {
    let path = "/Users/admin/Desktop/file.txt";
    let result = validate_path_ascii(path);
    assert!(result.is_ok());
  }

  #[test]
  fn adversarial_unicode_windows_path_accepted() {
    let path = r"C:\Users\Admin\Documents\report.txt";
    let result = validate_path_ascii(path);
    assert!(result.is_ok());
  }

  // ─── ADVERSARIAL: Path length validation ──────────────────────

  #[test]
  fn adversarial_path_length_within_limit() {
    let path = format!("/tmp/{}", "a".repeat(4000));
    assert!(validate_path_length(&path).is_ok());
  }

  #[test]
  fn adversarial_path_length_exceeds_limit() {
    let path = format!("/tmp/{}", "a".repeat(5000));
    assert!(validate_path_length(&path).is_err());
  }

  // ─── ADVERSARIAL: Symlink resolution ──────────────────────────

  #[test]
  fn adversarial_symlink_to_denied_path_caught() {
    // Create a temp dir with a symlink pointing to /etc/shadow
    let tmp = std::env::temp_dir().join("jfx_test_symlink_deny");
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    {
      std::os::unix::fs::symlink("/etc/shadow", &tmp).ok();
      if tmp.exists() || tmp.symlink_metadata().is_ok() {
        assert!(
          config().is_denied_path(tmp.to_str().unwrap()),
          "symlink to /etc/shadow should be denied"
        );
        let _ = std::fs::remove_file(&tmp);
      }
    }
  }

  #[test]
  fn adversarial_symlink_to_safe_path_allowed() {
    // Create a symlink to /tmp/something (safe path)
    let target = std::env::temp_dir().join("jfx_test_symlink_target");
    let link = std::env::temp_dir().join("jfx_test_symlink_safe");
    let _ = std::fs::remove_file(&link);
    std::fs::write(&target, "safe").ok();
    #[cfg(unix)]
    {
      std::os::unix::fs::symlink(&target, &link).ok();
      if link.symlink_metadata().is_ok() {
        assert!(!config().is_denied_path(link.to_str().unwrap()));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
      }
    }
  }

  // ─── resolve_dot_segments unit tests ──────────────────────────

  #[test]
  fn resolve_dots_simple_parent() {
    assert_eq!(resolve_dot_segments("/a/b/../c"), "/a/c");
  }

  #[test]
  fn resolve_dots_root_escape() {
    assert_eq!(resolve_dot_segments("/a/../../b"), "/b");
  }

  #[test]
  fn resolve_dots_double_parent() {
    assert_eq!(resolve_dot_segments("/tmp/../etc/shadow"), "/etc/shadow");
  }

  #[test]
  fn resolve_dots_current_dir() {
    assert_eq!(resolve_dot_segments("/usr/./bin"), "/usr/bin");
  }

  #[test]
  fn resolve_dots_windows_drive() {
    assert_eq!(
      resolve_dot_segments("c:/users/admin/../../windows/system32"),
      "c:/windows/system32"
    );
  }

  #[test]
  fn resolve_dots_root_only() {
    assert_eq!(resolve_dot_segments("/"), "/");
  }
}
