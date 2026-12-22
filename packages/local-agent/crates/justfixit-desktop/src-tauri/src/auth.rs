use crate::liveness;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

// Auth config loaded from ~/.justfixit/auth_config.json or env vars.
// NEVER hardcode secrets in the binary.
const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const APPLE_AUTH_URL: &str = "https://appleid.apple.com/auth/authorize";
const APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
const FIREBASE_SIGN_IN_URL: &str =
  "https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp";
const FIREBASE_REFRESH_URL: &str = "https://securetoken.googleapis.com/v1/token";

/// Load auth config from env vars or config file. Never compiled into binary.
fn load_auth_config() -> AuthConfig {
  // Try env vars first (CI, dev)
  let firebase_api_key = std::env::var("JUSTFIXIT_FIREBASE_API_KEY")
    .or_else(|_| std::env::var("VITE_FIREBASE_API_KEY"))
    .unwrap_or_default();
  let google_client_id = std::env::var("JUSTFIXIT_GOOGLE_CLIENT_ID").unwrap_or_default();
  let apple_client_id = std::env::var("JUSTFIXIT_APPLE_CLIENT_ID")
    .unwrap_or_else(|_| "ai.justfixit.desktop".to_string());

  // Fall back to config file
  if firebase_api_key.is_empty() || google_client_id.is_empty() {
    if let Some(from_file) = load_auth_config_file() {
      return from_file;
    }
  }

  let google_client_secret = std::env::var("JUSTFIXIT_GOOGLE_CLIENT_SECRET").unwrap_or_default();

  AuthConfig {
    firebase_api_key: SecretString::from(firebase_api_key),
    google_client_id,
    google_client_secret: SecretString::from(google_client_secret),
    apple_client_id,
  }
}

fn load_auth_config_file() -> Option<AuthConfig> {
  let home = dirs::home_dir()?;
  let path = home.join(".justfixit").join("auth_config.json");
  let meta = std::fs::symlink_metadata(&path).ok()?;
  if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 64 * 1024 {
    return None;
  }
  let content = std::fs::read_to_string(&path).ok()?;
  serde_json::from_str(&content).ok()
}

/// Auth configuration with secret fields wrapped in `SecretString`.
/// This prevents accidental logging of API keys and client secrets.
/// `SecretString` redacts in Debug output and zeroizes memory on drop.
#[derive(Clone, Deserialize)]
struct AuthConfig {
  #[serde(deserialize_with = "deserialize_secret")]
  firebase_api_key: SecretString,
  google_client_id: String,
  #[serde(default = "default_secret", deserialize_with = "deserialize_secret")]
  google_client_secret: SecretString,
  apple_client_id: String,
}

fn deserialize_secret<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let s = String::deserialize(deserializer)?;
  Ok(SecretString::from(s))
}

fn default_secret() -> SecretString {
  SecretString::from(String::new())
}

impl std::fmt::Debug for AuthConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AuthConfig")
      .field("firebase_api_key", &"[REDACTED]")
      .field("google_client_id", &self.google_client_id)
      .field("google_client_secret", &"[REDACTED]")
      .field("apple_client_id", &self.apple_client_id)
      .finish()
  }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TokenResponse {
  pub id_token: String,
  pub refresh_token: String,
  pub expires_in: u64,
  pub email: String,
  pub display_name: String,
  pub photo_url: Option<String>,
  pub local_id: String,
  /// Unix seconds when the auth server last confirmed this session (sign-in or
  /// a successful `securetoken` refresh). The 30-day offline grace is measured
  /// from this timestamp, never from local agent liveness. `0` (legacy token
  /// saved before this field existed) means unknown, so there is no grace.
  #[serde(default)]
  pub last_auth_confirmed_at: u64,
}

impl std::fmt::Debug for TokenResponse {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TokenResponse")
      .field("id_token", &"[REDACTED]")
      .field("refresh_token", &"[REDACTED]")
      .field("expires_in", &self.expires_in)
      .field("email", &self.email)
      .field("display_name", &self.display_name)
      .field("photo_url", &self.photo_url)
      .field("local_id", &self.local_id)
      .field("last_auth_confirmed_at", &self.last_auth_confirmed_at)
      .finish()
  }
}

/// Maximum forward clock skew tolerated on `last_auth_confirmed_at`.
const AUTH_CONFIRMED_MAX_FUTURE_SKEW_SECS: u64 = 24 * 60 * 60;

fn unix_now_secs() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// Pure check: is `now` within the offline grace window that started at the last
/// server-confirmed auth? Unknown (`0`) or far-future timestamps get no grace.
fn auth_confirmed_within_grace(last_confirmed: u64, now: u64) -> bool {
  last_confirmed != 0
    && last_confirmed <= now.saturating_add(AUTH_CONFIRMED_MAX_FUTURE_SKEW_SECS)
    && liveness::liveness_still_valid(last_confirmed, now, liveness::GRACE_PERIOD_DAYS)
}

/// True if a transient refresh failure may keep this session signed in. The
/// window is 30 days from the last successful sign-in or refresh. Local agent
/// health pings (`agent_last_seen`) do not extend it.
fn auth_within_offline_grace(token: &TokenResponse) -> bool {
  auth_confirmed_within_grace(token.last_auth_confirmed_at, unix_now_secs())
}

/// Token-free session projection returned by Tauri auth IPC commands (D-10, #194).
///
/// The frontend needs only display metadata and `expires_in` to schedule a
/// Rust-side refresh. Raw `id_token` and `refresh_token` never cross the Tauri
/// IPC boundary into the WebView.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AuthSessionInfo {
  pub expires_in: u64,
  pub email: String,
  pub display_name: String,
  pub photo_url: Option<String>,
  pub local_id: String,
}

impl From<&TokenResponse> for AuthSessionInfo {
  fn from(token: &TokenResponse) -> Self {
    Self {
      expires_in: token.expires_in,
      email: token.email.clone(),
      display_name: token.display_name.clone(),
      photo_url: token.photo_url.clone(),
      local_id: token.local_id.clone(),
    }
  }
}

impl From<TokenResponse> for AuthSessionInfo {
  fn from(token: TokenResponse) -> Self {
    Self {
      expires_in: token.expires_in,
      email: token.email,
      display_name: token.display_name,
      photo_url: token.photo_url,
      local_id: token.local_id,
    }
  }
}

/// Token-free projection of `TokenResponse` for the frontend (D-10 security
/// boundary). Deliberately declares only display fields — the auth secrets
/// stay server-side and must never cross the Tauri IPC boundary into the
/// webview.
#[derive(Debug, Serialize, Clone)]
pub struct CurrentUser {
  pub email: String,
  pub display_name: String,
  pub photo_url: Option<String>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct OAuthTokenResponse {
  access_token: Option<String>,
  id_token: Option<String>,
  refresh_token: Option<String>,
  expires_in: Option<u64>,
  token_type: Option<String>,
}

impl std::fmt::Debug for OAuthTokenResponse {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("OAuthTokenResponse")
      .field(
        "access_token",
        &self.access_token.as_ref().map(|_| "[REDACTED]"),
      )
      .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
      .field(
        "refresh_token",
        &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
      )
      .field("expires_in", &self.expires_in)
      .field("token_type", &self.token_type)
      .finish()
  }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct FirebaseSignInResponse {
  local_id: String,
  email: Option<String>,
  display_name: Option<String>,
  photo_url: Option<String>,
  id_token: String,
  refresh_token: String,
  expires_in: Option<String>,
  federated_id: Option<String>,
}

impl std::fmt::Debug for FirebaseSignInResponse {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("FirebaseSignInResponse")
      .field("local_id", &self.local_id)
      .field("email", &self.email)
      .field("id_token", &"[REDACTED]")
      .field("refresh_token", &"[REDACTED]")
      .field("expires_in", &self.expires_in)
      .finish_non_exhaustive()
  }
}

#[derive(Deserialize)]
struct FirebaseRefreshResponse {
  id_token: String,
  refresh_token: String,
  expires_in: String,
  user_id: String,
}

impl std::fmt::Debug for FirebaseRefreshResponse {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("FirebaseRefreshResponse")
      .field("id_token", &"[REDACTED]")
      .field("refresh_token", &"[REDACTED]")
      .field("expires_in", &self.expires_in)
      .field("user_id", &self.user_id)
      .finish()
  }
}

/// Whether a failed token refresh means the stored session is genuinely
/// dead (safe to delete) or might just be a network hiccup (never delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshFailureKind {
  /// Firebase explicitly rejected the refresh token itself.
  Permanent,
  /// Request-level error, timeout, 5xx, or an unrecognized/unparseable
  /// error body — the refresh token may still be perfectly valid.
  Transient,
}

#[derive(Debug)]
struct RefreshError {
  kind: RefreshFailureKind,
  message: String,
}

impl std::fmt::Display for RefreshError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.message)
  }
}

/// Firebase Identity Toolkit error codes (`error.message` on the
/// `securetoken.googleapis.com/v1/token` response) that mean the refresh
/// token itself has been permanently invalidated. Anything else — an
/// unrecognized code, a non-JSON body, a 5xx, or a transport error — is
/// treated as transient so a flaky connection never wipes a valid session.
const PERMANENT_REFRESH_ERROR_CODES: &[&str] = &[
  "TOKEN_EXPIRED",
  "INVALID_REFRESH_TOKEN",
  "USER_DISABLED",
  "USER_NOT_FOUND",
];

/// Classify a non-2xx refresh response body as permanent or transient.
/// `status` is checked first: any 5xx is always transient regardless of
/// body content (Firebase's own infra hiccupping is not the user's fault).
fn classify_refresh_error(status: reqwest::StatusCode, body: &str) -> RefreshFailureKind {
  if status.is_server_error() {
    return RefreshFailureKind::Transient;
  }

  let code = serde_json::from_str::<serde_json::Value>(body)
    .ok()
    .and_then(|v| {
      v.get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .map(str::to_string)
    });

  match code {
    Some(code)
      if PERMANENT_REFRESH_ERROR_CODES
        .iter()
        .any(|c| code.starts_with(c)) =>
    {
      RefreshFailureKind::Permanent
    }
    _ => RefreshFailureKind::Transient,
  }
}

pub struct AuthState {
  pkce_verifier: Mutex<Option<String>>,
  pending_provider: Mutex<Option<String>>,
  /// Monotonic counter incremented on every sign-out or local-only transition.
  /// In-flight `refresh_auth_token`,
  /// `get_stored_token`, and `start_oauth` operations capture this epoch before
  /// awaiting I/O and discard their result if the epoch changed while in flight.
  session_epoch: AtomicU64,
  /// Serializes `(session_epoch check/bump + OS Keychain save/delete)` so a
  /// concurrent `clear_stored_token` can NEVER interleave between an epoch
  /// check and `save_token` / `delete_token`.
  token_io_lock: Mutex<()>,
}

impl AuthState {
  pub fn new() -> Self {
    Self {
      pkce_verifier: Mutex::new(None),
      pending_provider: Mutex::new(None),
      session_epoch: AtomicU64::new(0),
      token_io_lock: Mutex::new(()),
    }
  }

  /// Acquire the token-persistence critical section mutex, recovering cleanly
  /// from poison instead of panicking.
  fn lock_token_io(&self) -> std::sync::MutexGuard<'_, ()> {
    self
      .token_io_lock
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
  }

  /// Read the current monotonic auth session epoch.
  pub fn current_session_epoch(&self) -> u64 {
    self.session_epoch.load(Ordering::SeqCst)
  }

  /// Advance the monotonic auth session epoch so any in-flight refresh or
  /// sign-in operation from a prior epoch is discarded before persisting tokens.
  pub fn bump_session_epoch(&self) -> u64 {
    self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1
  }

  /// Atomically advance the session epoch from `expected` to `expected + 1`.
  ///
  /// Used when finalizing interactive sign-in (`start_oauth`) so:
  /// 1. If sign-out occurred concurrently while OAuth was in flight, this fails
  ///    and the stale sign-in is discarded.
  /// 2. If sign-in succeeds, any pre-sign-in in-flight refresh sees the new
  ///    epoch and can never call `delete_token()` on the newly saved session.
  pub fn advance_session_epoch_if_matches(&self, expected: u64) -> Result<u64, u64> {
    self
      .session_epoch
      .compare_exchange(
        expected,
        expected.saturating_add(1),
        Ordering::SeqCst,
        Ordering::SeqCst,
      )
      .map(|prev| prev.saturating_add(1))
  }
}

fn generate_pkce() -> (String, String) {
  use sha2::{Digest, Sha256};
  let verifier = generate_random_string(128);
  let mut hasher = Sha256::new();
  hasher.update(verifier.as_bytes());
  let digest = hasher.finalize();
  let challenge = base64_url_encode(&digest);
  (verifier, challenge)
}

fn generate_random_string(len: usize) -> String {
  (0..len)
    .map(|_| {
      let idx = (rand_byte() % 62) as usize;
      b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[idx] as char
    })
    .collect()
}

fn rand_byte() -> u8 {
  // Cross-platform OS CSPRNG — never timestamps for security-critical
  // randomness. `/dev/urandom` is Unix-only; OsRng sources OS entropy on
  // every platform (getrandom/BCryptGenRandom/etc). Its failure mode is a
  // panic, which is correct here: never fall back to weaker randomness for
  // a PKCE verifier.
  use rand::RngCore;
  let mut buf = [0u8; 1];
  rand::rngs::OsRng.fill_bytes(&mut buf);
  buf[0]
}

fn base64_url_encode(bytes: &[u8]) -> String {
  use base64::Engine;
  base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

const KEYRING_SERVICE: &str = "ai.justfixit.desktop";
const KEYRING_USER: &str = "auth_token";

fn token_file_path() -> Option<PathBuf> {
  dirs::home_dir().map(|h| h.join(".justfixit").join("auth_token.enc"))
}

/// Save token to OS credential store (macOS Keychain, Windows Credential Manager,
/// Linux Secret Service). In release builds (#194), fails closed if the OS
/// credential store is unavailable instead of writing plaintext tokens to disk.
fn save_token(token: &TokenResponse) -> Result<(), String> {
  let json = serde_json::to_string(token).map_err(|e| format!("Serialize error: {e}"))?;

  #[cfg(feature = "keychain")]
  {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
      .map_err(|e| format!("Keyring init error: {e}"))?;
    match entry.set_password(&json) {
      Ok(()) => {
        // set_password() returning Ok(()) has been observed NOT to persist
        // on macOS (ad-hoc-signed dev builds especially — the OS ties the
        // keychain ACL to the code signature, and a re-signed rebuild can
        // silently no-op writes from the "new" identity). Read it straight
        // back before trusting it, so "saved successfully" in the log
        // actually means something.
        match entry.get_password() {
          Ok(readback) if readback == json => {
            log::info!("save_token: keychain write verified by read-back");
            // Clean up legacy plaintext file if it exists
            if let Some(path) = token_file_path() {
              let _ = std::fs::remove_file(path);
            }
            return Ok(());
          }
          Ok(_) => {
            log::warn!("save_token: keychain read-back returned different content than written");
          }
          Err(e) => {
            log::warn!(
              "save_token: keychain set_password() reported success but read-back failed ({e})"
            );
          }
        }
      }
      Err(e) => {
        log::warn!("Keychain storage failed: {e}");
      }
    }
  }

  #[cfg(not(debug_assertions))]
  {
    Err(
      "OS credential store is unavailable; refusing to persist authentication tokens in plaintext"
        .to_string(),
    )
  }

  #[cfg(debug_assertions)]
  {
    let path = token_file_path()
      .ok_or_else(|| "Unable to resolve home directory for dev token fallback".to_string())?;
    log::warn!(
      "save_token: keychain unavailable in debug build; writing dev-only fallback ({})",
      path.display()
    );
    save_token_file(&path, &json)
  }
}

#[cfg(debug_assertions)]
fn save_token_file(path: &std::path::Path, json: &str) -> Result<(), String> {
  crate::logging::write_private_atomic(path, json.as_bytes())
    .map_err(|e| format!("Failed to write token: {e}"))
}

/// Load token from OS credential store, migrating any pre-existing legacy file
/// into the keychain when possible.
fn load_token() -> Option<TokenResponse> {
  #[cfg(feature = "keychain")]
  {
    match keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
      Ok(entry) => match entry.get_password() {
        Ok(json) => match serde_json::from_str::<TokenResponse>(&json) {
          Ok(token) => {
            log::info!("load_token: found in keychain");
            return Some(token);
          }
          Err(e) => log::warn!("load_token: keychain entry present but failed to parse: {e}"),
        },
        Err(e) => log::info!("load_token: no usable keychain entry ({e}), checking legacy file"),
      },
      Err(e) => log::warn!("load_token: keyring::Entry::new failed: {e}"),
    }
  }

  // Fallback / migration: try legacy file (refusing symlinks & oversized files)
  let path = token_file_path()?;
  let meta = std::fs::symlink_metadata(&path).ok()?;
  if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 64 * 1024 {
    log::warn!("load_token: refusing legacy token file (symlink, non-file, or oversized)");
    return None;
  }
  let data = match std::fs::read_to_string(&path) {
    Ok(d) => d,
    Err(e) => {
      log::info!(
        "load_token: no file fallback either ({} — {e}); nothing to load",
        path.display()
      );
      return None;
    }
  };
  let token: TokenResponse = match serde_json::from_str(&data) {
    Ok(t) => t,
    Err(e) => {
      log::warn!("load_token: file fallback present but failed to parse: {e}");
      return None;
    }
  };
  log::info!("load_token: found in legacy file");

  // Migrate to keychain if possible (verify read-back before removing legacy file)
  #[cfg(feature = "keychain")]
  {
    if let Ok(json) = serde_json::to_string(&token) {
      if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
        if entry.set_password(&json).is_ok() && entry.get_password().is_ok_and(|rb| rb == json) {
          let _ = std::fs::remove_file(&path);
        }
      }
    }
  }

  Some(token)
}

fn delete_token() {
  #[cfg(feature = "keychain")]
  {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
      let _ = entry.delete_credential();
    }
  }
  if let Some(path) = token_file_path() {
    let _ = std::fs::remove_file(path);
  }
}

/// Store the pending PKCE verifier and provider, recovering cleanly if a prior
/// panic poisoned either mutex instead of aborting the sign-in flow.
fn store_pending_oauth(state: &AuthState, verifier: String, provider: String) {
  *state
    .pkce_verifier
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(verifier);
  *state
    .pending_provider
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(provider);
}

/// Fail-closed guard refusing interactive OAuth sign-in when Local-Only Mode
/// (Zero Egress) is active.
pub(crate) fn enforce_start_oauth_allowed(local_only: bool) -> Result<(), String> {
  if local_only {
    log::info!("[auth] start_oauth blocked: local-only mode is active");
    return Err(
      "Sign-in is disabled in Local-Only Mode (Zero Egress). Turn off Local-Only Mode in Settings to sign in."
        .to_string(),
    );
  }
  Ok(())
}

#[tauri::command]
pub async fn start_oauth(
  state: tauri::State<'_, AuthState>,
  provider: String,
) -> Result<AuthSessionInfo, String> {
  enforce_start_oauth_allowed(crate::settings::is_local_only_active())?;
  let start_epoch = state.current_session_epoch();
  log::info!("start_oauth: beginning sign-in flow (provider={provider})");
  let (verifier, challenge) = generate_pkce();

  store_pending_oauth(&state, verifier.clone(), provider.clone());

  // listen_for_callback binds an ephemeral port, builds the auth URL,
  // opens the browser, waits for the OAuth redirect, and exchanges the code.
  let token = match listen_for_callback(&provider, &verifier, &challenge).await {
    Ok(token) => token,
    Err(e) => {
      log::error!("start_oauth: listen_for_callback failed (provider={provider}): {e}");
      return Err(e);
    }
  };
  // Atomically check local_only + advance session_epoch + persist token under
  // `token_io_lock` so `clear_stored_token` cannot interleave with `save_token`.
  {
    let _io_guard = state.lock_token_io();
    if crate::settings::is_local_only_active()
      || state.advance_session_epoch_if_matches(start_epoch).is_err()
    {
      log::info!(
        "start_oauth: discarding completed sign-in because session epoch changed or local-only mode became active"
      );
      return Err("stale_session: sign-in cancelled because session state changed".to_string());
    }
    // Never log token.email — this log line reaches Sentry, not just local stderr.
    log::info!("start_oauth: got Firebase token (provider={provider}), saving...");
    if let Err(e) = save_token(&token) {
      log::error!("start_oauth: save_token failed after successful sign-in: {e}");
      return Err(e);
    }
  }
  log::info!("start_oauth: token saved successfully (provider={provider})");
  Ok(AuthSessionInfo::from(token))
}

/// Desktop OAuth sign-in flow (industry standard for native apps).
///
/// This is the same pattern used by VS Code, Slack, Spotify, and every
/// other desktop app that offers Google/Apple sign-in:
///
/// 1. Bind a localhost listener on an ephemeral port (OS-assigned, random)
/// 2. Open system browser → Google/Apple OAuth consent screen
/// 3. User authenticates → Google redirects to 127.0.0.1:{port}/auth/callback
/// 4. We capture the auth code from the redirect
/// 5. Exchange code for Google tokens (server-side, with client_secret)
/// 6. Exchange Google tokens for Firebase tokens via REST API
///
/// Security:
/// - Ephemeral port (random, OS-assigned) — prevents port hijacking
/// - PKCE (code_verifier + code_challenge) — prevents code interception
/// - State token — prevents CSRF
/// - Client secret — server-side token exchange
/// - Localhost only accepts ONE connection then shuts down
///
/// Why not Firebase redirect handler?
/// Firebase's signInWithRedirect requires session storage continuity
/// between the browser that initiated the flow and the one that receives
/// the callback. Desktop apps open the SYSTEM browser, but the auth state
/// is in the Tauri WEBVIEW — they don't share storage. This is a known
/// limitation documented by Firebase.
async fn listen_for_callback(
  provider: &str,
  verifier: &str,
  challenge: &str,
) -> Result<TokenResponse, String> {
  let cfg = load_auth_config();
  if cfg.firebase_api_key.expose_secret().is_empty() {
    return Err("Firebase not configured. Set JUSTFIXIT_FIREBASE_API_KEY or create ~/.justfixit/auth_config.json".to_string());
  }
  if cfg.google_client_id.is_empty() && provider == "google" {
    return Err("Google OAuth not configured. Set JUSTFIXIT_GOOGLE_CLIENT_ID or create ~/.justfixit/auth_config.json".to_string());
  }

  use tokio::io::AsyncReadExt;
  use tokio::io::AsyncWriteExt;
  use tokio::net::TcpListener;

  let state_token = generate_random_string(32);

  // Bind ephemeral port — OS assigns a random available port
  let listener = TcpListener::bind("127.0.0.1:0")
    .await
    .map_err(|e| format!("Failed to bind callback server: {e}"))?;
  let port = listener
    .local_addr()
    .map_err(|e| format!("Failed to get port: {e}"))?
    .port();
  let redirect_uri = format!("http://127.0.0.1:{port}/auth/callback");
  log::info!("listen_for_callback: bound loopback listener at {redirect_uri}");

  let auth_url = match provider {
    "google" => {
      format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email%20profile&state={}&access_type=offline&prompt=consent&code_challenge={}&code_challenge_method=S256",
        GOOGLE_AUTH_URL,
        cfg.google_client_id,
        urlencoding::encode(&redirect_uri),
        state_token,
        challenge
      )
    }
    "apple" => {
      format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope=name%20email&response_mode=query&state={}&code_challenge={}&code_challenge_method=S256",
        APPLE_AUTH_URL,
        cfg.apple_client_id,
        urlencoding::encode(&redirect_uri),
        state_token,
        challenge
      )
    }
    _ => return Err(format!("Unknown provider: {provider}")),
  };

  log::info!("listen_for_callback: opening system browser for {provider} OAuth consent");
  if let Err(e) = open::that_detached(&auth_url) {
    log::error!("listen_for_callback: failed to open browser: {e}");
    return Err(format!("Failed to open browser: {e}"));
  }

  // Wait for the callback within a total 120s deadline across bounded attempts (#194).
  // Use buffered line reading up to `\n` (max 8 KiB) so TCP fragmentation cannot
  // truncate `code` or `state`, and tolerate stray browser preconnects / `/favicon.ico`.
  const MAX_CALLBACK_ATTEMPTS: usize = 256;
  const MAX_REQUEST_LINE_BYTES: u64 = 8192;
  const PER_CONN_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
  let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);

  log::info!(
    "listen_for_callback: waiting up to 120s for the OAuth redirect to hit the loopback listener"
  );

  let mut captured_code: Option<String> = None;
  for _attempt in 0..MAX_CALLBACK_ATTEMPTS {
    let (mut stream, peer) = match tokio::time::timeout_at(deadline, listener.accept()).await {
      Err(_) => {
        log::warn!(
          "listen_for_callback: timed out after 120s waiting for browser redirect to {redirect_uri}"
        );
        return Err("Sign-in timed out. Please try again.".to_string());
      }
      Ok(Err(e)) => {
        log::error!("listen_for_callback: failed to accept connection: {e}");
        return Err(format!("Failed to accept connection: {e}"));
      }
      Ok(Ok(pair)) => pair,
    };
    if !peer.ip().is_loopback() {
      log::warn!("listen_for_callback: ignoring non-loopback connection from {peer:?}");
      continue;
    }

    let mut line_buf = Vec::with_capacity(512);
    let read_res = tokio::time::timeout(PER_CONN_READ_TIMEOUT, async {
      use tokio::io::AsyncBufReadExt;
      let reader = tokio::io::BufReader::new(&mut stream);
      reader
        .take(MAX_REQUEST_LINE_BYTES)
        .read_until(b'\n', &mut line_buf)
        .await
    })
    .await;
    match read_res {
      Ok(Ok(n)) if n > 0 => {}
      Ok(Ok(_)) => continue,
      Ok(Err(e)) => {
        log::warn!("listen_for_callback: read error on loopback connection: {e}");
        continue;
      }
      Err(_) => {
        log::warn!("listen_for_callback: timed out reading request from loopback peer");
        continue;
      }
    }
    if !line_buf.ends_with(b"\n") {
      log::warn!("listen_for_callback: ignoring incomplete or oversized loopback request line");
      let resp = "HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      let _ = stream.write_all(resp.as_bytes()).await;
      continue;
    }
    let request = String::from_utf8_lossy(&line_buf);
    // Never log the query string — it carries the OAuth authorization code
    // and state token, both effectively single-use credentials, and this log
    // line reaches Sentry via the log wiring.
    let first_line = request.lines().next().unwrap_or("");
    let redacted_line = first_line.split('?').next().unwrap_or(first_line);
    log::info!("listen_for_callback: received loopback request ({redacted_line})");

    match parse_callback_request(&request, &state_token) {
      CallbackOutcome::Ignore => {
        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
      }
      CallbackOutcome::InvalidState => {
        log::warn!("listen_for_callback: ignoring callback with invalid/missing state");
        let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
      }
      CallbackOutcome::OAuthError(msg) => {
        let html = "<!DOCTYPE html><html><body><h1>Sign-in failed</h1><p>You can close this tab and return to JustFixIt.</p></body></html>";
        let resp = format!(
          "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
          html.len(),
          html
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return Err(msg);
      }
      CallbackOutcome::Code(code) => {
        let html = r#"<!DOCTYPE html><html><head><style>
body{background:#0a0e27;color:white;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{text-align:center;padding:40px}h1{font-size:24px;margin-bottom:8px}p{color:rgba(255,255,255,0.5)}
</style></head><body><div class="card"><h1>Signed in!</h1><p>You can close this tab and return to JustFixIt.</p></div></body></html>"#;
        let response = format!(
          "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
          html.len(),
          html
        );
        let _ = stream.write_all(response.as_bytes()).await;
        captured_code = Some(code);
        break;
      }
    }
  }

  let code = captured_code.ok_or_else(|| {
    "Sign-in did not receive a valid OAuth callback. Please try again.".to_string()
  })?;
  log::info!("listen_for_callback: extracted authorization code, exchanging for tokens");

  // Exchange code for OAuth tokens
  let oauth_token = exchange_code(provider, &code, verifier, &redirect_uri).await?;

  // Exchange OAuth tokens for Firebase tokens
  let firebase_token = firebase_sign_in(provider, &oauth_token).await?;

  Ok(firebase_token)
}

#[derive(Debug, PartialEq, Eq)]
enum CallbackOutcome {
  /// Non-callback path (e.g. `/favicon.ico`) or non-GET method — reply 404 and keep waiting.
  Ignore,
  /// Missing or mismatched OAuth `state` — reply 400 and keep waiting so a local probe cannot DoS sign-in.
  InvalidState,
  /// Provider returned an error with a valid matching `state`.
  OAuthError(String),
  /// Valid callback with matching `state` and authorization code.
  Code(String),
}

fn parse_callback_request(request: &str, expected_state: &str) -> CallbackOutcome {
  use subtle::ConstantTimeEq;

  let first_line = request.lines().next().unwrap_or("");
  let mut line_parts = first_line.split_whitespace();
  let method = line_parts.next().unwrap_or("");
  let path_and_query = line_parts.next().unwrap_or("");
  if method != "GET" {
    return CallbackOutcome::Ignore;
  }

  let (path, query) = match path_and_query.split_once('?') {
    Some((p, q)) => (p, q),
    None => (path_and_query, ""),
  };
  if path != "/auth/callback" {
    return CallbackOutcome::Ignore;
  }

  // Validate state parameter in constant time to prevent CSRF (#194).
  let received_state = query.split('&').find_map(|p| {
    let mut kv = p.splitn(2, '=');
    if kv.next() == Some("state") {
      kv.next()
    } else {
      None
    }
  });
  let state_ok = received_state
    .and_then(|s| urlencoding::decode(s).ok())
    .is_some_and(|decoded| bool::from(decoded.as_bytes().ct_eq(expected_state.as_bytes())));
  if !state_ok {
    return CallbackOutcome::InvalidState;
  }

  for param in query.split('&') {
    let mut parts = param.splitn(2, '=');
    if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
      if key == "code" {
        return match urlencoding::decode(value) {
          Ok(decoded) if !decoded.is_empty() => CallbackOutcome::Code(decoded.into_owned()),
          _ => CallbackOutcome::OAuthError("Invalid authorization code in callback".to_string()),
        };
      }
      if key == "error" {
        let desc = query
          .split('&')
          .find_map(|p| {
            let mut kv = p.splitn(2, '=');
            if kv.next() == Some("error_description") {
              kv.next()
                .map(|v| urlencoding::decode(v).unwrap_or_default().into_owned())
            } else {
              None
            }
          })
          .unwrap_or_else(|| value.to_string());
        return CallbackOutcome::OAuthError(format!("Authentication failed: {desc}"));
      }
    }
  }

  CallbackOutcome::OAuthError("No authorization code in callback".to_string())
}

fn build_auth_http_client() -> Result<reqwest::Client, String> {
  crate::tls::hardened_http_client_builder()?
    .https_only(true)
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(15))
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .map_err(|e| format!("Failed to build HTTP client: {}", e.without_url()))
}

async fn exchange_code(
  provider: &str,
  code: &str,
  verifier: &str,
  redirect_uri: &str,
) -> Result<OAuthTokenResponse, String> {
  let cfg = load_auth_config();
  let client = build_auth_http_client()?;

  let google_client_secret_exposed = cfg.google_client_secret.expose_secret().to_string();
  let (token_url, params) = match provider {
    "google" => (GOOGLE_TOKEN_URL, {
      let mut params = HashMap::from([
        ("code", code),
        ("client_id", &cfg.google_client_id as &str),
        ("redirect_uri", redirect_uri),
        ("grant_type", "authorization_code"),
        ("code_verifier", verifier),
      ]);
      if !google_client_secret_exposed.is_empty() {
        params.insert("client_secret", google_client_secret_exposed.as_str());
      }
      params
    }),
    "apple" => (
      APPLE_TOKEN_URL,
      HashMap::from([
        ("code", code),
        ("client_id", &cfg.apple_client_id),
        ("redirect_uri", redirect_uri),
        ("grant_type", "authorization_code"),
        ("code_verifier", verifier),
      ]),
    ),
    _ => return Err(format!("Unknown provider: {provider}")),
  };

  let resp = client
    .post(token_url)
    .form(&params)
    .send()
    .await
    .map_err(|e| format!("Token exchange failed: {}", e.without_url()))?;

  if !resp.status().is_success() {
    let status = resp.status();
    return Err(format!("Token exchange error: HTTP {status}"));
  }

  resp
    .json::<OAuthTokenResponse>()
    .await
    .map_err(|e| format!("Token parse error: {}", e.without_url()))
}

async fn firebase_sign_in(
  provider: &str,
  oauth_token: &OAuthTokenResponse,
) -> Result<TokenResponse, String> {
  let cfg = load_auth_config();
  let client = build_auth_http_client()?;

  let id_token = oauth_token
    .id_token
    .as_deref()
    .or(oauth_token.access_token.as_deref())
    .ok_or("No token from OAuth provider")?;

  let provider_id = match provider {
    "google" => "google.com",
    "apple" => "apple.com",
    _ => return Err(format!("Unknown provider: {provider}")),
  };

  let request_uri = format!(
    "{}?key={}",
    FIREBASE_SIGN_IN_URL,
    cfg.firebase_api_key.expose_secret()
  );

  let post_body = format!(
    "id_token={}&providerId={}",
    urlencoding::encode(id_token),
    provider_id
  );

  let body = serde_json::json!({
      "postBody": post_body,
      "requestUri": "http://localhost",
      "returnIdpCredential": true,
      "returnSecureToken": true,
  });

  // Never include the request URL in errors — it contains `?key=<firebase_api_key>` (#194).
  let resp = client
    .post(&request_uri)
    .json(&body)
    .send()
    .await
    .map_err(|e| format!("Firebase sign-in failed: {}", e.without_url()))?;

  if !resp.status().is_success() {
    let status = resp.status();
    return Err(format!("Firebase sign-in error: HTTP {status}"));
  }

  let fb: FirebaseSignInResponse = resp
    .json()
    .await
    .map_err(|e| format!("Firebase parse error: {}", e.without_url()))?;

  let expires_in: u64 = fb
    .expires_in
    .as_deref()
    .unwrap_or("3600")
    .parse()
    .unwrap_or(3600);

  Ok(TokenResponse {
    id_token: fb.id_token,
    refresh_token: fb.refresh_token,
    expires_in,
    email: fb.email.unwrap_or_default(),
    display_name: fb.display_name.unwrap_or_default(),
    photo_url: fb.photo_url,
    local_id: fb.local_id,
    last_auth_confirmed_at: unix_now_secs(),
  })
}

/// Returns the mocked E2E token when JUSTFIXIT_TEST_MODE=1 (debug builds
/// only; release builds ignore the env var entirely — T-08-01 mitigation).
/// Shared by `get_stored_token` (returned directly, skipping refresh) and
/// `get_current_user` (projected into a token-free profile) so the mock is
/// defined in exactly one place.
fn test_mode_token() -> Option<TokenResponse> {
  #[cfg(debug_assertions)]
  {
    if std::env::var("JUSTFIXIT_TEST_MODE").as_deref() == Ok("1") {
      if let Ok(json) = std::env::var("JUSTFIXIT_TEST_TOKEN") {
        if let Ok(token) = serde_json::from_str::<TokenResponse>(&json) {
          return Some(token);
        }
      }
      return Some(TokenResponse {
        id_token: "eyJhbGciOiJSUzI1NiJ9.e2e-test.mock-signature".to_string(),
        refresh_token: "mock-refresh-token-e2e".to_string(),
        expires_in: 3600,
        email: "test@justfixit.ai".to_string(),
        display_name: "E2E Test User".to_string(),
        photo_url: None,
        local_id: "test-user-e2e-001".to_string(),
        last_auth_confirmed_at: unix_now_secs(),
      });
    }
  }
  None
}

/// Pure, testable reconciliation for `get_stored_token_internal` after an
/// async refresh call completes.
///
/// Re-checks BOTH `auth_state.current_session_epoch() == start_epoch` AND
/// `!is_local_only_now()` BEFORE persisting a refreshed token, deleting a token
/// on `RefreshFailureKind::Permanent`, or returning an active session.
#[allow(clippy::too_many_arguments)]
fn reconcile_stored_token_refresh<FSave, FDelete, FLocalOnly>(
  refresh_result: Result<TokenResponse, RefreshError>,
  stored: &TokenResponse,
  now_secs: u64,
  auth_state: &AuthState,
  start_epoch: u64,
  is_local_only_now: FLocalOnly,
  save_fn: FSave,
  delete_fn: FDelete,
) -> Result<Option<TokenResponse>, String>
where
  FSave: FnOnce(&TokenResponse) -> Result<(), String>,
  FDelete: FnOnce(),
  FLocalOnly: FnOnce() -> bool,
{
  let _io_guard = auth_state.lock_token_io();
  if auth_state.current_session_epoch() != start_epoch {
    log::info!(
      "[auth] get_stored_token: discarding refresh outcome because session epoch changed ({start_epoch} != {})",
      auth_state.current_session_epoch()
    );
    return Ok(None);
  }
  if is_local_only_now() {
    log::info!(
      "[auth] get_stored_token: discarding refresh outcome because local-only mode became active"
    );
    return Ok(None);
  }

  match refresh_result {
    Ok(refreshed) => {
      save_fn(&refreshed)?;
      Ok(Some(refreshed))
    }
    Err(e) if e.kind == RefreshFailureKind::Permanent => {
      // Safe to delete: `token_io_lock` + `session_epoch == start_epoch` above
      // guarantee this permanent rejection belongs to the current session,
      // never a newly signed-in session.
      delete_fn();
      Ok(None)
    }
    Err(_) => {
      // Transient failure (network unreachable, DNS not ready right after a
      // reboot, flaky/5xx Firebase response). Never delete the stored token.
      if auth_confirmed_within_grace(stored.last_auth_confirmed_at, now_secs) {
        Ok(Some(stored.clone()))
      } else {
        Ok(None)
      }
    }
  }
}

/// Rust-internal token loader/refresher used by `billing.rs` and `commands.rs`
/// so raw Firebase tokens never cross the Tauri IPC boundary into the WebView
/// (D-10, #194).
///
/// Always captures `auth_state.current_session_epoch()` before awaiting any
/// network refresh and re-checks both `session_epoch` and `is_local_only_active()`
/// before persisting or deleting credentials.
///
/// In `local_only` mode, returns `Ok(None)` immediately with zero
/// outbound HTTP requests and without deleting persisted credentials.
pub(crate) async fn get_stored_token_internal(
  auth_state: &AuthState,
) -> Result<Option<TokenResponse>, String> {
  get_stored_token_internal_with_local_only(crate::settings::is_local_only_active(), auth_state)
    .await
}

pub(crate) async fn get_stored_token_internal_with_local_only(
  local_only: bool,
  auth_state: &AuthState,
) -> Result<Option<TokenResponse>, String> {
  let start_epoch = auth_state.current_session_epoch();
  if local_only {
    log::info!(
      "[auth] local-only mode enabled — skipping token refresh (persisted credentials preserved)"
    );
    return Ok(None);
  }
  if let Some(token) = test_mode_token() {
    if auth_state.current_session_epoch() != start_epoch || crate::settings::is_local_only_active()
    {
      return Ok(None);
    }
    return Ok(Some(token));
  }

  match load_token() {
    Some(token) => {
      let refresh_res = refresh_token_internal(&token.refresh_token).await;
      reconcile_stored_token_refresh(
        refresh_res,
        &token,
        unix_now_secs(),
        auth_state,
        start_epoch,
        crate::settings::is_local_only_active,
        save_token,
        delete_token,
      )
    }
    None => Ok(None),
  }
}

#[tauri::command]
pub async fn get_stored_token(
  auth_state: tauri::State<'_, AuthState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
) -> Result<Option<AuthSessionInfo>, String> {
  let session = get_stored_token_internal(&auth_state)
    .await?
    .map(AuthSessionInfo::from);
  if session.is_none() {
    clear_agent_auth_token(&agent_state, "get_stored_token").await;
  }
  Ok(session)
}

/// Project a persisted [`TokenResponse`] into a token-free [`CurrentUser`] only
/// when `last_auth_confirmed_at` is still inside the 30-day offline grace window.
///
/// Mirrors `get_stored_token_internal`'s offline-grace check so Dashboard and
/// Settings never disagree about whether an expired offline session is signed in.
fn project_current_user_at(token: Option<TokenResponse>, now_secs: u64) -> Option<CurrentUser> {
  token
    .filter(|t| auth_confirmed_within_grace(t.last_auth_confirmed_at, now_secs))
    .map(|t| CurrentUser {
      email: t.email,
      display_name: t.display_name,
      photo_url: t.photo_url,
    })
}

/// Align `get_current_user` with `get_stored_token` in `local_only` mode:
/// returns `None` without touching persisted
/// credentials whenever `local_only` is active.
fn project_current_user_with_local_only(
  local_only: bool,
  token: Option<TokenResponse>,
  now_secs: u64,
) -> Option<CurrentUser> {
  if local_only {
    return None;
  }
  project_current_user_at(token, now_secs)
}

/// Decode-only account projection for the frontend (D-10). Reuses
/// `load_token()` and enforces the exact same `local_only` and offline-grace
/// checks as `get_stored_token` so Dashboard and Settings never disagree.
/// In debug builds with `JUSTFIXIT_TEST_MODE=1`, inherits the same mocked token
/// `get_stored_token` uses so E2E tests work out of the box (unless `local_only`
/// is active). Never returns `id_token` or `refresh_token`: only `CurrentUser`'s
/// three display fields cross the IPC boundary.
#[tauri::command]
pub async fn get_current_user() -> Result<Option<CurrentUser>, String> {
  let local_only = crate::settings::is_local_only_active();
  let user = if local_only {
    log::info!(
      "[auth] get_current_user: local-only mode enabled — returning None (persisted credentials preserved)"
    );
    None
  } else if let Some(token) = test_mode_token() {
    Some(CurrentUser {
      email: token.email,
      display_name: token.display_name,
      photo_url: token.photo_url,
    })
  } else {
    project_current_user_with_local_only(false, load_token(), unix_now_secs())
  };
  log::info!(
    "get_current_user: {}",
    if user.is_some() {
      "returning stored user"
    } else {
      "no valid stored user found"
    }
  );
  Ok(user)
}

/// Friendly local device name for the account block (D-08). Uses `scutil` on
/// macOS, `%COMPUTERNAME%` on Windows, and `$HOSTNAME` on Linux — never spawns
/// macOS `scutil` or falls back to `"This Mac"` on Windows/Linux.
#[tauri::command]
pub async fn get_device_name() -> Result<String, String> {
  #[cfg(target_os = "macos")]
  {
    let scutil_result = std::process::Command::new("scutil")
      .args(["--get", "ComputerName"])
      .output()
      .map_err(|e| format!("Failed to run scutil: {e}"));

    if let Ok(out) = scutil_result {
      if out.status.success() {
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !name.is_empty() {
          return Ok(name);
        }
      }
    }
  }

  #[cfg(windows)]
  {
    if let Ok(computer_name) = std::env::var("COMPUTERNAME") {
      let trimmed = computer_name.trim();
      if !trimmed.is_empty() {
        return Ok(trimmed.to_string());
      }
    }
  }

  if let Ok(hostname) = std::env::var("HOSTNAME") {
    let trimmed = hostname.trim();
    if !trimmed.is_empty() {
      return Ok(trimmed.to_string());
    }
  }

  #[cfg(target_os = "macos")]
  {
    Ok("This Mac".to_string())
  }
  #[cfg(windows)]
  {
    Ok("This PC".to_string())
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    Ok("This Computer".to_string())
  }
}

/// Clear any cached Firebase ID token held in memory by a running
/// `justfixit-agent` process via local IPC (`set_auth_token(null)`).
///
/// Best-effort: if no agent is running or IPC fails, logs a warning without
/// masking the primary auth outcome, since persisted credentials have already
/// been removed or invalidated.
pub(crate) async fn clear_agent_auth_token(
  agent_state: &crate::commands::AgentState,
  caller: &str,
) {
  let connected = if agent_state.ipc.is_connected().await {
    true
  } else {
    let is_running = {
      let mut proc = agent_state.process.lock().await;
      proc.is_running().await
    };
    if is_running {
      agent_state.ipc.connect().await.is_ok()
    } else {
      false
    }
  };
  if connected {
    if let Err(e) = agent_state
      .ipc
      .call("set_auth_token", Some(serde_json::json!({ "token": null })))
      .await
    {
      log::warn!("[auth] {caller}: failed to clear agent token: {e}");
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn handle_refresh_outcome<FSave, FDelete>(
  refresh_result: Result<TokenResponse, RefreshError>,
  stored: &TokenResponse,
  now_secs: u64,
  auth_state: &AuthState,
  start_epoch: u64,
  agent_state: &crate::commands::AgentState,
  save_fn: FSave,
  delete_fn: FDelete,
) -> Result<AuthSessionInfo, String>
where
  FSave: FnOnce(&TokenResponse) -> Result<(), String>,
  FDelete: FnOnce(),
{
  // Atomically check epoch + local_only and perform any synchronous Keychain
  // save/delete under `token_io_lock`, releasing the lock BEFORE any `.await`.
  enum RefreshPostAction {
    Done(Result<AuthSessionInfo, String>),
    ClearAgentAndErr { caller: &'static str, err: String },
  }

  let post_action = {
    let _io_guard = auth_state.lock_token_io();
    if auth_state.current_session_epoch() != start_epoch {
      log::info!(
        "[auth] refresh_auth_token: discarding stale refresh result (epoch {start_epoch} != {})",
        auth_state.current_session_epoch()
      );
      RefreshPostAction::ClearAgentAndErr {
        caller: "refresh_auth_token(stale_epoch)",
        err: "stale_session: signed out while token refresh was in progress".to_string(),
      }
    } else if crate::settings::is_local_only_active() {
      log::info!(
        "[auth] refresh_auth_token: discarding refresh result because local-only mode became active"
      );
      RefreshPostAction::ClearAgentAndErr {
        caller: "refresh_auth_token(local_only_active)",
        err: "transient: token refresh disabled in local-only mode".to_string(),
      }
    } else {
      match refresh_result {
        Ok(refreshed) => match save_fn(&refreshed) {
          Ok(()) => RefreshPostAction::Done(Ok(AuthSessionInfo::from(refreshed))),
          Err(e) => RefreshPostAction::Done(Err(e)),
        },
        Err(e) if e.kind == RefreshFailureKind::Permanent => {
          // Firebase confirmed the refresh token is revoked/expired — clear
          // persisted credentials atomically under `token_io_lock`, then clear
          // any in-memory token held by the running `justfixit-agent` process.
          delete_fn();
          RefreshPostAction::ClearAgentAndErr {
            caller: "refresh_auth_token",
            err: format!("permanent: {}", e.message),
          }
        }
        Err(e) => {
          // Transient offline/5xx failure: never delete the stored refresh token.
          if auth_confirmed_within_grace(stored.last_auth_confirmed_at, now_secs) {
            RefreshPostAction::Done(Err(format!("transient: {}", e.message)))
          } else {
            RefreshPostAction::ClearAgentAndErr {
              caller: "refresh_auth_token",
              err: format!("grace_expired: {}", e.message),
            }
          }
        }
      }
    }
  };

  match post_action {
    RefreshPostAction::Done(res) => res,
    RefreshPostAction::ClearAgentAndErr { caller, err } => {
      clear_agent_auth_token(agent_state, caller).await;
      Err(err)
    }
  }
}

pub(crate) async fn refresh_auth_token_with_local_only(
  local_only: bool,
  auth_state: &AuthState,
  agent_state: &crate::commands::AgentState,
) -> Result<AuthSessionInfo, String> {
  let start_epoch = auth_state.current_session_epoch();
  if local_only {
    log::info!(
      "[auth] local-only mode enabled — skipping token refresh (persisted credentials preserved)"
    );
    clear_agent_auth_token(agent_state, "refresh_auth_token(local_only)").await;
    return Err("transient: token refresh disabled in local-only mode".to_string());
  }
  let Some(stored) = load_token() else {
    clear_agent_auth_token(agent_state, "refresh_auth_token").await;
    return Err("No stored token".to_string());
  };
  handle_refresh_outcome(
    refresh_token_internal(&stored.refresh_token).await,
    &stored,
    unix_now_secs(),
    auth_state,
    start_epoch,
    agent_state,
    save_token,
    delete_token,
  )
  .await
}

#[tauri::command]
pub async fn refresh_auth_token(
  auth_state: tauri::State<'_, AuthState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
) -> Result<AuthSessionInfo, String> {
  refresh_auth_token_with_local_only(
    crate::settings::is_local_only_active(),
    &auth_state,
    &agent_state,
  )
  .await
}

async fn refresh_token_internal(refresh_token: &str) -> Result<TokenResponse, RefreshError> {
  if crate::settings::is_local_only_active() {
    return Err(RefreshError {
      kind: RefreshFailureKind::Transient,
      message: "token refresh disabled in local-only mode".to_string(),
    });
  }
  let cfg = load_auth_config();
  let client = build_auth_http_client().map_err(|message| RefreshError {
    kind: RefreshFailureKind::Transient,
    message,
  })?;

  let url = format!(
    "{}?key={}",
    FIREBASE_REFRESH_URL,
    cfg.firebase_api_key.expose_secret()
  );

  // Strip request URL from reqwest errors so `?key=<firebase_api_key>` never leaks (#194).
  let resp = client
    .post(&url)
    .form(&[
      ("grant_type", "refresh_token"),
      ("refresh_token", refresh_token),
    ])
    .send()
    .await
    .map_err(|e| RefreshError {
      // Request never completed — network down, DNS failure, timeout.
      kind: RefreshFailureKind::Transient,
      message: format!("Refresh failed: {}", e.without_url()),
    })?;

  if !resp.status().is_success() {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let kind = classify_refresh_error(status, &body);
    return Err(RefreshError {
      kind,
      message: format!("Refresh error: HTTP {status}"),
    });
  }

  let fb: FirebaseRefreshResponse = resp.json().await.map_err(|e| RefreshError {
    kind: RefreshFailureKind::Transient,
    message: format!("Refresh parse error: {}", e.without_url()),
  })?;

  let expires_in: u64 = fb.expires_in.parse().unwrap_or(3600);

  // Preserve user info from stored token
  let stored = load_token();

  Ok(TokenResponse {
    id_token: fb.id_token,
    refresh_token: fb.refresh_token,
    expires_in,
    email: stored.as_ref().map(|t| t.email.clone()).unwrap_or_default(),
    display_name: stored
      .as_ref()
      .map(|t| t.display_name.clone())
      .unwrap_or_default(),
    photo_url: stored.as_ref().and_then(|t| t.photo_url.clone()),
    local_id: fb.user_id,
    // Firebase just confirmed the refresh token: restart the offline grace window.
    last_auth_confirmed_at: unix_now_secs(),
  })
}

/// Atomically bump `session_epoch` and delete persisted credentials under
/// `AuthState::token_io_lock` so an in-flight refresh can never interleave
/// between its epoch check and Keychain write.
fn clear_token_atomically<FDelete: FnOnce()>(auth_state: &AuthState, delete_fn: FDelete) -> u64 {
  let _io_guard = auth_state.lock_token_io();
  let next_epoch = auth_state.bump_session_epoch();
  delete_fn();
  next_epoch
}

#[tauri::command]
pub async fn clear_stored_token(
  auth_state: tauri::State<'_, AuthState>,
  agent_state: tauri::State<'_, crate::commands::AgentState>,
) -> Result<(), String> {
  // Atomically bump session_epoch and delete persisted token under token_io_lock
  // before releasing the lock and clearing the agent's in-memory token.
  clear_token_atomically(&auth_state, delete_token);
  clear_agent_auth_token(&agent_state, "clear_stored_token").await;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn auth_session_info_projection_excludes_tokens() {
    let token = TokenResponse {
      id_token: "secret-id-jwt".to_string(),
      refresh_token: "secret-refresh-token".to_string(),
      expires_in: 3600,
      email: "user@example.com".to_string(),
      display_name: "Test User".to_string(),
      photo_url: Some("https://example.com/p.png".to_string()),
      local_id: "uid-123".to_string(),
      last_auth_confirmed_at: 0,
    };
    let info = AuthSessionInfo::from(&token);
    let value = serde_json::to_value(&info).expect("serialize AuthSessionInfo");
    assert_eq!(value["local_id"], "uid-123");
    assert_eq!(value["expires_in"], 3600);
    assert!(
      value.get("id_token").is_none(),
      "AuthSessionInfo must never serialize id_token"
    );
    assert!(
      value.get("refresh_token").is_none(),
      "AuthSessionInfo must never serialize refresh_token"
    );
  }

  #[test]
  fn callback_parser_ignores_favicon_and_rejects_bad_state() {
    assert_eq!(
      parse_callback_request(
        "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "s123"
      ),
      CallbackOutcome::Ignore
    );
    assert_eq!(
      parse_callback_request(
        "POST /auth/callback?state=s123&code=abc HTTP/1.1\r\n\r\n",
        "s123"
      ),
      CallbackOutcome::Ignore
    );
    assert_eq!(
      parse_callback_request(
        "GET /auth/callback?state=wrong&code=abc HTTP/1.1\r\n\r\n",
        "s123"
      ),
      CallbackOutcome::InvalidState
    );
    assert_eq!(
      parse_callback_request("GET /auth/callback?code=abc HTTP/1.1\r\n\r\n", "s123"),
      CallbackOutcome::InvalidState
    );
    assert_eq!(
      parse_callback_request(
        "GET /auth/callback?state=s123&code=good%2Dcode HTTP/1.1\r\n\r\n",
        "s123"
      ),
      CallbackOutcome::Code("good-code".to_string())
    );
  }

  #[test]
  fn current_user_projection_excludes_tokens() {
    let user = CurrentUser {
      email: "grandma@example.com".to_string(),
      display_name: "Grandma".to_string(),
      photo_url: None,
    };
    let value = serde_json::to_value(&user).expect("serialize CurrentUser");

    assert!(
      value.get("email").is_some(),
      "expected email key in serialized CurrentUser"
    );
    assert!(
      value.get("id_token").is_none(),
      "CurrentUser must never serialize an id token"
    );
    assert!(
      value.get("refresh_token").is_none(),
      "CurrentUser must never serialize a refresh token"
    );
  }

  // --- refresh failure classification -------------------------------
  //
  // These prove get_stored_token's "only delete on confirmed-permanent
  // failure" rule holds without a live OAuth round-trip: real Firebase
  // error shapes classify as Permanent, everything else (malformed body,
  // unrecognized code, 5xx) classifies as Transient.

  #[test]
  fn recognized_permanent_codes_classify_as_permanent() {
    for code in [
      "TOKEN_EXPIRED",
      "INVALID_REFRESH_TOKEN",
      "USER_DISABLED",
      "USER_NOT_FOUND",
    ] {
      let body = format!(r#"{{"error":{{"code":400,"message":"{code}"}}}}"#);
      let kind = classify_refresh_error(reqwest::StatusCode::BAD_REQUEST, &body);
      assert_eq!(
        kind,
        RefreshFailureKind::Permanent,
        "expected {code} to classify as Permanent"
      );
    }
  }

  #[test]
  fn permanent_code_with_trailing_detail_still_matches() {
    // Firebase sometimes appends detail after a colon, e.g.
    // "INVALID_REFRESH_TOKEN : Invalid refresh token."
    let body =
      r#"{"error":{"code":400,"message":"INVALID_REFRESH_TOKEN : Invalid refresh token."}}"#;
    let kind = classify_refresh_error(reqwest::StatusCode::BAD_REQUEST, body);
    assert_eq!(kind, RefreshFailureKind::Permanent);
  }

  #[test]
  fn unrecognized_error_code_classifies_as_transient() {
    let body = r#"{"error":{"code":400,"message":"SOME_NEW_CODE_WE_DONT_KNOW_ABOUT"}}"#;
    let kind = classify_refresh_error(reqwest::StatusCode::BAD_REQUEST, body);
    assert_eq!(
      kind,
      RefreshFailureKind::Transient,
      "unknown codes must never delete a stored session"
    );
  }

  #[test]
  fn malformed_json_body_classifies_as_transient() {
    let body = "<html>502 Bad Gateway</html>";
    let kind = classify_refresh_error(reqwest::StatusCode::BAD_REQUEST, body);
    assert_eq!(kind, RefreshFailureKind::Transient);
  }

  #[test]
  fn empty_body_classifies_as_transient() {
    let kind = classify_refresh_error(reqwest::StatusCode::BAD_REQUEST, "");
    assert_eq!(kind, RefreshFailureKind::Transient);
  }

  #[test]
  fn server_error_status_always_transient_even_with_permanent_looking_body() {
    // 5xx is Firebase's infra having a bad day, never the user's fault —
    // this must win even if the body happens to contain a recognized code.
    let body = r#"{"error":{"code":500,"message":"TOKEN_EXPIRED"}}"#;
    let kind = classify_refresh_error(reqwest::StatusCode::INTERNAL_SERVER_ERROR, body);
    assert_eq!(kind, RefreshFailureKind::Transient);
  }

  #[test]
  fn config_error_api_key_invalid_classifies_as_transient() {
    // "API key not valid" is a deployment/config problem, not proof the
    // user's refresh token is dead — must not wipe the session.
    let body =
      r#"{"error":{"code":400,"message":"API key not valid. Please pass a valid API key."}}"#;
    let kind = classify_refresh_error(reqwest::StatusCode::BAD_REQUEST, body);
    assert_eq!(kind, RefreshFailureKind::Transient);
  }

  #[test]
  fn tauri_csp_allows_google_avatar_host() {
    let conf = include_str!("../tauri.conf.json");
    assert!(
      conf.contains("https://*.googleusercontent.com"),
      "tauri.conf.json CSP img-src must allow https://*.googleusercontent.com for Google avatars"
    );
  }

  #[test]
  fn offline_grace_is_measured_from_last_confirmed_auth_not_agent_liveness() {
    const DAY: u64 = 24 * 60 * 60;
    let now = 2_000_000_000;
    assert!(auth_confirmed_within_grace(now - DAY, now));
    assert!(auth_confirmed_within_grace(now - 30 * DAY, now));
    assert!(!auth_confirmed_within_grace(now - 31 * DAY, now));
    // Legacy tokens without a confirmed-auth timestamp get no grace.
    assert!(!auth_confirmed_within_grace(0, now));
    // A far-future timestamp (tampered or broken clock) cannot extend grace.
    assert!(!auth_confirmed_within_grace(now + 10 * DAY, now));
    assert!(auth_confirmed_within_grace(now + 60, now));
  }

  #[test]
  fn legacy_token_json_without_timestamp_deserializes_with_zero() {
    let json = r#"{"id_token":"a","refresh_token":"b","expires_in":3600,"email":"","display_name":"","photo_url":null,"local_id":"u"}"#;
    let token: TokenResponse = serde_json::from_str(json).expect("legacy token parses");
    assert_eq!(token.last_auth_confirmed_at, 0);
    assert!(!auth_within_offline_grace(&token));
  }

  fn sample_token(last_auth_confirmed_at: u64) -> TokenResponse {
    TokenResponse {
      id_token: "test-id-token".to_string(),
      refresh_token: "test-refresh-token".to_string(),
      expires_in: 3600,
      email: "user@example.com".to_string(),
      display_name: "Test User".to_string(),
      photo_url: Some("https://example.com/avatar.png".to_string()),
      local_id: "uid-42".to_string(),
      last_auth_confirmed_at,
    }
  }

  #[test]
  fn bug043_get_current_user_rejects_expired_offline_grace() {
    const DAY: u64 = 24 * 60 * 60;
    let now = 2_000_000_000;

    // Inside the 30-day offline grace window -> returns display profile.
    let valid = project_current_user_at(Some(sample_token(now - 29 * DAY)), now)
      .expect("token within offline grace should project CurrentUser");
    assert_eq!(valid.email, "user@example.com");
    assert_eq!(valid.display_name, "Test User");
    assert_eq!(
      valid.photo_url.as_deref(),
      Some("https://example.com/avatar.png")
    );

    // Exact 30-day boundary still valid; 1 second past boundary returns None.
    assert!(project_current_user_at(Some(sample_token(now - 30 * DAY)), now).is_some());
    assert!(
      project_current_user_at(Some(sample_token(now - 30 * DAY - 1)), now).is_none(),
      "expired offline grace must return None so Settings matches Dashboard"
    );

    // Legacy tokens (0), far-future clock skew (>24h), and missing tokens return None.
    assert!(project_current_user_at(Some(sample_token(0)), now).is_none());
    assert!(project_current_user_at(Some(sample_token(now + 2 * DAY)), now).is_none());
    assert!(project_current_user_at(None, now).is_none());
  }

  #[tokio::test]
  async fn bug043_permanent_refresh_failure_deletes_token_without_running_agent() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("missing-agent.sock");
    let agent_state = crate::commands::AgentState {
      ipc: crate::ipc::AgentIpc::new(sock.clone()),
      process: tokio::sync::Mutex::new(crate::process::AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock,
      )),
    };

    let stored = sample_token(2_000_000_000);
    let auth_state = AuthState::new();
    let epoch = auth_state.current_session_epoch();
    let deleted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let deleted_flag = deleted.clone();

    let err = handle_refresh_outcome(
      Err(RefreshError {
        kind: RefreshFailureKind::Permanent,
        message: "Refresh error: HTTP 400".to_string(),
      }),
      &stored,
      2_000_000_100,
      &auth_state,
      epoch,
      &agent_state,
      |_| unreachable!("permanent failure must not save"),
      move || {
        deleted_flag.store(true, Ordering::SeqCst);
      },
    )
    .await
    .expect_err("permanent refresh failure must return Err");

    assert!(err.starts_with("permanent:"));
    assert!(deleted.load(Ordering::SeqCst));
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn bug043_permanent_refresh_failure_clears_running_agent_token_and_transient_preserves_it()
  {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&sock).expect("bind fake agent socket");
    let captured_calls: Arc<tokio::sync::Mutex<Vec<(String, serde_json::Value)>>> =
      Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let calls_srv = captured_calls.clone();

    let server_task = tokio::spawn(async move {
      loop {
        let Ok((stream, _)) = listener.accept().await else {
          return;
        };
        let calls = calls_srv.clone();
        tokio::spawn(async move {
          let (r, mut w) = tokio::io::split(stream);
          let mut r = BufReader::new(r);
          let mut line = String::new();
          loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
              return;
            }
            let req: serde_json::Value = serde_json::from_str(&line).expect("valid JSON-RPC");
            let id = req["id"].clone();
            let method = req["method"].as_str().unwrap_or_default().to_string();
            let params = req["params"].clone();
            calls.lock().await.push((method, params));
            let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}});
            let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
          }
        });
      }
    });

    let agent_state = crate::commands::AgentState {
      ipc: crate::ipc::AgentIpc::new(sock.clone()),
      process: tokio::sync::Mutex::new(crate::process::AgentProcess::new(
        dir.path().join("nonexistent-agent"),
        sock,
      )),
    };
    agent_state.ipc.connect().await.expect("connect fake agent");

    const DAY: u64 = 24 * 60 * 60;
    let now = 2_000_000_000;
    let valid_stored = sample_token(now - DAY);
    let auth_state = AuthState::new();
    let epoch = auth_state.current_session_epoch();

    // 1. Transient failure within grace: MUST NOT delete stored token or clear agent token.
    let deleted = Arc::new(AtomicBool::new(false));
    let d1 = deleted.clone();
    let err = handle_refresh_outcome(
      Err(RefreshError {
        kind: RefreshFailureKind::Transient,
        message: "network timeout".to_string(),
      }),
      &valid_stored,
      now,
      &auth_state,
      epoch,
      &agent_state,
      |_| unreachable!(),
      move || d1.store(true, Ordering::SeqCst),
    )
    .await
    .expect_err("transient failure must return Err");
    assert!(err.starts_with("transient:"));
    assert!(!deleted.load(Ordering::SeqCst));
    assert!(
      captured_calls.lock().await.is_empty(),
      "transient refresh failure inside grace must not clear agent token"
    );

    // 2. Permanent failure: MUST delete stored token AND call set_auth_token(null) on agent.
    let deleted = Arc::new(AtomicBool::new(false));
    let d2 = deleted.clone();
    let err = handle_refresh_outcome(
      Err(RefreshError {
        kind: RefreshFailureKind::Permanent,
        message: "Refresh error: HTTP 400".to_string(),
      }),
      &valid_stored,
      now,
      &auth_state,
      epoch,
      &agent_state,
      |_| unreachable!(),
      move || d2.store(true, Ordering::SeqCst),
    )
    .await
    .expect_err("permanent failure must return Err");
    assert!(err.starts_with("permanent:"));
    assert!(
      deleted.load(Ordering::SeqCst),
      "permanent refresh failure must delete stored token"
    );
    {
      let calls = captured_calls.lock().await;
      assert_eq!(calls.len(), 1);
      assert_eq!(calls[0].0, "set_auth_token");
      assert!(
        calls[0]
          .1
          .get("token")
          .is_some_and(serde_json::Value::is_null),
        "expected set_auth_token({{token: null}}), got {:?}",
        calls[0].1
      );
    }

    // 3. Grace-expired transient failure: keeps disk refresh token intact, clears agent in-memory token.
    captured_calls.lock().await.clear();
    let expired_stored = sample_token(now - 31 * DAY);
    let deleted = Arc::new(AtomicBool::new(false));
    let d3 = deleted.clone();
    let err = handle_refresh_outcome(
      Err(RefreshError {
        kind: RefreshFailureKind::Transient,
        message: "offline".to_string(),
      }),
      &expired_stored,
      now,
      &auth_state,
      epoch,
      &agent_state,
      |_| unreachable!(),
      move || d3.store(true, Ordering::SeqCst),
    )
    .await
    .expect_err("grace-expired failure must return Err");
    assert!(err.starts_with("grace_expired:"));
    assert!(
      !deleted.load(Ordering::SeqCst),
      "grace-expired failure must not delete refresh token on disk"
    );
    {
      let calls = captured_calls.lock().await;
      assert_eq!(calls.len(), 1);
      assert_eq!(calls[0].0, "set_auth_token");
      assert!(calls[0]
        .1
        .get("token")
        .is_some_and(serde_json::Value::is_null));
    }

    // 4. Stale session_epoch (signOut occurred while refresh was in flight):
    // MUST discard the refreshed token without saving to Keychain and clear agent token.
    captured_calls.lock().await.clear();
    let start_epoch = auth_state.current_session_epoch();
    auth_state.bump_session_epoch();
    let saved = Arc::new(AtomicBool::new(false));
    let s1 = saved.clone();
    let err = handle_refresh_outcome(
      Ok(sample_token(now)),
      &valid_stored,
      now,
      &auth_state,
      start_epoch,
      &agent_state,
      move |_| {
        s1.store(true, Ordering::SeqCst);
        Ok(())
      },
      || unreachable!(),
    )
    .await
    .expect_err("stale session_epoch refresh must be discarded");
    assert!(
      err.starts_with("stale_session:"),
      "expected stale_session error, got: {err}"
    );
    assert!(
      !saved.load(Ordering::SeqCst),
      "stale refresh MUST NOT write refreshed token back to OS Keychain"
    );
    {
      let calls = captured_calls.lock().await;
      assert_eq!(calls.len(), 1);
      assert_eq!(calls[0].0, "set_auth_token");
      assert!(calls[0]
        .1
        .get("token")
        .is_some_and(serde_json::Value::is_null));
    }

    server_task.abort();
  }

  #[tokio::test]
  async fn local_only_skips_token_refresh_without_deleting_credentials() {
    let default_settings = crate::settings::Settings::default();
    let persisted_local_only = crate::settings::Settings {
      local_only: true,
      ..crate::settings::Settings::default()
    };

    for (label, local_only) in [
      (
        "persisted local_only=true",
        crate::settings::is_local_only_enabled_with_env(&persisted_local_only, None),
      ),
      (
        "JUSTFIXIT_LOCAL_ONLY=1",
        crate::settings::is_local_only_enabled_with_env(&default_settings, Some("1")),
      ),
      (
        "JUSTFIXIT_LOCAL_ONLY=true",
        crate::settings::is_local_only_enabled_with_env(&default_settings, Some("true")),
      ),
    ] {
      assert!(local_only, "{label} must activate local_only");

      let auth_state = AuthState::new();
      // Zero outbound HTTP calls; returns Ok(None) cleanly without touching stored credentials.
      let token = get_stored_token_internal_with_local_only(local_only, &auth_state)
        .await
        .expect("local_only get_stored_token_internal must not error");
      assert!(token.is_none(), "{label}: expected None token");

      let dir = tempfile::tempdir().unwrap();
      let sock = dir.path().join("missing-agent.sock");
      let agent_state = crate::commands::AgentState {
        ipc: crate::ipc::AgentIpc::new(sock.clone()),
        process: tokio::sync::Mutex::new(crate::process::AgentProcess::new(
          dir.path().join("nonexistent-agent"),
          sock,
        )),
      };

      // Returns transient error (never permanent, never deletes persisted credentials, zero HTTP).
      let err = refresh_auth_token_with_local_only(local_only, &auth_state, &agent_state)
        .await
        .expect_err("local_only refresh_auth_token must skip refresh");
      assert!(
        err.starts_with("transient:"),
        "{label}: expected transient error so persisted credentials are preserved, got: {err}"
      );
      assert!(err.contains("local-only"), "{label}: got {err}");
    }
  }

  #[test]
  fn reconcile_stored_token_refresh_blocks_keychain_resurrection_local_only_and_stale_delete() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let now = 2_000_000_000;
    let stored = sample_token(now - 60);
    let auth_state = AuthState::new();

    // 1. Stale epoch on Ok(refreshed): MUST NOT resurrect Keychain or return token.
    let epoch1 = auth_state.current_session_epoch();
    auth_state.bump_session_epoch();
    let saved = Arc::new(AtomicBool::new(false));
    let s1 = saved.clone();
    let res = reconcile_stored_token_refresh(
      Ok(sample_token(now)),
      &stored,
      now,
      &auth_state,
      epoch1,
      || false,
      move |_| {
        s1.store(true, Ordering::SeqCst);
        Ok(())
      },
      || unreachable!("Ok branch must not delete"),
    )
    .expect("stale epoch returns Ok(None)");
    assert!(res.is_none());
    assert!(
      !saved.load(Ordering::SeqCst),
      "stale-epoch refresh must never write back to OS Keychain"
    );

    // 2. Stale epoch on Permanent failure (e.g. old user's refresh rejected after
    //    a new user signed in via start_oauth): MUST NOT delete the new session's token!
    let epoch2 = auth_state.current_session_epoch();
    assert!(auth_state.advance_session_epoch_if_matches(epoch2).is_ok());
    let deleted = Arc::new(AtomicBool::new(false));
    let d1 = deleted.clone();
    let res = reconcile_stored_token_refresh(
      Err(RefreshError {
        kind: RefreshFailureKind::Permanent,
        message: "TOKEN_EXPIRED".to_string(),
      }),
      &stored,
      now,
      &auth_state,
      epoch2,
      || false,
      |_| unreachable!(),
      move || d1.store(true, Ordering::SeqCst),
    )
    .expect("stale epoch permanent error returns Ok(None)");
    assert!(res.is_none());
    assert!(
      !deleted.load(Ordering::SeqCst),
      "stale-epoch Permanent error must NOT delete a newly signed-in session's token"
    );

    // 3. local_only flipped ON while refresh was in flight: MUST NOT save or return token.
    let epoch3 = auth_state.current_session_epoch();
    let saved_lo = Arc::new(AtomicBool::new(false));
    let s2 = saved_lo.clone();
    let res = reconcile_stored_token_refresh(
      Ok(sample_token(now)),
      &stored,
      now,
      &auth_state,
      epoch3,
      || true,
      move |_| {
        s2.store(true, Ordering::SeqCst);
        Ok(())
      },
      || unreachable!(),
    )
    .expect("local_only transition returns Ok(None)");
    assert!(res.is_none());
    assert!(
      !saved_lo.load(Ordering::SeqCst),
      "refresh completing after local_only=true must not write to Keychain"
    );

    // 4. Atomic serialization under `token_io_lock`: `clear_token_atomically`
    //    cannot interleave between an epoch check and `save_token` — a concurrent
    //    thread clearing the token must wait for or preempt the critical section,
    //    so post-clear state never ends up with a stale saved token.
    let shared_state = Arc::new(AuthState::new());
    let keychain_present = Arc::new(AtomicBool::new(true));
    let start_epoch = shared_state.current_session_epoch();
    let cleared_epoch = {
      let kc = keychain_present.clone();
      clear_token_atomically(&shared_state, move || kc.store(false, Ordering::SeqCst))
    };
    assert_eq!(cleared_epoch, start_epoch + 1);
    let kc_after = keychain_present.clone();
    let after_clear = reconcile_stored_token_refresh(
      Ok(sample_token(now)),
      &stored,
      now,
      &shared_state,
      start_epoch,
      || false,
      move |_| {
        kc_after.store(true, Ordering::SeqCst);
        Ok(())
      },
      || unreachable!(),
    )
    .expect("post-clear stale refresh returns Ok(None)");
    assert!(after_clear.is_none());
    assert!(
      !keychain_present.load(Ordering::SeqCst),
      "atomic clear_token_atomically + token_io_lock must prevent Keychain resurrection"
    );
  }

  #[test]
  fn start_oauth_and_current_user_enforce_local_only_fail_closed() {
    assert!(
      enforce_start_oauth_allowed(false).is_ok(),
      "start_oauth must be allowed when local_only is false"
    );
    let err = enforce_start_oauth_allowed(true)
      .expect_err("start_oauth must fail closed when local_only is true");
    assert!(
      err.to_ascii_lowercase().contains("local-only"),
      "error should clearly mention Local-Only Mode, got: {err}"
    );

    let now = 2_000_000_000;
    let valid_token = sample_token(now - 60);
    assert!(
      project_current_user_with_local_only(false, Some(valid_token.clone()), now).is_some(),
      "valid token within grace should project CurrentUser when local_only is false"
    );
    assert!(
      project_current_user_with_local_only(true, Some(valid_token), now).is_none(),
      "get_current_user must align with get_stored_token and return None in local_only mode"
    );
  }

  #[test]
  fn store_pending_oauth_recovers_from_poisoned_mutexes() {
    let state = std::sync::Arc::new(AuthState::new());
    let s1 = std::sync::Arc::clone(&state);
    let _ = std::thread::spawn(move || {
      let _g1 = s1.pkce_verifier.lock().unwrap();
      let _g2 = s1.pending_provider.lock().unwrap();
      panic!("intentional poison for recovery test");
    })
    .join();

    assert!(state.pkce_verifier.lock().is_err());
    assert!(state.pending_provider.lock().is_err());

    store_pending_oauth(&state, "verifier-123".to_string(), "google".to_string());

    assert_eq!(
      *state
        .pkce_verifier
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner),
      Some("verifier-123".to_string())
    );
    assert_eq!(
      *state
        .pending_provider
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner),
      Some("google".to_string())
    );
  }
}
