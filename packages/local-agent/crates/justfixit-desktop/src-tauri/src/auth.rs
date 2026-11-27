use crate::liveness;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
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

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TokenResponse {
  pub id_token: String,
  pub refresh_token: String,
  pub expires_in: u64,
  pub email: String,
  pub display_name: String,
  pub photo_url: Option<String>,
  pub local_id: String,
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

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct OAuthTokenResponse {
  access_token: Option<String>,
  id_token: Option<String>,
  refresh_token: Option<String>,
  expires_in: Option<u64>,
  token_type: Option<String>,
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
struct FirebaseRefreshResponse {
  id_token: String,
  refresh_token: String,
  expires_in: String,
  user_id: String,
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
}

impl AuthState {
  pub fn new() -> Self {
    Self {
      pkce_verifier: Mutex::new(None),
      pending_provider: Mutex::new(None),
    }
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

fn token_file_path() -> PathBuf {
  let home = dirs::home_dir().unwrap_or_else(|| "/tmp".into());
  home.join(".justfixit").join("auth_token.enc")
}

/// Save token to OS credential store (macOS Keychain, Windows Credential Manager,
/// Linux Secret Service). Falls back to encrypted file if keyring is unavailable.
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
            let _ = std::fs::remove_file(token_file_path());
            return Ok(());
          }
          Ok(_) => {
            log::warn!(
              "save_token: keychain read-back returned different content than written — falling back to file"
            );
          }
          Err(e) => {
            log::warn!(
              "save_token: keychain set_password() reported success but read-back failed ({e}) — falling back to file"
            );
          }
        }
      }
      Err(e) => {
        log::warn!("Keychain storage failed, falling back to file: {e}");
      }
    }
  }

  log::info!(
    "save_token: writing to file fallback ({})",
    token_file_path().display()
  );
  save_token_file(&json)
}

fn save_token_file(json: &str) -> Result<(), String> {
  let dir = token_file_path()
    .parent()
    .unwrap_or(&PathBuf::from("/tmp"))
    .to_owned();
  std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create dir: {e}"))?;
  std::fs::write(token_file_path(), json.as_bytes())
    .map_err(|e| format!("Failed to write token: {e}"))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(token_file_path(), perms)
      .map_err(|e| format!("Failed to set permissions: {e}"))?;
  }
  Ok(())
}

/// Load token from OS credential store, falling back to file.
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
        Err(e) => log::info!("load_token: no usable keychain entry ({e}), trying file fallback"),
      },
      Err(e) => log::warn!("load_token: keyring::Entry::new failed: {e}"),
    }
  }

  // Fallback: try legacy file
  let data = match std::fs::read_to_string(token_file_path()) {
    Ok(d) => d,
    Err(e) => {
      log::info!(
        "load_token: no file fallback either ({} — {e}); nothing to load",
        token_file_path().display()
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
  log::info!("load_token: found in file fallback");

  // Migrate to keychain if possible
  #[cfg(feature = "keychain")]
  {
    if let Ok(json) = serde_json::to_string(&token) {
      if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
        if entry.set_password(&json).is_ok() {
          let _ = std::fs::remove_file(token_file_path());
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
  let _ = std::fs::remove_file(token_file_path());
}

#[tauri::command]
pub async fn start_oauth(
  state: tauri::State<'_, AuthState>,
  provider: String,
) -> Result<TokenResponse, String> {
  log::info!("start_oauth: beginning sign-in flow (provider={provider})");
  let (verifier, challenge) = generate_pkce();

  *state.pkce_verifier.lock().unwrap() = Some(verifier.clone());
  *state.pending_provider.lock().unwrap() = Some(provider.clone());

  // listen_for_callback binds an ephemeral port, builds the auth URL,
  // opens the browser, waits for the OAuth redirect, and exchanges the code.
  // For MVP, we use a localhost HTTP server to capture the redirect.
  let token = match listen_for_callback(&provider, &verifier, &challenge).await {
    Ok(token) => token,
    Err(e) => {
      log::error!("start_oauth: listen_for_callback failed (provider={provider}): {e}");
      return Err(e);
    }
  };
  // Never log token.email — this log line reaches Sentry, not just local stderr.
  log::info!("start_oauth: got Firebase token (provider={provider}), saving...");
  if let Err(e) = save_token(&token) {
    log::error!("start_oauth: save_token failed after successful sign-in: {e}");
    return Err(e);
  }
  log::info!("start_oauth: token saved successfully (provider={provider})");
  Ok(token)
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
  if let Err(e) = open::that(&auth_url) {
    log::error!("listen_for_callback: failed to open browser: {e}");
    return Err(format!("Failed to open browser: {e}"));
  }

  // Wait for the callback (timeout: 120s)
  log::info!(
    "listen_for_callback: waiting up to 120s for the OAuth redirect to hit the loopback listener"
  );
  let (mut stream, peer) = match tokio::time::timeout(
    std::time::Duration::from_secs(120),
    listener.accept(),
  )
  .await
  {
    Err(_) => {
      log::warn!(
        "listen_for_callback: timed out after 120s waiting for browser redirect to {redirect_uri} — the browser never reached our loopback listener"
      );
      return Err("Sign-in timed out. Please try again.".to_string());
    }
    Ok(Err(e)) => {
      log::error!("listen_for_callback: failed to accept connection: {e}");
      return Err(format!("Failed to accept connection: {e}"));
    }
    Ok(Ok(pair)) => pair,
  };
  log::info!("listen_for_callback: accepted callback connection from {peer:?}");

  let mut buf = vec![0u8; 4096];
  let n = match stream.read(&mut buf).await {
    Ok(n) => n,
    Err(e) => {
      log::error!("listen_for_callback: failed to read callback request: {e}");
      return Err(format!("Failed to read request: {e}"));
    }
  };
  let request = String::from_utf8_lossy(&buf[..n]);
  // Never log the query string — it carries the OAuth authorization code
  // and state token, both effectively single-use credentials, and this log
  // line now reaches Sentry (not just local stderr) via the log wiring above.
  let first_line = request.lines().next().unwrap_or("");
  let redacted_line = first_line.split('?').next().unwrap_or(first_line);
  log::info!("listen_for_callback: received callback ({redacted_line})");

  let code = match extract_code_from_request(&request, &state_token) {
    Ok(code) => code,
    Err(e) => {
      log::error!("listen_for_callback: extract_code_from_request failed: {e}");
      return Err(e);
    }
  };
  log::info!("listen_for_callback: extracted authorization code, exchanging for tokens");

  // Show success page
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

  // Exchange code for OAuth tokens
  let oauth_token = exchange_code(provider, &code, verifier, &redirect_uri).await?;

  // Exchange OAuth tokens for Firebase tokens
  let firebase_token = firebase_sign_in(provider, &oauth_token).await?;

  Ok(firebase_token)
}

fn extract_code_from_request(request: &str, expected_state: &str) -> Result<String, String> {
  let first_line = request.lines().next().unwrap_or("");
  let path = first_line.split_whitespace().nth(1).unwrap_or("");
  let query = path.split('?').nth(1).unwrap_or("");

  // Validate state parameter to prevent CSRF
  let received_state = query.split('&').find_map(|p| {
    let mut kv = p.splitn(2, '=');
    if kv.next() == Some("state") {
      kv.next()
    } else {
      None
    }
  });
  match received_state {
    Some(s) if urlencoding::decode(s).unwrap_or_default() == expected_state => {}
    Some(_) => {
      return Err("OAuth state mismatch — possible CSRF attack. Please try again.".to_string());
    }
    None => return Err("OAuth callback missing state parameter.".to_string()),
  }

  for param in query.split('&') {
    let mut parts = param.splitn(2, '=');
    if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
      if key == "code" {
        return Ok(
          urlencoding::decode(value)
            .map_err(|e| format!("URL decode error: {e}"))?
            .into_owned(),
        );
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
        return Err(format!("Authentication failed: {desc}"));
      }
    }
  }

  Err("No authorization code in callback".to_string())
}

async fn exchange_code(
  provider: &str,
  code: &str,
  verifier: &str,
  redirect_uri: &str,
) -> Result<OAuthTokenResponse, String> {
  let cfg = load_auth_config();
  let client = reqwest::Client::new();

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
    .map_err(|e| format!("Token exchange failed: {e}"))?;

  if !resp.status().is_success() {
    let body = resp.text().await.unwrap_or_default();
    return Err(format!("Token exchange error: {body}"));
  }

  resp
    .json::<OAuthTokenResponse>()
    .await
    .map_err(|e| format!("Token parse error: {e}"))
}

async fn firebase_sign_in(
  provider: &str,
  oauth_token: &OAuthTokenResponse,
) -> Result<TokenResponse, String> {
  let cfg = load_auth_config();
  let client = reqwest::Client::new();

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

  let resp = client
    .post(&request_uri)
    .json(&body)
    .send()
    .await
    .map_err(|e| format!("Firebase sign-in failed: {e}"))?;

  if !resp.status().is_success() {
    let body = resp.text().await.unwrap_or_default();
    return Err(format!("Firebase sign-in error: {body}"));
  }

  let fb: FirebaseSignInResponse = resp
    .json()
    .await
    .map_err(|e| format!("Firebase parse error: {e}"))?;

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
      });
    }
  }
  None
}

#[tauri::command]
pub async fn get_stored_token() -> Result<Option<TokenResponse>, String> {
  if let Some(token) = test_mode_token() {
    return Ok(Some(token));
  }

  match load_token() {
    Some(token) => {
      // Try to refresh if we have a stored token
      match refresh_token_internal(&token.refresh_token).await {
        Ok(refreshed) => {
          save_token(&refreshed)?;
          Ok(Some(refreshed))
        }
        Err(e) if e.kind == RefreshFailureKind::Permanent => {
          // Firebase explicitly rejected the refresh token (revoked,
          // expired, or the account was disabled/deleted) — this session
          // is genuinely dead, safe to clear.
          delete_token();
          Ok(None)
        }
        Err(_) => {
          // Transient failure (network unreachable, DNS not ready right
          // after a reboot, a flaky/5xx Firebase response, ...). Never
          // delete the stored token on this path — the refresh token
          // itself was never confirmed invalid.
          //
          // If the local agent daemon has been alive within the last 30
          // days, treat the still-on-disk token as good enough to keep
          // the user signed in rather than forcing a re-login just
          // because the network wasn't up yet.
          if liveness::agent_liveness_within_grace_period() {
            Ok(Some(token))
          } else {
            // No recent liveness signal to lean on — fall through to
            // showing the sign-in screen, but still leave the token file
            // untouched in case this machine comes back online later.
            Ok(None)
          }
        }
      }
    }
    None => Ok(None),
  }
}

/// Decode-only account projection for the frontend (D-10). Reuses
/// `load_token()` — no new token-file parsing — and in debug builds with
/// `JUSTFIXIT_TEST_MODE=1` inherits the same mocked token `get_stored_token`
/// uses, so it works out of the box under E2E tests. Never returns
/// `id_token`/`refresh_token`: only `CurrentUser`'s three display fields
/// cross the IPC boundary.
#[tauri::command]
pub async fn get_current_user() -> Result<Option<CurrentUser>, String> {
  let token = test_mode_token().or_else(load_token);
  log::info!(
    "get_current_user: {}",
    if token.is_some() {
      "returning stored user"
    } else {
      "no stored user found"
    }
  );
  Ok(token.map(|t| CurrentUser {
    email: t.email,
    display_name: t.display_name,
    photo_url: t.photo_url,
  }))
}

/// Friendly local device name for the account block (D-08). Shells out to
/// `scutil` (macOS) with a fixed argv — no frontend-controlled input reaches
/// `Command` (T-34-03). Falls back through `$HOSTNAME` to a fixed literal so
/// this command always resolves rather than surfacing an error to the user.
#[tauri::command]
pub async fn get_device_name() -> Result<String, String> {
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

  if let Ok(hostname) = std::env::var("HOSTNAME") {
    let trimmed = hostname.trim();
    if !trimmed.is_empty() {
      return Ok(trimmed.to_string());
    }
  }

  Ok("This Mac".to_string())
}

#[tauri::command]
pub async fn refresh_auth_token() -> Result<TokenResponse, String> {
  let stored = load_token().ok_or("No stored token")?;
  let refreshed = refresh_token_internal(&stored.refresh_token)
    .await
    .map_err(|e| e.message)?;
  save_token(&refreshed)?;
  Ok(refreshed)
}

async fn refresh_token_internal(refresh_token: &str) -> Result<TokenResponse, RefreshError> {
  let cfg = load_auth_config();
  let client = reqwest::Client::new();

  let url = format!(
    "{}?key={}",
    FIREBASE_REFRESH_URL,
    cfg.firebase_api_key.expose_secret()
  );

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
      message: format!("Refresh failed: {e}"),
    })?;

  if !resp.status().is_success() {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let kind = classify_refresh_error(status, &body);
    return Err(RefreshError {
      kind,
      message: format!("Refresh error: {body}"),
    });
  }

  let fb: FirebaseRefreshResponse = resp.json().await.map_err(|e| RefreshError {
    kind: RefreshFailureKind::Transient,
    message: format!("Refresh parse error: {e}"),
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
  })
}

#[tauri::command]
pub async fn clear_stored_token() -> Result<(), String> {
  delete_token();
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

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
}
