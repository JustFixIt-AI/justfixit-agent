//! Subscription/billing status for the desktop app.
//!
//! Desktop had zero subscription awareness before this — no query, no
//! display, no gating. repair-api already has the real infrastructure
//! (`GET /api/v1/billing`, backed by Stripe webhooks that reconcile into
//! Firestore's `users`/`subscriptions` collections — the standard,
//! correct Stripe pattern: webhooks are the source of truth, this desktop
//! client never talks to Stripe directly). This module just consumes that
//! existing endpoint, authenticated with the signed-in user's Firebase ID
//! token (the same one `auth::get_stored_token` already manages).
//!
//! Feature gating by tier is deliberately NOT implemented here — which
//! specific features are Free vs Pro/Enterprise-restricted is a product
//! decision, not something to invent while wiring the query. This module
//! only exposes the query + a plan-status display in Settings.

use crate::auth;
use serde::{Deserialize, Serialize};

const BILLING_URL: &str = "https://api.justfixit.ai/api/v1/billing";
const BILLING_PORTAL_URL: &str = "https://api.justfixit.ai/api/v1/billing/portal";
const PRICING_PAGE_URL: &str = "https://justfixit.ai/pricing";

/// Optional restrictive environment variable disabling hosted billing requests
/// in community builds (`1`, `true`, `yes`, `on` — honored in debug & release).
pub const COMMUNITY_BUILD_ENV: &str = "JUSTFIXIT_COMMUNITY_BUILD";

/// Pure evaluator for deterministic unit tests: returns `true` when hosted
/// billing HTTP requests must be skipped (either `local_only` mode or community
/// build).
pub(crate) fn is_hosted_billing_disabled_with(
  settings: &crate::settings::Settings,
  local_only_env: Option<&str>,
  community_env: Option<&str>,
) -> bool {
  crate::settings::is_local_only_enabled_with_env(settings, local_only_env)
    || crate::settings::parse_local_only_env(community_env)
}

/// Returns `true` when hosted billing requests must be skipped in this process.
pub fn is_hosted_billing_disabled() -> bool {
  crate::settings::is_local_only_active()
    || crate::settings::parse_local_only_env(option_env!("VITE_JUSTFIXIT_COMMUNITY_BUILD"))
    || crate::settings::parse_local_only_env(std::env::var(COMMUNITY_BUILD_ENV).ok().as_deref())
}

#[derive(Debug, Deserialize)]
struct PortalSessionResponse {
  url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingInfo {
  pub tier: String,
  pub status: String,
  pub current_period_end: Option<String>,
  pub cancel_at_period_end: bool,
}

/// Allowed hosts for the Stripe-hosted billing portal opened via `open::that` (#194).
fn validate_billing_portal_url(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  let parsed =
    reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid billing portal URL: {e}"))?;
  if parsed.scheme() != "https" {
    return Err("Billing portal URL must use https://".to_string());
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("Billing portal URL must not contain embedded credentials".to_string());
  }
  if parsed.port().is_some_and(|p| p != 443) {
    return Err("Billing portal URL must use the standard HTTPS port".to_string());
  }
  let host = parsed
    .host_str()
    .ok_or_else(|| "Billing portal URL missing host".to_string())?
    .to_ascii_lowercase();
  let allowed = host == "billing.stripe.com"
    || host == "checkout.stripe.com"
    || crate::manifest::is_allowed_host(&host);
  if !allowed {
    return Err(format!("Untrusted billing portal host rejected: {host}"));
  }
  Ok(parsed.to_string())
}

fn build_billing_client() -> Result<reqwest::Client, String> {
  crate::tls::hardened_http_client_builder()?
    .https_only(true)
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(10))
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .map_err(|e| format!("Failed to build HTTP client: {}", e.without_url()))
}

pub(crate) async fn get_billing_info_with_disabled(
  disabled: bool,
  auth_state: &auth::AuthState,
) -> Result<Option<BillingInfo>, String> {
  if disabled {
    log::info!("[billing] local-only/community mode enabled — skipping billing status request");
    return Ok(None);
  }
  let start_epoch = auth_state.current_session_epoch();
  let Some(token) = auth::get_stored_token_internal(auth_state).await? else {
    return Ok(None);
  };
  if auth_state.current_session_epoch() != start_epoch || is_hosted_billing_disabled() {
    return Ok(None);
  }

  let client = build_billing_client()?;

  let resp = client
    .get(BILLING_URL)
    .bearer_auth(&token.id_token)
    .send()
    .await
    .map_err(|e| format!("Failed to reach billing service: {}", e.without_url()))?;

  if !resp.status().is_success() {
    return Err(format!("Billing service returned {}", resp.status()));
  }

  let info = resp
    .json::<BillingInfo>()
    .await
    .map_err(|e| format!("Failed to parse billing response: {}", e.without_url()))?;
  Ok(Some(info))
}

/// Returns `None` when the user isn't signed in (there's nothing to query —
/// billing is tied to the Firebase account, not the device) or when
/// `local_only` / community build mode is active (zero outbound HTTP calls).
#[tauri::command]
pub async fn get_billing_info(
  auth_state: tauri::State<'_, auth::AuthState>,
) -> Result<Option<BillingInfo>, String> {
  get_billing_info_with_disabled(is_hosted_billing_disabled(), &auth_state).await
}

pub(crate) async fn open_billing_portal_with_disabled(
  disabled: bool,
  auth_state: &auth::AuthState,
) -> Result<(), String> {
  if disabled {
    return Err("Hosted billing is disabled in local-only or community mode".to_string());
  }
  let start_epoch = auth_state.current_session_epoch();
  let Some(token) = auth::get_stored_token_internal(auth_state).await? else {
    return Err("Not signed in".to_string());
  };
  if auth_state.current_session_epoch() != start_epoch || is_hosted_billing_disabled() {
    return Err("Session changed or hosted billing disabled".to_string());
  }

  let client = build_billing_client()?;

  let resp = client
    .post(BILLING_PORTAL_URL)
    .bearer_auth(&token.id_token)
    .send()
    .await
    .map_err(|e| format!("Failed to reach billing service: {}", e.without_url()))?;

  if !resp.status().is_success() {
    return Err(format!("Billing service returned {}", resp.status()));
  }

  let session = resp
    .json::<PortalSessionResponse>()
    .await
    .map_err(|e| format!("Failed to parse portal response: {}", e.without_url()))?;

  let safe_url = validate_billing_portal_url(&session.url)?;
  open::that_detached(&safe_url).map_err(|e| format!("Failed to open browser: {e}"))
}

/// Opens the Stripe-hosted billing portal for a signed-in paid subscriber
/// (repair-api rejects this with `BILLING_NO_CUSTOMER` for a free user who
/// never checked out — see `open_pricing_page` for that case instead).
#[tauri::command]
pub async fn open_billing_portal(
  auth_state: tauri::State<'_, auth::AuthState>,
) -> Result<(), String> {
  open_billing_portal_with_disabled(is_hosted_billing_disabled(), &auth_state).await
}

pub(crate) fn open_pricing_page_with_disabled(disabled: bool) -> Result<(), String> {
  if disabled {
    return Err("Hosted billing is disabled in local-only or community mode".to_string());
  }
  open::that_detached(PRICING_PAGE_URL).map_err(|e| format!("Failed to open browser: {e}"))
}

/// Opens the public pricing page — the upgrade path for a free user, who
/// has no Stripe customer yet for the portal flow above.
#[tauri::command]
pub async fn open_pricing_page() -> Result<(), String> {
  open_pricing_page_with_disabled(is_hosted_billing_disabled())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn billing_portal_url_allows_stripe_and_justfixit_https() {
    assert!(validate_billing_portal_url("https://billing.stripe.com/p/session/test_123").is_ok());
    assert!(validate_billing_portal_url("https://checkout.stripe.com/c/pay/cs_test_123").is_ok());
    assert!(validate_billing_portal_url("https://justfixit.ai/billing").is_ok());
    assert!(validate_billing_portal_url("https://app.justfixit.ai/billing").is_ok());
  }

  #[test]
  fn billing_portal_url_rejects_untrusted_schemes_and_hosts() {
    for bad in [
      "file:///Applications/Calculator.app",
      "javascript:alert(1)",
      "http://billing.stripe.com/p/session/test",
      "https://evil.example.com/billing",
      "https://billing.stripe.com.evil.com/p/session",
      "https://user:pass@billing.stripe.com/p/session",
      "https://billing.stripe.com:8443/p/session",
    ] {
      assert!(
        validate_billing_portal_url(bad).is_err(),
        "must reject unsafe billing portal URL: {bad}"
      );
    }
  }

  #[tokio::test]
  async fn local_only_or_community_mode_skips_all_hosted_billing_requests() {
    let default_settings = crate::settings::Settings::default();
    assert!(
      !is_hosted_billing_disabled_with(&default_settings, None, None),
      "default settings must keep hosted billing enabled"
    );

    let local_only_settings = crate::settings::Settings {
      local_only: true,
      ..crate::settings::Settings::default()
    };
    assert!(is_hosted_billing_disabled_with(
      &local_only_settings,
      None,
      None
    ));
    assert!(is_hosted_billing_disabled_with(
      &default_settings,
      Some("1"),
      None
    ));
    assert!(is_hosted_billing_disabled_with(
      &default_settings,
      Some("true"),
      None
    ));
    assert!(is_hosted_billing_disabled_with(
      &default_settings,
      None,
      Some("1")
    ));

    let auth_state = auth::AuthState::new();
    // Zero outbound HTTP calls or browser launches when disabled.
    let info = get_billing_info_with_disabled(true, &auth_state)
      .await
      .unwrap();
    assert!(info.is_none());

    let portal_err = open_billing_portal_with_disabled(true, &auth_state)
      .await
      .expect_err("open_billing_portal must refuse in local-only/community mode");
    assert!(portal_err.contains("disabled"));

    let pricing_err = open_pricing_page_with_disabled(true)
      .expect_err("open_pricing_page must refuse in local-only/community mode");
    assert!(pricing_err.contains("disabled"));
  }
}
