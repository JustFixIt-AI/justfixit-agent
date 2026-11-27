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

/// Returns `None` when the user isn't signed in (there's nothing to query —
/// billing is tied to the Firebase account, not the device) rather than an
/// error, since Settings always calls this on mount regardless of sign-in
/// state, same convention as `account.load()`/`permissions.load()`.
#[tauri::command]
pub async fn get_billing_info() -> Result<Option<BillingInfo>, String> {
  let Some(token) = auth::get_stored_token().await? else {
    return Ok(None);
  };

  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(10))
    .build()
    .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

  let resp = client
    .get(BILLING_URL)
    .bearer_auth(&token.id_token)
    .send()
    .await
    .map_err(|e| format!("Failed to reach billing service: {e}"))?;

  if !resp.status().is_success() {
    return Err(format!("Billing service returned {}", resp.status()));
  }

  let info = resp
    .json::<BillingInfo>()
    .await
    .map_err(|e| format!("Failed to parse billing response: {e}"))?;
  Ok(Some(info))
}

/// Opens the Stripe-hosted billing portal for a signed-in paid subscriber
/// (repair-api rejects this with `BILLING_NO_CUSTOMER` for a free user who
/// never checked out — see `open_pricing_page` for that case instead).
#[tauri::command]
pub async fn open_billing_portal() -> Result<(), String> {
  let Some(token) = auth::get_stored_token().await? else {
    return Err("Not signed in".to_string());
  };

  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(10))
    .build()
    .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

  let resp = client
    .post(BILLING_PORTAL_URL)
    .bearer_auth(&token.id_token)
    .send()
    .await
    .map_err(|e| format!("Failed to reach billing service: {e}"))?;

  if !resp.status().is_success() {
    return Err(format!("Billing service returned {}", resp.status()));
  }

  let session = resp
    .json::<PortalSessionResponse>()
    .await
    .map_err(|e| format!("Failed to parse portal response: {e}"))?;

  open::that(&session.url).map_err(|e| format!("Failed to open browser: {e}"))
}

/// Opens the public pricing page — the upgrade path for a free user, who
/// has no Stripe customer yet for the portal flow above.
#[tauri::command]
pub async fn open_pricing_page() -> Result<(), String> {
  open::that(PRICING_PAGE_URL).map_err(|e| format!("Failed to open browser: {e}"))
}
