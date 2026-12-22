/**
 * Classifies an error returned by the Tauri `refresh_auth_token` command.
 *
 * The Rust backend prefixes unrecoverable auth errors (invalid/revoked refresh
 * token, disabled user, cleared session) with `"permanent:"` and expired
 * offline grace windows with `"grace_expired:"`. Both end the active UI
 * session. All other errors (`"transient:"`, offline, DNS/TLS timeout, HTTP
 * 5xx) are transient and preserve the cached user session while retrying.
 */
export function classifyRefreshError(err: unknown): "permanent" | "transient" {
  const message = err instanceof Error ? err.message : String(err);
  const lower = message.toLowerCase();
  if (
    lower.startsWith("permanent:") ||
    lower.startsWith("grace_expired:") ||
    lower.startsWith("stale_session:") ||
    lower.includes("no stored token")
  ) {
    return "permanent";
  }
  return "transient";
}
