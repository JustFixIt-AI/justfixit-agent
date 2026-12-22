import { test } from "node:test";
import assert from "node:assert/strict";
import { classifyRefreshError } from "./auth-refresh.ts";

test("permanent, stale-session, and grace-expired backend refresh errors end the UI session", () => {
  assert.equal(classifyRefreshError("permanent: TOKEN_EXPIRED"), "permanent");
  assert.equal(classifyRefreshError(new Error("permanent: INVALID_REFRESH_TOKEN")), "permanent");
  assert.equal(classifyRefreshError("grace_expired: network offline > 30 days"), "permanent");
  assert.equal(classifyRefreshError("stale_session: signed out while token refresh was in progress"), "permanent");
  assert.equal(classifyRefreshError("No stored token"), "permanent");
});

test("network and transient upstream errors classify as transient", () => {
  assert.equal(classifyRefreshError("transient: Token refresh request failed: dns error"), "transient");
  assert.equal(classifyRefreshError("Token refresh request failed: dns error"), "transient");
  assert.equal(classifyRefreshError("Token refresh failed (503): Service Unavailable"), "transient");
  assert.equal(classifyRefreshError(new Error("timeout")), "transient");
});
