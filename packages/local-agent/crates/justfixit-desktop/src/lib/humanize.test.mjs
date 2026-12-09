import { test } from "node:test";
import assert from "node:assert/strict";
import { humanizeFixError } from "./humanize.ts";

test("humanizeFixError does not mask -32602 security refusals as transient timeouts", () => {
  const killSwitch = humanizeFixError("RPC error -32602: KillSwitchEngaged");
  assert.match(killSwitch ?? "", /temporarily paused for safety/i);
  assert.doesNotMatch(killSwitch ?? "", /took a bit too long/i);

  const badSig = humanizeFixError("RPC error -32602: SignatureRejected (bad Ed25519 signature)");
  assert.match(badSig ?? "", /security signature/i);
  assert.doesNotMatch(badSig ?? "", /took a bit too long/i);

  const noKey = humanizeFixError(
    "RPC error -32602: no trusted public key configured (set JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX)"
  );
  assert.match(noKey ?? "", /security signature/i);
  assert.doesNotMatch(noKey ?? "", /JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX/);
  assert.doesNotMatch(noKey ?? "", /took a bit too long/i);
});

test("humanizeFixError still humanizes genuine consent-token expiry cleanly", () => {
  const expired = humanizeFixError("RPC error -32602: consent token invalid or expired");
  assert.equal(expired, "That took a bit too long — please try again.");
});

test("humanizeFixError translates elevation cancellation, missing pkexec, and access denied errors", () => {
  const cancelled = humanizeFixError("PrivilegeError::UserCancelled (-128)");
  assert.match(cancelled ?? "", /cancelled the administrator permission prompt/i);

  const linuxMissing = humanizeFixError("PrivilegeError::UnsupportedPlatform (pkexec missing)");
  assert.match(linuxMissing ?? "", /PolicyKit\/pkexec/i);

  const accessDenied = humanizeFixError("Step failed: ERROR_ACCESS_DENIED on Windows Update cache");
  assert.match(accessDenied ?? "", /Settings → Permissions/i);
});
