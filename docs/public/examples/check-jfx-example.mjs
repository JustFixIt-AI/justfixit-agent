/* global process, URL, console, structuredClone */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { validatePackage } from "../../../packages/jfx-lang/src/validator.ts";
import { dryRunPackage } from "../../../packages/jfx-lang/src/dry-run.ts";
import {
  computeContentHash,
  derivePublicKeyHex,
  signContentHash,
  verifyPackage,
} from "../../../packages/jfx-lang/src/signature-contract.ts";

assert.deepEqual(process.argv.slice(2), ["--dry-run"], "Pass --dry-run; this checker only previews and tests in memory.");
const pkg = JSON.parse(await readFile(new URL("./preview.jfx.json", import.meta.url), "utf8"));
assert.deepEqual(validatePackage(pkg), { valid: true, errors: [] });
assert.equal(pkg.signatures.content_hash, computeContentHash(pkg));
assert.equal(verifyPackage(pkg, "00".repeat(32)).valid, false, "Unsigned preview must not verify");
console.log("PASS: unsigned package structure, operations, and canonical content hash");

for (const platform of ["windows", "macos", "linux"]) {
  const result = dryRunPackage(pkg, platform);
  assert.equal(result.valid, true);
  assert.equal(result.plan.length, 1);
  assert.equal(result.plan[0].operation_name, "GET_OS_VERSION");
  assert.notEqual(result.plan[0].platform_command.executable, "noop");
  console.log(`PASS: ${platform} plan translation (no execution)`);
}

const invalid = structuredClone(pkg);
invalid.execution.steps[0].op = "NOT_A_JFX_OPERATION";
assert.equal(validatePackage(invalid).valid, false);
console.log("PASS: unknown operation rejected");

// Ephemeral test keys never leave memory. These are not agent trust roots.
const seed = randomBytes(32).toString("hex");
const publicKey = derivePublicKeyHex(seed);
const wrongPublicKey = derivePublicKeyHex(randomBytes(32).toString("hex"));
const signed = structuredClone(pkg);
const hash = computeContentHash(signed);
const signature = signContentHash(hash, seed);
signed.signatures = {
  content_hash: hash,
  signature_format: "ed25519",
  vendor: { signer: "Ephemeral example author", signature },
  platform: { signer: "Ephemeral example author", signature },
};
assert.equal(verifyPackage(signed, publicKey).valid, true);
assert.equal(verifyPackage(signed, wrongPublicKey).valid, false);
const tampered = structuredClone(signed);
tampered.metadata.description += " Changed after signing.";
assert.equal(verifyPackage(tampered, publicKey).valid, false);
console.log("PASS: cryptographic helper accepts matching key, rejects wrong key and body tampering");

// Track the current contract/validator mismatch instead of inventing a certificate.
const signedValidation = validatePackage(signed);
if (signedValidation.valid) {
  console.log("PASS: validator accepts this signed package with the optional certificate absent");
} else {
  assert.ok(signedValidation.errors.length > 0);
  assert.ok(signedValidation.errors.every((error) => error.path.endsWith(".certificate")));
  console.log("KNOWN BLOCKER: validator rejects the contract's optional certificate");
  console.log("Signed-package workflow release validation remains blocked; helper checks alone do not clear it");
}
if (signedValidation.valid) {
  console.log("PASS: preview and helper tests complete; no repair executed, no signed file or keys written");
} else {
  console.log("PARTIAL: preview and helper checks passed, but signed-package validation is blocked by a known issue; no repair executed, no signed file or keys written");
}
