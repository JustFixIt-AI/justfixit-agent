# Ephemeral Sandbox PR Test Runners — Roadmap & RFC (`OSS-6`)

> **Status:** Open RFC / Help Wanted — no VM runner infrastructure is live yet. Pick up any phase below by commenting on [`JustFixIt-AI/justfixit-cloud-ce#26`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/issues/26)!

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md).*

Today, community JFX 1.0 fix pull requests run fork-safe static and schema validation (`contents: read` only, dual TypeScript/Rust validation). Static checks catch syntax errors, denied operations, and missing rollback blocks — **but they cannot prove that a fix works and cleanly rolls back on a real OS.**

**OSS-6** designs an **opt-in, advisory-only, ephemeral sandbox PR test runner ecosystem** inspired by:

- **Nixpkgs `OfBorg` + `Hydra`:** untrusted pre-merge evaluation separated from protected post-merge signing.
- **WinGet `SandboxTest.ps1`:** clean-state disposable VM testing before maintainer review.
- **BOINC quorum + adaptive replication:** require independent agreement from distinct operators before trusting volunteer compute.
- **Tor `BadExit` quarantine:** automatically isolate divergent or misbehaving nodes.
- **SigmaHQ maturity tiers (`experimental → test → stable`):** promote packages based on reproducible verification evidence.

---

## Seven Non-Negotiable Security Invariants

Any implementation of OSS-6 **must** preserve all seven invariants:

1. **Zero official signing keys & zero GitHub write tokens on volunteer runners.** Runners hold only their own self-generated Ed25519 key and emit **advisory-only** attestations. Official signing, merge, and catalog promotion stay on protected maintainer infrastructure.
2. **Ephemeral, snapshot-reverted VM isolation with network egress disabled.** Each work unit runs in a fresh disposable VM snapshot (Hyper-V / Windows Sandbox / QEMU+KVM / Tart / Firecracker) with outbound network disabled during fix execution, then hard-reverts immediately afterward.
3. **2-independent-runner quorum (`>= 2` distinct maintainer-verified operators).** Passing advisory status requires matching `verdict: "pass"` attestations from at least 2 distinct maintainer-verified operator identities bound to `runner_pubkey` in the maintainer-signed runner registry (never self-asserted; multiple keys from one operator count as 1 vote). Mismatch triggers a 3rd distinct operator tiebreak and an anomaly flag for maintainer review.
4. **Exact SHA, nonce & content-hash binding.** Coordinator-issued `SandboxWorkUnitV1` jobs carry a coordinator Ed25519 signature, single-use `nonce`, bounded expiry (`<= 7200s`), and HTTPS/SSRF/`content_hash` download guards. Attestations carry an embedded Ed25519 signature (`signature` omitted, `signature_alg` included) over `justfixit-sandbox-attestation-v1\n || rfc8785Jcs(attestationWithoutSignature)` (unknown and duplicate keys rejected) binding `(work_unit_id, nonce, repo, pr_number, head_sha, package_id, package_version, content_hash, target_os, os_image_digest, timeout_seconds, network_egress, runner_pubkey)`. Stale, replayed, or altered payloads fail verification closed.
5. **Blind probationary calibration & `BadExit` quarantine.** `status` and `calibration_streak` are coordinator/registry-authoritative (never self-reported). New runners must pass `>= 10` consecutive **blind** golden-baseline calibration suites (expected verdicts withheld) before counting toward quorum. Divergence from quorum or golden baselines automatically quarantines the runner (`status: "quarantined"`).
6. **Fork-safe PR reporting.** PR workflows stay strictly `contents: read`. Verification and PR matrix commenting run in a separate `workflow_run` consumer over inert artifacts. Attestations never auto-merge or auto-sign.
7. **Zero PII & bounded scrubbed logs (`<= 64 KiB`).** Logs are truncated to `65536` bytes, stripped of control/ANSI sequences and local user paths, and checked free of credentials before upload.

---

## Wire Schemas (v1)

### `RunnerIdentityV1`

```json
{
  "schema_version": 1,
  "runner_id": "win11-sandbox-01",
  "operator_handle": "github-handle-or-org",
  "runner_pubkey": "<64-hex-ed25519-public-key>",
  "supported_os": ["windows-11-24h2"],
  "hypervisor": "hyper-v",
  "status": "probation",
  "calibration_streak": 0,
  "created_at": "2026-12-23T00:00:00Z"
}
```

Allowed `status` values: `"probation"`, `"active"`, `"quarantined"`, `"retired"`. `operator_handle`, `status`, and `calibration_streak` are authoritative only in the maintainer-signed runner registry; self-reported values are ignored for quorum eligibility and anti-Sybil counting.

### `SandboxWorkUnitV1`

Signing contract: **embedded Ed25519 signature** (with only `coordinator_signature` omitted and `coordinator_signature_alg` included) over RFC 8785 (JCS) canonical UTF-8 JSON bytes (no trailing newline). Parsers MUST reject unknown fields, duplicate JSON keys, unsafe numbers, lone surrogates, and non-object roots (fail closed).

```text
justfixit-sandbox-work-unit-v1\n || rfc8785Jcs(workUnitWithoutCoordinatorSignature)
```

```json
{
  "schema_version": 1,
  "work_unit_id": "wu-<uuid-v4>",
  "nonce": "<64-hex-csprng-nonce>",
  "repo": "JustFixIt-AI/justfixit-jfx",
  "pr_number": 42,
  "head_sha": "<40-hex-git-sha>",
  "package_id": "com.example.sample-fix",
  "package_version": "1.0.0",
  "content_hash": "sha256:<64-hex>",
  "package_url": "https://example.invalid/artifacts/package.jfx",
  "target_os": "windows-11-24h2",
  "os_image_digest": "sha256:<64-hex>",
  "timeout_seconds": 300,
  "network_egress": "disabled",
  "created_at": "2026-12-23T00:00:00Z",
  "expires_at": "2026-12-23T02:00:00Z",
  "coordinator_key_id": "coord-2026-01",
  "coordinator_signature_alg": "ed25519",
  "coordinator_signature": "<128-hex-ed25519-signature>"
}
```

Field bounds, enums & runner-side download guards:
- **Coordinator verification & replay protection:** verify `coordinator_signature` against pinned coordinator public keys (`coordinator_signature_alg == "ed25519"`), check `created_at <= now < expires_at` (`0 < expires_at - created_at <= 7200s`), and reject replayed `(work_unit_id, nonce)`.
- **Bounds & enums:** `timeout_seconds` integer in `[10, 900]` (hard-killed on expiry); `network_egress` MUST be `"disabled"` in v1; `target_os` MUST match the runner's `supported_os`; `content_hash` and `os_image_digest` use lowercase `sha256:<64-hex>`.
- **HTTPS & SSRF download guard:** `package_url` MUST be `https://` with TLS verification, no embedded credentials, and no insecure redirects; block loopback, link-local, RFC 1918 / IPv6 ULA private ranges, metadata endpoints (`169.254.169.254`), and non-443 ports (except local offline unit-test mocks), pinning resolved IPs against DNS rebinding.
- **Content-hash verification:** `content_hash` is the JFX canonical content hash over the parsed package JSON with `signatures` normalized/excluded per the JFX spec; runners enforce a download byte cap and verify `content_hash` before execution.

### `SandboxAttestationV1`

Signing contract: **embedded Ed25519 signature** (with only `signature` omitted and `signature_alg` included) over RFC 8785 (JCS) canonical UTF-8 JSON bytes (no trailing newline). Parsers MUST reject unknown fields, duplicate JSON keys, unsafe numbers, lone surrogates, and non-object roots (fail closed).

```text
justfixit-sandbox-attestation-v1\n || rfc8785Jcs(attestationWithoutSignature)
```

```json
{
  "schema_version": 1,
  "work_unit_id": "wu-<uuid-v4>",
  "nonce": "<64-hex-csprng-nonce>",
  "repo": "JustFixIt-AI/justfixit-jfx",
  "pr_number": 42,
  "head_sha": "<40-hex-git-sha>",
  "package_id": "com.example.sample-fix",
  "package_version": "1.0.0",
  "content_hash": "sha256:<64-hex>",
  "target_os": "windows-11-24h2",
  "os_image_digest": "sha256:<64-hex>",
  "timeout_seconds": 300,
  "network_egress": "disabled",
  "runner_id": "win11-sandbox-01",
  "runner_pubkey": "<64-hex-ed25519-public-key>",
  "verdict": "pass",
  "stages": {
    "pre_flight": "pass",
    "dry_run": "pass",
    "apply": "pass",
    "verify": "pass",
    "rollback": "pass",
    "clean_state_diff": "pass"
  },
  "duration_ms": 18420,
  "log_sha256": "sha256:<64-hex>",
  "scrubbed_log_excerpt": "<max 65536 bytes UTF-8, redacted, no PII>",
  "completed_at": "2026-12-23T00:05:00Z",
  "signature_alg": "ed25519",
  "signature": "<128-hex-ed25519-signature>"
}
```

Allowed `verdict` values: `"pass"`, `"fail"`, `"inconclusive"`, `"timeout"`, `"error"`. Allowed stage values: `"pass"`, `"fail"`, `"skipped"`, `"timeout"`, `"error"`. `duration_ms` MUST be an integer in `[0, timeout_seconds * 1000]`; `network_egress` MUST be `"disabled"`; `signature_alg` MUST be `"ed25519"`; `log_sha256` MUST equal `sha256:<64-hex>` of the exact UTF-8 bytes of `scrubbed_log_excerpt` (`<= 65536` bytes). Verifiers enforce single-use `work_unit_id`, echoed `nonce`, and freshness (`completed_at` within `[created_at, expires_at + grace]`).

---

## 4-Phase Contributor Roadmap

### Phase 1 — Local Disposable Sandbox Harness (`jfx sandbox-test`)
**Best starting point for a first contributor.**
- Wrap local disposable VMs (Hyper-V / Windows Sandbox / QEMU+KVM / Tart / Firecracker) behind a clean driver interface.
- Disable outbound network during fix execution and always revert to the clean snapshot afterward.
- Execute the full lifecycle: `pre_flight → dry-run → apply → verify → rollback → clean-state diff`.
- Emit a signed `SandboxAttestationV1` JSON document with a scrubbed `<= 64 KiB` log excerpt and `log_sha256`.
- Include deterministic offline unit tests with a mock VM driver.

### Phase 2 — Signed Attestation Verifier & Fork-Safe Advisory PR Reporter
- Build zero-dependency `@justfixit/sandbox-attest` (Node.js 22+ built-ins) verifying:
  - Embedded Ed25519 signature over `justfixit-sandbox-attestation-v1\n || rfc8785Jcs(attestationWithoutSignature)` (only `signature` omitted, `signature_alg` included, unknown and duplicate keys rejected).
  - Exact binding to `(work_unit_id, nonce, repo, pr_number, head_sha, package_id, package_version, content_hash, target_os, os_image_digest, timeout_seconds, network_egress, runner_pubkey)`.
  - Log size cap (`<= 64 KiB`) and `log_sha256` (`sha256:<64-hex>`) match.
- Add a separate `workflow_run` GitHub Actions commenter that reads inert attestation artifacts and posts an advisory OS/stage matrix on the PR (PR workflow itself remains strictly `contents: read`). The reporter must follow strict hardening requirements: SHA-pinned actions, minimal permissions, never executing artifact contents, no untrusted values in `run:`/expressions, provenance binding to repo/head SHA/run/PR, artifact size and zip-slip limits, and escaping of the log excerpt and mentions before posting.

### Phase 3 — Volunteer Runner Pool, 2-Runner Quorum & `BadExit` Coordinator
- Build a stateless work-unit queue issuing bounded `SandboxWorkUnitV1` jobs to registered runners.
- Enforce probationary calibration (`>= 10` consecutive golden-baseline matches before quorum eligibility).
- Aggregate `>= 2` distinct-operator verdicts for a passing quorum badge; dispatch a 3rd-runner tiebreak on mismatch.
- Automatically quarantine divergent runners (`status: "quarantined"` / Tor `BadExit` pattern).

### Phase 4 — Sigma-Style Maturity Tier Integration (`experimental → test → stable`)
- Wire quorum-verified sandbox attestations into package maturity metadata and maintainer review checklists.
- Allow community fixes to progress from `experimental` to `test` and `stable` with transparent cross-OS apply + rollback proof.

---

## How to Pick Up a Phase

1. **Claim a phase** by commenting on [`JustFixIt-AI/justfixit-cloud-ce#26`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/issues/26) (`RFC / Roadmap (OSS-6): Ephemeral Sandbox PR Test Runners (Help Wanted)`).
2. **Start small:** A single PR implementing the Phase 1 schema types + mock driver + one hypervisor backend (e.g., QEMU+KVM or Windows Sandbox) is ideal.
3. **Keep PRs fork-safe & DCO-signed:** Use `git commit -s` (DCO 1.1), include offline unit tests, and never commit keys, tokens, or personal paths.
4. **Preserve the trust boundary:** No runner code path may require official signing keys, GitHub write tokens, or live network egress during fix execution.

## License

Documentation and source code are licensed under **Apache License 2.0**.
