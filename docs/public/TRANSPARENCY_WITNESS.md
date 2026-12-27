# How-To: Run an Independent Transparency Witness (`OSS-5` / `@justfixit/witness-node`)

> **TL;DR:** Independently verify JustFixIt.AI signed catalog releases, catch split-view/equivocation attacks, rollbacks, alias drift, mirror divergence, and upcoming expiration — with a **zero-dependency**, read-only watchdog and a tamper-evident hash-chained audit log (`witness-log.jsonl`).

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md). Implementation PR: [`justfixit-cloud-ce#24`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/pull/24) (`packages/witness-node/`).*

---

## Why Run a Transparency Witness?

Even with Ed25519 signatures, an operator key could theoretically be misused to serve different catalogs at the same `sequence` (**equivocation**), serve an older valid catalog (**rollback**), or drift between `updates.justfixit.ai` and `justfixit.ai/downloads/manifest.json`. Running an independent witness turns trust into verifiable monitoring — inspired by Certificate Transparency.

- **Zero signing keys required:** Pure read-only observer pinning the official catalog/revocations/pointer Ed25519 key:
  ```text
  14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc
  ```
- **Zero runtime dependencies:** Pure Node.js 22+ built-ins (`node:crypto`, `node:dns/promises`, `node:fs`, `node:net`).
- **Tamper-evident log:** Appends every observation to a `0600`, symlink-refusing, SHA-256 hash-chained `witness-log.jsonl`. If an existing log is edited, the witness **fails closed** instead of extending it.

---

## Quickstart 1 — Docker Compose (Recommended)

From `packages/witness-node/` in `justfixit-cloud-ce`:

```sh
cd packages/witness-node

# Runs hourly as non-root `witness` user (read_only: true, no-new-privileges:true)
docker compose up -d --build
docker compose logs -f witness
```

Optionally pass `WITNESS_MIRROR_URLS` (comma-separated) and `WITNESS_WEBHOOK_URL` (HTTPS) in your environment or `.env` file.

---

## Quickstart 2 — Node.js 22+ CLI (Cron / CI / Ad-Hoc)

```sh
cd packages/witness-node

# Build once
npm exec tsc

# 1. One-shot check: primary CDN + manifest alias parity
node dist/cli.js once \
  --primary https://updates.justfixit.ai \
  --manifest-alias https://justfixit.ai/downloads/manifest.json \
  --log ./witness-log.jsonl

# 2. Cross-check volunteer mirrors & send SSRF-guarded webhook alerts
node dist/cli.js once \
  --primary https://updates.justfixit.ai \
  --manifest-alias https://justfixit.ai/downloads/manifest.json \
  --mirror https://mirror.example.org \
  --webhook-url https://hooks.example.org/alerts \
  --log ./witness-log.jsonl

# 3. Independently verify the entire hash chain
node dist/cli.js verify-log --log ./witness-log.jsonl

# 4. Run continuously every hour
node dist/cli.js watch --interval-seconds 3600 --log ./witness-log.jsonl
```

### Exit Codes (Ideal for CI & Cron)

| Command | `0` | `2` | `1` |
| :--- | :--- | :--- | :--- |
| `once` | Clean (warnings allowed) | **Critical alert detected** | Operational error or tampered log |
| `verify-log` | Hash chain intact | **Hash chain invalid/tampered** | Missing or unreadable log file |

---

## What It Detects

| Alert Code | Severity | Meaning |
| :--- | :--- | :--- |
| `EQUIVOCATION_SAME_SEQUENCE` | critical | Same `sequence` observed with a different `catalog.json` SHA-256 |
| `ROLLBACK_DETECTED` | critical | `sequence` strictly less than previous max recorded in log |
| `INVALID_CATALOG_SIGNATURE` | critical | Missing or invalid Ed25519 signature on `catalog.json` |
| `INVALID_REVOCATIONS_SIGNATURE` | critical | `revocations.json` present without a valid Ed25519 signature |
| `INVALID_POINTER_SIGNATURE` | critical | `pointer.json` missing `.sig`, invalid, expired, or rolled back |
| `MANIFEST_SHA256_MISMATCH` | critical | `manifest.json` catalog SHA-256 disagrees with fetched `catalog.json` |
| `MANIFEST_ALIAS_PARITY_DRIFT` | critical | Alias manifest disagrees with primary on catalog directory or SHA-256 |
| `REVOCATIONS_WITHHELD` | critical | The primary serves its catalog but not `revocations.json` or its `.sig` (404, other HTTP status, network error or timeout) although the log holds an earlier verified list, from the primary or a mirror (repeats until both are served again) |
| `REVOCATIONS_ROLLBACK` | critical | Validly signed `revocations.json` has a lower `sequence` than the highest verified one in the log or, for the primary, on a mirror in the same check; the log includes lists seen on mirrors (repeats until corrected; a mirror that lags on the catalog too only gets `MIRROR_STALE`) |
| `REVOCATIONS_EQUIVOCATION` | critical | Validly signed `revocations.json` differs from the first one recorded at the same `sequence` (repeats until corrected) |
| `INVALID_REVOCATIONS_SEQUENCE` | critical / warning | Validly signed `revocations.json` has no positive integer `sequence`: critical once a sequenced list is in the log, otherwise a warning |
| `POINTER_WITHHELD` | warning | `pointer.json` returns 404 although the last recorded check verified it (reported once) |
| `MIRROR_DIVERGENCE` | critical | Mirror serves a different `catalog.json` SHA-256 at the same `sequence` |
| `POINTER_MISMATCH` | critical | Signed `pointer.json` sequence or catalog directory disagrees with the manifest/catalog it points to |
| `INVALID_CATALOG_SEQUENCE` | critical | A signed primary or mirror catalog has a missing, non-positive or non-integer `sequence` (defeats rollback detection) |
| `LOG_INTEGRITY_FAILURE` | critical | The log could not be appended (changed since verification / locked) |
| `CATALOG_EXPIRED` | critical | `expires_at` is missing, malformed, or in the past |
| `ENDPOINT_UNREACHABLE` | critical / warning | Primary (critical) or mirror/pointer (warning) failed, or revocations failed with no verified list in the log yet (warning) |
| `CATALOG_EXPIRING_SOON` | warning | `expires_at` is within `--expiry-warn-days` (default `30`) |
| `MIRROR_STALE` | warning | Mirror serves an older valid `sequence` than primary |

## SSRF-Guarded Webhook Alerting

When `--webhook-url` is configured:
- Only `https://` is permitted (unless `--allow-insecure-localhost` is explicitly set for local testing).
- All requests use `redirect: "error"`.
- DNS resolution blocks loopback, RFC 1918 private, CGNAT, link-local (`169.254.0.0/16`, `fe80::/10`), multicast, reserved, and IPv4-mapped IPv6 (`::ffff:...`) addresses.
- Payloads contain only public signed catalog metadata and alert records — zero PII, zero secrets.
- By default webhooks fire on `critical` alerts; pass `--webhook-on-warning` to include warnings.

## Using With Private Hubs

Pass `--primary https://fixes.yourcompany.com` and `--pubkey "$(cat catalog-public.hex)"` to monitor your own [Small Business Private Repair Hub](SMALL_BUSINESS.md) or [Community Tap](COMMUNITY_TAPS.md).

## See Also

- [Run a Volunteer Signed Read-Only Mirror](VOLUNTEER_MIRROR.md) — pair a witness with your mirror
- [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md) — full role index

## License

Apache License 2.0.
