# How-To: Run a Volunteer Signed Read-Only Mirror (`OSS-1` / `@justfixit/mirror-node`)

> **TL;DR:** Help keep the JustFixIt.AI signed fix catalog fast and resilient from any spare Linux box, homelab server, or VPS in under 2 minutes. Zero signing keys, zero runtime dependencies, ~2.4 MB disk for the live 320-package catalog.

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md). Implementation PR: [`justfixit-cloud-ce#21`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/pull/21) (`packages/mirror-node/`).*

---

## Why Volunteer Mirrors Are Safe (Zero-Trust)

A mirror is simply a **verified, read-only static cache**. It cannot forge or alter a fix because:

- **Zero signing keys required:** Mirrors never hold private keys.
- **Verify-before-promote:** `@justfixit/mirror-node` verifies the official Ed25519 catalog signature, optional revocations signature, monotonic `sequence`, `expires_at`, and every package's constant-time `sha256:` / `sha384:` digest *before* promoting a snapshot.
- **Client-side re-verification:** `justfixit-agent` verifies every signature, digest, `sequence`, and expiration again fail-closed before caching or executing anything.
- **Pinned catalog public key:**
  ```text
  14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc
  ```
  *(Matches the agent's catalog/revocations/pointer key — distinct from the individual JFX package key.)*

## Requirements

- **Docker + Docker Compose** (recommended), **or** **Node.js 22+** (zero external npm runtime dependencies).
- **Disk:** ~2.4 MB for the live 320-package catalog (plus any historical immutable snapshots you choose to retain).
- **Bandwidth:** ~1.6 MB cold download; incremental re-syncs reuse already-verified immutable `.jfx` files.
- **TLS:** Automatic HTTPS via the bundled Caddy profile if exposing publicly on ports `80`/`443`.

---

## Quickstart 1 — Docker Compose (Recommended)

From `packages/mirror-node/` in `justfixit-cloud-ce`:

```sh
cd packages/mirror-node

# 1. Start a localhost-only mirror (binds 127.0.0.1:8090)
docker compose up -d --build

# 2. Verify cryptographic sync & health
curl -s http://127.0.0.1:8090/health
```

### Expose Publicly with Automatic HTTPS (Caddy)

Point a DNS `A`/`AAAA` record for `mirror.your-domain.org` at your host, ensure ports `80` and `443` are reachable, and run:

```sh
MIRROR_DOMAIN=mirror.your-domain.org docker compose --profile caddy up -d --build
```

Caddy automatically obtains and renews TLS certificates and reverse-proxies read-only traffic to the hardened non-root mirror container (`read_only: true`, `no-new-privileges:true`).

---

## Quickstart 2 — Node.js 22+ CLI (No Docker)

```sh
cd packages/mirror-node

# Build once (requires TypeScript / tsc)
npm exec tsc

# 1. Run a one-shot verified sync into ./data
node dist/cli.js sync \
  --upstream https://updates.justfixit.ai \
  --data-dir ./data

# 2. Serve strictly read-only (re-syncs every 6 hours = 21600s)
node dist/cli.js serve \
  --data-dir ./data \
  --host 127.0.0.1 \
  --port 8090 \
  --sync-interval-seconds 21600

# 3. Independently verify any live mirror (health crawler)
node dist/cli.js check --url https://mirror.your-domain.org
```

---

## Connecting `justfixit-agent` to a Mirror

Users and operators can opt in to one or more verified mirrors as a 5xx/outage fallback behind the authoritative CDN (`https://updates.justfixit.ai`):

```sh
export JUSTFIXIT_CATALOG_MIRRORS="https://mirror.your-domain.org"
```

The agent fetches from the primary CDN first and falls back to mirrors only on transport or `5xx` errors — applying the exact same cryptographic verification to every response.

## Security Guarantees

| Guarantee | How It Is Enforced |
| :--- | :--- |
| No tampered catalogs | Ed25519 signature check (`justfixit-catalog-v1\n` or `v2\n \|\| SHA384`) before promotion & on every client |
| No tampered `.jfx` packages | Constant-time `sha256:` / `sha384:` digest check + per-package signature verification in the agent |
| No rollback or freeze attacks | Monotonic `sequence >= previousSequence` and `expires_at > now` enforced on every sync |
| No path traversal / symlink escapes | Rejects `..`, `%2e`, `%2f`, `%5c`; validates `realpathSync` stays inside `dataDir` |
| Strictly read-only HTTP | Only `GET`, `HEAD`, and `OPTIONS` allowed (`405` for all other methods) |
| Last-known-good preserved | Failed syncs leave the previously verified snapshot and `/health` intact |

## Troubleshooting

- **First sync fails with `signature verification FAILED`:** Confirm you are running the latest `mirror-node` build pinned to `14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc` (not the package signing key) and that your host clock is accurate via NTP.
- **Mirror appears stale:** Check `docker compose logs -f mirror` for upstream connectivity issues; failed syncs intentionally retain the last-known-good snapshot rather than serving unverified data.
- **Want to verify someone else's mirror?** Pair your mirror with an [Independent Transparency Witness](TRANSPARENCY_WITNESS.md) (`--mirror https://mirror.your-domain.org`).

## License

Apache License 2.0.
