# How-To: Small Business & Team Private Repair Hub (`OSS-3` / `@justfixit/cloud-ce`)

> **TL;DR:** Run a **private, self-hosted JustFixIt.AI fix hub** for your small business, school, homelab fleet, or MSP — **$0 software license (Apache-2.0)**, zero external data egress, your own Ed25519 signing key, per-technician API keys, canary rollouts, instant revocation, and persistent compliance audit exports.

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md). Implementation PR: [`justfixit-cloud-ce#22`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/pull/22).*

---

## Prerequisites

- **Docker + Docker Compose** (for the hub server).
- **Node.js 22+** and built `justfixit-cloud-ce` workspace (`pnpm install --frozen-lockfile && pnpm build`) for the `catalog-cli.js` commands below.
- An offline directory outside any Git repository for your company's private signing key (e.g., `"$HOME/.justfixit-corp-keys"`).

---

## 1. Generate Your Company Signing Key (Keep Offline)

```sh
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$HOME/.justfixit-corp-keys"
```

Store `catalog-private.pem` safely (`0600`, **never** commit it to Git or copy it onto the web server). Only the public key hex (`catalog-public.hex`) goes on the server and employee endpoints.

## 2. Build & Sign Your Private Fix Catalog (With Canary Rollout & Revocation)

Draft or convert internal fixes with `jfx convert` or [`jfx draft`](BYO_LLM_FIX_DRAFTING.md), then build and sign your company catalog:

```sh
# Standard release (sequence 1)
node packages/cloud-ce/dist/catalog-cli.js build \
  --source ./my-company-fixes \
  --out ./packages/cloud-ce/catalog \
  --private-key "$HOME/.justfixit-corp-keys/catalog-private.pem" \
  --sequence 1 \
  --expires-in-days 30

# Staged canary rollout + instant revocation of a broken internal version (sequence 2)
node packages/cloud-ce/dist/catalog-cli.js build \
  --source ./my-company-fixes \
  --out ./packages/cloud-ce/catalog \
  --private-key "$HOME/.justfixit-corp-keys/catalog-private.pem" \
  --sequence 2 \
  --ring canary \
  --rollout-pct 25 \
  --revoke com.company.old-printer-fix@1.0.0
```

Increment `--sequence` monotonically on every release so endpoints reject rollback attempts.

## 3. Start the Hub With Persistent Audit Logging & Per-Technician Keys

```sh
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
export CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat "$HOME/.justfixit-corp-keys/catalog-public.hex")"

# Optional per-technician keys for actor-attributed audit trails
export CLOUD_CE_API_KEYS_JSON='{"alice":"jfx_alice_replace_with_random_key","bob":"jfx_bob_replace_with_random_key"}'

(cd packages/cloud-ce && docker compose up -d)
```

Outcome audit logs persist across container restarts in the `cloud_ce_state` Docker volume (`outcomes.jsonl`, mode `0600`, controlled by `CLOUD_CE_DATA_DIR`). When the file grows past 2× the in-memory window it is archived as `outcomes-<timestamp>-<id>.jsonl` and never deleted, so prune archives per your retention policy.

## 4. Pin Employee Endpoints via Intune, GPO, Jamf, or Ansible

Generate an HTTPS-only `catalog-policy.json` and ready-to-deploy MDM installation scripts. Run this from the repository root (the `./fleet-policy` output directory is created there):

```sh
node packages/cloud-ce/dist/catalog-cli.js fleet-policy \
  --url https://fixes.yourcompany.com \
  --public-key "$HOME/.justfixit-corp-keys/catalog-public.hex" \
  --org "Your Company IT" \
  --out-dir ./fleet-policy
```

Generated artifacts:

| File | Target | Notes |
| :--- | :--- | :--- |
| `catalog-policy.json` | Cross-platform | Standard admin-owned policy pinning your HTTPS hub & public key (`self_hosted_catalog_url`, `self_hosted_public_key`) |
| `install-policy-windows.ps1` | Intune / GPO | Writes `%ProgramData%\JustFixItPolicy\catalog-policy.json` with locked `icacls` |
| `install-policy-macos.sh` | Jamf / MDM | Writes `/Library/Application Support/JustFixItPolicy/catalog-policy.json` (`root:wheel`, `0644`) |
| `install-policy-linux.sh` | Ansible / MDM | Writes `/etc/justfixit/catalog-policy.json` (`root:root`, `0644`) |

The agent refuses a `catalog-policy.json` that contains any field it does not know, and fails closed. If you generated the bundle with an earlier preview that wrote a top-level `schema_version`, generate and deploy it again.

## 5. Export Audit Logs (JSON or Spreadsheet-Safe CSV)

The primary `CLOUD_CE_API_KEY` exports every actor's records; per-technician keys export only their own. Anonymous mode cannot export.

```sh
# Filtered JSON audit trail for a specific technician
curl -H "Authorization: Bearer $CLOUD_CE_API_KEY" \
  "http://127.0.0.1:8080/api/v1/audit/outcomes?actor=actor:alice&limit=100"

# Spreadsheet-safe CSV export (CWE-1236 formula injection neutralized)
curl -H "Authorization: Bearer $CLOUD_CE_API_KEY" \
  "http://127.0.0.1:8080/api/v1/audit/outcomes?format=csv" \
  -o audit-outcomes.csv
```

## Security Checklist for Production Teams

- Put `cloud-ce` behind TLS (Caddy, Nginx, Cloudflare Tunnel, or Cloud Run) — never expose plain HTTP off-loopback.
- Rotate `CLOUD_CE_API_KEY` and per-technician entries in `CLOUD_CE_API_KEYS_JSON` when staff leave.
- Back up `outcomes.jsonl` on your normal compliance schedule, and keep `catalog-private.pem` strictly offline.
- Optionally monitor your internal hub with an [Independent Transparency Witness](TRANSPARENCY_WITNESS.md) to catch unintended rollbacks or upcoming catalog expiry.

## See Also

- [Self-Hosting Guide](SELF_HOSTING.md) — full environment variable reference & BYO-GCP Cloud Run Free Tier
- [Community Catalog Taps](COMMUNITY_TAPS.md) — publish signed niche catalogs (the agent does not install from taps yet)
- [Volunteer Signed Read-Only Mirrors](VOLUNTEER_MIRROR.md) — cache your catalog closer to branch offices

## License

Apache License 2.0.
