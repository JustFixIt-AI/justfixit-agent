# Self-Hosting JustFixIt.AI (Community Edition)

JustFixIt.AI's core agent, JFX fix language, MCP server, SDKs, and **JustFixIt Cloud Community Edition (`justfixit-cloud-ce`)** are open-source under the Apache License 2.0. You can run a complete local or Bring-Your-Own-Cloud stack without relying on JustFixIt Cloud.

## Architecture Overview

A self-hosted deployment has three independent pieces:

1. **Local Agent (`justfixit-agent`):** Runs on Windows, macOS, or Linux, executes only typed JFX operations (zero arbitrary shell commands), creates pre-fix snapshots (including Linux LVM/Btrfs snapshots), verifies Ed25519 v1 and Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384` / `SHA-384`) signatures before running any package, enforces a signed remote `security_policy.toml` monotonic safety floor, supports live `.jfxsig.gz` signature packs, and includes an on-device `Phi-4` / `Phi-4-mini` triage router with background auto-fix defaulted **OFF**.
2. **Community Management Server (`@justfixit/cloud-ce`):** Serves your signed static `.jfx` catalog (`catalog.json` + `packages/<id>/<version>.jfx`), handles `/api/v1/*` API calls (compatible with `@justfixit/sdk` — including the 4 reference IoT `ExecutionAgent` plugins: `NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`, `MobileCompanionAgent` — and the `justfixit` Python SDK), and optionally routes diagnosis fallback via your own local **Ollama** or `OssFallbackRouter` (`@justfixit/ai-providers`).
3. **Static Catalog Hosting (Optional):** You can serve `catalog.json` and `packages/<id>/<version>.jfx` directly from `cloud-ce`, GitHub Releases, Firebase Hosting, or a Google Cloud Storage bucket in your own project.

## Option 1: Local Homelab (Docker Compose + BYO Ollama)

```bash
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
cd packages/cloud-ce
docker compose --profile ollama up -d
```

The `jfx_` prefix matters: `justfixit-mcp` and the agent refuse an API key that
does not start with `jfx_`, so use the same `jfx_` + random hex recipe everywhere.

Verify health:

```bash
curl -s http://127.0.0.1:8080/health
```

## Option 2: Bring-Your-Own Google Cloud (Cloud Run Free-Tier)

Deploy `justfixit-cloud-ce` into **your own** Google Cloud project with `min_instance_count = 0` (`$0` at idle) and `max_instances = 1` (single instance preserves in-memory single-use confirmation tokens):

```bash
# Store your API key and >= 32-byte confirmation secret in YOUR project first.
# Build your signed catalog into packages/cloud-ce/catalog (the image bakes this directory);
# keep the private key in a directory outside the repository.
KEYS="$(mktemp -d)"
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$KEYS"
node packages/cloud-ce/dist/catalog-cli.js build \
  --source packages/cloud-ce/examples/sample-fixes \
  --out packages/cloud-ce/catalog \
  --private-key "$KEYS/catalog-private.pem"
# Then deploy:
GCP_PROJECT="your-gcp-project-id" \
  CLOUD_CE_API_KEY_SECRET="cloud-ce-api-key" \
  CLOUD_CE_CONFIRMATION_SECRET_NAME="cloud-ce-confirmation-secret" \
  CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat "$KEYS/catalog-public.hex")" \
  ./packages/cloud-ce/infra/gcp-ce/deploy-gcp-ce.sh
```

The server loads its catalog only from the container image: the Dockerfile copies `packages/cloud-ce/catalog/` to `/data/catalog`. `deploy-gcp-ce.sh` stops before any build when no signed catalog is present or `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX` is unset. To change the catalog, rebuild it and deploy again.

Or use the included Terraform module (`packages/cloud-ce/infra/gcp-ce/main.tf`) with `api_key_secret_id`, `confirmation_secret_id` and the required `catalog_public_key_hex`, and a `container_image` built after the catalog step above. The module also creates a private GCS bucket where you can store your signed catalog files; the server does not read from that bucket.

## Signing & Building Your Own `.jfx` Catalog

Use `@justfixit/cloud-ce`'s Ed25519 helpers to generate your own signing keypair and build a signed static catalog from your `.jfx` files. When a private key is supplied, `buildSignedCatalog` and `cloud-ce-catalog build` sign both `catalog.json` (`catalog.json.sig`) and each unsigned `.jfx` package (`signatures.platform` over canonical `content_hash`) by default so the agent can immediately verify and cache every package (`added=["com.example.dns.flush"]`):

```ts
import { generateSigningKeypair, buildSignedCatalog } from "@justfixit/cloud-ce";

const keypair = generateSigningKeypair();
// Store keypair.privateKeyPem securely offline (chmod 0600); never commit it.
// Embed keypair.publicKeyHex into your self-built agent trust list.

const result = buildSignedCatalog("./my-fixes", "./out/catalog", keypair.privateKeyPem, {
  sequence: 1,       // monotonic positive integer (default 1; increment on each release)
  expiresInDays: 30, // RFC 3339 expires_at window (default 30 days)
});
console.log(`Built ${result.packageCount} packages, seq=${result.catalog.sequence}, sha384=${result.sha384}`);
```

Or via the CLI (`--sequence` defaults to `1`, `--expires-in-days` defaults to `30`; pass `--no-sign-packages` if your source `.jfx` packages are already signed by the trusted key and you want catalog-only signing):

```bash
node packages/cloud-ce/dist/catalog-cli.js build \
  --source packages/cloud-ce/examples/sample-fixes \
  --out ./out/catalog \
  --private-key "$KEYS/catalog-private.pem" \
  --sequence 1 \
  --expires-in-days 30

node packages/cloud-ce/dist/catalog-cli.js verify \
  --catalog ./out/catalog \
  --public-key "$KEYS/catalog-public.hex"
```

## Connecting `justfixit-agent` (Release & Debug Builds) to Cloud CE

### Release Builds (Production & Managed Fleets — Administrator-Owned `catalog-policy.json`)

**Threat model:** In release builds, unprivileged process environment variables (`JUSTFIXIT_SELF_HOSTED_*`, `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`) **cannot** replace the compiled-in trust anchor on privileged execution paths (`justfixit-jfx`, `elevated_runner`, `helper_ipc`, or catalog sync). This prevents an unprivileged local process from redirecting a signed release agent to an attacker-controlled catalog and keypair.

To pin a release build of `justfixit-agent` (and the desktop shell) to a self-hosted Cloud CE catalog, an administrator creates a tamper-hardened, **root/admin-owned, non-user-writable** `catalog-policy.json` at the OS system policy path:

- **Linux:** `/etc/justfixit/catalog-policy.json` (owned by `root`, mode `0644`, parent directory owned by `root` and not group/world-writable)
- **macOS:** `/Library/Application Support/JustFixItPolicy/catalog-policy.json` (owned by `root`, mode `0644`, parent directory owned by `root` and not group/world-writable)
- **Windows:** `%ProgramData%\JustFixItPolicy\catalog-policy.json` (owned by `SYSTEM` or `BUILTIN\Administrators`, DACL writable only by `SYSTEM`/`Administrators`/`TrustedInstaller`)

```json
{
  "self_hosted_catalog_url": "https://cloud-ce.example.com",
  "self_hosted_public_key": "<64-lowercase-hex-ed25519-public-key>"
}
```

Optionally, fleets enabling Hybrid PQC v2 catalog signatures may also declare `"self_hosted_hybrid_v2_public_keys": [ ... ]` in the same `catalog-policy.json`. When self-hosted pinning is active, official rotation keys and official Hybrid PQC v2 keys are **never** inherited into the self-hosted verifier, and anti-rollback sequence watermarks and cache generations are automatically isolated under `<cache_dir>/self-hosted/<16-hex-url-hash>` so switching between the official catalog and a self-hosted catalog never causes false rollback rejections.

### Debug & Test Builds (Local Development Convenience)

In debug and test builds (`cargo build` / `cargo test`), developers can use the paired environment variables directly without writing to system directories (loopback `http://127.0.0.1` / `http://localhost` is additionally allowed in debug/test builds):

```bash
export JUSTFIXIT_SELF_HOSTED_CATALOG_URL="http://127.0.0.1:8080"
export JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY="$(cat "$KEYS/catalog-public.hex")"

# Optional: point API & outcome reporting (POST /api/v1/outcomes) at the same Cloud CE server
export JUSTFIXIT_API_URL="http://127.0.0.1:8080"
export JUSTFIXIT_API_KEY="$CLOUD_CE_API_KEY"

./justfixit-agent --debug
```

**Fail-closed guarantees (release & debug):**
- Setting **only one** of `self_hosted_catalog_url` / `self_hosted_public_key` (or `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` / `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`), or providing a malformed URL/key (for example, plaintext `http://` in a release build or credentials in the URL), **refuses catalog sync and trust fallback** instead of silently falling back to the official JustFixIt catalog.
- Setting `JUSTFIXIT_SELF_HOSTED_*` environment variables on a **release build** without a matching administrator-owned `catalog-policy.json` pin **fails closed loudly** with an error pointing administrators to `catalog-policy.json` (never trusting unprivileged env and never silently falling back to the official catalog).
- When active, trust is pinned exclusively to the configured self-hosted public key(s) for that URL. `justfixit-agent` verifies Cloud CE's `justfixit-catalog-v2\n` SHA-384 Ed25519 signature (`catalog.json.sig`), optional Hybrid PQC v2 sidecar (`/catalog.json.sig.v2` or `/catalog.json.sig.v2.json`), `sha384:` package digests, and monotonic `sequence` + `expires_at` freshness metadata.
- By default when `--private-key` is supplied, `cloud-ce-catalog build` signs both `catalog.json` (`catalog.json.sig`) and any unsigned `.jfx` packages (`signatures.platform`) with that same Ed25519 key (pass `--no-sign-packages` only when packages are already signed by the trusted key). Both `cloud-ce-catalog verify` / Cloud CE startup and `justfixit-agent` verify individual `.jfx` package signatures fail-closed against the trusted key, so following the quickstart produces an agent-loadable catalog (`added=["com.example.dns.flush"]`) with zero silent rejections. If any package fails verification during agent sync, `sync_and_reindex()` leaves the active slot untouched and sets `skipped_reason = "catalog_package_verification_failed"`.

## Connecting SDK Clients to Your Self-Hosted Server

### TypeScript / JavaScript (`@justfixit/sdk`)

```ts
import { JustFixItClient } from "@justfixit/sdk";

const client = new JustFixItClient({
  api_key: process.env.CLOUD_CE_API_KEY!,
  base_url: "http://127.0.0.1:8080",
});

const matches = await client.search("dns");
```

### Python (`justfixit`)

```python
from justfixit import JustFixItClient

client = JustFixItClient(
    api_key="your-cloud-ce-api-key",
    base_url="http://127.0.0.1:8080",
)
matches = client.search_sync("dns")
```

## Desktop Local-Only Mode & Runtime Override Boundaries

When running the desktop app in a self-hosted or air-gapped environment:

- **Zero-egress mode (`JUSTFIXIT_LOCAL_ONLY=1`):** Honored in **both debug and
  release builds** (and persisted via `local_only: true` in
  `~/.justfixit/settings.json` or the Settings UI toggle). Skips automatic and
  manual updater checks to `updates.justfixit.ai`, remote bootstrap manifest
  fetches, remote catalog/config fetches, telemetry, and hosted billing HTTP
  requests with zero outbound attempts.
- **Community UI builds (`VITE_JUSTFIXIT_COMMUNITY_BUILD=1`):** Hides hosted
  billing controls in Settings and prevents hosted billing requests.
- **Release self-hosted catalog pin (administrator-owned `catalog-policy.json`):** In **release builds**, configure paired `self_hosted_catalog_url` (HTTPS-only, no credentials) and `self_hosted_public_key` (64-hex Ed25519) in the root/admin-owned `catalog-policy.json` (`/etc/justfixit/catalog-policy.json`, `/Library/Application Support/JustFixItPolicy/catalog-policy.json`, or `%ProgramData%\JustFixItPolicy\catalog-policy.json`). Unprivileged `JUSTFIXIT_SELF_HOSTED_*` environment variables are rejected fail-closed in release builds (and permitted as a dev convenience only in debug/test builds). Half-configured or malformed pins always fail closed and never silently fall back to the official catalog.
- **Debug-only endpoint overrides:** `JUSTFIXIT_CATALOG_URL`, `JUSTFIXIT_UPDATER_ENDPOINT`, and `JUSTFIXIT_MANIFEST_URL` are **debug builds only (ignored in release builds)** (except non-promotable `qa-staging-feed` builds for `JUSTFIXIT_MANIFEST_URL`). Self-hosted forks distributing custom release binaries with their own updater or bootstrap manifest must compile those endpoints and keys into `tauri.conf.json`, `manifest.rs`, and `bootstrap.rs`.
- **Background auto-fix (`background_auto_fix_enabled` / `JUSTFIXIT_BACKGROUND_AUTO_FIX`):** Defaults **OFF** everywhere (`background_auto_fix_enabled: false` in `~/.justfixit/settings.json`). Enabling it requires explicit per-user local consent in desktop Settings (persisting `background_auto_fix_consent_at` and `background_auto_fix_policy_version` and restarting the running agent immediately so changes take effect). Background auto-fix applies strictly to non-destructive Tier-1/2 local rules (the daemon caps `auto_exec_max_tier` at Tier-1 `Auto` and never auto-executes Tier-3 or destructive fixes) and strictly enforces **`never_remote_enabled`** (remote config, catalogs, and manifests can never turn background auto-fix on; remote inputs may only disable it via kill switch). `JUSTFIXIT_BACKGROUND_AUTO_FIX` is **debug/test builds only** (ignored by `justfixit-agent` and stripped from child agent environments by the desktop launcher in release builds).

## Community Edition vs. JustFixIt Cloud

| Capability | Self-Hosted CE (`$0`, Apache-2.0) | JustFixIt Cloud (`justfixit.ai`) |
|---|---|---|
| Local Rust Agent, JFX DSL, MCP Server, SDKs | Included | Included |
| BYO Ollama + Self-Hosted Catalog & API | Included | Zero-ops hosted SaaS |
| Signed & Notarized macOS / Windows Installers | Build from source | Included |
| Continuously QA-Tested Certified Fix Catalog | Build & sign your own | Included |
| Fine-Tuned Local GGUF Models & Multi-LLM Consensus | BYO models/keys | Included |
| Multi-Tenant MSP Fleet Console & Compliance Audit | Single-tenant status UI | Included (MSP / Team) |

Public legal terms (Terms of Service, Privacy Policy, and Legal FAQ) are published at [legal.justfixit.ai](https://legal.justfixit.ai).
