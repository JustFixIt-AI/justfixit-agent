# Self-Hosting JustFixIt.AI (Community Edition)

JustFixIt.AI's core agent, JFX fix language, MCP server, SDKs, and **JustFixIt Cloud Community Edition (`justfixit-cloud-ce`)** are open-source under the Apache License 2.0. You can run a complete local or Bring-Your-Own-Cloud stack without relying on JustFixIt Cloud.

## Architecture Overview

A self-hosted deployment has three independent pieces:

1. **Local Agent (`justfixit-agent`):** Runs on Windows, macOS, or Linux, executes only typed JFX operations (zero arbitrary shell commands), creates pre-fix snapshots (including Linux LVM/Btrfs snapshots), verifies Ed25519 v1 and Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384` / `SHA-384`) signatures before running any package, enforces a signed remote `security_policy.toml` monotonic safety floor, supports live `.jfxsig.gz` signature packs, and includes an on-device `Phi-4` / `Phi-4-mini` triage router with background auto-fix defaulted **OFF**.
2. **Community Management Server (`@justfixit/cloud-ce`):** Serves your signed static `.jfx` catalog (`catalog.json` + `packages/<id>/<version>.jfx`), handles `/api/v1/*` API calls (compatible with `@justfixit/sdk` — including the 4 reference IoT `ExecutionAgent` plugins: `NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`, `MobileCompanionAgent` — and the `justfixit` Python SDK), and optionally routes diagnosis fallback via your own local **Ollama** or `OssFallbackRouter` (`@justfixit/ai-providers`).
3. **Static Catalog Hosting (Optional):** You can serve `catalog.json` and `packages/<id>/<version>.jfx` directly from `cloud-ce`, GitHub Releases, Firebase Hosting, or a Google Cloud Storage bucket in your own project.

## Option 1: Local Homelab (Docker Compose + BYO Ollama)

```bash
export CLOUD_CE_API_KEY="$(openssl rand -hex 32)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
cd packages/cloud-ce
docker compose --profile ollama up -d
```

Verify health:

```bash
curl -s http://127.0.0.1:8080/health
```

## Option 2: Bring-Your-Own Google Cloud (Cloud Run Free-Tier)

Deploy `justfixit-cloud-ce` into **your own** Google Cloud project with `min_instance_count = 0` (`$0` at idle) and `max_instances = 1` (single instance preserves in-memory single-use confirmation tokens):

```bash
# Store your API key and >= 32-byte confirmation secret in YOUR project first, then deploy:
cd packages/cloud-ce/infra/gcp-ce
GCP_PROJECT="your-gcp-project-id" \
  CLOUD_CE_API_KEY_SECRET="cloud-ce-api-key" \
  CLOUD_CE_CONFIRMATION_SECRET_NAME="cloud-ce-confirmation-secret" \
  ./deploy-gcp-ce.sh
```

Or use the included Terraform module (`packages/cloud-ce/infra/gcp-ce/main.tf`) with `api_key_secret_id` and `confirmation_secret_id` to provision Cloud Run and a private GCS bucket for your signed catalog.

## Signing & Building Your Own `.jfx` Catalog

Use `@justfixit/cloud-ce`'s Ed25519 helpers to generate your own signing keypair and build a signed static catalog from your `.jfx` files:

```ts
import { generateSigningKeypair, buildSignedCatalog } from "@justfixit/cloud-ce";

const keypair = generateSigningKeypair();
// Store keypair.privateKeyPem securely offline (chmod 0600); never commit it.
// Embed keypair.publicKeyHex into your self-built agent trust list.

const result = buildSignedCatalog("./my-fixes", "./out/catalog", keypair.privateKeyPem);
console.log(`Built ${result.packageCount} packages, sha384=${result.sha384}`);
```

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
- **Debug-only endpoint overrides:** `JUSTFIXIT_UPDATER_ENDPOINT` and
  `JUSTFIXIT_MANIFEST_URL` are **debug builds only (ignored in release builds)**
  (except non-promotable `qa-staging-feed` builds for `JUSTFIXIT_MANIFEST_URL`).
  Self-hosted forks distributing release binaries must compile their own
  endpoints and signing keys into `tauri.conf.json`, `manifest.rs`, and
  `bootstrap.rs` rather than relying on runtime environment overrides.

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
