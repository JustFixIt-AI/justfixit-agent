# How-To: Publish or Opt Into Community Catalog Taps (`OSS-4`)

> **TL;DR:** **Community Catalog Taps** work like **Homebrew taps** for JustFixIt.AI. Any community group, gaming guild, homelab collective, vendor, or MSP can publish a signed niche JFX 1.0 fix catalog on any static HTTPS host — **without sharing JustFixIt's official signing key**.

> **Status: taps are not active yet.** You can create, sign, and check a tap today, and the agent validates the `community_taps` entries in `catalog-policy.json`. The agent does **not** fetch, verify, or install anything from a tap. Adding a tap to the policy has no effect on which fixes a device can use.

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md). Phase 1 PR: [`justfixit-cloud-ce#23`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/pull/23).*

---

## Trust & Safety Rules

### Checked today

`tap-init`, `tap-verify`, and the agent's policy loader apply the same descriptor rules. If any tap in `catalog-policy.json` breaks one, the agent refuses the **whole policy file** and fails closed.

- **Known schema only:** `schema_version` is required and must be `1`. Unknown or misspelled fields are refused. `enabled` defaults to `true` when omitted.
- **Own signing key:** Every tap declares a 64-hex Ed25519 public key. Only the format is checked, so make sure it is the key you generated for this tap.
- **HTTPS only:** `catalog_url` must use `https://`, with no credentials, query string, or fragment.
- **Declared namespaces:** Every tap declares allowed reverse-DNS prefixes (e.g., `org.homelab.`). The official `com.justfixit.` prefix is **blocked**. `tap-verify` also checks that every package in the catalog stays inside those prefixes.
- **Bounded:** Up to `8` taps per policy, with unique `tap_id`s and catalog URLs.

### Planned for when tap sync ships (Phase 2)

These are design requirements, not current behavior:

- **No shadowing:** a tap package cannot replace an official `package_id`.
- **No silent auto-fix:** tap fixes are badged *Not audited by JustFixIt* and always require interactive user approval.
- **Isolated storage:** each tap gets its own cache directory, so removing a tap removes only its data.

---

## Create & Publish a Community Tap

Ensure you have built `justfixit-cloud-ce` (`pnpm install --frozen-lockfile && pnpm build`).

### 1. Generate a Tap Signing Key (Keep Offline)

```sh
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$HOME/.my-tap-keys"
```

Keep `catalog-private.pem` strictly offline (`0600`). Never commit it to Git or upload it to your web host.

### 2. Build & Sign Your Tap Catalog

Use reverse-DNS package IDs matching your tap's namespace prefix (e.g., `org.homelab.nas-smb-reset`):

```sh
node packages/cloud-ce/dist/catalog-cli.js build \
  --source ./my-tap-fixes \
  --out ./dist-tap \
  --private-key "$HOME/.my-tap-keys/catalog-private.pem" \
  --sequence 1 \
  --expires-in-days 30
```

Host `./dist-tap` on any static HTTPS endpoint (GitHub Pages, Cloudflare R2, S3, Nginx, or `justfixit-cloud-ce`).

### 3. Generate Your `justfixit-tap.json` Descriptor

```sh
node packages/cloud-ce/dist/catalog-cli.js tap-init \
  --tap-id homelab-fixes \
  --name "Homelab Community Fixes" \
  --url https://homelab-fixes.example.org \
  --public-key "$HOME/.my-tap-keys/catalog-public.hex" \
  --namespace org.homelab. \
  --out ./dist-tap/justfixit-tap.json
```

### 4. Verify Signature & Namespace Compliance

```sh
node packages/cloud-ce/dist/catalog-cli.js tap-verify \
  --tap ./dist-tap/justfixit-tap.json \
  --catalog ./dist-tap
```

`tap-verify` checks the Ed25519 catalog signature, every `.jfx` SHA-384 digest, non-expiration, and that **every** package ID stays inside `allowed_namespace_prefixes` (hard-blocking `com.justfixit.`).

---

## Opting In (`catalog-policy.json`)

Administrators can declare up to `8` taps in `catalog-policy.json`. Each entry is the content of a `justfixit-tap.json` file. The agent validates these entries but does nothing else with them yet:

```json
{
  "community_taps": [
    {
      "schema_version": 1,
      "tap_id": "homelab-fixes",
      "display_name": "Homelab Community Fixes",
      "catalog_url": "https://homelab-fixes.example.org",
      "public_key": "<64-hex-ed25519-public-key>",
      "allowed_namespace_prefixes": ["org.homelab."],
      "enabled": true
    }
  ]
}
```

**Upgrading:** earlier versions of this page showed a tap without `schema_version`. The agent now refuses that entry together with the rest of `catalog-policy.json`, and no certified fixes verify until the file is corrected. Add `"schema_version": 1` to each tap, or remove the taps, before you update the agent.

## 3-Phase Roadmap

- **Phase 1 (current):** `tap-init` / `tap-verify` CLI and agent-side validation of `community_taps` in `catalog-policy.json`. The namespace, anti-shadowing, and cache-isolation helpers exist in the agent source but nothing calls them yet.
- **Phase 2 (Planned):** Multi-tap background sync in `SyncService` + desktop **Community Taps** Settings UI & visible *"Not audited by JustFixIt"* trust badges.
- **Phase 3 (Planned):** DNS TXT / `.well-known/justfixit-tap.json` vendor verification proofs (Flathub pattern), TUF delegated target roles, and an optional curated tap directory.

## See Also

- [Draft JFX 1.0 Fixes with Your Own LLM](BYO_LLM_FIX_DRAFTING.md) — quickly author fixes for your tap
- [Small Business Private Repair Hub](SMALL_BUSINESS.md) — private fleet-only hub with audit logs & MDM scripts
- [Develop a JFX Package](DEVELOP_JFX.md) — JFX 1.0 format & validation rules

## License

Apache License 2.0 (tooling & docs) · Tap operators choose licenses for their own fix packages (CC BY-SA 4.0 recommended).
