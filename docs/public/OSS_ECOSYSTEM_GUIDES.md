# JustFixIt.AI OSS Volunteer & Operator Guides

Welcome! Whether you have a spare Raspberry Pi, a local GPU running Ollama, a small-business IT team, or want to build ephemeral sandbox PR test runners, there is a safe, zero-lock-in way to participate in the JustFixIt.AI open-source ecosystem.

**Every role below works with zero official JustFixIt signing keys.** Official signing keys remain strictly offline / KMS-protected; community nodes are either zero-trust, self-signed for your own opt-in fleet, or advisory-only.

## Pick Your Role

| Role | Guide | What You Do | Trust Model | Official Keys Needed? | Footprint / Requirements | Status |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **Mirror Operator** *(OSS-1)* | [Run a Volunteer Signed Read-Only Mirror](VOLUNTEER_MIRROR.md) | Serve immutable signed catalog snapshots & `.jfx` packages via `@justfixit/mirror-node` | Zero-trust (clients verify Ed25519 + hashes + `sequence` + `expires_at`) | **No** | Node.js 22+ or Docker · ~2.4 MB disk (live 320-pkg catalog) | PR open (`cloud-ce#21`) |
| **Fix Author (BYO-LLM & AI Agents)** *(OSS-2)* | [Use Your AI to Generate, Validate & Submit JFX Packages](BYO_LLM_FIX_DRAFTING.md) | Draft & validate unsigned JFX 1.0 PRs and catalog batches with `jfx draft` (Ollama/OpenAI/Anthropic/Gemini), coding agents (Claude Code/Cursor/Antigravity/Codex), chat UIs, or `@justfixit/mcp-server` | Zero-trust (standard fork PR review + dual validation + signing) | **No** | Node.js 22+ · Ollama, your own API key, or any AI agent/chat UI | Active (`justfixit-jfx#39`+) |
| **Small Business / IT Team** *(OSS-3)* | [Small Business & Team Private Repair Hub](SMALL_BUSINESS.md) | Self-host a private fix hub with canary rollouts, revocation, `0600` audit logs & MDM scripts | Operator-trusted (your own key & fleet only) | **No** | Docker Compose / Node.js 22+ (`@justfixit/cloud-ce`) | PR open (`cloud-ce#22`) |
| **Community Curator** *(OSS-4)* | [Publish or Opt Into Community Catalog Taps](COMMUNITY_TAPS.md) | Publish Homebrew-style signed niche fix catalogs (`org.yourgroup.*`) with explicit opt-in | Not active yet: the agent validates tap settings but installs nothing from a tap | **No** | Static HTTPS host + own Ed25519 key | Phase 1 PR open (`cloud-ce#23`) |
| **Transparency Watchdog** *(OSS-5)* | [Run an Independent Transparency Witness](TRANSPARENCY_WITNESS.md) | Monitor primary CDN, manifest alias parity & mirrors for equivocation, rollback, or expiry | Zero-trust read-only observer + hash-chained `witness-log.jsonl` | **No** | Node.js 22+ or Docker (zero runtime deps) | PR open (`cloud-ce#24`) |
| **Sandbox Runner Contributor** *(OSS-6)* | [Ephemeral Sandbox PR Test Runners Roadmap](SANDBOX_PR_RUNNERS_ROADMAP.md) | Help build disposable VM PR runners with 2-operator quorum & `BadExit` quarantine | Advisory-only, network-off VMs, exact-SHA Ed25519 attestations | **No** | Open RFC — [claim a phase in `cloud-ce#26`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/issues/26) | Help Wanted (RFC) |

## Shared Trust & Privacy Rules

Across all six guides:

1. **Zero official signing keys:** Never ask for or expect maintainer private keys. Official catalog metadata is verified against the pinned public Ed25519 key `14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc` (distinct from the individual JFX package key).
2. **DCO 1.1 sign-off on PRs:** Sign off every commit with `git commit -s`. No CLA required.
3. **Apache-2.0 for code, CC BY-SA 4.0 for community fixes:** Source code, CLIs, and docs are Apache-2.0; accepted community JFX catalog packages are licensed under CC BY-SA 4.0.
4. **No secrets or PII in Git or logs:** Keep private keys outside repositories (`0600`), never commit `.env` files or API keys, and scrub local user paths before sharing logs.

## Related Guides

- [Community Guide Hub](README.md) — full index of installation, source builds, JFX authoring, and self-hosting
- [Develop a JFX Package](DEVELOP_JFX.md) — schema reference, validation, and community submission workflow
- [Self-Hosting Guide](SELF_HOSTING.md) — running `@justfixit/cloud-ce` with Docker Compose or BYO-GCP Cloud Run
- [Contributing Guide](CONTRIBUTING.md) — coding standards, tests, and PR workflow
