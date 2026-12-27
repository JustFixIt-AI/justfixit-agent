# JustFixIt community guide hub

Status: **Public Preview is live** on [github.com/JustFixIt-AI](https://github.com/JustFixIt-AI)
(`justfixit-agent`, `justfixit-jfx`, `justfixit-mcp`, `justfixit-cloud-ce`, and `.github`),
with `v0.3.0-preview` (`justfixit-jfx`, `justfixit-mcp`, `justfixit-cloud-ce`) and
`v0.3.2-beta` (`justfixit-agent`) current, plus fork-safe public CI active.
**Do not use historical `v0.1.0` snapshots:** they had unsafe defaults (a JFX CLI that
executes by default without signature checks, an unauthenticated MCP HTTP transport,
and a Cloud CE server that does not verify its catalog). Details are in
[Release status](RELEASE_STATUS.md).
Signed beta installers (`v0.3.2-beta`: `justfixit-agent` `.dmg`/`.exe`/`.deb`/`.AppImage`)
are live on GitHub Releases (known Windows `v0.3.2-beta` background-agent issue noted
in [Installation](INSTALL.md#1-prebuilt-desktop-installer-beta)), while full General
Availability installer sign-off, hosted local GGUF weights, and live Windows
Chaos/Apply-Undo hardware QA remain pending. See [Source setup](SETUP.md#supported-build-machines) and
[Release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on).

| I want to… | Start here |
| --- | --- |
| Install the client or run the local full stack | [Installation](INSTALL.md) |
| Generate, validate, and submit a JFX package | [Develop a JFX](DEVELOP_JFX.md) |
| Self-host Cloud CE, BYO catalog & SDKs | [Self-hosting](SELF_HOSTING.md) |
| Build agent, jfx, mcp, or cloud-ce from source | [Build from source](SETUP.md) |
| Understand the preview and repair boundary | [User guide](USER_GUIDE.md) |
| Understand launch requirements and who pays | [Running and costs](RUNNING_AND_COSTS.md) |
| See which keys I might need (none to build) | [Keys and credentials](#keys-and-credentials-you-may-need-to-create) |
| Report a bug or contribute code/docs/fixes | [Contributing](CONTRIBUTING.md) |
| Ask questions, share ideas, or join community chat | [GitHub Discussions](https://github.com/orgs/JustFixIt-AI/discussions) |
| See release status, CI and what's verified | [Release status](RELEASE_STATUS.md) |
| Read Terms of Service, Privacy Policy & Legal FAQ | [legal.justfixit.ai](https://legal.justfixit.ai) |
| Browse all volunteer, operator & business OSS guides | [OSS Ecosystem Guides](OSS_ECOSYSTEM_GUIDES.md) |
| Run a volunteer signed read-only catalog mirror (OSS-1) | [Volunteer Mirror](VOLUNTEER_MIRROR.md) |
| Use your AI (CLI, coding agents, MCP, or batch tools) to draft & validate JFX fixes (OSS-2) | [AI JFX Authoring Guide](BYO_LLM_FIX_DRAFTING.md) |
| Run a small-business / team private repair hub (OSS-3) | [Small Business Hub](SMALL_BUSINESS.md) |
| Publish or opt into community catalog taps (OSS-4) | [Community Taps](COMMUNITY_TAPS.md) |
| Monitor catalogs for equivocation/rollback/drift (OSS-5) | [Transparency Witness](TRANSPARENCY_WITNESS.md) |
| Help build ephemeral sandbox PR test runners (OSS-6 RFC) | [Sandbox PR Runners Roadmap](SANDBOX_PR_RUNNERS_ROADMAP.md) |

## Release status

Public Preview repositories are live under `github.com/JustFixIt-AI` with
source builds, unit/integration tests, and read-only JFX `--dry-run` previews.
Validation, local signatures, and preview output are not certification or
permission to repair.

Signed beta desktop installers (`v0.3.2-beta`: `.dmg`, Windows `.exe`, Linux `.deb`/`.AppImage`)
are published on `JustFixIt-AI/justfixit-agent` Releases; full General Availability
installer/QA sign-off, hosted verified local GGUF model artifacts, and live Windows 11
Chaos VM / Apply-Undo hardware QA remain pending.

## Open-source capabilities

Current curated snapshots ship these Apache-2.0 capabilities across the four
public repositories:

- **Hybrid Post-Quantum & Ed25519 Verification:** Hybrid v2 (`ML-DSA-87 + ECDSA P-384`)
  signatures and `>= 384-bit` (`SHA-384`) integrity verification alongside
  Ed25519 v1 compatibility (`@justfixit/signing`, `@justfixit/jfx-lang`,
  `justfixit-jfx`, `justfixit-agent`).
- **Live `.jfxsig.gz` Signature Packs & Linux Snapshots:** Active `.jfxsig.gz`
  annoyware/PUP signature packs wired into live agent scanners with atomic A/B
  slot fallback, plus Linux LVM/Btrfs pre-fix system snapshots.
- **Signed Remote Security Policy (`security_policy.toml`):** Cryptographically
  verified remote policy loading with a monotonic safety floor that updates can
  tighten but never weaken.
- **Open-Source & On-Device AI Routing:** `OssFallbackRouter` in
  `@justfixit/ai-providers` (strict JFX-only output guard, SSRF validation,
  circuit breakers, zero cloud egress in `local_only` mode) and the Rust
  on-device `Phi-4` / `Phi-4-mini` triage router in `justfixit-agent`.
- **Pluggable IoT `ExecutionAgent` Plugins (`@justfixit/sdk`):** Four reference
  plugins (`NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`,
  `MobileCompanionAgent`) enforcing mandatory local consent, pre-execution
  snapshots, and constrained JFX operations.
- **Fail-Closed Consent & Dry-Run Separation:** Background auto-fix defaults to
  **OFF** everywhere; proposed fixes are separated from execution and require
  explicit local user consent.

Inference is optional in community deployments. Do not treat cloning the source
or a zero-dollar legacy budget as a paid-call kill switch; use explicit
`local_only` egress configuration or the [non-AI source-preview setup](SETUP.md).

## Keys and credentials you may need to create

**None are needed to build, test or `--dry-run` preview.** Everything below is
optional. It is opt-in for features that talk to an outside service, and nothing
falls back to a maintainer or official credential. Names come from the source.
Never commit values, and never paste them into issues or logs.

| Key / setting | Component | What it is for | Where to get it | Required? | If absent |
| --- | --- | --- | --- | --- | --- |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_AI_API_KEY`, `DEEPSEEK_API_KEY`, `GROQ_API_KEY`, `XAI_API_KEY`, `MISTRAL_API_KEY`, `OPENROUTER_API_KEY`, `PERPLEXITY_API_KEY` (env) | ai-providers (hosted-style router) | Cloud model inference with your own account | Each provider's developer console (you pay the provider) | Optional | That provider is not configured and is skipped. The community client (`createCommunityRouter`) never reads these and has inference **off** unless you pass an explicit local model |
| `OLLAMA_BASE_URL` (env) / `baseUrl` option | ai-providers | Local Ollama endpoint for local models | Your own Ollama install (no key; `OLLAMA_API_KEY` is unused) | Optional | Inference stays off in the community client. The legacy router assumes loopback Ollama |
| `JUSTFIXIT_API_URL` (env) | mcp-server, agent | Which JustFixIt API to call | Your self-hosted API URL (for example `http://127.0.0.1:8080` for local Cloud CE) | Required for remote API / MCP tools | Fails closed at startup unless `JUSTFIXIT_API_URL` is set or `JUSTFIXIT_USE_HOSTED_API=true` is explicitly opted in. Off-loopback HTTPS hosts must also be listed in `JUSTFIXIT_ALLOWED_API_HOSTS`. Local build and `--dry-run` preview never contact a remote API |
| `JUSTFIXIT_API_KEY` (env; agent also accepts `REPAIR_API_KEY`) | mcp-server, agent | Authenticates calls to that JustFixIt API (`jfx_…` format) | Issued by the API instance you point at. Public issuance for the official API is not available yet (release gate) | Optional | Remote tools (search, health, report-outcome) **return an auth error**. Scan reporting stays off. Local preview is unaffected |
| `JUSTFIXIT_TLS_CERT`, `JUSTFIXIT_TLS_KEY` (env, PEM paths) | mcp-server (HTTP) | TLS when `JUSTFIXIT_HOST` is not loopback | Your own certificate (e.g. your CA or ACME) | Required only for non-loopback HTTP | Server **refuses to start** on a network interface over plain HTTP. Loopback works without TLS |
| `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` (env) | jfx-lang CLI | Ed25519 public key that signed JFX packages must verify against when running `--execute` | Your own key pair (see [SETUP.md](SETUP.md)), or the bundled official public key | Optional | Defaults to the bundled production public key (`config/trust/jfx-production-public-key.hex`); never falls back to the development fixture key. If the key is absent or signature verification fails, `--execute` **fails closed** |
| `JUSTFIXIT_BUILD_TRUSTED_KEY` / `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE` (build env) | agent (`justfixit-jfx` build) | Picks which Ed25519 public key (64 hex) the agent trusts for signed JFX packages | Your own key pair; see [SETUP.md](SETUP.md) for creating a developer keypair in a protected directory outside the checkout. Keep the private key private and out of the repo | Optional; set it only to trust packages **you** sign | Every build (debug and release) trusts the committed official public key `config/trust/jfx-production-public-key.hex`. If that file is absent and no key is set, a release build **refuses to compile** with the demo anchor unless `JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1` (local QA only; never distribute) |
| `JUSTFIXIT_FIREBASE_API_KEY` (or `VITE_FIREBASE_API_KEY`), `JUSTFIXIT_GOOGLE_CLIENT_ID`, `JUSTFIXIT_GOOGLE_CLIENT_SECRET`, `JUSTFIXIT_APPLE_CLIENT_ID` (env, or `~/.justfixit/auth_config.json`) | desktop app | Optional account sign-in (Firebase Auth with Google/Apple) | Your own Firebase project and a Google OAuth client of type **Desktop app** | Optional | Sign-in **returns "not configured"**. The app runs signed-out. Note: a desktop app can't keep a secret. Google treats a Desktop-app client secret as non-confidential, so only use that client type here, and never put a web/server client secret, service-account key or any other confidential secret in env or `auth_config.json` |
| `SENTRY_DSN` / build-time `JUSTFIXIT_SENTRY_DSN` (env) | agent, desktop, mcp-server | Crash/error reporting to **your** Sentry project | Your own Sentry project | Optional | No crash reporting. Community builds don't embed the official DSN. `DO_NOT_TRACK` / `JUSTFIXIT_TELEMETRY` opt out |
| `GCP_UPLOAD_BUCKET`, `GCP_UPLOAD_TOKEN` (env) | agent | Optional log upload to your own bucket | Your own cloud project | Optional | Log upload is **off** |
| `GCP_PROJECT_ID`, `KMS_LOCATION`, `KMS_KEYRING`, `KMS_KEY`, `KMS_KEY_VERSION` (env) | signing (platform cosign) | Official platform co-signing with a cloud KMS key | Maintainer-only. Forks use their own project | Not for community use | Platform co-signing **returns "GCP_PROJECT_ID not configured"**. Local Ed25519 signing still works |
| `SIGSTORE_FULCIO_URL`, `SIGSTORE_REKOR_URL` (env) | signing | Alternative Sigstore instances | Public Sigstore (default) or your own | Optional | Uses the public Sigstore defaults |
| Apple Developer ID + notary credentials, Windows code-signing certificate, Tauri updater private key | release packaging | Signed/notarized installers and auto-update | Maintainer-only. Forks create their **own** (Apple Developer Program, a code-signing CA, `tauri signer generate`) | Not needed for local builds | Local builds are unsigned (`tauri build --debug --no-bundle`). Never reuse the official identity, updater endpoint or key |

## Worker farm and labs are not part of the open-source release

The JustFixIt worker farm and hardware labs are the maintainer's **private
infrastructure**. They are not included in the open-source release, are not run
for the community, and nothing in this repository connects to them. Self-hosting
the farm is **not supported**.

What that means for you:

- **Unavailable:** farm-generated fix research and catalog authoring, the lab
  hardware QA queue, farm-hosted models and the maintainers' private CI runners.
- **Degraded / do it yourself:** you write or bring your own JFX packages and test
  them locally with `--dry-run`. Inference is optional and uses only a provider
  or local model you configure. The JFX `provenance.generated_by: "worker-farm"`
  value is metadata only; community packages use `"human"`.
- **Quality gates:** public CI and local tests cover contributors (GitHub-hosted
  runners: build, unit tests, JFX validator, MCP tests). The maintainers' farm/lab
  QA gates remain private pre-release checks: full hardware and game-server tests
  are run privately by the maintainers before release.

## Build it yourself

The agent, jfx, mcp, and cloud-ce components are intended to compile on macOS, Linux and
Windows with public toolchains only. Verified so far: the exact SETUP.md commands on macOS arm64 (TS packages,
`justfixit-jfx` tests, agent build + lib tests, unsigned desktop debug build), and the
TS packages plus `justfixit-jfx` tests on Linux x86_64; the rest is documented but unverified. These are historical results, not fresh checks of every source
snapshot. Toolchains: Node 22–26 + standalone `pnpm@10` (pinned `10.34.5`; Corepack was removed in Node 25+), current Rust stable (full dependency
MSRV unknown), plus CMake, protoc and the platform WebView packages for the agent.
[SETUP.md](SETUP.md#supported-build-machines) separates historical Rust versions
from dependency lower bounds. No secrets or keys are required, and
local builds are unsigned. Copy-paste commands for each OS are in
[SETUP.md](SETUP.md).
