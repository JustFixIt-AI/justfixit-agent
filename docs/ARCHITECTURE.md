# Architecture: JustFixIt local agent and desktop app

How the agent, the desktop shell and the JFX runtime fit together, how a
problem becomes an applied (and reversible) fix, and where every trust
decision is made. Grounded in the code at export commit `5a650762f52d`.
Paths are relative to `packages/local-agent/crates/` unless they start with `/`.

## 1. Component diagram

```mermaid
flowchart TB
  subgraph Desktop["justfixit-desktop"]
    UI["Svelte 5 UI<br/>src/pages, src/components"]
    SH["Tauri 2 shell (src-tauri)<br/>bootstrap · process · ipc · auth · settings<br/>remote_config · updater · tray · telemetry"]
  end
  subgraph Agent["justfixit-agent (daemon)"]
    IPC["comms/ipc_server.rs<br/>JSON-RPC 2.0, shared secret,<br/>consent tokens"]
    MON["agent/monitor.rs + repair_loop.rs<br/>observe → think → act → verify"]
    SCN["scanner/<br/>native checks"]
    RT["routing/<br/>1 signatures · 2 local LLM · 3 cloud"]
    SIGM["signatures/ + justfixit-rag<br/>embeddings, FTS5, JFX index"]
    FF["agent/fix_flow.rs<br/>discover → load_verified → execute"]
    AIF["fix/ai_fix.rs + jfx/generator.rs<br/>AI-proposed fixes (grammar-constrained)"]
    SAF["safety/<br/>kill switch · L1 patterns · L2 AST · L3 LLM<br/>consent · audit log · encryption/backup/app detection"]
    EXE["agent/executor.rs<br/>execute_package_gated / execute_steps_gated"]
    SNP["agent/snapshot.rs + rollback.rs<br/>VSS / APFS / LVM-Btrfs, auto-rollback"]
    CCH["cache/<br/>package cache, catalog, sync_service"]
    PRV["privacy/egress_filter.rs<br/>hardcoded field-redaction helper"]
    AC["comms/api_client.rs<br/>typed diagnostic submission"]
    LLM["llm/ + models/<br/>Ollama, GGUF (llama.cpp), memory guard"]
    MCP["mcp/<br/>native MCP server (rmcp)"]
    LOG["logging/<br/>JSONL, redaction, OTel, Sentry"]
    MC["minecraft/ + justfixit-minecraft-core/-native"]
  end
  JFX["justfixit-jfx<br/>parse · validate · canonical hash · trust · preflight · dry-run · translate · interpret"]
  subgraph Remote["Maintainer-hosted (not open source)"]
    MAN["justfixit.ai/downloads/manifest.json"]
    UPD["updates.justfixit.ai/latest.json"]
    CDN["catalog on updates.justfixit.ai"]
    API["api.justfixit.ai<br/>Repair API (optional)"]
  end
  UI <-->|Tauri commands| SH
  SH <-->|"agent.sock / named pipe"| IPC
  SH -->|spawn --ipc| Agent
  SH --> MAN
  SH --> UPD
  SH --> API
  IPC --> FF
  IPC --> AIF
  IPC --> MC
  MON --> SCN
  MON --> RT
  RT --> SIGM
  RT --> LLM
  RT -->|optional, needs key; raw symptoms| API
  PRV -. can construct typed payload .-> AC --> API
  FF --> CCH
  FF --> JFX
  FF --> EXE
  AIF --> SAF
  EXE --> SAF
  EXE --> SNP
  CCH -->|sync every 6 h| CDN
  CCH --> JFX
  MCP -->|execute: approval request, missing token; diagnose: raw state| API
```

The native MCP adapter is an API client, not a wrapper around the local
executor. `mcp/tools.rs::ExecuteFixTool::invoke` validates the package fields,
requires `user_confirmed: true`, and posts an approval request without the
required `confirmation_token`; the current API rejects it with 403. It does
not call `execute_package_gated` or `execute_steps_gated`. The API endpoint
itself returns approval/risk/consensus and an ID, not a dispatched repair.
The separately invoked catalog/IPC and CLI paths described below perform
local execution; their safety gates must not be attributed to native MCP.

## 2. Crate and package map

| Crate | Depends on | Notes |
| --- | --- | --- |
| `justfixit-types` | serde | Domain types including the executor's internal `JfxPackage` (`id`, `name`, `tier`, `steps`, `on_fail`, `signature`, `sha256`). |
| `justfixit-jfx` | serde_json, ed25519 | JFX 1.0 runtime. `build.rs` resolves the compiled-in trust anchor and blocks release builds with the demo anchor. Fuzz crate excluded from the workspace. |
| `justfixit-rag` | SQLite FTS5, embeddings | Local corpus, hybrid search, `jfx_index`. |
| `justfixit-privacy-cleaner` | rusqlite, serde | Local browser/system privacy cleanup scanner, vault backup, and restore. |
| `justfixit-minecraft-core` | types, jfx | Minecraft diagnosis (crash/log parsers, dependency rules, orchestrator) and Minecraft JFX operations (`DETECT_MC_DIR`, `DETECT_MC_VERSION`, `DETECT_LOADER`, `DETECT_CORRUPT_WORLD`), I/O behind traits. |
| `justfixit-minecraft-native` | core | Native I/O, Modrinth API client, dependency resolver, repair. |
| `justfixit-minecraft` | core, native | `justfixit-minecraft` CLI (`list`, `scan`, `fix`, `update`, `watch`). |
| `justfixit-minecraft-wasm` | core | WASM guest (cargo-component), excluded from the workspace. |
| `justfixit-wit`, `justfixit-wasm-host` | wasmtime | WIT world and host for diagnostic WASM modules (`wasm` feature). |
| `justfixit-agent` | all of the above, llama-cpp-2, LanceDB, fastembed/ONNX Runtime, reqwest (rustls), rmcp, sentry, OpenTelemetry | Library + `justfixit-agent` binary. Features: `metal`, `cuda`, `wasm`, `dev`. |
| `justfixit-desktop/src-tauri` | tauri 2, ed25519-dalek, sha2 | Desktop shell binary (Rust 2021). Frontend: Svelte 5, Tailwind 4, Vite 6, `@sentry/svelte`, Tauri plugins (shell, notification, window-state, updater). |

Workspace lints: `unsafe_code = "deny"` (one audited local allow for memory
protection FFI), clippy pedantic + nursery as warnings. Release profile: thin
LTO, `codegen-units = 1`, `panic = "abort"`, `overflow-checks = true`,
stripped binaries with packed line-table debug info. Supply chain:
`deny.toml` (cargo-deny) and `supply-chain/` (cargo-vet).

## 3. Process model

```mermaid
sequenceDiagram
  participant U as User
  participant UI as Svelte UI
  participant SH as Tauri shell
  participant AG as Agent (--ipc)
  SH->>SH: bootstrap (manifest, agent + catalog, verify)
  SH->>AG: spawn justfixit-agent --ipc ~/.justfixit/agent.sock<br/>env JUSTFIXIT_API_URL, JUSTFIXIT_CATALOG_URL
  AG->>AG: write agent.secret, listen (Unix socket / Windows named pipe)
  UI->>SH: invoke("scan" | "diagnose" | …)
  SH->>AG: JSON-RPC {method, params} + shared secret
  AG-->>SH: result / notification
  SH-->>UI: result
```

IPC methods exposed by `comms/ipc_server.rs`: `health`, `info`, `scan`,
`diagnose`, `discover_and_fix`, `request_discover_consent`, `propose_fix`,
`approve_and_execute_fix`, `execute_fix`, `request_rollback_consent`,
`rollback_fix`, `get_history`, `get_settings`, `get_model_status`,
`download_model`, `knowledge_status`, `minecraft_detect_instances`,
`minecraft_scan_issues`, `request_minecraft_consent`, `minecraft_apply_fix`,
`steam_scan`, `steam_diagnose`, `steam_verify_launch`.

## 4. Data flow: diagnose → fix → sign → apply

### 4.1 Signing (maintainers, before anything reaches a user)

1. A JFX 1.0 package is written and previewed with `justfixit-jfx`.
2. Maintainers compute `content_hash` (SHA-256 over RFC 8785 canonical JSON
   without `signatures`) and sign the hash string with the official Ed25519
   key. Unsigned candidates wait in `/fixtures/pending-signature/`.
3. The signed package is published in the catalog; the catalog file and the
   agent binary are listed in the bootstrap manifest with SHA-256 and a
   signature by the distribution key. Catalog publishing and official
   re-signing scripts are maintainer-only release tooling and are not part of
   this public source snapshot.

### 4.2 Getting packages onto the machine

The diagram shows the normal release-download path. Cached-file reuse,
placeholder hashes and debug placeholder signatures have the distinct limits
described under [trust boundaries](#5-trust-boundaries).

```mermaid
sequenceDiagram
  participant SH as Desktop shell
  participant M as Manifest (HTTPS)
  participant SS as cache/sync_service.rs
  participant CDN as Catalog
  participant J as justfixit_jfx::load_verified
  participant PC as PackageCache + JFX index
  SH->>M: GET manifest.json (or JUSTFIXIT_MANIFEST_URL)
  SH->>SH: shell ≥ minimum_shell_version? kill_switch off?
  SH->>SH: download agent → SHA-256 + Ed25519 (distribution key)
  SH->>SH: download catalog.json → SHA-256 + Ed25519
  loop startup, then every 6 h
    SS->>CDN: ETag-conditional catalog index
    SS->>CDN: download new/changed package bytes (SHA-256 checked)
    SS->>J: verify under compiled-in JFX trust anchor
    alt invalid / unsigned / wrong key
      J-->>SS: reject (never cached, never indexed)
    else valid
      SS->>PC: cache + re-index for routing
    end
  end
```

### 4.3 Diagnose

`routing/` implements three stages (`DiagnosticRouter`):

1. **Signature match** — vector search over local problem signatures and the
   JFX index (`signatures/`, `justfixit-rag`). Above the threshold it returns
   immediately with a `fix_package_id`.
2. **Local LLM** — on-device reasoning (`llm/`: Ollama or embedded GGUF via
   llama.cpp; `models/` downloads and verifies models; `memory_guard` watches
   RAM). Returns if confidence is above threshold.
3. **Cloud escalation** — `POST {JUSTFIXIT_API_URL}/api/v1/diagnose` with
   symptoms, platform and agent version, only if `cloud_enabled` and a key is
   set; without a key it is skipped ("not signed in"). This path serializes
   the supplied symptoms directly; it does not invoke the typed privacy
   sanitizer. `routing/cloud_router.rs` also contains a multi-provider chain
   (Cerebras, Groq, Anthropic) that formats symptoms into prompts for keyed
   providers. See [egress limits](#egress-paths-and-privacy-limits).

Inputs come from the **scanner** (`scanner/`: crash reports, log errors,
health signals, JFX detection rules), the **monitor** (periodic, default
every 300 s) or the user via the UI.

### 4.4 Fix: discover, consent, apply, verify, roll back

```mermaid
sequenceDiagram
  autonumber
  participant UI as UI
  participant IPC as IPC server
  participant FF as fix_flow
  participant J as justfixit-jfx
  participant S as safety
  participant X as executor (gated)
  participant SN as snapshot/rollback
  UI->>IPC: request_discover_consent
  IPC-->>UI: single-use consent token (server-held)
  UI->>IPC: discover_and_fix {token}
  IPC->>FF: route(symptoms, platform)
  FF->>FF: jfx-index hit → fix_package_id → bytes from PackageCache
  FF->>J: load_verified(bytes, trusted key)
  J-->>FF: verified package (or reject → stop)
  FF->>X: execute_package_gated(package, gates)
  X->>S: kill switch? consent token valid? policy + L1/L2/L3 checks
  X->>S: encryption / running apps / backup detection
  X->>SN: create snapshot or file backup
  loop each step
    X->>X: translate op → argv (no shell), allowlist check
    X->>X: run with timeout, on_fail handling
  end
  X->>X: verification.success_criteria
  X->>SN: watch health; drop below baseline → auto-rollback
  X->>S: append audit log entry
  X-->>UI: outcome (success / failure / partial / rollback)
  opt JUSTFIXIT_FEEDBACK_ENABLED and key
    X->>X: outcome_reporter → API
  end
```

If no indexed package matches, the flow returns `LlmFallback`, and the UI can
offer an **AI-proposed fix** (`propose_fix` → `approve_and_execute_fix`):
`jfx/generator.rs` asks the local model for JFX constrained by
`/packages/jfx-lang/grammar/jfx.gbnf`, then `execute_steps_gated` runs it with
the same consent, allowlist, snapshot and rollback gates. **AI-proposed fixes
are not signed**; signing them is a documented follow-up in the code.

Minecraft has a dedicated path (`minecraft_*` IPC methods,
`justfixit-minecraft-core`): detect instances, scan, request consent, copy
the instance aside (refused above a size ceiling rather than giving a partial
backup), apply, verify.

## 5. Trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted
    NET[Network: manifest, catalog, API, updater]
    PKG[Package bytes]
    MODEL[Model output]
    LOCAL[Other local processes]
  end
  subgraph Gates
    G1[Distribution key<br/>bootstrap.rs]
    G2[JFX trust anchor<br/>load_verified]
    G3[Grammar + validator]
    G4[IPC shared secret<br/>+ server-held consent tokens]
    G5[Safety pipeline<br/>kill switch, L1/L2/L3, allowlist]
    G6[Snapshot + rollback + audit]
    G7[Privacy helper<br/>no global or type-provenance gate]
  end
  NET --> G1
  PKG --> G2
  MODEL --> G3 --> G5
  LOCAL --> G4 --> G5
  G2 --> G5 --> G6
  G7 --> NET
```

| Boundary | Threat | Control | Code |
| --- | --- | --- | --- |
| Bootstrap downloads | Tampered agent binary or catalog | New downloads require matching SHA-256; release downloads also require Ed25519 under the distribution key. **Debug-only exceptions:** `placeholder…` signatures and `placeholder…` hashes are honored **only in debug builds** (`cfg!(debug_assertions)`), never in release builds. `JUSTFIXIT_MANIFEST_URL` is ignored in standard release builds. When `JUSTFIXIT_LOCAL_ONLY=1` (or `local_only: true` in settings) is enabled, remote manifest and download fetches are skipped completely in both debug and release builds. Minimum shell version and manifest kill switch are separate checks. | `src-tauri/src/bootstrap.rs`, `manifest.rs`, `settings.rs` |
| Fix packages | Tampered, unsigned or wrong-key package | `load_verified` before caching and before execution; algorithm fixed to Ed25519; hash recomputed; key from the build, never from the package. | `justfixit-jfx/src/loader.rs`, `trust.rs`, `canonical.rs`; `cache/sync_service.rs`; `agent/fix_flow.rs` |
| Trust anchor | Shipping the demo key | `build.rs` fails release builds without a real key (override only for local QA). | `justfixit-jfx/build.rs` |
| Model output | Hallucinated or dangerous steps | Grammar-constrained generation, JFX validation, closed operation vocabulary, safety pipeline, explicit approval. | `jfx/generator.rs`, `safety/` |
| Local IPC | Another process driving the agent | Socket/pipe plus a shared secret file; consent tokens are generated and held by the server and are single-use. | `comms/ipc_server.rs` |
| Execution | Destructive commands | Kill switch; L1 regex patterns (`justfixit-agent/config/safety_policy.toml`), L2 AST blast radius (51–80 snapshot required, 81–100 approval required), L3 local-model check (≥ 0.85 pass, 0.60–0.84 escalate, < 0.60 block); argv-only commands on an allowlist; denied paths; repair rate limits. | `safety/*`, `agent/executor.rs`, `justfixit-jfx/src/security/` |
| Recovery | A fix makes things worse | Snapshot / file backup first; health watch with auto-rollback; rollback on demand with consent; append-only audit log. | `agent/snapshot.rs`, `rollback.rs`, `safety/audit_log.rs` |
| Data leaving the machine | PII in diagnostics | The API-client path accepts a typed struct, but does not prove sanitizer provenance; the helper uses hardcoded field redactions, not manifest-driven enforcement. Raw symptom/provider and native MCP paths bypass that helper. Reporters off by default and telemetry opt-out do not establish anonymization of enabled cloud diagnosis. See the per-path limits below. | `privacy/`, `justfixit-agent/config/privacy_manifest.toml`, `logging/redact.rs` |
| Desktop webview | Script injection, rogue connections | CSP (`default-src 'self'`, `connect-src` limited to sign-in endpoints), webview guard. | `tauri.conf.json`, `src-tauri/src/webview_guard.rs` |
| Shell updates | Malicious update | Tauri updater with minisign public key. | `tauri.conf.json` `plugins.updater` |

### Egress paths and privacy limits

Paths below are within `justfixit-agent/src/`. This is a source inventory,
not a claim that every network sender shares one enforcement gate.

| Path | Data sent | Current sanitization boundary |
| --- | --- | --- |
| `comms/api_client.rs::submit_diagnostics` | Typed `TransmittableSystemState` | Accepts this struct; `privacy/egress_filter.rs::sanitize` can construct it with hardcoded field copies/redactions. Public fields and deserialization do not establish that every instance passed through the helper. The helper does not read the manifest or prove arbitrary strings anonymous. |
| `routing/live.rs::CloudRepairApi::diagnose` | Supplied symptom strings, platform and agent version | Serializes these values directly; no typed sanitizer call. |
| `routing/cloud_router.rs::CloudRouter::diagnose` | Symptom text formatted into provider prompts | No typed sanitizer call; configured provider receives that prompt. |
| `mcp/tools.rs::DiagnoseTool::invoke` | Caller-supplied `system_state` | Validates shape/limits then forwards it; no typed sanitizer call. |

Hostnames, paths and personal information in free text can therefore leave
through enabled cloud paths. Review and sanitize inputs before use. Turning
off optional reporters is not an application-wide no-egress guarantee; use
`JUSTFIXIT_LOCAL_ONLY=1` to disable cloud egress completely. Unifying egress
filtering across diagnostic, provider, and MCP senders remains an open
architecture item.

## 6. Update and release flow

```mermaid
flowchart LR
  T[Maintainer version tag] --> B[Protected release job<br/>build macOS / Windows / Linux]
  B --> S1[Sign: Apple Developer ID + notarize,<br/>Windows Authenticode]
  B --> S2[Sign agent + catalog<br/>distribution key]
  B --> S3[Sign updater artifacts<br/>minisign]
  S1 --> R[GitHub Release + checksums]
  S2 --> MAN[manifest.json]
  S3 --> LJ[latest.json]
  MAN --> SH[Installed shells: bootstrap]
  LJ --> SH2[Installed shells: self-update]
```

- Per [RELEASE_STATUS](public/RELEASE_STATUS.md#how-changes-are-checked):
  pull-request CI runs on GitHub-hosted runners without secrets; signed
  releases are built by maintainer release pipelines with isolated secrets.
  Per-repository GitHub Actions workflows live on GitHub outside this exported
  source tree.
- Shell self-update: Tauri updater (`updates.justfixit.ai/latest.json`,
  debug-only override `JUSTFIXIT_UPDATER_ENDPOINT` — ignored in release builds;
  skipped completely when `JUSTFIXIT_LOCAL_ONLY=1` or `local_only: true`;
  updates must verify against the built-in minisign key). **Compatibility requirement:** 0.1.x
  installs have `updates.justfixit.ai` compiled in. If official releases move
  to GitHub Releases, that host must keep answering, as a redirect to the new
  `latest.json` and artifacts, or those installs will never update.
- Agent update: the manifest's agent entry; the shell re-downloads when the
  hash differs. The shell also asks for remote config
  (`api.justfixit.ai/config/desktop.json`, 1 h cache) that could force an
  update via `min_version` and carry feature flags and announcements; skipped
  in `local_only` mode.
- Self-hosting: `JUSTFIXIT_LOCAL_ONLY=1` (zero-egress mode honored in both
  debug and release builds), `JUSTFIXIT_API_URL` / `JUSTFIXIT_API_KEY`
  (optional Repair API), `JUSTFIXIT_CATALOG_URL`,
  `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` (dev/test anchor override; compile real
  keys in). `JUSTFIXIT_UPDATER_ENDPOINT` and `JUSTFIXIT_MANIFEST_URL` are
  debug-only overrides (ignored in release builds); forks shipping release
  binaries must configure endpoints and signing keys at build time. See the
  README's self-hosting checklist.
- Catalog update: bootstrap download plus the agent's 6-hour sync.
- Forks must use their own identity, keys, manifest, updater endpoint and
  catalog.

## 7. Extension points

| You want to | Touch |
| --- | --- |
| Add a scanner check | `justfixit-agent/src/scanner/checks/` (find real breakage, not opinions) and `justfixit-agent/config/problem_signatures.toml` / `justfixit-agent/diagnostics/*.yaml`. |
| Add a JFX operation | `justfixit-jfx/src/operations.rs`, `platform/{windows,macos,linux}.rs`, validator, the TypeScript toolkit (`justfixit-jfx` repo) and the grammar. |
| Add a model backend | Implement `LlmProvider` in `llm/` (see `ollama.rs`, `gguf.rs`). |
| Add a cloud provider | `routing/cloud_router.rs` provider config (keys read from env names you choose). |
| Add a safety rule | `justfixit-agent/config/safety_policy.toml` (compiled in), `safety/pattern_rules.rs`, `ast_analyzer.rs`. |
| Add a UI action | Svelte page/component → Tauri command in `src-tauri/src/commands.rs` → IPC method in `comms/ipc_server.rs`. |
| Add a game/domain module | Follow `minecraft/` + `justfixit-minecraft-*` (pure core behind I/O traits, native impl, optional WASM guest via `justfixit-wit`). |
| Ship a fork | Your own JFX anchor (`JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`), distribution key and manifest URL (`bootstrap.rs`, `manifest.rs`), updater key and endpoint, bundle identifier, signing identity and artwork. |

## 8. Testing

- Unit tests live next to the code (`#[cfg(test)]`); `cargo test -p
  justfixit-agent --lib` runs them without touching the system.
- Integration tests in `justfixit-agent/tests/` cover the discover-execute
  keystone, IPC, executor gating, consent gates, safety, signatures, offline
  diagnosis and hallucination benchmarks; some exercise real files or repairs.
- `justfixit-jfx/tests/` includes the golden-vector and JCS agreement tests
  shared with the TypeScript toolkit (`/fixtures/signing/`).
- Minecraft tests use `/fixtures/minecraft-*` instances (stub jars, tiny
  worlds).
- `.config/nextest.toml` configures cargo-nextest.

## 9. Glossary

| Term | Meaning |
| --- | --- |
| **Agent / engine** | The `justfixit-agent` daemon that diagnoses and executes. |
| **Shell** | The Tauri desktop app around the UI; it bootstraps and supervises the agent. |
| **Bootstrap** | Shell start-up: manifest, agent and catalog download with verification. |
| **Manifest** | JSON listing the agent per platform and the catalog, with SHA-256, Ed25519 signature, minimum shell version, kill switch, update URL. |
| **Catalog** | Index of signed JFX packages the agent syncs and caches. |
| **JFX package** | A fix in the JFX 1.0 format; see `justfixit-jfx`. |
| **Trust anchor** | Public key compiled into `justfixit-jfx` that packages must verify under. |
| **Distribution key** | Public key for normal release downloads in `bootstrap.rs`; cached reuse and placeholder exceptions are documented above. |
| **Signature gate** | `load_verified`: verify before anything else touches a package. |
| **Gated executor** | `execute_package_gated` / `execute_steps_gated`: kill switch, consent, allowlist, snapshot, auto-rollback. |
| **Safety pipeline L1/L2/L3** | Regex patterns, AST blast-radius analysis, local-model semantic check. |
| **Consent token** | Single-use token the IPC server issues and later checks before a fix or rollback. |
| **Snapshot** | Platform restore point (VSS, APFS, LVM/Btrfs) or file backup taken before a fix. |
| **Routing stages** | 1 signature match, 2 local LLM, 3 cloud escalation. |
| **Egress filter** | Hardcoded field-redaction helper that can construct the API-client struct; type provenance, manifest-driven enforcement and application-wide filtering are not established. |
| **Kill switch** | Global halt for fix execution (local, and via the manifest). |
| **IPC** | JSON-RPC 2.0 between shell and agent over a Unix socket or Windows named pipe. |
