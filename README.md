# JustFixIt local agent and desktop app (`justfixit-agent`)

> *I think we all want to live in the world where you just go to your computer
> and say or type "just fix it" and it figures out the problem and does exactly
> that: fixes it.*

If you are the computer fixer in your family, you have wanted this since you
got paid in pizza. You know the call. It comes at nine at night: "the internet
is broken," "the printer says offline," "my screen is sideways," "it says I
have a virus." You remote in, search for the same error you fixed in March,
click through the same dialogs, and hope the fix you half-remember is not the
one that makes things worse. Nobody has ever thanked you for the second hour.

Then AI arrived and promised the world you wanted. What it actually does, too
often, is invent a PowerShell or Bash command on the spot and ask you to paste
it, as administrator, into the machine of someone you love. Anyone who has
fixed computers for family knows how that goes: a bad evening turns into a bad
month. We wanted the other version. One where the fix was already known,
already checked, signed by someone accountable, and where you could see
exactly what it would do before you said yes, and take it back if it did not
work.

I have been in IT for thirty years, and enterprise software taught me a few
things. There is always a cloud, and there is always a license. Packages are
always signed. And underneath all of it there is a lot of PowerShell. Those
habits exist for a reason: when you are responsible for other people's
machines, you want to know who made a change, that it has not been tampered
with, and how to undo it.

Now there is AI, and some people are scared of it, with good reason. Handing a
model the keys to your computer means trusting something that can make things
up. So JustFixIt combines the best of both worlds: the brain of AI to work out
what is wrong, and a library of pre-scanned, validated, signed fixes to put it
right, written by the community and, where vendors take part, by the vendors
themselves. When you ask it to just fix it, you are not at risk of an AI
inventing something on your machine. A fix that was already vetted just
happens. If nothing certified matches your problem, the AI may suggest a plan,
but nothing runs without your explicit say-so.

That is what JustFixIt is trying to be, and this repository is the part that
runs on the computer itself. Today it is a button, not a voice, and it is a
beta, but the idea is the one above.

## The short version

Your computer breaks. Instead of asking an AI to invent risky PowerShell or
Bash commands, JustFixIt scans your machine locally, matches a
cryptographically signed JFX 1.0 fix package first, and previews the exact
steps for your explicit consent. It backs up first where your OS supports it,
runs a fixed set of checked operations (never free-form shell; the few system
tools a package may call come from an allowlist), re-scans to verify, and
tries to roll back if verification fails. Rollback is best-effort and still
being proven on every OS (see [Status and known gaps](#status-and-known-gaps)).

It is the Rust engine that finds what is broken, picks a signed fix, asks the
user, backs up, applies the fix, checks the result and rolls back if needed,
plus the Tauri 2 desktop app (Svelte 5 UI) that people actually click.

> **Status: canonical open-source repository (Developer & Security Preview).**
> `JustFixIt-AI/justfixit-agent` is the canonical public repository for the
> JustFixIt local agent, Rust JFX runtime, and Tauri 2 desktop app, developed
> openly with public pull requests, commit history, and GitHub-hosted release
> builds. See [docs/public/RELEASE_STATUS.md](docs/public/RELEASE_STATUS.md),
> [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md),
> [GOVERNANCE.md](GOVERNANCE.md), and [MAINTAINERS.md](MAINTAINERS.md).

> **Beta note:** a signed beta installer (v0.3.2-beta, Windows and macOS) is on
> [GitHub Releases](https://github.com/JustFixIt-AI/justfixit-agent/releases).
> Known issue: on Windows that build's background agent does not connect yet, so
> fixes cannot run from it. A fix is in progress and not yet released.

> **This software changes your system when it runs a fix.** Building and
> running tests is safe; running the agent's fix paths, some integration
> tests, or the desktop app's "Fix It" buttons is not. Use a disposable
> machine or VM with a backup for anything that executes or restores.

## Contents

- [The short version](#the-short-version)
- [What JustFixIt is](#what-justfixit-is)
- [How to download and use](#how-to-download-and-use)
- [How you can help](#how-you-can-help)
- [What this repository is](#what-this-repository-is)
- [Who it is for](#who-it-is-for)
- [Status and known gaps](#status-and-known-gaps)
- [Quick start](#quick-start)
- [Requirements per OS](#requirements-per-os)
- [Repository layout](#repository-layout)
- [Build and test](#build-and-test)
- [Running it](#running-it)
- [Configuration (environment variables)](#configuration-environment-variables)
- [Files it creates](#files-it-creates)
- [How it talks to the rest of JustFixIt](#how-it-talks-to-the-rest-of-justfixit)
- [JFX in one page](#jfx-in-one-page)
- [Writing and submitting a JFX fix](#writing-and-submitting-a-jfx-fix)
- [Signing and trust model](#signing-and-trust-model)
- [Contributing](#contributing)
- [Security reporting](#security-reporting)
- [Which licenses you submit under](#which-licenses-you-submit-under)
- [Open source](#open-source)
- [License](#license)

## What JustFixIt is

JustFixIt diagnoses and repairs problems on **Windows 10/11 (primary), macOS,
and Linux** using a local-first, CrowdStrike Falcon-inspired model: scan the
machine, match a **cryptographically signed JFX fix package** first (only
falling back to AI if no certified JFX package matches), preview the plan for
explicit consent, back up/snapshot, execute **pure-Rust native actions** (never
arbitrary shell commands), verify the outcome, and roll back automatically if
anything fails. Four public Apache-2.0 GitHub repositories plus an optional managed cloud service:

| Piece | Repository | What it does |
| --- | --- | --- |
| Local agent and desktop app (this repo) | [`JustFixIt-AI/justfixit-agent`](https://github.com/JustFixIt-AI/justfixit-agent) | Scans, diagnoses, verifies Ed25519 signatures, backs up, executes pure-Rust native actions (Win32 `winreg`/SCM, files, caches, process/net/disk), verifies, rolls back. Desktop UI & Minecraft tooling. |
| JFX toolkit | [`JustFixIt-AI/justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx) | TypeScript authoring tools for JFX packages: schema, validator, `--dry-run`, signing helpers. |
| MCP server | [`JustFixIt-AI/justfixit-mcp`](https://github.com/JustFixIt-AI/justfixit-mcp) | Exposes JustFixIt to AI assistants over the Model Context Protocol. |
| Self-hostable Cloud CE & SDKs | [`JustFixIt-AI/justfixit-cloud-ce`](https://github.com/JustFixIt-AI/justfixit-cloud-ce) | Single-tenant Apache-2.0 `/api/v1/*` server (Docker & BYO-GCP Free Tier), BYO Ed25519 signing tools, and JS/TS & Python SDKs. |
| Managed Repair API & Console | not open source | Optional commercial cloud (`api.justfixit.ai`, `console.justfixit.ai`, `justfixit.ai/downloads`). |

![JustFixIt.AI Open-Core Ecosystem Architecture](docs/public/images/justfixit-ecosystem-architecture.jpg)

```mermaid
flowchart TB
  classDef device fill:#0f2922,stroke:#10b981,stroke-width:1.5px,color:#ecfdf5
  classDef db fill:#0b2230,stroke:#14b8a6,stroke-width:1.5px,color:#ccfbf1
  classDef boundary fill:#0c2238,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
  classDef cloud fill:#2c1e0c,stroke:#f59e0b,stroke-width:1.5px,color:#fef3c7
  classDef llm fill:#221338,stroke:#a78bfa,stroke-width:1.5px,color:#f3e8ff

  subgraph Device["User Device (Windows · macOS · Linux)"]
    UI["Tauri 2 Desktop UI"]:::device
    Agent["Rust Local Agent (justfixit-agent · justfixit-jfx)"]:::device
    Helper["Privileged Helper (SCM · launchd · systemd)"]:::device
    LocalDB[("SQLite · LanceDB RAG · Local Backups / Snapshots")]:::db
    LocalAI["Local AI: Embedded GGUF / Ollama"]:::llm
    UI <--> Agent
    Agent -->|"Signed JFX Only"| Helper
    Agent <--> LocalDB
    Agent -.->|"Offline Fallback"| LocalAI
  end

  Gate["Typed Egress Filter (Structured API Path) + Ed25519 Trust Anchor"]:::boundary

  subgraph ControlPlane["Swappable Control Plane (Managed GCP or Self-Hosted Cloud CE)"]
    API["Cloud Run repair-api / justfixit-cloud-ce"]:::cloud
    CloudDB[("Firestore · GCS · KMS / Key Vault · Optional Upstash Redis")]:::cloud
    CloudAI["Fallback Cloud LLMs (Claude · Gemini — Unsigned Candidates)"]:::llm
    API <--> CloudDB
    API -.->|"Catalog Miss"| CloudAI
  end

  Agent <-->|"HTTPS /api/v1/* (TransmittableSystemState)"| Gate
  Gate <-->|"Certified Signed JFX Catalog"| API
```

![JustFixIt.AI Zero-Shell Fix Execution and Safety Lifecycle](docs/public/images/justfixit-zero-shell-lifecycle.jpg)

A fix is a **JFX package**: JSON that lists steps from a fixed vocabulary of 52
typed operations, plus detection rules, rollback and verification. Official
packages are signed with an Ed25519 key compiled into this agent, and the agent
refuses to cache or run any package it cannot verify.

## How to download and use

| Path | Best for | Steps |
| --- | --- | --- |
| **Prebuilt Desktop Installer** *(beta)* | End users on Windows 10/11 & macOS | Download the signed `-setup.exe` (Windows) or `.dmg` (macOS) from [GitHub Releases](https://github.com/JustFixIt-AI/justfixit-agent/releases), verify SHA-256 + signature, and run your first safe scan + preview. See [docs/public/INSTALL.md](docs/public/INSTALL.md). |
| **Build from Source Today** | Developers, security reviewers, fork maintainers | Clone this repo, install OS prerequisites ([Requirements per OS](#requirements-per-os)), and build/test `justfixit-jfx`, `justfixit-agent`, and the unsigned Tauri 2 desktop app. |
| **Self-Hosted Full Stack** | Homelab / BYO-Cloud / offline fleets | Pair `justfixit-agent` with [`JustFixIt-AI/justfixit-cloud-ce`](https://github.com/JustFixIt-AI/justfixit-cloud-ce) (Docker Compose + local Ollama + BYO Ed25519 catalog). |

**Download `v0.3.2-beta` directly:**
[Windows installer (`-setup.exe`)](https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.3.2-beta/JustFixIt_0.3.2-beta_x64-setup.exe) ·
[macOS DMG (arm64)](https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.3.2-beta/JustFixIt_0.3.2-beta_aarch64.dmg) ·
[Linux `.deb`](https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.3.2-beta/JustFixIt_0.3.2-beta_amd64.deb) ·
[Linux `.AppImage`](https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.3.2-beta/JustFixIt_0.3.2-beta_amd64.AppImage) ·
[All releases](https://github.com/JustFixIt-AI/justfixit-agent/releases)

**Verify before you run anything.** Download `SHA256SUMS.txt` from the same
release into the same folder as the installer, then check the SHA-256 digest:

```bash
# macOS
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
```

```powershell
# Windows (PowerShell): compare with the matching line in SHA256SUMS.txt
Get-FileHash .\JustFixIt_0.3.2-beta_x64-setup.exe -Algorithm SHA256
```

Only run the installer if the digest matches. Then check provenance with
`gh attestation verify <file> --repo JustFixIt-AI/justfixit-agent`
(see [docs/public/RELEASE_SIGNING.md](docs/public/RELEASE_SIGNING.md)).

Safe offline test from source (zero changes to your machine):

```bash
git clone https://github.com/JustFixIt-AI/justfixit-agent.git
cd justfixit-agent/packages/local-agent
cargo test -p justfixit-jfx --locked
```

- **Offline / BYOK ready:** Local certified JFX catalog lookup works offline;
  optional AI fallback supports local Ollama / GGUF or your own provider key.
  See [Quick start](#quick-start), [Build and test](#build-and-test), and
  [docs/public/INSTALL.md](docs/public/INSTALL.md).

## How you can help

1. **Submit JFX fix packages** for Windows and macOS issues via pull requests
   to [`JustFixIt-AI/justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx)
   (see [Writing and submitting a JFX fix](#writing-and-submitting-a-jfx-fix)).
   Submit an unsigned package and check it with `--dry-run`; a maintainer
   reviews and signs it, and publishing to the live catalog is still a manual
   step today.
2. **Test on real Windows 10/11 & macOS hardware** (in a VM for live repairs)
   and file reproducible **GitHub Issues**.
3. **Expand pure-Rust native actions and OS scanners** in `crates/justfixit-agent`.
4. **Audit security boundaries** (Ed25519 trust anchor, denied paths, symlinks,
   elevation) and report vulnerabilities privately via `SECURITY.md`.

## What this repository is

A Cargo workspace in `packages/local-agent` with eleven member crates, the
desktop frontend, the JFX grammar the agent embeds, test fixtures, and the
public trust anchor:

| Crate | Kind | Purpose |
| --- | --- | --- |
| `justfixit-agent` | bin + lib, v0.3.3-beta (latest release: v0.3.2-beta) | The engine: scanner, 3-stage diagnostic routing, safety pipeline, consent, snapshots/backups, JFX execution, rollback, catalog cache and sync, local models, privacy egress filter, JSON-RPC IPC server, native MCP server (`--mcp-stdio`), logging/telemetry. |
| `justfixit-desktop/src-tauri` | bin, Tauri 2 | Desktop shell: bootstrap (downloads and verifies the agent and catalog), starts the agent, IPC bridge, sign-in, settings, tray, updater, remote config. |
| `justfixit-desktop` (frontend) | Svelte 5 + Tailwind 4 + Vite | UI pages: onboarding, dashboard, diagnosis, discover-fix, Minecraft, settings, sign-in, licenses, parent dashboard, age gate. |
| `justfixit-jfx` | lib + bin (`jfx-validate`) | Native JFX runtime & CLI validator: parse, validate, canonical hash, trust-anchor resolution, signature gate, preflight, dry-run, platform translation, interpreter, denied paths. |
| `justfixit-types` | lib | Shared Rust domain types. |
| `justfixit-rag` | lib | Local retrieval: SQLite FTS5 corpus, embeddings, hybrid search, JFX index. |
| `justfixit-privacy-cleaner` | lib | Local browser/system privacy cleanup scanner, vault backup, and restore engine. |
| `justfixit-minecraft-core` | lib | Minecraft diagnosis logic (crash/log parsing, dependency rules, JFX Minecraft operations), I/O through traits so it can compile to WASM. |
| `justfixit-minecraft-native` | lib | Native file-system/network implementations for the core (Modrinth API, dependency resolver, repair). |
| `justfixit-minecraft` | bin | Stand-alone `justfixit-minecraft` CLI: `list`, `scan`, `fix` (`--dry-run`), `update`, `watch`. |
| `justfixit-wit`, `justfixit-wasm-host` | lib | WIT interface and Wasmtime host for diagnostic WASM modules (agent feature `wasm`). |

Excluded from the workspace (build separately): `crates/justfixit-minecraft-wasm`
(cargo-component guest) and `crates/justfixit-jfx/fuzz`.

## Who it is for

- Rust and desktop developers who want to build, audit or extend the agent.
- Security reviewers checking how fixes are verified, gated and undone.
- Fork maintainers who want to ship their own agent with their own keys.
- JFX authors who want to see exactly how the runtime executes a package.

## Status and known gaps

From the code and [RELEASE_STATUS](docs/public/RELEASE_STATUS.md):

- **What the live catalog holds today:** 320 signed packages, of which 133 are
  general OS fixes that run through the normal JFX engine and 187 are
  Minecraft packs. The Minecraft fix path runs its own built-in packs; the
  catalog's Minecraft packs are searchable but not yet executed.
- **Windows beta:** the v0.3.2-beta Windows agent does not connect yet. A fix
  is in progress and not yet released.

- **Verified builds:** on macOS arm64 the agent builds and its library tests
  pass, the `justfixit-jfx` tests pass and an unsigned desktop debug build
  works. On Debian x86_64 the `justfixit-jfx` tests pass; the agent/desktop
  build is documented but not verified. Windows is unverified.
- **Snapshots:** `agent/snapshot.rs` coordinates platform snapshots
  (VSS / APFS / LVM-Btrfs). End-to-end backup and restore on each OS still
  needs release evidence. Treat rollback as best-effort.
- **Cloud backup** (`src/backup/`) is marked experimental and not wired.
- **Desktop bootstrap downloads the official agent.** An unmodified desktop
  build fetches the official manifest and installs the officially signed
  agent binary into `~/.justfixit/bin`, not the one you just built (see
  [Running it](#running-it)).
- The workspace mixes editions: engine crates are Rust 2024, the Tauri shell
  (`src-tauri`) is Rust 2021. Edition support alone does not establish the
  dependency minimum; see [Requirements per OS](#requirements-per-os).
- **Dual package models:** JFX 1.0 wire documents (handled by
  `crates/justfixit-jfx` and `justfixit-agent --fix-file <pkg> --dry-run`) and
  the agent's legacy internal `justfixit_types::JfxPackage` coexist in the
  codebase. New packages and public tooling target JFX 1.0 exclusively.
- **CI workflows:** the GitHub Actions workflow (Linux, macOS, and Windows
  builds and tests) is `.github/workflows/ci.yml` in this repository. It is
  maintained there directly; the source snapshot export does not generate it.
- **Historical references:** some source comments and test data reference
  historical issue or design-doc identifiers; they carry no private content.
- The binary files of the export (brand icons, tiny stub Minecraft mod jars,
  test `level.dat` worlds, fuzz seeds) are part of the source tree; if a
  staging copy lacks them, the Minecraft fixture tests and the desktop bundle
  cannot run (the `justfixit-jfx` tests do not need them).

## Quick start

```sh
git clone https://github.com/JustFixIt-AI/justfixit-agent.git
cd justfixit-agent/packages/local-agent
# install the OS packages from "Requirements per OS" first
cargo test  -p justfixit-jfx --locked          # JFX runtime: fast, no native deps beyond a C toolchain
cargo build -p justfixit-agent --locked        # full engine (llama.cpp, LanceDB, ONNX Runtime…)
cargo test  -p justfixit-agent --locked --lib  # unit tests only
```

Desktop (unsigned, no installer):

```sh
cd crates/justfixit-desktop
pnpm install --frozen-lockfile
pnpm build
pnpm tauri build --debug --no-bundle
```

No keys, accounts or paid services are needed to build or test.

## Requirements per OS

Toolchain versions come from the manifests: crates use **edition 2024**
(language edition floor 1.85; no `rust-toolchain.toml`), Tauri **2.13** (`tauri.conf.json`
macOS minimum 10.15), desktop frontend Node 22–26 (Node 24 LTS recommended)
with standalone pnpm 10.34.5.

Use current Rust stable. The full workspace's minimum supported Rust version
(MSRV) is **unknown**. Historical checks recorded Rust 1.98.1 on macOS and
1.99.1 on Debian; see [RELEASE_STATUS.md](docs/public/RELEASE_STATUS.md).
Those are past observations, not fresh checks of this snapshot. The lockfile's
`time 0.3.47` requires at least Rust 1.88, and optional `wasmtime 48.0.11`
(`--features wasm`) requires at least 1.95. These are dependency lower bounds,
not proof that either version builds the complete selected target.

| | macOS | Linux (Debian/Ubuntu) | Windows |
| --- | --- | --- | --- |
| Rust | current stable via rustup; full MSRV unverified | same | same, MSVC target `x86_64-pc-windows-msvc` |
| C/C++ | Xcode Command Line Tools | `build-essential`, `clang`, `libclang-dev` | Visual Studio 2022 Build Tools ("Desktop development with C++"), LLVM (set `LIBCLANG_PATH`) |
| Build tools | `cmake`, `protobuf` (protoc) | `cmake`, `protobuf-compiler`, `pkg-config`, **`lld`** (the workspace `.cargo/config.toml` links Linux targets with `-fuse-ld=lld`) | CMake, protoc |
| Libraries | `openssl@3` (set `OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`; OpenSSL 4 headers break llama.cpp) | `libssl-dev`, `libdbus-1-dev` | – |
| Desktop webview | system WebKit | `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev` (Debian 12+/Ubuntu 22.04+) | WebView2 runtime |
| Node (desktop UI) | Node 22–26 (Node 24 LTS recommended) + standalone `pnpm` (`npm i -g pnpm@10.34.5` or https://pnpm.io/installation; Node 25+ no longer ships Corepack) | same | same |
| RAM / disk | 8 GB min, 16 GB recommended; ~30 GB free (the Cargo `target/` reached ~20 GB) | same | same |
| Network | first build downloads crates, npm packages and the ONNX Runtime (`ort` build script) | same | same |
| Status | verified (agent build + lib tests, desktop debug build) | jfx tests verified; agent/desktop unverified | unverified |

Copy-paste install commands: [docs/public/SETUP.md](docs/public/SETUP.md#1-install-prerequisites)
(add `lld` on Linux). Why each native package is needed and common errors:
[SETUP.md troubleshooting](docs/public/SETUP.md#troubleshooting).

Optional agent features: `--features metal` (macOS GPU), `--features cuda`
(CUDA toolkit), `--features wasm` (Wasmtime host), `--features dev`.

## Repository layout

```text
justfixit-agent/
├── README.md, CONTRIBUTING.md
├── LICENSE, LICENSE-CC-BY-SA-4.0, NOTICE, TRADEMARKS.md  Apache-2.0, CC BY-SA 4.0, attribution, brand rules
├── logo/ARTWORK-NOTICE.md                 brand artwork copyright & trademark notice
├── THIRD_PARTY_NOTICES.md, sbom.cdx.json  dependency licenses, CycloneDX SBOM
├── EXPORT_MANIFEST.json                   source commit, checks, SHA-256 per file
├── config/trust/
│   ├── jfx-production-public-key.hex      official JFX public key, compiled into builds
│   └── README.md
├── docs/
│   ├── ARCHITECTURE.md                    how the agent and desktop fit together
│   └── public/                            project-wide guides (SETUP, DEVELOP_JFX, …)
├── fixtures/                              test data used by the Rust tests
│   ├── dev-trusted-pubkey.hex             test-only key
│   ├── packages/, structured/             example JFX packages (catalog-shaped tree in structured/)
│   ├── signing/                           golden vectors shared with the TypeScript toolkit
│   ├── pending-signature/                 written-but-unsigned packages (never loaded as trusted)
│   ├── minecraft-broken/, minecraft-cases/, minecraft-server-*/   Minecraft instances for tests
│   ├── okf/, diagnostics/, test/          other test inputs
├── packages/
│   ├── jfx-lang/grammar/jfx.gbnf          JFX grammar embedded by the agent's generator
│   └── local-agent/                       the Cargo workspace
│       ├── Cargo.toml, Cargo.lock         workspace members, lints, profiles, pinned deps
│       ├── .cargo/config.toml             frame pointers; lld on Linux
│       ├── .config/nextest.toml           cargo-nextest settings
│       ├── clippy.toml, rustfmt.toml      lint and format settings
│       ├── deny.toml                      cargo-deny license/advisory policy
│       ├── supply-chain/                  cargo-vet audits and imports
│       ├── resources/                     macOS launchd template + installer art (artwork reserved)
│       └── crates/
│           ├── justfixit-agent/
│           │   ├── src/main.rs            CLI/daemon entry point
│           │   ├── src/agent/             lifecycle, monitor, repair loop, fix flow, executor, snapshot, rollback, reporters
│           │   ├── src/scanner/           native checks that find real breakage
│           │   ├── src/routing/           signature match → local model → cloud
│           │   ├── src/signatures/        problem signatures, embeddings, vector match
│           │   ├── src/safety/            kill switch, pattern/AST/LLM analysis, consent, audit log, backup + encryption detection
│           │   ├── src/jfx/               package loading, AI generation with grammar
│           │   ├── src/fix/               AI-proposed fixes, file undo, privilege
│           │   ├── src/cache/             package cache, catalog, version resolution, sync
│           │   ├── src/llm/, src/models/  local model providers, downloads, memory guard
│           │   ├── src/privacy/           egress filter, privacy manifest, sensitive-data detector
│           │   ├── src/comms/             IPC server (JSON-RPC), Repair API client
│           │   ├── src/mcp/               native MCP server (rmcp)
│           │   ├── src/logging/           JSONL logs, redaction, OTel, optional upload
│           │   ├── src/minecraft/, src/steam/, src/copilot/   domain integrations
│           │   ├── src/hardware/, src/platform/, src/security/, src/consensus/
│           │   ├── config/*.toml          hardware tiers, privacy manifest, problem signatures, safety + security policy
│           │   ├── diagnostics/           declarative diagnostic rules (YAML)
│           │   └── tests/                 integration tests (read before running)
│           ├── justfixit-desktop/         Svelte UI (src/), Tauri shell (src-tauri/)
│           ├── justfixit-jfx/             JFX runtime (+ fuzz/, excluded)
│           ├── justfixit-types/, justfixit-rag/, justfixit-privacy-cleaner/
│           ├── justfixit-minecraft-core/, -native/, justfixit-minecraft/ (CLI), justfixit-minecraft-wasm/ (excluded)
│           └── justfixit-wit/, justfixit-wasm-host/
```

## Build and test

Documented commands; run from `packages/local-agent` unless noted. Building
is safe. Read [the warning](#justfixit-local-agent-and-desktop-app-justfixit-agent)
before running anything that executes fixes.

```sh
cargo metadata --no-deps --format-version 1   # inspect the workspace
cargo fmt --all -- --check
cargo test  -p justfixit-jfx --locked         # JFX runtime + jfx-validate CLI
cargo build -p justfixit-agent --locked       # full engine (default local-ml feature)
cargo test  -p justfixit-agent --no-default-features --locked --lib  # fast unit tests (no local-ml native build)
cargo build -p justfixit-minecraft --locked   # stand-alone Minecraft CLI
cargo deny check                              # if cargo-deny is installed
cargo vet                                     # if cargo-vet is installed
```

### Validating shipped test fixtures (`jfx-validate`)

`fixtures/packages/` contains **34** dev-signed JFX 1.0 test packages signed
with the test-only key in `fixtures/dev-trusted-pubkey.hex` (they intentionally
do **not** verify under the compiled-in production trust anchor):

```sh
cargo run -p justfixit-jfx --bin jfx-validate --locked -- \
  ../../fixtures/packages --public-key ../../fixtures/dev-trusted-pubkey.hex
```

`fixtures/structured/` is a catalog-shaped directory containing `catalog.json`
(an index manifest skipped automatically by `jfx-validate` directory walks)
and 133 standard-vocabulary OS JFX packages, while `fixtures/minecraft-dsl/`
contains 187 legacy Minecraft-vocabulary DSL packages (handled by
`justfixit-minecraft-core` rather than the generic OS `jfx-validate` schema).
To preview a single package with the agent binary:

```sh
./target/debug/justfixit-agent --fix-file ../../fixtures/packages/com.generic.dns-cache.flush.json \
  --dry-run --trusted-key ../../fixtures/dev-trusted-pubkey.hex
```

Integration tests in `crates/*/tests/` can touch real files, services and
Minecraft instances; some are gates that expect a prepared machine. Run them
one by one after reading them.

Desktop, from `crates/justfixit-desktop`:

```sh
pnpm install --frozen-lockfile    # the desktop has its own lockfile and workspace file
pnpm typecheck                    # tsc --noEmit
pnpm test                         # node --test src/lib/*.test.mjs
pnpm build                        # vite build -> dist/
pnpm tauri build --debug --no-bundle   # unsigned debug app
pnpm tauri dev                    # dev mode (Vite on http://localhost:1420)
```

Do not run a plain `pnpm tauri build` that bundles and signs: `tauri.conf.json`
names the official macOS signing identity and the official updater. For a local
installer, edit a local copy to use your own identity (or none) and your own
updater endpoint and key.

## Running it

### The agent on its own

```sh
./target/debug/justfixit-agent --help                   # print CLI usage and exit 0
./target/debug/justfixit-agent --version                # print version and exit 0
./target/debug/justfixit-agent                          # daemon: health monitor, catalog sync, model manager
./target/debug/justfixit-agent --ipc [socket-path]      # daemon + JSON-RPC IPC server (what the desktop uses)
./target/debug/justfixit-agent --mcp-stdio              # native MCP server over stdio (JSON-RPC; logs to stderr)
./target/debug/justfixit-agent --debug                  # verbose JSON logs to ~/.justfixit/logs/agent-<date>.jsonl
./target/debug/justfixit-agent --fix-file pkg.json --dry-run [--trusted-key <hex|file>]  # read-only dry-run preview
```

`--fix-file <path> --dry-run` works on standard debug and release builds with
zero system mutations. It supports both JFX 1.0 wire packages (such as
`fixtures/packages/*.json`) and legacy internal `justfixit_types::JfxPackage`
files, validates structure/preflight/dry-run translation, and checks signatures
against `--trusted-key <hex|file>` (fail-closed when explicitly provided) or
the compiled-in trust anchor (reporting signature status in the JSON output).
When the signature does not verify, the plan is still printed for inspection,
but the report says `"signature_verified": false` and `"valid": false`, a
warning goes to stderr and the exit code is non-zero.
Without `--dry-run`, `--fix-file` is a developer-only path that runs the
package for real, re-signed with a throw-away key and with no consent or
kill-switch checks. Release builds refuse it (they require
`--execute-signed-package` or the catalog → `load_verified` → gated executor
flow described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)). In debug
builds the code is compiled in by the `dev` cargo feature, which Cargo also
turns on for `target/debug/justfixit-agent` whenever a test target of the
crate is built (for example `cargo test -p justfixit-agent`), so the binary
additionally refuses unless `JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE=1` is set
and you type the confirmation phrase on an interactive terminal. Only use it
on a disposable machine or VM.

`--mcp-stdio` runs the native Rust MCP server (`src/mcp/`) over stdin/stdout
with logs sent strictly to stderr. Like the TypeScript `justfixit-mcp` server,
it fails closed without an explicit `JUSTFIXIT_API_URL` (or explicit
`JUSTFIXIT_USE_HOSTED_API=1`) and disables cloud API calls when
`JUSTFIXIT_LOCAL_ONLY=1`.

`--service` and `--daemon` are service-manager modes (a macOS launchd
template is in `resources/`). Automatic repair is **off** by default
(`JUSTFIXIT_AUTO_REPAIR`).

### The Minecraft CLI

```sh
./target/debug/justfixit-minecraft list
./target/debug/justfixit-minecraft scan --path <instance-dir> [--severity warning]
./target/debug/justfixit-minecraft fix  --path <instance-dir> --dry-run
./target/debug/justfixit-minecraft update --path <instance-dir>     # report only by default
```

After a real `fix` run the CLI re-scans the instance. It prints
`All issues resolved` and exits 0 only when the re-scan no longer reports the
issues it detected and no fix failed or was skipped. Otherwise it prints
`NOT FIXED`, `PARTIALLY FIXED` or `NOT CONFIRMED` and exits 1 (2 when a fix
failed). Issues read from an old crash report stay until the game is launched
again.

### The desktop app

On start the shell runs the **bootstrap**:

1. Fetch the manifest from `https://justfixit.ai/downloads/manifest.json`
   (override with a trusted `https://` URL in `JUSTFIXIT_MANIFEST_URL`,
   **debug builds only — ignored in standard release builds**). When
   `JUSTFIXIT_LOCAL_ONLY=1` (or persisted `local_only: true` in
   `~/.justfixit/settings.json`) is set, bootstrap skips the remote manifest
   fetch and component downloads completely (honored in both debug and release
   builds).
2. Refuse to continue if this shell is older than the manifest's minimum
   version (shows the update link) or if the manifest's kill switch is on.
3. Download a missing or changed agent for this platform to `~/.justfixit/bin/`
   and require its SHA-256 to match. Release downloads also require a valid
   Ed25519 signature under the key in `bootstrap.rs`. **Debug-only exceptions:**
   a signature or hash starting with `placeholder` is honored **only in debug
   builds** (`cfg!(debug_assertions)`), never in release builds. An existing
   binary whose SHA-256 and Ed25519 signature verify is reused without
   re-downloading.
4. Download the fix catalog to `~/.justfixit/cache/catalog.json` with the
   same checks. Model download is opt-in from the UI.
5. Start the agent with `--ipc ~/.justfixit/agent.sock` (named pipe on
   Windows), passing `JUSTFIXIT_API_URL` and `JUSTFIXIT_CATALOG_URL`.

So an unmodified source build still runs the **official** agent unless you
enable `JUSTFIXIT_LOCAL_ONLY=1` (or `local_only: true` in Settings). In debug
builds only, you may also point `JUSTFIXIT_MANIFEST_URL` at a trusted HTTPS
manifest whose agent hash is a `placeholder…` value and copy your build to
`~/.justfixit/bin/`; release builds ignore both `JUSTFIXIT_MANIFEST_URL` and
`placeholder…` hashes and fail closed. Only use a locally controlled manifest
and binary for disposable development; do not distribute a placeholder manifest.

## Configuration (environment variables)

None are needed to build or test. All are optional at run time.

| Variable | Component | Meaning | Default / if unset |
| --- | --- | --- | --- |
| `JUSTFIXIT_API_URL` (`REPAIR_API_URL` also read for cloud diagnosis) | agent, desktop | Repair API base URL | `https://api.justfixit.ai` |
| `JUSTFIXIT_API_KEY` (or `REPAIR_API_KEY`) | agent | `jfx_…` key for the API | unset: cloud diagnosis is skipped ("not signed in"), reporters stay off |
| `JUSTFIXIT_LOCAL_ONLY` | agent, desktop | Zero-egress local-only mode (`1`/`true`/`yes`/`on` — **honored in both debug and release builds**, also persisted as `local_only: true` in `~/.justfixit/settings.json`). Desktop: disables updater checks, remote bootstrap manifest fetches, remote catalog/config fetches, telemetry, and hosted billing requests. Agent: disables the catalog sync loop, telemetry export, and cloud Repair API calls from `--mcp-stdio` | **off** (`false`) |
| `VITE_JUSTFIXIT_COMMUNITY_BUILD` (build time) / `JUSTFIXIT_COMMUNITY_BUILD` | desktop | Community build flag (`1`/`true`): hides hosted billing UI controls in Settings and disables hosted billing HTTP requests | **off** |
| `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` | agent, desktop (**debug/test builds only**) | Dev/test self-hosted catalog base URL (or `…/catalog.json`), honored ONLY when paired with `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY` (permits `https://` or loopback `http://localhost` / `http://127.0.0.1`). **Release builds reject unprivileged `JUSTFIXIT_SELF_HOSTED_*` env overrides fail-closed** — configure paired `self_hosted_catalog_url` + `self_hosted_public_key` in administrator-owned `catalog-policy.json` instead. | unset (uses official catalog or system `catalog-policy.json`) |
| `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY` | `justfixit-jfx`, agent, desktop (**debug/test builds only**) | Dev/test pinned 64-hex Ed25519 public key for `JUSTFIXIT_SELF_HOSTED_CATALOG_URL`. Must be paired with `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` (fails closed if set alone or malformed). **Release builds reject unprivileged env trust overrides fail-closed** — use administrator-owned `catalog-policy.json` instead. | unset (uses compiled-in/rotated official anchor or system `catalog-policy.json`) |
| `JUSTFIXIT_CATALOG_URL` | agent, desktop | Catalog base (or `…/catalog.json`); desktop override is **debug builds only (ignored in release builds)** and official release agents restrict it to official CDN hosts | last verified manifest's catalog, else the built-in published catalog |
| `JUSTFIXIT_MANIFEST_URL` | desktop | Alternative trusted `https://` bootstrap manifest — **debug builds only (ignored in standard release builds)**; non-promotable `qa-staging-feed` QA builds accept only `https://updates.justfixit.ai/releases/<ver>-test/manifest.json` | official manifest |
| `JUSTFIXIT_UPDATER_ENDPOINT` | desktop | Alternative trusted `https://` `latest.json` for the shell self-updater — **debug builds only (ignored in release builds)**; updates are still verified against the built-in updater public key | `https://updates.justfixit.ai/latest.json` (from `tauri.conf.json`) |
| `JUSTFIXIT_AUTO_REPAIR` | agent monitor | Let the monitor repair without a click (`true`/`1`/`yes`) | **off** |
| `JUSTFIXIT_SCAN_INTERVAL_SECS` | agent monitor | Health scan interval | 300 |
| `JUSTFIXIT_MAX_REPAIRS_PER_HOUR` | agent monitor | Repair rate cap | 3 (cooldown 15 min, 1 concurrent) |
| `JUSTFIXIT_SAFETY_POLICY` | agent safety | Alternative safety policy file (honoured in debug builds only) | compiled-in `config/safety_policy.toml` |
| `JUSTFIXIT_SCAN_REPORTING_ENABLED` | agent | Send scan summaries to `{API}/api/v1/scan-reports` | **off**. The hosted API does not serve this route yet; leave it off |
| `JUSTFIXIT_FEEDBACK_ENABLED` | agent | Send fix outcomes to the API | **off** |
| `JUSTFIXIT_LOG_UPLOAD_ENABLED`, `GCP_UPLOAD_BUCKET`, `GCP_UPLOAD_TOKEN` | agent | Upload logs to **your** bucket | **off** |
| `JUSTFIXIT_SCREENSHOT_ANALYSIS` | agent | Screenshot analysis | **off** |
| `JUSTFIXIT_JFX_PACKAGES_DIR` | agent IPC | Extra local package directory | unset |
| `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` | `justfixit-jfx` (run time) | Override the trust anchor for dev/test | compiled-in anchor |
| `JUSTFIXIT_BUILD_TRUSTED_KEY` / `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE` | `justfixit-jfx` (**build time**) | Compile in your own 64-hex public key | `config/trust/jfx-production-public-key.hex` |
| `JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1` | build time | Allow a release build with the demo key, local QA only | release build fails without a real key |
| `JUSTFIXIT_SENTRY_DSN` (build time) / `SENTRY_DSN` | agent, desktop | Crash reports to **your** Sentry project | none: no crash reporting. Public builds embed no DSN |
| `JUSTFIXIT_ENV` | agent, desktop | Sentry environment label | unset |
| `JUSTFIXIT_TELEMETRY`, `DO_NOT_TRACK` | agent, desktop | Opt out of telemetry (also `~/.justfixit/settings.json`) | telemetry only if a DSN is configured |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` | agent | OpenTelemetry export to your collector | off |
| `JUSTFIXIT_DEBUG` | agent | Same as `--debug` | off |
| `JUSTFIXIT_FIREBASE_API_KEY` (or `VITE_FIREBASE_API_KEY`), `JUSTFIXIT_GOOGLE_CLIENT_ID`, `JUSTFIXIT_GOOGLE_CLIENT_SECRET`, `JUSTFIXIT_APPLE_CLIENT_ID` (or `~/.justfixit/auth_config.json`) | desktop | Optional sign-in with your own Firebase project and a Google **Desktop app** OAuth client | sign-in reports "not configured"; app runs signed-out |
| `WEBKIT_DISABLE_COMPOSITING_MODE` | desktop (Linux) | WebKitGTK rendering workaround | – |

Names starting `JFX_GATE_…`, `JFX_LIVE_…`, `JFX_INTEROP_…`,
`JUSTFIXIT_TEST_…` and `JUSTFIXIT_VSS_ELEVATED_TEST` are for specific
integration tests. Never commit real values. A desktop app cannot keep a
secret, so never put a server/web client secret or service-account key in
env or `auth_config.json`.

### Self-hosting checklist

To run the agent and desktop app against your own services instead of the
maintainers', set these (all optional; each falls back to the official
service or to local-only behaviour):

| Variable | Point it at |
| --- | --- |
| `JUSTFIXIT_API_URL` | Your Repair API base URL (`https://…`). |
| `JUSTFIXIT_API_KEY` | A key your API accepts. Without it, cloud diagnosis is skipped and the agent works locally. |
| System `catalog-policy.json` (`self_hosted_catalog_url` + `self_hosted_public_key`) | **Canonical release self-hosted pin** (root/admin-owned, non-user-writable: `/etc/justfixit/catalog-policy.json` on Linux, `/Library/Application Support/JustFixItPolicy/catalog-policy.json` on macOS, `%ProgramData%\JustFixItPolicy\catalog-policy.json` on Windows). Enforces `https://` with no credentials, isolates Ed25519 + Hybrid PQC v2 keys from official keys, namespaces anti-rollback watermarks per catalog URL, and supports Cloud CE v2 `justfixit-catalog-v2\n` signatures, `sha384:` package digests, `/catalog.json.sig.v2.json` fallback, and `sequence` + `expires_at` checks. |
| `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` + `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY` | **Debug/test builds only** dev convenience mirroring the paired `catalog-policy.json` pin (also permits loopback `http://`). Rejected fail-closed in release builds if not matched by administrator-owned `catalog-policy.json`. |
| `JUSTFIXIT_CATALOG_URL` | Debug/development catalog URL override (ignored in release desktop builds and restricted to official CDN hosts in release agents; use administrator-owned `catalog-policy.json` for self-hosted release deployments). |
| `JUSTFIXIT_LOCAL_ONLY=1` | Enable zero-egress local-only mode in **both debug and release builds** (skips updater, bootstrap manifest, remote catalog/config, telemetry, and hosted billing requests). |
| `JUSTFIXIT_UPDATER_ENDPOINT` | **Debug builds only (ignored in release builds).** For release forks, change the updater endpoint and public key in `tauri.conf.json` at build time rather than relying on this env var. |
| `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` | Run-time trust anchor override for development and testing. For real builds compile your key in with `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`. |
| `JUSTFIXIT_MANIFEST_URL` | **Debug builds only (ignored in standard release builds).** For release forks, update `MANIFEST_URL` in `manifest.rs` and the distribution key in `bootstrap.rs` at build time and rebuild the shell. |

The hosted Repair API is optional. Routes the agent uses that both the hosted API and self-hosted Cloud CE
implement include cloud diagnosis (`POST /api/v1/diagnose`), fix lookup (`GET /api/v1/fix/:id`), and outcome
reporting (`POST /api/v1/outcome` and `POST /api/v1/outcomes`). A few routes the code calls are **not served yet**: scan reports
(`/api/v1/scan-reports`), the desktop remote config
(`/config/desktop.json`; the app falls back to bundled defaults) and the
retrieval corpus sync default (`/v1/corpus`). Do not rely on them, and expect
them to change as route parity evolves.

## Files it creates

Agent state lives under `~/.justfixit/` (and file-level backups under
`~/.justfixit-backups/`):

| Path | Content |
| --- | --- |
| `~/.justfixit/bin/justfixit-agent[.exe]` | agent installed by the desktop bootstrap |
| `~/.justfixit/cache/catalog.json`, package cache | verified catalog, signature packs, and cached packages |
| `~/.justfixit/generations/slot-{a,b}/` | atomic A/B catalog and index generations |
| `~/.justfixit/jfx-index.db` | SQLite FTS5 package index |
| `~/.justfixit/agent.sock` / `agent.secret` | IPC socket (named pipe on Windows) and the shared secret local clients must present |
| `~/.justfixit/audit/{consent,outcomes}.jsonl` | append-only local consent and fix-outcome audit logs |
| `~/.justfixit/undo/<handle>.json` | manual undo handles linking file backups and OS snapshots |
| `~/.justfixit/logs/` | agent and desktop logs (`agent-<date>.jsonl` in debug mode) |
| `~/.justfixit/settings.json` | user settings, including telemetry opt-out and `local_only` mode |
| `~/.justfixit/auth_config.json` | optional sign-in configuration |
| `~/.justfixit-backups/<session>/` | pre-fix file backups (and `<minecraft-instance>/.justfixit-backups/` for Minecraft repairs) |

OS-level snapshots (VSS on Windows, APFS local snapshots on macOS, LVM/Btrfs
snapshots on Linux) are managed by the host OS snapshot subsystem when running
with elevation.

## How it talks to the rest of JustFixIt

```text
Desktop UI (Svelte) ──Tauri commands──▶ Desktop shell (Rust) ──JSON-RPC over agent.sock──▶ Agent
                                              │                                            │
             updates.justfixit.ai/latest.json ┤ (shell self-update, minisign)              ├── catalog sync (CDN, every 6 h, verified)
          justfixit.ai/downloads/manifest.json┤ (agent + catalog bootstrap, Ed25519)        ├── Repair API (optional: cloud diagnosis, reports)
         api.justfixit.ai/config/desktop.json ┘ (remote config; not served yet, defaults)   └── local models (Ollama / GGUF), all on-device
```

| Connection | Needed? | Offline / not configured |
| --- | --- | --- |
| Bootstrap manifest + agent download | First run of the desktop | When `JUSTFIXIT_LOCAL_ONLY=1` (or `local_only: true` in `settings.json`), bootstrap skips remote manifest fetches and uses local state. Otherwise, a manifest fetch failure reports an error rather than bypassing verification. |
| Catalog sync (`cache/sync_service.rs`) | Optional | Uses the cached catalog; fixes already cached still work. |
| Remote config (`remote_config.rs`, `api.justfixit.ai/config/desktop.json`) | Optional; **not served by the hosted API yet** | Falls back to bundled defaults (this is what happens today). |
| Shell updater (Tauri, `updates.justfixit.ai/latest.json`; debug-only override `JUSTFIXIT_UPDATER_ENDPOINT`) | Optional (skipped when `JUSTFIXIT_LOCAL_ONLY=1` or `local_only: true`) | No update. Installed 0.1.x apps have this URL built in, so if official updates move to GitHub Releases, `updates.justfixit.ai` must keep answering (as a redirect) or those installs stop updating. |
| Repair API: cloud diagnosis (stage 3), outcome reports, billing | Optional | Stage 3 is skipped without a key; outcome reports are off by default. Local stages 1–2 still run. Scan reports target a route the hosted API does not serve yet (off by default). |
| Local model | Optional | Routing falls back to signature matching. |
| Sign-in (Firebase, Google, Apple) | Optional | Runs signed-out. |

**Privacy depends on the egress path.** `comms/api_client.rs` accepts a
`TransmittableSystemState` for diagnostic submission. The `sanitize` helper
can construct this struct using hardcoded field copies/redactions, but its
public fields and deserialization mean the type alone does not prove it
passed through that helper. The helper does not read the privacy manifest
or establish anonymity of all strings. Other senders bypass it: stage-3 `routing/live.rs` serializes supplied
symptom strings directly, the optional keyed provider chain formats those
strings into prompts, and native MCP diagnosis forwards caller-supplied
system state. These paths do not invoke that typed sanitizer. Free text may
contain hostnames, paths or personal data; do not assume it is anonymized.
Review and sanitize inputs before enabling cloud calls. Unified egress
filtering remains unfinished; see the per-path table in
[the architecture guide](docs/ARCHITECTURE.md#egress-paths-and-privacy-limits).

The agent also exposes a native **MCP server** (`src/mcp/`) with
`justfixit_search`, `justfixit_diagnose`, `justfixit_get_fix`,
`justfixit_execute_fix`, `justfixit_report_outcome`, `justfixit_health`;
its `justfixit_execute_fix` handler validates inputs and requires
`user_confirmed: true`, then posts to the Repair API. It does **not** call the
local gated executor, and unlike the TypeScript `justfixit-mcp` server it does
not yet forward the API's required `confirmation_token`, so the current API
returns 403. Even a valid API request returns approval, not an agent dispatch
or completed repair.
Native MCP diagnosis can also forward unsanitized caller input as described
above. Local execution through catalog/IPC or CLI paths is separate; do not
infer that its signature, backup or safety gates ran from an MCP response.

Details and diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## JFX in one page

A JFX package is JSON with `jfx_version`, `package_id`, `version`,
`metadata`, `signatures`, `diagnostics`, `prerequisites`, `execution`,
`rollback`, `verification` (and optional `provenance`). Each step is one
operation from a fixed vocabulary — diagnostics (`CHECK_FILE`,
`GET_OS_VERSION`, …), files (`BACKUP_FILE`, `DELETE_FILE`, …), services,
processes, network (`FLUSH_DNS`, …), software, caches, Windows registry,
allowlisted system tools, `REBOOT`, and flow (`IF`/`END_IF`, `WAIT`, `LOG`,
`VERIFY`) — plus Minecraft operations in this repo (`DETECT_MC_DIR`,
`DETECT_MC_VERSION`, `DETECT_LOADER`, `DETECT_CORRUPT_WORLD`). `on_fail` is
`CONTINUE`, `ROLLBACK`, `LOG_WARNING`, `ABORT` or `RETRY`. There is no
free-form shell.

`crates/justfixit-jfx` is the runtime: `loader.rs` (load and
`load_verified`), `validator.rs`, `canonical.rs` (RFC 8785 hash),
`trust.rs` (which key), `preflight.rs`, `dry_run.rs`, `platform/`
(Windows/macOS/Linux translators), `interpreter.rs`, `security/denied_paths.rs`.

The full language reference, with the operation table and an annotated
example, is in the `justfixit-jfx` README and
[docs/public/DEVELOP_JFX.md](docs/public/DEVELOP_JFX.md).

## Writing and submitting a JFX fix

1. Write and preview the package with `justfixit-jfx`
   ([DEVELOP_JFX.md](docs/public/DEVELOP_JFX.md)); always `--dry-run`.
2. To exercise this runtime on a JFX 1.0 package without mutating your machine,
   run `./target/debug/justfixit-agent --fix-file <pkg.json> --dry-run --trusted-key <hex|file>`
   or `./target/debug/jfx-validate <pkg.json> --public-key <hex|file> --dry-run`.
   To test end-to-end execution on a disposable machine, build the agent with
   your own trust key (see [Signing and trust model](#signing-and-trust-model)),
   sign the package with the matching private key (`signContentHash` in
   `justfixit-jfx`), and load it through the catalog/IPC path.
3. Submit it unsigned (only `content_hash`) in a pull request to
   `justfixit-jfx`, with the problem, platforms, rollback design and preview
   output. Do not claim certification.
4. Maintainers review, test on real machines, sign with the official key and
   publish it in the catalog. Packages waiting for that step live in
   `fixtures/pending-signature/` and are never loaded as trusted.

## Signing and trust model

There are **three separate trust roots**, all public keys compiled into the
binaries. The private halves are held only by the maintainers.

| Root | Protects | Where | Fork behaviour |
| --- | --- | --- | --- |
| **JFX trust anchor** (Ed25519) | Every fix package: verified at catalog sync and again at load, before caching, indexing or execution (`justfixit_jfx::load_verified`). | `crates/justfixit-jfx/build.rs` + `src/trust.rs`; file `config/trust/jfx-production-public-key.hex`. | Build with `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE=<your 64-hex public key file>`. Release builds refuse the demo anchor unless `JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1` (never distribute). `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` overrides at run time for dev/test. |
| **Distribution key** (Ed25519) | Normal release downloads of agent/catalog bytes (SHA-256 + signature). Cached reuse, debug placeholder signatures and placeholder-hash local mode are exceptions described under Running it. | `TRUSTED_SIGNING_KEYS` in `justfixit-desktop/src-tauri/src/bootstrap.rs`. | Replace the key and the manifest URL in your fork; never reuse the official manifest for a modified agent. |
| **Updater key** (minisign) | Desktop self-updates via the Tauri updater. | `plugins.updater` in `tauri.conf.json` (endpoint `https://updates.justfixit.ai/latest.json`). | Generate your own with `tauri signer generate` and change the endpoint. |

Package signatures follow the JFX signature contract: Ed25519 over the UTF-8
bytes of `content_hash`, where `content_hash` is SHA-256 of the RFC 8785
canonical package minus `signatures`. Only `ed25519` is accepted, the hash is
always recomputed, and the trusted key comes from the build, never from the
package. `fixtures/signing/golden-vector*.json` keeps the Rust and TypeScript
implementations in agreement.

Signature checks are necessary but not sufficient. Before execution the agent
also applies: a global **kill switch**; a three-layer **safety pipeline**
(regex patterns from `config/safety_policy.toml`, a command AST analysis
with a blast-radius score that mandates a snapshot above 50 and explicit
approval above 80, and a local-model semantic check); **consent** (single-use
tokens issued by the IPC server, so the UI cannot be bypassed by a caller
supplying its own token); **encryption, running-app and backup detection**;
a **snapshot** or file backup; and an append-only **audit log**. After
execution it watches health and **rolls back** if the score drops.

Official `v0.3.2-beta` macOS builds (app, DMG, CLI) are signed with Apple
Developer ID (JustFixIt.AI LLC) and notarized/stapled by Apple; official
Windows installers and the standalone CLI are Authenticode-signed via Microsoft
Artifact Signing (publisher: Savy Advisors LLC). Linux packages are not
OS-code-signed; verify them with `SHA256SUMS.txt`. Local builds are unsigned.
See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the full rules in
[docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md).

## Security reporting

Please do **not** open a public GitHub issue for a security vulnerability (for
example, a way to run an unsigned package, bypass consent, escape a denied path,
or make the desktop run an unsigned agent). Follow
[SECURITY.md](https://github.com/JustFixIt-AI/.github/blob/main/SECURITY.md):
use GitHub's Private Vulnerability Reporting (**Security** tab → **Report a
vulnerability**) or email `security@justfixit.ai`.

## Which licenses you submit under

Every pull request must include a
[Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/)
`Signed-off-by:` trailer (`git commit -s`). **No Contributor License Agreement
(CLA) is required.**

| What you contribute | License you submit under | Notes |
| --- | --- | --- |
| Source code, Rust crates, desktop UI, docs, and test fixtures in this repo | **Apache License 2.0** | See [LICENSE](LICENSE) and [NOTICE](NOTICE). |
| Community JFX fix packages submitted for the published fix catalog | **CC BY-SA 4.0** ([LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0)) | Submitted unsigned with `metadata.license: "CC-BY-SA-4.0"` via PR to [`JustFixIt-AI/justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx); see [docs/public/CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md). Maintainers review, test, and co-sign with the official Ed25519 key. |
| Brand names, logos, and mascot artwork | **Reserved** ([TRADEMARKS.md](TRADEMARKS.md)) | Not licensed under Apache-2.0; forks must replace brand assets. |

## Open source

| Component | Path | License |
| --- | --- | --- |
| Local agent and all workspace crates | `packages/local-agent` | Apache-2.0 |
| Desktop app source | `packages/local-agent/crates/justfixit-desktop` | Apache-2.0, except brand artwork (below) |
| JFX grammar | `packages/jfx-lang/grammar` | Apache-2.0 |
| Trust anchor (public key) | `config/trust` | Apache-2.0 |
| Test fixtures | `fixtures` | Apache-2.0 (test data) |
| Guides | `docs` | Apache-2.0 |
| Brand artwork | mascot app icons in `justfixit-desktop/src-tauri/icons/` and installer backgrounds in `packages/local-agent/resources/` | **Reserved**, see the `ARTWORK-NOTICE.md` files |

## License

- **Code:** Apache License 2.0 — [LICENSE](LICENSE), [NOTICE](NOTICE),
  [packages/local-agent/NOTICE](packages/local-agent/NOTICE).
  Copyright 2026 JustFixIt.AI LLC.
- **Fix catalog:** the official signed JFX fix catalog is published separately
  under **CC BY-SA 4.0** — see [LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0) and
  [docs/public/CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md).
  Packages under `fixtures/` in this repository are Apache-2.0 test data.
- **Brand:** the JustFixIt name, logo and mascot icon/artwork are reserved and
  not licensed under Apache-2.0. You may redistribute those files unmodified
  with the source and in unmodified official builds; forks must replace them.
  See [TRADEMARKS.md](TRADEMARKS.md) and the `ARTWORK-NOTICE.md` files.
- **Third-party dependencies** keep their own licenses:
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [sbom.cdx.json](sbom.cdx.json).

Copyright 2026 JustFixIt.AI LLC.
