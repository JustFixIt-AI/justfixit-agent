# Reference local agent

Rust agent engine plus a Tauri 2 desktop shell with Svelte 5 and Tailwind 4.
This is the source-development entry point, not a verified public installer.

**Reviewed:** December 9, 2026 · maintainer: local-agent contributors.
The historical `REFERENCE_LOCAL_AGENT_PROPOSAL.md` in the maintainer archive is
not a release specification; size, platform, mTLS, snapshot, and dual-signature
claims are governed by the current code and `docs/public/RELEASE_STATUS.md`.

## Current source map

Paths below are relative to `packages/local-agent/`.

| Path | Responsibility |
| --- | --- |
| [`Cargo.toml`](Cargo.toml) | Rust workspace members, dependencies and profiles |
| [`crates/justfixit-agent/src/main.rs`](crates/justfixit-agent/src/main.rs) | Daemon/service and single-file CLI entry points |
| [`crates/justfixit-agent/src/`](crates/justfixit-agent/src/) | Scanner, routing, safety, backups, fixes, IPC, logging and local models |
| [`crates/justfixit-desktop/`](crates/justfixit-desktop/) | Svelte frontend, its own JavaScript package and Vite build |
| [`crates/justfixit-desktop/src-tauri/`](crates/justfixit-desktop/src-tauri/) | Desktop Rust shell, bootstrap, remote config, updater and command handlers |
| [`crates/justfixit-jfx/src/`](crates/justfixit-jfx/src/) | Native package loading, trust, validation and execution |
| [`crates/justfixit-types/`](crates/justfixit-types/) | Shared Rust types |
| [`crates/justfixit-rag/`](crates/justfixit-rag/) | Local retrieval/embedding implementation |
| [`crates/justfixit-privacy-cleaner/`](crates/justfixit-privacy-cleaner/) | Local privacy cleanup scanner, vault backup, and restore crate |
| [`crates/justfixit-minecraft-core/`](crates/justfixit-minecraft-core/) | Minecraft domain logic |
| [`crates/justfixit-minecraft-native/`](crates/justfixit-minecraft-native/) | Native Minecraft operations |
| [`crates/justfixit-minecraft/`](crates/justfixit-minecraft/) | Minecraft integration crate |
| [`crates/justfixit-wit/`](crates/justfixit-wit/) / [`crates/justfixit-wasm-host/`](crates/justfixit-wasm-host/) | Component interface and WASM host |

`justfixit-minecraft-wasm` and the JFX fuzz crate are explicitly excluded from the
workspace; inspect their manifests before treating workspace checks as coverage.
The workspace is mixed edition: agent is Rust 2024, desktop Rust 2021. There is
no current top-level `src-tauri/src/agent/` tree matching the old proposal.

## Platform and toolchain prerequisites

This matrix describes source requirements, not tested release support. Native
builds and repair/restore behavior were **not rerun** for this documentation MR.

| Target | Requirements and current limits |
| --- | --- |
| macOS | Rust supporting edition 2024; Xcode Command Line Tools; CMake for the llama.cpp dependency; Node/pnpm for the frontend. Tauri configuration declares macOS 10.15 minimum; that declaration alone does not establish the engine/dependency minimum or successful OS testing. |
| Windows | Native Windows Rust/MSVC build environment and desktop webview/build tooling. Official signing/staging release wrappers (`scripts/build-windows.ps1` in the maintainer monorepo) are tied to operator infrastructure, not a portable contributor installer. Signing and native QA are separate release gates. |
| Linux | Rust/native compiler tooling and the system webview/development dependencies required by Tauri and the selected distribution. Platform code exists, but a reproducible Linux dependency list, installer and end-to-end repair/restore proof remain unverified here. |
| All | Desktop frontend supports Node 22–26 (Node 24 LTS recommended) with standalone `pnpm` (`10.34.5`; Node 25+ no longer ships Corepack). Desktop has its own [`package.json`](crates/justfixit-desktop/package.json) and `pnpm-lock.yaml`. Rust dependencies include `llama-cpp-2`, `fastembed`, and `lancedb`; plan for native compilation, disk space, and build-time downloads (or use `--no-default-features` for fast unit-test iteration). |

Maintainer workstation bootstrap files (`requirements/Brewfile` and
`requirements/setup.sh` in the private monorepo) include cloud/release tools
and are not minimal community prerequisites. Maintainer credentials and private
build infrastructure are never required to build or test the open-source crates.

## Development checks

From `packages/local-agent/`, these inspect the workspace without starting the
agent or installing a service:

```sh
cargo metadata --no-deps --format-version 1
cargo fmt --all -- --check
```

For native code changes, select the affected crate and inspect its tests before
running them; some integration tests exercise real files, services or repairs.
Use a disposable lab with backups for execution/restore tests. A Cargo build of
an engine crate is not a complete desktop app: frontend embedding is required.

For the frontend only, from `packages/local-agent/crates/justfixit-desktop/`:

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
```

These are declared package commands, **not commands executed in this documentation
change**. Installation/build can download dependencies; they do not establish
native signing, an installer, or repair correctness.

The maintainer desktop release script (`scripts/build-desktop.sh` in the
private monorepo) performs official signing and release-symbol upload and is
not a contributor quick start. Contributors should build an unsigned desktop
binary directly from `packages/local-agent/crates/justfixit-desktop/` via
`pnpm tauri build --debug --no-bundle`.
To build with your own trust anchor, see
[source setup](../../docs/public/SETUP.md).

## Running and safety boundaries

Use `--help` or `--version` on `justfixit-agent` and `jfx-validate` to inspect
CLI flags without starting any daemon. Starting `justfixit-agent` without
arguments starts the daemon. `--service` selects Windows service mode (falls
back to daemon on other platforms); `--ipc` enables the local JSON-RPC IPC
server; `--mcp-stdio` starts the native MCP server over stdin/stdout (logs to
stderr, fail-closed without `JUSTFIXIT_API_URL` or explicit
`JUSTFIXIT_USE_HOSTED_API=1`). `--fix-file <path> --dry-run [--trusted-key <hex|file>]`
performs a read-only dry-run preview in both debug and release builds (a
package whose signature does not verify still prints its plan, but with
`"signature_verified": false`, `"valid": false`, a warning on stderr and a
non-zero exit code); without `--dry-run`, `--fix-file` is a developer-only
live execution path: release builds refuse it (they require
`--execute-signed-package`), and debug builds that carry the `dev` cargo
feature (which building any test target of the crate turns on) refuse it
unless `JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE=1` is set and the confirmation
phrase is typed on an interactive terminal.

Native package trust follows the Ed25519 signature contract implemented in
`crates/justfixit-jfx` (and documented in `docs/public/DEVELOP_JFX.md`): the
current trusted-key model is not independent vendor-plus-platform approval.
Consent, applicability and operation-specific undo/restore gates must be checked
on the execution path under test. This README does not certify universal VSS,
APFS or LVM rollback, encrypted offline queues, mTLS or certificate pinning.

Desktop bootstrap, catalog, API, identity, telemetry, model and update paths
support zero-egress `JUSTFIXIT_LOCAL_ONLY=1` mode (honored in both debug and
release builds) and custom endpoints in self-hosted/fork builds. Building
source does not grant access to hosted API credits.

## Workspace summary

The Cargo workspace resolves **11** member crates (excluding
`justfixit-minecraft-wasm` and `justfixit-jfx/fuzz`). Unit tests under
`cargo test -p justfixit-agent --no-default-features --lib --locked` isolate
temporary files and do not write into the invoking user's `~/.justfixit` or
`~/.justfixit-backups` directories.
