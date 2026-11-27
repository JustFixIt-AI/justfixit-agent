# Reference local agent

Rust agent engine plus a Tauri 2 desktop shell with Svelte 5 and Tailwind 4.
This is the source-development entry point, not a verified public installer.

**Reviewed:** November 18, 2026 · source `e27a57f1` · maintainer: local-agent
contributors · tracked on the maintainers' tracker.
The [original proposal](../../docs/architecture/archive/REFERENCE_LOCAL_AGENT_PROPOSAL.md)
is retained as history. Its size, platform, mTLS, snapshot and dual-signature
claims are not release guarantees.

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
| Windows | Native Windows Rust/MSVC build environment and desktop webview/build tooling. The [Windows build script](../../scripts/build-windows.ps1) is an official signing/staging workflow tied to operator infrastructure, not a portable contributor installer. Signing and native QA are separate release gates. |
| Linux | Rust/native compiler tooling and the system webview/development dependencies required by Tauri and the selected distribution. Platform code exists, but a reproducible Linux dependency list, installer and end-to-end repair/restore proof remain unverified here. |
| All | Root [`package.json`](../../package.json) declares Node >=20, pnpm >=9 and pins pnpm 10.34.5. Use a maintained Node version compatible with native dependencies. Desktop has a separate [`package.json`](crates/justfixit-desktop/package.json); a root workspace install alone must not be assumed to install it. Rust dependencies include llama.cpp, fastembed and LanceDB; plan for native compilation, disk space and possible build-time downloads. |

The [requirements manifest](../../requirements/Brewfile) and
[setup script](../../requirements/setup.sh) document a maintainer macOS workstation,
including cloud/release tools. Review them rather than treating the entire
bootstrap as a minimal community prerequisite. Maintainer credentials and private
worker-farm access are not contributor requirements. The farm is private and is
not included for open-source users.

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

The repository's [desktop build wrapper](../../scripts/build-desktop.sh) embeds
the frontend and performs signing/install-related work. Its default can replace
the installed engine; it can retrieve cloud secrets and upload release symbols.
It also invokes disk cleanup. Do not use it as a harmless fresh-clone quick start.
A portable build-only path is still tracked by
the maintainers' tracker.
To build with your own trust anchor, see
[source setup](../../docs/public/SETUP.md).

## Running and safety boundaries

Starting the engine without arguments starts the daemon. `--service` selects
Windows service mode (falls back to daemon on other platforms); `--ipc` enables
the local IPC path. `--fix-file` selects package execution and is **real execution
unless `--dry-run` is also supplied**. `--dry-run` alone is rejected. Do not start
the daemon or apply a package merely to check a build.

Native package trust follows the normative
[Ed25519 signature contract](../../docs/architecture/SIGNATURE_CONTRACT.md): the
current trusted-key model is not independent vendor-plus-platform approval.
Consent, applicability and operation-specific undo/restore gates must be checked
on the execution path under test. This README does not certify universal VSS,
APFS or LVM rollback, encrypted offline queues, mTLS or certificate pinning.

Desktop bootstrap, catalog, API, identity, telemetry, model and update paths still
have hosted assumptions. A manifest override does not configure all of them or
prevent all network/AI spending. Building source does not provide access to
the maintainers' API credits or make the whole application an independent community
runtime. See the maintainers' tracker.

## Documentation verification and handoff

For this review, paths, workspace/crate manifests, CLI argument parsing, frontend scripts,
build-wrapper side effects and Tauri configuration were checked against source
`e27a57f1`. Offline locked `cargo metadata --no-deps --format-version 1` passed and resolved
10 workspace members. Relative links and whitespace passed; the archived proposal
was checked against the original byte-for-byte. A fresh-context source review
found no documentation blockers. No native build,
OS support certification, daemon/service start, model download, repair, secret
retrieval, deployment or paid inference is claimed. Review this README whenever
those source entry points change. Pending review.
