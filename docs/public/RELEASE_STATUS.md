# Release status (`justfixit-agent`)

This is the public release status for **`JustFixIt-AI/justfixit-agent`**
(`justfixit-jfx` Rust crate, `justfixit-agent` Rust daemon, and
`justfixit-desktop` Tauri 2 UI). Public Terms of Service, Privacy Policy, and
Legal FAQ are published at [legal.justfixit.ai](https://legal.justfixit.ai).

## Wave 1 Public Preview (live) & Wave 2 GA roadmap

- **Source preview live:** `JustFixIt-AI/justfixit-agent` is published as an
  Apache-2.0 curated snapshot with fork-safe public CI, automated secret
  scanning, private-reference checks, and CycloneDX SBOM / third-party notices.
- **Safety defaults active:** background auto-fix defaults to **OFF**,
  mutating repairs require explicit local user consent and pre-fix snapshots,
  and `JUSTFIXIT_LOCAL_ONLY=1` enforces zero outbound network egress in both
  debug and release builds.
- **Wave 2 General Availability gates (pending):**
  - Signed & notarized macOS (`.dmg`/`.pkg`) and Windows (`.msi`/`.exe`)
    desktop installers
  - Hosted verified local `Phi-4` / `Phi-4-mini` GGUF model artifacts
  - Live Windows 11 Chaos VM and destructive Apply + Undo hardware QA

## How changes are checked

- **Public CI (active):** fork-safe GitHub Actions workflows run with zero
  secrets on pull requests and `main` pushes, checking DCO sign-off,
  `cargo test -p justfixit-jfx --locked`,
  `cargo test -p justfixit-agent --locked --lib --no-default-features`,
  Clippy (`-D warnings`), and desktop frontend typecheck/test/build. See
  [justfixit-agent Actions](https://github.com/JustFixIt-AI/justfixit-agent/actions)
  for live run status and current test counts.
- **Official signed releases (Wave 2, pending):** maintainer-pushed release
  tags run in protected environments; forks build unsigned or sign with their
  own keys.
- **Not in public CI:** real destructive repair-effect and game-server tests
  remain private maintainer pre-release checks. The maintainers' worker farm
  and hardware labs are not part of the open-source release (see the
  [guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release)).

## What the build guide was verified on

For current test counts on any commit, inspect the live workflow logs in
[justfixit-agent Actions](https://github.com/JustFixIt-AI/justfixit-agent/actions).

Dated functional-readiness baseline observed on **2026-12-09** (macOS arm64,
Rust 1.98.1, Node 26.8, standalone pnpm 10.34.5; Linux and Windows CI runners
also verify configured Rust suites):

| Component in `justfixit-agent` | Verification Scope | Platforms |
| --- | --- | --- |
| `justfixit-jfx` (Rust crate) | `cargo test -p justfixit-jfx --locked` (schema, 52-op validator, RFC 8785 JCS, Ed25519 v1 + Hybrid PQC v2) | macOS arm64, Linux x86_64 CI, Windows x64 CI |
| `justfixit-agent` (Rust daemon) | `cargo test -p justfixit-agent --locked --lib --no-default-features` & Clippy `-D warnings` clean (scanners, snapshots, signed remote policy, Hybrid v2 wiring, `local_only` parity) | macOS arm64, Linux x86_64 CI, Windows x64 CI |
| `justfixit-desktop` (Tauri 2 UI) | `pnpm typecheck`, `pnpm test`, `pnpm build`, and unsigned `pnpm tauri build --debug --no-bundle` | macOS arm64 (Linux & Windows desktop unverified locally) |

Signed/notarized end-user installers remain pending for Wave 2 GA.
