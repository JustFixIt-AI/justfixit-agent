# Release status (public summary)

This is the public summary of the JustFixIt.AI open-source release status.
Public Terms of Service, Privacy Policy, and Legal FAQ are published at
[legal.justfixit.ai](https://legal.justfixit.ai).

## Wave 1 Public Preview (live) & Wave 2 GA roadmap

**Wave 1 Public Preview is live** on [github.com/JustFixIt-AI](https://github.com/JustFixIt-AI):

- **Public repositories live:** `justfixit-agent`, `justfixit-jfx`,
  `justfixit-mcp`, `justfixit-cloud-ce`, and organization `.github` templates.
- **Public preview releases published:** `v0.1.0` Public Preview releases are
  published on `justfixit-jfx`, `justfixit-mcp`, and `justfixit-cloud-ce`.
- **Source publication model:** public repositories are published as curated
  Apache-2.0 snapshots with automated secret scanning, private-reference checks,
  and CycloneDX SBOM / third-party notice generation.
- **Safety defaults active:** background auto-fix defaults to **OFF**
  everywhere, proposed fixes are strictly separated from execution, and local
  user consent is required before any mutating repair runs.

**Wave 2 General Availability gates (pending before end-user installer launch):**

- **Signed & notarized desktop installers:** macOS `.dmg`/`.pkg` (Apple
  Developer ID + notarization) and Windows `.msi`/`.exe` (Authenticode) for
  `justfixit-agent`.
- **Hosted local GGUF model artifacts:** downloadable verified `Phi-4` /
  `Phi-4-mini` GGUF weights for on-device triage.
- **Live destructive OS QA:** full Windows 11 Chaos VM and live Apply + Undo
  evidence across everyday repair packages on real hardware.

## How changes are checked

- **Public CI (active):** fork-safe GitHub Actions workflows run on pull
  requests with zero secrets across GitHub-hosted Linux, macOS, and Windows
  runners, covering TypeScript builds/tests, the JFX validator, MCP tests, Rust
  `justfixit-jfx` / `justfixit-agent` tests, and unsigned desktop build checks.
- **Catalog & cryptographic integrity gates (active):** all non-Minecraft
  catalog fixtures are validated on every PR in CI against canonical zero-shell
  JFX 1.0 schemas, Ed25519 v1 and Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384` /
  `SHA-384`) signature contracts, and cross-OS preflight/translation gates;
  unmigratable legacy macOS shell fixtures are quarantined outside the catalog.
- **Official signed releases (Wave 2, pending):** maintainer-pushed version tags
  run in protected environments using maintainer-controlled Apple Developer ID
  and notarization credentials, Windows code-signing keys, and Tauri updater
  signing keys. Pull-request CI never has access to release secrets. Forks build
  unsigned, or sign with their own keys, and must not reuse the official signing
  identity or update feed.
- **Not in public CI:** real destructive repair-effect and game-server tests
  require real machines and remain private maintainer pre-release checks.
- The maintainers' worker farm and hardware labs are not part of the open-source
  release. See the
  [guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release).

## Verification matrix (2026-12-09)

Current verified component test coverage and build status across macOS arm64,
Debian Linux x86_64, and Windows 11 x64 CI (run with no cloud secrets):

| Component / Check | Verified Count & Scope | Platforms Verified |
| --- | --- | --- |
| `justfixit-jfx` (Rust) | `cargo test -p justfixit-jfx --locked` (`683+` tests, 100% cross-OS catalog gate + RFC 8785 JCS parity, Hybrid PQC v2 + Ed25519 v1) | macOS arm64, Debian 13 x86_64, Windows 11 x64 CI |
| `justfixit-agent` (Rust) | `1,750` unit & integration tests (incl. `.jfxsig.gz` live scanners, Linux LVM/Btrfs snapshots, signed remote `security_policy.toml` monotonic safety floor, on-device `Phi-4` / `Phi-4-mini` triage router, dry-run consent separation) | macOS arm64 (`OPENSSL_ROOT_DIR` pinned to `openssl@3`), Windows 11 x64 CI (`--no-default-features` + Clippy `-D warnings` clean); Linux agent native deps documented |
| `@justfixit/jfx-lang` | `316` tests (schema, parser, validator, translators, dry-run, Ed25519 v1 + Hybrid PQC v2) | macOS arm64, Linux x86_64 |
| `@justfixit/mcp-server` | `316` tests (stdio/HTTP transport, SSRF URL allowlist, bounded sessions, retry policy) | macOS arm64, Linux x86_64 |
| `@justfixit/ai-providers` | `190` tests (incl. `OssFallbackRouter` JFX-only output guard, SSRF protection, circuit breakers, ZDR/local-only fail-closed checks) | macOS arm64, Linux x86_64 |
| `@justfixit/signing` | Ed25519 v1 + Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384` / `SHA-384`) dual-signature verification & key-rotation tests | macOS arm64, Linux x86_64 |
| `@justfixit/sdk` | `29` tests (client API + 4 reference IoT `ExecutionAgent` plugins: `NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`, `MobileCompanionAgent`) | macOS arm64, Linux x86_64 |
| `@justfixit/cloud-ce` | `6` tests (Bearer auth, single-use confirmation tokens, signed static catalog, Ollama SSRF guard) | macOS arm64, Linux x86_64 |
| Desktop UI harness (`justfixit-desktop`) | `30 + 22` tests (component interaction harness + frontend library suites; unsigned `tauri build --debug --no-bundle`) | macOS arm64 |
| JFX example checker & CLI `--dry-run` | `check-jfx-example.mjs --dry-run` (`PASS`) & `cli --dry-run` (1-step read-only preview) | macOS arm64, Debian 13 x86_64 |
| Public legal portal (`legal.justfixit.ai`) | Live static portal (`Terms`, `Privacy`, `Legal FAQ`, `versions.json`) | Cloudflare Pages (public) |

Signed/notarized end-user installers (`.dmg`/`.pkg`/`.msi`/`.exe`), hosted local
GGUF model weights, and live Windows 11 Chaos/Apply-Undo hardware runs remain
Wave 2 items pending GA sign-off. Please report build results from additional
platforms in the public issue trackers.
