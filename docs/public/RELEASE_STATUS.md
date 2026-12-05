# Release status (public summary)

This is the public summary of the open-source release status. The maintainers'
detailed publication plan is internal.

## Not released yet

There is no public installer yet. Before the first public release:

- Source is published as a curated snapshot. Repository history is not published.
- The license and contribution terms must be consistent across every published component.
- Signed public installers and full destructive OS break-and-fix evidence need release sign-off on each OS.
- Community inference and egress policy must be completed.

## How changes are checked

- **Catalog integrity gates (active):** all non-Minecraft catalog fixtures are validated on every PR in CI against canonical zero-shell JFX 1.0 schemas, Ed25519 signatures, and cross-OS preflight/translation gates; unmigratable legacy macOS shell fixtures are quarantined outside the catalog.

- **Public CI (planned):** each pull request is built and unit-tested on
  GitHub-hosted Linux, macOS and Windows runners with no secrets. That covers the
  TypeScript packages, the JFX validator, the MCP tests, the Rust tests and an
  unsigned desktop build.
- **Official releases (planned):** a maintainer-pushed version tag runs a release
  job in a protected environment. It builds the installers on all three OSes and
  signs them with GitHub encrypted secrets that only maintainers control: the Apple
  Developer ID and notarization credentials, Windows code signing and the Tauri
  updater private key. It publishes the installers, updater manifest and SHA-256
  checksums to a GitHub Release, and publishes the npm packages with provenance.
  Pull-request CI never has access to these secrets. Forks build unsigned, or sign
  with their own keys, and must not reuse the official signing identity or update
  feed.
- **Not in CI:** real repair-effect and game-server tests need real machines. Full
  hardware and game-server tests are run privately by the maintainers before
  release.
- Public CI and local tests cover contributors; the maintainers' farm/lab QA gates remain private pre-release checks.
- The maintainers' worker farm and labs are not part of the open-source release.
  See the [guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release).

## What the build guide was verified on

Commands from [SETUP.md](SETUP.md), run in fresh temporary directories with no
secrets or keys:

| Command (SETUP.md step) | macOS 27.2 arm64 (Apple silicon, Xcode CLT 27.2, Rust 1.98.1) | Debian 13 x86_64 (8 vCPU, 15 GB, Rust 1.99.1) | Windows |
| --- | --- | --- | --- |
| 3: filtered `pnpm install --frozen-lockfile` (jfx-lang, mcp-server, signing), lifecycle scripts on | **Ran, pass** | **Ran, pass** (better-sqlite3 built) | Unverified |
| 3: builds of shared-types, ai-providers, jfx-lang, signing, mcp-server | **Ran, pass** | **Ran, pass** | Unverified |
| 3: vitest jfx-lang / mcp-server / signing | **Ran, pass** | **Ran, pass**: 246 / 271 / 49 tests | Unverified |
| 3: checker `--dry-run` | **Ran, pass** (exit 0, `PASS`, 2026-11-27; prior Nov 18 run was `PARTIAL` before the optional-certificate fix) | **Ran**: exit 0, `PARTIAL` (historical, prior to the optional-certificate fix) | Unverified |
| 3: CLI `--dry-run` preview | **Ran, pass**: DRY RUN, 1 step | **Ran, pass**: DRY RUN, 1 step | Unverified |
| 4: `cargo test -p justfixit-jfx --locked` | **Ran, pass** | **Ran, pass**: 683 tests, 0 failed | **Ran, pass** (Windows 11 x64 CI, 100% cross-OS catalog gate + JCS agreement) |
| 5: `cargo build -p justfixit-agent --locked` | **Ran, pass** with `OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` (OpenSSL 3.6.4) (first runs without protoc, then with OpenSSL 4 headers, failed as described below) | **Not verified**: needs `pkg-config`/`libssl-dev`, and the verification box's package mirror was unavailable (`openssl-sys` stopped as documented) | **Ran, pass** (`--no-default-features` + Clippy `-D warnings` clean on Windows 11 x64) |
| 5: `cargo test -p justfixit-agent --locked --lib` | **Ran, pass**: 1577 passed, 0 failed, 3 ignored | Not verified (same reason) | **Ran, pass** (`--no-default-features`, `--lib` + `wire_jfx_runner` + `routing_golden_suite` + Tier 2 `live_os_native_ops` on Windows 11 x64) |
| 5: desktop `pnpm install --frozen-lockfile`, `pnpm build`, `pnpm test` | **Ran, pass** | Not run | Unverified |
| 5: `pnpm tauri build --debug --no-bundle` (unsigned) | **Ran, pass**: unsigned debug app built | Not verified (needs the WebKitGTK packages; same mirror outage) | Unverified |
| 5: `cargo build -p justfixit-jfx --release --locked`, with no key set and with `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE` (key made with the documented openssl commands) | **Ran, pass** both ways (the default uses the committed official public key) | Not run | Unverified |

"Unverified" rows come from the lockfile and Tauri's platform requirements.
Please report results from other machines.
