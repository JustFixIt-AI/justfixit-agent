# Install JustFixIt

## Choose the right path

| Goal | Recommended path |
| --- | --- |
| **Use a prebuilt desktop installer** *(beta live; GA pending)* | Signed beta installers (`v0.3.2-beta`: macOS `.dmg`, Windows `.exe`, Linux `.deb`/`.AppImage`) are published on [JustFixIt-AI/justfixit-agent Releases](https://github.com/JustFixIt-AI/justfixit-agent/releases), with full General Availability sign-off pending (see [Prebuilt desktop installer (beta)](#1-prebuilt-desktop-installer-beta)). Known Windows `v0.3.2-beta` issue: the background agent does not connect yet, so fixes cannot run from it; a fix is in progress and not yet released. The current source preview tag on `justfixit-jfx`, `justfixit-mcp`, and `justfixit-cloud-ce` is `v0.3.0-preview`. |
| **Build & run the Rust agent and desktop app from source today** | Follow [Path 2: Build the client from source](#2-build-the-client-and-rust-agent-from-source-today) and [SETUP.md](SETUP.md). |
| **Run the 5-minute local full stack (Cloud CE + Ollama + MCP)** | Follow [Path 3: Local self-hosted stack](#3-run-the-5-minute-local-stack-cloud-ce-ollama-and-mcp) and [SELF_HOSTING.md](SELF_HOSTING.md). |
| **Author, generate, and `--dry-run` preview JFX packages** | Follow [DEVELOP_JFX.md](DEVELOP_JFX.md) and [USER_GUIDE.md](USER_GUIDE.md) (100% offline, zero machine changes). |

A GitHub source ZIP, private staging build, or globally installed npm name is
not proof of a supported installer. The workspace packages are not published to
npm or PyPI; do not rely on an unverified `npm install -g` command.

> **Security note — do not use historical `v0.1.0` snapshots.** Those
> pre-cutover tags on `justfixit-jfx`, `justfixit-mcp`, and `justfixit-cloud-ce`
> have been retired and replaced by `v0.2.0-preview` and later (`v0.3.0-preview`),
> which fix unsafe defaults from `v0.1.0`: the JFX CLI executed packages by
> default without verifying signatures, the MCP Streamable HTTP transport had no
> inbound authentication, and Cloud CE served a catalog without verifying its
> signature. Use `v0.3.0-preview` or `main`. See [Release status](RELEASE_STATUS.md).

## 1. Prebuilt desktop installer (beta)

To verify a published `v0.3.2-beta` (or upcoming GA) release on `JustFixIt-AI/justfixit-agent` (subject to the Windows `v0.3.2-beta` background-agent note above):

1. Open [JustFixIt-AI/justfixit-agent Releases](https://github.com/JustFixIt-AI/justfixit-agent/releases) and confirm the repository owner (`JustFixIt-AI`) and release tag.
2. Download the installer matching your OS and CPU architecture (`windows-x64` `.exe`, `macos-arm64` `.dmg`, or Linux `.deb` / `.AppImage`) plus `SHA256SUMS.txt`.
3. Verify the downloaded artifact's SHA-256 checksum **and** platform code signature:
   - **macOS:** `shasum -a 256 --ignore-missing -c SHA256SUMS.txt` and `spctl --assess --type open --context context:primary-signature -vv JustFixIt_*_*.dmg`
   - **Linux:** `sha256sum --ignore-missing -c SHA256SUMS.txt`
   - **Windows (PowerShell):** `Get-FileHash .\JustFixIt_*_x64-setup.exe -Algorithm SHA256` and `Get-AuthenticodeSignature .\JustFixIt_*_x64-setup.exe`
4. Launch the app and run a read-only system scan first. Review every step in the fix preview before clicking **Approve & Fix**.

## 2. Build the client and Rust agent from source today

No JustFixIt subscription, cloud account, or API key is required. Local builds
are unsigned and safe to test in read-only / unit-test mode.

### macOS (Apple Silicon & Intel)

```bash
# Prerequisites (Homebrew)
brew install cmake protobuf openssl@3 node pnpm
rustup default stable

git clone https://github.com/JustFixIt-AI/justfixit-agent.git
cd justfixit-agent/packages/local-agent

# 1. Fast offline JFX runtime tests (zero changes to your machine)
cargo test -p justfixit-jfx --locked

# 2. Build the Rust local agent (pin openssl@3; OpenSSL 4 headers break llama.cpp)
OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" cargo build -p justfixit-agent --locked

# 3. Build an unsigned Tauri 2 desktop app (debug, no installer bundle)
cd crates/justfixit-desktop
pnpm install --frozen-lockfile
pnpm build
pnpm tauri build --debug --no-bundle
```

### Linux (Debian / Ubuntu)

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential clang libclang-dev cmake protobuf-compiler pkg-config lld \
  libssl-dev libdbus-1-dev libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev

git clone https://github.com/JustFixIt-AI/justfixit-agent.git
cd justfixit-agent/packages/local-agent
cargo test -p justfixit-jfx --locked
```

### Windows 10 / 11

Install Visual Studio 2022 Build Tools ("Desktop development with C++"), LLVM
(set `LIBCLANG_PATH`), CMake, `protoc`, Rust (`x86_64-pc-windows-msvc`), Node 22–26,
and standalone `pnpm@10` (`npm install -g pnpm@10`), then run:

```powershell
git clone https://github.com/JustFixIt-AI/justfixit-agent.git
cd justfixit-agent\packages\local-agent
cargo test -p justfixit-jfx --locked
```

See [SETUP.md](SETUP.md) for detailed troubleshooting and per-OS notes.

## 3. Run the 5-minute local stack (Cloud CE, Ollama, and MCP)

To test the complete self-hosted API, BYO signed catalog, and AI assistant MCP
integration on your own machine today:

```bash
# 1. Start JustFixIt Cloud Community Edition (+ optional local Ollama)
git clone https://github.com/JustFixIt-AI/justfixit-cloud-ce.git
cd justfixit-cloud-ce/packages/cloud-ce
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
echo "$CLOUD_CE_API_KEY"   # the MCP client in step 2 needs this exact value
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
docker compose --profile ollama up -d
curl -s http://127.0.0.1:8080/health

# 2. Build the MCP server and connect Claude Desktop / Claude Code / Cursor
git clone https://github.com/JustFixIt-AI/justfixit-mcp.git
cd justfixit-mcp
# Requires Node 22-26 and standalone pnpm (install once: npm install -g pnpm@10).
# Corepack was removed in Node 25+; standalone pnpm honors packageManager automatically.
pnpm install --frozen-lockfile && pnpm build && pnpm test
```

Then add `justfixit-mcp` to your MCP client pointing at
`JUSTFIXIT_API_URL=http://localhost:8080` and
`JUSTFIXIT_API_KEY` set to the `CLOUD_CE_API_KEY` value generated in step 1
(see the `justfixit-mcp` README). The key must keep its `jfx_` prefix.

## Updates, local-only mode, uninstall and recovery

Use the instructions shipped with the same distribution. A community fork must
not silently reuse the official updater, catalog, or signing identity.

- **Zero-egress local-only mode (`JUSTFIXIT_LOCAL_ONLY=1`):** Set
  `JUSTFIXIT_LOCAL_ONLY=1` (or `"true"` — honored in **both debug and release
  builds**) or toggle **Local-Only Mode (Zero Egress)** in desktop Settings
  (`local_only: true` in `~/.justfixit/settings.json`) to skip automatic/manual
  updater checks, remote bootstrap manifest fetches, remote catalog/config
  fetches, telemetry, and hosted billing requests completely.
- **Community builds (`VITE_JUSTFIXIT_COMMUNITY_BUILD=1`):** Building the
  desktop frontend with `VITE_JUSTFIXIT_COMMUNITY_BUILD=1` (or setting
  `JUSTFIXIT_COMMUNITY_BUILD=1`) hides hosted billing UI controls and skips
  hosted billing requests.
- **Debug-only runtime overrides:** `JUSTFIXIT_UPDATER_ENDPOINT` and
  `JUSTFIXIT_MANIFEST_URL` are **debug builds only (ignored in release builds)**
  so unprivileged local processes cannot redirect release update checks or
  bootstrap manifests. Forks shipping release installers must configure their
  own endpoints and keys at build time.

Uninstalling the app removes the application and `~/.justfixit/` cache/logs,
but does not reverse repairs already applied to the OS — rely on the pre-fix
snapshot (Windows VSS/System Restore, macOS APFS, or Linux LVM/Btrfs) or package
rollback steps if you need to undo a repair. Background auto-fix defaults to
**OFF** and always requires explicit local user consent before applying changes.
Terms of Service and Privacy Policy are published at
[legal.justfixit.ai](https://legal.justfixit.ai).
