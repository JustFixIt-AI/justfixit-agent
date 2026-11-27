# Build JustFixIt from source

Anyone can clone and compile the open-source components on their own machine. No
maintainer credential, cloud account, API key, signing key or worker-farm access is
needed. Local builds are **unsigned**. Official release signing and notarization are
done only by the maintainers (see [release status](RELEASE_STATUS.md#how-changes-are-checked)).

> The maintainers' worker farm and hardware labs are private and are not part of
> the open-source release. Public CI and local tests cover contributors; the
> maintainers' farm/lab QA gates remain private pre-release checks. See [the guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release).

What was actually run on which machine is recorded in
[release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on). Rows marked
*unverified* there are derived from the repository's manifests and lockfiles but
have not been run end to end yet.

## Components

| Component | Path | Language | What you get |
| --- | --- | --- | --- |
| **jfx** (authoring/validation) | `packages/jfx-lang`, `packages/signing`, `packages/local-agent/crates/justfixit-jfx` | TypeScript + Rust | JFX parser, validator, `--dry-run` CLI, signing helpers, Rust JFX crate |
| **mcp** | `packages/mcp-server` | TypeScript | Model Context Protocol server |
| **agent** | `packages/local-agent` (Cargo workspace), desktop UI in `crates/justfixit-desktop` | Rust + Tauri 2 + Svelte 5 | Local agent library/binary and unsigned desktop app |

## Supported build machines

Versions come from the repository: root `package.json` (`engines` node ≥ 20,
`packageManager` pnpm 10.34.5), Rust crates using **edition 2024** (language
edition floor 1.85; no `rust-toolchain.toml` pins a version), Tauri **2.11** (`tauri.conf.json`
macOS minimum 10.15) and the native build crates in `packages/local-agent/Cargo.lock`.

Use current Rust stable. The full workspace's minimum supported Rust version
(MSRV) is **unknown**; edition 2024 alone does not prove a compatible dependency
graph. Historical verification recorded Rust 1.98.1 on macOS and 1.99.1 on
Debian in [release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on).
Those results are historical, not checks of every later source snapshot.
The pinned `time 0.3.47` requires at least Rust 1.88; optional `wasmtime 44.0.2`
(`--features wasm`) requires at least 1.92. These are lower bounds for those
dependencies, not verified full-target minimums.

### Per component

| Component | Toolchain | RAM | Free disk | macOS arm64 | Linux x86_64 | Windows x86_64 |
| --- | --- | --- | --- | --- | --- | --- |
| jfx (TypeScript: jfx-lang, signing) | Git, Node 24, pnpm 10.34.5 | 4 GB | 1 GB (measured ~0.5 GB `node_modules`) | **Verified** | **Verified** (Debian 13) | Unverified |
| jfx (Rust crate `justfixit-jfx`) | Current Rust stable + C toolchain (MSRV unverified) | 4 GB | 5 GB | **Verified** | **Verified** (Debian 13) | Unverified |
| mcp (`mcp-server`) | Git, Node 24, pnpm 10.34.5 | 4 GB | 1 GB (shares the jfx install) | **Verified** | **Verified** (Debian 13) | Unverified |
| agent (`justfixit-agent`) | Current Rust stable (MSRV unverified), C/C++ toolchain, CMake, protoc, libclang, OpenSSL 3 (macOS) | 8 GB (16 GB recommended) | 30 GB (measured ~20 GB Cargo target) | **Verified** (build + lib tests) | Unverified (documented) | Unverified |
| desktop (Tauri 2 app) | agent toolchain + Node/pnpm + WebKitGTK 4.1 (Linux) / WebView2 (Windows) | 8 GB (16 GB recommended) | shares the agent's 30 GB | **Verified** (unsigned debug build) | Unverified (documented) | Unverified |

"Verified" means the commands below were run successfully, as recorded in
[release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on). "Unverified" rows are derived from the lockfile and Tauri's
platform requirements and may need adjustment. Please report what you find.
RAM and disk figures are recommendations: disk is measured on macOS arm64, and the
jfx Rust and RAM values are estimates, not hard limits.

### Toolchain details by OS

| | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Build host OS | Verified: macOS 27 on Apple silicon. Expected: any macOS whose current Xcode CLT builds Rust stable | Verified (TS + jfx only): Debian 13. Expected for agent/desktop: a distro shipping WebKitGTK **4.1** (Tauri 2 baseline: Debian 12+/Ubuntu 22.04+) | Expected: Windows 10/11 64-bit (*unverified*) |
| App runtime minimum | `tauri.conf.json` sets macOS 10.15 (Intel); Apple silicon needs macOS 11+. Runtime on older versions is **not tested** | Same WebKitGTK 4.1 distros (*runtime not tested*) | WebView2 runtime (*unverified*) |
| CPU arch | arm64 (verified); x86_64 expected | x86_64 (verified); arm64 expected | x86_64 (*unverified*) |
| RAM | 8 GB minimum, 16 GB recommended for the Rust agent build | same | same |
| Free disk | ~1 GB for jfx/mcp TypeScript; **30 GB** recommended for Rust agent + desktop (the Cargo target reached about 20 GB in verification) | same | same |
| Network | Required for the first install/build (npm, crates.io, and the ONNX Runtime download done by the `ort` build script) | same | same |
| Node / pnpm | Node 24 LTS (verified 24.22.3) + pnpm 10.34.5 via Corepack | same | same |
| Rust | Current stable via rustup; historical verification: 1.98.1 | Current stable; historical verification: 1.99.1 (jfx tests only) | Current stable, MSVC toolchain (`x86_64-pc-windows-msvc`); unverified |
| Native toolchain (agent/desktop) | Xcode Command Line Tools, **CMake**, **protoc**, OpenSSL **3** headers (`openssl@3`) for llama.cpp | `build-essential`, `pkg-config`, `cmake`, `clang`/`libclang-dev`, `protobuf-compiler`, `libssl-dev`, `libdbus-1-dev`, `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev` | Visual Studio 2022 **Build Tools** ("Desktop development with C++"), **WebView2** runtime (preinstalled on Windows 11), CMake, LLVM (libclang), protoc |

Why the native packages are needed: `llama-cpp-sys-2` (CMake + C++ compiler +
libclang for bindgen), `lance`/`lancedb` via `prost-build` (protoc), `openssl-sys`
and `libdbus-sys` on Linux (pkg-config + headers), Tauri 2 / `webkit2gtk-sys` 2.0
(WebKitGTK 4.1, GTK 3, appindicator, librsvg) on Linux and WebView2 on Windows.
The TypeScript components (jfx, mcp) need only Git, Node and pnpm.

## 1. Install prerequisites

### macOS

```sh
xcode-select --install          # Xcode Command Line Tools
brew install cmake protobuf openssl@3   # or install CMake and protoc from their official releases
export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"   # llama.cpp does not build against OpenSSL 4 headers
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust (rustup)
# Node 24 LTS from https://nodejs.org (verify the SHA-256), then:
corepack enable
```

### Linux (Debian/Ubuntu; *agent/desktop packages unverified*)

```sh
sudo apt-get update
sudo apt-get install -y git curl build-essential pkg-config cmake clang libclang-dev \
  protobuf-compiler libssl-dev libdbus-1-dev libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# Node 24 LTS from https://nodejs.org (verify the SHA-256), then:
corepack enable
```

### Windows (PowerShell, *untested draft*)

> Not yet run on Windows. Treat this block and the Windows notes in step 5 as a
> draft; whether extra configuration (for example OpenSSL) is needed is unknown.
> Please report results.

```powershell
winget install --id Git.Git
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--add Microsoft.VisualStudio.Workload.VCTools --includeRecommended --passive"
winget install --id Microsoft.EdgeWebView2Runtime
winget install --id Kitware.CMake
winget install --id LLVM.LLVM
winget install --id Google.Protobuf
winget install --id Rustlang.Rustup
winget install --id OpenJS.NodeJS.LTS
corepack enable
```

Check the toolchain on any OS:

```sh
node --version     # v24.x
pnpm --version     # 10.34.5 (Corepack reads packageManager)
rustc --version    # record the actual stable version; full MSRV is unverified
cmake --version
protoc --version
```

## 2. Get the source

Replace the placeholder with the repository URL from the public root README.

```sh
git clone <PUBLIC_REPOSITORY_URL> justfixit
cd justfixit
```

Never embed a credential in the clone URL.

## 3. jfx and mcp (TypeScript)

From the repository root. These commands use no shell-specific syntax, so they
are the same in bash, zsh and PowerShell (PowerShell is *unverified*):

```sh
pnpm install --frozen-lockfile --filter '@justfixit/jfx-lang...' --filter '@justfixit/mcp-server...' --filter '@justfixit/signing...'
pnpm --filter @justfixit/shared-types build
pnpm --filter @justfixit/ai-providers build
pnpm --filter @justfixit/jfx-lang build
pnpm --filter @justfixit/signing build
pnpm --filter @justfixit/mcp-server build
```

Test:

```sh
pnpm --filter @justfixit/jfx-lang exec vitest run --pool=forks
pnpm --filter @justfixit/mcp-server exec vitest run --pool=forks
pnpm --filter @justfixit/signing exec vitest run --pool=forks
```

Preview a JFX package without executing anything (`--dry-run` is required):

```sh
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm ../../docs/public/examples/check-jfx-example.mjs --dry-run
pnpm --filter @justfixit/jfx-lang cli --dry-run ../../docs/public/examples/preview.jfx.json
```

Expected output: the CLI prints `Mode: DRY RUN` with one `GET_OS_VERSION` step, and
the checker ends with `PASS: preview and helper tests complete` (accepting signed
packages with the contract's optional `certificate` absent). Never
drop `--dry-run`: without it the CLI performs real execution, and `--no-sudo` is
not a substitute.

## 4. jfx Rust crate

```sh
cd packages/local-agent
cargo test -p justfixit-jfx --locked
```

## 5. agent (Rust) and unsigned desktop app

macOS/Linux shell shown. On Windows (*unverified*) run the same `cd`, `cargo` and
`pnpm` lines in a "Developer PowerShell for VS 2022", skipping the macOS `export`
comment.

```sh
cd packages/local-agent
# macOS with Homebrew: export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" first
cargo build -p justfixit-agent --locked
cargo test  -p justfixit-agent --locked --lib

cd crates/justfixit-desktop
pnpm install --frozen-lockfile
pnpm build
pnpm test
pnpm tauri build --debug --no-bundle    # unsigned local build, no installer/signing
```

By default every build, including `cargo build --release`, trusts the committed
official JFX public key (`config/trust/jfx-production-public-key.hex`). To have
your build trust packages **you** sign instead (see
[Keys and credentials](README.md#keys-and-credentials-you-may-need-to-create)):

```sh
# POSIX shell (macOS/Linux): create a new private directory outside the checkout.
# Retain it securely for future signing; never overwrite an existing signing key.
umask 077
mkdir -p "$HOME/.config/justfixit"
JFX_SIGNING_DIR="$(mktemp -d "$HOME/.config/justfixit/signing.XXXXXXXX")"
openssl genpkey -algorithm ed25519 -out "$JFX_SIGNING_DIR/jfx-signing.pem"
openssl pkey -in "$JFX_SIGNING_DIR/jfx-signing.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n' > "$JFX_SIGNING_DIR/jfx-public-key.hex"
# From packages/local-agent (or a directory in that Cargo workspace):
JUSTFIXIT_BUILD_TRUSTED_KEY_FILE="$JFX_SIGNING_DIR/jfx-public-key.hex" cargo build -p justfixit-agent --release --locked
```

The build fails if the file is missing or isn't 64 hex characters. A release
build also refuses the demo anchor.
`JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1` is for local QA builds only (the build prints a
warning); never distribute such a build.

Optional agent features: `--features metal` (macOS GPU), `--features cuda`
(requires the CUDA toolkit), `--features wasm`.

Do **not** use `scripts/build-desktop.sh` or a plain `pnpm tauri build` that bundles
and signs. Those are maintainer release paths that expect the official signing
identity and private configuration. For a local installer, set your own signing
identity, or none, in a local copy of `tauri.conf.json`, and never reuse the
official updater endpoint or key.

## Troubleshooting

- `Could not find protoc`: install protobuf (`protoc`) or set `PROTOC=/path/to/protoc`.
- `is cmake not installed?` / bindgen `libclang` errors: install CMake and Clang/LLVM
  (Windows: set `LIBCLANG_PATH` to the LLVM `bin` directory).
- macOS `cannot initialize a variable of type 'X509_NAME *'` in `cpp-httplib`: CMake found OpenSSL 4. Run `export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` and clean the `llama-cpp-sys-2` build (`cargo clean -p llama-cpp-sys-2`).
- `openssl-sys`/`pkg-config` errors on Linux: install `pkg-config libssl-dev`.
- `Unable to locate package libwebkit2gtk-4.1-dev` / `webkit2gtk-4.1` not found: check `apt-cache policy libwebkit2gtk-4.1-dev`. The distro is likely older than the Tauri 2 baseline (Ubuntu 22.04 / Debian 12). Upgrade or use a container with a newer base; jfx and mcp still build without it.
- `better-sqlite3` native build fails: use Node 24 LTS, not a newer major.
- Missing workspace exports: run the builds in step 3 from the repository root.
- Do not edit lockfiles to make setup pass; open an issue with the full output.

This guide does not prove application-wide no-egress, real-model quality,
certified execution or snapshot/restore support. See the
[release status](RELEASE_STATUS.md).
