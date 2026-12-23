# Build `justfixit-agent` from source

Anyone can clone and compile `justfixit-agent` on their own machine. No
maintainer credential, cloud account, API key, signing key, or worker-farm
access is needed. Local builds are **unsigned**. Official release signing and
notarization are performed only by the maintainers (see
[release status](RELEASE_STATUS.md#how-changes-are-checked)).

> The maintainers' worker farm and hardware labs are private and are not part of
> the open-source release. Public CI and local tests cover contributors; the
> maintainers' farm/lab QA gates remain private pre-release checks. See
> [the guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release).

What was verified on which platform is recorded in
[release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on).

## Components in this repository

| Component | Path | Language | What you get |
| --- | --- | --- | --- |
| `justfixit-jfx` | `packages/local-agent/crates/justfixit-jfx` | Rust | Native JFX schema, parser, validator, Ed25519 v1 + Hybrid PQC v2 verifier |
| `justfixit-agent` | `packages/local-agent/crates/justfixit-agent` | Rust | Local agent daemon, scanners, safety pipeline, snapshots, execution engine |
| `justfixit-desktop` | `packages/local-agent/crates/justfixit-desktop` | Rust + Tauri 2 + Svelte 5 | Unsigned desktop UI shell |

## Supported build machines

- **Rust:** Current Rust stable (workspace crates use **edition 2024**; full
  workspace MSRV is unverified).
- **Node.js & pnpm (for `justfixit-desktop` only):** **Node 22–26** and
  standalone **`pnpm` 10** (`npm install -g pnpm@10`). Corepack was removed in
  Node 25+. The desktop `package.json` does not pin a `packageManager`, so
  install pnpm 10 yourself (public CI uses `pnpm@10.34.5`).
- **Native libraries:** C/C++ compiler, CMake, `protoc`, `libclang` (plus
  OpenSSL 3 headers on macOS when building with `local-ml` / `llama.cpp`,
  WebKitGTK 4.1 on Linux, or WebView2 on Windows).

| Target | RAM | Free disk | macOS arm64 | Linux x86_64 | Windows x86_64 |
| --- | --- | --- | --- | --- | --- |
| `justfixit-jfx` (Rust crate) | 4 GB | 5 GB | **Verified** | **Verified** (CI) | **Verified** (CI) |
| `justfixit-agent` (`--no-default-features`) | 8 GB | 15 GB | **Verified** | **Verified** (CI) | **Verified** (CI) |
| `justfixit-agent` (full default features) | 16 GB recommended | 30 GB | **Verified** (with OpenSSL 3) | Documented | Unverified |
| `justfixit-desktop` (unsigned debug UI) | 8–16 GB | shares agent disk | **Verified** | Unverified (documented) | Unverified |

## 1. Install prerequisites

### macOS

```sh
xcode-select --install
brew install cmake protobuf openssl@3
export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"   # llama.cpp requires OpenSSL 3 headers
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# Optional (for justfixit-desktop UI): Node 22-26 from https://nodejs.org, then:
npm install -g pnpm@10
```

### Linux (Debian / Ubuntu)

```sh
sudo apt-get update
sudo apt-get install -y git curl build-essential pkg-config cmake clang libclang-dev lld \
  protobuf-compiler libssl-dev libdbus-1-dev libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# Optional (for justfixit-desktop UI): Node 22-26 from https://nodejs.org, then:
npm install -g pnpm@10
```

### Windows (PowerShell)

```powershell
winget install --id Git.Git
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--add Microsoft.VisualStudio.Workload.VCTools --includeRecommended --passive"
winget install --id Microsoft.EdgeWebView2Runtime
winget install --id Kitware.CMake
winget install --id LLVM.LLVM
winget install --id Google.Protobuf
winget install --id Rustlang.Rustup
winget install --id OpenJS.NodeJS.LTS
npm install -g pnpm@10
```

## 2. Clone the repository

```sh
git clone https://github.com/JustFixIt-AI/justfixit-agent.git
cd justfixit-agent/packages/local-agent
```

Never embed credentials in the clone URL.

## 3. Build and test Rust crates

Fast offline JFX runtime tests:

```sh
cargo test -p justfixit-jfx --locked
```

Agent unit tests and Clippy (no local ML C++ prerequisites required):

```sh
cargo test -p justfixit-agent --locked --lib --no-default-features
cargo clippy -p justfixit-jfx -p justfixit-agent --no-default-features --locked -- -D warnings
```

Full agent build with default features (including local ML; on macOS keep
`OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` exported):

```sh
cargo build -p justfixit-agent --locked
```

Validate shipped fixtures against the repository's test-only development key
(fixtures are signed with the dev key, not the production key):

```sh
cargo run -p justfixit-jfx --bin jfx-validate --locked -- \
  --public-key ../../fixtures/dev-trusted-pubkey.hex \
  ../../fixtures/packages
```

## 4. Build and test the unsigned desktop app

From `packages/local-agent` (where step 2 left you):

```sh
cd crates/justfixit-desktop
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
pnpm tauri build --debug --no-bundle    # unsigned local debug build
```

Do not reuse the official updater endpoint, signing identity, or keys in custom
builds. Set `JUSTFIXIT_LOCAL_ONLY=1` (honored in both debug and release builds)
to enforce zero outbound network egress.

## 5. Generate your own developer Ed25519 trust key (cross-platform)

By default every build trusts `config/trust/jfx-production-public-key.hex`. To
generate your own Ed25519 keypair on **macOS, Linux, or Windows** without
relying on stock macOS LibreSSL (which lacks Ed25519 keygen support), use
Node's built-in `node:crypto` module:

```sh
umask 077
mkdir -p "${HOME}/.config"
JFX_SIGNING_DIR="$(mktemp -d "${HOME}/.config/justfixit-signing.XXXXXXXX")"
node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const dir = process.argv[1];
const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
const pubDer = publicKey.export({ format: "der", type: "spki" });
const pubHex = pubDer.subarray(pubDer.length - 32).toString("hex");
fs.writeFileSync(`${dir}/jfx-signing.pem`, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
fs.writeFileSync(`${dir}/jfx-public-key.hex`, pubHex + "\n", { mode: 0o644 });
console.log("Wrote keypair to", dir);
console.log("Public key (64 hex):", pubHex);
' "$JFX_SIGNING_DIR"

JUSTFIXIT_BUILD_TRUSTED_KEY_FILE="$JFX_SIGNING_DIR/jfx-public-key.hex" \
  cargo build -p justfixit-agent --release --locked --no-default-features
```

Never commit `jfx-signing.pem`. See
[Keys and credentials](README.md#keys-and-credentials-you-may-need-to-create)
and [release status](RELEASE_STATUS.md).

## Troubleshooting

- `Could not find protoc`: install `protobuf` (`protoc`) or set `PROTOC=/path/to/protoc`.
- `is cmake not installed?` / bindgen `libclang` errors: install CMake and Clang/LLVM (Windows: set `LIBCLANG_PATH` to the LLVM `bin` directory).
- macOS `X509_NAME *` errors in `cpp-httplib`: export `OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` and run `cargo clean -p llama-cpp-sys-2`.
- `env: corepack: No such file or directory`: install standalone `pnpm` (`npm install -g pnpm@10`).
- Do not hand-edit `Cargo.lock` or `pnpm-lock.yaml` to force a build; open an issue with the full error output.
