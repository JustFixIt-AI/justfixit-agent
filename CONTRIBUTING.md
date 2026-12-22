# Contributing to justfixit-agent

Thank you for helping. This file is the short, practical version. The full
rules, including what each kind of contribution must include, are in
[docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md).

You never need a maintainer account, a signing key, a paid AI account, or
access to the maintainers' private infrastructure to contribute.

## 1. Before you start

- Search the GitHub issues. If nothing covers your change, open an issue that
  says what is wrong, how to reproduce it, what you plan to change, and how you
  will prove it works.
- For anything larger than a small fix, wait for a maintainer to agree with
  the approach before writing a lot of code.
- Security problems: do **not** open a public issue. Follow
  [SECURITY.md](SECURITY.md) to use GitHub Private Vulnerability Reporting or
  email `security@justfixit.ai`.

## 2. Set up

Install current Rust stable and the native packages for your OS listed in
[docs/public/SETUP.md](docs/public/SETUP.md), plus **Node 22–26** and standalone
**`pnpm@10`** (`npm install -g pnpm@10`; Corepack was removed in Node 25+) for
the desktop UI. Then:

```sh
git clone https://github.com/<you>/justfixit-agent.git
cd justfixit-agent/packages/local-agent
cargo build -p justfixit-jfx --locked
```

## 3. Make the change

- One coherent change per pull request.
- Follow the existing style of the file you touch. Rust follows `rustfmt.toml`
  and the workspace clippy lints in `Cargo.toml` (`unsafe_code` is denied); new
  dependencies must pass `cargo deny` (`deny.toml`) and be recorded for
  `cargo vet` (`supply-chain/`).
- Add or update tests. Tests must not need the network, a real API key, a paid
  model, or a real repair on your machine, and must isolate state in temporary
  directories rather than touching `~/.justfixit`.
- Update the affected `CHANGELOG.md` (where the package has one) and any docs
  your change makes wrong.
- Never commit keys, tokens, `.env` files, private data, or real personal
  paths. Use clearly fake test values.
- Do not hand-edit lockfiles to make an install pass. Open an issue with the
  full error instead.

## 4. Check it locally

From `packages/local-agent`:

```sh
cargo fmt --all -- --check
cargo test -p justfixit-jfx --locked
cargo test -p justfixit-agent --locked --lib --no-default-features
cargo clippy -p justfixit-jfx -p justfixit-agent --no-default-features --locked -- -D warnings
```

Desktop UI, from `packages/local-agent/crates/justfixit-desktop`:

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
```

Some integration tests under `crates/*/tests/` touch real files or services.
Read a test before running it and use a disposable machine or VM with a backup
for anything that executes or restores. Never run release builds that sign or
notarize; local builds stay unsigned (`pnpm tauri build --debug --no-bundle`).

Write down exactly what you ran, on which OS, and the result. If you could
not run something (for example a platform you do not have), say so.

## 5. Open the pull request

1. Fork the repository and push a branch.
2. Open a pull request against `main` that references the issue
   (`Fixes #<number>`).
3. Describe what changed, why, how you tested it, and any risk (especially
   anything that can change a user's machine).
4. Fork-safe public CI runs build/test gates; a human maintainer reviews and
   merges the PR. The CI workflow has no DCO step, so check yourself that every
   commit carries a sign-off (next section).

## Developer Certificate of Origin (DCO)

Every commit in a pull request requires a [DCO 1.1](https://developercertificate.org/)
sign-off. By signing off, you certify that you wrote the change or otherwise
have the right to submit it under the project's open-source license.

This is a rights-to-submit certification in the commit message, not a
cryptographic package signature. It requires no maintainer signing key.

Use your real name and an email address where you can be reached. Add your
sign-off when committing with `git commit -s` (or `--signoff`):

```text
Signed-off-by: Your Name <you@example.com>
```

Keep existing contributors' sign-offs when submitting their work and add your
own. Public pull-request CI enforces valid `Signed-off-by:` trailers. Never add
someone else's certification without their authorization.

## Fix packages (JFX)

Author and preview packages with `justfixit-jfx` (see
[docs/public/DEVELOP_JFX.md](docs/public/DEVELOP_JFX.md)). Changes to how this
agent loads, verifies, or executes JFX (`crates/justfixit-jfx`,
`crates/justfixit-agent/src/agent/`, `src/safety/`) need tests for the failure
path: unsigned, tampered, and wrong-key packages must be rejected before
execution.

## License of contributions

Unless you say otherwise, code you contribute is licensed under the
[Apache License 2.0](LICENSE), the same as the project (Apache-2.0 section 5).
Community JFX fix catalog packages are licensed under
[CC BY-SA 4.0](LICENSE-CC-BY-SA-4.0) (see
[docs/public/CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md)).
Do not contribute brand artwork; the JustFixIt name, logo, and mascot are
reserved (see [TRADEMARKS.md](TRADEMARKS.md)).

## Code of conduct

This repository follows the Contributor Covenant Code of Conduct. Please read
and follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
