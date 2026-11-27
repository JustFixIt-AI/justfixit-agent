# Contributing to justfixit-agent

Thank you for helping. This file is the short, practical version. The full
rules, including what each kind of contribution must include, are in
[docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md).

You never need a maintainer account, a signing key, a paid AI account or
access to the maintainers' private infrastructure to contribute.

## 1. Before you start

- Search the GitHub issues. If nothing covers your change, open an issue that
  says what is wrong, how to reproduce it, what you plan to change and how you
  will prove it works.
- For anything larger than a small fix, wait for a maintainer to agree with
  the approach before writing a lot of code.
- Security problems: do **not** open a public issue. See
  [Security reporting](README.md#security-reporting).

## 2. Set up

Install current Rust stable and the native packages for your OS listed in the
[README](README.md#requirements-per-os), plus Node 24 + Corepack for the desktop
UI. The full dependency minimum is unverified; see the README for historical
toolchains and feature-specific lower bounds. Then:

```sh
git clone https://github.com/<you>/justfixit-agent.git
cd justfixit-agent/packages/local-agent
cargo build -p justfixit-jfx --locked
```

## 3. Make the change

- One coherent change per pull request.
- Follow the existing style of the file you touch. Rust follows `rustfmt.toml` and the workspace clippy lints in `Cargo.toml` (`unsafe_code` is denied); new dependencies must pass `cargo deny` (`deny.toml`) and be recorded for `cargo vet` (`supply-chain/`).
- Add or update tests. Tests must not need the network, a real API key, a paid
  model or a real repair on your machine.
- Update the affected `CHANGELOG.md` (where the package has one) and any docs
  your change makes wrong.
- Never commit keys, tokens, `.env` files, private data or real personal
  paths. Use clearly fake test values.
- Do not hand-edit lockfiles to make an install pass. Open an issue with the
  full error instead.

## 4. Check it locally

From `packages/local-agent`:

```sh
cargo fmt --all -- --check
cargo test -p justfixit-jfx --locked
cargo test -p justfixit-agent --locked --lib
cargo clippy -p <crate> --locked
```

Desktop UI, from `packages/local-agent/crates/justfixit-desktop`:

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
```

Some integration tests under `crates/*/tests/` touch real files, services or
run real repairs. Read a test before running it and use a disposable machine
or VM with a backup for anything that executes or restores. Never run
`scripts/`-style release builds that sign or notarize; local builds stay
unsigned (`pnpm tauri build --debug --no-bundle`).

Write down exactly what you ran, on which OS, and the result. If you could
not run something (for example a platform you do not have), say so.

## 5. Open the pull request

1. Fork the repository and push a branch.
2. Open a pull request against `main` that references the issue
   (`Fixes #<number>`).
3. Describe what changed, why, how you tested it and any risk (especially
   anything that can change a user's machine).
4. A maintainer reviews it. Changes merge only after maintainer review.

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
own. Maintainers check every commit for this certification during review;
automated checking is not yet provided. Never add someone else's certification
without their authorization.

**TODO (maintainers):** add CODEOWNERS and the public pull-request CI workflow.

## Fix packages (JFX)

Author and preview packages with `justfixit-jfx` (see [DEVELOP_JFX.md](docs/public/DEVELOP_JFX.md)). Changes to how this agent loads, verifies or executes JFX (`crates/justfixit-jfx`, `crates/justfixit-agent/src/agent/`, `src/safety/`) need tests for the failure path: unsigned, tampered and wrong-key packages must be rejected before execution.

## License of contributions

Unless you say otherwise, code you contribute is licensed under the
[Apache License 2.0](LICENSE), the same as the project (Apache-2.0
section 5). Do not contribute brand artwork; the JustFixIt name, logo and
mascot are reserved (see [TRADEMARKS.md](TRADEMARKS.md)).

## Code of conduct

Be respectful and assume good faith. **TODO (maintainers):** adopt and link a
code of conduct before the repository becomes public.
