# Contribute to the community source

Thank you for contributing to the open-source components of JustFixIt.AI!
Contributors never need a maintainer credential, signing key, or private QA
infrastructure to open an issue or submit a pull request.

## Code of Conduct & Security Reporting

- **Code of Conduct:** Participation in all JustFixIt.AI repositories and
  community spaces is governed by our
  [Code of Conduct](../../CODE_OF_CONDUCT.md) (Contributor Covenant 2.1).
- **Security vulnerabilities:** Do **not** open a public issue or pull request
  for unpatched security issues. Follow [SECURITY.md](../../SECURITY.md) to use
  GitHub Private Vulnerability Reporting or email `security@justfixit.ai`.

## Start with an issue

Before implementation, find the GitHub Issue covering the problem or open one
with reproduction steps, impact, intended scope, and acceptance criteria. Keep
proposals and unresolved architectural choices separate from implemented fixes.
Every merge on public repositories requires an approving review from a human
maintainer at the exact head commit being merged. Automated agent reviews are
advisory only and never count as the approval.

## Per-File Human-Contributor Quality Bar

This codebase is built to be read, audited, and maintained by human
contributors:

- **Module & public API documentation:** Begin every source file with a concise
  module doc comment (`//!` in Rust, JSDoc header in TypeScript/JavaScript)
  explaining its purpose and boundaries, and document every public/exported
  type, trait, and function (purpose, parameters, return values, error modes,
  and side effects).
- **Explain the *why* in comments:** Add concise comments on non-obvious
  invariants, OS quirks, workarounds, `unsafe` safety proofs (`// SAFETY:`),
  and security fail-closed paths — do not narrate obvious code.
- **Small, explicit files & validated config:** Keep functions focused and
  readable. Place limits, timeouts, and thresholds in typed, validated
  configuration structs/objects that fail closed on missing or unsafe values.
- **Co-located or paired deterministic unit tests in every file:** Every new or
  substantially modified source file must ship with deterministic unit tests
  (`#[cfg(test)] mod tests` in Rust, `*.test.ts` / `*.test.mjs` in
  TypeScript/JavaScript) covering happy paths, boundary/empty/invalid inputs,
  error and rollback paths, and fail-closed security invariants.

## Choose a contribution path

| Contribution | Include in the patch |
| --- | --- |
| Bug fix | Minimal reproducer, regression test that fails without the fix, relevant tests/build/lint, the affected `CHANGELOG.md` (where present), and affected docs |
| JFX package | [Authoring workflow](DEVELOP_JFX.md) & [AI authoring guide](BYO_LLM_FIX_DRAFTING.md), 52-op typed vocabulary (zero shell/`RUN_COMMAND`), explicit `metadata.license` ([CATALOG_LICENSE_POLICY.md](CATALOG_LICENSE_POLICY.md)), applicability/risk/recovery design, dry-run preview, and provenance; signing remains a maintainer gate |
| Agent/MCP/SDK adapter | Versioned request/response contract, auth/origin/error handling, signature/consent/restore invariants, and deterministic unit/protocol tests |
| AI provider | Explicit endpoint/model/credential ownership, streaming/timeouts/cancellation/usage behavior, payer/egress policy, and no-paid-account tests |
| Documentation | Commands checked against a clean source revision/toolchain, links/examples that run, and explicit implemented/unverified labels |
| Platform support | Evidence for diagnosis, execution, snapshot, and restoration on the actual platform; do not claim support from translation tests alone |

## Work and submit

1. Follow [source setup](SETUP.md) (Node 22–26 with standalone `pnpm@10`, or
   current Rust stable for `justfixit-agent`). Use an isolated branch or
   worktree.
2. Make one coherent change. Never commit real credentials, tokens, private
   data, or a development private key. Use deterministic test fixtures with
   clear provenance/redistribution rights.
3. Run local checks (see [source setup](SETUP.md)):
   - Rust (`justfixit-agent`): `cargo fmt --all -- --check`, crate-scoped
     `cargo clippy -p <crate> --all-targets -- -D warnings` (use
     `--no-default-features` for `justfixit-agent` when `local-ml` prerequisites
     are not installed), and `cargo test -p <crate> --locked`. For
     `justfixit-agent` add `--lib` (unit tests only): its integration tests
     under `tests/` can touch real files and services, so read one before
     running it.
   - TypeScript/Node (`justfixit-jfx`, `justfixit-mcp`, `justfixit-cloud-ce`):
     `pnpm install --frozen-lockfile`, `pnpm build`, and `pnpm test` (no paid AI
     account is required for contribution tests).
4. Update the affected `CHANGELOG.md` (where present) and affected docs. Record
   exact commands, observed pass/fail counts, limitations, and any untested
   platforms/behaviors.
5. Open a GitHub Pull Request referencing the issue. Explain the trigger,
   changed behavior, tests, and material risks.

## Licensing and Catalog Policy

- **Source code, docs, and repository test fixtures (`fixtures/`):** Licensed under the [Apache License, Version 2.0](../../LICENSE).
- **Published community JFX fix catalog packages:** Licensed under [Creative Commons Attribution-ShareAlike 4.0 International (`CC-BY-SA-4.0`)](../../LICENSE-CC-BY-SA-4.0). Every submitted JFX package must declare an explicit `metadata.license` (`CC-BY-SA-4.0` for community catalog packages, or `Apache-2.0` for repository test fixtures).
- **Brand assets & trademarks:** Reserved under [TRADEMARKS.md](../../TRADEMARKS.md) and [logo/ARTWORK-NOTICE.md](../../logo/ARTWORK-NOTICE.md).

Full licensing boundaries and package metadata rules are documented in [CATALOG_LICENSE_POLICY.md](CATALOG_LICENSE_POLICY.md).

## Developer Certificate of Origin (DCO)

Every commit in a pull request requires a [DCO 1.1](https://developercertificate.org/)
sign-off. **No Contributor License Agreement (CLA) is required** for open-source
pull requests. By signing off, you certify that you wrote the change or
otherwise have the right to submit it under the applicable open-source license
([Apache-2.0](../../LICENSE) for source code/docs/fixtures or
[CC BY-SA 4.0](../../LICENSE-CC-BY-SA-4.0) for community catalog JFX packages;
see [CATALOG_LICENSE_POLICY.md](CATALOG_LICENSE_POLICY.md)).

This is a rights-to-submit certification in the commit message, not a
cryptographic package signature. It requires no maintainer signing key.

Use your real name and an email address where you can be reached. Add your
sign-off when committing with `git commit -s` (or `--signoff`):

```text
Signed-off-by: Your Name <you@example.com>
```

Keep existing contributors' sign-offs when submitting their work and add your
own. Fork-safe public pull-request CI checks for valid `Signed-off-by:` trailers
and runs the repository's build/test suites (see [RELEASE_STATUS.md](RELEASE_STATUS.md)).
Never add someone else's certification without their authorization.

## Keep review reproducible

Put substantive analysis, architectural decisions, and resumable progress in
the repository or linked issue/PR review record. Chat and temporary files alone
are not a handoff. Record the implementation commit, exact commands run, and
reviewer findings. Do not assume source visibility, signature validity, or an
LLM opinion establishes package certification.
