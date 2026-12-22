# Use the current community preview

The current documented source workflow reads and previews a JFX package. It does
not repair the machine. Follow [setup](SETUP.md) first, or use an approved installer
only after the [installation guide](INSTALL.md) links a tested release.

## Preview a package

From the root of the [`justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx)
repository (the TypeScript workspace that contains `@justfixit/jfx-lang`),
preview the bundled example:

```sh
pnpm --filter @justfixit/jfx-lang cli --dry-run ../../docs/public/examples/preview.jfx.json
```

The `justfixit-agent` repository is Rust only and has no `@justfixit/jfx-lang`
package, so that command does not run there. From its `packages/local-agent`
directory, preview a shipped dev-signed fixture with the Rust tools instead
(both commands only read the file):

```sh
cargo run -p justfixit-jfx --bin jfx-validate --locked -- --dry-run \
  --public-key ../../fixtures/dev-trusted-pubkey.hex \
  ../../fixtures/packages/com.generic.macos-dns.flush.json
cargo build -p justfixit-agent --no-default-features --locked
./target/debug/justfixit-agent --fix-file ../../fixtures/packages/com.generic.macos-dns.flush.json \
  --dry-run --trusted-key ../../fixtures/dev-trusted-pubkey.hex
```

The rest of this section describes the TypeScript preview. Confirm `Mode: DRY RUN`. You should see one read-only `GET_OS_VERSION` plan step,
the translated command for your current OS, declared risk and an estimated time.
This command does not run that translated operation. The example is unsigned and
must not be presented as an approved repair.

## Understand what you are reviewing

A JFX package declares identity/version, supported platforms, its purpose and
risk, detection/prerequisites, execution, rollback and success checks. A useful
repair needs evidence that it applies to the diagnosed problem, changes the right
thing, verifies the outcome and can recover. A readable plan is only one part of
that evidence.

The TypeScript dry-run currently previews execution steps. It does not exercise
all lifecycle sections, validate real rollback, create a system snapshot or establish
signature trust. An unsupported translation can appear as a placeholder/noop;
a successful preview alone is not proof of a working platform implementation.
See [JFX development](DEVELOP_JFX.md) for the precise authoring boundary.

## Before real repair becomes a supported path

The released application must establish package trust, applicability, explicit
consent, bounded execution, a supported backup/snapshot mechanism, verification
and tested restoration. Use that reviewed application path when available.
Do not remove `--dry-run` from this walkthrough to turn the fixture CLI into an
installer or production repair tool. Do not follow unreviewed instructions that
replace the signed operation vocabulary with arbitrary shell commands.

## AI, privacy and accounts

No AI/provider account is needed for this preview. The intended community runtime
will make inference an explicit choice. Existing application entry points are
still being integrated; `mode=local`, ambient credentials or legacy zero-dollar
budgets are not universal egress/spending controls. A local model service can also
be configured by its operator to forward work, so understand its configuration.

Before using a future inference-enabled distribution, review its effective model,
endpoint, payer/credential ownership, telemetry destinations and limits. Company
API credits/gateway credentials and consumer chatbot subscriptions are distinct
integration choices; use only a billing product the release actually supports.

## Report a problem

Open an issue through the published project's tracker. Include the source/release
revision, OS/architecture, package ID/version, exact command (with credentials
removed), expected/observed result and whether any operation actually ran. Redact
logs, usernames, paths and machine data before posting. Use the published private
security channel for sensitive findings instead of a public issue.

For the preparation workflow and contribution evidence, see
[contributing](CONTRIBUTING.md). Recovery/uninstall instructions for native releases
must be tested and published with those releases; this preview makes no repair
changes to roll back.
