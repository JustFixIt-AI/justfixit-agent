# Develop a JFX package

JFX describes a fix using a constrained operation vocabulary. Authors write JSON
packages, validate their structure and operations, review translated plans, and
submit changes for review. Authoring a package does not authorize its execution.
This walkthrough develops an **unsigned, read-only preview**, not a certified
repair or a production installation.

## 1. Prepare the source workspace

Follow [source setup](SETUP.md) first (using `https://github.com/JustFixIt-AI/justfixit-jfx.git`
for JFX authoring). The commands below run from the `justfixit-jfx` repository
root using the package's `cli` script; no published global npm package is
required.

**The TypeScript CLI defaults to dry-run preview.** Passing `--dry-run` is
optional (and explicitly recommended in scripts for clarity). Real execution is
gated behind explicit `--execute`, full JFX schema and zero-shell validation,
cryptographic signature verification against a configured trusted key
(`--trusted-key <hex|path>`, `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or the bundled
production key), and interactive human confirmation on a TTY. `--no-sudo` only
skips elevated commands; it is never a preview mode. Use this CLI in dry-run
mode here for authoring previews.

## 2. Read the complete example

Open [examples/preview.jfx.json](examples/preview.jfx.json). Its only execution
step is:

```json
{
  "step": 1,
  "op": "GET_OS_VERSION → $os_version",
  "on_fail": "ABORT",
  "timeout_seconds": 30
}
```

`GET_OS_VERSION` is a defined diagnostic operation with translations for Windows,
macOS, and Linux. The Unicode arrow assigns its output to a named variable; this
preview does not actually collect output. `ABORT` states what should happen if
the step fails. Use the `op` field in current packages; historical architecture
examples using `action`, platform values such as `windows-11`, or base64 signature
placeholders are not current schema examples.

The rest of the file establishes the package boundary:

| Section | What to put there |
| --- | --- |
| `jfx_version`, `package_id`, `version` | Language version, stable package identifier, and package version. This example uses `1.0`, a generic `org.example` identifier, and `0.1.0`. |
| `metadata` | Human-readable purpose, author, supported platforms, category, declared risk, time estimate, reboot flag, `license` (`CC-BY-SA-4.0` for community catalog packages or `Apache-2.0` for synthetic test fixtures; see [CATALOG_LICENSE_POLICY.md](CATALOG_LICENSE_POLICY.md); the validators accept the field but do not yet require it), and tags. Current platform values are `windows`, `macos`, and `linux`. |
| `signatures` | For this unsigned draft, only the computed `content_hash`. Do not invent a vendor signature, certificate, or platform approval. |
| `diagnostics` | Operations that detect applicability, combined with `ALL` or `ANY`. Empty here because this is a syntax demonstration, not automatic diagnosis. |
| `prerequisites` | Operations that check conditions needed before a real repair. Empty in this preview. |
| `execution.steps` | Numbered operations, with explicit failure behavior and bounded timeouts. |
| `rollback.steps` | Recovery operations for a real repair. Must not be empty: the Rust validator rejects an empty list for every package, and the TypeScript validator rejects it whenever a step is destructive (`file`, `registry`, `software`, `system`, `STOP_SERVICE`, `DISABLE_SERVICE`, or `SET_DNS_SERVER`). The example makes no changes, so its single rollback step only logs that fact. |
| `verification.success_criteria` | Checks that establish the repair outcome. Empty here because displaying an OS version does not establish a fix. |

The empty diagnosis, prerequisite, and verification lists and the log-only
rollback are specific to this read-only demonstration. They are not a template for approving a repair.

## 3. Validate and preview without executing

The `pnpm --filter @justfixit/jfx-lang …` commands in this guide need the
TypeScript workspace of the
[`justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx) repository;
run them from that repository's root. The Rust-only `justfixit-agent`
repository has no such package: there, use `jfx-validate` and
`justfixit-agent --fix-file <package> --dry-run --trusted-key <key>` as shown
in the [user guide](USER_GUIDE.md#preview-a-package).

Run the bundled checker from the `justfixit-jfx` repository root:

```bash
pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm ../../docs/public/examples/check-jfx-example.mjs --dry-run
```

It reads only the bundled example and makes no system-operation calls. It checks
the unsigned package with the actual validator, compares its declared content
hash with the shared canonicalization helper, checks that an unsigned package
does not verify, builds plans for all three platform translators, and confirms
that an unknown operation is rejected. A successful run prints `PASS` lines,
including structural validation of the in-memory signed package with the contract's
optional `certificate` field absent.

Then inspect the CLI's plan for the OS on which you are developing:

```bash
pnpm --filter @justfixit/jfx-lang cli --dry-run ../../docs/public/examples/preview.jfx.json
```

Paths passed to this filtered script are relative to `packages/jfx-lang`, hence
the `../../` prefix. Check that its header says `Mode: DRY RUN` and the plan has
one `GET_OS_VERSION` step. Current translations are:

| Platform | Previewed executable and arguments |
| --- | --- |
| Windows | `powershell.exe -Command [System.Environment]::OSVersion.VersionString` |
| macOS | `sw_vers` |
| Linux | `cat /etc/os-release` |

These are interpreter-generated plan descriptions, not commands for an author
to embed in a package or execute during this walkthrough. The platform checks
above test translation in memory; they do not prove native execution on all
three operating systems.

The dry-run implementation previews `execution.steps`. It does not exercise
preflight, postflight, prerequisites, rollback, signature trust, or recovery.
It can also substitute `noop` if translation fails, so always inspect the plan;
the bundled checker specifically rejects `noop` for this example. CLI exit code
zero by itself is not a full workflow test.

## 4. Understand the signing boundary

The JFX signature contract (implemented in
[`signature-contract.ts`](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/signature-contract.ts))
defines Ed25519 (RFC 8032), 128-character lowercase hex signatures, 64-character
hex public/private keys, and a `sha256:` content hash over RFC 8785 canonical
JSON with the entire `signatures` block removed. The signed bytes are the UTF-8
bytes of that hash string, including its `sha256:` prefix. Whitespace changes do
not alter the canonical hash; changes to body fields require recomputing it and
re-signing. The validator checks structure and operation semantics; the
verification helper recomputes the hash and checks it against a supplied public
key.

The checker demonstrates this distinction safely. It creates random test seeds
only in memory, derives public keys, signs the example's hash, and checks that:

- the matching public key verifies the unchanged package;
- a different public key fails verification;
- changing the body after signing fails verification.

No seed, private key, signed package, or key value is written to a file, passed
in command arguments or environment variables, or printed. These ephemeral keys
are not installed into an agent. The script uses the repository's shared
`signature-contract.ts` implementation rather than creating another signer.

The same ephemeral signature appears in both `vendor` and `platform` slots solely
to demonstrate the current single-key format. This is **not two independent
approvals**. A valid signature establishes integrity under the supplied key;
it does not prove certification, safety, vendor identity, independent review, or
authorization by the agent's configured platform trust root. Self-signing does
not make an author's key trusted by deployed agents. The current single-key path
does not provide per-vendor cryptographic trust tiers.

### Hybrid post-quantum (v2) dual signing

Alongside Ed25519 v1 compatibility, `@justfixit/signing`, `@justfixit/jfx-lang`,
and `justfixit-jfx` support Hybrid PQC v2 envelopes (`ML-DSA-87 + ECDSA P-384`
with `>= 384-bit` `SHA-384` digests in `signatures.content_hash_sha384` and
`signatures.v2`). Both classical (`ECDSA P-384 / SHA-384`) and post-quantum
(`ML-DSA-87`) halves must verify before a v2 envelope is accepted.

### Signed package structural validation

The `certificate` field in a signature block is optional and reserved: both the
JSON schema and TypeScript validator accept a signed package when `certificate`
is absent or empty (`""`), while still requiring non-empty `signer` and valid
hex `signature` fields and rejecting non-string `certificate` values. The
checker leaves `certificate` absent in its in-memory signed object and confirms
both cryptographic verification and structural validation pass.

Passing this local walkthrough still does **not** certify a package or authorize
execution on a deployed agent. Do not put a made-up certificate into a package,
disable validation, change an agent trust key, or remove signature checks.

Ordinary authors do not need maintainer or production signing keys to write and
preview a package. For generating your own developer Ed25519 keypair to test
self-signing on macOS, Linux, or Windows, see [SETUP.md](SETUP.md).

## 5. Convert an existing PowerShell or Bash script (`jfx convert`)

If you already maintain a remediation script in PowerShell (`.ps1`) or Bash
(`.sh`), you can convert safe, supported commands deterministically into a
schema-valid JFX 1.0 package with `jfx convert`:

```bash
# Convert a Windows PowerShell script into a validated JFX 1.0 package
pnpm --filter @justfixit/jfx-lang cli convert "$PWD/my-fix.ps1" \
  --platform windows \
  --id org.example.my-fix \
  --name "My Remediation Fix" \
  --out "$PWD/my-fix.jfx.json" \
  --strict

# Convert a macOS or Linux Bash script
pnpm --filter @justfixit/jfx-lang cli convert "$PWD/my-fix.sh" \
  --platform linux \
  --lang bash \
  --id org.example.linux-fix \
  --out "$PWD/linux-fix.jfx.json"
```

How `jfx convert` enforces fail-closed safety:

- **Deterministic allowlisted mapping:** Maps common safe commands (service
  restart/start/stop/enable/disable/status, DNS cache flush, safe single-file
  deletes, Windows registry edits on non-sensitive hives, package install/update/repair,
  allowlisted `sfc`/`dism`/`netsh`/`mpcmdrun`, and logging) into valid JFX 1.0
  `op` steps.
- **Zero raw shell pass-through:** Pipes (`|`), command substitutions (`$()`,
  backticks), control-flow blocks, `Invoke-Expression`/`iex`, `curl | sh`,
  arbitrary `Start-Process`, recursive or wildcard deletes (`rm -rf /`,
  `Remove-Item -Recurse`), sensitive paths, and sensitive registry hives are
  recorded as unsupported lines with line numbers and rewrite suggestions — they
  are **never** emitted as shell commands.
- **Automatic rollback, verification, and canonical hash:** Synthesizes reverse
  `rollback.steps` (plus pre-flight `BACKUP_FILE` for `DELETE_FILE`),
  `verification.success_criteria`, and RFC 8785 `signatures.content_hash`, then
  validates the output with `validatePackage()` and `dryRunPackage()`.
- **Strict mode (`--strict`):** Exits non-zero without writing `--out` if any
  line in the input script cannot be safely mapped. Symbolic links and scripts
  larger than 256 KiB are also rejected fail-closed.

## 6. Generate a JFX draft with an AI assistant (Ollama, Claude, or ChatGPT)

You do not need to write JFX JSON from scratch. You can use any local model
(Ollama) or cloud assistant (Claude, ChatGPT) to draft a JFX 1.0 package, and
then validate every field and operation deterministically with `@justfixit/jfx-lang`.

1. **Prompt your model** with the target symptom, OS, and [`jfx-package.schema.json`](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/schema/jfx-package.schema.json):

   ```text
   Generate a valid JustFixIt JFX 1.0 JSON package for: <SYMPTOM AND OS>.

   Rules:
   - Conform strictly to jfx-package.schema.json (jfx_version "1.0", reverse-DNS
     package_id, semver version, metadata, diagnostics, prerequisites,
     execution.steps, rollback.steps, verification.success_criteria, signatures).
   - Use ONLY operations from the 52-operation JFX vocabulary. Never emit raw
     bash, PowerShell, cmd.exe, or piped shell commands.
   - Pair every mutating step with rollback.steps and verification.success_criteria.
   - Set "metadata.license": "CC-BY-SA-4.0" and "provenance": { "generated_by": "human", "model": "<model-name>" }.
   - Leave "signatures" with only a placeholder "content_hash" (do not invent
     vendor or platform signatures).
   ```

2. **Compute the canonical `signatures.content_hash`** over your saved draft (`my-fix.jfx.json`), from the `justfixit-jfx` repository root:

   ```bash
   pnpm --filter @justfixit/jfx-lang exec node --import tsx/esm --input-type=module -e \
     "import {computeContentHash} from './src/signature-contract.ts'; import {readFileSync} from 'node:fs'; console.log(computeContentHash(JSON.parse(readFileSync(process.argv[1],'utf8'))))" \
     "$PWD/my-fix.jfx.json"
   ```

   Paste the printed `sha256:...` digest into `signatures.content_hash`.

3. **Validate and preview safely (dry-run default), from the `justfixit-jfx` repository root:**

   ```bash
   pnpm --filter @justfixit/jfx-lang cli --dry-run "$PWD/my-fix.jfx.json"
   ```

   Inspect every translated step. Fix any schema, denied-path, or system-tool
   allowlist errors until validation succeeds with zero `noop` translations.

4. **Choose your publishing path:**
   - **Self-hosted / private fleet:** Sign your reviewed `.jfx` directory with
     your own Ed25519 key using `buildSignedCatalog` in `justfixit-cloud-ce`
     (see [SELF_HOSTING.md](SELF_HOSTING.md)), and configure your agent build to
     trust your public key.
   - **Community catalog contribution:** Keep the package **unsigned**
     (`content_hash` only) and open a DCO-signed pull request (`git commit -s`)
     to `JustFixIt-AI/justfixit-jfx`. Maintainers review, test on target OSes,
     and co-sign accepted fixes with the official Ed25519 / Hybrid PQC v2 keys.

## 7. Develop a real repair proposal

Start with one reproducible broken condition and describe the user's intended
working outcome. Record supported OS versions, application versions, and the
evidence that distinguishes the failure from a preference. Keep personal data,
local machine names, private infrastructure, credentials, and logs containing
user content out of examples and proposed packages.

For every operation, inspect the current definition in
[`operations/index.ts`](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/operations/index.ts),
parse behavior in
[`parser.ts`](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/parser.ts),
and translations in
[`platform/`](https://github.com/JustFixIt-AI/justfixit-jfx/tree/main/packages/jfx-lang/src/platform).
Confirm actual argument handling and platform behavior: acceptance by the
lightweight validator alone does not establish that every argument or execution
behavior is supported. Use the
[current schema](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/schema/jfx-package.schema.json)
for field names, types, enum values, and permitted additional fields. Do not
extend the vocabulary by placing shell or PowerShell text into `op`.

Design the smallest repair sequence with explicit failure behavior. Pair changes
with recovery steps and define verification that proves the original function
works again. Removing an application or disabling a feature is not proof that
it has been repaired. A risky operation with a `low` metadata label remains
risky; metadata is an author claim, not a safety guarantee.

After editing a draft, compute its content hash with `computeContentHash` from
the shared helper, then validate its JSON and operations and inspect every
platform plan. Keep it unsigned during authoring. Add meaningful tests for the
reproduced failure, success criterion, unsupported platforms, partial failure,
timeout, and rollback before proposing executable use. Perform actual repair
testing only through the reviewed execution path in a disposable environment
with consent and a recoverable snapshot. Those execution steps are outside this
preview guide.

Submit the package and its diagnosis, expected before/after behavior, risk
assessment, recovery design, and test evidence through the repository's
contribution review process. Keep certification and platform signing as separate
reviewed steps. Do not claim a package is certified merely because a validator,
preview, or local cryptographic test passed.

## Source references

- [Use your AI to generate, validate & submit JFX packages (`BYO_LLM_FIX_DRAFTING.md`)](BYO_LLM_FIX_DRAFTING.md)
- [Package validator (`validator.ts`)](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/validator.ts)
- [Preview CLI (`cli.ts`)](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/cli.ts) and [dry-run implementation (`dry-run.ts`)](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/dry-run.ts)
- [Shared signature helpers (`signature-contract.ts`)](https://github.com/JustFixIt-AI/justfixit-jfx/blob/main/packages/jfx-lang/src/signature-contract.ts)
- [Catalog license policy (`CATALOG_LICENSE_POLICY.md`)](CATALOG_LICENSE_POLICY.md)
