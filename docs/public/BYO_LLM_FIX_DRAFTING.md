# Use Your AI to Generate, Validate & Submit JFX Packages

> **TL;DR:** Use a local GPU (**Ollama**), your own cloud API key (**OpenAI**, **Anthropic**, **Gemini**), an interactive AI coding agent (**Claude Code**, **Cursor**, **Antigravity/Gemini**, **OpenAI Codex CLI**), any chat UI (`--print-prompt` / `justfixit.ai/convert`), or `@justfixit/mcp-server` workflows to author **unsigned, validator-checked JFX 1.0 packages and catalog batches** with zero cloud lock-in and zero maintainer keys.

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md) · [Develop a JFX Package](DEVELOP_JFX.md) · [Catalog License Policy](CATALOG_LICENSE_POLICY.md).*

---

## Choose Your AI Authoring Workflow

| Workflow | Best For | Model / Tooling | Official Keys Needed? |
| :--- | :--- | :--- | :---: |
| **[1. `jfx draft` CLI](#1-automated-single-package-drafting-with-jfx-draft)** | One-shot prompt-to-validated-`.jfx` drafting with automatic self-repair | Ollama (`qwen2.5-coder:14b`), OpenAI, Anthropic, Gemini | **No** |
| **[2. Interactive AI Coding Agents](#2-interactive-ai-coding-agents)** | Complex fixes, multi-platform edge cases, codebase-aware authoring | Claude Code, Cursor, Antigravity/Gemini, OpenAI Codex CLI | **No** |
| **[3. Chat UIs, Web Converter & MCP](#3-chat-uis-web-converter--mcp-server)** | Prompt-only chat models, script conversion, discovery via MCP | `--print-prompt`, `justfixit.ai/convert`, `@justfixit/mcp-server` | **No** |
| **[4. Batch Component Authoring](#4-batch-component-authoring)** | Authoring & auditing large multi-package catalog components | `component.json`, `sources.json`, `validate-components.mjs` | **No** |

Every path outputs **unsigned** JFX 1.0 JSON packages (`signatures` contains only `content_hash`). Official cryptographic signing (`Ed25519` / Hybrid PQC v2 `ML-DSA-87 + ECDSA P-384`) remains strictly a maintainer release gate — or uses your own private key for self-hosted opt-in fleets ([SELF_HOSTING.md](SELF_HOSTING.md)).

---

## 1. Automated Single-Package Drafting with `jfx draft`

### What `jfx draft` Does (and Does Not Do)

- **Does:** Builds a strict JFX 1.0 prompt embedded with all **52** typed JFX operations, calls your chosen model endpoint using built-in `fetch`, extracts JSON safely (bounded to `512 KiB`), strips any hallucinated signing fields (`vendor`, `platform`, `v2`, `v2_vendor`), recomputes RFC 8785 canonical `signatures.content_hash`, runs `validatePackage()` + Rust-parity non-empty `rollback.steps` + `dryRunPackage()` on every declared platform, feeds structured errors back to the model (`--max-retries <0..5>`, default `2`), and writes an unsigned `.jfx` draft.
- **Does NOT:** Mint official signatures, execute commands on your machine, read cloud secrets, or phone home to JustFixIt.AI.

### Prerequisites

- **Node.js 22+** and **pnpm 10+** (`pnpm@10.34.5+`).
- Built `justfixit-jfx` checkout:
  ```sh
  git clone https://github.com/JustFixIt-AI/justfixit-jfx.git
  cd justfixit-jfx
  pnpm install --frozen-lockfile
  pnpm build
  ```

### Provider Defaults & Environment Keys

| `--provider` | Default `--model` | Default `--endpoint` | API Key Env Var (`--api-key-env`) | Transport Notes |
| :--- | :--- | :--- | :--- | :--- |
| `ollama` *(default)* | `qwen2.5-coder:14b` | `http://127.0.0.1:11434` | None | 100% local/offline; HTTP allowed only on loopback |
| `openai` | `gpt-4.1-mini` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | Sent via `Authorization: Bearer` header |
| `anthropic` | `claude-sonnet-4-20250514` | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` | Sent via `x-api-key` header |
| `gemini` | `gemini-2.5-flash` | `https://generativelanguage.googleapis.com` | `GEMINI_API_KEY` | Sent via `x-goog-api-key` header (never URL query params) |

### Copy-Paste CLI Recipes

```sh
# 1) Local GPU / 100% Offline (Ollama)
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider ollama \
  --model qwen2.5-coder:14b \
  --platform windows \
  --id com.community.print-spooler-reset \
  --symptom "Print Spooler hangs with stuck jobs in the queue" \
  --out "$PWD/my-drafts/com.community.print-spooler-reset.jfx"

# 2) OpenAI (your own key in env — never pass secrets in CLI flags)
export OPENAI_API_KEY="sk-..."
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider openai \
  --platform windows \
  --symptom "DNS cache serves stale internal hostnames after VPN reconnect" \
  --out "$PWD/my-drafts/com.community.dns-flush.jfx"

# 3) Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider anthropic \
  --platform macos \
  --symptom "Spotlight indexing stuck at high CPU after OS upgrade" \
  --out "$PWD/my-drafts/com.community.spotlight-reset.jfx"

# 4) Gemini
export GEMINI_API_KEY="AIza..."
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider gemini \
  --platform linux \
  --symptom "systemd-resolved fails to refresh upstream nameservers" \
  --out "$PWD/my-drafts/com.community.resolved-refresh.jfx"

# 5) Output straight to community catalog directory layout (<out-dir>/<package_id>/<version>.jfx)
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider ollama \
  --platform macos,linux \
  --symptom-file "$PWD/symptom.txt" \
  --max-retries 3 \
  --out-dir "$PWD/fixtures/community" \
  --json
```

Useful optional flags:
- `--version <semver>` (default `1.0.0`)
- `--endpoint <url>` + `--allow-key-to-custom-endpoint` (HTTPS required for any non-loopback host; `--allow-key-to-custom-endpoint` is required before attaching an API key to a non-default remote host)
- `--timeout-ms <1000..600000>` (default `120000`)
- `--print-prompt` (prints the full constrained system + user prompts with zero network calls)

Already have a legacy `.ps1` or `.sh` repair script? Convert it offline first:

```sh
pnpm --filter @justfixit/jfx-lang cli convert "$PWD/fix-script.ps1" \
  --platform windows \
  --id com.community.example-fix \
  --strict \
  --out "$PWD/my-drafts/com.community.example-fix.jfx"
```

---

## 2. Interactive AI Coding Agents

*(Claude Code, Cursor, Antigravity / Gemini, OpenAI Codex CLI)*

Interactive coding agents give higher first-pass accuracy than single-turn API calls because they can read the schema, inspect existing operations and platform translators, write the `.jfx` package, run the validators, and iterate on every error before handing the draft back to you.

### Repo Context Files to Point Your Agent At

Include or attach these files in your agent's context first:

1. `packages/jfx-lang/src/schema/jfx-package.schema.json` — canonical JFX 1.0 JSON schema (`required` fields, types, enums).
2. `packages/jfx-lang/src/operations/` (`index.ts` plus `cache.ts`, `diagnostic.ts`, `file.ts`, `flow.ts`, `network.ts`, `process.ts`, `registry.ts`, `service.ts`, `software.ts`, `system.ts`) — the 52 typed JFX 1.0 operations and parameter syntax.
3. `packages/jfx-lang/src/validator.ts` and `packages/jfx-lang/src/dry-run.ts` — validation, rollback, and per-OS translation rules.
4. `docs/public/DEVELOP_JFX.md`, `docs/public/CATALOG_LICENSE_POLICY.md`, and `docs/public/examples/preview.jfx.json`.

### Copy-Paste Prompt Template for Coding Agents

```text
Author an unsigned JFX 1.0 community fix package in this repository.

Target problem: <describe the exact broken symptom and user-visible recovery>
Target platforms: <windows | macos | linux>
Target path: fixtures/community/<package_id>/1.0.0.jfx

Context files to read first:
- packages/jfx-lang/src/schema/jfx-package.schema.json
- packages/jfx-lang/src/operations/index.ts (and the relevant op files in packages/jfx-lang/src/operations/)
- packages/jfx-lang/src/validator.ts
- packages/jfx-lang/src/dry-run.ts
- docs/public/CATALOG_LICENSE_POLICY.md

Hard requirements:
1. Use ONLY the 52 typed JFX 1.0 operations (never shell commands, RUN_COMMAND, PowerShell, bash, or legacy `action`).
2. Set `metadata.license` to `"CC-BY-SA-4.0"`, `provenance.generated_by` to `"human"`, and keep `signatures` unsigned with ONLY the exact computed RFC 8785 `content_hash` (`sha256:...`).
3. Include real fault-targeted `diagnostics.detection_rules` (no literal tautologies like `true` or `1 == 1`).
4. Include non-empty restorative `rollback.steps` whenever mutating state (use safe `.jfx-bak` move/create/verify/cleanup for directory caches — never `BACKUP_FILE` on directories; use `pre_flight` `READ_REGISTRY ... → $prev_reg_value` + conditional restore for registry writes — never `DELETE_REGISTRY` on a `SET_REGISTRY` path).
5. Include non-trivial `verification.success_criteria` proving the original issue is resolved.
6. Run the 4-command validation loop below and fix every error until all checks pass with zero `noop` translations.
```

### 4-Command Self-Healing Validation Loop

Have your agent run these commands from the repository root (fixing any error and re-running until clean):

```sh
# 1. Persist RFC 8785 signatures.content_hash + run TS validatePackage + dryRunPackage on EVERY declared platform
pnpm --filter @justfixit/jfx-lang exec node --input-type=module -e '
import { readFileSync, writeFileSync } from "node:fs";
import { validatePackage, dryRunPackage, computeContentHash } from "./dist/index.js";
const pkgPath = process.argv[1];
const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
pkg.signatures = { content_hash: computeContentHash(pkg) };
writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
const val = validatePackage(pkg);
if (!val.valid) throw new Error(val.errors.map((e) => `[${e.path}] ${e.message}`).join("\n"));
for (const os of pkg.metadata.platform) {
  const plan = dryRunPackage(pkg, os);
  if (!plan.valid) throw new Error(`dryRunPackage failed on ${os}:\n${plan.validation_errors.join("\n")}`);
  if (
    plan.plan.some(
      (s) => s.platform_command.executable === "noop" && !["VERIFY", "IF", "END_IF"].includes(s.operation_name),
    )
  ) {
    throw new Error(`Untranslated noop step on ${os}`);
  }
}
console.log("TS validatePackage + dryRunPackage PASS:", pkg.package_id, pkg.signatures.content_hash);
' "$PWD/fixtures/community/<package_id>/1.0.0.jfx"

# 2. CLI dry-run + schema + content_hash + platform translation plan (inspect output: zero unexpected `noop` steps)
pnpm --filter @justfixit/jfx-lang cli --dry-run "$PWD/fixtures/community/<package_id>/1.0.0.jfx"

# 3. Package & interpreter test suite (when contributing to packages/jfx-lang)
pnpm --filter @justfixit/jfx-lang test

# 4. Rust cross-validator parity check (in a built justfixit-agent checkout; --unsigned required for draft packages)
cargo run --manifest-path packages/local-agent/Cargo.toml -p justfixit-jfx --bin jfx-validate -- --unsigned --dry-run fixtures/community/<package_id>/1.0.0.jfx
```

---

## 3. Chat UIs, Web Converter & MCP Server

### Prompt-Only Chat UIs (Claude.ai, ChatGPT, Local WebUIs)

Use `--print-prompt` to output the exact schema-constrained system and user prompts locally with **zero** network calls or API keys:

```sh
pnpm --filter @justfixit/jfx-lang cli draft \
  --print-prompt \
  --platform windows \
  --id com.community.bluetooth-reset \
  --symptom "Bluetooth adapter disappears after sleep"
```

Paste the printed prompt into any chat model, save the returned JSON, recompute `signatures.content_hash`, and verify it with Step 1–4 above before opening a PR.

### Browser Converter (`justfixit.ai/convert`)

For quick one-off conversion of PowerShell or Bash troubleshooting scripts into JFX 1.0 drafts directly in the browser, use [`https://justfixit.ai/convert`](https://justfixit.ai/convert) (powered by `@justfixit/jfx-lang/browser`, computing RFC 8785 SHA-256 `content_hash` locally). Any blocked/untranslated lines stay explicitly flagged so incomplete conversions cannot be submitted as complete fixes.

### What `@justfixit/mcp-server` Does in AI Workflows

`@justfixit/mcp-server` exposes six MCP tools to AI clients (Claude Desktop, Cursor, custom MCP hosts) connected to your configured Repair API or `@justfixit/cloud-ce` server (`JUSTFIXIT_API_URL`):

| MCP Tool | Purpose |
| :--- | :--- |
| `justfixit_diagnose` | Analyze a structured system state snapshot and return matched problem IDs |
| `justfixit_search` | Search existing repository JFX packages by keyword or description |
| `justfixit_get_fix` | Fetch a candidate JFX package with risk score and alternatives |
| `justfixit_execute_fix` | Forward a human-consented approval request (over stdio, interactive MCP elicitation is mandatory; over Streamable HTTP, server-verified out-of-band approval is required) |
| `justfixit_report_outcome` | Submit anonymized execution outcomes |
| `justfixit_get_system_health` | Read health score and key metrics |

**Boundary note:** `@justfixit/mcp-server` is a discovery, diagnosis, and consent-forwarding integration — it does **not** author `.jfx` files directly, verify JFX cryptographic signatures locally, create snapshots, or bypass human consent.

---

## 4. Batch Component Authoring

When creating organized multi-package catalog components (for example in a full catalog repository workspace), follow these strict component structure, licensing, and validator invariants so every package passes automated admission gates cleanly.

### Directory Layout

```text
<components-dir>/
└── <component-name>/                 # lowercase [a-z0-9-], <= 63 chars
    ├── component.json                # component metadata + hold_signing flag
    ├── sources.json                  # 1:1 HTTPS provenance + license allowlist map
    ├── skipped.json                  # JSON array of excluded candidates (or [])
    └── packages/
        └── <package_id>/
            └── <version>.jfx         # e.g. 1.0.0.jfx (unsigned, CC-BY-SA-4.0)
```

### `component.json`, `sources.json` & `skipped.json` Rules

- **`component.json`:** Unknown top-level keys are rejected fail-closed. Must include explicit boolean `"hold_signing"` (`false` for ready components, `true` when intentionally held from signing), `"risk"` (`"safe"` | `"sensitive"` | `"destructive"`), `"default_enabled"` (`boolean`), `"platforms"` (subset of `["windows", "macos", "linux"]`), and `"consent_note"` (clear user disclosure when `sensitive` or non-trivial recovery applies). Every package's `metadata.risk_level` must be `<=` the component's `risk` (`safe` allows `low`; `sensitive` allows `low` or `medium`).
- **`sources.json`:** Every `<package_id>` under `packages/` must have a matching 1:1 entry with an `https://` documentation/source URL and a `"license"` strictly in the permissive catalog-compatible allowlist:
  - `CC-BY-SA-4.0`, `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `CC0-1.0`, `CC-BY-4.0`, `Vendor-Docs`
  - **Zero GPL / LGPL / AGPL / proprietary licenses allowed.**
  - Every catalog `.jfx` file itself declares `"metadata.license": "CC-BY-SA-4.0"`, omits signed `signatures` fields (keep computed `content_hash`), and sets honest `provenance`.
- **`skipped.json`:** Records any researched candidate excluded during safety review (`[{ "package_id": "...", "reason": "..." }]`), or `[]` if none were skipped.
- **Zero duplicate `package_id`s** across existing structured catalogs and peer components.

### Safe JFX 1.0 Patterns for Automated & Agent Batch Authoring

1. **Directory caches (macOS / Linux / Windows):**
   - **Never** call `BACKUP_FILE` or `RESTORE_FILE` on directories (the native executor rejects directory backups).
   - Use atomic staging rotation:
     - `pre_flight`: `CHECK_PERMISSION '<dir>'` (`on_fail: "ABORT"`)
     - `execution.steps`: `DELETE_FILE '<dir>.jfx-bak'` (`on_fail: "CONTINUE"`) -> `MOVE_FILE '<dir>' '<dir>.jfx-bak'` (`on_fail: "ABORT"`) -> `CREATE_DIRECTORY '<dir>'` (`on_fail: "ROLLBACK"`) -> `VERIFY CHECK_PERMISSION '<dir>' == true ON_FAIL ROLLBACK` -> `DELETE_FILE '<dir>.jfx-bak'` (`on_fail: "LOG_WARNING"`)
     - `rollback.steps`: `IF CHECK_FILE exists '<dir>.jfx-bak' == true` -> `MOVE_FILE '<dir>.jfx-bak' '<dir>'` -> `END_IF`
     - `verification`: check `<dir>` exists **and** `<dir>.jfx-bak == false`.
2. **User-scoped Registry edits (`HKCU`):**
   - **Never** use `DELETE_REGISTRY` to roll back a `SET_REGISTRY` step on an existing key path (it destroys prior user settings if a value previously existed).
   - Capture prior state first:
     - `pre_flight`: `READ_REGISTRY '<path>' → $prev_reg_value` (`on_fail: "CONTINUE"`)
     - `execution.steps`: `SET_REGISTRY '<path>' '<REG_TYPE>' '<val>'` (`on_fail: "ROLLBACK"`) -> `VERIFY READ_REGISTRY '<path>' == '<val>' ON_FAIL ROLLBACK`
     - `rollback.steps`: `IF $prev_reg_value` -> `SET_REGISTRY '<path>' '<REG_TYPE>' '$prev_reg_value'` -> `END_IF`
3. **Windows Services (`sensitive`, `default_enabled: false`):**
   - Use `RESTART_SERVICE`, `START_SERVICE`, or `FLUSH_DNS` paired with `CHECK_SERVICE '<svc>' == 'running'`.
   - **Never** assert `CHECK_SERVICE ... == 'stopped'` as success for Windows service recovery, and **never** use `WAIT_FOR_PROCESS` inside `rollback.steps`.
4. **Hard bans enforced by catalog validators:**
   - Zero broad root directories (`~`, `~/Library`, `~/AppData`, `~/AppData/Local`, `/tmp`, `C:\`, etc.).
   - Zero standalone SQLite `-wal`, `-shm`, or `-journal` deletions while `.sqlite` / `.db` stays intact.
   - Zero `~/Library/Preferences/` mutations inside `safe` / `default_enabled: true` components.
   - Zero arbitrary shell (`RUN_COMMAND`, PowerShell, bash, cmd).

### Batch Validation Round-Trip

Run the strict admission and component validators (with the built Rust `jfx-validate` binary) before opening a batch PR:

```sh
# 1. Per-component strict no-baseline admission gate
node scripts/ci/check-catalog-quality.mjs \
  --dir <components-dir>/<component>/packages \
  --strict-no-baseline \
  --allow-unsigned \
  --require-jfx-lang

# 2. Full component cross-check + Rust validator + repo build/verify round-trip
node scripts/catalog/validate-components.mjs \
  --dir <components-dir> \
  --rust-validator /path/to/jfx-validate
```

---

## 5. Safety & Contribution Guardrails

| Guardrail | Enforcement |
| :--- | :--- |
| **Forged signature stripping** | `jfx draft` strips `vendor`, `platform`, `v2`, `v2_vendor` under `signatures` while preserving computed `content_hash` |
| **SSRF protection** | Custom `--endpoint` URLs require `https://` off-loopback, disallow redirects (`redirect: "error"`), reject userinfo, and block link-local / cloud metadata IPs |
| **Secret safety** | API keys come only from environment variables — never CLI arguments, committed `.env` files, or Git trailers |
| **Symlink safety** | `--out`, `--out-dir`, and `--symptom-file` refuse symlink paths |
| **Constrained vocabulary** | Zero shell commands allowed; every step uses one of the 52 typed JFX 1.0 operations |
| **Submission & DCO** | Place single community packages under `fixtures/community/<package_id>/<version>.jfx`, commit with `git commit -s` ([DCO 1.1](CONTRIBUTING.md#developer-certificate-of-origin-dco)), and open a fork PR. Automated agent reviews are advisory only — human maintainers perform security review and official signing |

## See Also

- [Develop a JFX Package](DEVELOP_JFX.md) — language schema, dry-run inspection, and validation reference
- [Catalog License Policy](CATALOG_LICENSE_POLICY.md) — Apache-2.0 vs. CC BY-SA 4.0 and D1 allowlist rules
- [Contributing Guide](CONTRIBUTING.md) — contributor quality bar, DCO 1.1 sign-off, and test requirements
- [Community Catalog Taps](COMMUNITY_TAPS.md) — distribute your own team/community catalogs independently
- [Ephemeral Sandbox PR Test Runners Roadmap](SANDBOX_PR_RUNNERS_ROADMAP.md) — future cross-OS VM testing for community PRs

## License

Apache License 2.0 (CLIs, tools, schemas, and documentation) · CC BY-SA 4.0 (accepted community JFX fix packages).
