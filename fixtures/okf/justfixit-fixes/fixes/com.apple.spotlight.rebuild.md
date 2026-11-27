---
type: FixPackage
title: Rebuild Spotlight Index
description: Rebuilds the macOS Spotlight search index to resolve incomplete results, missing files, stale data, or high CPU from mds/mdworker.
resource: "jfx://com.apple.spotlight.rebuild@1.0.0"
tags:
  - spotlight
  - search
  - index
  - rebuild
  - mds
  - mdworker
  - macos
  - performance
timestamp: "2026-06-16T00:00:00Z"
# --- producer extension keys (JFX projection; consumers must tolerate unknown keys) ---
jfx_package_id: com.apple.spotlight.rebuild
jfx_version: "1.0"
package_version: "1.0.0"
jfx_content_hash: "sha256:3d55c215b75331885cfab35f47adb7c69d601793ae20cffca0ff762d3f506f46"
jfx_signature_format: ed25519
jfx_source: "fixtures/packages/com.apple.spotlight.rebuild.json"
platform:
  - macos
category: performance
risk_level: low
requires_reboot: false
estimated_time_minutes: 5
trust_tier: vendor
---

# Rebuild Spotlight Index

> **This document is knowledge, not the executable.** The authoritative, runnable artifact is the
> **signed JFX package** identified by `resource` (`jfx://com.apple.spotlight.rebuild@1.0.0`) and
> pinned by `jfx_content_hash`. A consumer that wants to *run* this fix must fetch that JFX package
> and execute it through a JFX runtime, which enforces signature verification, the operation
> whitelist, and rollback. The prose below is a faithful summary derived from that package — it is
> not itself a safe-to-execute script.

Rebuilds the macOS Spotlight search index by disabling indexing, deleting the existing index files,
and triggering a fresh re-index. Re-indexing runs in the background and may take several hours
depending on disk size.

## When this applies

This fix is a candidate when **any** of the following is true (JFX `diagnostics`, `applies_when: ANY`):

- The `mds` process is running.
- The `/.Spotlight-V100` index directory exists.

Typical symptoms: Spotlight returns incomplete results, fails to find known files, shows outdated
information, or `mds`/`mdworker` cause sustained high CPU.

## Prerequisites

- macOS version in: `macos-12`, `macos-13`, `macos-14`, `macos-15`.
- At least ~5 GB free disk space on `/`.

## What it does (execution summary)

Derived from the JFX `execution` block. The authoritative ordered, typed operations live in the
signed package; this is a human/agent-readable summary:

1. Disable Spotlight indexing on the root volume (`mdutil -i off /`).
2. Erase and rebuild the index store (`mdutil -E /`), then delete leftover `/.Spotlight-V100/*` files.
3. Re-enable indexing (`mdutil -i on /`) and confirm the `mds` process is running again.

All filesystem/system operations come from the JFX operation whitelist (`mdutil` is a whitelisted
system tool); free-form shell is not possible. Steps that matter abort-and-roll-back on failure.

## How it undoes itself (rollback)

If a step fails, the JFX runtime executes the package's `rollback` block in reverse: re-enable
Spotlight indexing (`mdutil -i on /`). Spotlight rebuilding is inherently low-risk and
non-destructive to user data, which is why `risk_level` is `low`.

## How to confirm it worked

Success criteria (JFX `verification`, ~10 min window):

- The `mds` process is running.
- The `mdworker` process is running.

Search quality improves progressively as background re-indexing completes.

## Integrity & provenance

- The runnable artifact is signed (Ed25519) and its body is bound by an RFC 8785 canonical
  SHA-256 content hash: `sha256:3d55c215b75331885cfab35f47adb7c69d601793ae20cffca0ff762d3f506f46`.
- OKF itself provides no cryptographic guarantee — verify the fetched JFX package's
  `signatures.content_hash` equals the `jfx_content_hash` above, then let the JFX runtime perform
  signature verification before execution. See `docs/architecture/SIGNATURE_CONTRACT.md`.
