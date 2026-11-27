---
okf_version: "0.1"
type: KnowledgeBundle
title: justfixit.ai Certified Fixes
description: Portable, agent-consumable knowledge for justfixit.ai certified computer-repair fixes; each concept references a signed JFX package.
tags:
  - justfixit
  - computer-repair
  - fixes
timestamp: "2026-06-16T00:00:00Z"
---

# justfixit.ai Certified Fixes (OKF bundle)

This is an [Open Knowledge Format](https://github.com/GoogleCloudPlatform/knowledge-catalog/tree/main/okf)
v0.1 bundle exposing the **knowledge layer** of justfixit.ai's certified fixes so that any AI agent
can discover *what a problem is, when a fix applies, and what it does* — in plain Markdown, no SDK.

> **Execution is NOT in this bundle.** Each concept here is *derived from* an authoritative,
> cryptographically signed **JFX package**. The OKF document tells an agent what the fix is and
> when it applies; the **signed JFX package is the only executable artifact**. Concepts link to
> their JFX package via the `resource` frontmatter key and pin its `jfx_content_hash`.

See the architecture decision: `docs/architecture/adr/0002-okf-knowledge-layer-mapping.md`.

## Concepts

- [fixes/com.apple.spotlight.rebuild](fixes/com.apple.spotlight.rebuild.md) — Rebuild the macOS Spotlight search index
