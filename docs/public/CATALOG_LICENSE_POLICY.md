# Catalog & Contribution License Policy

This policy defines the exact license boundary between JustFixIt.AI open-source
code, published community JFX fix catalog packages, and reserved brand assets.

## License Matrix

| Artifact | License | SPDX Identifier | Canonical File |
| --- | --- | --- | --- |
| Source code, Rust crates, TypeScript/Python packages, schemas, docs, and repository test fixtures (`fixtures/`) | Apache License, Version 2.0 | `Apache-2.0` | [`LICENSE`](../../LICENSE) and [`NOTICE`](../../NOTICE) |
| Published community JFX fix catalog packages | Creative Commons Attribution-ShareAlike 4.0 International | `CC-BY-SA-4.0` | [`LICENSE-CC-BY-SA-4.0`](../../LICENSE-CC-BY-SA-4.0) |
| Brand names, logos, mascot icons, and installer artwork | Reserved (copyright & trademark — not open-source) | N/A | [`TRADEMARKS.md`](../../TRADEMARKS.md) and [`logo/ARTWORK-NOTICE.md`](../../logo/ARTWORK-NOTICE.md) |

Why two open licenses?

- **Apache-2.0 for code:** Gives developers, enterprises, and fork maintainers
  explicit patent and permissive code reuse rights across the local agent, JFX
  runtime, MCP server, SDKs, and self-hosted Cloud CE.
- **CC BY-SA 4.0 for the community fix catalog:** Ensures improvements and
  remixes of shared community repair playbooks flow back to the community under
  the same ShareAlike terms while allowing redistribution with attribution.

## Per-Package `metadata.license` Requirements

Every JFX package submitted to the repository or published in a catalog MUST
declare an explicit SPDX license identifier in `metadata.license`:

- **`CC-BY-SA-4.0`** — required for community JFX fix packages submitted for
  publication in the official JustFixIt fix catalog.
- **`Apache-2.0`** — permitted for minimal synthetic test fixtures under
  `fixtures/` and reference examples shipped alongside the Apache-2.0 source
  code.

Packages with missing, unrecognized, or incompatible `metadata.license` values
(for example proprietary or non-commercial-only terms) are rejected during
review. Contributors must also ensure any third-party remediation references or
reused assets are compatible with the declared license and properly attributed.

### Enforcement status

`metadata.license` is an optional field in the package schema. Both validators
(the TypeScript `jfx` CLI and the Rust `jfx-validate`) accept a package without
it and, when it is present, check only that it is an SPDX-style identifier
string. The requirement above is applied by reviewers at catalog admission; it
is not yet a validator gate, because packages signed before this field existed
do not declare it and cannot be changed without re-signing. Making the
validators reject a missing license is a pending maintainer decision.

## Developer Certificate of Origin (DCO 1.1) — No CLA Required

All open-source pull requests — for both Apache-2.0 source code and
CC BY-SA 4.0 JFX fix packages — use the
[Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/).
**No Contributor License Agreement (CLA) is required for open-source pull
requests.**

Sign off every commit with `git commit -s`:

```text
Signed-off-by: Your Name <you@example.com>
```

By adding a `Signed-off-by:` trailer, you certify under DCO 1.1 that you wrote
the contribution or have the right to submit it under the applicable license
declared above (`Apache-2.0` for code/docs/fixtures or `CC-BY-SA-4.0` for
community catalog JFX packages).

## DCO Sign-Off vs. Cryptographic Package Certification

- **DCO 1.1** is a contributor rights-to-submit certification in the Git commit
  message. It requires no signing keys or maintainer credentials.
- **Cryptographic package signing** (Ed25519 / Hybrid PQC v2) is a separate
  maintainer release gate performed only after code review and real-OS testing.
  Submit JFX packages unsigned (with `content_hash` only); never commit private
  signing keys or forge official signatures.

See also [CONTRIBUTING.md](CONTRIBUTING.md) and [DEVELOP_JFX.md](DEVELOP_JFX.md).
