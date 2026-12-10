# Security Policy

## Reporting a Vulnerability

We take security seriously. If you discover a security vulnerability in any
JustFixIt.AI open-source repository (`justfixit-agent`, `justfixit-jfx`,
`justfixit-mcp`, `justfixit-cloud-ce`), please report it privately using one of
the two channels below instead of opening a public issue:

1. **GitHub Private Vulnerability Reporting (preferred):** Open the repository's
   **Security** tab on GitHub and click **Report a vulnerability** (for example,
   `https://github.com/JustFixIt-AI/<repo>/security/advisories/new`).
2. **Email:** Send an encrypted or plain-text report to
   **[security@justfixit.ai](mailto:security@justfixit.ai)**, monitored by the
   JustFixIt.AI LLC maintainers.

**Do NOT open public GitHub issues, pull requests, or discussions for
unpatched security vulnerabilities.** Public disclosure before a fix is
available puts users at risk.

### What to Include

- A clear description of the vulnerability and its potential impact
- Affected repository, component(s), and version or commit SHA
- Minimal steps to reproduce or a proof-of-concept
- Your contact information for coordinated follow-up (and whether you would
  like credit in release notes)

### Response Timeline

- **Initial acknowledgment:** within 72 hours
- **Triage & fix development:** prioritized by severity (P0/Critical first)
- **Coordinated disclosure:** 90 days from initial report, or earlier once a
  patched release is published

## Supported Versions

JustFixIt.AI open-source repositories are in active `0.x` development. Security
fixes are delivered on `main` and the latest tagged preview release.

| Version | Status |
| --- | --- |
| Latest `0.x` / `main` | Supported |
| Superseded `0.x` tags | Upgrade to latest |

Once a repository reaches `1.0`, we will maintain a rolling support window of
the current and previous major release.

## In-Scope Security Boundaries

We prioritize vulnerabilities that weaken or bypass these core invariants:

- **JFX language parser & validator (`@justfixit/jfx-lang`, `justfixit-jfx`)** —
  zero-shell vocabulary enforcement, argument/path allowlists, schema checks,
  and canonical hashing
- **Cryptographic signing & verification (`@justfixit/signing`, `justfixit-jfx`)** —
  Ed25519 v1 and Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384` / `SHA-384`)
  verification, domain separation, and anti-downgrade / key-rotation guards
- **Local agent & privilege boundaries (`justfixit-agent`, `justfixit-desktop`)** —
  privilege escalation, IPC caller validation, command/unit denylists, pre-fix
  snapshots, rollback integrity, and `local_only` zero-egress enforcement
- **MCP server (`@justfixit/mcp-server`)** — inbound HTTP authentication,
  Host/Origin validation, SSRF allowlists, and fail-closed human consent gating
- **Cloud Community Edition & SDKs (`@justfixit/cloud-ce`, `@justfixit/sdk`)** —
  Bearer authentication, HMAC-SHA384 confirmation tokens, catalog signature
  verification, loopback defaults, and IoT consent/snapshot/mDNS protections

## Out-of-Scope

The following do not qualify for security SLA response:

- Social engineering or compromise of user-managed credentials/API keys
- Physical attacks on user hardware
- Vulnerabilities in third-party services or integrations outside JustFixIt.AI
- Theoretical denial-of-service reports without a concrete bypass of documented
  bounds or rate limits

## Security Architecture Summary

- **Zero-shell 52-operation JFX DSL:** Fixes compile to a constrained typed
  operation vocabulary rather than arbitrary AI-generated shell scripts.
- **Cryptographic verification:** Packages, catalogs, and signature packs use
  RFC 8785 canonical JSON with Ed25519 v1 and Hybrid PQC v2 (`ML-DSA-87 +
  ECDSA P-384` / `SHA-384`) verification.
- **Pre-fix snapshots & rollback:** Mutating operations are paired with OS
  snapshots (Windows VSS/System Restore, macOS APFS, Linux LVM/Btrfs) and
  package rollback steps.
- **Fail-closed consent & local-only mode:** Background auto-fix defaults to
  **OFF**, mutating execution requires explicit local user consent, and
  `JUSTFIXIT_LOCAL_ONLY=1` enforces zero outbound network egress.

For published Terms of Service, Privacy Policy, and Legal FAQ, see
[legal.justfixit.ai](https://legal.justfixit.ai).

## Recognition

With your permission, we credit researchers who responsibly disclose valid
vulnerabilities in our release notes and `CHANGELOG.md`.

## Security Questions

For general security questions that are not vulnerability reports, email
[security@justfixit.ai](mailto:security@justfixit.ai).
