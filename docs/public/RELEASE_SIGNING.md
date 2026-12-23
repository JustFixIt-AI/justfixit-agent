# Release signing guide (for maintainers and contributors)

How official `justfixit-agent` release artifacts are signed, who operates the
project, and what to check when something breaks. User-facing policy lives in
[CODE_SIGNING_POLICY.md](../../CODE_SIGNING_POLICY.md).

## Who runs this

- **GitHub organization:** [`JustFixIt-AI`](https://github.com/JustFixIt-AI). It
  hosts the canonical public repositories (`justfixit-agent`, `justfixit-jfx`,
  `justfixit-mcp`, `justfixit-cloud-ce`) and the org `.github` templates.
- **Operator and release approver:** Scott Carlson
  ([@IAmScottCarlson](https://github.com/IAmScottCarlson)), the lead maintainer.
  He is the only required reviewer on the protected `release` environment, so no
  signing request runs without his approval.
- **Windows publisher name:** Windows shows **Savy Advisors LLC** as the
  publisher of signed installers. That is the organization whose identity
  Microsoft verified for the signing certificate; it is operated by the same
  maintainer. The product name (JustFixIt) and the signing publisher name are
  intentionally different, so do not treat the mismatch as tampering.
- **Contact:** security reports to `security@justfixit.ai` (see
  [SECURITY.md](../../SECURITY.md)); legal and privacy at
  [legal.justfixit.ai](https://legal.justfixit.ai).

## How each platform is signed

| Platform | Mechanism | Status |
| --- | --- | --- |
| Windows (`.exe`, `.msi`) | Microsoft **Artifact Signing** (formerly Trusted Signing), certificate profile `justfixit-public-trust`, RFC 3161 timestamp | Active on `v*.*.*` tags |
| macOS (`.dmg`, `.pkg`, app) | Apple Developer ID, notarized | Activates when Apple secrets are added to the `release` environment |
| Linux | No code signing; verify `SHA256SUMS.txt` and GitHub artifact attestations | Active |

Every release also publishes `SHA256SUMS.txt` and SLSA build provenance.

## Windows signing flow

1. `build-windows` builds unsigned artifacts on a GitHub-hosted runner and
   uploads them as `windows-unsigned`.
2. `sign-windows` runs **only for `v*.*.*` tags**, inside the `release`
   environment (maintainer approval required):
   1. downloads `windows-unsigned`;
   2. `azure/login` exchanges the job's GitHub OIDC token for an Azure token. No
      client secret exists anywhere;
   3. `azure/artifact-signing-action` signs every `.exe` and `.msi` and adds an
      RFC 3161 timestamp;
   4. a verification step fails the job unless every file is `Valid`, has a
      timestamp, and is signed by `O=Savy Advisors LLC`;
   5. uploads `windows-signed`.
3. `package-and-attest` publishes `windows-signed`. Any run that publishes a
   release requires signed Windows files and fails otherwise. Dry-run
   dispatches (`publish_release: false`) skip signing and publish nothing.

**Current limitation:** signing happens after the build, so the outer installers
and the standalone agent `.exe` are signed, but executables embedded inside the
NSIS/MSI packages (the desktop app and bundled agent) are not individually
signed. Closing this needs Tauri's `bundle.windows.signCommand` with an Azure
login inside the build job; it is a tracked follow-up.

Certificates are short-lived (about 3 days) and issued automatically per
signing run. Never pin a certificate thumbprint. The timestamp keeps older
signatures valid after the certificate expires.

## One-time configuration (already done)

- Azure Artifact Signing account `JustFixItAILLC`, certificate profile
  `justfixit-public-trust`, endpoint `https://eus.codesigning.azure.net/`.
  Organization identity validation passed 2026-08-21.
- Azure app registration `justfixit-ci-artifact-signing` holds the role
  *Artifact Signing Certificate Profile Signer*, scoped to the certificate
  profile only (not the account or subscription).
- Federated credential `gh-justfixit-agent-env-release` with subject
  `repo:JustFixIt-AI/justfixit-agent:environment:release`.
- `release` environment variables (identifiers, not secrets):
  `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`. The environment
  requires a reviewer and only allows `v*.*.*` tags.
- The org Actions allowlist must include `azure/login@*` and
  `azure/artifact-signing-action@*` (all actions are pinned by commit SHA).

## Verify a downloaded Windows build

```powershell
Get-AuthenticodeSignature .\JustFixIt-setup.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

Expect `Status: Valid` and a signer subject containing `O=Savy Advisors LLC`.
You can also check provenance with
`gh attestation verify <artifact> --repo JustFixIt-AI/justfixit-agent`.

## Troubleshooting

- **The job needs `environment: release`.** The federated credential matches the
  environment, not the branch. Removing that line silently removes the ability
  to sign (`AADSTS700213` / no matching federated identity).
- **`AADSTS700024` (client assertion expired).** The OIDC assertion lives about
  5 minutes. Keep `azure/login` immediately before the signing step.
- **Action blocked by org policy.** Add the pinned action to the org's allowed
  actions list; do not unpin it.
- **Signing only works from tags.** The environment policy rejects other refs.
  To test, push a pre-release tag such as `v0.3.2-beta`.
- **Fork builds are unsigned by design.** Forks have no secrets or environment
  access; they build unsigned binaries with the same workflow.
