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
- **Project owner:** **Savy Advisors LLC** owns JustFixIt, operated by the lead
  maintainer above. **JustFixIt.AI LLC** is a separate legal entity connected to
  the project.
- **Publisher names you will see:** Windows shows **Savy Advisors LLC** (the
  organization Microsoft verified for the signing certificate). macOS shows
  **JustFixIt.AI LLC** (Apple Developer ID team `WNHVSGPY9Q`). The product name
  and the publisher names intentionally differ, so do not treat a mismatch as
  tampering.
- **Contact:** security reports to `security@justfixit.ai` (see
  [SECURITY.md](../../SECURITY.md)); legal and privacy at
  [legal.justfixit.ai](https://legal.justfixit.ai).

## How each platform is signed

| Platform | Mechanism | Status |
| --- | --- | --- |
| Windows (`.exe`, `.msi`) | Microsoft **Artifact Signing** (formerly Trusted Signing), certificate profile `justfixit-public-trust`, RFC 3161 timestamp | Active on `v*.*.*` tags |
| macOS (`.app`, `.dmg`, standalone agent) | Apple Developer ID Application, hardened runtime, notarized and stapled | Active on `v*.*.*` tags |
| macOS helper installer (`.pkg`) | Not published: needs a postinstall redesign before it can ship (see below) | Withheld |
| Linux | No code signing; verify `SHA256SUMS.txt` and GitHub artifact attestations | Active |

Every release also publishes `SHA256SUMS.txt`, SLSA build provenance, and
Tauri v2 auto-updater metadata (`latest.json` plus minisign `.sig` files for
the post-notarization macOS `.app.tar.gz` and post-Authenticode Windows
`-setup.exe`).

## Desktop auto-updater signing flow (Tauri minisign)

Installed desktop apps poll `https://updates.justfixit.ai/latest.json`, which
proxies the newest GitHub Release containing a valid `latest.json` (falling back
to R2 if unreachable). The updater key (`TAURI_SIGNING_PRIVATE_KEY` in the
protected `release` environment, optional `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`)
is **distinct** from the Apple `.p12` and Azure Authenticode certificates:

1. `sign-macos` signs `JustFixIt-<version>-macos-arm64.app.tar.gz` **after**
   Developer ID signing, notarization, and stapling succeed.
2. `sign-windows` signs `JustFixIt_<version>_x64-setup.exe` **after** Azure
   Artifact Signing and Authenticode verification succeed.
3. Both signing jobs use the zero-dependency Node.js script
   `.github/scripts/tauri-updater-sign.mjs`, preserving the invariant that no
   project build code (`cargo`, `pnpm`, `npm`) runs inside `sign-*`. Each
   signature is immediately self-verified against `plugins.updater.pubkey` in
   `tauri.conf.json`.
4. `package-and-attest` runs `.github/scripts/generate-latest-json.mjs` to
   verify both platform signatures again and emit `latest.json` pointing to the
   GitHub Release asset URLs, before generating `SHA256SUMS.txt`, attesting
   provenance, and publishing the release.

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

## macOS signing flow

`build-macos` builds the app, DMG and agent **unsigned, with no secrets**.
`sign-macos` then runs only for `v*.*.*` tags in the `release` environment and
runs **no project build code** (no cargo, pnpm or build scripts), so build-time
code never sees the signing material. It imports the Developer ID Application
certificate into a temporary keychain (non-extractable key), signs the app and
the standalone agent (hardened runtime, timestamp), notarizes and staples the
app, builds, signs, notarizes and staples the DMG, and notarizes the agent. Every
notarization must return status `Accepted`. Verification pins the signing team
(`WNHVSGPY9Q`) with a `codesign` requirement and checks the hardened-runtime flag,
authority, stapling and Gatekeeper. The keychain and key files are deleted at the
end. Dry-run dispatches skip `sign-macos`.

The privileged helper `.pkg` is **not published**. Its postinstall copies the helper
from `/Applications` (admin-writable) into root-owned locations, so a local user
could swap the binary between install steps. It will ship only after the payload
installs directly to `/Library/PrivilegedHelperTools` and `/Library/LaunchDaemons`.
A Developer ID Installer certificate already exists for when it does
(`APPLE_INSTALLER_*` in the `release` environment, valid until 2028-01-22).

Both signing jobs first check out the tagged commit and refuse to sign unless it
is reachable from `main`.

Note: the signed DMG is a plain image (app plus an Applications link), not the
Tauri-styled layout, because it is rebuilt from the signed app.

Environment secrets: `APPLE_CERTIFICATE` (base64 `.p12`),
`APPLE_CERTIFICATE_PASSWORD`, `APPLE_API_KEY` (the App Store Connect `.p8`). Also
provisioned for later: `APPLE_INSTALLER_CERTIFICATE` and its password.
Environment variables: `APPLE_SIGNING_IDENTITY`, `APPLE_INSTALLER_IDENTITY`, `APPLE_API_KEY_ID`,
`APPLE_API_ISSUER`, `APPLE_TEAM_ID`. The source copies live in the maintainer's
secret manager, not in this repository.

Verify a download:

```bash
spctl --assess --type open --context context:primary-signature --verbose=4 JustFixIt.dmg
xcrun stapler validate JustFixIt.dmg
```

## Verify a downloaded Windows build

```powershell
Get-AuthenticodeSignature .\JustFixIt-setup.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

Expect `Status: Valid` and a signer subject containing `O=Savy Advisors LLC`.
You can also check provenance with
`gh attestation verify <artifact> --repo JustFixIt-AI/justfixit-agent`.

## Certificate lifetimes

- Developer ID Application (JustFixIt.AI LLC): valid until 2031-07-31.
- Developer ID Installer (JustFixIt.AI LLC): valid until **2028-01-22**; renew it
  before then and update `APPLE_INSTALLER_CERTIFICATE` and its password.
- Windows certificates are short-lived and issued per run (no renewal needed).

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

### Verifier strictness

`tauri-updater-sign.mjs verify` and `generate-latest-json.mjs` accept only prehashed (`ED`) minisign signatures, which is what the signer produces; legacy non-prehashed (`Ed`) signatures are rejected unless a caller opts in with `allowLegacy`. `sign` writes the `.sig` only after the signature verifies against the pubkey in `tauri.conf.json`. Secret-key scrypt parameters above 1 GiB of memory or 2^40 ops are rejected before any work is done. The publish step refuses to run without a non-empty `release-dist/latest.json`.
