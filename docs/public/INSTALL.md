# Install JustFixIt

## Choose the right path

| Goal | Current path |
| --- | --- |
| Use a public desktop installer | Pending an approved GitHub release and tested platform matrix |
| Preview a JFX plan without changing the machine | Follow [source setup](SETUP.md), then [the user guide](USER_GUIDE.md) |
| Develop JFX/packages/adapters | Follow [source setup](SETUP.md) and [JFX development](DEVELOP_JFX.md) |
| Run a full independent backend/lab | Still a release gate; use only configurations with explicit evidence and independently owned credentials |

A GitHub source ZIP, private staging build, or globally installed package name is
not proof of a supported installer. Current workspace packages are private; this
guide does not advertise an unverified `npm install -g` command.

## When an approved installer is published

1. Open the release page linked from the approved public root README. Confirm the
   project owner and release tag. Choose the artifact matching your OS and CPU.
2. Read the supported-platform/known-limitations table and the release's backup,
   permissions, data/network and cost notes before installing.
3. Verify the downloaded artifact against the release's checksum and applicable
   signature/notarization instructions. Use the published verification identity;
   a checksum alone does not establish who produced the file.
4. Follow that artifact's platform-specific installation instructions. Configure
   the community mode and review any optional independently owned inference setup.
5. Run the documented diagnostic/preview smoke test first. Confirm where data goes
   and what will change before authorizing a repair.

Maintainers must supply actual download URLs, filenames, verification commands,
minimum OS versions and screenshots for each tested platform before this section
becomes a release installation procedure. No installer or verification identity
has been invented here.

## Updates, uninstall and recovery

Use the instructions shipped with the same distribution. A community fork must
not silently use the official updater/catalog/signing identity. Before release,
maintainers must verify upgrade/downgrade, application removal, background-service
removal, data retention/export and recovery after failed repair. Uninstalling the
app does not prove changes made by a repair were reversed.

Until those artifacts and evidence exist, the safe documented entry point is the
[source-only read-only preview](SETUP.md). It needs no JustFixIt subscription,
maintainer credential, provider API key or worker-farm node.
