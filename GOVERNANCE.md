# Governance

`JustFixIt-AI/justfixit-agent` is developed openly under the
[Apache-2.0](LICENSE) license (with JFX catalog data under
[CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0)).

## Decision Making & Changes

1. **Pull requests required:** All changes to `main` enter through public pull
   requests with passing CI checks on Linux, macOS, and Windows.
2. **Developer Certificate of Origin (DCO):** Every commit must include a
   `Signed-off-by:` trailer (`git commit -s`).
3. **Code review:** Maintainers listed in [MAINTAINERS.md](MAINTAINERS.md)
   review pull requests for correctness, safety invariants, and zero-shell
   compliance before merging.
4. **Security-sensitive paths:** Changes touching cryptographic signature
   verification, trust anchors, command allowlists, denied-path enforcement,
   elevated execution, or release workflows require explicit maintainer review.

## Organization

The project lives in the [`JustFixIt-AI`](https://github.com/JustFixIt-AI)
GitHub organization. JustFixIt is owned by **Savy Advisors LLC**, operated by
its lead maintainer, Scott Carlson (see [MAINTAINERS.md](MAINTAINERS.md)).
Windows releases are signed under the publisher name Savy Advisors LLC and macOS
releases under JustFixIt.AI LLC, a separate legal entity connected to the project (see
[docs/public/RELEASE_SIGNING.md](docs/public/RELEASE_SIGNING.md)).

## Release Process

1. Releases are cut from reviewed commits on `main` via protected `v*` tags.
2. [`.github/workflows/release.yml`](.github/workflows/release.yml) builds all
   platform artifacts exclusively on GitHub-hosted runners, generates
   `SHA256SUMS.txt`, and attaches SLSA provenance via
   `actions/attest-build-provenance`.
3. Code signing for official releases follows
   [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md); operational details are in
   [docs/public/RELEASE_SIGNING.md](docs/public/RELEASE_SIGNING.md).
4. Legacy releases with known security defects are removed or clearly
   superseded; security advisories are published through GitHub Security
   Advisories and [SECURITY.md](SECURITY.md).

## Code of Conduct & Legal

- Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Trademarks are governed by [TRADEMARKS.md](TRADEMARKS.md).
- Public Terms of Service and Privacy Policy are published at
  [legal.justfixit.ai](https://legal.justfixit.ai).
