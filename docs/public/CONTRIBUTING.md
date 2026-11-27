# Contribute to the community source

The public GitHub contribution flow is being prepared. During current preparation,
maintainers work in GitLab branches/MRs. After cutover, the public root README must
identify the actual GitHub repository and issue/PR intake. Contributors never
need a maintainer credential, the private vault, the maintainers' worker farm or a
signing key to submit a patch.

## Start with an issue

Before implementation, find the issue/bug covering the problem or create one with
reproduction, impact, intended scope and acceptance proof. Check ownership and
coordinate before taking claimed work. Keep proposals and unresolved architecture
choices separate from implemented fixes. A prepared writeup is not a filed issue.

For the current maintainer workflow, use GitLab ownership/status labels and a
scope note. The future public workflow should use the published tracker, then a
fork/branch/PR. Maintainers must document that cutover rather than requiring public
contributors to obtain private GitLab access. Changes merge only after review by a
maintainer; automated maintainer agents may merge only after a dual review
(best-practice review plus an independent challenge) pinned to the reviewed head commit.

## Choose a contribution path

| Contribution | Include in the patch |
| --- | --- |
| Bug fix | Minimal reproducer, regression proof, relevant tests/build/lint, CHANGELOG and affected docs |
| JFX package | [Authoring workflow](DEVELOP_JFX.md), applicability/risk/recovery design, safe preview/tests and provenance; certification remains a separate review |
| Agent/MCP/SDK adapter | Versioned request/response contract, auth/origin/error handling, signature/consent/restore invariants and recorded/mock protocol tests |
| AI provider | Explicit endpoint/model/credential ownership, streaming/timeouts/cancellation/usage behavior, payer/egress policy and no-paid-account tests |
| Documentation | Commands checked against a clean source revision/toolchain, links/examples that run, and explicit implemented/planned/historical labels |
| Platform support | Evidence for diagnosis, execution, snapshot and restoration on the actual platform; do not claim support from translation tests alone |

## Work and submit

1. Follow [source setup](SETUP.md). Use an isolated branch/worktree and preserve
   other contributors' uncommitted work.
2. Make one coherent change. Never commit real credentials, private data or a
   development private key. Use independently generated test fixtures with clear
   provenance/redistribution rights.
3. Run meaningful local checks (see [source setup](SETUP.md)). The maintainers'
   worker farm and hardware labs are not available to contributors; public CI and
   your local tests cover contributions, and the maintainers' farm/lab QA gates remain
   private pre-release checks. Keep Vitest in run mode with `--pool=forks` and
   clean up owned test servers/processes. No paid AI account should be required
   for ordinary contribution tests. Real paid canaries need an approved separate path.
4. Update CHANGELOG and current docs. Record exact commands, source revision,
   results, limitations and any untested platforms/behaviors. Do not describe a
   draft, mock or partial patch as a complete release gate.
5. Open the MR/PR referencing the actual issue. Explain the trigger, changed
   behavior, tests and material risks. Hand off for independent review; retain
   remaining broad issue scope and keep it open until merge/required QA.

## Developer Certificate of Origin (DCO)

Every commit in a pull request requires a [DCO 1.1](https://developercertificate.org/)
sign-off. By signing off, you certify that you wrote the change or otherwise
have the right to submit it under the project's open-source license.

This is a rights-to-submit certification in the commit message, not a
cryptographic package signature. It requires no maintainer signing key.

Use your real name and an email address where you can be reached. Add your
sign-off when committing with `git commit -s` (or `--signoff`):

```text
Signed-off-by: Your Name <you@example.com>
```

Keep existing contributors' sign-offs when submitting their work and add your
own. Maintainers check every commit for this certification during review;
automated checking is not yet provided. Never add someone else's certification
without their authorization.

**TODO (maintainers):** add CODEOWNERS and the public pull-request CI workflow.

## Keep review reproducible

Put substantive analysis/decisions and resumable progress in the repository or
linked tracker/review record. Chat and temporary files alone are not a handoff.
Record the implementation commit and reviewer findings. Do not assume source
visibility, signature validity or an LLM opinion establishes certification.

The public export still needs coherent root README/CONTRIBUTING/SECURITY, agreed
license/notice terms, real security-reporting contact, code ownership and review
policy. Those are publication gates, not silently satisfied by this draft guide.
