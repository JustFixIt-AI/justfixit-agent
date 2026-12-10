# Running JustFixIt and who pays

These are pre-release guides. Source preview works within the recorded build
limits; a complete public self-hosted middleware deployment and a public shared
AI service are not yet provided. See [release status](RELEASE_STATUS.md).

## Choose a starting point

| Goal | What to do | What you pay for |
| --- | --- | --- |
| Build / preview | Follow [SETUP](SETUP.md), then the explicit `--dry-run` example. Check your OS's verified/unverified rows | Your computer, power, storage and dependency downloads. No paid inference key is needed for that preview |
| Develop a JFX | Follow [DEVELOP_JFX](DEVELOP_JFX.md) and [CONTRIBUTING](CONTRIBUTING.md). Keep execution authorization separate from authoring | Your development resources and any AI coding tools you choose. A donation or official signing key is not required |
| Install and repair | Use [INSTALL](INSTALL.md) only when an approved artifact and release evidence are available; read [USER_GUIDE](USER_GUIDE.md) | Your machine and backup/recovery capacity; any selected service/inference charges must be explicit |
| Operate your own lab/company service | Obtain rights to every server/dependency and configure your own infrastructure, trust, identities and payer | Your hardware/cloud/network, storage/backups, operations and your provider or company account |
| Use a future shared service | Check the operator's published availability, budget/quota and terms | Whatever the approved service terms say; a funded allowance is a limited subsidy, not unlimited free AI |

Open-source licensing removes neither resource costs nor the need to fund a service.
A local model uses hardware, electricity, memory and disk even when no API provider
charges per token. Donated credits are still someone else's funded resource and can
expire. Building source, using your company's keys and donating all have different
payer consequences.

## What can be launched today?

The documented source path builds selected components and previews a read-only
plan. Some OS/component combinations remain unverified. There is no validated
public installer linked here yet. The JFX CLI defaults to dry-run preview; real
execution requires explicit `--execute`, a valid signature, and interactive
confirmation. A preview or local signature is not certification, consent or
proof that repair/restore succeeds.

The public client/JFX/signing components are an open core. Hosted repair intelligence,
curation and platform services are separate proprietary components today. Having
public client code does not give you the private server source or permission to
redistribute it. Some dependencies/assets still need clearance before the curated
public release. The middleware must be explicitly licensed/provided, or replaced
with an independently owned compatible implementation, before a full self-hosted
launch can be promised.

## Checklist for an independent operator

Before exposing a service, you need all of the following, with your own owners:

1. A rights-cleared implementation and the toolchain/node capacity for the workload.
   Use disposable lab machines and tested backups before evaluating native repairs.
2. Your own identity issuer, tenant authorization, API access, persistent data,
   catalog and trusted keys. An official maintainer credential is not a setup step.
3. Explicit API/catalog/manifest/update/auth/reporting origins, TLS and egress policy.
   Replacing one URL does not configure the entire application.
4. A model choice and named payer for inference **and embeddings**. The existing
   community inference library is disabled by default, with explicit loopback Ollama
   as its narrow local option; it is not a complete application-wide community mode.
   Arbitrary company gateways need the remaining integration/transport work.
5. Metering, retained usage, hard admission, quotas/concurrency and a tested response
   to exhausted funds/credentials. An alert or an estimate is not an actual total
   charge cap; cloud and provider limit coverage must be checked.
6. Your own reporting destinations or individually verified opt-outs, retention,
   restore, monitoring and an accountable operations/support person.
7. Evidence that your actual install, restart, network-denial, paid-work denial and
   restore paths behave as intended on each supported OS.

This checklist describes requirements. It is not a claim they are all implemented.
The current root Compose file is not a verified full-stack launch recipe: service
origin/port and emulator wiring need work. API startup failure no longer selects a
simulated fallback, but successful startup does not prove provider availability or
durable stores. Do not expose a development/in-memory service as production.

## Own credits, company credits and project subsidies

Using your own provider account means you or your company pays that provider. The
service still has middleware/identity/storage/reporting costs, and any separate
embedding or tool path also needs a payer. A company chat subscription must not be
assumed to include API entitlement; confirm the exact authorized billing product,
models, limits and data policy. A cloud credit for one provider is not money usable
at every other vendor.

The planned project separation is:

- **User/company inference:** explicitly authorized provider/gateway or owned local
  hardware; no silent fallback to a maintainer or another tenant's account.
- **Shared middleware:** a disclosed operating budget supported by sponsors/donors
  or approved service revenue. BYOK does not erase that budget.
- **Optional sponsored AI:** a separately funded, metered and bounded allowance.
  Funding exhaustion should decline new subsidized work rather than secretly bill
  a founder. Complete recovery and security obligations need their own reserve.
- **Development/review:** maintainer or contributor tooling credits/time are accounted
  for separately; calling the project open source does not make this work free.

These are intended boundaries with remaining implementation work. They are not
current unlimited service promises or a guarantee of zero-egress/zero-charge behavior.
The official API does not currently issue public community access through these guides.

## Funding and contributions

The funding approach being evaluated is recurring sponsorship/donations for shared
operations, time-bounded grants for eligible public engineering/security work, and
an optional separate inference pool. Recipient, fiscal-host eligibility/fees,
approved budget, collection method and service terms still need approval. There is
no donation checkout or sponsor entitlement created by this document.

A transparent budget should show cash, expiring restricted credits, donated hardware
and time, actual service bills, maintenance coverage and runway. Restricted funds
must be used for their agreed public/private scope. Do not assume a donation is
charitable or tax-deductible without the recipient's confirmed terms.

The maintainer worker farm is private, is not available to community users, and is
not a supported self-hosted dependency. Private pre-release lab QA remains a
maintainer responsibility; it is not access included with a donation.
You can contribute documentation, reproducible reports, JFXs and code without
paying or granting access to your personal/company provider account.
