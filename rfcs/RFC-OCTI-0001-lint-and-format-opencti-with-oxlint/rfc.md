---
id: RFC-OCTI-0001
type: rfc
template: rfc@5.9
title: "Lint and format OpenCTI with oxlint and oxfmt"
status: draft            # draft | review | last-call | approved | rejected | deferred | withdrawn | superseded
status_reason: null      # why it was rejected, deferred or withdrawn - required with those statuses (lint E140)
prd: PRD-0001             # parent PRD id - every feature has one, written before, with or after this RFC; null for a bug fix, which fills `fixes`
covers: []               # PRD requirements this RFC delivers, e.g. [PRD-0007/FR-001, PRD-0007/NFR-002]
fixes: []         # bug fix only: the issues or security advisories it fixes, or the guideline rule whose violation its checker reports, e.g. [OpenCTI-Platform/opencti#1234], [GDL-XTM-0001-R004]
responsible: ["@delemaf"]   # R - who writes and drives it, as @login: a RACI names people by their GitHub handle (FEP-0001 3.1, 3.2)
accountable: "@aHenryJard"     # A - one, @login: the Principal of its product, the VP Technology for the suite - never its responsible (FEP-0001 3.1)
architect: null          # the Principal assigned, @login: required for every RFC until the triage exists (FEP-0001 3.1)
approvers: []            # people, @login: a Principal, the PO for a user-facing change, the VP Technology when security_sensitive (FEP-0001 3.1)
consulted: []            # security, UX, other experts, each @login
informed: []
decision_by: null        # date by which the approvers are asked to decide
product: "OCTI"     # owning product (single owner, even for XTM changes)
impacted: []             # other products touched, each with its team's reviewer who approves - an Engineer, or its Principal when the triage proposes it (FEP-0001 3.1), e.g. ["OAEV: @jane-doe"]
repos: []                # code repositories this RFC changes, e.g. [OpenCTI-Platform/opencti]
baseline: {}             # the commit each repository was read at, quoted: {OpenCTI-Platform/opencti: "49581e0"}
user_facing: true
architecture_change: false   # true => at least one ADR in links.adrs
security_sensitive: false    # true for authentication, authorization, cryptography, secrets, tenant isolation, data export, a new external service, a certification's scope, CI's supply chain, or a high- or critical-impact risk left => the Principal and the VP Technology approve; the CISO too for the risk of a high- or critical-impact threat accepted (FEP-0001 3.1, 3.14)
urgent: false            # bug fix only: true for a vulnerability to fix within three days - exploited, total control, exposed or automatable (CISA BOD 26-04) - or a production incident - a customer's instance broken or degraded: no last-call; an incident's RFC is complete before the fix - the cause, the fix's technical choice, the reproducing test -, approved by the Principal or the on-call Engineer they name - a security-sensitive one by the Principal, the VP Technology and the CISO (FEP-0001 3.1, 3.13)
confidentiality: confidential   # RFCs carry dates and may name customers; they are never published (FR-058)
created: 2026-12-17
updated: 2026-12-17
prototype: null          # URL or path of the interactive prototype (required when user_facing)
feature_flags: []        # [{key: x, type: release|ops|experiment, default: false, owner: "@x", remove_by: 2027-01-31}]
commitment:              # set before review, which the approvers approve with the rest - an outcome date for a named availability milestone
  milestone: null        # e.g. ga | beta | ring-0 (see method/delivery.md)
  scope: []              # [saas, on-prem]
  date: null             # the date the committed audience runs it - the step Available (method/delivery.md)
  confidence: null       # low | medium | high
  history: []            # re-plans, reason and work left mandatory: [{recorded: date, from: date, to: date, reason: text, remaining: slices or tasks not done and who does them}]
delivery:                # written by hand until the Flow app derives each stage from its facts (method/delivery.md)
  stage: not-started     # not-started | building | merged (every slice merged) | released | available | ga
  maturity: null         # experiment | beta | limited | ga | deprecated | removed
  saas: {ring: null, since: null}
  on_prem: {version: null, since: null}
demos: []                # when the PRD asks for demos (FEP-0001 3.4): one every week or two, never more than two weeks apart, from
                         # the approval to the two weeks before commitment.date - [{date: 2026-11-04, shows: "what a user sees
                         # working", video: null}]; video: the Teams recording's link, committed within 2 business days of the demo (/flow:demo)
links:
  adrs: []
  fdrs: []               # the FDRs of the concepts it changes, updated in the pull request of its GA (lint E149)
  tmrs: []               # the TMRs whose assets, entry points, trust boundaries or data flows it changes, updated in the pull request of its GA (lint E154)
  issues: []             # the public tickets of a change other than a bug fix, which names its own in `fixes`; the ticket
                         # comes first and never names this RFC. Its pull requests cite it: the Flow app lists them (FEP-0001 3.1)
  amends: []             # delivered RFCs this one amends (FEP-0001 3.13)
  supersedes: null
  superseded_by: null
---

# RFC-OCTI-0001 — Lint and format OpenCTI with oxlint and oxfmt

<!-- flow:header -->
<!-- /flow:header -->

<!-- flow:toc -->
<!-- /flow:toc -->

<!-- guide: The header and the contents are generated: run `uv run plugin/scripts/flow_toc.py <this file>`.
     The RFC says HOW, precisely enough that an AI agent can implement it and a reviewer can
     verify it. It lives in the private central repository and names the code repositories it
     changes (`repos`). Link the PRD instead of restating it. No section is dropped: one the change
     does not need says "Not needed — <reason>", which commits the author. Mark unknowns with [NEEDS CLARIFICATION: question].
     Delete every guide comment before review. -->

## Summary

<!-- guide: One paragraph: what changes, for whom, the chosen approach, the commitment. -->

## Context and scope

<!-- guide: Parent PRD and the requirement ids covered (frontmatter `covers`). Technical goals and
     non-goals of THIS RFC. What is deferred to a later RFC. A covered requirement this RFC cannot
     satisfy as written is named here, with why and the amendment of the PRD it needs - never a silent
     departure (FEP-0001 3.1).
     A bug fix has no PRD: link the issues (`fixes`), then follow plugin/references/bug-assessment.md -
     the five facts the report gives (description, environment or version, steps, expected and actual
     output), completed when the report lacks one; the bug's criticality with its signals (FEP-0002 3.2;
     for a vulnerability, its CVSS 4.0, EPSS and KEV, and its SLA); whether it is a regression, with its evidence; and how disruptive the
     fix is in the stack. When the evidence is missing, write a marker and ask - never guess. -->

## User experience

<!-- guide: Required when user_facing. Link the demonstrator (frontmatter `prototype`): a usable,
     testable interface the approvers try against the PRD's use cases - required from review.
     Key flows per use case; empty / loading / error / no-permission states; accessibility; copy and its
     localization (strings extracted, languages). For APIs / connectors / CLI: developer experience and
     backward compatibility. -->

## Behavior specification

<!-- guide: Observable behavior as acceptance criteria with stable ids. EARS form:
     "WHEN <trigger>, THE <system> SHALL <response>" / WHILE / IF-THEN / WHERE. Include edge cases
     and failure paths. Each AC traces to a PRD requirement. A PRD requirement of parity with an existing
     behavior gets one AC per surface it covers, every surface of the cited behavior listed. -->

| ID | Acceptance criterion | Covers |
|---|---|---|
| AC-001 | WHEN {{trigger}}, THE {{system}} SHALL {{response}}. | {{PRD-0000/FR-001}} |

<!-- guide: Optional - invariants that must always hold (INV-001...), each mapped to a property-based test. -->

## Technical design

<!-- guide: First the current state the change starts from, at the commits of `baseline`: the files,
     types and conventions it touches, and the traps an implementer would fall into (a column without a
     constraint, a convention one component breaks) - cited, so that it can be checked with grep. Then
     the system context, components impacted per repository, sequences, data model, edge cases.
     Diagrams in Mermaid, each with an `accTitle:` and an `accDescr:` under its first line - what it
     shows, and what a reader who cannot see it learns from it (lint E169). Enough precision that two
     teams would build compatible parts. Names follow the PRD's glossary and the product's FDRs. -->

## Contracts and data

<!-- guide: GraphQL / REST / event / schema changes as machine-readable diffs committed with the RFC
     (or links to them). Versioning, deprecation, data retention. -->

## Alternatives, drawbacks and prior art

<!-- guide: At least two real options including "do nothing", compared on explicit criteria. Then the
     drawbacks of the chosen design ("why should we not do this?"), and the prior art: how another
     product of the suite already solves it first, then open source, standards and competitors. Then
     the recognized practices that apply to the design (catalog: plugin/references/practices.md):
     follow each, or say why not - comply or explain. Cite a source for each; outside searches use
     generic terms only. -->

| Prior art or practice | What it does or says | What we take | Where we differ, and why |
|---|---|---|---|
| {{a product of the suite, open source, a standard, a competitor, a practice}} | {{fact, with its source}} | {{what we reuse or follow}} | {{the departure and its reason, or —}} |

## Architecture decisions

<!-- guide: Guidelines applied, deviations and why. Every decision that changes a guideline (new
     dependency, datastore, protocol, public API, trust boundary, a deviation that should become the rule)
     links an ADR in links.adrs, which amends the guideline; a choice that changes none stays in
     Alternatives. Say which files fall
     under the Apache 2.0 or the Filigran Enterprise license header. Every new dependency states its
     license — one of the authorized licenses of GDL-XTM-0002 (suite/licenses.yaml) —, its compatibility with
     each edition, and its effect on the SBOM. A new dependency under any other license blocks the RFC,
     without exception (GDL-XTM-0002-R001): its implementation cannot start. -->

## Security and privacy

<!-- guide: The threats this change adds, changes or closes in its product's TMR (`links.tmrs`, FEP-0001 3.14):
     each threat of the TMR by its id (e.g. TMR-XHUB-0001/THR-007), or a new one with its category,
     entry point, asset, impact, likelihood, decision and residual risk; and the acceptance criterion or the
     test that verifies each mitigation. Or say why the change touches no asset, entry point, trust boundary
     or data flow.
     Then authentication and authorization, tenant isolation, data classification and retention, secrets,
     supply chain, audit logging.
     Certifications: is this a significant change for the scope of ISO 27001, SOC 2, SecNumCloud or
     FedRAMP (security impact analysis)? Set `security_sensitive` when the change touches authentication,
     authorization, cryptography, secrets, tenant isolation, data export, a new external service, a
     certification's scope, or a CI workflow's permissions, secrets, triggers or release steps, or when it
     leaves a risk of high or critical impact (FEP-0001 3.1, 3.14).
     This section is the Cyber Resilience Act technical documentation of the change: its cybersecurity
     risk assessment, its effect on the SBOM, the support period (the LTS lines, FEP-0002). -->

## Production readiness

<!-- guide: Answer every question for each deployment, or "N/A - <reason>". On-prem operators are
     customer administrators who get none of our telemetry; any new outbound call breaks air-gapped
     installs. Usage instrumentation implements the parent PRD's monitoring plan. -->

| Question | SaaS | On-prem | Air-gapped |
|---|---|---|---|
| How is it enabled, disabled and re-enabled? | | | |
| Which signals trigger a rollback, and how is it rolled back? | | | |
| New external calls or dependencies (services, APIs, feeds, models)? | | | |
| Resource growth, sizing and running cost (per tenant, per usage unit, AI tokens)? | | | |
| What can the operator see (metrics, logs, health), and which usage signals are instrumented? | | | |
| Failure modes, degraded behavior and troubleshooting (runbook)? | | | |
| Performance and resilience budgets at the volumes of the largest customers, and how they are verified? | | | |

## Compatibility and migration

<!-- guide: SaaS and on-prem upgrade / downgrade, data migration and rollback, mixed-version
     behavior, connectors and API clients.
     Partners and integrations rely on our APIs and connectors: state the deprecation path of every
     contract change, following FEP-0002 (its rules in force, its proposals once it is active) — justify each breaking change and make it only once its
     deprecation has run its notice, in a non-LTS release or a new LTS line - in a released LTS line only
     the fix of a critical vulnerability (FEP-0002 3.2) -; a shorter notice only under an exception of
     FEP-0002 3.4 (a critical vulnerability or a legal obligation, with their approvals and their own
     communication plan); give each deprecation its removal version or date, its notice, its warning
     signals and the LTS lines concerned. -->

## Rollout and availability

<!-- guide: Feature flags (key, type, default, owner, remove-by), availability path (release, which
     serves on-prem -> ring-0, internal -> rings -> GA), exit criteria per stage, rollback triggers.
     Say whether the change is backported to the supported LTS lines — only critical and security
     fixes are (FEP-0002). The rings are FEP-0007 3.1: the internal ring runs the release first,
     one business day before the next; on-prem images are published with the release. -->

| Stage | Where | Exit criteria |
|---|---|---|
| {{ring-0, internal}} | {{instances / team}} | {{criteria}} |

## Documentation and support

<!-- guide: The documentation pages to write or change, each with the type it serves - tutorial, how-to
     guide, reference or explanation (Diataxis) -, release notes grouped as added, changed, deprecated,
     removed, fixed and security (Keep a Changelog), upgrade notes (on-prem and
     air-gapped customers upgrade with the docs alone), a guide-level explanation that agents can turn
     into docs, the support runbook and who trains support. "Documentation published" is an exit
     criterion of GA. For a deprecation or a breaking change: the migration guide, and who tells LTS
     customers (their CSM), partners (once FEP-0002 is active, the partner team through the CRM) and the community
     (the public release notes; once FEP-0002 is active, the connectors' repository for the connector API) —
     FEP-0002. -->

## Test and validation plan

<!-- guide: Each AC maps to a test level (unit / integration / e2e across the XTM stack / eval).
     Each PRD success metric maps to instrumentation. A bug fix starts with a test that reproduces the
     report and fails before the fix: it stops the bug from coming back. Each test carries its
     qualified id in its name - `RFC-XXX-NNNN/TST-001` in a text title, `rfc_xxx_nnnn_tst_001` in an
     identifier -, so that the Flow app finds it on the default branch (method/delivery.md). -->

| Test | Level | Verifies |
|---|---|---|
| TST-001 | {{e2e}} | AC-001 |

## Experimentation

<!-- guide: The technical unknowns that the known techniques do not settle - each with the prior art
     that shows it, sourced (Alternatives, drawbacks and prior art) -, the hypothesis to test, the
     experiment and its time box, and what it decides; a time-boxed experiment comes first when the
     unknowns block a credible commitment. As the work goes, record each result, measured, and what it
     taught - before the RFC is done (FEP-0001 3.13): the year-end qualification for France's research
     tax credit (CIR) reads it. "Not needed — <reason>" when the known techniques suffice: never make
     an unknown up. -->

| ID | Unknown, and why the known techniques do not settle it | Hypothesis, experiment and time box | Result, measured | What it taught |
|---|---|---|---|---|
| EXP-001 | {{unknown}}, {{the prior art that leaves it open, with its source}} | {{hypothesis}}; {{experiment}}, {{time box}} | {{result with its measure, once run}} | {{what it decides or teaches, once run}} |

## Delivery plan and commitment

<!-- guide: Slices, each ending in a demo; tag technical slices (behind a flag) vs functional
     slices (usable by a customer). Each pull request names the slice it delivers -
     `Implements: RFC-XXX-NNNN MS-001` - so that "every slice merged" is a fact the Flow app reads.
     The commitment is an outcome date for a named availability
     milestone with a confidence level - never an effort in days, never a t-shirt size. -->

| ID | Slice | Type | Demo | Target |
|---|---|---|---|---|
| MS-001 | {{slice}} | functional | {{what we show}} | {{yyyy-mm-dd}} |

## Risks and open questions

| ID | Risk or question | Owner | Mitigation / due |
|---|---|---|---|
| RISK-001 | {{risk}} | {{owner}} | {{mitigation}} |

## Traceability

<!-- guide: One row per covered PRD requirement - for a bug fix, per fixed issue, with its regression
     test. "Deferred: <reason>" is allowed; silence is not. -->

| PRD requirement | Acceptance criteria | Design section | Tests |
|---|---|---|---|
| {{PRD-0000/FR-001}} | AC-001 | Technical design | TST-001 |
