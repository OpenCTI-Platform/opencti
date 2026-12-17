---
id: PRD-0001
type: prd
template: prd@7.5
title: "Lint and format OpenCTI with oxlint and oxfmt"
status: draft            # draft | review | last-call | approved | rejected | deferred | withdrawn | superseded
status_reason: null      # why it was rejected, deferred or withdrawn - required with those statuses (lint E140)
responsible: ["@delemaf"]   # R - who writes and drives it, as @login: a RACI names people by their GitHub handle (FEP-0001 3.1, 3.2)
accountable: "@romain-filigran"     # A - one, @login, as FEP-0001 3.1 names it: the PM of its first product, the VP Product for the suite (XTM)
approvers: []            # sign-off required before merge - people, @login, who hold the roles Who approves sets (FEP-0001 3.1), declared before review
consulted: []
informed: []
decision_by: null        # date by which the approvers are asked to decide
products: [OCTI] # codes from registry/products.yaml - XTM when the use case spans the suite
domain: []               # an internal PRD, no change a customer sees: its own domains, from registry/domains.yaml, or company - the founders approve; the first gives its accountable (FEP-0001 3.1)
impact: {}               # the other domains it touches, from registry/domains.yaml - approve: it engages the domain
                         # (its budget, its people, a public promise), consult: it changes its work, inform: it only
                         # makes it visible - e.g. {marketing: approve, customer-success: inform} (FEP-0001 3.1)
deployments: [saas, on-prem, air-gapped]
reach: unknown           # required before review (FEP-0001 3.3): product - where the product goes anyway, the customers
                         # of demand make it sooner; customer - only for them: without them, we would not build it
demand: unknown          # required before review: the customers who expect it, or [] when none does (FEP-0001 3.3) -
#  - customer: ACME Corp                 # as HubSpot names it
#    hubspot: https://app.hubspot.com/…  # their company in HubSpot: the key of the customer
#    deal_breaker: true                  # true: the deal, the renewal or the customer is lost without it
#    motion: renewal                     # new-deal | renewal | expansion | retention | request
#    expects: "One sentence, in their words"
#    by: 2027-03-31                      # when they need it - required for a deal breaker
#    instances: [acme-prod]              # their SaaS instances waiting for it, as SaaS Manager names them: the
#                                        # delivery aims at them; [] on-prem, air-gapped or for a prospect
demos:                   # required before review: do its RFCs show their progress in recurring demos? (FEP-0001 3.3)
  required: unknown      # true | false - fits the bet: a complex, new, cross-team or risky one is shown as it is built
  why: null              # why, or why not, in one sentence
  audience: []           # who attends, each @login: e.g. the approvers, someone of Customer Success
roadmap:                 # XTM Hub's public roadmap (FEP-0001 3.3) - the horizon is required before review
  timeline: unknown      # now | next | under_consideration (the parking lot) | finished
  public: false          # true: public.md, next to this file, goes to XTM Hub (uv run plugin/scripts/flow_hub.py new PRD-NNNN)
confidentiality: confidential   # public | internal | confidential
created: 2026-12-17
updated: 2026-12-17
planning:                # filled at the planning gate, not by the author alone - but the complexity, set by the author
  quarter: null          # e.g. 2026-Q4
  priority: null         # rank within the quarter
  appetite: null         # time budget beyond which the bet is not worth it, e.g. 6w
  complexity: null       # C1 | C2 | C3 | C4, set by the author before review: it decides the approvers, the budgets and the demos (FEP-0001 3.3, lint E158)
  dri: null              # directly responsible Engineer
  start: null            # earliest start date
validation:              # the definition of done, set at the outcome review (FEP-0001 3.13)
  status: pending        # pending | met | partially-met | missed
  recorded: null
  evidence: null
links:
  rfcs: []
  issues: []
  opportunity: null      # the opportunity this PRD answers, found outside Flow: a link to wherever it lives -
                         # a Notion page, a ticket, another tool - as a source of the bet (FEP-0001 3.1)
  sources: []            # interviews, tickets, transcripts, data used as evidence
  amends: []             # delivered PRDs this one amends (FEP-0001 3.13)
  supersedes: null
  superseded_by: null
---

# PRD-0001 — Lint and format OpenCTI with oxlint and oxfmt

> {{One sentence: for whom, which outcome.}}

<!-- flow:header -->
<!-- /flow:header -->

<!-- flow:toc -->
<!-- /flow:toc -->

<!-- guide: The header (status and RACI) and the contents are generated from the frontmatter and the
     headings: run `uv run plugin/scripts/flow_toc.py <this file>` (the write-prd skill does it).
     PART 1 (sections 1-8) is the short read for decision-makers: about 1,200 words (1,500 for a
     multi-product initiative), it stands alone. PART 2 (sections 9-17) is the reference for reviewers
     and AI agents. A PRD says which problem users have and WHY it matters, never the feature they ask
     for nor HOW: mechanics belong to the RFC. Mark unknowns with
     [NEEDS CLARIFICATION: question]. Delete every guide comment before review. -->

## 1. Summary

<!-- guide: 3-5 sentences, written last: who has which problem, the outcome we commit to, what is out,
     how we will know it worked. -->

## 2. Problem and evidence

<!-- guide: One concrete story, then the evidence (research insights, interviews, tickets, lost deals,
     telemetry) in a short table, why now, the cost of inaction, and what is at stake for Filigran (ARR,
     deals, renewals or a strategic goal) with its source. Sources in links.sources; the opportunity this
     PRD answers in links.opportunity - but write the problem here in full, as a reader who cannot open
     that link needs it, with what its earlier PRDs delivered and taught. The stake fits
     `reach`: built for its customers only (customer), it weighs their deals against what it costs to
     build and keep, and says why a feature rather than a service; where the product goes anyway
     (product), it shows that the need goes beyond the customers of `demand`.
     The problem passes three tests: it describes observed behavior, not a wish; it names a role, not
     "users"; someone could disagree with it. A request that arrives as a solution ("add an export") gets
     the problem underneath it written here: if only one solution could answer it, it is still a
     solution — ask why again. -->

**What's at stake:** {{value for Filigran, with its source}}

## 3. Users

<!-- guide: Who uses the outcome, what they need and, when it matters, what each role is accountable
     for. Include internal users and AI agents when they consume the output. -->

| User | What they need | Accountable for |
|---|---|---|
| {{persona}} | {{need}} | {{stage, or —}} |

## 4. Outcomes

<!-- guide: 3-5 headline outcomes in plain words - what changes if the bet works, e.g. "an analyst triages
     an alert without leaving the platform" -, each pointing to its SC id in section 12, which measures it. Then the
     stop line: the result, and when after the general availability, that make the team stop or roll back. For
     a feature that embeds a model, it includes a quality floor (eval pass rate, correction rate). -->

- {{outcome in plain words}} (SC-001)

**We stop or roll back if:** {{the result, by when after the general availability, that shows the bet did not work}}

## 5. Scope and non-goals

<!-- guide: The boundary: what ships first (the P1 slice = the MVP), what comes later, and at least three
     non-goals, each with its reason. The concrete scenarios inside it are the use cases of section 9. -->

**First release (P1):** {{capabilities}}

**Later (P2/P3):** {{capabilities}}

**Edition and packaging:** {{community (Apache 2.0) / enterprise (Filigran Enterprise license) / SaaS-only / add-on}}

**Non-goals**

- **{{excluded thing}}** — {{why it is out}}.

## 6. Customer impact and launch

<!-- guide: Who outside the team is affected — customers per segment and deployment (SaaS, on-prem,
     air-gapped, editions), the community, partners, customer-facing teams: what changes for them
     (behavior, migration, breaking change, downtime, data, pricing or licensing), what they must do, and
     how and when they are told. "No customer-visible change" is a valid answer, with its reason. List
     the customers who expect this PRD in `demand`, with the Customer Success Managers and Sales - each
     with what they expect, whether it is a deal breaker, by when, and their SaaS instances waiting: the
     delivery is done when each runs it. Then
     answer every line of the launch checklist: "no" is an answer; every "yes" has an owner and a date. -->

| Who | What changes for them | What they need, and when |
|---|---|---|
| {{customers of edition X on SaaS / on-prem}} | {{impact}} | {{communication, migration, enablement — date}} |

**Launch checklist**

| Area | Needed? | Owner | When |
|---|---|---|---|
| Sales and pre-sales enablement | {{yes / no — why}} | | |
| Launch communication (silent, release notes, announcement) | | | |
| Documentation and support readiness | | | |
| Partners and integrations | | | |
| Community (public repositories, contributors) | | | |
| Legal, compliance and security review | | | |
| Pricing and packaging | | | |

## 7. Appetite and timeline

<!-- guide: Appetite = the time budget we accept (not an estimate); complexity class = products impacted
     x novelty. No target or release date: the quarter comes from the planning, the dated commitment from
     the RFC. If P1 cannot reach customers within one quarter, split the PRD. -->

- **Appetite:** {{e.g. 6 weeks}} · **Complexity:** {{C1-C4}} — {{products impacted, extension vs new}}

**Contractual dates:** {{statement of work, customer and date — or "none"}}

## 8. Decisions needed

<!-- guide: What the approvers decide themselves (the bet, strategic fit, correctness of facts). No question
     stays open once the PRD goes to review: answer each one where it applies first (FEP-0001 3.2). -->

- **{{decision}}** — {{what is asked}}

---

*Part 2 — Specification, for reviewers and AI agents.*

## 9. Use cases

<!-- guide: The concrete scenarios inside the scope of section 5. Prioritized P1/P2/P3; P1 alone is a
     viable MVP. Each use case has an actor, a trigger, a
     user-visible outcome and at least one Given / When / Then scenario. -->

<!-- guide: Optional - a link to a rough sketch or a cross-product journey (Shape Up level), not a UI
     design: the design belongs to the RFC. -->

### UC-001 — {{use case name}} (P1)

- **Actor:** {{persona}} · **Trigger:** {{what starts it}}
- **Outcome:** {{what is true at the end, from the user's point of view}}
- **Scenario:** Given {{context}}, when {{action}}, then {{observable result}}.

## 10. Requirements

<!-- guide: Capability level, verifiable, one obligation per line (RFC 2119 or EARS). At most ~30 for a
     feature, ~60 for a multi-product initiative (C3-C4): beyond, split the PRD or move the detail to the
     RFC. A change that extends an existing behavior MAY state parity with it as one requirement ("the same
     Score as on Threat Actor Group, on every surface"), citing it with a dated source - a code path, the
     public documentation, the issue of its delivery or the PRD it amends -; the RFC lists the surfaces.
     Localization belongs here only as a product choice (a new language or market); otherwise the RFC's.
     "Considerations" are questions or constraints for the RFC author, not solutions. A dropped or
     deferred requirement keeps its row and its id, marked "(dropped - reason, date)" or "(deferred -
     until when)", so that references stay valid. -->

| ID | Requirement | Priority | Use cases | Considerations for the RFC |
|---|---|---|---|---|
| FR-001 | {{The system SHALL ...}} | P1 | UC-001 | {{question or constraint}} |

**Non-functional requirements**

| ID | Requirement | Priority | Traces to | Considerations for the RFC |
|---|---|---|---|---|
| NFR-001 | {{security, privacy, performance, availability, accessibility, localization, edition or deployment need}} | P1 | {{UC or SC ids}} | {{...}} |

## 11. Usage validation and release targets

<!-- guide: How we prove users get the outcome: cohorts (dogfood -> design partners -> beta -> GA), exit
     criteria per step, target maturity per deployment and LTS line (FEP-0002). This is the PRD's
     definition of done. -->

| Rollout step | Cohort | Exit criteria | Target maturity |
|---|---|---|---|
| Dogfood | {{internal team using it for real}} | {{criteria}} | {{experiment / beta}} |

## 12. Success metrics and monitoring

<!-- guide: How each outcome of section 4 is measured: the KPIs. Every SC has a baseline (or a dated measurement plan), a target, a date counted from the general availability ("3 months after GA") and a data
     source; at least one guardrail protects against gaming the main metric. Then the monitoring plan:
     the usage signals (adoption, activation, engagement, errors, support load), the question each one
     answers, how it is collected on each deployment (SaaS telemetry; on-prem opt-in or proxy signals;
     none when air-gapped), who reviews it and how often, and the threshold that triggers an action
     (iterate, roll back, stop the bet) - the stop line of section 4 is one of them. The RFC specifies
     the instrumentation (events, dashboards). -->

| ID | Metric | Baseline | Target | By | Measured with |
|---|---|---|---|---|---|
| SC-001 | {{metric}} | {{baseline}} | {{target}} | {{yyyy-mm-dd}} | {{data source}} |

**Monitoring plan**

| Signal | Question it answers | Collected on SaaS / on-prem | Reviewed by, how often | Action when |
|---|---|---|---|---|
| {{usage signal}} | {{e.g. is P1 adopted? (SC-001)}} | {{telemetry / opt-in / none}} | {{role, cadence}} | {{threshold → action}} |

## 13. Assumptions, constraints and dependencies

<!-- guide: Each assumption is marked where it is used - "(assumption, §13)" after the statement that
     rests on it - and listed here once, with the section or ids it supports and how it will be checked. -->

- **Assumption:** {{what we believe without proof yet}}
- **Constraint:** {{edition, deployment, contractual, date}}
- **Compliance:** {{regulations that apply — data residency, export control, Cyber Resilience Act, AI Act (for an AI feature: its risk class and its transparency obligations); certifications (ISO 27001, SOC 2, SecNumCloud, FedRAMP) — whether a review is needed, and its owner}}
- **Dependency:** {{team / product / external}} — {{what we need, by when}}

## 14. Risks

| ID | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| RISK-001 | {{risk}} | {{L/M/H}} | {{L/M/H}} | {{mitigation}} |

## 15. Prior art and practices

<!-- guide: Confront the idea with what exists BEFORE settling the scope: the products of the suite
     first (another product, an existing feature, an FDR), then open source, competitors and standards.
     Then the recognized practices that apply (catalog: plugin/references/practices.md): follow each,
     or say why not - comply or explain. Only what applies; cite a source for each row, and keep long
     research in assets/. Outside searches use generic terms, never a customer or an unannounced
     feature. "Nothing exists" needs the search that shows it. For a competitor, date the comparison
     and say what it lacks that this PRD aims beyond - in function, performance, ergonomics or
     eco-design: the year-end qualification for France's innovation tax credit (CII) reads it. -->

| Prior art or practice | What it does or says | What we take | Where we differ, and why |
|---|---|---|---|
| {{a product of the suite, an open-source project, a competitor, a standard, a practice}} | {{fact, with its source and its date}} | {{what we reuse or follow}} | {{the departure and its reason, or —}} |

## 16. Open questions

<!-- guide: Every question has an owner, a due date and the ids it blocks. Use [NEEDS CLARIFICATION: ...]
     in the text where the answer is needed. -->

| ID | Question | Blocks | Owner | Due |
|---|---|---|---|---|
| OQ-001 | {{question}} | {{ids, or —}} | {{owner}} | {{yyyy-mm-dd}} |

## 17. Glossary

<!-- guide: Only the terms a newcomer would not know; the method's vocabulary lives in method/README.md. -->

| Term | Definition |
|---|---|
| {{term}} | {{definition}} |

<!-- guide: Optional appendices when relevant - "Working backwards" announcement (new product or big
     bet), market and competition (confidential), and the AI quality specification when the feature
     embeds a model (FEP-0001 3.3, 3.11). That appendix, in 4-8 lines, says:
     - what the feature must never do, as concrete rules ("never states a score it did not compute");
     - what it does when unsure or out of scope: say so, ask one question, hand off to a person, or fall
       back to the path without AI - pick one;
     - whether a person reviews its output before it reaches the user, who, and how fast;
     - the eval set: where it lives, how many real cases, who labels them - or a marker with an owner;
     - the latency and cost budgets, as numbers or markers;
     - the worst a wrong output does, and whether the user can undo it;
     - the metrics that catch quiet failure: fallback rate, correction rate, eval pass rate.
     The prompt and the model are not in the PRD: they change with the code and belong to the RFC. -->
