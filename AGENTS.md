# AGENTS.md — OpenCTI

Repository conventions live in `.github/copilot-instructions.md` and
`.github/instructions/`. This file covers one thing they do not: the Filigran
Design System, which is migrating into this product.

`CLAUDE.md` is a one-line import of this file.

## The priority rule

> If the design system ships the component, using it is mandatory.
> If the design system does not ship it yet, MUI is the fallback, and the gap
> must be recorded.

This paragraph is a copy. The single source is RULE-GAPS-01 and RULE-GAPS-02
in the installed package's
`opencti-platform/opencti-front/node_modules/@filigran/design-system/skills/consumer/rules/Gaps.md`,
the copy that matches the pinned version; if the two ever disagree, that one wins.

Which components are already in service **here** is data, not memory:

```bash
node fds-migration/scripts/check-mui-regression.mjs --explain
```

It prints what is enforced, what is held while the library settles its API, and
what has no MUI counterpart at all.

Report a gap by opening a *Component gap* issue on the design-system
repository (label `consumer:gap`), one gap per issue.
`fds-migration/LIBRARY-FEEDBACK.md` is not a reporting channel: it is the
ledger of the workarounds the code carries (`FDS-WORKAROUND #N`). When your
change adds one, add its ledger entry and link the gap issue from it.

<!-- filigran-design-system:begin (managed by install-skills) -->
## Filigran Design System — usage

Before building or changing UI that uses `@filigran/design-system`, read and follow the
consumer skill shipped in the package. Path from the repository root:

- UI under `opencti-platform/opencti-front/`: `opencti-platform/opencti-front/node_modules/@filigran/design-system/skills/consumer/fds-code/SKILL.md`

The file exists once the dependencies are installed.
If it is missing, install them; do not work from memory. `node_modules` is
ignored by git, so a search may skip it: open this exact path.

Read it before adding a component, styling with tokens, migrating a MUI
element, rendering an icon, or laying out the application shell.
<!-- filigran-design-system:end -->

## Onboarding — first session in this repo

1. Read this file, then `.github/copilot-instructions.md`.
2. Touching the front end? Run `--explain` above before writing UI code.
   Touching the back end? Read `.github/instructions/backend.instructions.md`.
   Adding or removing a feature flag? Follow `.github/skills/add-feature-flag/SKILL.md` —
   new attribute definitions need `featureFlag`, not only `@ff` and `isFeatureEnabled`.
3. Read `fds-migration/AGENTS.md` before changing anything under
   `fds-migration/` or any file listed in `migration-state.json`'s `wiredFiles`.

What will stop you:

| Gate | Fires when |
|---|---|
| `check-mui-regression.mjs` | New code imports a MUI component the design system already replaces here |
| `check-fds-conformity.mjs` | A generated bridge file was hand-edited, went stale, or a hardcoded value returned to a migrated zone |

Both run in CI on every pull request and go red on a violation. Run them
locally first — they name file and line, and never need re-deriving by hand.
Whether a red one also *prevents* the merge depends on the repository's
required-check settings, which are an administrator's to set.

Never hand-edit a file carrying a `GENERATED` header: fix the source in the
design system repo and regenerate.
