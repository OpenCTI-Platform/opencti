---
name: migrate-js-to-ts
description: "Use when: migrating JavaScript files (.js/.jsx) of opencti-graphql or opencti-front to TypeScript, converting a jsx to tsx, or typing a JS module — runs a diagnostic, tests first, then typing, fixes and an optional light modernisation, one validated commit per step, up to the PR"
---

# Migrate JS files to TypeScript

Route: diagnostic → issue → tests → typing → fixes → light modernisation → PR. One step = one commit. Talk to the developer in their language.

## Prerequisites

Check them before Step 0 (repo root); one missing → stop and say which, nothing else runs:

```bash
# cwd: repo root
gh repo view --json viewerPermission -q .viewerPermission   # WRITE, MAINTAIN or ADMIN: the skill pushes issue/<n> (no fork flow)
git commit-tree -S "HEAD^{tree}" -p HEAD -m probe >/dev/null   # exit 0: signer unlocked (the object is discarded garbage)
```

- `gh` installed and authenticated (the first command fails otherwise).
- Write access to the repository; without it, explain that this skill needs it (no fork flow).
- A signing agent unlocked; otherwise ask the developer to unlock it, then probe again.
- The dependencies of the package installed (`yarn install`), so `yarn check-ts`, `yarn lint` and the tests run.

## Principle — decide once, validate each commit

- **Diagnostic form**: every foreseeable decision is taken there, in one form. Its answer is the go for the whole route.
- **One stop per step**, before its commits: show the result (diff summary + checks), then ask accept / modify / abandon, recommended choice first. "OK" accepts.
- **Budget**: 4 validations for a simple file (diagnostic, tests, typing, PR), 3 when Step 2 is skipped and no fix is ticked, 6 max (with the fixes and the light modernisation).
- **Out-of-plan interruptions**, only these three:
  1. a test not testable at low cost that the diagnostic did not foresee;
  2. a rename similarity `< 50`;
  3. `check-ts` impossible to pass without `any`.
- Nothing is committed, and nothing reaches GitHub (issue, push, PR), without an explicit answer.
- **Batch**: one package (back or front). A request mixing both is proposed as two batches, two PRs, one after the other. An excluded or `split-required` file is dropped from the batch (the form's "files kept" choice). One commit per step for the whole batch (the message names the files, "N files" past 3) and one shared form per step; the budget is per batch. `--check`, tests and per-file checks still run per file.
- Commits: `git commit -S`, `type(<scope>): description (#n)`, scope `frontend` or `backend`, lowercase, no trailing period. On a signing failure, keep the changes staged, do not re-ask the validation, ask the developer to unlock their signing agent, then retry with signing on. End each commit message with the attribution trailer your harness requires, if any (after a blank line).

## How to ask

**Claude Code** — use the `AskUserQuestion` tool: `multiSelect: true` for checkboxes, single choice for accept / modify / abandon. Max 4 options per question and 4 questions per call; split into more questions or calls when needed. Recommended option first, its label ending with "(Recommended)".

Example, the diagnostic form:

```json
{ "questions": [
  { "header": "Files", "question": "Which files stay in the batch?", "multiSelect": true,
    "options": [
      { "label": "Time.js (Recommended)", "description": "120 lines" },
      { "label": "edition.js (Recommended)", "description": "85 lines" } ] },
  { "header": "Tests", "question": "Which tests do I write before the migration?", "multiSelect": true,
    "options": [
      { "label": "6 pure functions of Time.js (Recommended)", "description": "Cheap, no mock" },
      { "label": "edition.js: 2 uncovered exports (Recommended)", "description": "Completes edition.test.js" },
      { "label": "dayAgo() of Time.js", "description": "Depends on Date.now(), needs vi.useFakeTimers" } ] },
  { "header": "Options", "question": "What else may the route do?", "multiSelect": true,
    "options": [
      { "label": "Fix broken importers (Recommended)", "description": "Estimate: 15 files (importers in TypeScript), same commit as the typing" },
      { "label": "Light modernisation", "description": "Only if an eligible pattern exists; kept only if it stays a clean rename" } ] },
  { "header": "Issue", "question": "Create the issue shown above?", "multiSelect": false,
    "options": [
      { "label": "Create it (Recommended)", "description": "Then branch issue/<n> and write the tests" },
      { "label": "Edit it", "description": "Tell me what to change" },
      { "label": "Use an existing issue", "description": "Give its number" },
      { "label": "Abandon", "description": "Stop here, nothing created" } ] } ] }
```

**Other tools** — a numbered markdown checklist, recommended items ticked. The same form:

```
1. [x] Files kept: Time.js, edition.js (dropped: Big.js, split required)
2. [x] Tests for the 6 pure functions of Time.js
3. [x] Complete the tests of edition.js (2 uncovered exports)
4. [ ] Test of dayAgo() — depends on Date.now(), needs vi.useFakeTimers
5. [x] Fix the files that break at typing (estimate: 15 = importers in TypeScript)
6. [ ] Light modernisation, kept only if it stays a clean rename
7. [x] Create the issue shown above
Reply "ok" to keep the ticks, the numbers to tick (e.g. "1 2 3 5 7"), an issue number to reuse, or "abandon".
```

## Procedure

### Step 0 — Diagnostic (no commit)

```bash
# cwd: repo root. <files…> are repo-relative: opencti-platform/opencti-front/src/utils/edition.js
node .github/skills/migrate-js-to-ts/scripts/diagnose.mjs --json <files…>
```

Exit `0` at least one file diagnosed, none `split-required` or excluded (read `errors[]` anyway); `1` at least one file is `split-required` or excluded; `2` usage error (stderr) or nothing diagnosable (`errors[]`): stop.

Read each entry of `files[]`:

| Field | Use |
|---|---|
| `package` | `frontend` / `backend`: the commit scope and the reference to load |
| `lines`, `sizeLevel` | `ok`; `warn` (> 500): warn the PR will be heavy to review; `split-required` (> 1000): see guards |
| `excluded` | reason string or `null` |
| `importers`, `importersTyped` | files that import it (tests apart); the `importersTyped` `.ts`/`.tsx` ones may break at typing: that is the "fix importers" estimate |
| `ownUnitTests` | unit tests named after this file (`refang-test.ts`, `refang-guards-test.ts`): back under `tests/01-unit/`, front `X.test.*`. A test named after a longer module (`settings-export-test.ts` when `settings-export.ts` exists) belongs to that module. Step 2 reads, runs and extends only these |
| `otherTests` | every other test importing it (integration, other modules, helpers): shown as information, they also run in CI, never extended nor run with `yarn test:ci-unit` |
| `coveredExports`, `uncoveredExports` | exports an `ownUnitTests` file imports (or reaches as `m.name`) and the others. A heuristic: confirm by reading the test |
| `mockedBy` | tests that `vi.mock` / `jest.mock` it |
| `muiEnforced` | its MUI imports that `check-mui-regression.mjs` enforces: a lost rename at Step 3 fails the gate on them. `null`: the policy file is missing |
| `jsImports` | its imports still in JS |
| `exports` | classify each: **pure** (no I/O, no `Date.now`/random, no module state, no React/Relay) or not. The pure count is your estimate, the script gives none |
| `front` | `relay`, `classComponent`, `withStyles`, `compose` (`null` on the back) |

Also `errors[]` (file not found, already TS, outside both packages: show the message, go on with the others) and `batch`.

Guards:
- `excluded` → warn with the reason and drop the file, unless the developer forces it explicitly.
- `split-required` → propose a split plan (which blocks to extract, into which files) and **stop**. The split is a separate PR, outside this skill.
- `sizeLevel: "warn"` → one-line warning.
- `batch.advice: "split-pr"` (> 5 files or > 1500 lines) → advise splitting the PR.
- `jsImports` non-empty → "imports `store.js` (still in JS) → its types will be less precise".
- `importers` > 30 → say in the form that it is a heavy route.
- `muiEnforced` non-empty → say it in the form: "a lost rename will fail the MUI gate on Tooltip: the typing must stay light". `null` → tell the developer the MUI policy file is missing: `--check` will stop at Step 3.
- `ownUnitTests`, `exports` non-empty and `uncoveredExports` empty → Step 2 may be skipped, once you have read the tests (conditions in Step 2): say so in the diagnostic.

Then show the diagnostic, the full route with the expected commits, and the single form: files kept, tests to write (with their limits), fix importers yes/no, issue title and body (or an existing issue number), light modernisation allowed yes/no (only if an eligible pattern exists).

```
Diagnostic — 2 files · front

src/utils/Time.js              120 lines · imported by 28 files (12 in TypeScript)
  Own unit tests: none          Pure functions: 6/7 exported
  Imports still in JS: none
src/utils/edition.js            85 lines · imported by 12 files (3 in TypeScript)
  Own unit tests: edition.test.js (covers 2/4 exports)
  Mocked by: variableTypeSearch.test.tsx
  ⚠ imports store.js (still in JS) → its types will be less precise
  ⚠ MUI imports enforced by the design system: Tooltip → a lost rename (similarity < 50) fails the MUI gate

Route: 1 issue → tests · typing · 1 commit per fix · light modernisation → 1 PR

Your choices:
  [x] Files kept: Time.js, edition.js
  [x] Tests for the 6 pure functions of Time.js
  [ ] Test of dayAgo() — depends on Date.now(), to fake (vi.useFakeTimers)
  [x] Complete the tests of edition.js (2 uncovered exports)
  [x] Fix the files that break at typing (estimate: 15 = importers in TypeScript)
  [x] Issue: "refactor(frontend): migrate Time.js and edition.js to TypeScript"
  [ ] Light modernisation, kept only if it stays a clean rename
```

When Step 2 is skipped, the diagnostic carries one line above the form: `Step 2 skipped for <file>: its <n> exports and their guards are asserted by <test file>`.

"Fix importers" unticked: type the file so its importers compile unchanged; if that needs `any`, it is interruption 3.

### Step 1 — Issue (no commit)

Skip the creation if the developer gave an issue number. Otherwise create it as validated in the form, with no new question:

```bash
# cwd: repo root
gh issue create --title "refactor(<scope>): migrate <file> to TypeScript" \
  --body-file <tmp file: files + diagnostic summary> --type Task --assignee @me   # flag error: old gh, upgrade it or ask for an issue number
```

If `issue/<n>` already exists, stay on it (`git switch issue/<n>` if it is not checked out; working tree clean, else stop and ask), never recreate it. Otherwise branch from an up-to-date `master` (working tree clean, else stop and ask):

```bash
# cwd: repo root
git fetch origin master && git switch -c issue/<n> --no-track origin/master
```

### Step 2 — Tests (commit)

Load the reference of the package: [backend.md](references/backend.md) or [frontend.md](references/frontend.md). It gives the test location, name and command (`yarn test:ci-unit <file>` back, `yarn test <file>` front).

- Skip this step (no commit, no validation, said in the diagnostic) only if all hold: `ownUnitTests` and `exports` non-empty, `uncoveredExports` empty, you read the own unit test(s), each export is really exercised, **and each guard / early-return branch of each export that typing may touch (null, undefined, wrong-type input) is asserted**, and they run green on the JS version with `yarn check-ts` green, or its errors recorded as the pre-existing baseline. `otherTests` never count. Steps 3 and 4 then use the existing tests, assertions unchanged.
- A branch not asserted (e.g. `refang(null)` with the guard `typeof input !== 'string'` tested only for `''`) → do not skip: this step adds tests for those branches, and for the uncovered exports. Extend the own unit test, never create a second one; with several, extend the one named exactly after the file (`<name>-test.ts`, `X.test.ts`), else the one closest to the branch.
- No own unit test (even if `otherTests` exist) → create it where the reference says: `tests/01-unit/<area>/<name>-test.ts` (back), `X.test.ts(x)` next to the file (front). Never extend an integration test or another module's test.
- Write the tests in TypeScript, against the JS file. Pure functions first, never Playwright. They pass on the JS version before the commit. Run them, then `yarn check-ts` once so step 3 starts from a green baseline. If the test runner itself cannot start (missing dependency), stop and report: no commit, do not skip the run.
- Limits: one line per case not testable at low cost ("not testable at low cost: needs Elasticsearch"). Foreseen at the diagnostic → listed in this validation. Not foreseen → interruption 1. No test is written otherwise only on the developer's explicit waiver, noted in the PR ("Test waiver").

Validation: the test file, the run output, the limits. Commit `test(<scope>): cover <file> before the TypeScript migration (#n)`.

### Step 3 — Typing (commit)

1. Rename with git, so `--check` sees it (cwd: the package directory): `git mv src/utils/edition.js src/utils/edition.ts`.
2. Type the migrated file first, with the generated types (see the reference), no logic change: same exports, same order, same behaviour. Signatures follow the callers' contract; runtime guards stay untouched. Run `yarn check-ts` before touching any importer.
3. A bug the typing reveals is **noted, not fixed**. If the compiler demands it, reproduce the current behaviour with a commented `as` naming the bug (it is listed under Known issues). A guard the type makes unreachable (`typeof input !== 'string'` on `input: string`) is not a bug: put it in the commit body as an observation.
4. Importers that still break: fix their types in this same commit (only if ticked at the diagnostic). Implicit-any errors in importers often vanish once the migrated file is typed.
5. Test files, including those in `mockedBy` (their `vi.mock` factories may need type-only edits; list them in the summary): type-only edits (a fixture, a mock). If one was edited, the `expect` count stays the same, shown before / after (`grep -c "expect(" <test file>`, package directory).
6. Escape hatches: `any` stays out; every `as` and `@ts-expect-error` carries a one-line "why" comment.

Checks, in this order, from the package directory (`opencti-platform/opencti-graphql` or `opencti-platform/opencti-front`): `yarn check-ts`, `yarn lint <every edited file>` (eslint takes paths; success = exit 0, the timing/debug output is noise), the tests (the existing ones if Step 2 was skipped, plus every test file edited in this step). Then stage everything and check the rename from the repo root, with repo-relative paths — `--check` only sees renames git knows about (a plain `mv` or an unstaged new `.ts` file is invisible to it):

```bash
# cwd: repo root
git add <every edited file>
node .github/skills/migrate-js-to-ts/scripts/diagnose.mjs --check --json
```

Exit `0` ok or warn; `1` a rename is `lost` or `mui[].violations` is non-empty (`mui` covers every changed code file, tests and importers included); `2` merge base unresolved → rerun after `git fetch`, or pass `--base <ref>` (the branch point of the work); MUI policy file missing → stop and tell the developer.

| `renames[].level` | Do |
|---|---|
| `ok` (≥ 70) | continue |
| `warn` (50–69) | not an interruption: the Step 3 validation form asks it, continue (recommended) or lighten the diff (let inference work, no reformatting) |
| `lost` (< 50) | interruption 2. The `mui[]` entry of this file has violations → blocked until the diff is lightened. None → the developer may accept losing `git blame`; the PR says so |

Never propose the `fds:keep-mui` escape hatch.

Validation: diff summary, checks, the escape hatches (`file:line` + why), the test-file type edits apart, and the noted bugs as checkboxes to tick for step 4. Commit `refactor(<scope>): migrate <file> to TypeScript (#n)`, observations (unreachable guards) in its body.

### Step 4 — Fixes (one validation, one commit per accepted bug)

Skip if no bug was ticked. Prepare each ticked bug from a clean tree, one after the other:

1. Add a test that fails on the current code. Run it: red.
2. Fix. Run it: green, with all the tests (step 2 or existing), `yarn check-ts` and `yarn lint <file>`.
3. Save it as a patch and return to `HEAD` (fixes often share the test file, so a patch keeps them apart):
   ```bash
   # cwd: repo root
   git add -A <files> && git diff --cached > <tmp>/fix-<k>.patch
   git restore --source=HEAD --staged --worktree <files>
   ```

Validation: one form for all fixes. Per fix: diff summary, its test, both runs; the developer accepts or rejects each one (multi-select). Then, for each accepted fix in order:

```bash
# cwd: repo root
git apply --3way <tmp>/fix-<k>.patch   # conflict in the shared test file: keep both sides, git add
git commit -S -m "fix(<scope>): <what changes> (#n)"   # after the tests, yarn check-ts, yarn lint <file> and diagnose.mjs --check: green
```

Rejected and unticked bugs go to the PR, "Known issues".

### Step 5 — Light modernisation (commit)

Only if allowed at the diagnostic. Eligible: simple ramda helpers → native JS, destructuring in utility functions. Out of scope here: class → function component, `withStyles`, `compose`.

No eligible pattern in the file (read it: `ramda` imports, destructuring candidates): skip this step, no commit, no validation, and the diagnostic form did not offer it. Apply only the eligible list; any other cleanup (e.g. `a && a.length > 0` → `a?.length`) goes to the line under "Next", never into this commit.

1. Start from a clean tree (`git status --short` empty, else stop and ask). Apply it, `git add` the edited files, run the step 3 checks and `diagnose.mjs --check --json`.
2. Keep it only if exit `0`, every `renames[].level` is `ok`, and neither `mui[]` nor `muiChangedSinceHead` lists the modernised file (`muiChangedSinceHead`: files whose MUI imports differ from `HEAD`, added, removed or moved, multi-line imports included).
3. Otherwise save the edit as a patch, so the revert can be undone, then return to `HEAD`. Say why in one line, with the patch path: "Light modernisation dropped: similarity fell to 64 % (patch: <tmp>/modernise.patch)."
   ```bash
   # cwd: repo root
   git diff --cached > <tmp>/modernise.patch    # every change since HEAD: the tree was clean at 1.
   git restore --source=HEAD --staged --worktree <files>
   ```

Validation, then commit `refactor(<scope>): <what modernises> in <file> (#n)`.

### Step 6 — PR (last validation)

```bash
# cwd: repo root
node fds-migration/scripts/check-mui-regression.mjs --base origin/master
```

Only if the PR touches `opencti-platform/opencti-front` (skip it for a backend-only PR). Run it on a clean working tree (it reads the working-tree content of the changed files). Red → stop, show its output.

Show the title and body. On accept:

```bash
# cwd: repo root
git push -u origin issue/<n>
gh pr create --base master --title "refactor(<scope>): migrate <files> to TypeScript (#n)" \
  --body-file <tmp file> --label "filigran team" --label vibe-coded --assignee @me
```

Body: `.github/PULL_REQUEST_TEMPLATE.md` filled, with `closes #n` and, under "Proposed changes":

```
* Commits: one line per commit (`git log --oneline --reverse origin/master..`)
* Behaviour changes: one line per `fix` commit and what it changes (none if no fix)
* Test limits: one line per case not testable at low cost
* Test waiver: <file> — <reason> (only if the developer waived the tests)
* Typing escape hatches: file:line — why
* Known issues: bugs noted, not fixed
* git blame: lost on <file> (accepted)   ← only if accepted at step 3
```

End the body with the attribution line your harness requires, if any.

## Next

If `front.classComponent`, `front.withStyles` or `front.compose` was true: suggest the `modernize-react-component` skill on the same file, in a separate issue and PR. It does not exist yet: say so and point to `AGENTS.md` at the repo root (FDS priority rule).

A cleanup outside the Step 5 list that you left aside: name it in one line as a candidate for that future modernisation skill.

## Tone

Short messages, facts first. One example rather than a paragraph. End each message on what the developer has to answer, or on what runs next.
