# Frontend reference (`opencti-platform/opencti-front`)

Scope for the commit: `frontend`. Conventions: [frontend.instructions.md](../../../instructions/frontend.instructions.md). Relay: [relay-data-fetching.md](../../../instructions/frontend/patterns/relay-data-fetching.md). Do not copy them here.

## Test: location and name

Next to the file: `X.tsx` -> `X.test.tsx`, `X.ts` -> `X.test.ts`. Pattern: `src/utils/Number.test.ts`.

```ts
import { describe, expect, it } from 'vitest';
import { numberFormat } from './Number';

describe('Function: numberFormat', () => {
  it('should format a number with the appropriate SI symbol', () => {
    expect(numberFormat(1500)).toEqual({ number: 1.5, symbol: 'K', original: 1500 });
  });
});
```

Write the test against the JS file, run it, then migrate. It must pass before and after. If an own unit test already exists, extend it (the one named exactly after the file if several), never a second file; never extend another module's test.

## Run one test

```bash
cd opencti-platform/opencti-front && yarn test src/utils/Number.test.ts
```

## What to test

1. Pure functions and hooks first.
2. Component rendering only when cheap (few providers, no heavy data).
3. Never Playwright (`tests_e2e/` is out of scope).
4. Exported `graphql` documents (queries, mutations, fragments) need no test and do not prevent the Step 2 skip.
5. Not testable at low cost (needs a real backend, canvas, heavy graph): say so in the PR, test the pure parts.

## Render helpers

From `src/utils/tests/test-render.tsx`: `testRender`, `testRenderHook`, `ProvidersWrapper`, `createMockUserContext`. Relay is mocked with `createMockEnvironment`; `testRender` returns `relayEnv` and a `user` (userEvent).

```tsx
import testRender, { testRenderHook, createMockUserContext } from 'src/utils/tests/test-render';

const { relayEnv, user } = testRender(<MyComponent />, {
  userContext: createMockUserContext(),
  route: '/dashboard',
});
const { hook } = testRenderHook(() => useMyHook(), { userContext: createMockUserContext() });
```

`createMockUserContext()` needs no argument; options (`me`, `settings`, ...) are in the file.

## Relay types

Generated types live in `__generated__/` next to the component (`yarn relay`; only cite it, do not run it unless the task asks). Type fragment props with the `$key` type, then read with `useFragment`. Example from `src/private/components/threats/threat_actors_group/ThreatActorGroupDetails.tsx`:

```tsx
import { graphql, useFragment } from 'react-relay';
import { ThreatActorGroupDetails_ThreatActorGroup$key } from './__generated__/ThreatActorGroupDetails_ThreatActorGroup.graphql';

interface ThreatActorGroupDetailsProps {
  threatActorGroup: ThreatActorGroupDetails_ThreatActorGroup$key;
}
const ThreatActorGroupDetails = ({ threatActorGroup: threatActorGroupKey }: ThreatActorGroupDetailsProps) => {
  const data = useFragment(threatActorGroupDetailsFragment, threatActorGroupKey);
  // ...
};
```

Never edit `__generated__/` files. If a fragment or query changed, `yarn relay` is needed; flag it.

## Aliases

Same as `tsconfig.front.json`:

- `@components/*` -> `src/private/components/*`
- `@common/*` -> `src/components/common/*`
- `src/*` -> `src/*`

Keep the existing import style of the file; do not rewrite relative imports to aliases.

## Light modernisation: allowed and forbidden

Allowed (only if the diff stays a rename with similarity >= 70 %, no MUI import changed, `check-mui-regression.mjs` green): simple ramda helpers -> native JS, destructuring in utility functions.

Forbidden:

- Touching MUI imports (no `@mui/material` -> design-system swap, no path changes).
- Class -> function component conversion.
- Removing or rewriting `withStyles` or `compose`.
- Any logic change.

`any` is forbidden. `as` and `@ts-expect-error` only with a one-line "why" comment.

## Typing rules

- Type signatures from the callers' contract (what the importers pass). Keep runtime guards untouched; a guard the type makes unreachable is noted in the commit body as an observation, not a step 4 bug.
- Renaming to `.ts` / `.tsx`: drop `{type}` from JSDoc tags (`@param {string} id` becomes `@param id`), keep the descriptions.
- Type the migrated file first and run `yarn check-ts` before touching importers: their implicit-any errors often vanish.

## Check before commit

From `opencti-platform/opencti-front`:

```bash
yarn check-ts   # tsc -b
yarn lint <file>   # eslint --quiet on that path: success = exit 0, the timing/debug output is noise
```
