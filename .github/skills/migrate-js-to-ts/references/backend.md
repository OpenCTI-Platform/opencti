# Backend reference (`opencti-platform/opencti-graphql`)

Scope for the commit: `backend`. Conventions: [backend.instructions.md](../../../instructions/backend.instructions.md). Test conventions: [testing.md](../../../instructions/backend/patterns/testing.md). Do not copy them here.

## Unit test: location and name

Path: `opencti-graphql/tests/01-unit/<area>/<name>-test.ts` (suffix `-test.ts`, not `.test.ts`). Pick `<area>` from existing folders (`utils`, ...). Pattern: `tests/01-unit/utils/math-test.ts`.

```ts
import { describe, expect, it } from 'vitest';
import { cropNumber } from '../../../src/utils/math';

describe('Math utilities: cropNumber', () => {
  it('should crop value with various min/max inputs', () => {
    expect(cropNumber(50, 10, 30)).toEqual(30);
  });
});
```

Write the test against the JS file, run it, then migrate. It must pass before and after. If an own unit test already exists, extend it (the one named exactly after the file if several), never a second file; never extend an integration test.

## Run one test

```bash
cd opencti-platform/opencti-graphql && yarn test:ci-unit tests/01-unit/<area>/<name>-test.ts
```

Always use the yarn scripts, never `vitest` directly. `test:ci-unit` only matches `tests/01-*/**/*-test.{ts,js}`; without a path it runs the whole unit suite.

## Not testable at low cost

A function that needs Elasticsearch, Redis or RabbitMQ (anything calling `database/engine`, `database/redis`, `database/rabbitmq`, `middleware`, or requiring `testContext` with a live stack) is "not testable at low cost" in a unit test. Do not mock the stack.

1. State it in the PR: "not testable at low cost: needs Elasticsearch".
2. Test the pure parts only (parsers, mappers, builders, validators) using only what the file already exports (no new export just for the test). If nothing is pure, write no test and say so.
3. Migrate the types anyway; `yarn check-ts` is the safety net.

## Generated GraphQL types

Types come from the schema through codegen: `yarn build:schema` (runs `build:types` then the schema script). Never hand-edit `src/generated/graphql.ts`; never run `yarn build:schema` unless the task asks (it rewrites generated files). Import with the path used by migrated neighbours, from `src/modules/administrativeArea/administrativeArea-domain.ts`:

```ts
import type { AdministrativeAreaAddInput, QueryAdministrativeAreasArgs } from '../../generated/graphql';
```

The relative path depends on depth: `'../generated/graphql'` from `src/database/`, `'../../generated/graphql'` from `src/modules/<name>/`. Prefer `import type` for types, a plain import for enums (`FilterMode`).

## Typing rules

- `any` is forbidden. Use `unknown` + narrowing, generated types, or a local `interface`.
- `as` and `@ts-expect-error` only with a one-line "why" comment.
- Typing changes no logic: no renamed exports, no reordered code, no behaviour change.
- Type signatures from the callers' contract (what the importers pass), not from what the body tolerates. Keep runtime guards untouched. A guard the type makes unreachable is not a step 4 bug: note it in the commit body as an observation.
- Renaming to `.ts`: drop `{type}` from JSDoc tags (`@param {string} input` becomes `@param input`), keep the descriptions.

```ts
export const refang = (input: string): string => { // callers pass a string
  if (!input || typeof input !== 'string') return input; // guard kept as is, now unreachable by type: commit body
```

```ts
// why: the stream event payload is validated upstream, the generated type is too wide
const input = event.data as EditInput;
```

## Check before commit

From `opencti-platform/opencti-graphql`:

```bash
yarn check-ts   # tsc -b. Type the migrated file first and run it before touching importers
yarn lint <file>   # eslint --quiet on that path (e.g. src/utils/refang.ts): success = exit 0, the timing/debug output is noise
```
