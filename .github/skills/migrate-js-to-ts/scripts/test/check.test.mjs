import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mergeBase, renamedToTs, muiSymbols, muiImports, muiChangedSinceHead, check, formatCheck } from '../lib/check.mjs';

const CLI = fileURLToPath(new URL('../diagnose.mjs', import.meta.url));
const FRONT = 'opencti-platform/opencti-front';
const POLICY = 'fds-migration/mui-regression-policy.generated.json';
const BASE = 'main';

const roots = [];
after(() => roots.forEach((root) => rmSync(root, { recursive: true, force: true })));

const git = (root, ...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' });
const write = (root, file, content) => {
  mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  writeFileSync(path.join(root, file), content);
};

// A temp git repo on branch `main`, with `files` committed as the base.
const buildRepo = (files, { policy = { enforced: { Button: 'Button', Tooltip: 'Tooltip', Badge: 'Badge' } } } = {}) => {
  const root = mkdtempSync(path.join(tmpdir(), 'migrate-check-'));
  roots.push(root);
  git(root, 'init', '-q', '-b', BASE);
  git(root, 'config', 'user.name', 'Test');
  git(root, 'config', 'user.email', 'test@example.com');
  git(root, 'config', 'commit.gpgsign', 'false');
  for (const [file, content] of Object.entries(files)) write(root, file, content);
  if (policy) write(root, POLICY, JSON.stringify(policy));
  git(root, 'add', '-A');
  git(root, 'commit', '-q', '-m', 'base');
  return root;
};

const body = (count, prefix = 'line') => Array.from({ length: count }, (_, i) => `export const ${prefix}${i} = ${i};`).join('\n');
const MUI_IMPORTS = "import { Button } from '@mui/material';\nimport Tooltip from '@mui/material/Tooltip';\n";

describe('muiSymbols', () => {
  test('named imports, aliases and type imports', () => {
    assert.deepEqual(muiSymbols("import { Button, Box as B } from '@mui/material';"), ['Button', 'Box']);
    assert.deepEqual(muiSymbols("import type { Theme } from '@mui/material/styles';"), ['Theme']);
  });

  test('default import uses the last path segment', () => {
    assert.deepEqual(muiSymbols("import Tooltip from '@mui/material/Tooltip';"), ['Tooltip']);
  });

  test('legacy filigran-ui is watched, other sources are not', () => {
    assert.deepEqual(muiSymbols("import { Badge } from '@filigran/ui';\nimport { Badge as B2 } from '@filigran/ui/atoms';"), ['Badge']);
    assert.deepEqual(muiSymbols("import { Button } from '@filigran/design-system';\nimport { x } from 'lodash';"), []);
  });

  test('imports are read line by line like the gate: a multi-line import is not seen', () => {
    assert.deepEqual(muiSymbols("import {\n  Button,\n} from '@mui/material';"), []);
  });
});

describe('muiImports and muiChangedSinceHead (Step 5)', () => {
  const MULTI = "import {\n  Tooltip,\n  Dialog,\n} from '@mui/material';\nimport { map } from 'ramda';\n";

  test('muiImports reads multi-line statements, normalised and sorted', () => {
    assert.deepEqual(muiImports(MULTI), ['@mui/material: { Dialog, Tooltip }']);
    assert.deepEqual(muiImports("import { Dialog, Tooltip } from '@mui/material';"), ['@mui/material: { Dialog, Tooltip }']);
    assert.deepEqual(muiImports("import Tooltip from '@mui/material/Tooltip';\nimport type { Theme } from '@mui/material/styles';"), [
      '@mui/material/Tooltip: Tooltip',
      '@mui/material/styles: type { Theme }',
    ]);
    assert.deepEqual(muiImports("import { x } from 'lodash';"), []);
  });

  test('lists a file whose multi-line MUI import lost a symbol, not one edited elsewhere', () => {
    const root = buildRepo({ [`${FRONT}/src/a.tsx`]: `${MULTI}${body(10)}\n`, [`${FRONT}/src/b.tsx`]: `${MULTI}${body(10)}\n` });
    write(root, `${FRONT}/src/a.tsx`, `import {\n  Tooltip,\n} from '@mui/material';\nimport { map } from 'ramda';\n${body(10)}\n`);
    write(root, `${FRONT}/src/b.tsx`, `import {\n  Dialog,\n  Tooltip,\n} from '@mui/material';\n${body(10)}\n`); // reordered, ramda dropped
    assert.deepEqual(muiChangedSinceHead(root), [`${FRONT}/src/a.tsx`]);
    assert.deepEqual(check(root, BASE).muiChangedSinceHead, [`${FRONT}/src/a.tsx`]);
    assert.match(formatCheck(check(root, BASE)), /MUI imports changed since HEAD: .*src\/a\.tsx/);
  });

  test('a moved import (same symbol, new path) is listed', () => {
    const root = buildRepo({ [`${FRONT}/src/a.tsx`]: `import { Tooltip } from '@mui/material';\n${body(10)}\n` });
    write(root, `${FRONT}/src/a.tsx`, `import Tooltip from '@mui/material/Tooltip';\n${body(10)}\n`);
    assert.deepEqual(muiChangedSinceHead(root), [`${FRONT}/src/a.tsx`]);
  });
});

describe('pure rename and base resolution', () => {
  const root = buildRepo({ [`${FRONT}/src/a.js`]: `${body(20)}\n`, [`${FRONT}/src/b.ts`]: 'export const b = 1;\n' });
  git(root, 'mv', `${FRONT}/src/a.js`, `${FRONT}/src/a.ts`);

  test('pure rename is ok', () => {
    const renames = renamedToTs(root, mergeBase(root, BASE));
    assert.deepEqual(renames, [{ from: `${FRONT}/src/a.js`, to: `${FRONT}/src/a.ts`, similarity: 100, level: 'ok' }]);
  });

  test('check() ties the base, the renames and the MUI prediction together', () => {
    const report = check(root, BASE);
    assert.equal(report.base, BASE);
    assert.equal(report.renames.length, 1);
    assert.deepEqual(report.mui, []);
  });

  test('unknown base throws "run git fetch"', () => {
    assert.throws(() => mergeBase(root, 'origin/nope'), { message: 'cannot resolve merge base against origin/nope, run git fetch' });
    assert.throws(() => check(root, 'origin/nope'), /run git fetch/);
  });
});

test('no rename → empty list', () => {
  const root = buildRepo({ [`${FRONT}/src/a.js`]: 'export const a = 1;\n' });
  write(root, `${FRONT}/src/a.js`, 'export const a = 2;\n');
  assert.deepEqual(renamedToTs(root, mergeBase(root, BASE)), []);
  assert.deepEqual(check(root, BASE).mui, []);
});

test('renames outside the two packages or not JS→TS are ignored', () => {
  const root = buildRepo({ 'scripts/a.js': `${body(20)}\n`, [`${FRONT}/src/b.js`]: `${body(20, 'b')}\n`, [`${FRONT}/src/c.ts`]: `${body(20, 'c')}\n` });
  git(root, 'mv', 'scripts/a.js', 'scripts/a.ts');
  git(root, 'mv', `${FRONT}/src/b.js`, `${FRONT}/src/b.mjs`);
  git(root, 'mv', `${FRONT}/src/c.ts`, `${FRONT}/src/c2.ts`);
  assert.deepEqual(renamedToTs(root, mergeBase(root, BASE)), []);
});

test('unstaged edits after git mv are measured', () => {
  const original = body(10);
  const root = buildRepo({ [`${FRONT}/src/a.js`]: `${original}\n` });
  git(root, 'mv', `${FRONT}/src/a.js`, `${FRONT}/src/a.ts`);
  const [pure] = renamedToTs(root, mergeBase(root, BASE));
  assert.equal(pure.similarity, 100);
  // rewrite the last 2 lines of 10 without staging
  write(root, `${FRONT}/src/a.ts`, `${original.split('\n').slice(0, 8).join('\n')}\nexport const edited8 = 8;\nexport const edited9 = 9;\n`);
  const [edited] = renamedToTs(root, mergeBase(root, BASE));
  assert.equal(edited.to, `${FRONT}/src/a.ts`);
  assert.ok(edited.similarity < 100 && edited.similarity >= 50, `similarity ${edited.similarity}`);
  assert.equal(edited.level, edited.similarity >= 70 ? 'ok' : 'warn');
});

test('heavy rewrite is lost and every enforced MUI import counts', () => {
  const root = buildRepo({ [`${FRONT}/src/a.jsx`]: `${MUI_IMPORTS}${body(10)}\n` });
  git(root, 'mv', `${FRONT}/src/a.jsx`, `${FRONT}/src/a.tsx`);
  write(root, `${FRONT}/src/a.tsx`, `${MUI_IMPORTS}${body(40, 'fresh')}\n`);
  const from = mergeBase(root, BASE);
  const renames = renamedToTs(root, from);
  assert.deepEqual(renames, [{ from: `${FRONT}/src/a.jsx`, to: `${FRONT}/src/a.tsx`, similarity: 0, level: 'lost' }]);
  assert.deepEqual(check(root, BASE).mui, [
    { file: `${FRONT}/src/a.tsx`, added: ['Button', 'Tooltip'], violations: ['Button', 'Tooltip'] },
  ]);
});

test('kept rename only reports newly added MUI imports', () => {
  const root = buildRepo({ [`${FRONT}/src/a.jsx`]: `${MUI_IMPORTS}${body(30)}\n` });
  git(root, 'mv', `${FRONT}/src/a.jsx`, `${FRONT}/src/a.tsx`);
  write(root, `${FRONT}/src/a.tsx`, `${MUI_IMPORTS}import { Badge, Box } from '@mui/material';\n${body(30)}\n`);
  const from = mergeBase(root, BASE);
  const renames = renamedToTs(root, from);
  assert.equal(renames[0].level, 'ok');
  assert.deepEqual(check(root, BASE).mui, [
    { file: `${FRONT}/src/a.tsx`, added: ['Badge', 'Box'], violations: ['Badge'] },
  ]);
});

test('missing policy file → error, like the gate', () => {
  const root = buildRepo({ [`${FRONT}/src/a.jsx`]: `${body(10)}\n` }, { policy: null });
  git(root, 'mv', `${FRONT}/src/a.jsx`, `${FRONT}/src/a.tsx`);
  assert.throws(() => check(root, BASE), /MUI policy file missing/);
});

test('MUI imports added to tests or importers count, not only to renamed files', () => {
  const root = buildRepo({
    [`${FRONT}/src/a.jsx`]: `${body(30)}\n`,
    [`${FRONT}/src/user.jsx`]: `import { Box } from '@mui/material';\n${body(5)}\n`,
  });
  git(root, 'mv', `${FRONT}/src/a.jsx`, `${FRONT}/src/a.tsx`);
  write(root, `${FRONT}/src/a.test.tsx`, MUI_IMPORTS);
  write(root, `${FRONT}/src/user.jsx`, `import { Box, Badge } from '@mui/material';\n${body(5)}\n`);
  write(root, `${FRONT}/src/notes.md`, "import { Button } from '@mui/material';\n");
  git(root, 'add', '-A');
  const report = check(root, BASE);
  assert.deepEqual(report.mui, [
    { file: `${FRONT}/src/a.test.tsx`, added: ['Button', 'Tooltip'], violations: ['Button', 'Tooltip'] },
    { file: `${FRONT}/src/user.jsx`, added: ['Badge'], violations: ['Badge'] },
  ]);
  assert.match(formatCheck(report), /a\.test\.tsx.*Button/);
});

test('CLI --check without a policy file exits 2', () => {
  const root = buildRepo({ [`${FRONT}/src/a.js`]: `${body(10)}\n` }, { policy: null });
  const result = spawnSync(process.execPath, [CLI, '--check', '--base', BASE], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /MUI policy file missing/);
});

describe('formatCheck', () => {
  test('lists each rename with its level and the violations', () => {
    const text = formatCheck({
      base: 'origin/master',
      renames: [
        { from: 'p/a.js', to: 'p/a.ts', similarity: 92, level: 'ok' },
        { from: 'p/b.jsx', to: 'p/b.tsx', similarity: 0, level: 'lost' },
      ],
      mui: [
        { file: 'p/a.ts', added: [], violations: [] },
        { file: 'p/b.tsx', added: ['Button'], violations: ['Button'] },
      ],
    });
    assert.match(text, /p\/a\.js → p\/a\.ts.*92 %.*ok/);
    assert.match(text, /p\/b\.jsx → p\/b\.tsx.*lost/);
    assert.match(text, /p\/b\.tsx.*Button/);
  });

  const lostReport = (violations) => ({
    base: 'origin/master',
    renames: [{ from: 'p/b.jsx', to: 'p/b.tsx', similarity: 30, level: 'lost' }],
    mui: [{ file: 'p/b.tsx', added: violations, violations }],
  });

  test('a lost rename with an MUI violation: lighten the diff, blame loss not offered', () => {
    const text = formatCheck(lostReport(['Button']));
    assert.match(text, /p\/b\.jsx → p\/b\.tsx.*lost.*lighten the diff \(rely on inference, do not reformat\)/);
    assert.match(text, /blocked/);
    assert.doesNotMatch(text, /git blame/);
    assert.doesNotMatch(text, /rename alone/);
  });

  test('a lost rename without MUI violation: lighten the diff or accept losing git blame', () => {
    const text = formatCheck(lostReport([]));
    assert.match(text, /p\/b\.jsx → p\/b\.tsx.*lost.*lighten the diff \(rely on inference, do not reformat\).*accept losing git blame/);
    assert.doesNotMatch(text, /blocked/);
    assert.doesNotMatch(text, /rename alone/);
  });

  test('says so when nothing was renamed', () => {
    assert.equal(formatCheck({ base: 'origin/master', renames: [], mui: [] }), 'no JS→TS rename against origin/master\n');
  });
});

describe('CLI --check', () => {
  const run = (root, ...args) => spawnSync(process.execPath, [CLI, '--check', ...args], { cwd: root, encoding: 'utf8' });

  test('no rename → message, exit 0', () => {
    const root = buildRepo({ [`${FRONT}/src/a.js`]: 'export const a = 1;\n' });
    const result = run(root, '--base', BASE);
    assert.equal(result.status, 0);
    assert.equal(result.stdout.trim(), `no JS→TS rename against ${BASE}`);
  });

  test('unresolved base → stderr, exit 2', () => {
    const root = buildRepo({ [`${FRONT}/src/a.js`]: 'export const a = 1;\n' });
    const result = run(root, '--base', 'origin/nope');
    assert.equal(result.status, 2);
    assert.match(result.stderr, /cannot resolve merge base against origin\/nope, run git fetch/);
  });

  test('ok rename → exit 0; --json prints the report', () => {
    const root = buildRepo({ [`${FRONT}/src/a.js`]: `${body(20)}\n` });
    git(root, 'mv', `${FRONT}/src/a.js`, `${FRONT}/src/a.ts`);
    assert.equal(run(root, '--base', BASE).status, 0);
    const json = run(root, '--base', BASE, '--json');
    assert.equal(json.status, 0);
    assert.equal(JSON.parse(json.stdout).renames[0].level, 'ok');
  });

  test('lost rename → exit 1', () => {
    const root = buildRepo({ [`${FRONT}/src/a.js`]: `${body(10)}\n` });
    git(root, 'mv', `${FRONT}/src/a.js`, `${FRONT}/src/a.ts`);
    write(root, `${FRONT}/src/a.ts`, `${body(40, 'fresh')}\n`);
    assert.equal(run(root, '--base', BASE).status, 1);
  });

  test('enforced MUI import added to a kept rename → exit 1', () => {
    const root = buildRepo({ [`${FRONT}/src/a.js`]: `${body(30)}\n` });
    git(root, 'mv', `${FRONT}/src/a.js`, `${FRONT}/src/a.ts`);
    write(root, `${FRONT}/src/a.ts`, `import { Badge } from '@mui/material';\n${body(30)}\n`);
    assert.equal(run(root, '--base', BASE).status, 1);
  });

  test('--base without --check or without a value is a usage error', () => {
    const root = buildRepo({ [`${FRONT}/src/a.js`]: 'export const a = 1;\n' });
    assert.equal(spawnSync(process.execPath, [CLI, '--base', BASE, 'x.js'], { cwd: root, encoding: 'utf8' }).status, 2);
    assert.equal(run(root, '--base').status, 2);
  });
});
