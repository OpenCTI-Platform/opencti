import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { listSourceFiles } from '../lib/repo.mjs';
import { parseImportSpecifiers, loadAliases, resolveSpecifier, buildImportIndex } from '../lib/imports.mjs';
import { FRONT, BACK, buildFixture, writeFixtureFile } from './fixture.mjs';

let root;
let aliases;
before(() => {
  ({ root } = buildFixture());
  aliases = loadAliases(root);
});
after(() => rmSync(root, { recursive: true, force: true }));

test('parseImportSpecifiers covers every import form', () => {
  assert.deepEqual(parseImportSpecifiers(`import a from 'a';\nimport 'b';\nexport * from './c';\nexport { d } from "./d";\nconst e = await import('./e');\nconst f = require('./f');`).sort(), ['./c', './d', './e', './f', 'a', 'b']);
});
test('parseImportSpecifiers handles multi-line named imports and ignores plain exports', () => {
  assert.deepEqual(parseImportSpecifiers("import {\n  a,\n  b,\n} from './m';\nexport const s = 'not-an-import';\n"), ['./m']);
});
test('loadAliases normalises the tsconfig paths to repo-relative targets', () => {
  assert.deepEqual(aliases, [
    { prefix: '@common/', target: `${FRONT}/src/components/common/` },
    { prefix: '@components/', target: `${FRONT}/src/private/components/` },
    { prefix: 'src/', target: `${FRONT}/src/` },
  ]);
});
test('loadAliases returns [] when tsconfig.front.json is missing', () => {
  assert.deepEqual(loadAliases(path.join(root, 'nowhere')), []);
});
const withTsconfig = (content, fn) => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'migrate-tsconfig-'));
  try {
    writeFixtureFile(tmp, `${FRONT}/tsconfig.front.json`, content);
    fn(tmp);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
};
test('loadAliases fails loudly, naming the file, on invalid JSON', () => {
  withTsconfig('{ "compilerOptions": { "paths": { "src/*": ["./src/*"], }, }, }', (tmp) => {
    assert.throws(() => loadAliases(tmp), /tsconfig\.front\.json/);
  });
});
test('loadAliases fails loudly, naming the file, on an unexpected paths shape', () => {
  withTsconfig('{ "compilerOptions": { "paths": [] } }', (tmp) => {
    assert.throws(() => loadAliases(tmp), /tsconfig\.front\.json.*paths/);
  });
  withTsconfig('{ "compilerOptions": { "paths": { "src/*": "./src/*" } } }', (tmp) => {
    assert.throws(() => loadAliases(tmp), /tsconfig\.front\.json.*src\/\*/);
  });
});
test('loadAliases returns [] when the tsconfig has no paths', () => {
  withTsconfig('{ "compilerOptions": {} }', (tmp) => assert.deepEqual(loadAliases(tmp), []));
});
test('resolveSpecifier handles extensions, index and aliases', () => {
  assert.equal(resolveSpecifier('./utils', FRONT + '/src/C.ts', root, aliases), FRONT + '/src/utils/index.js');
  assert.equal(resolveSpecifier('@components/B', FRONT + '/src/private/components/A.tsx', root, aliases), FRONT + '/src/private/components/B.jsx');
  assert.equal(resolveSpecifier('src/utils/Time', FRONT + '/src/private/components/A.tsx', root, aliases), FRONT + '/src/utils/Time.js');
  assert.equal(resolveSpecifier('src/utils/Time', BACK + '/src/y.ts', root, aliases), null);
  assert.equal(resolveSpecifier('react', FRONT + '/src/C.ts', root, aliases), null);
});
test('resolveSpecifier keeps an explicit extension and returns null for a missing file', () => {
  assert.equal(resolveSpecifier('./utils/Time.js', FRONT + '/src/C.ts', root, aliases), FRONT + '/src/utils/Time.js');
  assert.equal(resolveSpecifier('./missing', FRONT + '/src/C.ts', root, aliases), null);
});
test('buildImportIndex lists every importer of Time.js', () => {
  const index = buildImportIndex(root, listSourceFiles(root), aliases);
  assert.deepEqual(index.get(FRONT + '/src/utils/Time.js'), [FRONT + '/src/C.ts', FRONT + '/src/private/components/A.tsx', FRONT + '/src/utils/index.js']);
  assert.deepEqual(index.get(BACK + '/src/x.js'), [BACK + '/src/y.ts']);
});
