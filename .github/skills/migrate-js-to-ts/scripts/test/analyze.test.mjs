import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { isTestFile, isOwnUnitTest, parseExports, frontFlags, diagnose, formatDiagnostic } from '../lib/analyze.mjs';
import { FRONT, BACK, buildFixture, writeFixtureFile } from './fixture.mjs';

const CLI = fileURLToPath(new URL('../diagnose.mjs', import.meta.url));
const lines = (count) => `${Array.from({ length: count }, (_, i) => `// line ${i + 1}`).join('\n')}\n`;

const CLASS_COMPONENT = `import React, { Component } from 'react';
import { graphql } from 'react-relay';
import withStyles from '@mui/styles/withStyles';

class Widget extends Component {
  render() { return null; }
}

export const query = graphql\`query WidgetQuery { about { version } }\`;
export default withStyles({})(Widget);
`;

let root;
before(() => {
  ({ root } = buildFixture());
  writeFixtureFile(root, `${FRONT}/src/utils/Time.test.ts`, "import { now } from './Time';\n");
  writeFixtureFile(root, `${FRONT}/src/Big.js`, lines(1001));
  writeFixtureFile(root, `${FRONT}/src/Widget.jsx`, CLASS_COMPONENT);
  writeFixtureFile(root, `${FRONT}/src/Uses.js`, "import { f } from '@components/B';\nimport { x } from './Widget';\nimport { y } from './C';\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Cov.js`, 'export const a = 1;\nexport const b = 2;\nexport const ab = 3;\nexport default function main() {}\n');
  writeFixtureFile(root, `${FRONT}/src/cov/Cov.test.js`, "import main, { a } from './Cov';\ntest('a', () => expect(a).toBe(1));\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Cov.usage.test.tsx`, "import * as cov from 'src/cov/Cov';\ncov.b();\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Mock.test.tsx`, "import { vi } from 'vitest';\nvi.mock('./Cov', () => ({ a: 1 }));\n");
  writeFixtureFile(root, `${FRONT}/src/cov/JestMock.test.js`, "jest.mock('src/cov/Cov');\njest.mock('./Other');\n");
  writeFixtureFile(root, `${FRONT}/src/mocks/Dynamic.test.ts`, "vi.mock(import('../cov/Other'), async () => ({}));\nvi.doMock('../cov/Named');\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Other.js`, 'export const o = 1;\n');
  writeFixtureFile(root, `${FRONT}/src/cov/Named.js`, 'export default 1;\n');
  writeFixtureFile(root, `${FRONT}/src/cov/Named.test.js`, "import { default as n } from './Named';\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Nothing.test.js`, "import './Nothing';\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Nothing.js`, 'export const z = 1;\nexport default 2;\n');
  writeFixtureFile(root, `${FRONT}/src/cov/Get.js`, 'export const get = 1;\nexport const set = 2;\n');
  writeFixtureFile(root, `${FRONT}/src/cov/Get.test.js`, "import { set } from './Get';\nconst get = new Map();\nget.size;\nset();\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Ns.js`, 'export const get = 1;\nexport const put = 2;\n');
  writeFixtureFile(root, `${FRONT}/src/cov/Ns.test.js`, "import * as m from './Ns';\nm.get();\nconst put = 1;\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Obj.js`, 'export default { run: 1 };\n');
  writeFixtureFile(root, `${FRONT}/src/cov/TypeOnly.js`, 'export default 1;\nexport const t = 1;\n');
  writeFixtureFile(root, `${FRONT}/src/cov/TypeOnly.test.ts`, "import type { X } from './TypeOnly';\nimport type Y from './TypeOnly';\nconst t = 1;\n");
  writeFixtureFile(root, `${FRONT}/src/cov/Other.test.js`, "import { a } from './Elsewhere';\nimport { o } from './Other';\n");
  // own unit test + integration test (back), own test + another module's test + helper (front)
  writeFixtureFile(root, `${BACK}/src/utils/own.js`, 'export const unitCovered = 1;\nexport const integrationOnly = 2;\n');
  writeFixtureFile(root, `${BACK}/tests/01-unit/utils/own-test.ts`, "import { unitCovered } from '../../../src/utils/own';\n");
  writeFixtureFile(root, `${BACK}/tests/03-integration/own-it-test.js`, "import { unitCovered, integrationOnly } from '../../src/utils/own';\n");
  writeFixtureFile(root, `${BACK}/src/utils/itonly.js`, 'export const a = 1;\n');
  writeFixtureFile(root, `${BACK}/tests/03-integration/itonly-test.js`, "import { a } from '../../src/utils/itonly';\n");
  writeFixtureFile(root, `${FRONT}/src/shared/Shared.js`, 'export const s1 = 1;\nexport const s2 = 2;\n');
  writeFixtureFile(root, `${FRONT}/src/shared/Shared.test.js`, "import { s1 } from './Shared';\n");
  writeFixtureFile(root, `${FRONT}/src/elsewhere/Consumer.test.tsx`, "import { s1, s2 } from 'src/shared/Shared';\n");
  writeFixtureFile(root, `${FRONT}/src/utils/tests/helper.tsx`, "import { s1 } from 'src/shared/Shared';\n");
  writeFixtureFile(root, `${FRONT}/src/named/Named2.js`, 'export const n = 1;\n');
  writeFixtureFile(root, `${FRONT}/src/named/specs/Named2.test.js`, "import { n } from '../Named2';\n");
  // a back file imported by its own unit tests and by another module's unit test
  writeFixtureFile(root, `${BACK}/src/utils/shared.js`, 'export const s = 1;\nexport const t = 2;\n');
  writeFixtureFile(root, `${BACK}/tests/01-unit/utils/shared-test.ts`, "import { s } from '../../../src/utils/shared';\n");
  writeFixtureFile(root, `${BACK}/tests/01-unit/utils/shared-guards-test.ts`, "import { s } from '../../../src/utils/shared';\n");
  // shared-export-test.ts is the test of the shared-export module, which imports shared too
  writeFixtureFile(root, `${BACK}/src/utils/shared-export.ts`, "import { s } from './shared';\nexport const e = s;\n");
  writeFixtureFile(root, `${BACK}/tests/01-unit/utils/shared-export-test.ts`, "import { s } from '../../../src/utils/shared';\nimport { e } from '../../../src/utils/shared-export';\n");
  writeFixtureFile(root, `${BACK}/tests/01-unit/config/configPreset-test.ts`, "import { s, t } from '../../../src/utils/shared';\n");
  writeFixtureFile(root, `${BACK}/tests/01-unit/utils/sharedState-test.ts`, "import { t } from '../../../src/utils/shared';\n");
  // MUI imports, one of them enforced by the design-system policy
  writeFixtureFile(root, `${FRONT}/src/mui/Subscription.jsx`, "import Tooltip from '@mui/material/Tooltip';\nimport { Button } from '@mui/material';\nexport default 1;\n");
  writeFixtureFile(root, 'fds-migration/mui-regression-policy.generated.json', JSON.stringify({ enforced: { Tooltip: 'Tooltip' } }));
  writeFixtureFile(root, `${BACK}/src/migrations/1600-init.js`, 'export const up = () => {};\n');
  for (let i = 1; i <= 6; i += 1) writeFixtureFile(root, `${FRONT}/src/batch/small${i}.js`, lines(10));
  for (let i = 1; i <= 2; i += 1) writeFixtureFile(root, `${FRONT}/src/batch/mid${i}.js`, lines(800));
  // the CLI resolves the repository root with git
  execFileSync('git', ['init', '-q', root]);
});
after(() => rmSync(root, { recursive: true, force: true }));

test('isTestFile', () => {
  assert.equal(isTestFile('a/b/Time.test.ts'), true);
  assert.equal(isTestFile('a/b/Time.test.jsx'), true);
  assert.equal(isTestFile('a/b/time-test.js'), true);
  assert.equal(isTestFile(`${BACK}/tests/01-unit/x.js`), true);
  assert.equal(isTestFile(`${FRONT}/src/utils/Time.js`), false);
  assert.equal(isTestFile(`${FRONT}/src/contests/Time.js`), false);
});

test('Time.js report', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/utils/Time.js']);
  assert.deepEqual(r.importers, [FRONT + '/src/C.ts', FRONT + '/src/private/components/A.tsx', FRONT + '/src/utils/index.js']);
  assert.deepEqual(r.ownUnitTests, [FRONT + '/src/utils/Time.test.ts']);
  assert.deepEqual(r.otherTests, []);
  assert.equal(r.sizeLevel, 'ok'); assert.equal(r.excluded, null);
  assert.equal(r.package, 'frontend');
  assert.equal(r.lines, 1);
  assert.deepEqual(r.exports, ['now']);
  assert.deepEqual(r.jsImports, []);
  assert.deepEqual(r.front, { relay: false, classComponent: false, withStyles: false, compose: false });
});

test('importersTyped counts the .ts and .tsx importers', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/utils/Time.js']);
  assert.equal(r.importers.length, 3);
  assert.equal(r.importersTyped, 2);
});

test('coveredExports: an export is covered when a test mentions its name as a whole word', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/cov/Cov.js']);
  assert.deepEqual(r.ownUnitTests, [FRONT + '/src/cov/Cov.test.js', FRONT + '/src/cov/Cov.usage.test.tsx']);
  // `a` is a named import, `b` is used as cov.b, `ab` is never imported; default is imported by Cov.test.js
  assert.deepEqual(r.coveredExports, ['a', 'b', 'default']);
  assert.deepEqual(r.uncoveredExports, ['ab']);
});

test('coveredExports: default needs a default import; unsure means uncovered', () => {
  const [named, nothing] = diagnose(root, [FRONT + '/src/cov/Named.js', FRONT + '/src/cov/Nothing.js']).files;
  assert.deepEqual(named.coveredExports, ['default']);
  assert.deepEqual(nothing.coveredExports, []);
  assert.deepEqual(nothing.uncoveredExports, ['z', 'default']);
  const { files: [time] } = diagnose(root, [FRONT + '/src/utils/Time.js']);
  assert.deepEqual(time.coveredExports, ['now']);
  assert.deepEqual(time.uncoveredExports, []);
});

test('coveredExports: a name present in a test as an unrelated identifier is not covered', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/cov/Get.js']);
  assert.deepEqual(r.coveredExports, ['set']);
  assert.deepEqual(r.uncoveredExports, ['get']);
});

test('coveredExports: namespace usage m.name covers the export, the other names stay uncovered', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/cov/Ns.js']);
  assert.deepEqual(r.coveredExports, ['get']);
  assert.deepEqual(r.uncoveredExports, ['put']);
});

test('coveredExports: import type is neither a default import nor a covered export', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/cov/TypeOnly.js']);
  assert.deepEqual(r.coveredExports, []);
  assert.deepEqual(r.uncoveredExports, ['t', 'default']);
});

test('coveredExports: only the named imports of the target count, not those of another module', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/cov/Other.js']);
  assert.deepEqual(r.coveredExports, ['o']);
});

test('isOwnUnitTest: a test named after the file, under tests/01-unit (back) or X.test.* (front)', () => {
  const back = `${BACK}/src/utils/own.js`;
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/utils/own-test.ts`, back), true);
  assert.equal(isOwnUnitTest(`${BACK}/tests/03-integration/own-it-test.js`, back), false);
  assert.equal(isOwnUnitTest(`${BACK}/tests/utils/testQueryHelper.ts`, back), false);
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/utils/own-export-test.ts`, back), true); // named after it, with a suffix
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/config/configPreset-test.ts`, back), false); // another module's test
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/utils/ownership-test.ts`, back), false); // longer name, not the file
  // a longer module stem that prefixes the test name takes the test
  const stems = new Set(['own', 'own-export']);
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/utils/own-export-test.ts`, back, stems), false);
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/utils/own-guards-test.ts`, back, stems), true);
  assert.equal(isOwnUnitTest(`${BACK}/tests/01-unit/utils/own-test.ts`, back, stems), true);
  const front = `${FRONT}/src/shared/Shared.js`;
  assert.equal(isOwnUnitTest(`${FRONT}/src/shared/Shared.test.js`, front), true);
  assert.equal(isOwnUnitTest(`${FRONT}/src/shared/Other.test.tsx`, front), false); // next to the file, another module's test
  assert.equal(isOwnUnitTest(`${FRONT}/src/shared/SharedList.test.tsx`, front), false);
  assert.equal(isOwnUnitTest(`${FRONT}/src/shared/specs/Shared.test.ts`, front), true); // named after it
  assert.equal(isOwnUnitTest(`${FRONT}/src/elsewhere/Consumer.test.tsx`, front), false);
  assert.equal(isOwnUnitTest(`${FRONT}/src/shared/helper.tsx`, front), false); // next to it, not a test file
  assert.equal(isOwnUnitTest(`${FRONT}/src/utils/tests/helper.tsx`, front), false);
});

test('back: coverage counts the own unit test only, the integration test is listed apart', () => {
  const { files: [r] } = diagnose(root, [BACK + '/src/utils/own.js']);
  assert.deepEqual(r.ownUnitTests, [BACK + '/tests/01-unit/utils/own-test.ts']);
  assert.deepEqual(r.otherTests, [BACK + '/tests/03-integration/own-it-test.js']);
  assert.deepEqual(r.coveredExports, ['unitCovered']);
  assert.deepEqual(r.uncoveredExports, ['integrationOnly']); // the integration test imports it, but does not count
  assert.equal('tests' in r, false);
});

test('back: a file with integration tests only has no own unit test and no covered export', () => {
  const { files: [r] } = diagnose(root, [BACK + '/src/utils/itonly.js']);
  assert.deepEqual(r.ownUnitTests, []);
  assert.deepEqual(r.otherTests, [BACK + '/tests/03-integration/itonly-test.js']);
  assert.deepEqual(r.coveredExports, []);
  assert.deepEqual(r.uncoveredExports, ['a']);
});

test('back: a unit test of another module that imports the file is an other test, even when its name starts with the stem', () => {
  const { files: [r] } = diagnose(root, [BACK + '/src/utils/shared.js']);
  assert.deepEqual(r.ownUnitTests, [BACK + '/tests/01-unit/utils/shared-guards-test.ts', BACK + '/tests/01-unit/utils/shared-test.ts']);
  assert.deepEqual(r.otherTests, [
    BACK + '/tests/01-unit/config/configPreset-test.ts',
    BACK + '/tests/01-unit/utils/shared-export-test.ts', // the test of the shared-export module
    BACK + '/tests/01-unit/utils/sharedState-test.ts',
  ]);
  assert.deepEqual(r.coveredExports, ['s']);
  assert.deepEqual(r.uncoveredExports, ['t']); // only the other tests import it
});

test('muiEnforced lists the MUI imports the design-system policy enforces', () => {
  const [mui, time, own] = diagnose(root, [FRONT + '/src/mui/Subscription.jsx', FRONT + '/src/utils/Time.js', BACK + '/src/utils/own.js']).files;
  assert.deepEqual(mui.muiEnforced, ['Tooltip']);
  assert.deepEqual(time.muiEnforced, []);
  assert.deepEqual(own.muiEnforced, []);
  assert.match(formatDiagnostic(diagnose(root, [FRONT + '/src/mui/Subscription.jsx'])), /⚠ MUI imports enforced by the design system: Tooltip → a lost rename \(similarity < 50\) fails the MUI gate/);
  assert.doesNotMatch(formatDiagnostic(diagnose(root, [FRONT + '/src/utils/Time.js'])), /MUI/);
});

test('muiEnforced is null when a file imports MUI and the policy file is missing', () => {
  const { root: bare } = buildFixture();
  try {
    writeFixtureFile(bare, `${FRONT}/src/Tip.jsx`, "import Tooltip from '@mui/material/Tooltip';\n");
    const report = diagnose(bare, [FRONT + '/src/Tip.jsx', FRONT + '/src/utils/Time.js']);
    assert.equal(report.files[0].muiEnforced, null);
    assert.deepEqual(report.files[1].muiEnforced, []); // no MUI import: no policy needed
    assert.match(formatDiagnostic(report), /MUI policy file missing: the MUI gate risk is unknown/);
  } finally {
    rmSync(bare, { recursive: true, force: true });
  }
});

test('front: other modules\' tests and helpers are otherTests; a test named after the file counts as own', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/shared/Shared.js']);
  assert.deepEqual(r.ownUnitTests, [FRONT + '/src/shared/Shared.test.js']);
  assert.deepEqual(r.otherTests, [FRONT + '/src/elsewhere/Consumer.test.tsx', FRONT + '/src/utils/tests/helper.tsx']);
  assert.deepEqual(r.coveredExports, ['s1']);
  assert.deepEqual(r.uncoveredExports, ['s2']);
  const { files: [named] } = diagnose(root, [FRONT + '/src/named/Named2.js']);
  assert.deepEqual(named.ownUnitTests, [FRONT + '/src/named/specs/Named2.test.js']);
});

test('formatDiagnostic lists the other tests apart from the own unit tests', () => {
  const text = formatDiagnostic(diagnose(root, [BACK + '/src/utils/own.js', BACK + '/src/utils/itonly.js']));
  assert.match(text, /Own unit tests: own-test\.ts \(covers 1\/2 exports\)\n  Other tests \(information, never extended\): .*tests\/03-integration\/own-it-test\.js/);
  assert.match(text, /Own unit tests: none\n  Other tests \(information, never extended\): .*itonly-test\.js/);
});

test('mockedBy lists the tests that vi.mock or jest.mock the file', () => {
  const [cov, other, time] = diagnose(root, [FRONT + '/src/cov/Cov.js', FRONT + '/src/cov/Other.js', FRONT + '/src/utils/Time.js']).files;
  assert.deepEqual(cov.mockedBy, [FRONT + '/src/cov/JestMock.test.js', FRONT + '/src/cov/Mock.test.tsx']);
  assert.deepEqual(other.mockedBy, [FRONT + '/src/cov/JestMock.test.js', FRONT + '/src/mocks/Dynamic.test.ts']);
  assert.deepEqual(time.mockedBy, []);
});

test('errors do not stop the other files', () => {
  const rep = diagnose(root, [FRONT + '/src/utils/Time.js', FRONT + '/src/missing.js', FRONT + '/src/private/components/A.tsx', 'README.md']);
  assert.equal(rep.files.length, 1);
  assert.deepEqual(rep.errors.map((e) => e.message), ['file not found', 'already TypeScript', 'not in opencti-graphql or opencti-front']);
});

test('a path outside the repository is an error, not a crash', () => {
  const rep = diagnose(root, ['../elsewhere/x.js']);
  assert.deepEqual(rep.files, []);
  assert.deepEqual(rep.errors, [{ file: '../elsewhere/x.js', message: 'not in opencti-graphql or opencti-front' }]);
});

test('relative paths are resolved against cwd', () => {
  const { files: [r] } = diagnose(root, ['utils/Time.js'], `${root}/${FRONT}/src`);
  assert.equal(r.file, FRONT + '/src/utils/Time.js');
});

test('front flags and size', () => {
  const { files: [widget, big] } = diagnose(root, [FRONT + '/src/Widget.jsx', FRONT + '/src/Big.js']);
  assert.deepEqual(widget.front, { relay: true, classComponent: true, withStyles: true, compose: false });
  assert.equal(widget.sizeLevel, 'ok');
  assert.equal(big.lines, 1001);
  assert.equal(big.sizeLevel, 'split-required');
  assert.equal(frontFlags('export default compose(a, b)(X);').compose, true);
  assert.equal(frontFlags('class A extends React.PureComponent {}').classComponent, true);
});

test('backend files have no front flags and migrations are excluded', () => {
  const { files: [m, x] } = diagnose(root, [BACK + '/src/migrations/1600-init.js', BACK + '/src/x.js']);
  assert.equal(m.front, null);
  assert.match(m.excluded, /migration/);
  assert.equal(x.excluded, null);
  assert.deepEqual(x.importers, [BACK + '/src/y.ts']);
});

test('jsImports lists the resolved imports that are still JavaScript', () => {
  const { files: [r] } = diagnose(root, [FRONT + '/src/Uses.js']);
  assert.deepEqual(r.jsImports, [FRONT + '/src/Widget.jsx', FRONT + '/src/private/components/B.jsx']);
});

test('batch advice', () => {
  const small = (n) => Array.from({ length: n }, (_, i) => `${FRONT}/src/batch/small${i + 1}.js`);
  const mid = [1, 2].map((i) => `${FRONT}/src/batch/mid${i}.js`);
  assert.deepEqual(diagnose(root, small(6)).batch, { fileCount: 6, totalLines: 60, advice: 'split-pr' });
  assert.deepEqual(diagnose(root, mid).batch, { fileCount: 2, totalLines: 1600, advice: 'split-pr' });
  assert.deepEqual(diagnose(root, small(2)).batch, { fileCount: 2, totalLines: 20, advice: 'ok' });
  assert.equal(diagnose(root, small(5)).batch.advice, 'ok');
});

test('parseExports', () => {
  assert.deepEqual(parseExports('export const a = 1;\nexport function b() {}\nexport { c, d as e };\nexport default X;').sort(), ['a', 'b', 'c', 'default', 'e']);
  assert.deepEqual(parseExports('export let l = 1;\nexport async function f() {}\nexport class K {}\n').sort(), ['K', 'f', 'l']);
  assert.deepEqual(parseExports('export { a as default };\nconst s = "export const nope";').sort(), ['default']);
});

test('formatDiagnostic renders the summary and ends with the route', () => {
  const text = formatDiagnostic(diagnose(root, [FRONT + '/src/utils/Time.js', FRONT + '/src/Big.js', BACK + '/src/migrations/1600-init.js', FRONT + '/src/missing.js']));
  assert.match(text, /^Diagnostic — 3 files · back \+ front/);
  assert.match(text, /src\/utils\/Time\.js\s+1 line · imported by 3 files \(2 in TypeScript\)/);
  assert.match(text, /Own unit tests: Time\.test\.ts \(covers 1\/1 exports\)/);
  assert.match(text, /opencti-platform\/opencti-graphql\/src\/migrations\/1600-init\.js/); // both packages: full paths
  assert.match(text, /Own unit tests: Time\.test\.ts/);
  assert.match(text, /Exports: now/);
  assert.match(text, /1001 lines/);
  assert.match(text, /split required/i);
  assert.match(text, /excluded: historical database migration/);
  assert.match(text, /missing\.js: file not found/);
  const last = text.trimEnd().split('\n').at(-1);
  assert.equal(last, 'Route: 1 issue → tests · typing · 1 commit per fix · light modernisation → 1 PR');
});

test('formatDiagnostic prints the mocking tests on their own line', () => {
  const text = formatDiagnostic(diagnose(root, [FRONT + '/src/cov/Cov.js', FRONT + '/src/cov/Other.js']));
  assert.match(text, /Own unit tests: Cov\.test\.js, Cov\.usage\.test\.tsx \(covers 3\/4 exports\)/);
  assert.match(text, /Mocked by: JestMock\.test\.js, Mock\.test\.tsx\n/);
  assert.match(text, /Own unit tests: Other\.test\.js \(covers 1\/1 exports\)\n  Other tests \(information, never extended\): src\/mocks\/Dynamic\.test\.ts\n  Mocked by: JestMock\.test\.js, Dynamic\.test\.ts\n/);
  assert.doesNotMatch(formatDiagnostic(diagnose(root, [FRONT + '/src/utils/Time.js'])), /Mocked by/);
});

test('formatDiagnostic warns about a large batch and about JS imports', () => {
  const text = formatDiagnostic(diagnose(root, [FRONT + '/src/Uses.js', ...[1, 2].map((i) => `${FRONT}/src/batch/mid${i}.js`)]));
  assert.match(text, /Large batch/);
  assert.match(text, /imports src\/Widget\.jsx \(still in JS\)/);
});

const runCli = (...args) => spawnSync(process.execPath, [CLI, ...args], { cwd: root, encoding: 'utf8' });

test('CLI exit codes', () => {
  const ok = runCli(FRONT + '/src/utils/Time.js');
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /Diagnostic — 1 file · front/);
  assert.equal(runCli(FRONT + '/src/Big.js').status, 1);
  assert.equal(runCli(BACK + '/src/migrations/1600-init.js').status, 1);
  assert.equal(runCli(FRONT + '/src/missing.js').status, 2);
  assert.equal(runCli().status, 2);
  assert.equal(runCli('--bogus', FRONT + '/src/utils/Time.js').status, 2);
  assert.equal(runCli(FRONT + '/src/utils/Time.js', FRONT + '/src/missing.js').status, 0);
});

test('CLI --json prints the report', () => {
  const run = runCli('--json', FRONT + '/src/utils/Time.js');
  assert.equal(run.status, 0);
  const report = JSON.parse(run.stdout);
  assert.equal(report.files[0].file, FRONT + '/src/utils/Time.js');
  assert.deepEqual(report.errors, []);
});

test('CLI resolves paths relative to the working directory', () => {
  const run = spawnSync(process.execPath, [CLI, '--json', 'src/utils/Time.js'], { cwd: `${root}/${FRONT}`, encoding: 'utf8' });
  assert.equal(run.status, 0);
  assert.equal(JSON.parse(run.stdout).files[0].file, FRONT + '/src/utils/Time.js');
});

test('CLI exits 2 with the message on stderr when the tsconfig is invalid', () => {
  writeFixtureFile(root, `${FRONT}/tsconfig.front.json`, '{ not json');
  try {
    const run = runCli(FRONT + '/src/utils/Time.js');
    assert.equal(run.status, 2);
    assert.match(run.stderr, /tsconfig\.front\.json/);
  } finally {
    writeFixtureFile(root, `${FRONT}/tsconfig.front.json`, '{}');
  }
});
