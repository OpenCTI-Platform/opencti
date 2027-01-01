import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { PACKAGES, fileStem, isJavaScript, isTypeScript, listSourceFiles, packageOf, toRepoPath } from './repo.mjs';
import { THRESHOLDS, exclusionReason, loadExclusions, sizeLevel } from './rules.mjs';
import { buildImportIndex, loadAliases, parseImportSpecifiers, resolveSpecifier } from './imports.mjs';
import { enforcedSymbols, muiSymbols } from './check.mjs';

const TEST_FILE = /(?:\.test\.(?:js|jsx|ts|tsx)|-test\.(?:js|ts))$/;
const TEST_DIR = /(?:^|\/)tests\//;

export const isTestFile = (repoPath) => TEST_FILE.test(repoPath) || TEST_DIR.test(repoPath);

const FRONT_UNIT_TEST = /\.test\.(?:js|jsx|ts|tsx)$/;

const startsWithStem = (name, stem) => name.startsWith(`${stem}-`) || name.startsWith(`${stem}.`);

// A test belongs to the longest module stem that prefixes its name. `refang-test.ts`, `refang-guards-test.ts`
// and `Time.test.ts` are named after `refang.js` and `Time.js`. `settings-export-test.ts` is not named after
// `settings.js` when a `settings-export` module exists in the package: it is that module's test.
// `moduleStems`: the stems of the package's source files, tests apart.
const isNamedAfter = (testPath, repoPath, moduleStems) => {
  const name = path.posix.basename(testPath);
  const stem = fileStem(repoPath);
  if (!startsWithStem(name, stem)) return false;
  for (const other of moduleStems) {
    if (other.length > stem.length && startsWithStem(other, stem) && startsWithStem(name, other)) return false;
  }
  return true;
};

// A test the skill may extend, run and count for the Step 2 skip: a test named after the file, under
// `tests/01-unit/` on the back (the only folder `yarn test:ci-unit` runs), an `X.test.*` file on the front.
// Any other test importing the file (integration, other modules' tests, helpers) is not an own unit test.
export const isOwnUnitTest = (testPath, repoPath, moduleStems = new Set()) => {
  if (!isNamedAfter(testPath, repoPath, moduleStems)) return false;
  if (packageOf(repoPath) === 'backend') return testPath.startsWith(`${PACKAGES.backend}/tests/01-unit/`);
  return FRONT_UNIT_TEST.test(testPath);
};

const DECLARATION_EXPORT = /^[ \t]*export\s+(?:async\s+function|const|let|function|class)\s+\*?\s*([A-Za-z_$][\w$]*)/gm;
const LIST_EXPORT = /^[ \t]*export\s*\{([^}]*)\}/gm;
const DEFAULT_EXPORT = /^[ \t]*export\s+default\b/m;

// Regexes run on the raw content, like the import parser: no real JavaScript parsing.
export const parseExports = (content) => {
  const names = new Set();
  for (const match of content.matchAll(DECLARATION_EXPORT)) names.add(match[1]);
  for (const match of content.matchAll(LIST_EXPORT)) {
    for (const item of match[1].split(',')) {
      const name = item.trim().split(/\s+as\s+/).at(-1);
      if (name) names.add(name);
    }
  }
  if (DEFAULT_EXPORT.test(content)) names.add('default');
  return [...names];
};

export const frontFlags = (content) => ({
  relay: /graphql`/.test(content),
  classComponent: /extends\s+(?:React\.)?(?:Pure)?Component\b/.test(content),
  withStyles: /\bwithStyles\b/.test(content),
  compose: /\bcompose\(/.test(content),
});

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const IMPORT_CLAUSE = /\bimport\s+(type\s+)?([^'";]*?)\s+from\s+['"]([^'"]+)['"]/g;
// `vi.mock('./x')`, the typed `vi.mock(import('./x'), factory)`, and their `doMock` variants.
const MOCK_CALL = /\b(?:vi|jest)\.(?:mock|doMock)\(\s*(?:import\(\s*)?['"]([^'"]+)['"]/g;

// What one import clause (`m`, `m, { a, b as c }`, `* as m`, `{ default as d }`) brings from a module:
// `named` (imported names, `default` included), `locals` (bindings through which `m.name` is a member access).
const parseImportClause = (clause) => {
  const named = [];
  const locals = [];
  const braces = clause.match(/\{([^}]*)\}/);
  if (braces) {
    for (const item of braces[1].split(',')) {
      const name = item.trim().split(/\s+as\s+/)[0];
      if (name) named.push(name);
    }
  }
  for (const part of clause.replace(/\{[^}]*\}/, '').split(',')) {
    const binding = part.trim().replace(/^\*\s*as\s+/, '');
    if (/^[A-Za-z_$][\w$]*$/.test(binding)) {
      locals.push(binding);
      if (!part.trim().startsWith('*')) named.push('default');
    }
  }
  return { named, locals };
};

// Heuristic on the raw content of the tests (no real parsing). An export is covered when a test that
// imports the target (`import type` apart) either names it in the import clause, or reaches it as
// `m.name` through a namespace import or a default binding; `default` needs a real default import.
// Anything else (destructuring a namespace, dynamic import, re-export) stays uncovered.
const splitExportCoverage = (names, tests, target, root, aliases) => {
  const used = tests.flatMap(({ path: testPath, content }) => [...content.matchAll(IMPORT_CLAUSE)]
    .filter(([, type, , spec]) => !type && resolveSpecifier(spec, testPath, root, aliases) === target)
    .map(([, , clause]) => ({ ...parseImportClause(clause), content })));
  const covered = [];
  const uncovered = [];
  for (const name of names) {
    const isCovered = used.some(({ named, locals, content }) => named.includes(name)
      || (name !== 'default' && locals.some((local) => new RegExp(`(?<![\\w$.])${escapeRegExp(local)}\\s*\\.\\s*${escapeRegExp(name)}(?![\\w$])`).test(content))));
    (isCovered ? covered : uncovered).push(name);
  }
  return { covered, uncovered };
};

// resolved target -> sorted test files that mock it with vi.mock / jest.mock
const buildMockIndex = (root, files, aliases) => {
  const index = new Map();
  for (const file of files.filter(isTestFile)) {
    const content = readFileSync(path.join(root, file), 'utf8');
    for (const [, spec] of content.matchAll(MOCK_CALL)) {
      const target = resolveSpecifier(spec, file, root, aliases);
      if (target === null) continue;
      if (!index.has(target)) index.set(target, new Set());
      index.get(target).add(file);
    }
  }
  return new Map([...index].map(([target, mockers]) => [target, [...mockers].sort()]));
};

const countLines = (content) => {
  if (content === '') return 0;
  const count = content.split('\n').length;
  return content.endsWith('\n') ? count - 1 : count;
};

// Returns { repoPath } for a diagnosable file, or { message } explaining why it is not.
const locate = (root, file, cwd) => {
  let repoPath;
  try {
    repoPath = toRepoPath(root, file, cwd);
  } catch {
    return { message: 'not in opencti-graphql or opencti-front' };
  }
  if (packageOf(repoPath) === null) return { message: 'not in opencti-graphql or opencti-front' };
  if (isTypeScript(repoPath)) return { message: 'already TypeScript' };
  if (!isJavaScript(repoPath)) return { message: 'not a .js or .jsx file' };
  try {
    if (!statSync(path.join(root, repoPath)).isFile()) return { message: 'file not found' };
  } catch {
    return { message: 'file not found' };
  }
  return { repoPath };
};

export const diagnose = (root, files, cwd = root) => {
  const aliases = loadAliases(root);
  const sourceFiles = listSourceFiles(root);
  const importIndex = buildImportIndex(root, sourceFiles, aliases);
  const mockIndex = buildMockIndex(root, sourceFiles, aliases);
  const moduleStems = new Map(Object.keys(PACKAGES).map((pkg) => [pkg, new Set()]));
  for (const file of sourceFiles) {
    if (!isTestFile(file) && packageOf(file) !== null) moduleStems.get(packageOf(file)).add(fileStem(file));
  }
  const exclusions = loadExclusions();
  // Read once, and only if a file imports from MUI: a missing policy makes the risk unknown (null), not empty.
  let enforced;
  const enforcedMui = () => {
    if (enforced === undefined) {
      try {
        enforced = enforcedSymbols(root);
      } catch {
        enforced = null;
      }
    }
    return enforced;
  };
  const reports = [];
  const errors = [];
  const seen = new Set();
  for (const file of files) {
    const { repoPath, message } = locate(root, file, cwd);
    if (message) {
      errors.push({ file, message });
      continue;
    }
    if (seen.has(repoPath)) continue;
    seen.add(repoPath);
    const content = readFileSync(path.join(root, repoPath), 'utf8');
    const pkg = packageOf(repoPath);
    const allImporters = importIndex.get(repoPath) ?? [];
    const jsImports = new Set();
    for (const spec of parseImportSpecifiers(content)) {
      const target = resolveSpecifier(spec, repoPath, root, aliases);
      if (target !== null && target !== repoPath && isJavaScript(target)) jsImports.add(target);
    }
    const lines = countLines(content);
    const importers = allImporters.filter((importer) => !isTestFile(importer));
    const tests = allImporters.filter(isTestFile);
    const isOwn = (test) => isOwnUnitTest(test, repoPath, moduleStems.get(pkg));
    const ownUnitTests = tests.filter(isOwn);
    const otherTests = tests.filter((test) => !isOwn(test));
    const exports = parseExports(content);
    const testContents = ownUnitTests.map((test) => ({ path: test, content: readFileSync(path.join(root, test), 'utf8') }));
    const coverage = splitExportCoverage(exports, testContents, repoPath, root, aliases);
    const mui = muiSymbols(content);
    const policy = mui.length > 0 ? enforcedMui() : new Set();
    reports.push({
      file: repoPath,
      package: pkg,
      lines,
      sizeLevel: sizeLevel(lines),
      excluded: exclusionReason(repoPath, content, exclusions),
      importers,
      importersTyped: importers.filter(isTypeScript).length,
      ownUnitTests,
      otherTests,
      coveredExports: coverage.covered,
      uncoveredExports: coverage.uncovered,
      mockedBy: mockIndex.get(repoPath) ?? [],
      muiEnforced: policy === null ? null : mui.filter((symbol) => policy.has(symbol)),
      jsImports: [...jsImports].sort(),
      exports,
      front: pkg === 'frontend' ? frontFlags(content) : null,
    });
  }
  const totalLines = reports.reduce((sum, report) => sum + report.lines, 0);
  const tooBig = reports.length > THRESHOLDS.batchFiles || totalLines > THRESHOLDS.batchLines;
  return {
    files: reports,
    errors,
    batch: { fileCount: reports.length, totalLines, advice: tooBig ? 'split-pr' : 'ok' },
  };
};

const PACKAGE_LABELS = { backend: 'back', frontend: 'front' };
const plural = (count, noun) => `${count} ${noun}${count === 1 ? '' : 's'}`;

// Package-relative display path (the header names the package), unless both packages are shown.
const makeShortPath = (mixed) => (repoPath) => {
  const dir = Object.values(PACKAGES).find((candidate) => repoPath.startsWith(`${candidate}/`));
  return dir && !mixed ? repoPath.slice(dir.length + 1) : repoPath;
};

const FRONT_FLAG_LABELS = {
  relay: 'Relay (graphql)',
  classComponent: 'class component',
  withStyles: 'withStyles',
  compose: 'compose',
};

const formatFile = (report, width, shortPath) => {
  const out = [`${shortPath(report.file).padEnd(width)}  ${plural(report.lines, 'line')} · imported by ${plural(report.importers.length, 'file')} (${report.importersTyped} in TypeScript)`];
  const own = report.ownUnitTests.map((test) => path.posix.basename(test));
  const coverage = `covers ${report.coveredExports.length}/${report.exports.length} exports`;
  out.push(`  Own unit tests: ${own.length > 0 ? `${own.join(', ')} (${coverage})` : 'none'}`);
  if (report.otherTests.length > 0) {
    out.push(`  Other tests (information, never extended): ${report.otherTests.map((test) => shortPath(test)).join(', ')}`);
  }
  if (report.mockedBy.length > 0) out.push(`  Mocked by: ${report.mockedBy.map((test) => path.posix.basename(test)).join(', ')}`);
  out.push(`  Exports: ${report.exports.length > 0 ? report.exports.join(', ') : 'none'}`);
  if (report.jsImports.length === 0) {
    out.push('  Imports still in JS: none');
  } else {
    for (const js of report.jsImports) {
      out.push(`  ⚠ imports ${shortPath(js)} (still in JS) → its types will be less precise`);
    }
  }
  if (report.front) {
    const present = Object.entries(FRONT_FLAG_LABELS).filter(([flag]) => report.front[flag]).map(([, label]) => label);
    if (present.length > 0) out.push(`  Front: ${present.join(', ')}`);
  }
  if (report.muiEnforced === null) {
    out.push('  ⚠ MUI policy file missing: the MUI gate risk is unknown, --check will stop at the typing');
  } else if (report.muiEnforced.length > 0) {
    out.push(`  ⚠ MUI imports enforced by the design system: ${report.muiEnforced.join(', ')} → a lost rename (similarity < 50) fails the MUI gate`);
  }
  if (report.excluded) out.push(`  ⚠ excluded: ${report.excluded}`);
  if (report.sizeLevel === 'split-required') {
    out.push(`  ⚠ ${plural(report.lines, 'line')} (> ${THRESHOLDS.splitLines}): split required, migration refused until the file is split`);
  } else if (report.sizeLevel === 'warn') {
    out.push(`  ⚠ ${plural(report.lines, 'line')} (> ${THRESHOLDS.warnLines}): the PR may be heavy to review`);
  }
  return out;
};

export const formatDiagnostic = (report) => {
  const packages = [...new Set(report.files.map((file) => PACKAGE_LABELS[file.package]))].sort();
  const out = [`Diagnostic — ${plural(report.files.length, 'file')}${packages.length > 0 ? ` · ${packages.join(' + ')}` : ''}`, ''];
  const shortPath = makeShortPath(packages.length > 1);
  const width = Math.max(0, ...report.files.map((file) => shortPath(file.file).length));
  for (const file of report.files) out.push(...formatFile(file, width, shortPath));
  for (const { file, message } of report.errors) out.push(`✗ ${file}: ${message}`);
  if (report.batch.advice === 'split-pr') {
    out.push(`⚠ Large batch (${plural(report.batch.fileCount, 'file')}, ${report.batch.totalLines} lines): consider splitting the PR (more than ${THRESHOLDS.batchFiles} files or ${THRESHOLDS.batchLines} cumulative lines)`);
  }
  if (report.files.length > 0) {
    out.push('', 'Route: 1 issue → tests · typing · 1 commit per fix · light modernisation → 1 PR');
  }
  return `${out.join('\n')}\n`;
};
