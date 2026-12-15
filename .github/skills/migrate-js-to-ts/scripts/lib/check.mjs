import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { PACKAGES } from './repo.mjs';
import { similarityLevel } from './rules.mjs';

const POLICY_FILE = 'fds-migration/mui-regression-policy.generated.json';
const JS_EXTENSIONS = new Set(['.js', '.jsx']);
const TS_EXTENSIONS = new Set(['.ts', '.tsx']);
const CODE_EXTENSIONS = new Set([...JS_EXTENSIONS, ...TS_EXTENSIONS]);
const PACKAGE_DIRS = Object.values(PACKAGES);

const git = (root, args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });

export const mergeBase = (root, base = 'origin/master') => {
  try {
    return git(root, ['merge-base', 'HEAD', base]).trim();
  } catch {
    throw new Error(`cannot resolve merge base against ${base}, run git fetch`);
  }
};

const inPackage = (file) => PACKAGE_DIRS.some((dir) => file.startsWith(`${dir}/`));
const isJs = (file) => JS_EXTENSIONS.has(path.extname(file));
const isTs = (file) => TS_EXTENSIONS.has(path.extname(file));
const stemOf = (file) => file.slice(0, file.length - path.extname(file).length);

// `git diff <from>` compares the working tree (staged and unstaged changes to tracked files) with <from>,
// which is the tree state the next commit will record.
const nameStatus = (root, from) => {
  const raw = git(root, ['diff', '-M', '--name-status', '-z', from]).split('\0');
  const entries = [];
  for (let i = 0; i < raw.length; i += 1) {
    const status = raw[i];
    if (!status) continue;
    if (status[0] === 'R' || status[0] === 'C') {
      entries.push({ status: status[0], score: Number(status.slice(1)), from: raw[i + 1], to: raw[i + 2] });
      i += 2;
    } else {
      entries.push({ status: status[0], to: raw[i + 1] });
      i += 1;
    }
  }
  return entries;
};

export const renamedToTs = (root, from, entries = nameStatus(root, from)) => {
  const renames = entries
    .filter((entry) => entry.status === 'R' && isJs(entry.from) && isTs(entry.to) && inPackage(entry.to))
    .map((entry) => ({ from: entry.from, to: entry.to, similarity: entry.score, level: similarityLevel(entry.score) }));
  // Below git's 50 % threshold the rename is not detected: the file shows up as a deletion plus an addition.
  const added = new Map(entries.filter((entry) => entry.status === 'A' && isTs(entry.to) && inPackage(entry.to)).map((entry) => [stemOf(entry.to), entry.to]));
  for (const entry of entries) {
    if (entry.status !== 'D' || !isJs(entry.to) || !inPackage(entry.to)) continue;
    const to = added.get(stemOf(entry.to));
    if (to) renames.push({ from: entry.to, to, similarity: 0, level: 'lost' });
  }
  return renames;
};

// Mirrors `SOURCE_RE` and `importedSymbols` of fds-migration/scripts/check-mui-regression.mjs, the CI gate.
// Duplicated on purpose: that directory may move once the design-system migration ends. Like the gate, it reads
// one line at a time, so an import spread over several lines is not seen by either.
const SOURCE_RE = /^@mui\/|^@filigran\/ui(\/|$)/;

const importedSymbols = (line) => {
  const from = line.match(/from\s+['"]([^'"]+)['"]/);
  if (!from || !SOURCE_RE.test(from[1])) return [];
  const named = line.match(/import\s*(?:type\s*)?\{([^}]*)\}/);
  if (named) {
    return named[1].split(',').map((s) => s.trim().split(/\s+as\s+/)[0].trim()).filter(Boolean);
  }
  // A default import carries no symbol name at the source: the last path segment is the component.
  if (/import\s+(?:type\s+)?([A-Z][A-Za-z0-9_]*)\s+from/.test(line)) return [from[1].split('/').pop()];
  return [];
};

export const muiSymbols = (content) => [...new Set(content.split('\n').flatMap(importedSymbols))];

const baseContent = (root, from, file) => {
  try {
    return git(root, ['show', `${from}:${file}`]);
  } catch {
    return '';
  }
};

export const enforcedSymbols = (root) => {
  const policyPath = path.join(root, POLICY_FILE);
  // Like the gate, which exits 1 without it: no policy means no verdict, not an empty enforcement list.
  if (!existsSync(policyPath)) throw new Error(`MUI policy file missing: ${POLICY_FILE}, regenerate it from the filigran-design-system repo`);
  return new Set(Object.keys(JSON.parse(readFileSync(policyPath, 'utf8')).enforced ?? {}));
};

// Like the gate, every added, modified or renamed code file is read, not only the migrated ones: tests and
// importers edited during a migration can add an enforced import too. A deleted file is skipped.
const changedCodeFiles = (entries) => entries
  .filter((entry) => entry.status !== 'D' && CODE_EXTENSIONS.has(path.extname(entry.to)))
  // A lost rename shows up as an addition, so its file has no base: every import counts as added, as in the gate.
  .map((entry) => ({ file: entry.to, basePath: entry.status === 'A' ? null : (entry.from ?? entry.to) }));

export const predictMuiGate = (root, from, files) => {
  const enforced = enforcedSymbols(root);
  // Only the files that add an MUI import are reported.
  return files.flatMap(({ file, basePath }) => {
    const headSymbols = muiSymbols(readFileSync(path.join(root, file), 'utf8'));
    const known = basePath === null ? new Set() : new Set(muiSymbols(baseContent(root, from, basePath)));
    const added = headSymbols.filter((symbol) => !known.has(symbol));
    return added.length === 0 ? [] : [{ file, added, violations: added.filter((symbol) => enforced.has(symbol)) }];
  });
};

export const check = (root, base = 'origin/master') => {
  const from = mergeBase(root, base);
  const entries = nameStatus(root, from);
  const renames = renamedToTs(root, from, entries);
  return { base, renames, mui: predictMuiGate(root, from, changedCodeFiles(entries)) };
};

export const checkFails = (report) => (
  report.renames.some((rename) => rename.level === 'lost') || report.mui.some((entry) => entry.violations.length > 0)
);

const MARKS = { ok: '✓', warn: '⚠', lost: '✗' };

export const formatCheck = (report) => {
  const noRename = `no JS→TS rename against ${report.base}`;
  if (report.renames.length === 0 && report.mui.length === 0) return `${noRename}\n`;
  const out = [`Check against ${report.base}`, ''];
  if (report.renames.length === 0) out.push(noRename);
  const violated = new Set(report.mui.filter((entry) => entry.violations.length > 0).map((entry) => entry.file));
  const lostAdvice = (to) => (violated.has(to)
    ? 'blocked while an enforced MUI import is added'
    : 'or, as no MUI import is enforced, accept losing git blame and say so in the PR');
  for (const { from, to, similarity, level } of report.renames) {
    const note = level === 'lost'
      ? ` — git will not follow this rename: lighten the diff (rely on inference, do not reformat); ${lostAdvice(to)}`
      : '';
    out.push(`${MARKS[level]} ${from} → ${to}  similarity ${similarity} % (${level})${note}`);
  }
  const touched = report.mui.filter((entry) => entry.added.length > 0);
  if (touched.length > 0) out.push('', 'MUI imports added (predicted verdict of check-mui-regression):');
  for (const { file, added, violations } of touched) {
    const note = violations.length > 0 ? ` — enforced by the design system: ${violations.join(', ')}` : '';
    out.push(`${violations.length > 0 ? '✗' : '·'} ${file}: ${added.join(', ')}${note}`);
  }
  return `${out.join('\n')}\n`;
};
