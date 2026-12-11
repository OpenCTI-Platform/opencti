#!/usr/bin/env node
// Code Quality workgroup metrics, measured the same way every month.
//
// Usage, from the repository root:
//   node scripts/code-quality/metrics.mjs                   Markdown table
//   node scripts/code-quality/metrics.mjs --json            JSON
//   node scripts/code-quality/metrics.mjs --teams-card      Teams Adaptive Card payload
//   node scripts/code-quality/metrics.mjs --offline         skip Codecov
//   node scripts/code-quality/metrics.mjs --ts-candidates   next JS files to convert to TypeScript
//                                                           (--limit=N, default 10; --json)
//   node scripts/code-quality/metrics.mjs --run-depcruise   recount cycles with dependency-cruiser
//                                                           (needs `yarn install` in both packages)
//
// Files are the ones tracked by git at the current commit. Coverage comes from Codecov's
// public API and is the latest report on the default branch, not the current commit.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';

const BACKEND_SRC = 'opencti-platform/opencti-graphql/src/';
const FRONTEND_SRC = 'opencti-platform/opencti-front/src/';
const BACKEND_MODULES = `${BACKEND_SRC}modules/`;
const BACKEND_MIGRATIONS = `${BACKEND_SRC}migrations/`;
// JS migrations older than this are out of scope of the TypeScript migration: they only run on
// platforms upgrading from old releases, and their data shapes no longer match today's types.
const MIGRATIONS_IN_SCOPE_FROM = Date.UTC(2025, 0, 1);
const BIG_FILE_BYTES = 100 * 1024;
const CODECOV_API = 'https://api.codecov.io/api/v2/github/OpenCTI-Platform/repos/opencti/totals/';
const DEPCRUISE_PACKAGES = { backend: 'opencti-platform/opencti-graphql', frontend: 'opencti-platform/opencti-front' };

const args = new Set(process.argv.slice(2));
const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim();
const git = (...gitArgs) => execFileSync('git', gitArgs, { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

const isSource = (path) => /\.(js|jsx|ts|tsx)$/.test(path);
const isJs = (path) => /\.(js|jsx)$/.test(path);
const isGenerated = (path) => /\/(generated|__generated__)\//.test(path);
const isTest = (path) => /(\.test\.|\.spec\.|\/tests?\/|\/__tests__\/)/.test(path);
const isMigration = (path) => path.startsWith(BACKEND_MIGRATIONS);
// Migration file names start with their creation time in milliseconds, e.g. 1795613092738-name.js.
const isOldMigration = (path) => isMigration(path) && Number(path.slice(BACKEND_MIGRATIONS.length).split('-')[0]) < MIGRATIONS_IN_SCOPE_FROM;

const trackedFiles = git('ls-files', '-z').split('\0').filter(Boolean);
const sizeOf = (path) => statSync(join(root, path)).size;

// TypeScript migration: which JS files to convert next.
// A candidate imports no other JS file of its package, so converting it gets real types from its
// imports. Candidates are ranked by how many files import them plus how often they changed in the
// last 12 months: converting them improves the most code that is actually being worked on.
const tsCandidates = (limit) => {
  const tracked = new Set(trackedFiles);
  const commits = {};
  for (const path of git('log', '--since=12 months ago', '--name-only', '--format=').split('\n')) {
    if (path) commits[path] = (commits[path] ?? 0) + 1;
  }
  const importPattern = /(?:import|export)[^'"`;]*?from\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|require\(\s*['"]([^'"]+)['"]\s*\)/g;
  const resolveImport = (packageDir, from, specifier) => {
    let base;
    if (specifier.startsWith('.')) base = join(dirname(from), specifier);
    else if (specifier.startsWith('src/')) base = join(packageDir, specifier);
    else return null; // a package from node_modules
    const stem = base.replace(/\.(js|jsx|ts|tsx)$/, '');
    const options = ['', '.ts', '.tsx', '.js', '.jsx', '/index.ts', '/index.tsx', '/index.js', '/index.jsx'];
    return [base, ...options.map((ext) => stem + ext)].find((p) => tracked.has(p)) ?? null;
  };
  return Object.entries({ backend: BACKEND_SRC, frontend: FRONTEND_SRC }).map(([side, src]) => {
    const packageDir = src.replace(/src\/$/, '');
    const sources = trackedFiles.filter((p) => p.startsWith(src) && isSource(p) && !isGenerated(p));
    const importsOf = new Map();
    const importers = new Map();
    for (const path of sources) {
      const content = readFileSync(join(root, path), 'utf8');
      const targets = new Set([...content.matchAll(importPattern)]
        .map((m) => resolveImport(packageDir, path, m[1] ?? m[2] ?? m[3]))
        .filter((target) => target && target !== path));
      importsOf.set(path, targets);
      for (const target of targets) importers.set(target, (importers.get(target) ?? 0) + 1);
    }
    const jsFiles = sources.filter((p) => isJs(p) && !isOldMigration(p));
    const candidates = jsFiles
      .filter((path) => ![...importsOf.get(path)].some(isJs))
      .map((path) => ({
        path: path.slice(src.length),
        importers: importers.get(path) ?? 0,
        commits: commits[path] ?? 0,
        lines: readFileSync(join(root, path), 'utf8').split('\n').length,
      }))
      .sort((a, b) => (b.importers + b.commits) - (a.importers + a.commits) || a.path.localeCompare(b.path));
    return { side, jsFiles: jsFiles.length, candidates: candidates.length, next: candidates.slice(0, limit) };
  });
};

if (args.has('--ts-candidates')) {
  const limitArg = process.argv.find((a) => a.startsWith('--limit='));
  const limit = limitArg ? Number(limitArg.slice('--limit='.length)) : 10;
  const result = tsCandidates(limit);
  if (args.has('--json')) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const { side, jsFiles, candidates, next } of result) {
      console.log(`${side}: ${candidates} of ${jsFiles} JS files in scope import no other JS file. Next ${next.length}:`);
      console.log('');
      console.log('| File | Imported by | Commits (12 months) | Lines |');
      console.log('| --- | --- | --- | --- |');
      for (const c of next) console.log(`| \`${c.path}\` | ${c.importers} | ${c.commits} | ${c.lines} |`);
      console.log('');
    }
  }
  process.exit(0);
}

// Modularity: share of backend source (non-generated) living under src/modules/.
const backendSources = trackedFiles.filter((p) => p.startsWith(BACKEND_SRC) && isSource(p) && !isGenerated(p));
const backendModuleSources = backendSources.filter((p) => p.startsWith(BACKEND_MODULES));
const totalBytes = backendSources.reduce((sum, p) => sum + sizeOf(p), 0);
const moduleBytes = backendModuleSources.reduce((sum, p) => sum + sizeOf(p), 0);

// TypeScript: JS files left in each src folder. Backend migrations are counted apart: only the
// ones from 2025 on are in scope.
const backendJs = trackedFiles.filter((p) => p.startsWith(BACKEND_SRC) && isJs(p) && !isMigration(p));
const jsMigrations = trackedFiles.filter((p) => isMigration(p) && isJs(p));
const recentJsMigrations = jsMigrations.filter((p) => !isOldMigration(p));
const frontendJs = trackedFiles.filter((p) => p.startsWith(FRONTEND_SRC) && isJs(p));

// Size: source files over 100 KB, generated code and tests excluded.
const bigFiles = trackedFiles
  .filter((p) => (p.startsWith(BACKEND_SRC) || p.startsWith(FRONTEND_SRC)) && isSource(p) && !isGenerated(p) && !isTest(p))
  .map((p) => ({ path: p, kb: Math.round(sizeOf(p) / 1024) }))
  .filter((f) => f.kb * 1024 > BIG_FILE_BYTES)
  .sort((a, b) => b.kb - a.kb);

// Circular dependencies: entries recorded by dependency-cruiser (#20656), or a fresh count.
const countCycles = (packageDir) => {
  if (args.has('--run-depcruise')) {
    const out = execFileSync(
      'yarn',
      ['depcruise', 'src', '--config', '.dependency-cruiser.mjs', '--no-ignore-known', '--output-type', 'json'],
      { cwd: join(root, packageDir), encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] },
    );
    return JSON.parse(out).summary.violations.filter((v) => v.rule.name === 'no-circular').length;
  }
  const known = join(root, packageDir, '.dependency-cruiser-known-violations.json');
  return existsSync(known) ? JSON.parse(readFileSync(known, 'utf8')).filter((v) => v.rule.name === 'no-circular').length : null;
};
const cycles = Object.fromEntries(Object.entries(DEPCRUISE_PACKAGES).map(([side, dir]) => [side, countCycles(dir)]));

// Coverage: latest Codecov report on the default branch, per folder.
const coverage = async (path) => {
  if (args.has('--offline')) return null;
  try {
    const res = await fetch(`${CODECOV_API}?path=${encodeURIComponent(path)}`);
    if (!res.ok) return null;
    return (await res.json()).totals.coverage;
  } catch {
    return null;
  }
};
const [backendCoverage, frontendCoverage] = await Promise.all([
  coverage('opencti-platform/opencti-graphql/'),
  coverage(FRONTEND_SRC),
]);

// Guardrails: checks wired into the CI workflows.
const workflows = trackedFiles.filter((p) => p.startsWith('.github/workflows/')).map((p) => readFileSync(join(root, p), 'utf8')).join('\n');
const checks = { oxlint: /\boxlint\b/.test(workflows), circular: /check-circular/.test(workflows) };

const pct = (part, whole) => Math.round((100 * part) / whole);
const metrics = {
  date: new Date().toISOString().slice(0, 10),
  commit: git('rev-parse', '--short', 'HEAD').trim(),
  backendInModules: { percentBySize: pct(moduleBytes, totalBytes), files: backendModuleSources.length, totalFiles: backendSources.length },
  jsFiles: {
    backend: backendJs.length,
    backendMigrationsSince2025: recentJsMigrations.length,
    backendMigrationsOutOfScope: jsMigrations.length - recentJsMigrations.length,
    frontend: frontendJs.length,
  },
  filesOver100Kb: bigFiles,
  circularViolations: cycles,
  coverage: { backend: backendCoverage, frontend: frontendCoverage },
  ciChecks: checks,
};

const show = (v, suffix = '') => (v === null || v === undefined ? 'n/a' : `${typeof v === 'number' ? Math.round(v) : v}${suffix}`);
const ciChecks = [checks.oxlint && 'oxlint', checks.circular && 'circular-dependency check'].filter(Boolean).join(' + ') || 'none';
const rows = [
  ['Backend code in explicit modules (`src/modules/`, by size)', `${metrics.backendInModules.percentBySize}% (${metrics.backendInModules.files} of ${metrics.backendInModules.totalFiles} files)`],
  ['JS files in backend `src`, excluding migrations', `${metrics.jsFiles.backend}`],
  ['JS migrations from 2025 on (older ones out of scope)', `${metrics.jsFiles.backendMigrationsSince2025}`],
  ['JS files in frontend `src`', `${metrics.jsFiles.frontend}`],
  ['Source files over 100 KB (excluding generated code and tests)', `${bigFiles.length}`],
  ['Circular dependency violations', `${show(cycles.backend)} backend / ${show(cycles.frontend)} frontend`],
  ['Codecov coverage, backend', show(backendCoverage, '%')],
  ['Codecov coverage, frontend', show(frontendCoverage, '%')],
  ['Checks on every PR', ciChecks],
];
const title = `Code Quality metrics, ${metrics.date} (commit ${metrics.commit})`;

if (args.has('--json')) {
  console.log(JSON.stringify(metrics, null, 2));
} else if (args.has('--teams-card')) {
  // Payload for a Teams "Post to a channel when a webhook request is received" workflow.
  // RUN_URL, when set (the CI workflow sets it), adds a link to the run.
  const facts = rows.map(([measure, value]) => ({ title: measure.replaceAll('`', ''), value }));
  const actions = process.env.RUN_URL ? [{ type: 'Action.OpenUrl', title: 'Open the run', url: process.env.RUN_URL }] : [];
  console.log(JSON.stringify({
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: {
        $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
        type: 'AdaptiveCard',
        version: '1.4',
        body: [
          { type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true },
          { type: 'FactSet', facts },
        ],
        actions,
      },
    }],
  }));
} else {
  const lines = [
    title,
    '',
    '| Measure | Value |',
    '| --- | --- |',
    ...rows.map(([measure, value]) => `| ${measure} | ${value} |`),
    '',
    'Files over 100 KB:',
    ...bigFiles.map((f) => `- ${f.path.replace('opencti-platform/', '')} (${f.kb} KB)`),
  ];
  console.log(lines.join('\n'));
}
