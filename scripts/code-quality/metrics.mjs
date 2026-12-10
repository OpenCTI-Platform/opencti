#!/usr/bin/env node
// Code Quality workgroup metrics, measured the same way every month.
//
// Usage, from the repository root:
//   node scripts/code-quality/metrics.mjs                   Markdown table
//   node scripts/code-quality/metrics.mjs --json            JSON
//   node scripts/code-quality/metrics.mjs --teams-card      Teams Adaptive Card payload
//   node scripts/code-quality/metrics.mjs --offline         skip Codecov
//   node scripts/code-quality/metrics.mjs --run-depcruise   recount cycles with dependency-cruiser
//                                                           (needs `yarn install` in both packages)
//
// Files are the ones tracked by git at the current commit. Coverage comes from Codecov's
// public API and is the latest report on the default branch, not the current commit.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const BACKEND_SRC = 'opencti-platform/opencti-graphql/src/';
const FRONTEND_SRC = 'opencti-platform/opencti-front/src/';
const BACKEND_MODULES = `${BACKEND_SRC}modules/`;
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

const trackedFiles = git('ls-files', '-z').split('\0').filter(Boolean);
const sizeOf = (path) => statSync(join(root, path)).size;

// Modularity: share of backend source (non-generated) living under src/modules/.
const backendSources = trackedFiles.filter((p) => p.startsWith(BACKEND_SRC) && isSource(p) && !isGenerated(p));
const backendModuleSources = backendSources.filter((p) => p.startsWith(BACKEND_MODULES));
const totalBytes = backendSources.reduce((sum, p) => sum + sizeOf(p), 0);
const moduleBytes = backendModuleSources.reduce((sum, p) => sum + sizeOf(p), 0);

// TypeScript: JS files left in each src folder.
const backendJs = trackedFiles.filter((p) => p.startsWith(BACKEND_SRC) && isJs(p));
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
  jsFiles: { backend: backendJs.length, frontend: frontendJs.length },
  filesOver100Kb: bigFiles,
  circularViolations: cycles,
  coverage: { backend: backendCoverage, frontend: frontendCoverage },
  ciChecks: checks,
};

const show = (v, suffix = '') => (v === null || v === undefined ? 'n/a' : `${typeof v === 'number' ? Math.round(v) : v}${suffix}`);
const ciChecks = [checks.oxlint && 'oxlint', checks.circular && 'circular-dependency check'].filter(Boolean).join(' + ') || 'none';
const rows = [
  ['Backend code in explicit modules (`src/modules/`, by size)', `${metrics.backendInModules.percentBySize}% (${metrics.backendInModules.files} of ${metrics.backendInModules.totalFiles} files)`],
  ['JS files in backend `src`', `${metrics.jsFiles.backend}`],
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
