#!/usr/bin/env node
/**
 * Diagnostic of the migrate-js-to-ts skill.
 *
 * For each JavaScript file given, reports its package, size level, exclusion,
 * importers (tests apart, with the TypeScript ones counted), own unit tests (and the exports they
 * cover) apart from the other tests, tests that mock the file, imports still in JS, exports, the MUI imports
 * the design-system gate enforces and, on the front, Relay / class component / withStyles / compose usage. The agent running the
 * skill presents this report to the developer, who decides what to migrate.
 *
 * Usage:
 *   node .github/skills/migrate-js-to-ts/scripts/diagnose.mjs [--json] <file…>
 *   node .github/skills/migrate-js-to-ts/scripts/diagnose.mjs --check [--base <ref>] [--json]
 *
 *   Paths may be absolute or relative to the working directory.
 *   --json   print the DiagnosticReport as JSON instead of the readable summary.
 *   --check  before a commit: similarity of each JS→TS rename against the merge base with <ref>
 *            (default origin/master) and predicted verdict of the MUI regression gate on the working tree.
 *
 * Exit codes:
 *   0  at least one file diagnosed, none of them split-required or excluded
 *   1  at least one diagnosed file is split-required (> 1000 lines) or excluded
 *   2  usage error, unreadable front tsconfig, or no diagnosable file
 *
 * Exit codes with --check:
 *   0  every rename is ok or warn and no enforced MUI import was added (also when nothing is renamed)
 *   1  a rename is lost (similarity < 50) or an enforced MUI import was added to any changed code file
 *   2  usage error, merge base unresolved (run git fetch), or MUI policy file missing
 */
import { diagnose, formatDiagnostic } from './lib/analyze.mjs';
import { check, checkFails, formatCheck } from './lib/check.mjs';
import { findRepoRoot } from './lib/repo.mjs';

const USAGE = 'usage: diagnose.mjs [--json] <file…>\n       diagnose.mjs --check [--base <ref>] [--json]';

const parseArgs = (argv) => {
  const files = [];
  let json = false;
  let checkMode = false;
  let base = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') json = true;
    else if (arg === '--check') checkMode = true;
    else if (arg === '--base') {
      i += 1;
      if (!argv[i] || argv[i].startsWith('-')) return { error: '--base needs a ref' };
      base = argv[i];
    } else if (arg.startsWith('-')) return { error: `unknown option: ${arg}` };
    else files.push(arg);
  }
  if (checkMode) return files.length > 0 ? { error: '--check takes no file' } : { check: true, base: base ?? undefined, json };
  if (base) return { error: '--base requires --check' };
  return files.length === 0 ? { error: 'no file given' } : { files, json };
};

const runCheck = (base, json) => {
  let report;
  try {
    report = check(findRepoRoot(process.cwd()), base);
  } catch (e) {
    console.error(e.message);
    return 2;
  }
  console.log(json ? JSON.stringify(report, null, 2) : formatCheck(report).trimEnd());
  return checkFails(report) ? 1 : 0;
};

const main = () => {
  const { files, json, error, check: checkMode, base } = parseArgs(process.argv.slice(2));
  if (error) {
    console.error(`${error}\n${USAGE}`);
    return 2;
  }
  if (checkMode) return runCheck(base, json);
  let report;
  try {
    const cwd = process.cwd();
    report = diagnose(findRepoRoot(cwd), files, cwd);
  } catch (e) {
    console.error(e.message);
    return 2;
  }
  console.log(json ? JSON.stringify(report, null, 2) : formatDiagnostic(report).trimEnd());
  if (report.files.length === 0) return 2;
  return report.files.some((file) => file.sizeLevel === 'split-required' || file.excluded) ? 1 : 0;
};

process.exitCode = main();
