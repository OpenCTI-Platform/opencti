#!/usr/bin/env node
/**
 * Single source of truth for the Enterprise Edition license headers.
 *
 * The full license text lives in one place only: the LICENSE file at the root
 * of this repository. Source files that belong to the Enterprise Edition carry
 * a short header that points to it, generated from the template below.
 *
 * Usage:
 *   node scripts/ee-license-headers.mjs --check   # fail if a header is outdated
 *   node scripts/ee-license-headers.mjs --fix     # rewrite outdated headers
 *
 * To change the wording of every Enterprise Edition header, edit HEADER_LINES
 * below and run `--fix`. To change the license itself, or the years it covers,
 * edit LICENSE only: the copyright line below is read from it.
 */

import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// --- The one and only header template -------------------------------------

// Read from the LICENSE file so the copyright line never drifts from it.
const LICENSE_PATH = join(ROOT, 'LICENSE');
const COPYRIGHT = readFileSync(LICENSE_PATH, 'utf8').split('\n')[0].trim();

if (!/^Copyright \(c\) \d{4}-\d{4} Filigran SAS$/.test(COPYRIGHT)) {
  console.error(`Unexpected first line in ${LICENSE_PATH}: "${COPYRIGHT}"`);
  process.exit(1);
}

const HEADER_LINES = [
  COPYRIGHT,
  '',
  'This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed',
  'under the OpenCTI Enterprise Edition License, whose full text is in the',
  'LICENSE file at the root of this repository.',
];

// Same statement, for a whole directory rather than a single file.
const DIRECTORY_HEADER_LINES = [
  COPYRIGHT,
  '',
  'This directory is part of the OpenCTI Enterprise Edition ("EE") and is',
  'licensed under the OpenCTI Enterprise Edition License, whose full text is',
  'in the LICENSE file at the root of this repository.',
];

// --- Discovery -------------------------------------------------------------

const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx']);

const IGNORED_DIRECTORIES = new Set([
  '.git',
  '.idea',
  '.nx',
  '.yarn',
  '__generated__',
  'build',
  'builder',
  'coverage',
  'dist',
  'node_modules',
]);

// Files that carry the statement outside of a source comment.
const MARKDOWN_FILES = [
  {
    path: 'opencti-platform/opencti-graphql/src/enterprise-edition/copyright.md',
    lines: DIRECTORY_HEADER_LINES,
  },
];

// Files that legitimately mention the license without carrying a header.
const EXCLUDED_PATHS = new Set([
  'LICENSE',
  'README.md',
  'docs/docs/administration/enterprise.md',
]);

const MARKER = 'Enterprise Edition';

function* walk(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORED_DIRECTORIES.has(entry.name)) yield* walk(full);
    } else if (entry.isFile()) {
      yield full;
    }
  }
}

// --- Header handling -------------------------------------------------------

const BLOCK_COMMENT = /^\/\*[\s\S]*?\*\/\r?\n/;

function expectedBlockComment() {
  return `/*\n${HEADER_LINES.join('\n')}\n*/\n`;
}

/**
 * Returns the file content with an up to date header, or null when the file is
 * not an Enterprise Edition file.
 */
function withCanonicalHeader(content) {
  const match = content.match(BLOCK_COMMENT);
  if (!match || !match[0].includes(MARKER)) return null;
  return expectedBlockComment() + content.slice(match[0].length);
}

function withCanonicalMarkdown(content, lines) {
  if (!content.includes(MARKER)) return null;
  return `${lines.join('\n')}\n`;
}

// --- Entry point -----------------------------------------------------------

const fix = process.argv.includes('--fix');
const check = process.argv.includes('--check') || !fix;

const outdated = [];
let seen = 0;

for (const file of walk(ROOT)) {
  const path = relative(ROOT, file);
  if (EXCLUDED_PATHS.has(path)) continue;
  if (!SOURCE_EXTENSIONS.has(extname(file))) continue;
  const content = readFileSync(file, 'utf8');
  const updated = withCanonicalHeader(content);
  if (updated === null) continue;
  seen += 1;
  if (updated === content) continue;
  outdated.push(path);
  if (fix) writeFileSync(file, updated);
}

for (const { path, lines } of MARKDOWN_FILES) {
  const file = join(ROOT, path);
  if (!statSync(file, { throwIfNoEntry: false })) continue;
  const content = readFileSync(file, 'utf8');
  const updated = withCanonicalMarkdown(content, lines);
  if (updated === null) continue;
  seen += 1;
  if (updated === content) continue;
  outdated.push(path);
  if (fix) writeFileSync(file, updated);
}

if (fix) {
  console.log(`Enterprise Edition headers: ${outdated.length} rewritten, ${seen} checked.`);
  process.exit(0);
}

if (check && outdated.length > 0) {
  console.error(`Enterprise Edition headers out of date in ${outdated.length} file(s):`);
  for (const path of outdated) console.error(`  ${path}`);
  console.error('\nRun `yarn license:headers:fix` to update them.');
  process.exit(1);
}

console.log(`Enterprise Edition headers: ${seen} file(s) up to date.`);
