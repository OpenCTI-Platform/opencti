import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const THRESHOLDS = {
  splitLines: 1000,
  warnLines: 500,
  batchFiles: 5,
  batchLines: 1500,
  similarityOk: 70,
  similarityMin: 50,
};

export const sizeLevel = (lines) => {
  if (lines > THRESHOLDS.splitLines) return 'split-required';
  if (lines > THRESHOLDS.warnLines) return 'warn';
  return 'ok';
};

export const similarityLevel = (pct) => {
  if (pct >= THRESHOLDS.similarityOk) return 'ok';
  if (pct >= THRESHOLDS.similarityMin) return 'warn';
  return 'lost';
};

const escapeRegExp = (char) => char.replace(/[.+^${}()|[\]\\]/g, '\\$&');

// `**/` matches zero or more directories, `**` anything, `*` anything but '/', `?` one char but '/'.
export const globToRegExp = (glob) => {
  let source = '';
  for (let i = 0; i < glob.length; i += 1) {
    const char = glob[i];
    if (char === '*' && glob[i + 1] === '*') {
      if (glob[i + 2] === '/') {
        source += '(?:.*/)?';
        i += 2;
      } else {
        source += '.*';
        i += 1;
      }
    } else if (char === '*') {
      source += '[^/]*';
    } else if (char === '?') {
      source += '[^/]';
    } else {
      source += escapeRegExp(char);
    }
  }
  return new RegExp(`^${source}$`);
};

const DEFAULT_EXCLUSIONS_FILE = fileURLToPath(new URL('../exclusions.json', import.meta.url));

export const loadExclusions = (file = DEFAULT_EXCLUSIONS_FILE) => JSON.parse(readFileSync(file, 'utf8'));

const GENERATED_HEADER = /Generated from|@generated|\bGENERATED\b/;
const HEADER_LINES = 5;

export const exclusionReason = (repoPath, content, exclusions) => {
  const match = exclusions.find(({ pattern }) => globToRegExp(pattern).test(repoPath));
  if (match) return match.reason;
  const header = content.split('\n', HEADER_LINES).join('\n');
  return GENERATED_HEADER.test(header) ? 'generated file (header)' : null;
};
