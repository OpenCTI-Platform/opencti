import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { JS_EXTENSIONS, PACKAGES, TS_EXTENSIONS, packageOf } from './repo.mjs';

const TSCONFIG_FRONT = `${PACKAGES.frontend}/tsconfig.front.json`;
// Resolution order: TypeScript first, like the bundlers.
const EXTENSIONS = [...TS_EXTENSIONS, ...JS_EXTENSIONS];

// `import x from 'a'`, `import 'a'`, `export * from 'a'`, `export { x } from 'a'`.
// Plain `export const s = '…'` does not match: no `from` and no quote right after `export`.
const STATIC_IMPORT = /\b(?:import|export)\s+(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/g;
// `import('a')` and `require('a')`.
const CALL_IMPORT = /\b(?:import|require)\s*\(\s*['"]([^'"]+)['"]\s*\)/g;

// Regexes run on the raw content: a commented-out import is an accepted false positive.
export const parseImportSpecifiers = (content) => {
  const specifiers = new Set();
  for (const regex of [STATIC_IMPORT, CALL_IMPORT]) {
    for (const match of content.matchAll(regex)) specifiers.add(match[1]);
  }
  return [...specifiers];
};

// Removes `//` and `/* */` comments outside of string literals.
const stripJsonComments = (text) => {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const char = text[i];
    if (char === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (char === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
    } else if (char === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 2;
    } else {
      out += char;
      i += 1;
    }
  }
  return out;
};

// Only `"prefix/*": ["./target/*"]` entries are supported (all the front uses); first target wins.
// A missing file gives no aliases; an unreadable or malformed one throws, because silently
// dropping the aliases would make every aliased importer disappear from the index.
export const loadAliases = (root) => {
  let raw;
  try {
    raw = readFileSync(path.join(root, TSCONFIG_FRONT), 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw new Error(`cannot read ${TSCONFIG_FRONT}: ${error.message}`, { cause: error });
  }
  let tsconfig;
  try {
    tsconfig = JSON.parse(stripJsonComments(raw));
  } catch (error) {
    throw new Error(`invalid JSON in ${TSCONFIG_FRONT} (only // and /* */ comments are supported): ${error.message}`, { cause: error });
  }
  const paths = tsconfig?.compilerOptions?.paths ?? {};
  if (typeof paths !== 'object' || paths === null || Array.isArray(paths)) {
    throw new Error(`unexpected ${TSCONFIG_FRONT}: compilerOptions.paths must be an object`);
  }
  const aliases = [];
  for (const [key, targets] of Object.entries(paths)) {
    if (!Array.isArray(targets) || typeof targets[0] !== 'string') {
      throw new Error(`unexpected ${TSCONFIG_FRONT}: paths "${key}" must be an array of strings`);
    }
    const target = targets[0];
    if (!key.endsWith('/*') || !target.endsWith('/*')) continue;
    aliases.push({
      prefix: key.slice(0, -1),
      target: `${path.posix.join(PACKAGES.frontend, target.slice(0, -2))}/`,
    });
  }
  return aliases;
};

const isFile = (root, repoPath) => {
  try {
    return statSync(path.join(root, repoPath)).isFile();
  } catch {
    return false;
  }
};

export const resolveSpecifier = (spec, fromRepoPath, root, aliases) => {
  let base;
  if (spec.startsWith('.')) {
    base = path.posix.join(path.posix.dirname(fromRepoPath), spec);
  } else if (packageOf(fromRepoPath) === 'frontend') {
    const alias = aliases.find(({ prefix }) => spec.startsWith(prefix));
    if (!alias) return null;
    base = path.posix.join(alias.target, spec.slice(alias.prefix.length));
  } else {
    return null;
  }
  const candidates = [
    base,
    ...EXTENSIONS.map((ext) => base + ext),
    ...EXTENSIONS.map((ext) => `${base}/index${ext}`),
  ];
  return candidates.find((candidate) => isFile(root, candidate)) ?? null;
};

// resolved target -> sorted importers
export const buildImportIndex = (root, files, aliases) => {
  const index = new Map();
  for (const file of files) {
    const content = readFileSync(path.join(root, file), 'utf8');
    for (const spec of parseImportSpecifiers(content)) {
      const target = resolveSpecifier(spec, file, root, aliases);
      if (target === null) continue;
      if (!index.has(target)) index.set(target, new Set());
      index.get(target).add(file);
    }
  }
  return new Map([...index].map(([target, importers]) => [target, [...importers].sort()]));
};
