import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import path from 'node:path';

export const PACKAGES = {
  backend: 'opencti-platform/opencti-graphql',
  frontend: 'opencti-platform/opencti-front',
};

export const JS_EXTENSIONS = ['.js', '.jsx'];
export const TS_EXTENSIONS = ['.ts', '.tsx'];
const CODE_EXTENSIONS = new Set([...JS_EXTENSIONS, ...TS_EXTENSIONS]);
const SOURCE_DIRS = ['src', 'tests'];

export const isJavaScript = (file) => JS_EXTENSIONS.includes(path.posix.extname(file));
export const isTypeScript = (file) => TS_EXTENSIONS.includes(path.posix.extname(file));
export const isCodeFile = (file) => CODE_EXTENSIONS.has(path.posix.extname(file));
// `src/utils/refang.js` → `refang`: the name a test is named after.
export const fileStem = (file) => path.posix.basename(file, path.posix.extname(file));
// `src/utils/refang.js` → `src/utils/refang`: pairs a deleted `.js` with the `.ts` added in its place.
export const pathWithoutExtension = (file) => file.slice(0, file.length - path.posix.extname(file).length);

export const findRepoRoot = (start = process.cwd()) => (
  execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: start, encoding: 'utf8' }).trim()
);

// Pure path computation (no filesystem access): repo-relative posix path of `file`.
export const toRepoPath = (root, file, cwd = process.cwd()) => {
  const relative = path.relative(path.resolve(root), path.resolve(cwd, file));
  if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error(`outside repository: ${file}`);
  }
  return relative.split(path.sep).join('/');
};

export const packageOf = (repoPath) => {
  for (const [name, dir] of Object.entries(PACKAGES)) {
    if (repoPath.startsWith(`${dir}/`)) return name;
  }
  return null;
};

const walk = (root, relDir, out) => {
  let entries;
  try {
    entries = readdirSync(path.join(root, relDir), { withFileTypes: true });
  } catch {
    return; // directory absent in this checkout
  }
  for (const entry of entries) {
    if (entry.name === 'node_modules') continue;
    const rel = `${relDir}/${entry.name}`;
    if (entry.isDirectory()) walk(root, rel, out);
    else if (entry.isFile() && isCodeFile(entry.name)) out.push(rel);
  }
};

export const listSourceFiles = (root) => {
  const out = [];
  for (const pkg of Object.values(PACKAGES)) {
    for (const dir of SOURCE_DIRS) walk(root, `${pkg}/${dir}`, out);
  }
  return out.sort();
};
