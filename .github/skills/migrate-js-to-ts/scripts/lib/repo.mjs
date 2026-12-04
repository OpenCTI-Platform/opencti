import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import path from 'node:path';

export const PACKAGES = {
  backend: 'opencti-platform/opencti-graphql',
  frontend: 'opencti-platform/opencti-front',
};

const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx']);
const SOURCE_DIRS = ['src', 'tests'];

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
    else if (entry.isFile() && SOURCE_EXTENSIONS.has(path.extname(entry.name))) out.push(rel);
  }
};

export const listSourceFiles = (root) => {
  const out = [];
  for (const pkg of Object.values(PACKAGES)) {
    for (const dir of SOURCE_DIRS) walk(root, `${pkg}/${dir}`, out);
  }
  return out.sort();
};
