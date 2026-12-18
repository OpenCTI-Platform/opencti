import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PACKAGES } from '../lib/repo.mjs';

export const FRONT = PACKAGES.frontend;
export const BACK = PACKAGES.backend;

export const writeFixtureFile = (root, repoPath, content) => {
  const file = path.join(root, repoPath);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);
};

export const buildFixture = () => {
  const root = mkdtempSync(path.join(tmpdir(), 'migrate-imports-'));
  writeFixtureFile(root, `${FRONT}/src/utils/Time.js`, 'export const now = () => 1;\n');
  writeFixtureFile(root, `${FRONT}/src/utils/index.js`, "export * from './Time';\n");
  writeFixtureFile(root, `${FRONT}/src/private/components/A.tsx`, "import { f } from '@components/B';\nimport T from 'src/utils/Time';\n");
  writeFixtureFile(root, `${FRONT}/src/private/components/B.jsx`, 'export const f = () => null;\n');
  writeFixtureFile(root, `${FRONT}/src/C.ts`, "const m = await import('./utils/Time');\nconst r = require('./utils');\n");
  writeFixtureFile(root, `${BACK}/src/x.js`, 'export const x = 1;\n');
  writeFixtureFile(root, `${BACK}/src/y.ts`, "import { x } from './x';\n");
  writeFixtureFile(root, `${FRONT}/tsconfig.front.json`, `{
  // path aliases
  "compilerOptions": {
    "baseUrl": ".", // not an alias
    "paths": {
      "@common/*": ["./src/components/common/*"],
      "@components/*": ["./src/private/components/*"],
      "src/*": ["./src/*"]
    }
  }
}
`);
  return { root };
};
