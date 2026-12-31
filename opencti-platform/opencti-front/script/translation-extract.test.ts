import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

describe('translation extractors', () => {
  let root: string;

  beforeEach(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'translation-extract-'));
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it.each([
    { script: 'extract-i18n-keyword.ts', catalog: 'lang/front/en.json', source: 'opencti-front/src' },
    { script: 'extract-label-keyword.ts', catalog: 'lang/back/en.json', source: 'opencti-graphql/src' },
  ])('$script orders keys the same way whatever the machine locale', async ({ script, catalog, source }) => {
    // The scripts read paths relative to the front folder, so give them a fake one.
    const front = path.join(root, 'opencti-front');
    await mkdir(path.join(root, source), { recursive: true });
    await mkdir(path.dirname(path.join(front, catalog)), { recursive: true });
    // Danish sorts "aa" after "z".
    await writeFile(path.join(front, catalog), '{"ab":"ab","aa":"aa"}');

    await promisify(execFile)(
      process.execPath,
      [path.resolve('script', script)],
      { cwd: front, env: { ...process.env, LC_ALL: 'da_DK.UTF-8' } },
    );

    const content = await readFile(path.join(front, catalog), 'utf8');
    expect(Object.keys(JSON.parse(content))).toEqual(['aa', 'ab']);
  });
});
