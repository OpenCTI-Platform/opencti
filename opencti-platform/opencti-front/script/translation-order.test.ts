import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { checkTranslationDirectories } from './translation-order.ts';

describe('checkTranslationDirectories', () => {
  let directory: string;

  beforeEach(async () => {
    directory = await mkdtemp(path.join(tmpdir(), 'translation-order-'));
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  const addFile = (name: string, content: string) => writeFile(path.join(directory, name), content);

  it('accepts ordered keys ignoring case', async () => {
    await addFile('en.json', '{"add":1,"Add":2,"Back":3}');
    await addFile('fr.json', '{"Add":1,"add":2}');

    expect(await checkTranslationDirectories([directory])).toEqual([]);
  });

  it('orders keys the same way whatever the machine locale', async () => {
    // Danish sorts "aa" after "z". The locale is read at startup, hence the child process.
    await addFile('en.json', '{"aa":1,"ab":2}');
    const moduleUrl = pathToFileURL(path.resolve('script/translation-order.ts')).href;
    const code = `import { checkTranslationDirectories } from ${JSON.stringify(moduleUrl)};
      console.log(JSON.stringify(await checkTranslationDirectories([${JSON.stringify(directory)}])));`;

    const { stdout } = await promisify(execFile)(
      process.execPath,
      ['--input-type=module', '--eval', code],
      { env: { ...process.env, LC_ALL: 'da_DK.UTF-8' } },
    );

    expect(JSON.parse(stdout)).toEqual([]);
  });

  it('names the file and the misplaced key', async () => {
    await addFile('en.json', '{"b":1,"a":2}');

    const messages = await checkTranslationDirectories([directory]);

    expect(messages).toHaveLength(1);
    expect(messages[0]).toContain(path.join(directory, 'en.json'));
    expect(messages[0]).toContain('"a" should come before "b"');
  });

  it('limits the listed keys', async () => {
    await addFile('en.json', '{"h":1,"g":1,"f":1,"e":1,"d":1,"c":1,"b":1,"a":1}');

    const [message] = await checkTranslationDirectories([directory]);

    expect(message).toContain('7 misplaced keys');
    expect(message.match(/should come before/g)).toHaveLength(5);
  });

  it('reports invalid JSON and still checks the other files', async () => {
    await addFile('bad.json', '{');
    await addFile('en.json', '{"b":1,"a":2}');

    const messages = await checkTranslationDirectories([directory]);

    expect(messages).toHaveLength(2);
    expect(messages[0]).toContain('bad.json');
    expect(messages[1]).toContain('en.json');
  });

  it('fails on a missing directory', async () => {
    const messages = await checkTranslationDirectories([path.join(directory, 'nope')]);

    expect(messages).toHaveLength(1);
  });

  it('fails on a directory without translation files', async () => {
    const messages = await checkTranslationDirectories([directory]);

    expect(messages).toHaveLength(1);
  });

  it('ignores non-JSON files', async () => {
    await addFile('notes.txt', 'not json');
    await addFile('en.json', '{"a":1}');

    expect(await checkTranslationDirectories([directory])).toEqual([]);
  });
});
