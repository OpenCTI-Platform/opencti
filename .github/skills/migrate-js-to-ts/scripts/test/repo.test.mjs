import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileStem, isCodeFile, isJavaScript, isTypeScript, pathWithoutExtension } from '../lib/repo.mjs';

test('isJavaScript, isTypeScript and isCodeFile read the extension only', () => {
  assert.equal(isJavaScript('src/a.js'), true);
  assert.equal(isJavaScript('src/A.jsx'), true);
  assert.equal(isJavaScript('src/a.ts'), false);
  assert.equal(isTypeScript('src/A.tsx'), true);
  assert.equal(isTypeScript('src/a.d.ts'), true);
  assert.equal(isTypeScript('src/a.json'), false);
  assert.equal(isCodeFile('src/a.mjs'), false);
  assert.equal(isCodeFile('src/a.jsx'), true);
  assert.equal(isJavaScript('src/js/notes.md'), false);
});

test('fileStem keeps the name only, pathWithoutExtension keeps the directory', () => {
  assert.equal(fileStem('opencti-platform/opencti-graphql/src/utils/refang.js'), 'refang');
  assert.equal(fileStem('src/Time.test.ts'), 'Time.test');
  assert.equal(pathWithoutExtension('opencti-platform/opencti-graphql/src/utils/refang.js'), 'opencti-platform/opencti-graphql/src/utils/refang');
  assert.equal(pathWithoutExtension('src/utils/refang.ts'), 'src/utils/refang');
});
