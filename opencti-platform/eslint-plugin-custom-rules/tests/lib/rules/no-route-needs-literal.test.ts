import { RuleTester } from 'eslint';
import parser from '@typescript-eslint/parser';
import rule from '../../../lib/rules/no-route-needs-literal.ts';

const ruleTester = new RuleTester({
  languageOptions: {
    parser,
    ecmaVersion: 2020,
    sourceType: 'module',
    parserOptions: { ecmaFeatures: { jsx: true } },
  },
});

ruleTester.run('no-route-needs-literal', rule, {
  valid: [
    { code: '<Route path="a" element={<EntryGuard entry={e}><Page /></EntryGuard>} />;' },
    { code: '<Security needs={[KNOWLEDGE]}><Page /></Security>;' },
    { code: '<Route path="a" element={<Security needs={caps}><Page /></Security>} />;' },
    { code: '<Routes><Security needs={[KNOWLEDGE]} /></Routes>;' },
  ],
  invalid: [
    {
      code: '<Route path="a" element={<Security needs={[SETTINGS]}><Page /></Security>} />;',
      errors: [{ messageId: 'useEntryGuard' }],
    },
    {
      code: '<Route path="a"><Security needs={[SETTINGS, KNOWLEDGE]} /></Route>;',
      errors: [{ messageId: 'useEntryGuard' }],
    },
    {
      code: '<Route needs={[SETTINGS]} />;',
      errors: [{ messageId: 'useEntryGuard' }],
    },
  ],
});
