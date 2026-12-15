import { RuleTester } from 'eslint';
import parser from '@typescript-eslint/parser';
import rule from '../../../lib/rules/no-elk-client-instanceof.ts';

const ruleTester = new RuleTester({
  languageOptions: { parser, ecmaVersion: 2020, sourceType: 'module' },
});

ruleTester.run('no-elk-client-instanceof', rule, {
  valid: [
    { code: 'isElkEngine(client);' },
    { code: 'client instanceof Error;' },
    { code: 'client === ElkClient;' },
  ],
  invalid: [
    { code: 'client instanceof ElkClient;', errors: [{ messageId: 'useIsElkEngine' }] },
    { code: 'client instanceof Elk8Client;', errors: [{ messageId: 'useIsElkEngine' }] },
    { code: 'client instanceof Elk9Client;', errors: [{ messageId: 'useIsElkEngine' }] },
    { code: 'if (!(engine instanceof OpenClient)) {}', errors: [{ messageId: 'useIsElkEngine' }] },
  ],
});
