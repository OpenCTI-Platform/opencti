import { RuleTester } from 'eslint';
import parser from '@typescript-eslint/parser';
import rule from '../../../lib/rules/no-object-header-set.ts';

const ruleTester = new RuleTester({
  languageOptions: { parser, ecmaVersion: 2020, sourceType: 'module' },
});

ruleTester.run('no-object-header-set', rule, {
  valid: [
    { code: "res.set('Content-Type', 'text/plain');" },
    { code: "response.header('X-Frame-Options', 'DENY');" },
    { code: 'res.set(headers);' },
    { code: "res.set({ a: 'b' }, extra);" },
    { code: "map.set({ a: 'b' });" },
    { code: "res.json({ a: 'b' });" },
  ],
  invalid: [
    { code: "res.set({ 'Content-Type': 'text/plain' });", errors: [{ messageId: 'objectForm' }] },
    { code: 'res.header({});', errors: [{ messageId: 'objectForm' }] },
    { code: "response.set({ a: 'b' });", errors: [{ messageId: 'objectForm' }] },
    { code: "response.header({ a: 'b' });", errors: [{ messageId: 'objectForm' }] },
  ],
});
