import { describe, expect, it } from 'vitest';
import { safeRender } from '../../../src/utils/safeEjs.client';

describe('safeRender escapeAs option', () => {
  it('still HTML-escapes by default', async () => {
    expect(await safeRender('<%= name %>', { name: 'L\'APT &' })).toBe('L&#39;APT &amp;');
  });

  it.each([
    ['json', 'say \\"<hi>\\"'],
    ['plainText', 'say "<hi>"'],
  ] as const)('keeps the %s escape requested with escapeAs', async (escapeAs, expected) => {
    expect(await safeRender('<%= name %>', { name: 'say "<hi>"' }, { escapeAs })).toBe(expected);
  });
});
