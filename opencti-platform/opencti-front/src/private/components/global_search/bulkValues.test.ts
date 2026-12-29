import { describe, expect, it } from 'vitest';
import { bulkValues, isValueList, joinLines } from './bulkValues';

describe('bulkValues', () => {
  it('counts each value once', () => {
    expect(bulkValues('1.2.3.4, evil.com,1.2.3.4\nabc')).toEqual(['1.2.3.4', 'evil.com', 'abc']);
  });

  it('tells a list of values from a sentence', () => {
    expect(isValueList(bulkValues('1.2.3.4, evil.com'))).toBe(true);
    expect(isValueList(bulkValues('who targets energy, and why'))).toBe(false);
    expect(isValueList(bulkValues('evil.com'))).toBe(false);
  });

  it('keeps pasted lines apart', () => {
    expect(joinLines('1.2.3.4\r\n  evil.com\n\n')).toBe('1.2.3.4, evil.com');
  });
});
