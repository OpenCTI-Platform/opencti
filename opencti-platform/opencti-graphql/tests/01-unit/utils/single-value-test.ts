import { describe, expect, it } from 'vitest';
import { foldSingleValueOperations, isValueHeld } from '../../../src/utils/single-value';

describe('isValueHeld', () => {
  it('compares dates as dates', () => {
    expect(isValueHeld('date', '2026-10-14T00:00:00.000Z', '2026-10-14T02:00:00+02:00')).toBe(true);
    expect(isValueHeld('date', '2026-10-14T00:00:00.000Z', '2025-01-01T00:00:00.000Z')).toBe(false);
    expect(isValueHeld('date', '2026-10-14T00:00:00.000Z', '')).toBe(false);
  });

  it('compares numbers as numbers', () => {
    expect(isValueHeld('numeric', 55, '055')).toBe(true);
    expect(isValueHeld('numeric', 1.5, '1.50')).toBe(true);
    expect(isValueHeld('numeric', 50, '20')).toBe(false);
    expect(isValueHeld('numeric', 0, '')).toBe(false);
  });

  it('compares booleans as booleans', () => {
    expect(isValueHeld('boolean', true, 'true')).toBe(true);
    expect(isValueHeld('boolean', true, true)).toBe(true);
    expect(isValueHeld('boolean', true, 'false')).toBe(false);
    expect(isValueHeld('boolean', 'true', true)).toBe(true);
    expect(isValueHeld('boolean', false, 'false')).toBe(true);
  });

  it('compares anything else as is', () => {
    expect(isValueHeld('string', 'high', 'high')).toBe(true);
    expect(isValueHeld('string', 'high', 'low')).toBe(false);
  });
});

describe('foldSingleValueOperations', () => {
  const remove = (...value: string[]) => ({ operation: 'remove', value });
  const replace = (...value: string[]) => ({ operation: 'replace', value });

  it('clears the value on a remove without value or with the value it holds', () => {
    expect(foldSingleValueOperations('string', 'high', [remove()])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [remove('high')])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [remove('low')])).toBe('high');
  });

  it('applies the operations in order', () => {
    expect(foldSingleValueOperations('string', 'high', [remove('low'), remove()])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [replace('low'), remove('low')])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [remove('high'), replace('low')])).toBe('low');
    expect(foldSingleValueOperations('numeric', 5, [remove('5')])).toBeUndefined();
  });
});
