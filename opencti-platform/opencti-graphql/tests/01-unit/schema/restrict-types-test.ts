import { describe, expect, it } from 'vitest';
import { restrictTypes } from '../../../src/schema/stixCoreObject';

const isAllowed = (type: string) => type.startsWith('Allowed');

describe('restrictTypes', () => {
  it('uses the default type when no type is supplied', () => {
    expect(restrictTypes(undefined, isAllowed, 'Default')).toEqual(['Default']);
    expect(restrictTypes(null, isAllowed, 'Default')).toEqual(['Default']);
    expect(restrictTypes([], isAllowed, 'Default')).toEqual(['Default']);
  });

  it('keeps only the allowed types', () => {
    expect(restrictTypes(['Allowed-A', 'Denied', 'Allowed-B'], isAllowed, 'Default')).toEqual(['Allowed-A', 'Allowed-B']);
  });

  it('rejects the list when no supplied type is allowed (#20945)', () => {
    expect(() => restrictTypes(['Denied'], isAllowed, 'Default')).toThrow('Incorrect types');
  });
});
