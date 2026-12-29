import { describe, expect, it } from 'vitest';
import { enableJsonMapperFormulas } from '../../../utils/jsonMapper';
import { assertSupportedJsonMapper } from '../../../../src/modules/internal/jsonMapper/jsonMapper-validation';
import { JsonMapperRepresentationType } from '../../../../src/modules/internal/jsonMapper/jsonMapper-types';

const makeBaseRepresentation = (overrides = {}) => ({
  id: 'rep-1',
  type: JsonMapperRepresentationType.Entity,
  target: { entity_type: 'Malware', path: '$.malware' },
  attributes: [],
  ...overrides,
});

describe('supported JSON mapper configurations', () => {
  const simple = { mode: 'simple', key: 'name', attr_path: { path: '$.name' } };
  const reference = { mode: 'base', key: 'createdBy', based_on: { representations: ['org'] } };

  it('preserves stored formulas and validates both kinds of expression when enabled', () => {
    enableJsonMapperFormulas();
    const variables = [{ name: 'level', path: { formula: '1' } }];
    const representations = [makeBaseRepresentation({ attributes: [{ key: 'name', mode: 'complex', complex_path: { formula: 'level' } }] })];
    expect(assertSupportedJsonMapper({ variables: JSON.stringify(variables), representations: JSON.stringify(representations) }))
      .toEqual({ variables, representations });
    expect(() => assertSupportedJsonMapper({ variables: [{ name: 'level' }] })).toThrow('Invalid JSON mapper variable');
    const invalid = { formula: '1; 2' };
    expect(() => assertSupportedJsonMapper({ variables: [{ name: 'level', path: invalid }] })).toThrow('single expression');
    expect(() => assertSupportedJsonMapper({ representations: [{ attributes: [{ mode: 'complex', complex_path: invalid }] }] })).toThrow('single expression');
  });

  it('accepts stored simple paths and references without rewriting the configuration', () => {
    const representations = JSON.stringify([makeBaseRepresentation({ attributes: [simple, reference] })]);
    const mapper = { variables: '[]', representations };
    expect(assertSupportedJsonMapper(mapper)).toEqual({ variables: [], representations: JSON.parse(representations) });
    expect(mapper.representations).toBe(representations);
    expect(assertSupportedJsonMapper({ representations, variables: '' }).variables).toEqual([]);
  });

  it.each([
    { mode: 'complex' },
    { ...simple, complex_path: { formula: '1' } },
  ])('refuses unsupported attributes: %o', (attribute) => {
    const representations = [makeBaseRepresentation({ attributes: [simple, attribute] })];
    expect(() => assertSupportedJsonMapper({ representations })).toThrow('Complex JSON mapper attributes');
  });

  it.each([
    [{ variables: '[{"name":"level"}]' }, 'JSON mapper variables'],
    [{ variables: {} }, 'JSON mapper variables'],
    [{ representations: 'invalid' }, 'Invalid JSON mapper configuration'],
    [{ representations: 'null' }, 'Invalid JSON mapper representations'],
    [{ representations: '{}' }, 'Invalid JSON mapper representations'],
    [{ representations: [{ attributes: [null] }] }, 'Invalid JSON mapper attribute'],
    [{ representations: [{}] }, 'Invalid JSON mapper attributes'],
  ] as const)('rejects invalid stored configuration %o', (mapper, message) => {
    expect(() => assertSupportedJsonMapper(mapper)).toThrow(message);
  });
});
