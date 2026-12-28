import { describe, it, expect, vi, beforeEach } from 'vitest';
import * as cacheModule from '../../../../src/database/cache';
import { adaptFilterToCustomFieldFilterKey } from '../../../../src/utils/filtering/filtering-completeSpecialFilterKeys';
import { isCustomFieldFilterKey, isComplexConversionFilterKey } from '../../../../src/utils/filtering/filtering-constants';
import { FilterOperator } from '../../../../src/generated/graphql';
import type { BasicStoreEntityCustomFieldDefinition } from '../../../../src/modules/customField/custom-field-types';
import type { Filter } from '../../../../src/generated/graphql';

const CONTEXT = {} as any;
const USER = { id: 'user-1' } as any;

const makeDefinition = (overrides: Partial<BasicStoreEntityCustomFieldDefinition> = {}): BasicStoreEntityCustomFieldDefinition => ({
  id: 'cf-id-1',
  standard_id: 'custom-field-definition--id-1',
  entity_type: 'CustomFieldDefinition',
  name: 'x_opencti_cf_field',
  label: 'Field',
  description: '',
  field_type: 'string',
  entity_types: ['Case-Incident'],
  entity_type_settings: [],
  multiple: false,
  ...overrides,
} as unknown as BasicStoreEntityCustomFieldDefinition);

const makeFilter = (overrides: Partial<Filter> = {}): Filter => ({
  key: ['x_opencti_cf_field'],
  values: ['test'],
  operator: FilterOperator.Eq,
  mode: 'or',
  ...overrides,
} as Filter);

const seed = (...definitions: BasicStoreEntityCustomFieldDefinition[]) => {
  vi.spyOn(cacheModule, 'getEntitiesListFromCache').mockResolvedValue(definitions);
};

// The adapter returns either a filter or a filter group (several integer values): each test reads the one it expects
const adapt = async (filter: Filter) => (await adaptFilterToCustomFieldFilterKey(CONTEXT, USER, filter)) as { newFilter: any; newFilterGroup: any };

describe('isCustomFieldFilterKey', () => {
  it('returns true for keys starting with the custom field prefix', () => {
    expect(isCustomFieldFilterKey('x_opencti_cf_score')).toBe(true);
    expect(isCustomFieldFilterKey('x_opencti_cf_')).toBe(true);
  });

  it('returns false for regular filter keys', () => {
    expect(isCustomFieldFilterKey('name')).toBe(false);
    expect(isCustomFieldFilterKey('entity_type')).toBe(false);
    expect(isCustomFieldFilterKey('objectMarking')).toBe(false);
    expect(isCustomFieldFilterKey('x_opencti_score')).toBe(false);
  });
});

describe('isComplexConversionFilterKey — custom field integration', () => {
  it('considers a custom field key as a complex conversion key', () => {
    expect(isComplexConversionFilterKey('x_opencti_cf_score')).toBe(true);
  });

  it('does not affect non-custom-field keys that are not already complex', () => {
    expect(isComplexConversionFilterKey('name')).toBe(false);
    expect(isComplexConversionFilterKey('description')).toBe(false);
  });
});

describe('adaptFilterToCustomFieldFilterKey', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('deleted custom field (definition not found)', () => {
    const unmatchableNested = [
      { key: 'field_name', values: ['x_opencti_cf_deleted'], operator: FilterOperator.Eq },
      { key: 'field_id', values: [], operator: FilterOperator.Nil },
    ];

    it('matches nothing with a positive operator', async () => {
      seed();
      const { newFilter } = await adapt(makeFilter({ key: ['x_opencti_cf_deleted'], values: ['a'], operator: FilterOperator.Eq }));
      expect(newFilter).toEqual({ key: ['custom_field_values'], values: [], nested: unmatchableNested });
    });

    it('matches everything with a negative operator', async () => {
      seed();
      const { newFilter } = await adapt(makeFilter({ key: ['x_opencti_cf_deleted'], values: [], operator: FilterOperator.Nil }));
      expect(newFilter).toEqual({ key: ['custom_field_values'], values: [], nested: unmatchableNested, negateNested: true });
    });
  });

  describe('string fields', () => {
    beforeEach(() => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
    });

    it('produces a nested filter scoped to field_name + string_value', async () => {
      const { newFilter, newFilterGroup } = await adapt(makeFilter({ values: ['hello'] }));
      expect(newFilterGroup).toBeUndefined();
      expect(newFilter.key).toEqual(['custom_field_values']);
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
        { key: 'string_value', values: ['hello'], operator: FilterOperator.Eq },
      ]));
    });

    it('passes through non-eq operators on string fields unchanged', async () => {
      const { newFilter } = await adapt(
        makeFilter({ values: ['prefix'], operator: FilterOperator.StartsWith }),
      );
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'string_value', values: ['prefix'], operator: FilterOperator.StartsWith },
      ]));
    });
  });

  describe('boolean fields', () => {
    beforeEach(() => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'boolean' }));
    });

    it('uses boolean_value as the nested value field', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['true'] }));
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'boolean_value', values: ['true'], operator: FilterOperator.Eq },
      ]));
    });
  });

  describe('date fields', () => {
    beforeEach(() => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'date' }));
    });

    it('uses date_value as the nested value field', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['2026-01-01T00:00:00.000Z'] }));
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'date_value', values: ['2026-01-01T00:00:00.000Z'], operator: FilterOperator.Eq },
      ]));
    });

    it('rejects an invalid date', async () => {
      await expect(adapt(makeFilter({ values: ['2025-12-21 2026-03-20'], operator: FilterOperator.Gte })))
        .rejects.toThrow('Incorrect filter values: x_opencti_cf_field expects a date');
    });
  });

  describe('select fields', () => {
    beforeEach(() => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'select', select_options: ['a', 'b'] }));
    });

    it('uses select_value as the nested value field', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['a'] }));
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'select_value', values: ['a'], operator: FilterOperator.Eq },
      ]));
    });
  });

  describe('multi_select fields', () => {
    beforeEach(() => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'multi_select', select_options: ['a', 'b'] }));
    });

    it('uses select_values as the nested value field', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['a', 'b'] }));
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'select_values', values: ['a', 'b'], operator: FilterOperator.Eq },
      ]));
    });
  });

  describe('integer fields — special eq range logic', () => {
    beforeEach(() => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'integer' }));
    });

    it('translates eq to gte+lte range for exact integer match', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['42'], operator: FilterOperator.Eq }));
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'int_value', values: [42], operator: FilterOperator.Gte },
        { key: 'int_value', values: [42], operator: FilterOperator.Lte },
      ]));
      // field_name discriminant is always present
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
      ]));
    });

    it('parses numeric string values to numbers for eq operator', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['7'], operator: FilterOperator.Eq }));
      const gtClause = newFilter.nested?.find((n: any) => n.operator === FilterOperator.Gte);
      expect(gtClause?.values).toEqual([7]);
    });

    it('uses a single int_value clause for non-eq operators (e.g. gte)', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['10'], operator: FilterOperator.Gte }));
      const intClauses = newFilter.nested?.filter((n: any) => n.key === 'int_value');
      expect(intClauses).toHaveLength(1);
      expect(intClauses?.[0]).toMatchObject({ key: 'int_value', values: [10], operator: FilterOperator.Gte });
    });

    it('produces an empty values array at the root level of the nested filter', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['5'] }));
      expect(newFilter.values).toEqual([]);
    });

    it('targets custom_field_values as the root key', async () => {
      const { newFilter } = await adapt(makeFilter({ values: ['1'] }));
      expect(newFilter.key).toEqual(['custom_field_values']);
    });
  });

  describe('key provided as a string (not array)', () => {
    it('extracts the key from a plain string instead of an array', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
      const filter = { ...makeFilter(), key: 'x_opencti_cf_field' as unknown as string[] };
      const { newFilter } = await adapt(filter);
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
      ]));
    });
  });

  describe('negative operators (entities without the field must match)', () => {
    it('does not negate positive operators', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
      const { newFilter } = await adapt(makeFilter({ values: ['hello'], operator: FilterOperator.Eq }));
      expect(newFilter).not.toHaveProperty('negateNested');
    });

    it('translates nil into the negation of not_nil', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
      const { newFilter } = await adapt(makeFilter({ values: [], operator: FilterOperator.Nil }));
      expect(newFilter).toEqual({
        key: ['custom_field_values'],
        values: [],
        nested: [
          { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
          { key: 'string_value', values: [], operator: FilterOperator.NotNil },
        ],
        negateNested: true,
      });
    });

    it.each([
      [FilterOperator.NotEq, FilterOperator.Eq],
      [FilterOperator.NotContains, FilterOperator.Contains],
      [FilterOperator.NotStartsWith, FilterOperator.StartsWith],
      [FilterOperator.NotEndsWith, FilterOperator.EndsWith],
    ])('translates %s into the negation of %s', async (operator, positiveOperator) => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
      const { newFilter } = await adapt(makeFilter({ values: ['hello'], operator }));
      expect(newFilter.negateNested).toBe(true);
      expect(newFilter.nested).toEqual([
        { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
        { key: 'string_value', values: ['hello'], operator: positiveOperator },
      ]);
    });

    it.each([FilterOperator.Eq, FilterOperator.NotEq, FilterOperator.Contains])('rejects %s without value, as for a standard attribute', async (operator) => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
      await expect(adapt(makeFilter({ values: [], operator }))).rejects.toThrow('Invalid filter configuration');
    });

    it('translates not_eq on an integer into the negation of the exact range', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'integer' }));
      const { newFilter } = await adapt(makeFilter({ values: ['42'], operator: FilterOperator.NotEq }));
      expect(newFilter.negateNested).toBe(true);
      expect(newFilter.nested).toEqual([
        { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
        { key: 'int_value', values: [42], operator: FilterOperator.Gte },
        { key: 'int_value', values: [42], operator: FilterOperator.Lte },
      ]);
    });
  });

  describe('several values, combined with the filter mode as for a standard attribute', () => {
    const exactFilter = (value: number, negated: boolean) => ({
      key: ['custom_field_values'],
      values: [],
      nested: [
        { key: 'field_name', values: ['x_opencti_cf_field'], operator: FilterOperator.Eq },
        { key: 'int_value', values: [value], operator: FilterOperator.Gte },
        { key: 'int_value', values: [value], operator: FilterOperator.Lte },
      ],
      ...(negated ? { negateNested: true } : {}),
    });

    it.each([
      [FilterOperator.Eq, 'or', false],
      [FilterOperator.Eq, 'and', false],
      [FilterOperator.NotEq, 'or', true],
      [FilterOperator.NotEq, 'and', true],
    ])('matches each integer value exactly with %s in %s mode, not the interval between them', async (operator, mode, negated) => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'integer' }));
      const { newFilter, newFilterGroup } = await adapt(makeFilter({ values: ['10', '20'], operator, mode } as Partial<Filter>));
      expect(newFilter).toBeUndefined();
      expect(newFilterGroup).toEqual({ mode, filters: [exactFilter(10, negated), exactFilter(20, negated)], filterGroups: [] });
    });

    it('matches each decimal value exactly, as an integer', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'decimal' }));
      const { newFilterGroup } = await adapt(makeFilter({ values: ['0.5', '0.85'], operator: FilterOperator.Eq, mode: 'or' } as Partial<Filter>));
      expect(newFilterGroup.filters.map((f: any) => f.nested[1])).toEqual([
        { key: 'float_value', values: [0.5], operator: FilterOperator.Gte },
        { key: 'float_value', values: [0.85], operator: FilterOperator.Gte },
      ]);
    });

    it.each([
      [FilterOperator.Eq, 'or', 'or'],
      [FilterOperator.Eq, 'and', 'and'],
      [FilterOperator.NotEq, 'or', 'and'],
      [FilterOperator.NotEq, 'and', 'or'],
    ])('combines the values of %s in %s mode with the %s mode in the nested filter', async (operator, mode, nestedMode) => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'multi_select' }));
      const { newFilter } = await adapt(makeFilter({ values: ['a', 'b'], operator, mode } as Partial<Filter>));
      expect(newFilter.mode).toBe(nestedMode);
    });

    it('does not apply the mode to the two bounds of within', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'date' }));
      const { newFilter } = await adapt(makeFilter({ values: ['2026-01-01', '2026-12-31'], operator: FilterOperator.Within, mode: 'and' } as Partial<Filter>));
      expect(newFilter).not.toHaveProperty('mode');
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'date_value', values: ['2026-01-01', '2026-12-31'], operator: FilterOperator.Within },
      ]));
    });

    it('keeps the default mode with a single value', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'string' }));
      const { newFilter } = await adapt(makeFilter({ values: ['a'], operator: FilterOperator.NotEq, mode: 'and' } as Partial<Filter>));
      expect(newFilter).not.toHaveProperty('mode');
    });
  });

  describe('markdown fields (reuse string_value channel)', () => {
    it('uses string_value for markdown type', async () => {
      seed(makeDefinition({ name: 'x_opencti_cf_field', field_type: 'markdown' }));
      const { newFilter } = await adapt(makeFilter({ values: ['# Title'] }));
      expect(newFilter.nested).toEqual(expect.arrayContaining([
        { key: 'string_value', values: ['# Title'], operator: FilterOperator.Eq },
      ]));
    });
  });
});
