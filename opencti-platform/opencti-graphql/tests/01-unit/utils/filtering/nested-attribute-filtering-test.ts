import { describe, expect, it, vi } from 'vitest';
import { type Filter, FilterOperator } from '../../../../src/generated/graphql';
import { adaptFilterToGenericNestedFilterKey, adaptFilterToPirFilterKeys } from '../../../../src/utils/filtering/filtering-completeSpecialFilterKeys';
import { LAST_PIR_SCORE_DATE_FILTER, LAST_PIR_SCORE_DATE_SUBFILTER, PIR_IDS_SUBFILTER } from '../../../../src/utils/filtering/filtering-constants';
import { coverageInformation, type NestedObjectAttribute } from '../../../../src/schema/attribute-definition';
import { isGenericNestedFilterAttribute } from '../../../../src/schema/schema-attributes';

vi.mock('../../../../src/modules/pir/pir-checkPirAccess', () => ({
  getPirWithAccessCheck: vi.fn().mockResolvedValue({}),
}));

const filter = (overrides: Partial<Filter>) => ({ key: ['coverage_information'], operator: 'eq', mode: 'and', values: [], ...overrides } as Filter);
const adapt = (f: Filter) => adaptFilterToGenericNestedFilterKey(f, coverageInformation);

describe('adaptFilterToGenericNestedFilterKey', () => {
  it('converts name and score sub-filters to one nested filter', () => {
    expect(adapt(filter({
      values: [
        { key: 'coverage_name', operator: 'eq', values: ['detection'] },
        { key: 'coverage_score', operator: 'lt', values: ['20'] },
      ] as any,
    }))).toEqual({
      key: ['coverage_information'],
      operator: 'eq',
      mode: 'or',
      values: [],
      nested: [
        { key: 'coverage_name', operator: 'eq', values: ['detection'] },
        { key: 'coverage_score', operator: 'lt', values: ['20'] },
      ],
    });
  });
  it('defaults sub-filter operators to eq and drops sub-filters without value', () => {
    expect(adapt(filter({ values: [{ key: 'coverage_name', values: [] }, { key: 'coverage_score', values: ['0'] }] as any }))?.nested)
      .toEqual([{ key: 'coverage_score', operator: 'eq', values: ['0'] }]);
  });
  it('converts nil and not_nil', () => {
    expect(adapt(filter({ operator: FilterOperator.Nil }))).toMatchObject({ nested: [], negateNested: true });
    expect(adapt(filter({ operator: FilterOperator.NotNil }))?.negateNested).toBeUndefined();
    expect(adapt(filter({ operator: FilterOperator.NotNil }))?.nested).toEqual([]);
  });
  it('ignores an eq filter without any sub-filter value, like any filter without value', () => {
    expect(adapt(filter({ values: [] }))).toBeNull();
    expect(adapt(filter({ values: [{ key: 'coverage_name', values: [] }, { key: 'coverage_score', operator: 'lt', values: [] }] as any }))).toBeNull();
  });
  it('keeps the operator of each sub-filter, like the other filters', () => {
    expect(adapt(filter({ values: [{ key: 'coverage_score', operator: 'not_eq', values: ['20'] }] as any }))?.nested)
      .toEqual([{ key: 'coverage_score', operator: 'not_eq', values: ['20'] }]);
  });
  it('rejects a sub-filter operator that is not a filter operator, as GraphQL does for the operator of a filter', () => {
    // sub-filters are given in the values of the filter ([Any!]!): GraphQL does not check their operator
    expect(() => adapt(filter({ values: [{ key: 'coverage_score', operator: 'bogus', values: ['20'] }] as any }))).toThrow(/sub-filter operator/);
    expect(() => adapt(filter({ values: [{ key: 'coverage_name', operator: 'bogus', values: [] }] as any }))).toThrow(/sub-filter operator/);
    expect(adapt(filter({ values: [{ key: 'coverage_score', operator: 'gte', values: ['90'] }] as any }))?.nested)
      .toEqual([{ key: 'coverage_score', operator: 'gte', values: ['90'] }]);
  });
  it.each(['search', 'only_eq_to', 'has_changed', 'script'])('rejects the filter operator %s, which the nested query would run as an equality', (operator) => {
    expect(() => adapt(filter({ values: [{ key: 'coverage_score', operator, values: ['20'] }] as any }))).toThrow(/sub-filter operator/);
  });
  it('rejects unknown sub-filter keys and operators other than eq, nil and not_nil on the nested filter', () => {
    expect(() => adapt(filter({ values: [{ key: 'unknown', values: ['a'] }] as any }))).toThrow(/sub-filter key/);
    expect(() => adapt(filter({ operator: FilterOperator.NotEq }))).toThrow(/operator/);
  });
  it('validates date sub-filters on a generic nested attribute', () => {
    const nestedWithDate: NestedObjectAttribute = {
      ...coverageInformation,
      mappings: [
        ...coverageInformation.mappings,
        { name: 'last_checked', label: 'Last checked', type: 'date', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true },
      ],
    };
    expect(() => adaptFilterToGenericNestedFilterKey(
      filter({ values: [{ key: 'last_checked', operator: 'gte', values: ['2025-12-21 2026-03-20'] }] as any }),
      nestedWithDate,
    )).toThrow('last_checked expects a date');
    expect(() => adaptFilterToGenericNestedFilterKey(
      filter({ values: [{ key: 'last_checked', operator: 'within', values: ['2025-12-21 2026-03-20', 'now'] }] as any }),
      nestedWithDate,
    )).toThrow('last_checked expects a date');
    expect(adaptFilterToGenericNestedFilterKey(
      filter({ values: [{ key: 'last_checked', operator: 'gte', values: ['2025-12-21'] }] as any }),
      nestedWithDate,
    )?.nested).toEqual([{ key: 'last_checked', operator: 'gte', values: ['2025-12-21'] }]);
    expect(adaptFilterToGenericNestedFilterKey(
      filter({ values: [{ key: 'last_checked', operator: 'within', values: ['2025-12-21', 'now'] }] as any }),
      nestedWithDate,
    )?.nested).toEqual([{ key: 'last_checked', operator: 'within', values: ['2025-12-21', 'now'] }]);
  });
});

describe('adaptFilterToPirFilterKeys', () => {
  it('validates the date sub-filter on last_pir_score_date', async () => {
    const pirFilter = (dateValues: string[], operator: FilterOperator = FilterOperator.Gte) => ({
      key: [LAST_PIR_SCORE_DATE_FILTER],
      operator: FilterOperator.Eq,
      mode: 'and',
      values: [
        { key: PIR_IDS_SUBFILTER, values: ['pir-id-1'] },
        { key: LAST_PIR_SCORE_DATE_SUBFILTER, operator, values: dateValues },
      ],
    } as Filter);
    await expect(adaptFilterToPirFilterKeys({} as any, {} as any, LAST_PIR_SCORE_DATE_FILTER, pirFilter(['2025-12-21 2026-03-20'])))
      .rejects.toThrow('last_pir_score_date expects a date');
    await expect(adaptFilterToPirFilterKeys({} as any, {} as any, LAST_PIR_SCORE_DATE_FILTER, pirFilter(['2025-12-21 2026-03-20', 'now'], FilterOperator.Within)))
      .rejects.toThrow('last_pir_score_date expects a date');
    const result = await adaptFilterToPirFilterKeys({} as any, {} as any, LAST_PIR_SCORE_DATE_FILTER, pirFilter(['2025-12-21']));
    expect(result.newFilter.nested[0]).toMatchObject({ key: LAST_PIR_SCORE_DATE_FILTER, values: ['2025-12-21'] });
    const withinResult = await adaptFilterToPirFilterKeys({} as any, {} as any, LAST_PIR_SCORE_DATE_FILTER, pirFilter(['2025-12-21', 'now'], FilterOperator.Within));
    expect(withinResult.newFilter.nested[0]).toMatchObject({ key: LAST_PIR_SCORE_DATE_FILTER, operator: FilterOperator.Within, values: ['2025-12-21', 'now'] });
  });
});

describe('isGenericNestedFilterAttribute', () => {
  it('needs a filterable nested attribute with at least one filterable mapping', () => {
    expect(isGenericNestedFilterAttribute(coverageInformation)).toBe(true);
    expect(isGenericNestedFilterAttribute({ ...coverageInformation, isFilterable: false })).toBe(false);
    const withoutFilterableMapping = { ...coverageInformation, mappings: coverageInformation.mappings.map((mapping) => ({ ...mapping, isFilterable: false })) };
    expect(isGenericNestedFilterAttribute(withoutFilterableMapping)).toBe(false);
  });
});
