import { describe, expect, it } from 'vitest';
import { type Filter, type FilterGroup, FilterMode, FilterOperator } from '../../../../src/generated/graphql';
import { extractRestrictingRelationshipTypes } from '../../../../src/modules/pir/pir-relationship-types';

/**
 * Build one filter.
 *
 * @param key The filter key.
 * @param values The filter values.
 * @param operator The filter operator.
 * @returns A filter.
 */
const buildFilter = (key: string, values: string[], operator: FilterOperator = FilterOperator.Eq): Filter => ({
  key: [key],
  values,
  operator,
  mode: FilterMode.Or,
});

/**
 * Build a filter group.
 *
 * @param mode The mode of the group.
 * @param filters The filters of the group.
 * @param filterGroups The nested groups.
 * @returns A filter group.
 */
const buildGroup = (mode: FilterMode, filters: Filter[], filterGroups: FilterGroup[] = []): FilterGroup => ({
  mode,
  filters,
  filterGroups,
});

describe('extractRestrictingRelationshipTypes', () => {
  it('reads the types of a root AND group', () => {
    const group = buildGroup(FilterMode.And, [
      buildFilter('entity_type', ['uses', 'targets']),
      buildFilter('toId', ['x']),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['uses', 'targets']);
  });

  it('gives no type when the type sits in an OR next to another condition', () => {
    const group = buildGroup(FilterMode.Or, [
      buildFilter('entity_type', ['uses']),
      buildFilter('toId', ['x']),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual([]);
  });

  it('gives no type for a negated type', () => {
    const group = buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses'], FilterOperator.NotEq)]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual([]);
  });

  it('unions the types of an OR of typed branches', () => {
    const group = buildGroup(FilterMode.Or, [], [
      buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses']), buildFilter('toId', ['a'])]),
      buildGroup(FilterMode.And, [buildFilter('entity_type', ['targets']), buildFilter('toId', ['b'])]),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['uses', 'targets']);
  });

  it('gives no type when one OR branch is untyped', () => {
    const group = buildGroup(FilterMode.Or, [], [
      buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses']), buildFilter('toId', ['a'])]),
      buildGroup(FilterMode.And, [buildFilter('toId', ['b'])]),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual([]);
  });

  it('intersects the types restricted by several AND members', () => {
    const group = buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses'])], [
      buildGroup(FilterMode.Or, [], [
        buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses']), buildFilter('toId', ['a'])]),
        buildGroup(FilterMode.And, [buildFilter('entity_type', ['targets']), buildFilter('toId', ['b'])]),
      ]),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['uses']);
  });

  it('reads a type nested in an AND child of an AND group', () => {
    const group = buildGroup(FilterMode.And, [buildFilter('toId', ['x'])], [
      buildGroup(FilterMode.And, [buildFilter('entity_type', ['exploits'])]),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['exploits']);
  });

  it('gives no type without any entity_type filter', () => {
    const group = buildGroup(FilterMode.And, [buildFilter('toId', ['x'])]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual([]);
  });

  it('keeps the types of the first member when the AND members have no type in common', () => {
    const group = buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses'])], [
      buildGroup(FilterMode.And, [buildFilter('entity_type', ['targets'])]),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['uses']);
  });

  it('reads a filter whose key is stored as a string', () => {
    const group = buildGroup(FilterMode.And, [{
      ...buildFilter('entity_type', ['uses']),
      key: 'entity_type',
    } as unknown as Filter]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['uses']);
  });

  it('reads an empty nested group as no condition', () => {
    const group = buildGroup(FilterMode.And, [buildFilter('entity_type', ['uses'])], [
      buildGroup(FilterMode.And, []),
    ]);

    expect(extractRestrictingRelationshipTypes(group)).toEqual(['uses']);
  });
});
