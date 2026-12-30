import { describe, expect, it } from 'vitest';
import { pirContainerObjectsFilters, pirCriteriaReferencedIds, pirCriteriaToCustomCriteria, pirCriteriaToFilterGroups } from './pir-criteria-utils';

/**
 * Builds the filter group the PIR form creates for one targeted entity.
 *
 * @param targetId Id of the targeted entity.
 * @returns The filter group of a "targets" relationship rule.
 */
const targetsFilters = (targetId: string) => ({
  mode: 'and',
  filterGroups: [],
  filters: [
    {
      key: ['entity_type'],
      values: ['targets'],
      operator: 'eq',
      mode: 'or',
    },
    {
      key: ['toId'],
      values: [targetId],
      operator: 'eq',
      mode: 'or',
    },
  ],
});

const targetsFrance = targetsFilters('fr');
const targetsSpain = targetsFilters('es');

describe('PIR criteria utils', () => {
  describe('pirCriteriaToFilterGroups()', () => {
    it('should read the filters of a migrated criterion', () => {
      const criteria = [{
        id: 'c1',
        rules: [{ filters: JSON.stringify(targetsFrance) }],
      }];
      expect(pirCriteriaToFilterGroups(criteria)).toEqual([targetsFrance]);
    });

    it('should read the filters of every rule of a criterion', () => {
      const criteria = [{
        id: 'c1',
        rules: [
          { filters: JSON.stringify(targetsFrance) },
          { filters: JSON.stringify(targetsSpain) },
        ],
      }];
      expect(pirCriteriaToFilterGroups(criteria)).toEqual([targetsFrance, targetsSpain]);
    });

    it('should skip rule filters that cannot be parsed', () => {
      const criteria = [{
        id: 'c1',
        rules: [
          { filters: '{not json' },
          { filters: JSON.stringify(targetsSpain) },
        ],
      }];
      expect(pirCriteriaToFilterGroups(criteria)).toEqual([targetsSpain]);
    });

    it('should skip rule filters that are valid JSON but not a filter group', () => {
      const criteria = [{
        id: 'c1',
        rules: [
          { filters: 'null' },
          { filters: '{}' },
          { filters: '[]' },
          { filters: '"targets"' },
          { filters: '{"mode":"and","filters":[]}' },
          { filters: JSON.stringify(targetsSpain) },
        ],
      }];
      expect(pirCriteriaToFilterGroups(criteria)).toEqual([targetsSpain]);
    });

    it('should return nothing without criteria', () => {
      expect(pirCriteriaToFilterGroups([])).toEqual([]);
    });
  });
});

describe('pirCriteriaReferencedIds()', () => {
  /**
   * Builds a stored rule holding one filter.
   *
   * @param key Key of the filter.
   * @param values Values of the filter.
   * @returns The rule.
   */
  const rule = (key: string, values: unknown[]) => ({
    filters: JSON.stringify({ mode: 'and', filters: [{ key: [key], values }], filterGroups: [] }),
  });

  /**
   * Builds a filter group holding one filter.
   *
   * @param key Key of the filter.
   * @param values Values of the filter.
   * @returns The filter group.
   */
  const group = (key: string, values: unknown[]) => ({ mode: 'and', filters: [{ key: [key], values }], filterGroups: [] });

  it('reads the ids of every key naming entities, whatever the rule', () => {
    const criteria = [
      { rules: [rule('toId', ['france']), rule('fromId', ['apt28'])] },
      { rules: [rule('objects', ['emotet']), rule('ids', ['lockbit']), rule('createdBy', ['cisa'])] },
    ];

    expect(pirCriteriaReferencedIds(criteria)).toEqual(['france', 'apt28', 'emotet', 'lockbit', 'cisa']);
  });

  it('reads the ids of regardingOf, dynamic filters and nested groups', () => {
    const criteria = [{
      rules: [
        rule('regardingOf', [{ key: 'relationship_type', values: ['uses'] }, { key: 'id', values: ['emotet'] }]),
        rule('dynamicTo', [group('regardingOf', [{ key: 'id', values: ['exchange'] }])]),
        rule('dynamicRegardingOf', [{ key: 'relationship_type', values: ['uses'] }, { key: 'dynamic', values: [group('ids', ['t1056'])] }]),
        { filters: JSON.stringify({ mode: 'and', filters: [], filterGroups: [group('toId', ['spain'])] }) },
      ],
    }];

    expect(pirCriteriaReferencedIds(criteria)).toEqual(['emotet', 'exchange', 't1056', 'spain']);
  });

  it('ignores the values that are not ids, and gives each id once', () => {
    const criteria = [{
      rules: [rule('confidence', ['60']), rule('malware_types', ['ransomware']), rule('toId', ['france']), rule('toId', ['france'])],
    }];

    expect(pirCriteriaReferencedIds(criteria)).toEqual(['france']);
  });
});

describe('pirContainerObjectsFilters()', () => {
  it('filters on the ids of the criteria only when there are some', () => {
    const keys = (ids: string[]) => pirContainerObjectsFilters(ids, 'pir-id').filters.map(({ key }) => key);

    expect(keys(['france'])).toEqual([['ids'], ['regardingOf']]);
    expect(keys([])).toEqual([['regardingOf']]);
  });
});

describe('pirCriteriaToCustomCriteria()', () => {
  it('reads stored criteria as the creation form holds them', () => {
    const filters = JSON.stringify({
      mode: 'and',
      filters: [{ key: ['entity_type'], values: ['uses'], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    });

    const [criterion] = pirCriteriaToCustomCriteria([{
      id: 'criterion-1',
      name: 'Ransomware',
      mode: 'or',
      entity_types_to_flag: ['Malware'],
      rules: [
        { kind: 'relationship', relationship_side: 'to', filters },
        { kind: 'entity', relationship_side: null, filters },
      ],
    }]);

    expect(criterion).toMatchObject({ id: 'criterion-1', name: 'Ransomware', mode: 'or', entityTypesToFlag: ['Malware'] });
    expect(criterion.rules.map(({ kind, relationship_side }) => [kind, relationship_side]))
      .toEqual([['relationship', 'to'], ['entity', 'from']]);
    // The relationship type is shown as such, not as an entity type.
    expect(criterion.rules.map(({ filters: group }) => group.filters[0].key)).toEqual(['relationship_type', 'entity_type']);
  });
});
