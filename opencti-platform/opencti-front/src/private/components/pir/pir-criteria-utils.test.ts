import { describe, expect, it } from 'vitest';
import {
  pirContainerObjectsFilters,
  pirCriteriaToCustomCriteria,
  pirCriteriaToFilterGroups,
  pirDisplayableFilterGroups,
  pirExplanationsToFilterGroups,
} from './pir-criteria-utils';
import { FilterGroup } from '../../../utils/filters/filtersHelpers-types';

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

  describe('pirExplanationsToFilterGroups()', () => {
    const criteria = [
      {
        id: 'c1',
        rules: [{ filters: JSON.stringify(targetsFrance) }],
      },
      {
        id: 'c2',
        rules: [{ filters: JSON.stringify(targetsSpain) }],
      },
    ];

    it('should give the filters of the explained criteria in the order of the explanations', () => {
      const explanations = [
        { criterion: { id: 'c2' } },
        { criterion: { id: 'c1' } },
      ];
      expect(pirExplanationsToFilterGroups(explanations, criteria)).toEqual([targetsSpain, targetsFrance]);
    });

    it('should deduplicate the explanations by criterion id', () => {
      const explanations = [
        { criterion: { id: 'c1' } },
        { criterion: { id: 'c1' } },
      ];
      expect(pirExplanationsToFilterGroups(explanations, criteria)).toEqual([targetsFrance]);
    });

    it('should keep two explained criteria holding the same filters', () => {
      const duplicatedCriteria = [
        ...criteria,
        {
          id: 'c1-duplicate',
          rules: [{ filters: JSON.stringify(targetsFrance) }],
        },
      ];
      const explanations = [
        { criterion: { id: 'c1' } },
        { criterion: { id: 'c1-duplicate' } },
      ];
      expect(pirExplanationsToFilterGroups(explanations, duplicatedCriteria)).toEqual([targetsFrance, targetsFrance]);
    });

    it('should skip an explanation whose criterion is unknown', () => {
      const explanations = [
        { criterion: { id: 'gone' } },
        { criterion: { id: 'c1' } },
      ];
      expect(pirExplanationsToFilterGroups(explanations, criteria)).toEqual([targetsFrance]);
    });
  });

  describe('pirDisplayableFilterGroups()', () => {
    const malwareEntityRule = {
      mode: 'and',
      filterGroups: [],
      filters: [{
        key: ['entity_type'],
        values: ['Malware'],
        operator: 'eq',
        mode: 'or',
      }],
    };

    /**
     * Types filter groups as the screens get them: parsed from the stored JSON, where filter keys are arrays.
     *
     * @param groups Filter groups in their stored shape.
     * @returns The same groups, typed as front filter groups.
     */
    const asParsedFilterGroups = (groups: object[]) => groups as unknown as FilterGroup[];

    it('should keep the groups holding a relationship type and a target', () => {
      const groups = asParsedFilterGroups([targetsFrance, malwareEntityRule, targetsSpain]);
      expect(pirDisplayableFilterGroups(groups)).toEqual([targetsFrance, targetsSpain]);
    });

    it('should return nothing when no group holds a relationship type and a target', () => {
      expect(pirDisplayableFilterGroups(asParsedFilterGroups([malwareEntityRule]))).toEqual([]);
    });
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
