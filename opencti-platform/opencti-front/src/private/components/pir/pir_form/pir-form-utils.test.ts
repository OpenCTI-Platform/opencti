import { describe, expect, it } from 'vitest';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { findDeeperPirCondition, hasDynamicRegardingOfWithCondition, PirCreationFormData, pirFormDataToMutationInput } from './pir-form-utils';
import { threatLandscapeToCriteria } from './pir-threat-landscape';

describe('PIR form utils', () => {
  describe('pirFormDataToMutationInput()', () => {
    const baseData: PirCreationFormData = {
      pir_type: 'THREAT_CUSTOM',
      name: 'Super PIR',
      description: 'Super description',
      pir_rescan_days: 30,
      confidence: 50,
      subject_types: ['Malware'],
      sectors: [],
      locations: [],
      tl_scoring: {},
      items: [
        {
          id: 'item-1',
          kind: 'group',
          name: 'Ransomware use',
          renamed: true,
          weight: 2,
          scoring_rules: [],
          rules: [
            {
              kind: 'entity',
              filters: {
                id: 'group-1',
                mode: 'and',
                filters: [
                  { id: 'filter-1', key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' },
                ],
                filterGroups: [],
              },
            },
            {
              kind: 'relationship',
              subject_side: 'from',
              filters: {
                id: 'group-2',
                mode: 'and',
                filters: [
                  { id: 'filter-2', key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' },
                ],
                filterGroups: [],
              },
            },
          ],
        },
      ],
    };

    it('pirFormDataToMutationInput maps the custom type, items, rules and confidence', () => {
      const input = pirFormDataToMutationInput(baseData);

      expect(input).toEqual({
        pir_type: 'THREAT_CUSTOM',
        name: 'Super PIR',
        description: 'Super description',
        pir_rescan_days: 30,
        pir_criteria: [
          {
            id: 'item-1',
            name: 'Ransomware use',
            weight: 2,
            subject_types: ['Malware'],
            mode: 'and',
            rules: [
              {
                kind: 'entity',
                filters: {
                  mode: 'and',
                  filters: [
                    { key: ['malware_types'], values: ['ransomware'], operator: 'eq', mode: 'or' },
                  ],
                  filterGroups: [],
                },
              },
              {
                kind: 'relationship',
                subject_side: 'from',
                filters: {
                  mode: 'and',
                  filters: [
                    { key: ['entity_type'], values: ['uses'], operator: 'eq', mode: 'or' },
                  ],
                  filterGroups: [],
                },
              },
            ],
          },
        ],
        pir_filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{
            key: ['confidence'],
            values: ['50'],
            operator: 'gte',
            mode: 'or',
          }],
        },
      });
    });

    it('builds the criteria of a threat landscape PIR from its sectors and locations, named after them', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_LANDSCAPE',
        subject_types: [],
        sectors: [{ value: 'energy-id', label: 'Energy' }, { value: 'finance-id', label: 'Finance' }],
        locations: [{ value: 'uk-id', label: 'United Kingdom', type: 'Country' }],
      });

      expect(input.pir_type).toEqual('THREAT_LANDSCAPE');
      expect(input.pir_criteria).toEqual(threatLandscapeToCriteria(
        ['energy-id', 'finance-id'],
        ['uk-id'],
        { 'energy-id': 'Energy', 'finance-id': 'Finance', 'uk-id': 'United Kingdom' },
      ));
      expect(input.pir_filters.filters[0].values).toEqual(['50']);
    });

    it('should not set description if empty', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        description: '',
      });
      expect(input.description).toEqual(undefined);
    });

    it('should not send a subject side on non relationship rules', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        items: [{
          ...baseData.items[0],
          rules: [{
            ...baseData.items[0].rules[0],
            subject_side: 'to',
          }],
        }],
      });
      expect(input.pir_criteria[0].rules[0]).not.toHaveProperty('subject_side');
    });
  });
});

describe('PIR form utils: second step refusals', () => {
  const EU = 'europe-internal-id';
  const EMPTY_GROUP: FilterGroup = {
    mode: 'and',
    filters: [],
    filterGroups: [],
  };

  /**
   * Builds a filter group holding the given filters (keys given as in the API input: arrays).
   *
   * @param filters The [key, values, operator] triplets of the group.
   * @param mode How the filters combine.
   * @returns The filter group.
   */
  const group = (
    filters: [string, unknown[], string?][],
    mode = 'and',
  ): FilterGroup => ({
    mode,
    filters: filters.map(([key, values, operator]) => ({
      key: [key],
      values,
      ...(operator
        ? { operator }
        : {}),
    })) as unknown as FilterGroup['filters'],
    filterGroups: [],
  });

  /**
   * Builds the values of a regardingOf filter.
   *
   * @param relationshipTypes The relationship types.
   * @param ids The ids of the related entities.
   * @returns The regardingOf values.
   */
  const regardingOf = (relationshipTypes: string[], ids: string[] = []) => [
    { key: 'relationship_type', values: relationshipTypes },
    ...(ids.length > 0
      ? [{ key: 'id', values: ids }]
      : []),
  ];

  /**
   * Builds the values of a dynamicRegardingOf filter.
   *
   * @param relationshipTypes The relationship types.
   * @param dynamic The filter group of the related entity, no dynamic sub-filter when null.
   * @returns The dynamicRegardingOf values.
   */
  const dynamicRegardingOf = (relationshipTypes: string[], dynamic: FilterGroup | null = EMPTY_GROUP) => [
    { key: 'relationship_type', values: relationshipTypes },
    ...(dynamic
      ? [{ key: 'dynamic', values: [dynamic] }]
      : []),
  ];

  const actorTargetsEu = group([
    ['entity_type', ['Threat-Actor-Group']],
    ['regardingOf', regardingOf(['targets'], [EU])],
  ]);

  describe('hasDynamicRegardingOfWithCondition()', () => {
    it('returns false without filters', () => {
      expect(hasDynamicRegardingOfWithCondition(undefined)).toBe(false);
      expect(hasDynamicRegardingOfWithCondition(EMPTY_GROUP)).toBe(false);
    });

    it('finds the entity-rule form of E10', () => {
      expect(hasDynamicRegardingOfWithCondition(group([['dynamicRegardingOf', dynamicRegardingOf(['targets'], actorTargetsEu)]]))).toBe(true);
    });

    it('finds it inside a dynamicFrom group', () => {
      const actor = group([
        ['entity_type', ['Threat-Actor-Group']],
        ['dynamicRegardingOf', dynamicRegardingOf(['targets'], group([['objectLabel', ['label-id']]]))],
      ]);

      expect(hasDynamicRegardingOfWithCondition(group([['entity_type', ['targets']], ['dynamicFrom', [actor]]]))).toBe(true);
    });

    it('finds it in the subject-side group of a relationship rule', () => {
      const vulnerability = group([
        ['entity_type', ['Vulnerability']],
        ['dynamicRegardingOf', dynamicRegardingOf(['has'], group([['entity_type', ['Software']]]))],
      ]);

      expect(hasDynamicRegardingOfWithCondition(group([['entity_type', ['targets']], ['dynamicTo', [vulnerability]]]))).toBe(true);
    });

    it('finds it inside an OR group, in the form shape', () => {
      const filters: FilterGroup = {
        id: 'group-1',
        mode: 'and',
        filters: [],
        filterGroups: [{
          id: 'group-2',
          mode: 'or',
          filters: [
            { id: 'filter-1', key: 'objectLabel', values: ['label-id'] },
            { id: 'filter-2', key: 'dynamicRegardingOf', values: dynamicRegardingOf(['targets'], actorTargetsEu) },
          ],
          filterGroups: [],
        }],
      };

      expect(hasDynamicRegardingOfWithCondition(filters)).toBe(true);
    });

    it('accepts an empty or missing dynamic group, a regardingOf with ids, and a dynamicFrom holding a regardingOf', () => {
      const allowed = [
        group([['dynamicRegardingOf', dynamicRegardingOf(['targets'])]]),
        group([['dynamicRegardingOf', dynamicRegardingOf(['targets'], null)]]),
        group([['regardingOf', regardingOf(['targets'], [EU])]]),
        group([['entity_type', ['targets']], ['dynamicFrom', [actorTargetsEu]]]),
      ];

      allowed.forEach((filters) => expect(hasDynamicRegardingOfWithCondition(filters)).toBe(false));
    });
  });

  describe('findDeeperPirCondition()', () => {
    it('returns null without filters', () => {
      expect(findDeeperPirCondition(undefined)).toBeNull();
      expect(findDeeperPirCondition(EMPTY_GROUP)).toBeNull();
    });

    it('dynamicTo inside dynamicFrom is deeper', () => {
      const actor = group([
        ['entity_type', ['Threat-Actor-Group']],
        ['dynamicTo', [group([['entity_type', ['Country']]])]],
      ]);
      const filters = group([['dynamicFrom', [actor]]]);

      expect(findDeeperPirCondition(filters)).toEqual({ inner: 'dynamicTo', outer: 'dynamicFrom' });
    });

    it('finds the deeper condition in a nested group and in a nested filter group', () => {
      const actor = group([['dynamicTo', [group([['entity_type', ['Country']]])]]]);
      const filters: FilterGroup = {
        mode: 'and',
        filters: [],
        filterGroups: [group([['dynamicFrom', [actor]]])],
      };

      expect(findDeeperPirCondition(filters)).toEqual({ inner: 'dynamicTo', outer: 'dynamicFrom' });
    });

    it('reads filters of the form, whose key is a string', () => {
      const country: FilterGroup = {
        id: 'group-3',
        mode: 'and',
        filters: [{ id: 'filter-3', key: 'entity_type', values: ['Country'] }],
        filterGroups: [],
      };
      const actor: FilterGroup = {
        id: 'group-2',
        mode: 'and',
        filters: [{ id: 'filter-2', key: 'dynamicTo', values: [country] }],
        filterGroups: [],
      };
      const filters: FilterGroup = {
        id: 'group-1',
        mode: 'and',
        filters: [{ id: 'filter-1', key: 'dynamicFrom', values: [actor] }],
        filterGroups: [],
      };

      expect(findDeeperPirCondition(filters)).toEqual({ inner: 'dynamicTo', outer: 'dynamicFrom' });
    });

    it('a dynamicRegardingOf with a condition is left to hasDynamicRegardingOfWithCondition', () => {
      const actor = group([
        ['entity_type', ['Threat-Actor-Group']],
        ['dynamicRegardingOf', dynamicRegardingOf(['uses'], group([['entity_type', ['Malware']]]))],
      ]);

      expect(findDeeperPirCondition(group([['dynamicFrom', [actor]]]))).toBeNull();
      expect(findDeeperPirCondition(group([['dynamicRegardingOf', dynamicRegardingOf(['targets'], actor)]]))).toBeNull();
    });

    it('every allowed shape has no deeper condition', () => {
      const actorTargets = group([['entity_type', ['Threat-Actor-Group']], ['regardingOf', regardingOf(['targets'])]]);
      const actorNotEu = group([
        ['entity_type', ['Threat-Actor-Group']],
        ['regardingOf', regardingOf(['targets'], [EU]), 'not_eq'],
      ]);
      const actorDynamic = group([['entity_type', ['Threat-Actor-Group']], ['dynamicRegardingOf', dynamicRegardingOf(['targets'])]]);
      const vulnerability = group([['entity_type', ['Vulnerability']], ['regardingOf', regardingOf(['has'], ['x-internal-id'])]]);
      const allowed = [
        group([['entity_type', ['uses']], ['dynamicFrom', [actorTargetsEu]]]),
        group([['dynamicFrom', [actorTargets]]]),
        group([['dynamicFrom', [actorNotEu]]]),
        group([['dynamicFrom', [actorDynamic]]]),
        group([['dynamicRegardingOf', dynamicRegardingOf(['targets'])]]),
        group([['dynamicTo', [vulnerability]]]),
      ];

      allowed.forEach((filters) => expect(findDeeperPirCondition(filters)).toBeNull());
    });
  });
});
