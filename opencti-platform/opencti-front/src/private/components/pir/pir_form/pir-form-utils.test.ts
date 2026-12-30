import { describe, expect, it } from 'vitest';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { PirCreationFormData, pirFormDataToMutationInput, findDeeperPirCondition, hasDynamicRegardingOfWithCondition } from './pir-form-utils';

describe('PIR form utils', () => {
  describe('pirFormDataToMutationInput()', () => {
    const baseData: PirCreationFormData = {
      name: 'Super PIR',
      pir_type: 'THREAT_LANDSCAPE',
      description: 'Super description',
      pir_rescan_days: 30,
      confidence: 80,
      locations: [{ label: 'FR', value: 'fr' }, { label: 'EN', value: 'en' }],
      sectors: [{ label: 'Energy', value: 'energy' }],
      entity_types_to_flag: [],
      criteria: [],
    };

    it('should transform data correctly', () => {
      expect(pirFormDataToMutationInput(baseData)).toEqual({
        name: 'Super PIR',
        pir_type: 'THREAT_LANDSCAPE',
        description: 'Super description',
        pir_rescan_days: 30,
        pir_criteria: [
          {
            name: 'targets FR',
            weight: 1,
            entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
            mode: 'and',
            rules: [{
              kind: 'relationship',
              relationship_side: 'from',
              filters: {
                mode: 'and',
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
                  { key: ['toId'], values: ['fr'], operator: 'eq', mode: 'or' },
                ],
              },
            }],
          },
          {
            name: 'targets EN',
            weight: 1,
            entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
            mode: 'and',
            rules: [{
              kind: 'relationship',
              relationship_side: 'from',
              filters: {
                mode: 'and',
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
                  { key: ['toId'], values: ['en'], operator: 'eq', mode: 'or' },
                ],
              },
            }],
          },
          {
            name: 'targets Energy',
            weight: 1,
            entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
            mode: 'and',
            rules: [{
              kind: 'relationship',
              relationship_side: 'from',
              filters: {
                mode: 'and',
                filterGroups: [],
                filters: [
                  { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
                  { key: ['toId'], values: ['energy'], operator: 'eq', mode: 'or' },
                ],
              },
            }],
          },
        ],
        pir_filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{
            key: ['confidence'],
            values: ['80'],
            operator: 'gte',
            mode: 'or',
          }],
        },
      });
    });

    it('should turn each rule of a custom PIR criterion into an entity rule', () => {
      const toFilters = (value: string) => ({
        mode: 'and',
        filters: [{ id: value, key: 'malware_types', values: [value], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      });
      const toRule = (value: string) => ({
        kind: 'entity',
        filters: {
          mode: 'and',
          filters: [{ key: ['malware_types'], values: [value], operator: 'eq', mode: 'or' }],
          filterGroups: [],
        },
      });
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        entity_types_to_flag: ['Malware'],
        criteria: [{
          id: 'criterion-1',
          name: 'Ransomware',
          mode: 'or',
          rules: [
            { id: 'rule-1', kind: 'entity', relationship_side: 'from', filters: toFilters('ransomware') },
            { id: 'rule-2', kind: 'entity', relationship_side: 'from', filters: toFilters('wiper') },
          ],
        }],
      });

      expect(input.pir_criteria).toEqual([{
        name: 'Ransomware',
        weight: 1,
        mode: 'or',
        entity_types_to_flag: ['Malware'],
        rules: [toRule('ransomware'), toRule('wiper')],
      }]);
    });

    it('should send the kind of each rule, and the side of the relationship ones only', () => {
      const filters = { mode: 'and', filters: [], filterGroups: [] };
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        criteria: [{
          id: 'criterion-1',
          name: 'Ransomware',
          mode: 'and',
          rules: [
            { id: 'rule-1', kind: 'relationship', relationship_side: 'to', filters },
            { id: 'rule-2', kind: 'container', relationship_side: 'to', filters },
          ],
        }],
      });

      expect(input.pir_criteria[0].rules).toEqual([
        { kind: 'relationship', relationship_side: 'to', filters },
        { kind: 'container', filters },
      ]);
    });

    it('should send the relationship type of a relationship rule as the entity type the API reads', () => {
      const relationshipType = { key: 'relationship_type', values: ['uses'], operator: 'eq', mode: 'or' };
      const apiType = { key: ['entity_type'], values: ['uses'], operator: 'eq', mode: 'or' };
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        criteria: [{
          id: 'criterion-1',
          name: 'Ransomware',
          mode: 'and',
          rules: [{
            id: 'rule-1',
            kind: 'relationship',
            relationship_side: 'from',
            filters: {
              mode: 'and',
              filters: [relationshipType],
              filterGroups: [{ mode: 'or', filters: [relationshipType], filterGroups: [] }],
            },
          }],
        }],
      });

      expect(input.pir_criteria[0].rules[0].filters).toEqual({
        mode: 'and',
        filters: [apiType],
        filterGroups: [{ mode: 'or', filters: [apiType], filterGroups: [] }],
      });
    });

    it('should filter a custom PIR on the chosen confidence', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        pir_type: 'THREAT_CUSTOM',
        entity_types_to_flag: ['Malware'],
      });

      expect(input.pir_filters).toEqual({
        mode: 'and',
        filterGroups: [],
        filters: [{
          key: ['confidence'],
          values: ['80'],
          operator: 'gte',
          mode: 'or',
        }],
      });
    });

    it('should keep the threat landscape types to flag whatever the flagged types of the form', () => {
      const input = pirFormDataToMutationInput({
        ...baseData,
        entity_types_to_flag: ['Report'],
      });
      expect(input.pir_criteria.map((criterion) => criterion.entity_types_to_flag)).toEqual([
        ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
        ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
        ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
      ]);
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
