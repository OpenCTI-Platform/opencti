import { describe, expect, it } from 'vitest';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import {
  findDeeperPirCondition,
  hasDynamicRegardingOfWithCondition,
  hasRecheckChanges,
  PirCreationFormData,
  pirReferencedIds,
  pirToFormData,
  pirFormDataToMutationInput,
  pirFormDataToUpdateInput,
} from './pir-form-utils';
import { threatLandscapeToCriteria } from './pir-threat-landscape';
import { regardingOfToRelationshipRule } from './pir-regarding-of';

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

describe('PIR edit', () => {
  const custom: PirCreationFormData = {
    pir_type: 'THREAT_CUSTOM',
    name: 'Ransomware',
    description: 'Ransomware threats',
    pir_rescan_days: 30,
    confidence: 60,
    subject_types: ['Malware', 'Intrusion-Set'],
    sectors: [],
    locations: [],
    tl_scoring: {},
    items: [{
      id: 'item-1',
      kind: 'rule',
      name: 'Ransomware',
      renamed: true,
      weight: 2,
      mode: 'and',
      scoring_rules: [],
      rules: [{
        kind: 'entity',
        filters: {
          id: 'group-1',
          mode: 'and',
          filters: [{ id: 'filter-1', key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' }],
          filterGroups: [],
        },
      }],
    }],
  };

  const landscape: PirCreationFormData = {
    ...custom,
    pir_type: 'THREAT_LANDSCAPE',
    subject_types: [],
    items: [],
    sectors: [{ value: 'finance-id', label: 'Finance', type: 'Sector' }],
    locations: [{ value: 'france-id', label: 'France', type: 'Country' }],
    tl_scoring: { 'finance-id': { weight: 2, scoring_rules: [] } },
  };

  describe('hasRecheckChanges()', () => {
    it('is false when only the name and the description change', () => {
      expect(hasRecheckChanges(custom, { ...custom, name: 'Other name', description: 'Other description' })).toBe(false);
      expect(hasRecheckChanges(landscape, { ...landscape, name: 'Other name', description: '' })).toBe(false);
    });

    it('is false when the filters only get new frontend ids', () => {
      const regenerated = {
        ...custom,
        items: [{
          ...custom.items[0],
          rules: [{ ...custom.items[0].rules[0], filters: { ...custom.items[0].rules[0].filters, id: 'other-group-id' } }],
        }],
      };
      expect(hasRecheckChanges(custom, regenerated)).toBe(false);
    });

    it('is false when an "In regards of" rule is sent as the relationship rule it maps to', () => {
      const regarding = {
        ...custom,
        items: [{
          ...custom.items[0],
          rules: [{
            kind: 'entity' as const,
            filters: {
              id: 'group-2',
              mode: 'and',
              filters: [{ id: 'filter-2', key: 'regardingOf', operator: 'eq', mode: 'and', values: [{ key: 'id', values: ['finance-id'] }, { key: 'relationship_type', values: ['targets'] }] }],
              filterGroups: [],
            },
          }],
        }],
      };
      const sent = { ...regarding, items: [{ ...regarding.items[0], rules: [regardingOfToRelationshipRule(regarding.items[0].rules[0], 'from')] }] };
      expect(sent.items[0].rules[0].kind).toBe('relationship');
      expect(hasRecheckChanges(regarding, sent)).toBe(false);
      expect(pirFormDataToUpdateInput(regarding, sent)).not.toHaveProperty('pir_criteria');
    });

    it('is true when the look-back period changes', () => {
      expect(hasRecheckChanges(custom, { ...custom, pir_rescan_days: 182 })).toBe(true);
    });

    it('is true when the flagged types change', () => {
      expect(hasRecheckChanges(custom, { ...custom, subject_types: ['Malware'] })).toBe(true);
    });

    it('is true when a criterion changes', () => {
      expect(hasRecheckChanges(custom, { ...custom, items: [{ ...custom.items[0], weight: 3 }] })).toBe(true);
      expect(hasRecheckChanges(custom, { ...custom, items: [] })).toBe(true);
    });

    it('is true when a targeted sector or location changes', () => {
      expect(hasRecheckChanges(landscape, { ...landscape, locations: [] })).toBe(true);
      expect(hasRecheckChanges(landscape, { ...landscape, tl_scoring: { 'finance-id': { weight: 3, scoring_rules: [] } } })).toBe(true);
    });
  });

  describe('pirFormDataToUpdateInput()', () => {
    it('sends only the name and the description when nothing else changed', () => {
      expect(pirFormDataToUpdateInput(custom, { ...custom, name: 'Other name', description: '' })).toEqual({
        name: 'Other name',
        description: '',
      });
    });

    it('sends the look-back period alone when only it changed', () => {
      expect(pirFormDataToUpdateInput(custom, { ...custom, pir_rescan_days: 1 })).toEqual({
        name: 'Ransomware',
        description: 'Ransomware threats',
        pir_rescan_days: 1,
      });
    });

    it('sends the criteria, ids kept, when they changed', () => {
      const changed = { ...custom, subject_types: ['Malware'] };
      const input = pirFormDataToUpdateInput(custom, changed);
      expect(Object.keys(input).sort()).toEqual(['description', 'name', 'pir_criteria']);
      expect(input.pir_criteria).toEqual(pirFormDataToMutationInput(changed).pir_criteria);
      expect(input.pir_criteria?.[0].id).toEqual('item-1');
    });
  });
});

describe('pirToFormData()', () => {
  const targetsRule = (id: string, type: string) => ({
    kind: 'relationship',
    subject_side: 'from',
    name: null,
    filters: JSON.stringify({
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
        { key: ['toId'], values: [id], operator: 'eq', mode: 'or' },
        { key: ['toTypes'], values: [type], operator: 'eq', mode: 'or' },
      ],
    }),
  });
  const linkRule = {
    id: 'scoring-1',
    points: 5,
    applies_to_type: null,
    condition: { kind: 'link', filters: null, relationship_type: 'uses', direction: 'from', intermediate_type: null, second_relationship_type: null, target_ids: ['tool-id'] },
  };
  const pirFilters = JSON.stringify({ mode: 'and', filterGroups: [], filters: [{ key: ['confidence'], values: ['75'], operator: 'gte', mode: 'or' }] });
  const targets = {
    'finance-id': { label: 'Finance', type: 'Sector' },
    'tool-id': { label: 'Cobalt Strike', type: 'Tool' },
  };

  it('reads a threat landscape PIR back: targets named, confidence, flagged types and scoring rule targets', () => {
    const pir = {
      name: 'Landscape',
      description: null,
      pir_type: 'THREAT_LANDSCAPE',
      pir_rescan_days: 30,
      pir_filters: pirFilters,
      pir_criteria: [
        { id: 'c-1', name: 'Finance', weight: 2, mode: 'and', subject_types: ['Malware'], rules: [targetsRule('finance-id', 'Sector')], scoring_rules: [linkRule] },
        { id: 'c-2', name: 'France', weight: 1, mode: 'and', subject_types: ['Malware'], rules: [targetsRule('france-id', 'Location')], scoring_rules: [] },
      ],
    };
    expect(pirReferencedIds(pir)).toEqual(['finance-id', 'france-id', 'tool-id']);
    const data = pirToFormData(pir, targets);
    expect(data).toMatchObject({
      pir_type: 'THREAT_LANDSCAPE',
      name: 'Landscape',
      description: '',
      pir_rescan_days: 30,
      confidence: 75,
      sectors: [{ value: 'finance-id', label: 'Finance', type: 'Sector' }],
      // An entity the query did not resolve keeps the name of its criterion, and the type its criterion targets.
      locations: [{ value: 'france-id', label: 'France', type: 'Location' }],
    });
    // The criteria keep their ids: a save updates them instead of replacing them.
    expect(pirFormDataToMutationInput(data).pir_criteria.map(({ id }) => id)).toEqual(['c-1', 'c-2']);
    // A target added gets no id: the API gives it one.
    const added = { ...data, sectors: [...data.sectors, { value: 'energy-id', label: 'Energy', type: 'Sector' }] };
    expect(pirFormDataToMutationInput(added).pir_criteria.map(({ id }) => id)).toEqual(['c-1', undefined, 'c-2']);
    // Read back unchanged, the form sends the same criteria: no change detected.
    expect(hasRecheckChanges(data, pirToFormData(pir, targets))).toBe(false);
    expect(hasRecheckChanges(data, { ...data, name: 'Renamed' })).toBe(false);
    expect(data.tl_scoring['finance-id'].weight).toEqual(2);
    expect(data.tl_scoring['finance-id'].scoring_rules[0].ends).toEqual([{ value: 'tool-id', label: 'Cobalt Strike', type: 'Tool' }]);
  });

  it('reads a custom PIR back: items with ids, flagged types, scoring rule targets', () => {
    const pir = {
      name: 'Custom',
      description: 'Desc',
      pir_type: 'THREAT_CUSTOM',
      pir_rescan_days: 1,
      pir_filters: pirFilters,
      pir_criteria: [{
        id: 'c-1',
        name: 'Ransomware',
        weight: 3,
        mode: 'and',
        subject_types: ['Malware', 'Intrusion-Set'],
        rules: [{ kind: 'entity', name: 'Ransomware', subject_side: null, filters: JSON.stringify({ mode: 'and', filterGroups: [], filters: [{ key: ['malware_types'], values: ['ransomware'], operator: 'eq', mode: 'or' }] }) }],
        scoring_rules: [linkRule],
      }],
    };
    expect(pirReferencedIds(pir)).toEqual(['tool-id']);
    const data = pirToFormData(pir, targets);
    expect(data).toMatchObject({ pir_type: 'THREAT_CUSTOM', subject_types: ['Malware', 'Intrusion-Set'], confidence: 75, pir_rescan_days: 1 });
    expect(data.items.map(({ id, weight }) => ({ id, weight }))).toEqual([{ id: 'c-1', weight: 3 }]);
    expect(data.items[0].scoring_rules[0].ends[0].label).toEqual('Cobalt Strike');
    // Read back unchanged, the form sends the same criteria: no change detected.
    expect(hasRecheckChanges(data, pirToFormData(pir, targets))).toBe(false);
  });
});
