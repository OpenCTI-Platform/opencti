import { describe, expect, it } from 'vitest';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import type { PirItemFormData, PirRuleFormData } from './pir-form-utils';
import { criteriaToItems, itemsToCriteria } from './pir-items';
import { regardingOfSide, regardingOfToRelationshipRule, relationshipRuleToRegardingOf, soleRegardingOf, withRelationshipRules } from './pir-regarding-of';

const FINANCIAL = 'financial-services-id';
const COBALT = 'cobalt-strike-id';

// The relationships the schema allows, as (from, to) → types.
const SCHEMA: Record<string, string[]> = {
  Malware_Sector: ['targets'],
  Malware_Tool: ['uses'],
  'Intrusion-Set_Malware': ['uses'],
  'Intrusion-Set_Sector': ['targets'],
  Malware_Malware: ['related-to'],
};
const ALL_TYPES = ['Malware', 'Sector', 'Tool', 'Intrusion-Set'];
const mapping = (from: string, to: string) => SCHEMA[`${from}_${to}`] ?? [];

const regardingOf = (relationshipTypes: string[], ids: string[]): FilterGroup => ({
  mode: 'and',
  filters: [{
    id: 'f-1',
    key: 'regardingOf',
    operator: 'eq',
    mode: 'and',
    values: [
      { key: 'id', values: ids },
      { key: 'relationship_type', values: relationshipTypes },
    ],
  }],
  filterGroups: [],
} as unknown as FilterGroup);

const entityRule = (filters: FilterGroup): PirRuleFormData => ({ kind: 'entity', filters });

/**
 * Drops the frontend ids of a filter group, to compare groups.
 *
 * @param group The filter group.
 * @returns The group without ids.
 */
const withoutIds = (group: FilterGroup): unknown => JSON.parse(JSON.stringify(group, (key, value) => (key === 'id' && typeof value === 'string' && !Array.isArray(value) ? undefined : value)));

describe('PIR regardingOf rules', () => {
  describe('soleRegardingOf', () => {
    it('reads a rule holding only an "In regards of" filter', () => {
      expect(soleRegardingOf(regardingOf(['targets'], [FINANCIAL]))).toEqual({ relationshipTypes: ['targets'], ids: [FINANCIAL] });
    });

    it('leaves out a rule with other filters, nested groups, a negation or no relationship type', () => {
      const withOther = regardingOf(['targets'], [FINANCIAL]);
      withOther.filters.push({ id: 'f-2', key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' } as never);
      expect(soleRegardingOf(withOther)).toBeNull();
      expect(soleRegardingOf({ ...regardingOf(['targets'], [FINANCIAL]), filterGroups: [regardingOf(['uses'], [])] })).toBeNull();
      const negated = regardingOf(['targets'], [FINANCIAL]);
      negated.filters[0].operator = 'not_eq';
      expect(soleRegardingOf(negated)).toBeNull();
      expect(soleRegardingOf(regardingOf([], [FINANCIAL]))).toBeNull();
    });
  });

  describe('regardingOfSide', () => {
    it('puts the flagged entity on the only side the schema allows', () => {
      expect(regardingOfSide(['targets'], ['Malware'], ['Sector'], ALL_TYPES, mapping)).toBe('from');
      expect(regardingOfSide(['uses'], ['Malware'], ['Intrusion-Set'], ALL_TYPES, mapping)).toBe('to');
      expect(regardingOfSide(['uses'], ['Malware'], ['Tool'], ALL_TYPES, mapping)).toBe('from');
    });

    it('reads every type when the rule names no entity', () => {
      expect(regardingOfSide(['targets'], ['Malware', 'Intrusion-Set'], [], ALL_TYPES, mapping)).toBe('from');
      // Malware uses a tool, and is used by an intrusion set: both sides.
      expect(regardingOfSide(['uses'], ['Malware'], [], ALL_TYPES, mapping)).toBeNull();
    });

    it('finds no side when both or none fit', () => {
      expect(regardingOfSide(['related-to'], ['Malware'], ['Malware'], ALL_TYPES, mapping)).toBeNull();
      expect(regardingOfSide(['targets'], ['Tool'], ['Sector'], ALL_TYPES, mapping)).toBeNull();
    });
  });

  describe('mapping round trip', () => {
    it('turns an "In regards of" rule into a relationship rule and back', () => {
      const rule = entityRule(regardingOf(['targets'], [FINANCIAL]));
      const relationship = regardingOfToRelationshipRule(rule, 'from');
      expect(relationship.kind).toBe('relationship');
      expect(relationship.subject_side).toBe('from');
      expect(withoutIds(relationship.filters)).toEqual({
        mode: 'and',
        filterGroups: [],
        filters: [
          { key: 'entity_type', values: ['targets'], operator: 'eq', mode: 'or' },
          { key: 'toId', values: [FINANCIAL], operator: 'eq', mode: 'or' },
        ],
      });
      const back = relationshipRuleToRegardingOf(relationship);
      expect(back.kind).toBe('entity');
      expect(back.subject_side).toBeUndefined();
      expect(withoutIds(back.filters)).toEqual(withoutIds(rule.filters));
    });

    it('reads the other end from fromId on the target side, with no entity named', () => {
      const rule = entityRule(regardingOf(['uses'], []));
      const relationship = regardingOfToRelationshipRule(rule, 'to');
      expect(withoutIds(relationship.filters)).toEqual({
        mode: 'and',
        filterGroups: [],
        filters: [{ key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' }],
      });
      expect(withoutIds(relationshipRuleToRegardingOf(relationship).filters)).toEqual(withoutIds(rule.filters));
      const withEnd = regardingOfToRelationshipRule(entityRule(regardingOf(['uses'], [COBALT])), 'to');
      expect(withEnd.filters.filters.map(({ key }) => key)).toEqual(['entity_type', 'fromId']);
    });

    it('keeps a relationship rule of another shape as it is', () => {
      const other: PirRuleFormData = {
        kind: 'relationship',
        subject_side: 'from',
        filters: {
          mode: 'and',
          filterGroups: [],
          filters: [
            { id: 'a', key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' },
            { id: 'b', key: 'confidence', values: ['50'], operator: 'gt', mode: 'or' },
          ],
        } as unknown as FilterGroup,
      };
      expect(relationshipRuleToRegardingOf(other)).toBe(other);
    });

    it('sends the relationship rule and loads it back as the same item (ids kept)', () => {
      const item: PirItemFormData = {
        id: 'item-1',
        kind: 'group',
        name: 'Ransomware targeting financial services',
        renamed: true,
        weight: 100,
        rules: [
          { kind: 'entity', name: 'Ransomware families', filters: { mode: 'and', filterGroups: [], filters: [{ id: 'm', key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' }] } as unknown as FilterGroup },
          { kind: 'entity', name: 'Targets financial services', filters: regardingOf(['targets'], [FINANCIAL]) },
        ],
        scoring_rules: [],
      };
      const sent = withRelationshipRules([item], ['Malware'], { [FINANCIAL]: 'Sector' }, ALL_TYPES, mapping);
      const criteria = itemsToCriteria(sent, ['Malware']);
      expect(criteria[0].id).toBe('item-1');
      expect(criteria[0].rules.map(({ kind, subject_side }) => ({ kind, subject_side }))).toEqual([
        { kind: 'entity' },
        { kind: 'relationship', subject_side: 'from' },
      ]);
      const stored = criteria.map((criterion) => ({ ...criterion, rules: criterion.rules.map((rule) => ({ ...rule, filters: JSON.stringify(rule.filters) })) }));
      const [loaded] = criteriaToItems(stored);
      expect(loaded.id).toBe('item-1');
      expect(loaded.rules[1].kind).toBe('entity');
      expect(withoutIds(loaded.rules[1].filters)).toEqual(withoutIds(item.rules[1].filters));
    });

    it('keeps an "In regards of" rule with no side as an entity rule', () => {
      const item: PirItemFormData = {
        id: 'item-2',
        kind: 'rule',
        name: 'Related',
        renamed: true,
        weight: 100,
        rules: [entityRule(regardingOf(['related-to'], [COBALT]))],
        scoring_rules: [],
      };
      const [sent] = withRelationshipRules([item], ['Malware'], { [COBALT]: 'Malware' }, ALL_TYPES, mapping);
      expect(sent.rules[0]).toBe(item.rules[0]);
    });
    it('round-trips a relationship rule whose side the schema leaves open, unchanged', () => {
      // Malware uses a tool and is used by an intrusion set: "uses" with no entity named has no side.
      const stored: PirRuleFormData = {
        kind: 'relationship',
        subject_side: 'to',
        filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{ id: 'a', key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' }],
        } as unknown as FilterGroup,
      };
      const loaded = relationshipRuleToRegardingOf(stored);
      expect(loaded.kind).toBe('entity');
      expect(loaded.loaded_side).toBe('to');
      const item: PirItemFormData = { id: 'item-3', kind: 'rule', name: 'Used', renamed: true, weight: 100, rules: [loaded], scoring_rules: [] };
      const [sent] = withRelationshipRules([item], ['Malware'], {}, ALL_TYPES, mapping);
      expect(sent.rules[0].kind).toBe('relationship');
      expect(sent.rules[0].subject_side).toBe('to');
      expect(withoutIds(sent.rules[0].filters)).toEqual(withoutIds(stored.filters));
    });

    it('keeps the stored side when the user changed the entities of the filter', () => {
      const stored: PirRuleFormData = {
        kind: 'relationship',
        subject_side: 'to',
        filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{ id: 'a', key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' }],
        } as unknown as FilterGroup,
      };
      const loaded = relationshipRuleToRegardingOf(stored);
      // The user names an entity of unknown type: still no side from the schema.
      const changed = { ...loaded, filters: regardingOf(['uses'], [COBALT]) };
      const item: PirItemFormData = { id: 'item-4', kind: 'rule', name: 'Used', renamed: true, weight: 100, rules: [changed], scoring_rules: [] };
      const [sent] = withRelationshipRules([item], ['Malware'], {}, ALL_TYPES, mapping);
      expect(sent.rules[0].kind).toBe('relationship');
      expect(sent.rules[0].subject_side).toBe('to');
      expect(sent.rules[0].filters.filters.map(({ key, values }) => ({ key, values }))).toEqual([
        { key: 'entity_type', values: ['uses'] },
        { key: 'fromId', values: [COBALT] },
      ]);
    });

    it('saves an entity rule when the user added other filters to a loaded relationship rule', () => {
      const stored: PirRuleFormData = {
        kind: 'relationship',
        subject_side: 'to',
        filters: {
          mode: 'and',
          filterGroups: [],
          filters: [{ id: 'a', key: 'entity_type', values: ['uses'], operator: 'eq', mode: 'or' }],
        } as unknown as FilterGroup,
      };
      const loaded = relationshipRuleToRegardingOf(stored);
      const withOther = regardingOf(['uses'], []);
      withOther.filters.push({ id: 'f-2', key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' } as never);
      const item: PirItemFormData = { id: 'item-5', kind: 'rule', name: 'Used', renamed: true, weight: 100, rules: [{ ...loaded, filters: withOther }], scoring_rules: [] };
      const [sent] = withRelationshipRules([item], ['Malware'], {}, ALL_TYPES, mapping);
      expect(sent.rules[0].kind).toBe('entity');
    });
  });
});
