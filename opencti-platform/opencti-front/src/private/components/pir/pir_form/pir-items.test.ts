import { describe, expect, it } from 'vitest';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import type { PirItemFormData, PirRuleFormData } from './pir-form-utils';
import { emptyScoringRule } from './pir-scoring-rules';
import {
  criteriaToItems,
  defaultItemName,
  filterSummary,
  itemsToCriteria,
  criteriaInputToDisplay,
  newPirItem,
  PIR_ITEM_MAX_NAME_LENGTH,
  rulesWithUnavailableKeys,
  validateItems,
} from './pir-items';

const T1486 = 't1486-id';
const T1490 = 't1490-id';
const T1489 = 't1489-id';
const FINANCIAL_SERVICES = 'financial-services-id';

/**
 * Builds a filter group of the form (string keys, frontend ids).
 *
 * @param filters The [key, values] pairs of the group.
 * @param mode How the filters combine.
 * @returns The filter group.
 */
const group = (filters: [string, unknown[]][], mode = 'and'): FilterGroup => ({
  id: `group-${filters.map(([key]) => key).join('-')}`,
  mode,
  filters: filters.map(([key, values], index) => ({
    id: `filter-${index}`,
    key,
    values,
    operator: 'eq',
    mode: 'or',
  })) as unknown as FilterGroup['filters'],
  filterGroups: [],
});

const item = (kind: PirItemFormData['kind'], name: string, rules: PirRuleFormData[]): PirItemFormData => ({
  id: `item-${name}`,
  kind,
  name,
  renamed: false,
  weight: 1,
  rules,
  scoring_rules: [],
});

// E11: ransomware, or malware using T1486, T1490 or T1489 (one rule, its filters joined with OR).
const e11 = item('rule', 'Ransomware', [{
  kind: 'entity',
  filters: group([
    ['malware_types', ['ransomware']],
    ['regardingOf', [{ key: 'relationship_type', values: ['uses'] }, { key: 'id', values: [T1486, T1490, T1489] }]],
  ], 'or'),
}]);

// E3: trojans or RATs that target financial services (two rules in a group, both needed).
const e3 = item('group', 'Banking trojans', [
  { kind: 'entity', name: 'Trojan or RAT', filters: group([['malware_types', ['trojan', 'remote-access-trojan']]]) },
  {
    kind: 'relationship',
    subject_side: 'from',
    name: 'Targets financial services',
    filters: group([['entity_type', ['targets']], ['toId', [FINANCIAL_SERVICES]]]),
  },
]);

describe('PIR items', () => {
  describe('itemsToCriteria()', () => {
    it('makes one criterion with one rule of a rule (E11)', () => {
      const [criterion, ...others] = itemsToCriteria([e11], ['Malware']);

      expect(others).toEqual([]);
      expect(criterion).toEqual({
        id: 'item-Ransomware',
        name: 'Ransomware',
        weight: 1,
        subject_types: ['Malware'],
        mode: 'and',
        rules: [{
          kind: 'entity',
          name: 'Ransomware',
          filters: {
            mode: 'or',
            filters: [
              { key: ['malware_types'], values: ['ransomware'], operator: 'eq', mode: 'or' },
              {
                key: ['regardingOf'],
                values: [{ key: 'relationship_type', values: ['uses'] }, { key: 'id', values: [T1486, T1490, T1489] }],
                operator: 'eq',
                mode: 'or',
              },
            ],
            filterGroups: [],
          },
        }],
      });
    });

    it('makes one AND criterion with all its rules of a group, each rule keeping its name (E3)', () => {
      const criteria = itemsToCriteria([e3], ['Malware']);

      expect(criteria).toHaveLength(1);
      expect(criteria[0].mode).toEqual('and');
      expect(criteria[0].name).toEqual('Banking trojans');
      expect(criteria[0].subject_types).toEqual(['Malware']);
      expect(criteria[0].rules.map((rule) => rule.name)).toEqual(['Trojan or RAT', 'Targets financial services']);
      expect(criteria[0].rules[1]).toMatchObject({ kind: 'relationship', subject_side: 'from' });
      expect(criteria[0].rules[0]).not.toHaveProperty('subject_side');
    });

    it('gives every criterion the flagged types of the PIR and keeps the weight of its item', () => {
      const criteria = itemsToCriteria([e11, { ...e3, weight: 3 }], ['Malware', 'Tool']);

      expect(criteria.map((criterion) => criterion.subject_types)).toEqual([['Malware', 'Tool'], ['Malware', 'Tool']]);
      expect(criteria.map((criterion) => criterion.weight)).toEqual([1, 3]);
    });
    it('never sends an empty name: an unnamed item is named after its position', () => {
      const criteria = itemsToCriteria([{ ...e11, name: '' }, { ...e3, name: '  ' }], ['Malware']);

      expect(criteria.map((criterion) => criterion.name)).toEqual(['Rule 1', 'Group 2']);
      expect(criteria[0].rules[0].name).toEqual('Rule 1');
    });

    it('keeps the mode of an item, AND by default', () => {
      const criteria = itemsToCriteria([e11, { ...e3, mode: 'or' }], ['Malware']);

      expect(criteria.map((criterion) => criterion.mode)).toEqual(['and', 'or']);
    });
  });

  describe('criteriaToItems()', () => {
    it('gives back the items, names and weights included', () => {
      const items = criteriaToItems(itemsToCriteria([e11, { ...e3, weight: 3 }], ['Malware']));

      expect(items.map(({ id, kind, name, weight }) => ({ id, kind, name, weight }))).toEqual([
        { id: 'item-Ransomware', kind: 'rule', name: 'Ransomware', weight: 1 },
        { id: 'item-Banking trojans', kind: 'group', name: 'Banking trojans', weight: 3 },
      ]);
      expect(items[1].rules.map((rule) => rule.name)).toEqual(['Trojan or RAT', 'Targets financial services']);
      // The targets relationship rule reads back as the "In regards of" filter it says the same as.
      expect(items[1].rules[1]).toMatchObject({ kind: 'entity' });
      expect(items[1].rules[1]).not.toHaveProperty('subject_side');
      expect(items[1].rules[1].filters.filters.map((filter) => filter.key)).toEqual(['regardingOf']);
      expect(items[0].rules[0].filters.filters.map((filter) => filter.key)).toEqual(['malware_types', 'regardingOf']);
    });

    it('keeps the mode of a stored criterion', () => {
      const items = criteriaToItems(itemsToCriteria([{ ...e3, mode: 'or' }, e11], ['Malware']));

      expect(items.map((current) => current.mode)).toEqual(['or', 'and']);
      expect(itemsToCriteria(items, ['Malware']).map((criterion) => criterion.mode)).toEqual(['or', 'and']);
    });

    it('reads the stored filters, JSON strings', () => {
      const [stored] = itemsToCriteria([e11], ['Malware']);
      const [read] = criteriaToItems([{
        ...stored,
        rules: stored.rules.map((rule) => ({ ...rule, filters: JSON.stringify(rule.filters) })),
      }]);

      expect(read.rules[0].filters.mode).toEqual('or');
      expect(read.rules[0].filters.filters[0].values).toEqual(['ransomware']);
    });

    it('sends the scoring rules of an item and reads them back', () => {
      const scoringRule = {
        ...emptyScoringRule(),
        id: 'scoring-1',
        points: 10,
        appliesTo: 'Malware',
        kind: 'linked' as const,
        hops: 'direct' as const,
        rel1: 'targets',
        dir1: 'outgoing' as const,
        ends: [{ value: FINANCIAL_SERVICES, label: FINANCIAL_SERVICES, type: '' }],
      };
      const [criterion] = itemsToCriteria([{ ...e11, scoring_rules: [scoringRule] }], ['Malware']);

      expect(criterion.scoring_rules).toEqual([{
        id: 'scoring-1',
        points: 10,
        applies_to_type: 'Malware',
        condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: [FINANCIAL_SERVICES] },
      }]);
      expect(criteriaToItems([criterion])[0].scoring_rules).toEqual([scoringRule]);
    });
  });

  describe('defaultItemName()', () => {
    const t = (text: string, options?: { values: Record<string, string | number> }) => text.replace('{count}', String(options?.values.count));
    const summarize = (rule: PirRuleFormData) => rule.name ?? '';

    it('names a rule after the summary of its filters', () => {
      expect(defaultItemName(item('rule', '', [{ ...e11.rules[0], name: 'Malware types: ransomware' }]), t, summarize))
        .toEqual('Malware types: ransomware');
    });

    it('names a group after its first rule and its second one', () => {
      expect(defaultItemName(e3, t, summarize)).toEqual('Trojan or RAT and Targets financial services');
    });

    it('names a group of three rules or more after its first rule and the count of the others', () => {
      const rules = [...e3.rules, { ...e3.rules[0], name: 'Third' }];
      expect(defaultItemName(item('group', '', rules), t, summarize)).toEqual('Trojan or RAT and 2 more rules');
    });

    it('caps a name at 80 characters', () => {
      const long = 'x'.repeat(120);
      const name = defaultItemName(item('rule', '', [{ ...e11.rules[0], name: long }]), t, summarize);
      expect(name.length).toEqual(PIR_ITEM_MAX_NAME_LENGTH);
      expect(name.endsWith('…')).toBe(true);
    });
  });

  describe('filterSummary()', () => {
    const labels = {
      key: (key: string) => ({ malware_types: 'Malware types' }[key] ?? key),
      value: (_: string, value: string) => value,
    };

    it('reads the first filter of the rule, its key then its values', () => {
      expect(filterSummary(e11.rules[0].filters, labels)).toEqual('Malware types: ransomware');
    });

    it('says nothing of an empty rule', () => {
      expect(filterSummary(group([]), labels)).toEqual('');
    });
  });

  describe('validateItems()', () => {
    it('asks for at least one rule', () => {
      expect(validateItems([])).toEqual({ items: 'Add at least one rule' });
    });

    it('asks for filters on a rule without any, in a group too', () => {
      const empty = newPirItem('rule');
      expect(empty.weight).toEqual(1);
      expect(validateItems([e11, empty, { ...e3, rules: [e3.rules[0], { kind: 'entity', filters: group([]) }] }])).toEqual({
        'items.1.rules.0.filters': 'Add filters',
        'items.2.rules.1.filters': 'Add filters',
      });
    });

    it('accepts rules with filters', () => {
      expect(validateItems([e11, e3])).toEqual({});
    });
  });
});

describe('criteriaInputToDisplay', () => {
  it('shows what itemsToCriteria sends: weight, mode, subject side and filters', () => {
    const rules: PirRuleFormData[] = [
      { kind: 'entity', filters: group([['entity_type', ['Malware']]]) },
      { kind: 'relationship', subject_side: 'to', filters: group([['relationship_type', ['targets']]]) },
    ];
    const criteria = itemsToCriteria([{ ...item('group', 'G', rules), weight: 2 }], ['Campaign']);
    const [display] = criteriaInputToDisplay(criteria);
    expect(display.weight).toBe(criteria[0].weight);
    expect(display.mode).toBe(criteria[0].mode);
    expect(display.subject_types).toEqual(['Campaign']);
    expect(display.rules?.map((rule) => rule.subject_side)).toEqual(criteria[0].rules.map((rule) => rule.subject_side));
    expect(display.rules?.map((rule) => JSON.parse(rule.filters))).toEqual(criteria[0].rules.map((rule) => JSON.parse(JSON.stringify(rule.filters))));
  });
});

describe('rulesWithUnavailableKeys()', () => {
  const entityRule = (filters: FilterGroup): PirRuleFormData => ({ kind: 'entity', filters });
  const item = (id: string, rules: PirRuleFormData[]) => ({ ...newPirItem(rules.length > 1 ? 'group' : 'rule'), id, rules });

  it('returns nothing when every key is available', () => {
    const items = [item('a', [entityRule(group([['malware_types', ['ransomware']], ['entity_type', ['Malware']]]))])];
    expect(rulesWithUnavailableKeys(items, ['malware_types', 'entity_type'])).toEqual([]);
  });

  it('returns the filters path of the entity rules using a key no longer available, nested groups included', () => {
    const nested: FilterGroup = { ...group([['name', ['x']]]), filterGroups: [group([['malware_types', ['ransomware']]])] };
    const items = [
      item('a', [entityRule(group([['name', ['x']]]))]),
      item('b', [entityRule(group([['name', ['x']]])), entityRule(nested)]),
    ];
    expect(rulesWithUnavailableKeys(items, ['name'])).toEqual(['items.1.rules.1.filters']);
  });

  it('leaves relationship and container rules alone: their keys do not depend on the flagged types', () => {
    const items = [item('a', [
      { kind: 'relationship', subject_side: 'from', filters: group([['relationship_type', ['uses']]]) },
      { kind: 'container', filters: group([['report_types', ['threat-report']]]) },
    ])];
    expect(rulesWithUnavailableKeys(items, [])).toEqual([]);
  });
});
