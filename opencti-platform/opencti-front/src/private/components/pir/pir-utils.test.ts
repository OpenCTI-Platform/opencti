import { describe, expect, it } from 'vitest';
import { extractPirReferencedIds, hasPirRules, parsePirRuleFilters } from './pir-utils';

/**
 * Builds a criterion whose rules hold the given filter groups, serialized as the API gives them.
 *
 * @param groups Filter groups, one per rule.
 * @returns A criterion made of one entity rule per group.
 */
const criterionOf = (groups: object[]) => ({
  rules: groups.map((group) => ({ filters: JSON.stringify(group) })),
});

describe('PIR utils', () => {
  describe('extractPirReferencedIds()', () => {
    it('collects the values of the id keys and ignores the other keys', () => {
      const criteria = [criterionOf([{
        mode: 'and',
        filters: [
          { key: ['ids'], values: ['id-1'] },
          { key: ['fromId'], values: ['id-2'] },
          { key: ['toId'], values: ['id-3'] },
          { key: ['objects'], values: ['id-4'] },
          { key: ['objectLabel'], values: ['id-5'] },
          { key: ['malware_types'], values: ['ransomware'] },
        ],
        filterGroups: [],
      }])];

      expect(extractPirReferencedIds(criteria)).toEqual(['id-1', 'id-2', 'id-3', 'id-4', 'id-5']);
    });

    it('collects the id of a regardingOf filter and not its relationship types', () => {
      const criteria = [criterionOf([{
        mode: 'and',
        filters: [{
          key: ['regardingOf'],
          values: [
            { key: 'relationship_type', values: ['uses'] },
            { key: 'id', values: ['id-1', 'id-2'] },
          ],
        }],
        filterGroups: [],
      }])];

      expect(extractPirReferencedIds(criteria)).toEqual(['id-1', 'id-2']);
    });

    it('collects the ids found in dynamicFrom and dynamicTo groups, nested groups included', () => {
      const criteria = [criterionOf([{
        mode: 'and',
        filters: [
          {
            key: ['dynamicFrom'],
            values: [{
              mode: 'and',
              filters: [{ key: ['ids'], values: ['id-1'] }],
              filterGroups: [{
                mode: 'or',
                filters: [{ key: ['objectLabel'], values: ['id-2'] }],
                filterGroups: [],
              }],
            }],
          },
          {
            key: ['dynamicTo'],
            values: [{
              mode: 'and',
              filters: [{ key: ['toId'], values: ['id-3'] }],
              filterGroups: [],
            }],
          },
        ],
        filterGroups: [],
      }])];

      expect(extractPirReferencedIds(criteria)).toEqual(['id-1', 'id-2', 'id-3']);
    });

    it('collects the ids of nested filter groups', () => {
      const criteria = [criterionOf([{
        mode: 'and',
        filters: [],
        filterGroups: [{
          mode: 'or',
          filters: [{ key: ['toId'], values: ['id-1'] }],
          filterGroups: [],
        }],
      }])];

      expect(extractPirReferencedIds(criteria)).toEqual(['id-1']);
    });

    it('deduplicates the ids across all the rules of all the criteria', () => {
      const criteria = [
        criterionOf([
          { mode: 'and', filters: [{ key: ['toId'], values: ['id-1', 'id-2'] }], filterGroups: [] },
          { mode: 'and', filters: [{ key: ['ids'], values: ['id-2'] }], filterGroups: [] },
        ]),
        criterionOf([
          { mode: 'and', filters: [{ key: ['objects'], values: ['id-1', 'id-3'] }], filterGroups: [] },
        ]),
      ];

      expect(extractPirReferencedIds(criteria)).toEqual(['id-1', 'id-2', 'id-3']);
    });

    it('gives nothing when the rules reference no id', () => {
      const criteria = [criterionOf([{
        mode: 'and',
        filters: [{ key: ['entity_type'], values: ['uses'] }],
        filterGroups: [],
      }])];

      expect(extractPirReferencedIds(criteria)).toEqual([]);
      expect(extractPirReferencedIds([])).toEqual([]);
    });
  });

  describe('parsePirRuleFilters()', () => {
    const emptyGroup = {
      mode: 'and',
      filters: [],
      filterGroups: [],
    };

    it('parses the filter group of a rule', () => {
      const group = {
        mode: 'or',
        filters: [{ key: ['toId'], values: ['id-1'] }],
        filterGroups: [],
      };

      expect(parsePirRuleFilters(JSON.stringify(group))).toEqual(group);
    });

    it('gives an empty filter group for missing, invalid or unexpected filters', () => {
      expect(parsePirRuleFilters(undefined)).toEqual(emptyGroup);
      expect(parsePirRuleFilters(null)).toEqual(emptyGroup);
      expect(parsePirRuleFilters('')).toEqual(emptyGroup);
      expect(parsePirRuleFilters('not a filter group')).toEqual(emptyGroup);
      expect(parsePirRuleFilters('null')).toEqual(emptyGroup);
      expect(parsePirRuleFilters('["id-1"]')).toEqual(emptyGroup);
      expect(parsePirRuleFilters('{"mode":"and"}')).toEqual(emptyGroup);
    });
  });

  describe('criteria of the old shape', () => {
    const oldCriterion = {
      filters: JSON.stringify({ mode: 'and', filters: [{ key: ['ids'], values: ['old-id'] }], filterGroups: [] }),
      weight: 1,
    } as unknown as { rules?: ReadonlyArray<{ filters: string }> | null };

    it('tells a criterion without rules from a criterion of the rules shape', () => {
      expect(hasPirRules(oldCriterion)).toBe(false);
      expect(hasPirRules({ rules: null })).toBe(false);
      expect(hasPirRules(criterionOf([]))).toBe(true);
    });

    it('collects no id from a criterion without rules nor from unparsable rule filters', () => {
      const criteria = [
        oldCriterion,
        { rules: [{ filters: 'not a filter group' }] },
        criterionOf([{ mode: 'and', filters: [{ key: ['ids'], values: ['id-1'] }], filterGroups: [] }]),
      ];

      expect(extractPirReferencedIds(criteria)).toEqual(['id-1']);
    });
  });
});
