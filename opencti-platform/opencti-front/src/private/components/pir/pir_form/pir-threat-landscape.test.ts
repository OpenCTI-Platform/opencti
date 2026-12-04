import { describe, expect, it } from 'vitest';
import { criteriaToThreatLandscape, THREAT_LANDSCAPE_SUBJECT_TYPES, threatLandscapeToCriteria } from './pir-threat-landscape';
import { emptyScoringRule } from './pir-scoring-rules';

describe('PIR threat landscape', () => {
  const ENERGY = 'sector-energy-id';
  const FINANCE = 'sector-finance-id';
  const UK = 'location-uk-id';
  const FRANCE = 'location-france-id';

  /**
   * Stores criteria as the API gives them back: rule filters as JSON strings.
   *
   * @param criteria The criteria of the mutation input.
   * @returns The criteria as stored.
   */
  const store = (criteria: ReturnType<typeof threatLandscapeToCriteria>) => criteria.map((criterion) => ({
    ...criterion,
    rules: criterion.rules.map((rule) => ({
      ...rule,
      filters: JSON.stringify(rule.filters),
    })),
    scoring_rules: criterion.scoring_rules ?? [],
  }));

  // A scoring rule of the scoring step: +10 for the intrusion sets using a chosen malware.
  const usesMalware = {
    ...emptyScoringRule(),
    id: 'rule-1',
    points: 10,
    appliesTo: 'Intrusion-Set',
    kind: 'linked' as const,
    hops: 'direct' as const,
    rel1: 'uses',
    dir1: 'outgoing' as const,
    ends: [{ value: 'malware-id', label: 'malware-id', type: '' }],
  };

  describe('threatLandscapeToCriteria()', () => {
    it('builds one criterion per sector and location, weight 1, a targets relationship rule to that entity', () => {
      const criteria = threatLandscapeToCriteria([ENERGY, FINANCE], [UK, FRANCE]);

      expect(criteria).toHaveLength(4);
      criteria.forEach((criterion) => {
        expect(criterion.weight).toBe(1);
        expect(criterion.mode).toBe('and');
        expect(criterion.subject_types).toEqual(THREAT_LANDSCAPE_SUBJECT_TYPES);
        expect(criterion.rules).toHaveLength(1);
        expect(criterion.rules[0].kind).toBe('relationship');
        expect(criterion.rules[0].subject_side).toBe('from');
      });
      expect(criteria[0].rules[0].filters).toEqual({
        mode: 'and',
        filterGroups: [],
        filters: [
          { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
          { key: ['toId'], values: [ENERGY], operator: 'eq', mode: 'or' },
          { key: ['toTypes'], values: ['Sector'], operator: 'eq', mode: 'or' },
        ],
      });
      expect(criteria[3].rules[0].filters.filters).toContainEqual(
        { key: ['toTypes'], values: ['Location'], operator: 'eq', mode: 'or' },
      );
    });

    it('flags the types today\'s threat landscape PIRs flag', () => {
      expect(THREAT_LANDSCAPE_SUBJECT_TYPES).toEqual(['Campaign', 'Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual', 'Malware']);
    });

    it('names each criterion after its entity when the name is known, empty otherwise', () => {
      const criteria = threatLandscapeToCriteria([ENERGY], [UK], { [ENERGY]: 'Energy' });

      expect(criteria.map((criterion) => criterion.name)).toEqual(['Energy', '']);
    });

    it('gives a criterion the weight and scoring rules of the scoring step', () => {
      const criteria = threatLandscapeToCriteria([ENERGY], [UK], {}, { [UK]: { weight: 3, scoring_rules: [usesMalware] } });

      expect(criteria[0].weight).toBe(1);
      expect(criteria[0].scoring_rules).toBeUndefined();
      expect(criteria[1].weight).toBe(3);
      expect(criteria[1].scoring_rules).toEqual([{
        id: 'rule-1',
        points: 10,
        applies_to_type: 'Intrusion-Set',
        condition: { kind: 'link', relationship_type: 'uses', direction: 'from', target_ids: ['malware-id'] },
      }]);
    });

    it('builds no criterion without sector nor location', () => {
      expect(threatLandscapeToCriteria([], [])).toEqual([]);
    });
  });

  describe('criteriaToThreatLandscape()', () => {
    it('round-trips the stored criteria back to the same sectors and locations', () => {
      const stored = store(threatLandscapeToCriteria([ENERGY, FINANCE], [UK, FRANCE]));

      expect(criteriaToThreatLandscape(stored)).toMatchObject({
        sectorIds: [ENERGY, FINANCE],
        locationIds: [UK, FRANCE],
      });
    });

    it('reads the weights and scoring rules back, by sector or location', () => {
      const scoring = { [UK]: { weight: 3, scoring_rules: [usesMalware] } };
      const stored = store(threatLandscapeToCriteria([ENERGY], [UK], {}, scoring));

      expect(criteriaToThreatLandscape(stored).scoring).toEqual({
        [ENERGY]: { weight: 1, scoring_rules: [] },
        [UK]: scoring[UK],
      });
    });

    it('keeps the id of each criterion by sector or location, and sends it back', () => {
      const stored = store(threatLandscapeToCriteria([ENERGY], [UK]))
        .map((criterion, index) => ({ ...criterion, id: `criterion-${index}` }));
      const { sectorIds, locationIds, scoring, ids } = criteriaToThreatLandscape(stored);

      expect(ids).toEqual({ [ENERGY]: 'criterion-0', [UK]: 'criterion-1' });
      expect(threatLandscapeToCriteria(sectorIds, locationIds, {}, scoring, ids).map(({ id }) => id))
        .toEqual(['criterion-0', 'criterion-1']);
    });

    it('ignores criteria it cannot read', () => {
      const stored = [
        ...store(threatLandscapeToCriteria([ENERGY], [])),
        { rules: [{ kind: 'entity', filters: 'not json' }] },
        { rules: [] },
        { rules: null },
      ];

      expect(criteriaToThreatLandscape(stored)).toMatchObject({
        sectorIds: [ENERGY],
        locationIds: [],
      });
    });
  });
});
