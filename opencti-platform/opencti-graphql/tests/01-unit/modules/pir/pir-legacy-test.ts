import { describe, expect, it } from 'vitest';
import {
  canonicalFilters,
  convertLegacyCriterion,
  convertLegacyExplanations,
  findCriterionForLegacyFilters,
  isLegacyCriterion,
  legacyCriterionName,
  toLegacyFlagExplanations,
} from '../../../../src/modules/pir/pir-legacy';
import type { ParsedPir, ParsedPirCriterion } from '../../../../src/modules/pir/pir-types';
import { type FilterGroup, type PirFlagElementInput, PirType } from '../../../../src/generated/graphql';

/**
 * Build the filters of a relationship rule, shaped like the criteria of the previous version.
 *
 * @param relationshipType The relationship type the rule is restricted to.
 * @param toId The id of the target of the relationship.
 * @returns A filter group.
 */
const buildRelationshipFilters = (relationshipType: string, toId: string): FilterGroup => ({
  mode: 'and',
  filters: [
    { key: ['entity_type'], values: [relationshipType], operator: 'eq', mode: 'or' },
    { key: ['toId'], values: [toId], operator: 'eq', mode: 'or' },
  ],
  filterGroups: [],
} as FilterGroup);

/**
 * Build a criterion holding rules.
 *
 * @param id The id of the criterion.
 * @param rules The rules of the criterion.
 * @returns A parsed criterion.
 */
const buildCriterion = (
  id: string,
  rules: ParsedPirCriterion['rules'],
): ParsedPirCriterion => ({
  id,
  name: id,
  weight: 1,
  entity_types_to_flag: ['Malware'],
  mode: 'and',
  rules,
});

/**
 * Build a criterion with a single relationship rule.
 *
 * @param id The id of the criterion.
 * @param filters The filters of the rule.
 * @returns A parsed criterion.
 */
const buildRelationshipCriterion = (id: string, filters: FilterGroup): ParsedPirCriterion => buildCriterion(
  id,
  [{ kind: 'relationship', relationship_side: 'from', filters }],
);

/**
 * Build a parsed PIR.
 *
 * @param criteria The criteria of the PIR.
 * @returns A parsed PIR.
 */
const buildPir = (criteria: ParsedPirCriterion[]) => ({
  id: 'pir-id',
  pir_criteria: criteria,
}) as unknown as ParsedPir;

describe('Pir legacy: canonicalFilters()', () => {
  it('is the same for two groups differing only by the order of their keys', () => {
    const group1 = { mode: 'and', filters: [{ key: ['toId'], values: ['id-1'], operator: 'eq' }], filterGroups: [] };
    const group2 = { filterGroups: [], filters: [{ operator: 'eq', values: ['id-1'], key: ['toId'] }], mode: 'and' };
    expect(canonicalFilters(group1 as FilterGroup)).toEqual(canonicalFilters(group2 as FilterGroup));
  });

  it('is the same for a group and its JSON string', () => {
    const group = buildRelationshipFilters('targets', 'id-1');
    expect(canonicalFilters(JSON.stringify(group))).toEqual(canonicalFilters(group));
  });

  it('differs when a value differs', () => {
    expect(canonicalFilters(buildRelationshipFilters('targets', 'id-1')))
      .not.toEqual(canonicalFilters(buildRelationshipFilters('targets', 'id-2')));
  });
});

describe('Pir legacy: findCriterionForLegacyFilters()', () => {
  it('returns the first of two identical criteria', () => {
    const filters = buildRelationshipFilters('targets', 'id-1');
    const pir = buildPir([
      buildRelationshipCriterion('criterion-A', filters),
      buildRelationshipCriterion('criterion-B', filters),
    ]);
    expect(findCriterionForLegacyFilters(pir, filters)).toEqual('criterion-A');
  });

  it('ignores criteria that are not made of a single relationship rule', () => {
    const filters = buildRelationshipFilters('targets', 'id-1');
    const pir = buildPir([
      buildCriterion('criterion-A', [
        { kind: 'relationship', relationship_side: 'from', filters },
        { kind: 'entity', filters: buildRelationshipFilters('targets', 'id-9') },
      ]),
      buildCriterion('criterion-B', [{ kind: 'entity', filters }]),
      buildCriterion('criterion-C', [
        { kind: 'relationship', relationship_side: 'from', filters },
        { kind: 'relationship', relationship_side: 'to', filters },
      ]),
      buildRelationshipCriterion('criterion-D', filters),
    ]);
    expect(findCriterionForLegacyFilters(pir, filters)).toEqual('criterion-D');
    const pirWithoutCandidate = buildPir([
      buildCriterion('criterion-A', [
        { kind: 'relationship', relationship_side: 'from', filters },
        { kind: 'entity', filters: buildRelationshipFilters('targets', 'id-9') },
      ]),
    ]);
    expect(findCriterionForLegacyFilters(pirWithoutCandidate, filters)).toBeNull();
    expect(findCriterionForLegacyFilters(pirWithoutCandidate, buildRelationshipFilters('targets', 'id-2'))).toBeNull();
  });

  it('does not fall back when the legacy filters restrict no relationship type', () => {
    /**
     * Build legacy filters on a target only, without relationship type.
     *
     * @param toId The id of the target.
     * @returns A filter group.
     */
    const untyped = (toId: string) => ({
      mode: 'and',
      filters: [{ key: ['toId'], values: [toId], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    }) as FilterGroup;
    const pir = buildPir([buildRelationshipCriterion('criterion-A', untyped('id-1'))]);
    expect(findCriterionForLegacyFilters(pir, untyped('id-1'))).toEqual('criterion-A');
    expect(findCriterionForLegacyFilters(pir, untyped('id-2'))).toBeNull();
  });

  it('falls back to the single criterion restricted to the same relationship type', () => {
    const pir = buildPir([
      buildRelationshipCriterion('criterion-A', buildRelationshipFilters('targets', 'id-1')),
      buildRelationshipCriterion('criterion-B', buildRelationshipFilters('uses', 'id-2')),
    ]);
    expect(findCriterionForLegacyFilters(pir, buildRelationshipFilters('targets', 'id-other'))).toEqual('criterion-A');
  });

  it('returns null when two criteria share the type and none matches exactly', () => {
    const pir = buildPir([
      buildRelationshipCriterion('criterion-A', buildRelationshipFilters('targets', 'id-1')),
      buildRelationshipCriterion('criterion-B', buildRelationshipFilters('targets', 'id-2')),
    ]);
    expect(findCriterionForLegacyFilters(pir, buildRelationshipFilters('targets', 'id-other'))).toBeNull();
  });

  it('returns null when no criterion has the type', () => {
    const pir = buildPir([buildRelationshipCriterion('criterion-A', buildRelationshipFilters('uses', 'id-1'))]);
    expect(findCriterionForLegacyFilters(pir, buildRelationshipFilters('targets', 'id-1'))).toBeNull();
  });
});

describe('Pir legacy: toLegacyFlagExplanations()', () => {
  const filtersA = buildRelationshipFilters('targets', 'id-1');
  const filtersB = buildRelationshipFilters('uses', 'id-2');
  const pir = buildPir([
    buildRelationshipCriterion('criterion-A', filtersA),
    buildRelationshipCriterion('criterion-B', filtersB),
  ]);

  it('maps each matching criterion to an explanation holding the relationship as dependency', () => {
    const input = {
      sourceId: 'source-id',
      relationshipId: 'relationship-1',
      relationshipAuthorId: 'author-1',
      matchingCriteria: [
        { weight: 1, filters: filtersA },
        { weight: 1, filters: filtersB },
      ],
    } as PirFlagElementInput;
    expect(toLegacyFlagExplanations(pir, input)).toEqual({
      explanations: [
        { criterion: { id: 'criterion-A' }, dependencies: [{ element_id: 'relationship-1', author_id: 'author-1' }] },
        { criterion: { id: 'criterion-B' }, dependencies: [{ element_id: 'relationship-1', author_id: 'author-1' }] },
      ],
      unmatched: 0,
    });
  });

  it('counts the criteria it cannot map and keeps one explanation per criterion', () => {
    const input = {
      sourceId: 'source-id',
      relationshipId: 'relationship-1',
      matchingCriteria: [
        { weight: 1, filters: filtersA },
        { weight: 1, filters: filtersA },
        { weight: 1, filters: buildRelationshipFilters('related-to', 'id-3') },
      ],
    } as PirFlagElementInput;
    expect(toLegacyFlagExplanations(pir, input)).toEqual({
      explanations: [
        { criterion: { id: 'criterion-A' }, dependencies: [{ element_id: 'relationship-1', author_id: undefined }] },
      ],
      unmatched: 1,
    });
  });
});

describe('Pir legacy: isLegacyCriterion()', () => {
  it('is true for a criterion of the previous version only', () => {
    expect(isLegacyCriterion({ filters: '{}', weight: 1 })).toBe(true);
    expect(isLegacyCriterion({ id: 'criterion-A', filters: '{}', rules: [] })).toBe(false);
    expect(isLegacyCriterion(buildRelationshipCriterion('criterion-A', buildRelationshipFilters('targets', 'id-1')))).toBe(false);
    expect(isLegacyCriterion(null)).toBe(false);
    expect(isLegacyCriterion('filters')).toBe(false);
  });
});

describe('Pir legacy: legacyCriterionName()', () => {
  const targetNames = new Map([
    ['id-france', 'France'],
    ['id-spain', 'Spain'],
  ]);

  it('names the criterion after its relationship type and the names of its targets', () => {
    const filters = {
      mode: 'and',
      filters: [
        { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
        { key: ['toId'], values: ['id-france', 'id-spain'], operator: 'eq', mode: 'or' },
      ],
      filterGroups: [],
    } as FilterGroup;
    expect(legacyCriterionName(filters, targetNames, 1)).toEqual('targets France, Spain');
  });

  it('skips the targets whose name is not found', () => {
    const filters = {
      mode: 'and',
      filters: [
        { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
        { key: ['toId'], values: ['id-unknown', 'id-spain'], operator: 'eq', mode: 'or' },
      ],
    } as FilterGroup;
    expect(legacyCriterionName(filters, targetNames, 1)).toEqual('targets Spain');
  });

  it('falls back to the position of the criterion when the type or every target name is missing', () => {
    expect(legacyCriterionName(buildRelationshipFilters('targets', 'id-unknown'), targetNames, 3)).toEqual('Criterion 3');
    const untyped = {
      mode: 'and',
      filters: [{ key: ['toId'], values: ['id-france'], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    } as FilterGroup;
    expect(legacyCriterionName(untyped, targetNames, 2)).toEqual('Criterion 2');
  });
});

describe('Pir legacy: convertLegacyCriterion()', () => {
  const legacyCriterion = {
    filters: JSON.stringify(buildRelationshipFilters('targets', 'id-1')),
    weight: 2,
  };

  it('converts a criterion of a threat landscape PIR to a relationship rule on the threat types', () => {
    const criterion = convertLegacyCriterion(legacyCriterion, PirType.ThreatLandscape, 'targets France');
    expect(criterion.id).toEqual(expect.any(String));
    expect(criterion).toEqual({
      id: criterion.id,
      name: 'targets France',
      weight: 2,
      entity_types_to_flag: ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'],
      mode: 'and',
      rules: [{
        kind: 'relationship',
        relationship_side: 'from',
        filters: legacyCriterion.filters,
      }],
    });
  });

  it('converts a criterion of another PIR to a relationship rule on every core object', () => {
    const criterion = convertLegacyCriterion(legacyCriterion, PirType.ThreatCustom, 'Criterion 1');
    expect(criterion.entity_types_to_flag).toEqual(['Stix-Core-Object']);
    expect(criterion.rules[0].filters).toBe(legacyCriterion.filters);
    expect(convertLegacyCriterion(legacyCriterion, PirType.ThreatCustom, 'Criterion 1').id).not.toEqual(criterion.id);
  });
});

describe('Pir legacy: convertLegacyExplanations()', () => {
  const filtersA = buildRelationshipFilters('targets', 'id-1');
  const filtersB = buildRelationshipFilters('uses', 'id-2');
  const pir = buildPir([
    buildRelationshipCriterion('criterion-A', filtersA),
    buildRelationshipCriterion('criterion-A2', filtersA),
    buildRelationshipCriterion('criterion-B', filtersB),
  ]);

  /**
   * Build a dependency on an element.
   *
   * @param elementId The id of the element.
   * @returns A dependency.
   */
  const dependency = (elementId: string) => ({
    element_id: elementId,
    author_id: 'author-1',
  });

  it('returns null when every explanation already holds a criterion id', () => {
    expect(convertLegacyExplanations(pir, [
      { criterion: { id: 'criterion-A' }, dependencies: [dependency('relationship-1')] },
    ])).toBeNull();
    expect(convertLegacyExplanations(pir, [])).toBeNull();
  });

  it('maps the filter copies to criterion ids and merges the explanations of the same criterion', () => {
    const converted = convertLegacyExplanations(pir, [
      // A copy of the filters of criterion A, keys in another order: mapped to the first criterion having them.
      { criterion: { filters: canonicalFilters(filtersA), weight: 1 }, dependencies: [dependency('relationship-1')] },
      { criterion: { filters: JSON.stringify(filtersB), weight: 1 }, dependencies: [dependency('relationship-2')] },
      { criterion: { filters: JSON.stringify(filtersA), weight: 1 }, dependencies: [dependency('relationship-1'), dependency('relationship-3')] },
      { criterion: { id: 'criterion-B' }, dependencies: [dependency('relationship-4')] },
    ]);
    expect(converted).toEqual({
      explanations: [
        { criterion: { id: 'criterion-A' }, dependencies: [dependency('relationship-1'), dependency('relationship-3')] },
        { criterion: { id: 'criterion-B' }, dependencies: [dependency('relationship-2'), dependency('relationship-4')] },
      ],
      dropped: 0,
    });
  });

  it('drops and counts the copies that match no criterion or cannot be read', () => {
    const converted = convertLegacyExplanations(pir, [
      { criterion: { filters: JSON.stringify(filtersA), weight: 1 }, dependencies: [dependency('relationship-1')] },
      // Two criteria have the type targets: the fallback on the type is ambiguous.
      { criterion: { filters: JSON.stringify(buildRelationshipFilters('targets', 'id-other')), weight: 1 }, dependencies: [dependency('relationship-2')] },
      { criterion: { filters: 'not json', weight: 1 }, dependencies: [dependency('relationship-3')] },
      { criterion: { weight: 1 }, dependencies: [dependency('relationship-4')] },
    ]);
    expect(converted).toEqual({
      explanations: [
        { criterion: { id: 'criterion-A' }, dependencies: [dependency('relationship-1')] },
      ],
      dropped: 3,
    });
  });
});
