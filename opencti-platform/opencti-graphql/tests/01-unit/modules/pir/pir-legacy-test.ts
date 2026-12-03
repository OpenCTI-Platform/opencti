import { describe, expect, it } from 'vitest';
import { canonicalFilters, findCriterionForLegacyFilters, toLegacyFlagExplanations } from '../../../../src/modules/pir/pir-legacy';
import type { ParsedPir, ParsedPirCriterion } from '../../../../src/modules/pir/pir-types';
import type { FilterGroup, PirFlagElementInput } from '../../../../src/generated/graphql';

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
  subject_types: ['Malware'],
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
  [{ kind: 'relationship', subject_side: 'from', filters }],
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
        { kind: 'relationship', subject_side: 'from', filters },
        { kind: 'entity', filters: buildRelationshipFilters('targets', 'id-9') },
      ]),
      buildCriterion('criterion-B', [{ kind: 'entity', filters }]),
      buildCriterion('criterion-C', [
        { kind: 'relationship', subject_side: 'from', filters },
        { kind: 'relationship', subject_side: 'to', filters },
      ]),
      buildRelationshipCriterion('criterion-D', filters),
    ]);
    expect(findCriterionForLegacyFilters(pir, filters)).toEqual('criterion-D');
    const pirWithoutCandidate = buildPir([
      buildCriterion('criterion-A', [
        { kind: 'relationship', subject_side: 'from', filters },
        { kind: 'entity', filters: buildRelationshipFilters('targets', 'id-9') },
      ]),
    ]);
    expect(findCriterionForLegacyFilters(pirWithoutCandidate, filters)).toBeNull();
    expect(findCriterionForLegacyFilters(pirWithoutCandidate, buildRelationshipFilters('targets', 'id-2'))).toBeNull();
  });

  it('does not fall back when the legacy filters restrict no relationship type', () => {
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
