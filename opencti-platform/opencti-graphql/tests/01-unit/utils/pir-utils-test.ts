import { describe, it, expect } from 'vitest';
import { FilterMode, type PirAddInput, PirType } from '../../../src/generated/graphql';
import { computePirScore, parsePir, replacePirExplanations, serializePir } from '../../../src/modules/pir/pir-utils';
import type { BasicStoreEntityPir, ParsedPir, PirExplanation } from '../../../src/modules/pir/pir-types';

const relationshipId1 = '95ee60cf-8aa8-4cd5-8c7d-11e76798d04e';
const relationshipId2 = '69e78b70-97c5-4db0-859d-2221f8e87fe9';
const relationshipId3 = 'ab143b66-5c8c-4584-b378-a00e03fccd8c';

/**
 * Build an explanation of a criterion.
 *
 * @param criterionId The id of the criterion explained.
 * @param elementIds The ids of the elements the criterion depends on.
 * @returns A Pir explanation.
 */
const buildExplanation = (criterionId: string, elementIds: string[]): PirExplanation => ({
  criterion: { id: criterionId },
  dependencies: elementIds.map((elementId) => ({ element_id: elementId })),
});

describe('Pir utilities: computePirScore()', () => {
  const pir = {
    pir_criteria: [
      { id: 'criterion-A', weight: 1 },
      { id: 'criterion-B', weight: 3 },
    ],
  } as unknown as ParsedPir;

  it('counts each criterion once by id', () => {
    const explanations = [
      buildExplanation('criterion-A', [relationshipId1]),
      buildExplanation('criterion-A', [relationshipId2]),
    ];
    expect(computePirScore(pir, explanations)).toEqual(25);
  });

  it('is 0 without explanations', () => {
    expect(computePirScore(pir, [])).toEqual(0);
  });

  it('sums the weights of the distinct criteria and rounds the result', () => {
    expect(computePirScore(pir, [buildExplanation('criterion-B', [relationshipId1])])).toEqual(75);
    expect(computePirScore(pir, [
      buildExplanation('criterion-A', [relationshipId1]),
      buildExplanation('criterion-B', [relationshipId1]),
    ])).toEqual(100);
  });

  it('ignores explanations of unknown criteria', () => {
    expect(computePirScore(pir, [buildExplanation('criterion-unknown', [relationshipId1])])).toEqual(0);
  });
});

describe('Pir utilities: computePirScore() on three equal criteria', () => {
  const pir = {
    pir_criteria: [
      { id: 'criterion-A', weight: 1 },
      { id: 'criterion-B', weight: 1 },
      { id: 'criterion-C', weight: 1 },
    ],
  } as unknown as ParsedPir;

  it('rounds one, two then one explained criterion to 33, 67 and 33', () => {
    const explainedA = buildExplanation('criterion-A', [relationshipId1]);
    const explainedB = buildExplanation('criterion-B', [relationshipId2]);
    expect(computePirScore(pir, [explainedA])).toEqual(33);
    expect(computePirScore(pir, [explainedA, explainedB])).toEqual(67);
    expect(computePirScore(pir, [explainedB])).toEqual(33);
  });
});

describe('Pir utilities: replacePirExplanations()', () => {
  it('replaces a criterion\'s explanation whole', () => {
    const current = [
      buildExplanation('criterion-A', [relationshipId1, relationshipId2]),
      buildExplanation('criterion-B', [relationshipId3]),
    ];
    const replacing = [buildExplanation('criterion-A', [relationshipId3])];
    const result = replacePirExplanations(current, replacing, []);
    expect(result).toHaveLength(2);
    expect(result).toContainEqual(buildExplanation('criterion-A', [relationshipId3]));
    expect(result).toContainEqual(buildExplanation('criterion-B', [relationshipId3]));
    // the old dependencies of the replaced criterion disappear
    const explanationA = result.find((explanation) => explanation.criterion.id === 'criterion-A');
    expect(explanationA?.dependencies.map((dependency) => dependency.element_id)).toEqual([relationshipId3]);
  });

  it('adds the explanations of criteria that were not explained yet', () => {
    const current = [buildExplanation('criterion-A', [relationshipId1])];
    const replacing = [buildExplanation('criterion-B', [relationshipId2])];
    expect(replacePirExplanations(current, replacing, [])).toEqual([
      buildExplanation('criterion-A', [relationshipId1]),
      buildExplanation('criterion-B', [relationshipId2]),
    ]);
  });

  it('drops removed criteria and keeps the others', () => {
    const current = [
      buildExplanation('criterion-A', [relationshipId1]),
      buildExplanation('criterion-B', [relationshipId2]),
      buildExplanation('criterion-C', [relationshipId3]),
    ];
    expect(replacePirExplanations(current, [], ['criterion-A', 'criterion-C'])).toEqual([
      buildExplanation('criterion-B', [relationshipId2]),
    ]);
    expect(replacePirExplanations(current, [], ['criterion-A', 'criterion-B', 'criterion-C'])).toEqual([]);
  });

  it('does not modify the current explanations', () => {
    const current = [buildExplanation('criterion-A', [relationshipId1])];
    replacePirExplanations(current, [buildExplanation('criterion-A', [relationshipId2])], ['criterion-A']);
    expect(current).toEqual([buildExplanation('criterion-A', [relationshipId1])]);
  });
});

describe('Pir utilities: serializePir() and parsePir()', () => {
  const buildFilters = (id: string) => ({
    mode: FilterMode.And,
    filterGroups: [],
    filters: [{ key: ['toId'], values: [id] }],
  });
  const pirInput = {
    name: 'PIR',
    pir_type: PirType.ThreatCustom,
    pir_rescan_days: 30,
    pir_filters: buildFilters('pir-filter-id'),
    pir_criteria: [
      {
        name: '  Ransomware  ',
        weight: 2,
        subject_types: ['Malware'],
        mode: FilterMode.And,
        rules: [
          { kind: 'entity', filters: buildFilters('entity-id') },
          { kind: 'relationship', subject_side: 'from', filters: buildFilters('relationship-id') },
        ],
      },
      {
        name: 'Targets finance',
        weight: 1,
        subject_types: ['Intrusion-Set'],
        mode: FilterMode.Or,
        rules: [{ kind: 'container', filters: buildFilters('container-id') }],
      },
    ],
  } as PirAddInput;

  it('serializePir assigns a distinct id per criterion and stringifies rule filters', () => {
    const serialized = serializePir(pirInput);
    const [first, second] = serialized.pir_criteria;
    expect(first.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(second.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(first.id).not.toEqual(second.id);
    expect(first.rules[0]).toEqual({ kind: 'entity', filters: JSON.stringify(buildFilters('entity-id')) });
    expect(first.rules[1]).toEqual({ kind: 'relationship', subject_side: 'from', filters: JSON.stringify(buildFilters('relationship-id')) });
    expect(second.rules[0]).toEqual({ kind: 'container', filters: JSON.stringify(buildFilters('container-id')) });
    expect(serialized.pir_filters).toEqual(JSON.stringify(buildFilters('pir-filter-id')));
  });

  it('serializePir trims the criterion name and omits subject_side on entity and container rules', () => {
    const serialized = serializePir(pirInput);
    expect(serialized.pir_criteria[0].name).toEqual('Ransomware');
    expect(serialized.pir_criteria[1].name).toEqual('Targets finance');
    expect(serialized.pir_criteria[0].rules[0]).not.toHaveProperty('subject_side');
    expect(serialized.pir_criteria[1].rules[0]).not.toHaveProperty('subject_side');
  });

  it('parsePir parses each rule filters back into a FilterGroup', () => {
    const serialized = serializePir(pirInput);
    const parsed = parsePir(serialized as unknown as BasicStoreEntityPir);
    expect(parsed.pir_filters).toEqual(pirInput.pir_filters);
    expect(parsed.pir_criteria.map((criterion) => criterion.rules.map((rule) => rule.filters)))
      .toEqual(pirInput.pir_criteria.map((criterion) => criterion.rules.map((rule) => rule.filters)));
    expect(parsed.pir_criteria[0]).toMatchObject({ name: 'Ransomware', weight: 2, subject_types: ['Malware'], mode: 'and' });
    expect(parsed.pir_criteria[0].rules[1].subject_side).toEqual('from');
    expect(parsed.pir_criteria[0].rules[0].filters).toEqual(pirInput.pir_criteria[0].rules[0].filters);
  });
});
