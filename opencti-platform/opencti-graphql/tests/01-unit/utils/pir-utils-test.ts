import { describe, it, expect } from 'vitest';
import { type FilterGroup, FilterMode, type PirAddInput, PirType } from '../../../src/generated/graphql';
import { computePirScore, extractPirReferencedIds, parsePir, replacePirExplanations, serializePir } from '../../../src/modules/pir/pir-utils';
import { extractFilterGroupValuesToResolveForCache } from '../../../src/utils/filtering/filtering-resolution';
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

  it('is 0 for a PIR without weight', () => {
    const pirWithoutCriteria = { pir_criteria: [] } as unknown as ParsedPir;

    expect(computePirScore(pirWithoutCriteria, [buildExplanation('criterion-A', [relationshipId1])])).toEqual(0);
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
  /**
   * Build filters on a target.
   *
   * @param id The id of the target.
   * @returns A filter group.
   */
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
        entity_types_to_flag: ['Malware'],
        mode: FilterMode.And,
        rules: [
          { kind: 'entity', filters: buildFilters('entity-id') },
          { kind: 'relationship', relationship_side: 'from', filters: buildFilters('relationship-id') },
        ],
      },
      {
        name: 'Targets finance',
        weight: 1,
        entity_types_to_flag: ['Intrusion-Set'],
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
    expect(first.rules[1]).toEqual({ kind: 'relationship', relationship_side: 'from', filters: JSON.stringify(buildFilters('relationship-id')) });
    expect(second.rules[0]).toEqual({ kind: 'container', filters: JSON.stringify(buildFilters('container-id')) });
    expect(serialized.pir_filters).toEqual(JSON.stringify(buildFilters('pir-filter-id')));
  });

  it('serializePir trims the criterion name and omits relationship_side on entity and container rules', () => {
    const serialized = serializePir(pirInput);
    expect(serialized.pir_criteria[0].name).toEqual('Ransomware');
    expect(serialized.pir_criteria[1].name).toEqual('Targets finance');
    expect(serialized.pir_criteria[0].rules[0]).not.toHaveProperty('relationship_side');
    expect(serialized.pir_criteria[1].rules[0]).not.toHaveProperty('relationship_side');
  });

  it('parsePir parses each rule filters back into a FilterGroup', () => {
    const serialized = serializePir(pirInput);
    const parsed = parsePir(serialized as unknown as BasicStoreEntityPir);
    expect(parsed.pir_filters).toEqual(pirInput.pir_filters);
    expect(parsed.pir_criteria.map((criterion) => criterion.rules.map((rule) => rule.filters)))
      .toEqual(pirInput.pir_criteria.map((criterion) => criterion.rules.map((rule) => rule.filters)));
    expect(parsed.pir_criteria[0]).toMatchObject({ name: 'Ransomware', weight: 2, entity_types_to_flag: ['Malware'], mode: 'and' });
    expect(parsed.pir_criteria[0].rules[1].relationship_side).toEqual('from');
    expect(parsed.pir_criteria[0].rules[0].filters).toEqual(pirInput.pir_criteria[0].rules[0].filters);
  });
});

describe('Pir utilities: extractPirReferencedIds()', () => {
  /**
   * Build a filter group made of the given filters.
   *
   * @param filters The filters of the group.
   * @param filterGroups The nested groups.
   * @returns A filter group.
   */
  const buildGroup = (filters: object[], filterGroups: object[] = []) => ({
    mode: FilterMode.And,
    filters,
    filterGroups,
  });

  /**
   * Build a Pir holding one criterion per rule filter group.
   *
   * @param rulesFilters The filter group of each rule.
   * @returns A parsed Pir.
   */
  const buildPir = (...rulesFilters: object[]) => ({
    pir_criteria: rulesFilters.map((filters, index) => ({
      id: `criterion-${index}`,
      name: `Criterion ${index}`,
      weight: 1,
      entity_types_to_flag: ['Malware'],
      mode: FilterMode.And,
      rules: [{ kind: 'entity', filters }],
    })),
  } as unknown as ParsedPir);

  it('returns ids from every rule kind, nested and dynamic groups included', () => {
    const pir = buildPir(
      buildGroup([
        { key: ['ids'], values: ['ids-1', 'ids-2'] },
        { key: ['entity_type'], values: ['Malware'] },
      ]),
      buildGroup([
        { key: ['fromId'], values: ['from-1'] },
        { key: ['toId'], values: ['to-1'] },
        { key: ['confidence'], values: ['80'] },
      ]),
      buildGroup(
        [{ key: ['objects'], values: ['object-1'] }],
        [buildGroup([
          { key: ['objectLabel'], values: ['label-1'] },
          {
            key: ['regardingOf'],
            values: [
              { key: 'relationship_type', values: ['targets'] },
              { key: 'id', values: ['regarding-1', 'regarding-2'] },
            ],
          },
        ])],
      ),
      buildGroup([
        {
          key: ['dynamicFrom'],
          values: [buildGroup(
            [{ key: ['ids'], values: ['dynamic-from-1'] }],
            [buildGroup([{ key: ['objectLabel'], values: ['dynamic-label-1'] }])],
          )],
        },
        {
          key: ['dynamicTo'],
          values: [buildGroup([{ key: ['toId'], values: ['dynamic-to-1'] }])],
        },
      ]),
    );

    expect(extractPirReferencedIds(pir).sort()).toEqual([
      'dynamic-from-1',
      'dynamic-label-1',
      'dynamic-to-1',
      'from-1',
      'ids-1',
      'ids-2',
      'label-1',
      'object-1',
      'regarding-1',
      'regarding-2',
      'to-1',
    ]);
  });

  it('collects the ids of createdBy, objectMarking, objectAssignee, objectParticipant and creator_id, not the other values', () => {
    const rule = buildGroup([
      { key: ['createdBy'], values: ['author-1'] },
      { key: ['objectMarking'], values: ['marking-1'] },
      { key: ['objectAssignee'], values: ['assignee-1'] },
      { key: ['objectParticipant'], values: ['participant-1'] },
      { key: ['creator_id'], values: ['creator-1'] },
      { key: ['confidence'], values: ['80'] },
      { key: ['name'], values: ['a name'] },
      { key: ['entity_type'], values: ['Malware'] },
    ]);

    expect(extractPirReferencedIds(buildPir(rule)).sort()).toEqual([
      'assignee-1',
      'author-1',
      'creator-1',
      'marking-1',
      'participant-1',
    ]);
  });

  it('finds every id the resolved filters cache resolves', () => {
    const rule = buildGroup([
      { key: ['createdBy'], values: ['author-1'] },
      { key: ['objectMarking'], values: ['marking-1'] },
      { key: ['toId'], values: ['to-1'] },
      { key: ['confidence'], values: ['80'] },
    ]);
    const resolved = extractFilterGroupValuesToResolveForCache(rule as unknown as FilterGroup);

    expect(resolved.length).toBeGreaterThan(0);
    expect(extractPirReferencedIds(buildPir(rule))).toEqual(expect.arrayContaining(resolved));
  });

  it('deduplicates ids shared by several rules and criteria', () => {
    const pir = buildPir(
      buildGroup([{ key: ['toId'], values: ['shared', 'to-1'] }]),
      buildGroup([{ key: ['fromId'], values: ['shared'] }]),
    );

    expect(extractPirReferencedIds(pir).sort()).toEqual(['shared', 'to-1']);
  });

  it('returns nothing when the rules reference no id', () => {
    const pir = buildPir(buildGroup([{ key: ['entity_type'], values: ['Malware'] }]));

    expect(extractPirReferencedIds(pir)).toEqual([]);
  });
});
