import { describe, it, expect } from 'vitest';
import { FilterMode, type PirAddInput } from '../../../src/generated/graphql';
import {
  computePirScore,
  computePirTypeMax,
  extractPirReferencedIds,
  keepCurrentPirExplanations,
  parsePir,
  replacePirExplanations,
  serializePir,
} from '../../../src/modules/pir/pir-utils';
import type { BasicStoreEntityPir, ParsedPir, PirCriterion, PirExplanation } from '../../../src/modules/pir/pir-types';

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
  scoring_rule_ids: [],
  dependencies: elementIds.map((elementId) => ({ element_id: elementId })),
});

describe('Pir utilities: computePirScore()', () => {
  const pir = {
    pir_criteria: [
      { id: 'criterion-A', weight: 1, subject_types: ['Malware'], scoring_rules: [] },
      { id: 'criterion-B', weight: 3, subject_types: ['Malware'], scoring_rules: [] },
    ],
  } as unknown as ParsedPir;

  it('counts each criterion once by id', () => {
    const explanations = [
      buildExplanation('criterion-A', [relationshipId1]),
      buildExplanation('criterion-A', [relationshipId2]),
    ];
    expect(computePirScore(pir, 'Malware', explanations)).toEqual(25);
  });

  it('is 0 without explanations', () => {
    expect(computePirScore(pir, 'Malware', [])).toEqual(0);
  });

  it('sums the weights of the distinct criteria and rounds the result', () => {
    expect(computePirScore(pir, 'Malware', [buildExplanation('criterion-B', [relationshipId1])])).toEqual(75);
    expect(computePirScore(pir, 'Malware', [
      buildExplanation('criterion-A', [relationshipId1]),
      buildExplanation('criterion-B', [relationshipId1]),
    ])).toEqual(100);
  });

  it('ignores explanations of unknown criteria', () => {
    expect(computePirScore(pir, 'Malware', [buildExplanation('criterion-unknown', [relationshipId1])])).toEqual(0);
  });
});

// The TAS-1478 US.5 example: A (50, Intrusion-Set and Malware, +20 for an Intrusion-Set) and B (50, -60 for any type).
describe('Pir utilities: scoring rules and the maximum per entity type', () => {
  const property = { kind: 'property', filters: '{"mode":"and","filters":[],"filterGroups":[]}' };
  const criteria = [
    {
      id: 'criterion-A',
      name: 'A',
      weight: 50,
      subject_types: ['Intrusion-Set', 'Malware'],
      mode: 'and',
      rules: [],
      scoring_rules: [{ id: 'rule-plus-20', points: 20, applies_to_type: 'Intrusion-Set', condition: property }],
    },
    {
      id: 'criterion-B',
      name: 'B',
      weight: 50,
      subject_types: ['Intrusion-Set', 'Malware'],
      mode: 'and',
      rules: [],
      scoring_rules: [{ id: 'rule-minus-60', points: -60, applies_to_type: null, condition: property }],
    },
  ] as unknown as PirCriterion[];
  const pir = { pir_criteria: criteria } as unknown as BasicStoreEntityPir;
  const explain = (criterionId: string, scoringRuleIds: string[]): PirExplanation => ({
    ...buildExplanation(criterionId, [relationshipId1]),
    scoring_rule_ids: scoringRuleIds,
  });

  it('adds the positive points of the rules applying to the type to the weights of the criteria flagging it', () => {
    expect(computePirTypeMax(criteria, 'Intrusion-Set')).toEqual(120);
    expect(computePirTypeMax(criteria, 'Malware')).toEqual(100);
  });

  it('is 0 for a type flagged by no criterion', () => {
    expect(computePirTypeMax(criteria, 'Campaign')).toEqual(0);
    expect(computePirScore(pir, 'Campaign', [explain('criterion-A', [])])).toEqual(0);
  });

  it('scores an Intrusion-Set matching A with its +20 out of 120', () => {
    expect(computePirScore(pir, 'Intrusion-Set', [explain('criterion-A', ['rule-plus-20'])])).toEqual(58);
  });

  it('scores an Intrusion-Set matching A with its +20 and B at 100', () => {
    expect(computePirScore(pir, 'Intrusion-Set', [explain('criterion-A', ['rule-plus-20']), explain('criterion-B', [])])).toEqual(100);
  });

  it('scores a Malware matching A and B at 100', () => {
    expect(computePirScore(pir, 'Malware', [explain('criterion-A', []), explain('criterion-B', [])])).toEqual(100);
  });

  it('never goes below 0: a Malware matching B with its -60 scores 0', () => {
    expect(computePirScore(pir, 'Malware', [explain('criterion-B', ['rule-minus-60'])])).toEqual(0);
  });

  it('ignores a scoring rule applying to another type, or no longer on its criterion', () => {
    expect(computePirScore(pir, 'Malware', [explain('criterion-A', ['rule-plus-20'])])).toEqual(50);
    expect(computePirScore(pir, 'Intrusion-Set', [explain('criterion-A', ['rule-removed'])])).toEqual(42);
  });

  it('counts a scoring rule once per entity', () => {
    expect(computePirScore(pir, 'Intrusion-Set', [
      explain('criterion-A', ['rule-plus-20', 'rule-plus-20']),
      explain('criterion-A', ['rule-plus-20']),
    ])).toEqual(58);
  });

  it('reads explanations stored before scoring rules existed', () => {
    const legacy = { criterion: { id: 'criterion-A' }, dependencies: [] } as unknown as PirExplanation;
    expect(computePirScore(pir, 'Malware', [legacy])).toEqual(50);
  });

  it('gives the score of the weights only for a PIR without scoring rules', () => {
    const plain = {
      pir_criteria: ['A', 'B', 'C'].map((id) => ({ id, weight: 1, subject_types: ['Malware'], scoring_rules: [] })),
    } as unknown as ParsedPir;
    expect(computePirScore(plain, 'Malware', [explain('A', []), explain('B', [])])).toEqual(67);
  });

  it('matches the subject types as the engine does, abstract types included', () => {
    const abstract = [{ ...criteria[0], subject_types: ['Stix-Domain-Object'] }] as PirCriterion[];
    expect(computePirTypeMax(abstract, 'Intrusion-Set')).toEqual(70);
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
    pir_rescan_days: 30,
    pir_filters: buildFilters('pir-filter-id'),
    pir_criteria: [
      {
        weight: 2,
        subject_types: ['Malware'],
        mode: FilterMode.And,
        rules: [
          { kind: 'entity', filters: buildFilters('entity-id') },
          { kind: 'relationship', subject_side: 'from', filters: buildFilters('relationship-id') },
        ],
      },
      {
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

  it('serializePir defaults the Pir type to THREAT_LANDSCAPE and keeps a given one', () => {
    expect(serializePir(pirInput).pir_type).toEqual('THREAT_LANDSCAPE');
    expect(serializePir({ ...pirInput, pir_type: 'THREAT_ORIGIN' } as PirAddInput).pir_type).toEqual('THREAT_ORIGIN');
  });

  it('parsePir parses each rule filters back into a FilterGroup', () => {
    const serialized = serializePir(pirInput);
    const parsed = parsePir(serialized as unknown as BasicStoreEntityPir);
    expect(parsed.pir_filters).toEqual(pirInput.pir_filters);
    expect(parsed.pir_criteria.map((criterion) => criterion.rules.map((rule) => rule.filters)))
      .toEqual(pirInput.pir_criteria.map((criterion) => criterion.rules.map((rule) => rule.filters)));
    expect(parsed.pir_criteria[0]).toMatchObject({ weight: 2, subject_types: ['Malware'], mode: 'and' });
    expect(parsed.pir_criteria[0].rules[1].subject_side).toEqual('from');
  });
});

describe('Pir utilities: serializePir() and parsePir() with names and scoring rules', () => {
  const propertyFilters = {
    mode: FilterMode.And,
    filterGroups: [],
    filters: [{ key: ['malware_types'], values: ['ransomware'] }],
  };
  const ruleFilters = {
    mode: FilterMode.And,
    filterGroups: [],
    filters: [{ key: ['entity_type'], values: ['Malware'] }],
  };
  const pirInput = {
    name: 'PIR',
    pir_rescan_days: 30,
    pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [] },
    pir_criteria: [
      {
        id: 'c1',
        name: 'Ransomware targeting us',
        weight: 2,
        subject_types: ['Malware'],
        mode: FilterMode.And,
        rules: [{ name: 'Is a malware', kind: 'entity', filters: ruleFilters }],
        scoring_rules: [
          { id: 's1', points: 5, applies_to_type: 'Malware', condition: { kind: 'property', filters: propertyFilters } },
          {
            points: 3,
            condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['target-1'] },
          },
          {
            points: -2,
            condition: {
              kind: 'path',
              relationship_type: 'uses',
              direction: 'to',
              intermediate_type: 'Intrusion-Set',
              second_relationship_type: 'targets',
              target_ids: ['target-2'],
            },
          },
        ],
      },
      {
        weight: 1,
        subject_types: ['Intrusion-Set'],
        mode: FilterMode.Or,
        rules: [{ kind: 'entity', filters: ruleFilters }],
      },
    ],
  } as unknown as PirAddInput;

  it('serializePir keeps a criterion id given in the input and generates one otherwise', () => {
    const [first, second] = serializePir(pirInput).pir_criteria;
    expect(first.id).toEqual('c1');
    expect(second.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  });

  it('serializePir keeps the names of criteria and rules, the criterion name defaulting to an empty string', () => {
    const [first, second] = serializePir(pirInput).pir_criteria;
    expect(first.name).toEqual('Ransomware targeting us');
    expect(first.rules[0]).toEqual({ name: 'Is a malware', kind: 'entity', filters: JSON.stringify(ruleFilters) });
    expect(second.name).toEqual('');
    expect(second.rules[0]).toEqual({ kind: 'entity', filters: JSON.stringify(ruleFilters) });
  });

  it('serializePir keeps a scoring rule id given in the input, generates one otherwise and stringifies property filters', () => {
    const [first, second] = serializePir(pirInput).pir_criteria;
    const [property, link, path] = first.scoring_rules;
    expect(property).toEqual({
      id: 's1',
      points: 5,
      applies_to_type: 'Malware',
      condition: { kind: 'property', filters: JSON.stringify(propertyFilters) },
    });
    expect(link.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(link).toMatchObject({
      points: 3,
      applies_to_type: null,
      condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['target-1'] },
    });
    expect(path.condition).toEqual({
      kind: 'path',
      relationship_type: 'uses',
      direction: 'to',
      intermediate_type: 'Intrusion-Set',
      second_relationship_type: 'targets',
      target_ids: ['target-2'],
    });
    expect(second.scoring_rules).toEqual([]);
  });

  it('parsePir parses property filters back and defaults name and scoring rules on stored criteria without them', () => {
    const parsed = parsePir(serializePir(pirInput) as unknown as BasicStoreEntityPir);
    expect(parsed.pir_criteria[0].scoring_rules[0].condition).toEqual({ kind: 'property', filters: propertyFilters });
    expect(parsed.pir_criteria[0].scoring_rules[1].condition.kind).toEqual('link');

    const stored = {
      ...serializePir(pirInput),
      pir_criteria: [{ id: 'old', weight: 1, subject_types: ['Malware'], mode: 'and', rules: [{ kind: 'entity', filters: JSON.stringify(ruleFilters) }] }],
    } as unknown as BasicStoreEntityPir;
    const [old] = parsePir(stored).pir_criteria;
    expect(old.name).toEqual('');
    expect(old.scoring_rules).toEqual([]);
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
      weight: 1,
      subject_types: ['Malware'],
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

describe('Pir utilities: keepCurrentPirExplanations()', () => {
  const pir = {
    pir_criteria: [{ id: 'criterion-A', weight: 1, subject_types: ['Malware'], scoring_rules: [{ id: 'rule-kept', points: 1, applies_to_type: null }] }],
  } as unknown as BasicStoreEntityPir;

  it('drops the criteria and scoring rules no longer on the PIR', () => {
    const explanations = [
      { ...buildExplanation('criterion-A', [relationshipId1]), scoring_rule_ids: ['rule-kept', 'rule-gone'] },
      buildExplanation('criterion-gone', [relationshipId2]),
    ];
    expect(keepCurrentPirExplanations(pir, explanations)).toEqual([
      { ...buildExplanation('criterion-A', [relationshipId1]), scoring_rule_ids: ['rule-kept'] },
    ]);
  });

  it('keeps an explanation stored before scoring rules existed as it is', () => {
    const legacy = { criterion: { id: 'criterion-A' }, dependencies: [] } as unknown as PirExplanation;
    expect(keepCurrentPirExplanations(pir, [legacy])).toEqual([legacy]);
  });
});
