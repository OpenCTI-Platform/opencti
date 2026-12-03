import { describe, it, expect } from 'vitest';
import { FilterMode, type PirAddInput, PirType } from '../../../src/generated/graphql';
import { arePirExplanationsEqual, diffPirExplanations, parsePir, serializePir, updatePirExplanationsArray } from '../../../src/modules/pir/pir-utils';
import type { BasicStoreEntityPir } from '../../../src/modules/pir/pir-types';

const relationshipId1 = '95ee60cf-8aa8-4cd5-8c7d-11e76798d04e';
const relationshipId2 = '69e78b70-97c5-4db0-859d-2221f8e87fe9';
const relationshipId3 = 'ab143b66-5c8c-4584-b378-a00e03fccd8c';
const relationshipId4 = '69e78b70-97c5-4db0-859d-2221f8e87fe9';
const criterion1 = { id: 'criterion-1' };
const criterion2 = { id: 'criterion-2' };
const criterion3 = { id: 'criterion-3' };
const criterion4 = { id: 'criterion-4' };

describe('Pir utilities: arePirExplanationsEqual()', () => {
  it('should return false if not the same criterion', () => {
    expect(arePirExplanationsEqual(
      {
        dependencies: [{ element_id: relationshipId1 }],
        criterion: criterion1,
      },
      {
        dependencies: [{ element_id: relationshipId1 }],
        criterion: criterion2,
      },
    )).toEqual(false);
  });

  it('should return false if not the same array of dependencies', () => {
    expect(arePirExplanationsEqual(
      {
        dependencies: [{ element_id: relationshipId1 }],
        criterion: criterion1,
      },
      {
        dependencies: [{ element_id: relationshipId2 }],
        criterion: criterion1,
      },
    )).toEqual(false);
    expect(arePirExplanationsEqual(
      {
        dependencies: [{ element_id: relationshipId1 }],
        criterion: criterion1,
      },
      {
        dependencies: [{ element_id: relationshipId1, author_id: 'author1_id' }],
        criterion: criterion1,
      },
    )).toEqual(false);
    expect(arePirExplanationsEqual(
      {
        dependencies: [{ element_id: relationshipId1, author_id: 'author1_id' }],
        criterion: criterion1,
      },
      {
        dependencies: [{ element_id: relationshipId1, author_id: 'author2_id' }],
        criterion: criterion1,
      },
    )).toEqual(false);
  });

  it('should return true if same explanation', () => {
    expect(arePirExplanationsEqual(
      {
        dependencies: [
          { element_id: relationshipId1, author_id: 'author1_id' },
          { element_id: relationshipId2 },
        ],
        criterion: criterion1,
      },
      {
        dependencies: [
          { element_id: relationshipId1, author_id: 'author1_id' },
          { element_id: relationshipId2 },
        ],
        criterion: criterion1,
      },
    )).toEqual(true);
  });
});

describe('Pir utilities: diffPirExplanations()', () => {
  const baseExplanations = [
    {
      dependencies: [
        { element_id: relationshipId1 },
        { element_id: relationshipId1 },
      ],
      criterion: criterion1,
    },
    {
      dependencies: [
        { element_id: relationshipId2 },
        { element_id: relationshipId2 },
      ],
      criterion: criterion2,
    },
  ];

  it('should return an empty array if given an empty array', () => {
    expect(diffPirExplanations([], baseExplanations)).toEqual([]);
  });

  it('should return an empty array if all the same', () => {
    expect(diffPirExplanations(baseExplanations, baseExplanations)).toEqual([]);
  });

  it('should return same array if base is empty', () => {
    expect(diffPirExplanations([
      {
        dependencies: [
          { element_id: relationshipId1 },
          { element_id: relationshipId1 },
        ],
        criterion: criterion1,
      },
      {
        dependencies: [
          { element_id: relationshipId2 },
          { element_id: relationshipId2 },
        ],
        criterion: criterion2,
      },
    ], [])).toEqual([
      {
        dependencies: [
          { element_id: relationshipId1 },
          { element_id: relationshipId1 },
        ],
        criterion: criterion1,
      },
      {
        dependencies: [
          { element_id: relationshipId2 },
          { element_id: relationshipId2 },
        ],
        criterion: criterion2,
      },
    ]);
  });

  it('should return same array if all different from base', () => {
    expect(diffPirExplanations([
      {
        dependencies: [
          { element_id: relationshipId3 },
          { element_id: relationshipId3 },
        ],
        criterion: criterion3,
      },
      {
        dependencies: [
          { element_id: relationshipId4 },
          { element_id: relationshipId4 },
        ],
        criterion: criterion4,
      },
    ], baseExplanations)).toEqual([
      {
        dependencies: [
          { element_id: relationshipId3 },
          { element_id: relationshipId3 },
        ],
        criterion: criterion3,
      },
      {
        dependencies: [
          { element_id: relationshipId4 },
          { element_id: relationshipId4 },
        ],
        criterion: criterion4,
      },
    ]);
  });

  it('should return diff array if some are different', () => {
    expect(diffPirExplanations([
      {
        dependencies: [
          { element_id: relationshipId2 },
          { element_id: relationshipId2 },
        ],
        criterion: criterion2,
      },
      {
        dependencies: [
          { element_id: relationshipId4 },
          { element_id: relationshipId4 },
        ],
        criterion: criterion4,
      },
    ], baseExplanations)).toEqual([
      {
        dependencies: [
          { element_id: relationshipId4 },
          { element_id: relationshipId4 },
        ],
        criterion: criterion4,
      },
    ]);
  });
});

describe('Pir utilities: updatePirExplanationsArray()', () => {
  const pirExplanations = [
    {
      dependencies: [
        { element_id: relationshipId1 },
      ],
      criterion: criterion1,
    },
  ];

  it('should add the new explanations concerning other relationships', () => {
    const newExplanations = [
      {
        dependencies: [
          { element_id: relationshipId2 },
        ],
        criterion: criterion2,
      },
    ];
    const result = updatePirExplanationsArray(pirExplanations, newExplanations);
    expect(result.length).toEqual(2);
    expect(result).toEqual(pirExplanations.concat(newExplanations));
  });

  it('should add the new information concerning a relationship already in the dependencies', () => {
    const newExplanations = [
      {
        dependencies: [
          { element_id: relationshipId1, author_id: 'author1_id' },
        ],
        criterion: criterion2,
      },
    ];
    const result = updatePirExplanationsArray(pirExplanations, newExplanations);
    expect(result.length).toEqual(1);
    expect(result).toEqual(newExplanations);
  });

  it('should update a complex array of pir explanations', () => {
    const newExplanations = [
      {
        dependencies: [
          { element_id: relationshipId1, author_id: 'author1_id' },
        ],
        criterion: criterion2,
      },
      {
        dependencies: [
          { element_id: relationshipId2, author_id: 'author2_id' },
        ],
        criterion: criterion2,
      },
    ];
    const result = updatePirExplanationsArray(pirExplanations, newExplanations);
    expect(result.length).toEqual(2);
    expect(result).toEqual(newExplanations);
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
