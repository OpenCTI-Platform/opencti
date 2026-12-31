import { describe, expect, it } from 'vitest';
import { FilterMode } from '../../../../../src/generated/graphql';
import { planPirScan } from '../../../../../src/modules/pir/rescan/pir-rescan-plan';
import { buildAndFilterGroup, buildCriterion, buildFilterGroup, buildPir, buildRule } from '../engine/pir-engine-fixtures';

const IDS_ONLY = buildAndFilterGroup([
  ['ids', ['malware-1']],
  ['entity_type', ['Malware']],
]);
const MALWARE_TYPES = buildFilterGroup('malware_types', ['ransomware']);
const SECTOR_LABEL = buildFilterGroup('objectLabel', ['finance']);
const CONTAINER_FILTERS = buildFilterGroup('objects', ['x']);
const RELATIONSHIP_FILTERS = buildFilterGroup('relationship_type', ['uses']);

/**
 * Build the flagged step of a plan.
 *
 * @param criterionIds The criteria of the step.
 * @returns The step.
 */
const flagged = (...criterionIds: string[]) => ({ kind: 'flagged', criterionIds });

describe('planPirScan()', () => {
  it('plans one entity step for an AND criterion with an ids-only rule and a container rule', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [
        buildRule('entity', IDS_ONLY),
        buildRule('container', CONTAINER_FILTERS),
      ]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'entity',
        entityTypesToFlag: ['Malware'],
        filters: { mode: FilterMode.And, filters: [], filterGroups: [IDS_ONLY] },
        criterionIds: ['c1'],
      },
      flagged('c1'),
    ]);
  });

  it('plans one entity step for an AND criterion with an entity rule and a relationship rule', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [
        buildRule('entity', MALWARE_TYPES),
        buildRule('relationship', RELATIONSHIP_FILTERS, 'from'),
      ]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'entity',
        entityTypesToFlag: ['Malware'],
        filters: { mode: FilterMode.And, filters: [], filterGroups: [MALWARE_TYPES] },
        criterionIds: ['c1'],
      },
      flagged('c1'),
    ]);
  });

  it('ANDs the filters of the two entity rules of an AND criterion', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [
        buildRule('entity', MALWARE_TYPES),
        buildRule('entity', SECTOR_LABEL),
      ]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'entity',
        entityTypesToFlag: ['Malware'],
        filters: {
          mode: FilterMode.And,
          filters: [],
          filterGroups: [MALWARE_TYPES, SECTOR_LABEL],
        },
        criterionIds: ['c1'],
      },
      flagged('c1'),
    ]);
  });

  it('ORs the filters of an OR criterion made only of entity rules', () => {
    const pir = buildPir([
      buildCriterion('c1', 'or', ['Malware', 'Intrusion-Set'], [
        buildRule('entity', MALWARE_TYPES),
        buildRule('entity', SECTOR_LABEL),
      ]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'entity',
        entityTypesToFlag: ['Malware', 'Intrusion-Set'],
        filters: {
          mode: FilterMode.Or,
          filters: [],
          filterGroups: [MALWARE_TYPES, SECTOR_LABEL],
        },
        criterionIds: ['c1'],
      },
      flagged('c1'),
    ]);
  });

  it('sweeps an OR criterion mixing an entity rule and a relationship rule', () => {
    const pir = buildPir([
      buildCriterion('c1', 'or', ['Malware'], [
        buildRule('entity', MALWARE_TYPES),
        buildRule('relationship', RELATIONSHIP_FILTERS, 'from'),
      ]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'sweep',
        entityTypesToFlag: ['Malware'],
        criterionIds: ['c1'],
      },
    ]);
  });

  it('sweeps an AND criterion without entity rule', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [
        buildRule('relationship', RELATIONSHIP_FILTERS, 'from'),
        buildRule('container', CONTAINER_FILTERS),
      ]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'sweep',
        entityTypesToFlag: ['Malware'],
        criterionIds: ['c1'],
      },
    ]);
  });

  it('groups relationship-only criteria in one sweep step with the union of their types', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [buildRule('relationship', RELATIONSHIP_FILTERS, 'from')]),
      buildCriterion('c2', 'and', ['Intrusion-Set', 'Malware'], [buildRule('relationship', RELATIONSHIP_FILTERS, 'from')]),
    ]);

    expect(planPirScan(pir)).toEqual([
      {
        kind: 'sweep',
        entityTypesToFlag: ['Malware', 'Intrusion-Set'],
        criterionIds: ['c1', 'c2'],
      },
    ]);
  });

  it('plans the entity steps in criterion order, then the sweep step last', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [buildRule('relationship', RELATIONSHIP_FILTERS, 'from')]),
      buildCriterion('c2', 'and', ['Malware'], [buildRule('entity', MALWARE_TYPES)]),
      buildCriterion('c3', 'and', ['Intrusion-Set'], [buildRule('container', CONTAINER_FILTERS)]),
      buildCriterion('c4', 'and', ['Sector'], [buildRule('entity', SECTOR_LABEL)]),
    ]);

    const steps = planPirScan(pir);

    expect(steps.map((step) => step.kind)).toEqual(['entity', 'entity', 'sweep', 'flagged']);
    expect(steps.map((step) => step.criterionIds)).toEqual([['c2'], ['c4'], ['c1', 'c3'], ['c2', 'c4']]);
    expect((steps[2] as { entityTypesToFlag: string[] }).entityTypesToFlag).toEqual(['Malware', 'Intrusion-Set']);
  });

  it('plans no sweep step when every criterion has an entity driver', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [buildRule('entity', MALWARE_TYPES)]),
      buildCriterion('c2', 'and', ['Sector'], [buildRule('entity', SECTOR_LABEL)]),
    ]);

    expect(planPirScan(pir).some((step) => step.kind === 'sweep')).toBe(false);
  });

  it('plans nothing for a PIR without criterion', () => {
    expect(planPirScan(buildPir([]))).toEqual([]);
  });

  it('ends with the flagged step, with the criteria of the entity steps, when every criterion has an entity driver', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [buildRule('entity', MALWARE_TYPES)]),
      buildCriterion('c2', 'and', ['Sector'], [buildRule('entity', SECTOR_LABEL)]),
    ]);

    expect(planPirScan(pir).at(-1)).toEqual(flagged('c1', 'c2'));
  });

  it('leaves the sweep criteria out of the flagged step', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [buildRule('relationship', RELATIONSHIP_FILTERS, 'from')]),
      buildCriterion('c2', 'and', ['Malware'], [buildRule('entity', MALWARE_TYPES)]),
    ]);

    expect(planPirScan(pir).at(-1)).toEqual(flagged('c2'));
  });

  it('is deterministic for a given PIR', () => {
    const pir = buildPir([
      buildCriterion('c1', 'and', ['Malware'], [buildRule('entity', MALWARE_TYPES)]),
      buildCriterion('c2', 'and', ['Malware'], [buildRule('relationship', RELATIONSHIP_FILTERS, 'from')]),
    ]);

    expect(planPirScan(pir)).toEqual(planPirScan(pir));
  });
});
