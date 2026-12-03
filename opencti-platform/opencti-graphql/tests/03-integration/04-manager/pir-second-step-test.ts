import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Operation } from 'fast-json-patch';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { convertStoreToStix_2_1 } from '../../../src/database/stix-2-1-converter';
import { resetCacheForEntity } from '../../../src/database/cache';
import { stixDomainObjectAddRelation, stixDomainObjectDeleteRelation } from '../../../src/domain/stixDomainObject';
import { deletePir, pirAdd, pirFlagElement, pirUnflagElement } from '../../../src/modules/pir/pir-domain';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { type FilterGroup, FilterMode, FilterOperator, type PirCriterionInput, PirRuleKind, PirSubjectSide, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_LOCATION_REGION, ENTITY_TYPE_THREAT_ACTOR_GROUP } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_SOFTWARE } from '../../../src/schema/stixCyberObservable';
import { RELATION_OBJECT } from '../../../src/schema/stixRefRelationship';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR, type ParsedPir } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation, StoreObject } from '../../../src/types/store';
import type { DataEvent, SseEvent } from '../../../src/types/event';
import type { StixObject } from '../../../src/types/stix-2-1-common';
import { newPirEngineMetrics, type PirEngineMetrics } from '../../../src/modules/pir/engine/pir-engine-metrics';
import { evaluatePirBatch, type PirDecision, toPirFlagElementInput, toPirUnflagElementInput } from '../../../src/modules/pir/engine/pir-engine';

const PREFIX = 'pir-second-step';

type FilterSpec = [string, unknown[], FilterOperator?];

/**
 * Build a filter group whose filters are combined with a mode, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @param mode How the filters combine.
 * @returns A filter group.
 */
const buildFilters = (filters: FilterSpec[], mode = FilterMode.And): FilterGroup => ({
  mode,
  filterGroups: [],
  filters: filters.map(([key, values, operator]) => ({
    key: [key],
    values: values as string[],
    operator: operator ?? FilterOperator.Eq,
    mode: FilterMode.Or,
  })),
});

/**
 * Build a regardingOf filter.
 *
 * @param relationshipType The relationship type.
 * @param ids The ids of the related entities, none for any entity.
 * @param operator The operator of the filter.
 * @returns The filter, as [key, values, operator].
 */
const regardingOf = (relationshipType: string, ids: string[], operator = FilterOperator.Eq): FilterSpec => [
  'regardingOf',
  [
    {
      key: 'relationship_type',
      values: [relationshipType],
    },
    ...(ids.length > 0
      ? [{
          key: 'id',
          values: ids,
        }]
      : []),
  ],
  operator,
];

/**
 * Build a criterion on vulnerabilities with one relationship rule "targets", the vulnerability being the target.
 *
 * @param name The name of the criterion.
 * @param dynamicKey The dynamic filter of the rule: dynamicFrom reads the source (the other end), dynamicTo the
 * vulnerability itself.
 * @param dynamicFilters The filters of the dynamic group.
 * @returns The criterion input.
 */
const buildTargetsCriterion = (
  name: string,
  dynamicKey: 'dynamicFrom' | 'dynamicTo',
  dynamicFilters: FilterSpec[],
): PirCriterionInput => ({
  name: `${PREFIX} ${name} criterion`,
  weight: 1,
  subject_types: [ENTITY_TYPE_VULNERABILITY],
  mode: FilterMode.And,
  rules: [{
    kind: PirRuleKind.Relationship,
    subject_side: PirSubjectSide.To,
    filters: buildFilters([
      ['entity_type', ['targets']],
      [dynamicKey, [buildFilters(dynamicFilters)]],
    ]),
  }],
});

/**
 * Build a criterion on vulnerabilities with one entity rule "related by targets to an entity matching the dynamic
 * filters": the entity-rule form of a relationship rule reading the other end, refused at creation.
 *
 * @param dynamicFilters The filters of the dynamic group, on the related entity.
 * @returns The criterion input.
 */
const buildRegardingOfCriterion = (dynamicFilters: FilterSpec[]): PirCriterionInput => ({
  name: `${PREFIX} regardingOf criterion`,
  weight: 1,
  subject_types: [ENTITY_TYPE_VULNERABILITY],
  mode: FilterMode.And,
  rules: [{
    kind: PirRuleKind.Entity,
    filters: buildFilters([
      ['dynamicRegardingOf', [
        {
          key: 'relationship_type',
          values: ['targets'],
        },
        {
          key: 'dynamic',
          values: [buildFilters(dynamicFilters)],
        },
      ]],
    ]),
  }],
});

/**
 * Load an element and build its STIX payload with the platform converter.
 *
 * @param id The internal id of the element.
 * @returns The STIX payload of the element.
 */
const loadStix = async (id: string): Promise<StixObject> => {
  const instance = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, id);

  return convertStoreToStix_2_1(instance as StoreObject);
};

/**
 * Wrap a STIX payload into a stream event.
 *
 * @param type The event type.
 * @param stix The payload.
 * @param context The context of an update event (patch and reverse patch).
 * @returns The stream event.
 */
const toEvent = (
  type: 'create' | 'update' | 'delete',
  stix: StixObject,
  context?: { patch: Operation[]; reverse_patch: Operation[] },
): SseEvent<DataEvent> => ({
  id: `${Date.now()}-0`,
  event: type,
  data: {
    version: '4',
    scope: 'external',
    type,
    origin: {},
    message: 'test',
    data: stix,
    ...(context ? { context } : {}),
  },
} as unknown as SseEvent<DataEvent>);

/**
 * Evaluate a batch of events for a PIR, with fresh metrics.
 *
 * @param pir The PIR.
 * @param events The events of the batch.
 * @returns The decisions and the metrics of the batch.
 */
const evaluate = async (pir: ParsedPir, events: SseEvent<DataEvent>[]) => {
  const metrics: PirEngineMetrics = newPirEngineMetrics(pir.id);
  const decisions = await evaluatePirBatch(testContext, pir, events, metrics);

  return {
    decisions,
    metrics,
  };
};

/**
 * Apply decisions as the worker does, through the flag and unflag mutations.
 *
 * @param pir The PIR.
 * @param decisions The decisions of a batch.
 */
const applyDecisions = async (pir: ParsedPir, decisions: PirDecision[]) => {
  for (const decision of decisions) {
    if (decision.flag.length > 0) {
      await pirFlagElement(testContext, PIR_MANAGER_USER, pir.id, toPirFlagElementInput(decision));
    }
    if (decision.unflagCriterionIds.length > 0) {
      await pirUnflagElement(testContext, PIR_MANAGER_USER, pir.id, toPirUnflagElementInput(decision));
    }
  }
};

describe('Pir engine: second step of relationship rules', () => {
  const storedPirs: BasicStoreEntityPir[] = [];

  let a: BasicStoreEntity;
  let v: BasicStoreEntity;
  let europe: BasicStoreEntity;
  let asia: BasicStoreEntity;
  let s: BasicStoreEntity;
  let r: BasicStoreEntity;
  let r2: BasicStoreEntity;
  let aTargetsV: BasicStoreRelation;

  let pirEurope: ParsedPir;
  let pirNotEurope: ParsedPir;
  let pirAnyTargets: ParsedPir;
  let pirSubject: ParsedPir;
  let pirContainer: ParsedPir;
  let pirSubjectContainer: ParsedPir;

  /**
   * Create a stored PIR with one criterion, cleaned up after the tests.
   *
   * @param name The name of the PIR.
   * @param criterion The criterion of the PIR.
   * @returns The parsed PIR.
   */
  const addPir = async (name: string, criterion: PirCriterionInput): Promise<ParsedPir> => {
    const stored = await pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} ${name}`,
        pir_type: PirType.ThreatCustom,
        pir_rescan_days: 0,
        pir_filters: buildFilters([]),
        pir_criteria: [criterion],
      },
    ) as BasicStoreEntityPir;
    storedPirs.push(stored);

    return parsePir(stored);
  };

  /**
   * Create a relationship as the admin.
   *
   * @param from The source entity.
   * @param relationshipType The relationship type.
   * @param to The target entity.
   * @returns The relationship.
   */
  const relate = (from: BasicStoreEntity, relationshipType: string, to: BasicStoreEntity): Promise<BasicStoreRelation> => createRelation(
    testContext,
    ADMIN_USER,
    {
      fromId: from.id,
      toId: to.id,
      relationship_type: relationshipType,
    },
  );

  /**
   * Delete a relationship and build its delete event from its payload before the deletion.
   *
   * @param relationship The relationship.
   * @returns The delete event.
   */
  const deleteRelationship = async (relationship: BasicStoreRelation) => {
    const stix = await loadStix(relationship.id);
    await deleteElementById(testContext, ADMIN_USER, relationship.id, relationship.entity_type);

    return toEvent('delete', stix);
  };

  /**
   * Add an object to a container, and build the update event of the container with its patches.
   *
   * @param container The container.
   * @param object The object added.
   * @returns The update event of the container.
   */
  const addToContainer = async (container: BasicStoreEntity, object: BasicStoreEntity) => {
    await stixDomainObjectAddRelation(
      testContext,
      ADMIN_USER,
      container.id,
      {
        toId: object.id,
        relationship_type: RELATION_OBJECT,
      },
    );
    const stix = await loadStix(container.id);
    const index = (stix.object_refs ?? []).indexOf(object.standard_id);

    return toEvent(
      'update',
      stix,
      {
        patch: [{
          op: 'add',
          path: `/object_refs/${index}`,
          value: object.standard_id,
        }],
        reverse_patch: [{
          op: 'remove',
          path: `/object_refs/${index}`,
        }],
      },
    );
  };

  /**
   * Remove an object from a container, and build the update event of the container with its patches.
   *
   * @param container The container.
   * @param object The object removed.
   * @returns The update event of the container.
   */
  const removeFromContainer = async (container: BasicStoreEntity, object: BasicStoreEntity) => {
    const previous = await loadStix(container.id);
    const index = (previous.object_refs ?? []).indexOf(object.standard_id);
    await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, container.id, object.id, RELATION_OBJECT);
    const stix = await loadStix(container.id);

    return toEvent(
      'update',
      stix,
      {
        patch: [{
          op: 'remove',
          path: `/object_refs/${index}`,
        }],
        reverse_patch: [{
          op: 'add',
          path: `/object_refs/${index}`,
          value: object.standard_id,
        }],
      },
    );
  };

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    a = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A` }, ENTITY_TYPE_THREAT_ACTOR_GROUP);
    v = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} V` }, ENTITY_TYPE_VULNERABILITY);
    europe = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Europe` }, ENTITY_TYPE_LOCATION_REGION);
    asia = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Asia` }, ENTITY_TYPE_LOCATION_REGION);
    s = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} S` }, ENTITY_SOFTWARE);
    r = await createEntity(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} R`,
        published: '2026-11-30T00:00:00.000Z',
        report_types: ['threat-report'],
        objects: [europe.id],
      },
      ENTITY_TYPE_CONTAINER_REPORT,
    );
    r2 = await createEntity(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} R2`,
        published: '2026-11-30T00:00:00.000Z',
        report_types: ['threat-report'],
        objects: [europe.id],
      },
      ENTITY_TYPE_CONTAINER_REPORT,
    );
    aTargetsV = await relate(a, 'targets', v);

    const actorTargetsEurope: FilterSpec[] = [
      ['entity_type', [ENTITY_TYPE_THREAT_ACTOR_GROUP]],
      regardingOf('targets', [europe.id]),
    ];
    pirEurope = await addPir(
      'europe',
      buildTargetsCriterion(
        'europe',
        'dynamicFrom',
        actorTargetsEurope,
      ),
    );
    pirNotEurope = await addPir(
      'not europe',
      buildTargetsCriterion(
        'not europe',
        'dynamicFrom',
        [
          ['entity_type', [ENTITY_TYPE_THREAT_ACTOR_GROUP]],
          regardingOf('targets', [europe.id], FilterOperator.NotEq),
        ],
      ),
    );
    pirAnyTargets = await addPir(
      'any targets',
      buildTargetsCriterion(
        'any targets',
        'dynamicFrom',
        [
          ['entity_type', [ENTITY_TYPE_THREAT_ACTOR_GROUP]],
          regardingOf('targets', []),
        ],
      ),
    );
    pirSubject = await addPir(
      'subject',
      buildTargetsCriterion(
        'subject',
        'dynamicTo',
        [
          ['entity_type', [ENTITY_TYPE_VULNERABILITY]],
          regardingOf('has', [s.id]),
        ],
      ),
    );
    pirContainer = await addPir(
      'container',
      buildTargetsCriterion(
        'container',
        'dynamicFrom',
        [
          ['entity_type', [ENTITY_TYPE_THREAT_ACTOR_GROUP]],
          regardingOf(RELATION_OBJECT, [r.id]),
        ],
      ),
    );
    pirSubjectContainer = await addPir(
      'subject container',
      buildTargetsCriterion(
        'subject container',
        'dynamicTo',
        [
          ['entity_type', [ENTITY_TYPE_VULNERABILITY]],
          regardingOf(RELATION_OBJECT, [r2.id]),
        ],
      ),
    );
    // The flag mutations and the resolved filters read the PIRs from the cache.
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  afterAll(async () => {
    try {
      for (const storedPir of storedPirs) {
        await deletePir(testContext, ADMIN_USER, storedPir.id);
      }
      resetCacheForEntity(ENTITY_TYPE_PIR);
      // Deleting the entities deletes their relationships. Skipped when beforeAll failed before creating them.
      const created: [BasicStoreEntity | undefined, string][] = [
        [r, ENTITY_TYPE_CONTAINER_REPORT],
        [r2, ENTITY_TYPE_CONTAINER_REPORT],
        [a, ENTITY_TYPE_THREAT_ACTOR_GROUP],
        [v, ENTITY_TYPE_VULNERABILITY],
        [europe, ENTITY_TYPE_LOCATION_REGION],
        [asia, ENTITY_TYPE_LOCATION_REGION],
        [s, ENTITY_SOFTWARE],
      ];
      for (const [entity, type] of created) {
        if (entity) {
          await deleteElementById(testContext, ADMIN_USER, entity.id, type);
        }
      }
    } finally {
      vi.restoreAllMocks();
    }
  });

  it('creating "A targets Europe" flags V', async () => {
    const aTargetsEurope = await relate(a, 'targets', europe);
    const {
      decisions,
      metrics,
    } = await evaluate(pirEurope, [toEvent('create', await loadStix(aTargetsEurope.id))]);
    await deleteElementById(testContext, ADMIN_USER, aTargetsEurope.id, 'targets');

    expect(decisions).toEqual([{
      sourceId: v.id,
      flag: [{
        criterion: { id: pirEurope.pir_criteria[0].id },
        dependencies: [{
          element_id: aTargetsV.id,
          author_id: null,
        }],
      }],
      unflagCriterionIds: [],
    }]);
    expect(metrics.secondStepTriggers).toBe(1);
    expect(metrics.secondStepExpansions).toBe(1);
  });

  it('deleting "A targets Europe" unflags V', async () => {
    const [criterion] = pirEurope.pir_criteria;
    const aTargetsEurope = await relate(a, 'targets', europe);
    const { decisions: firstDecisions } = await evaluate(pirEurope, [toEvent('create', await loadStix(aTargetsEurope.id))]);
    expect(firstDecisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    await applyDecisions(pirEurope, firstDecisions);

    const {
      decisions,
      metrics,
    } = await evaluate(pirEurope, [await deleteRelationship(aTargetsEurope)]);

    expect(decisions).toEqual([{
      sourceId: v.id,
      flag: [],
      unflagCriterionIds: [criterion.id],
    }]);
    expect(metrics.secondStepTriggers).toBe(1);
    await applyDecisions(pirEurope, decisions);
  });

  it('"A targets Asia" re-checks nothing when the condition names Europe', async () => {
    const aTargetsAsia = await relate(a, 'targets', asia);
    const {
      decisions,
      metrics,
    } = await evaluate(pirEurope, [toEvent('create', await loadStix(aTargetsAsia.id))]);
    await deleteElementById(testContext, ADMIN_USER, aTargetsAsia.id, 'targets');

    expect(decisions).toEqual([]);
    expect(metrics.candidates).toBe(0);
    expect(metrics.secondStepTriggers).toBe(0);
    expect(metrics.secondStepExpansions).toBe(0);
  });

  it('two events touching A in one batch re-check V once', async () => {
    const aTargetsEurope = await relate(a, 'targets', europe);
    const events = [
      toEvent('create', await loadStix(aTargetsEurope.id)),
      toEvent('update', await loadStix(a.id)),
    ];
    const {
      decisions,
      metrics,
    } = await evaluate(pirEurope, events);
    await deleteElementById(testContext, ADMIN_USER, aTargetsEurope.id, 'targets');

    expect(decisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    expect(metrics.criteriaRechecked).toBe(1);
    // A is listed once: as the entity of the batch and as the changed other end of the relationship.
    expect(metrics.otherEndExpansions).toBe(1);
    expect(metrics.secondStepExpansions).toBe(1);
  });

  it('creating "A targets Europe" unflags V when the condition is negated', async () => {
    const [criterion] = pirNotEurope.pir_criteria;
    const { decisions: firstDecisions } = await evaluate(pirNotEurope, [toEvent('create', await loadStix(aTargetsV.id))]);
    expect(firstDecisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    await applyDecisions(pirNotEurope, firstDecisions);

    const aTargetsEurope = await relate(a, 'targets', europe);
    const { decisions } = await evaluate(pirNotEurope, [toEvent('create', await loadStix(aTargetsEurope.id))]);
    await deleteElementById(testContext, ADMIN_USER, aTargetsEurope.id, 'targets');

    expect(decisions).toEqual([{
      sourceId: v.id,
      flag: [],
      unflagCriterionIds: [criterion.id],
    }]);
    await applyDecisions(pirNotEurope, decisions);
  });

  it('a condition without ids re-checks V on any "targets" event of an actor', async () => {
    const aTargetsAsia = await relate(a, 'targets', asia);
    const {
      decisions,
      metrics,
    } = await evaluate(pirAnyTargets, [toEvent('create', await loadStix(aTargetsAsia.id))]);
    await deleteElementById(testContext, ADMIN_USER, aTargetsAsia.id, 'targets');

    expect(decisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    expect(decisions[0].flag.map((explanation) => explanation.criterion.id)).toEqual([pirAnyTargets.pir_criteria[0].id]);
    // Both ends are candidates, only A fits the types of the other end.
    expect(metrics.secondStepTriggers).toBe(1);
    expect(metrics.secondStepExpansions).toBeGreaterThanOrEqual(1);
  });

  it('subject side: "S has V" re-checks V and flags it', async () => {
    const [criterion] = pirSubject.pir_criteria;
    const sHasV = await relate(s, 'has', v);
    const { decisions } = await evaluate(pirSubject, [toEvent('create', await loadStix(sHasV.id))]);

    expect(decisions).toEqual([{
      sourceId: v.id,
      flag: [{
        criterion: { id: criterion.id },
        dependencies: [{
          element_id: aTargetsV.id,
          author_id: null,
        }],
      }],
      unflagCriterionIds: [],
    }]);
    await applyDecisions(pirSubject, decisions);

    const { decisions: deleteDecisions } = await evaluate(pirSubject, [await deleteRelationship(sHasV)]);
    expect(deleteDecisions).toEqual([{
      sourceId: v.id,
      flag: [],
      unflagCriterionIds: [criterion.id],
    }]);
    await applyDecisions(pirSubject, deleteDecisions);
  });

  it('container: R adding A to its objects flags V', async () => {
    const event = await addToContainer(r, a);
    const {
      decisions,
      metrics,
    } = await evaluate(pirContainer, [event]);
    await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, r.id, a.id, RELATION_OBJECT);

    expect(decisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    expect(decisions[0].flag.map((explanation) => explanation.criterion.id)).toEqual([pirContainer.pir_criteria[0].id]);
    expect(metrics.secondStepTriggers).toBe(1);
    expect(metrics.secondStepExpansions).toBe(1);
  });

  it('container: R removing A from its objects unflags V', async () => {
    const [criterion] = pirContainer.pir_criteria;
    const { decisions: firstDecisions } = await evaluate(pirContainer, [await addToContainer(r, a)]);
    expect(firstDecisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    await applyDecisions(pirContainer, firstDecisions);

    const {
      decisions,
      metrics,
    } = await evaluate(pirContainer, [await removeFromContainer(r, a)]);

    expect(decisions).toEqual([{
      sourceId: v.id,
      flag: [],
      unflagCriterionIds: [criterion.id],
    }]);
    expect(metrics.secondStepTriggers).toBe(1);
    expect(metrics.secondStepExpansions).toBe(1);
    await applyDecisions(pirContainer, decisions);
  });

  it('subject side container: R2 adding V to its objects flags V', async () => {
    const event = await addToContainer(r2, v);
    const { decisions } = await evaluate(pirSubjectContainer, [event]);
    await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, r2.id, v.id, RELATION_OBJECT);

    expect(decisions.map((decision) => decision.sourceId)).toEqual([v.id]);
    expect(decisions[0].flag.map((explanation) => explanation.criterion.id)).toEqual([pirSubjectContainer.pir_criteria[0].id]);
  });

  it('the entity-rule form of a relationship rule reading the other end is refused at creation', async () => {
    const criterion = buildRegardingOfCriterion([
      ['entity_type', [ENTITY_TYPE_THREAT_ACTOR_GROUP]],
      regardingOf('targets', [europe.id]),
    ]);

    await expect(pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} entity europe`,
        pir_type: PirType.ThreatCustom,
        pir_rescan_days: 0,
        pir_filters: buildFilters([]),
        pir_criteria: [criterion],
      },
    )).rejects.toThrow('Criterion 1 uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.');
  });
});
