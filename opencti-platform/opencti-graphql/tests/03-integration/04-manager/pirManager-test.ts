import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { resetCacheForEntity } from '../../../src/database/cache';
import * as cache from '../../../src/database/cache';
import * as streamHandler from '../../../src/database/stream/stream-handler';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import * as rabbitmq from '../../../src/database/rabbitmq';
import { addLabel } from '../../../src/domain/label';
import { addKillChainPhase } from '../../../src/domain/killChainPhase';
import { stixDomainObjectAddRelation, stixDomainObjectDeleteRelation } from '../../../src/domain/stixDomainObject';
import * as pirDomain from '../../../src/modules/pir/pir-domain';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { toPirDecisionInputs } from '../../../src/modules/pir/pir-decisions';
import { PIR_DECISIONS_MESSAGE_MAX_BYTES, pirManagerHandler, processStreamEventsForPir, pushPirDecisionsToQueue } from '../../../src/manager/pirManager';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import * as evaluateModule from '../../../src/modules/pir/engine/pir-engine-evaluate';
import * as engineModule from '../../../src/modules/pir/engine/pir-engine';
import { evaluatePirBatch, type PirDecision } from '../../../src/modules/pir/engine/pir-engine';
import { buildPirRuleProfiles, loadPirTesterKeys } from '../../../src/modules/pir/engine/pir-engine-rules';
import { newPirEngineMetrics, type PirEngineMetrics } from '../../../src/modules/pir/engine/pir-engine-metrics';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import { logApp } from '../../../src/config/conf';
import { DatabaseError, FunctionalError } from '../../../src/config/errors';
import {
  type FilterGroup,
  FilterMode,
  FilterOperator,
  type PirCriterionInput,
  type PirDecisionInput,
  PirRuleKind,
  PirRelationshipSide,
  PirType,
} from '../../../src/generated/graphql';
import {
  ENTITY_TYPE_ATTACK_PATTERN,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_IDENTITY_SECTOR,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_MALWARE,
  ENTITY_TYPE_RESOLVED_FILTERS,
} from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR } from '../../../src/schema/general';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_KILL_CHAIN_PHASE, ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { RELATION_OBJECT, RELATION_OBJECT_LABEL } from '../../../src/schema/stixRefRelationship';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type ParsedPir } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { DataEvent, SseEvent } from '../../../src/types/event';

const PREFIX = 'pir-manager';

/**
 * Build a filter group whose filters are combined with a mode, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @param mode How the filters combine.
 * @returns A filter group.
 */
const buildFilters = (filters: [string, unknown[], FilterOperator?][], mode = FilterMode.And): FilterGroup => ({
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
 * Build a criterion input with a weight of 1.
 *
 * @param entityTypesToFlag The entity types to flag of the criterion.
 * @param mode How the rules combine.
 * @param rules The rules of the criterion.
 * @returns The criterion input.
 */
const buildCriterion = (entityTypesToFlag: string[], mode: FilterMode, rules: PirCriterionInput['rules']): PirCriterionInput => ({
  name: `${PREFIX} criterion`,
  weight: 1,
  entity_types_to_flag: entityTypesToFlag,
  mode,
  rules,
});

/**
 * Read the stream events published after a cursor.
 *
 * @param cursor The id of the last event already read.
 * @returns The events after the cursor, in stream order.
 */
const readEventsSince = async (cursor: string): Promise<SseEvent<DataEvent>[]> => {
  const events: SseEvent<DataEvent>[] = [];
  await fetchStreamEventsRangeFromEventId<DataEvent>(
    cursor,
    (batch) => {
      events.push(...batch);
    },
    { streamBatchSize: 10000 },
  );

  return events;
};

/**
 * Get the id of the last event of the stream.
 *
 * @returns The stream cursor.
 */
const currentCursor = async (): Promise<string> => (await fetchStreamInfo()).lastEventId;

/**
 * Evaluate a batch of events for a PIR, with fresh metrics.
 *
 * @param pir The PIR.
 * @param events The events of the batch.
 * @returns The decisions and the metrics of the batch.
 */
const evaluate = async (pir: ParsedPir, events: SseEvent<DataEvent>[]) => {
  const metrics: PirEngineMetrics = newPirEngineMetrics(pir.id);
  const profiles = buildPirRuleProfiles(pir, await loadPirTesterKeys(testContext));
  const decisions = await evaluatePirBatch(testContext, pir, profiles, events, metrics);

  return {
    decisions,
    metrics,
  };
};

/**
 * Apply decisions as the worker does, through the batch mutation.
 *
 * @param pir The PIR.
 * @param decisions The decisions of a batch.
 */
const applyDecisions = async (pir: ParsedPir, decisions: PirDecision[]) => {
  await pirApplyDecisions(
    testContext,
    PIR_MANAGER_USER,
    pir.id,
    toPirDecisionInputs(decisions),
  );
};

/**
 * Find the decision of a source.
 *
 * @param decisions The decisions of a batch.
 * @param sourceId The internal id of the source.
 * @returns The decision, if any.
 */
const decisionOf = (decisions: PirDecision[], sourceId: string) => decisions.find((decision) => decision.sourceId === sourceId);

/**
 * List the element ids of the dependencies of the only explanation flagged for a source.
 *
 * @param decision The decision of the source.
 * @returns The element ids, as a set.
 */
const flaggedElementIds = (decision: PirDecision | undefined) => {
  expect(decision?.flag).toHaveLength(1);

  return new Set(decision?.flag[0].dependencies.map((dependency) => dependency.element_id));
};

/**
 * Read the PIR operations pushed to the queue, from the calls of a spy on pushBundleToWorker.
 *
 * @param pushSpy The spy.
 * @returns The operation and the input of each pushed bundle, in push order.
 */
const pushedOperations = (pushSpy: { mock: { calls: unknown[][] } }) => pushSpy.mock.calls.map((call) => {
  const message = call[3] as { content: string };
  const bundle = JSON.parse(Buffer.from(message.content, 'base64').toString('utf-8'));
  const [pirObject] = bundle.objects;

  return {
    operation: pirObject.extensions[STIX_EXT_OCTI].opencti_operation,
    input: pirObject.input,
  };
});

/**
 * Read the decisions pushed to the queue: the entries of every pir_apply_decisions message, in push order.
 *
 * @param pushSpy The spy.
 * @returns The entries of all the pushed messages, flattened.
 */
const pushedDecisionEntries = (pushSpy: { mock: { calls: unknown[][] } }): PirDecisionInput[] => pushedOperations(pushSpy)
  .filter(({ operation }) => operation === 'pir_apply_decisions')
  .flatMap(({ input }) => input as PirDecisionInput[]);

/**
 * Build fake decisions, each flagging one criterion for a source of its own.
 *
 * @param criterionId The id of the flagged criterion.
 * @param prefix The prefix of the source ids.
 * @param count The number of decisions.
 * @returns The decisions.
 */
const fakeDecisions = (criterionId: string, prefix: string, count: number): PirDecision[] => Array.from(
  { length: count },
  (_, index) => ({
    sourceId: `${prefix}-source-${index}`,
    flag: [{
      criterion: { id: criterionId },
      dependencies: [{
        element_id: `${prefix}-element-${index}`,
        author_id: null,
      }],
    }],
    unflagCriterionIds: [],
  }),
);

describe('Pir manager: evaluatePirBatch()', () => {
  const storedPirs: BasicStoreEntityPir[] = [];
  let firstCursor: string;
  let firstBatch: SseEvent<DataEvent>[];

  let label: BasicStoreEntity;
  let killChainPhase: BasicStoreEntity;
  let s1: BasicStoreEntity;
  let o1: BasicStoreEntity;
  let a1: BasicStoreEntity;
  let p1: BasicStoreEntity;
  let p2: BasicStoreEntity;
  let v1: BasicStoreEntity;
  let m1: BasicStoreEntity;
  let m2: BasicStoreEntity;
  let m3: BasicStoreEntity;
  let m4: BasicStoreEntity;
  let m5: BasicStoreEntity;
  let m6: BasicStoreEntity;
  let a1TargetsS1: BasicStoreRelation;
  let a1UsesM1: BasicStoreRelation;
  let m1UsesP1: BasicStoreRelation;
  let m2UsesP1: BasicStoreRelation;
  let m4UsesP1: BasicStoreRelation;
  let m4UsesP2: BasicStoreRelation;
  let m5ExploitsV1: BasicStoreRelation;
  let m6Sighting: BasicStoreRelation;

  let pirE1: ParsedPir;
  let pirE8: ParsedPir;
  let pirE9: ParsedPir;
  let pirAnd: ParsedPir;
  let pirUses: ParsedPir;
  let pirLabelled: ParsedPir;
  let pirSighting: ParsedPir;
  let pirOr: ParsedPir;
  let pirPending: ParsedPir;
  let pirAndOrder: ParsedPir;
  let pirContainer: ParsedPir;
  let pirNeighbour: ParsedPir;

  /**
   * Create a stored PIR, cleaned up after the tests.
   *
   * @param name The name of the PIR.
   * @param criteria The criteria of the PIR.
   * @returns The parsed PIR.
   */
  const addPir = async (name: string, criteria: PirCriterionInput[]): Promise<ParsedPir> => {
    const stored = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} ${name}`,
      pir_type: PirType.ThreatLandscape,
      pir_rescan_days: 0,
      pir_filters: buildFilters([]),
      pir_criteria: criteria,
    }) as BasicStoreEntityPir;
    storedPirs.push(stored);

    return parsePir(stored);
  };

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    firstCursor = await currentCursor();
    label = await addLabel(testContext, ADMIN_USER, { value: `${PREFIX}-x` });
    killChainPhase = await addKillChainPhase(testContext, ADMIN_USER, {
      kill_chain_name: `${PREFIX}-kill-chain`,
      phase_name: 'collection',
      x_opencti_order: 0,
    });
    s1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} S1` }, ENTITY_TYPE_IDENTITY_SECTOR);
    o1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} O1` }, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    a1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A1` }, ENTITY_TYPE_INTRUSION_SET);
    p1 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} P1`,
      killChainPhases: [killChainPhase.id],
    }, ENTITY_TYPE_ATTACK_PATTERN);
    p2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} P2` }, ENTITY_TYPE_ATTACK_PATTERN);
    v1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} V1` }, ENTITY_TYPE_VULNERABILITY);
    m1 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M1`,
      malware_types: ['spyware'],
    }, ENTITY_TYPE_MALWARE);
    m2 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M2`,
      malware_types: ['trojan'],
    }, ENTITY_TYPE_MALWARE);
    m3 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M3`,
      malware_types: ['trojan', 'spyware'],
    }, ENTITY_TYPE_MALWARE);
    m4 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M4` }, ENTITY_TYPE_MALWARE);
    m5 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M5` }, ENTITY_TYPE_MALWARE);
    m6 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M6` }, ENTITY_TYPE_MALWARE);

    /**
     * Create a relationship as the admin.
     *
     * @param from The source entity.
     * @param relationshipType The relationship type.
     * @param to The target entity.
     * @returns The relationship.
     */
    const relate = (from: BasicStoreEntity, relationshipType: string, to: BasicStoreEntity) => createRelation(testContext, ADMIN_USER, {
      fromId: from.id,
      toId: to.id,
      relationship_type: relationshipType,
    });
    a1TargetsS1 = await relate(a1, 'targets', s1);
    a1UsesM1 = await relate(a1, 'uses', m1);
    m1UsesP1 = await relate(m1, 'uses', p1);
    m2UsesP1 = await relate(m2, 'uses', p1);
    m4UsesP1 = await relate(m4, 'uses', p1);
    m4UsesP2 = await relate(m4, 'uses', p2);
    m5ExploitsV1 = await relate(m5, 'exploits', v1);
    m6Sighting = await createRelation(testContext, ADMIN_USER, {
      fromId: m6.id,
      toId: o1.id,
      relationship_type: STIX_SIGHTING_RELATIONSHIP,
      attribute_count: 1,
    });

    /**
     * Build the criterion of E1: threats targeting the sector S1.
     *
     * @returns The criterion input.
     */
    const targetsS1Criterion = () => buildCriterion(
      [ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR, ENTITY_TYPE_MALWARE],
      FilterMode.And,
      [{
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([['entity_type', ['targets']], ['toId', [s1.id]]]),
      }],
    );
    pirE1 = await addPir('E1', [targetsS1Criterion()]);
    pirNeighbour = await addPir('neighbour of an old shape', [targetsS1Criterion()]);
    pirE8 = await addPir('E8', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Relationship,
      relationship_side: PirRelationshipSide.To,
      filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
    }])]);
    pirE9 = await addPir('E9', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.Or, [
      {
        kind: PirRuleKind.Entity,
        filters: buildFilters([['malware_types', ['infostealer', 'spyware']]]),
      },
      {
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([
          ['entity_type', ['uses']],
          ['dynamicTo', [buildFilters([['entity_type', [ENTITY_TYPE_ATTACK_PATTERN]], ['killChainPhases', [killChainPhase.id]]])]],
        ]),
      },
    ])]);
    pirAnd = await addPir('and', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      {
        kind: PirRuleKind.Entity,
        filters: buildFilters([['malware_types', ['trojan']]]),
      },
      {
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([['entity_type', ['uses']], ['toId', [p1.id]]]),
      },
    ])]);
    pirUses = await addPir('uses', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Relationship,
      relationship_side: PirRelationshipSide.From,
      filters: buildFilters([['entity_type', ['uses']], ['toTypes', [ENTITY_TYPE_ATTACK_PATTERN]]]),
    }])]);
    pirLabelled = await addPir('labelled', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Relationship,
      relationship_side: PirRelationshipSide.From,
      filters: buildFilters([['entity_type', ['exploits']], ['dynamicTo', [buildFilters([['objectLabel', [label.id]]])]]]),
    }])]);
    pirSighting = await addPir('sighting', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Relationship,
      relationship_side: PirRelationshipSide.From,
      filters: buildFilters([['entity_type', [STIX_SIGHTING_RELATIONSHIP]]]),
    }])]);
    pirPending = await addPir('pending', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Relationship,
      relationship_side: PirRelationshipSide.From,
      filters: buildFilters([['entity_type', [STIX_SIGHTING_RELATIONSHIP]]]),
    }])]);
    pirOr = await addPir('or', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.Or, [
      {
        kind: PirRuleKind.Entity,
        filters: buildFilters([['confidence', ['0'], FilterOperator.Gte]]),
      },
      {
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([['entity_type', ['uses']], ['toTypes', [ENTITY_TYPE_ATTACK_PATTERN]]]),
      },
    ])]);
    // Its first rule is answered by Elasticsearch, its second from the candidate alone: the second runs first.
    pirAndOrder = await addPir('and order', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      {
        kind: PirRuleKind.Entity,
        filters: buildFilters([['regardingOf', [{ key: 'id', values: [p1.id] }, { key: 'relationship_type', values: ['uses'] }]]]),
      },
      {
        kind: PirRuleKind.Entity,
        filters: buildFilters([['ids', [m2.id, m3.id]]]),
      },
    ])]);
    pirContainer = await addPir('container', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Container,
      filters: buildFilters([['entity_type', [ENTITY_TYPE_CONTAINER_REPORT]]]),
    }])]);
    // The flag mutations and the resolved filters read the PIRs from the cache.
    resetCacheForEntity(ENTITY_TYPE_PIR);

    firstBatch = await readEventsSince(firstCursor);
  });

  afterAll(async () => {
    try {
      for (const storedPir of storedPirs) {
        await deletePir(testContext, ADMIN_USER, storedPir.id);
      }
      resetCacheForEntity(ENTITY_TYPE_PIR);
      // Deleting the entities deletes their relationships. Skipped when beforeAll failed before creating them.
      const created: [BasicStoreEntity | undefined, string][] = [
        [m1, ENTITY_TYPE_MALWARE],
        [m2, ENTITY_TYPE_MALWARE],
        [m3, ENTITY_TYPE_MALWARE],
        [m4, ENTITY_TYPE_MALWARE],
        [m5, ENTITY_TYPE_MALWARE],
        [m6, ENTITY_TYPE_MALWARE],
        [a1, ENTITY_TYPE_INTRUSION_SET],
        [p1, ENTITY_TYPE_ATTACK_PATTERN],
        [p2, ENTITY_TYPE_ATTACK_PATTERN],
        [v1, ENTITY_TYPE_VULNERABILITY],
        [s1, ENTITY_TYPE_IDENTITY_SECTOR],
        [o1, ENTITY_TYPE_IDENTITY_ORGANIZATION],
        [killChainPhase, ENTITY_TYPE_KILL_CHAIN_PHASE],
        [label, ENTITY_TYPE_LABEL],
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

  it('E1: flags threats targeting the sector with the targets relationship as dependency', async () => {
    const { decisions } = await evaluate(pirE1, firstBatch);

    expect(decisions).toEqual([{
      sourceId: a1.id,
      flag: [{
        criterion: { id: pirE1.pir_criteria[0].id },
        dependencies: [{
          element_id: a1TargetsS1.id,
          author_id: null,
        }],
      }],
      unflagCriterionIds: [],
    }]);
  });

  it('E8: flags M1 used by A1', async () => {
    const {
      decisions,
      metrics,
    } = await evaluate(pirE8, firstBatch);

    expect(decisions).toEqual([{
      sourceId: m1.id,
      flag: [{
        criterion: { id: pirE8.pir_criteria[0].id },
        dependencies: [{
          element_id: a1UsesM1.id,
          author_id: null,
        }],
      }],
      unflagCriterionIds: [],
    }]);
    expect(metrics.events).toBe(firstBatch.length);
    expect(metrics.flags).toBe(1);
  });

  it('E9: or criterion flags M1 by type and by behaviour in one explanation', async () => {
    const { decisions } = await evaluate(pirE9, firstBatch);

    // Under or, every rule is evaluated and the evidence of all the satisfied rules makes one explanation.
    const flagged = decisions.filter((decision) => decision.flag.length > 0);
    expect(new Set(flagged.map((decision) => decision.sourceId))).toEqual(new Set([m1.id, m2.id, m3.id, m4.id]));
    // M5 and M6 match neither rule: their "no flag" is sent.
    expect(decisions.filter((decision) => decision.flag.length === 0)).toEqual([m5, m6].map((malware) => ({
      sourceId: malware.id,
      flag: [],
      unflagCriterionIds: [pirE9.pir_criteria[0].id],
    })));
    // M1 is a spyware (by type) that uses P1, in the collection phase (by behaviour, dynamic end lookup on P1).
    expect(decisionOf(decisions, m1.id)?.flag[0].criterion.id).toBe(pirE9.pir_criteria[0].id);
    expect(flaggedElementIds(decisionOf(decisions, m1.id))).toEqual(new Set([m1.id, m1UsesP1.id]));
    // By behaviour only: M2 is a trojan, M4 also uses P2, not in the phase.
    expect(flaggedElementIds(decisionOf(decisions, m2.id))).toEqual(new Set([m2UsesP1.id]));
    expect(flaggedElementIds(decisionOf(decisions, m4.id))).toEqual(new Set([m4UsesP1.id]));
    // By type only: M3 is a spyware using nothing.
    expect(flaggedElementIds(decisionOf(decisions, m3.id))).toEqual(new Set([m3.id]));
  });

  it('or criterion explanation is stable across batches answered by different paths', async () => {
    // First batch: M1's own event is in the batch, its entity rule is answered from the payload.
    const { decisions: firstDecisions } = await evaluate(pirOr, firstBatch);
    expect(flaggedElementIds(decisionOf(firstDecisions, m1.id))).toEqual(new Set([m1.id, m1UsesP1.id]));
    await applyDecisions(pirOr, firstDecisions);

    // Second batch: only an update of M1 uses P1, re-checking the relationship rule. Every rule of the criterion is
    // evaluated, the entity rule from Elasticsearch this time: same explanation, sent again.
    const cursor = await currentCursor();
    await updateAttribute(testContext, ADMIN_USER, m1UsesP1.id, 'uses', [{
      key: 'description',
      value: [`${PREFIX} updated`],
    }]);
    const { decisions } = await evaluate(pirOr, await readEventsSince(cursor));

    expect(decisions).toEqual([decisionOf(firstDecisions, m1.id)]);
  });

  it('AND criterion: trojan that uses P1 needs both rules', async () => {
    const { decisions } = await evaluate(pirAnd, firstBatch);

    // M1 and M4 use P1 but are not trojans, M3 is a trojan that uses nothing: like M5 and M6, their "no flag" is sent.
    expect(decisions.filter((decision) => decision.flag.length > 0).map((decision) => decision.sourceId)).toEqual([m2.id]);
    expect(flaggedElementIds(decisionOf(decisions, m2.id))).toEqual(new Set([m2.id, m2UsesP1.id]));
    expect(new Set(decisions.filter((decision) => decision.flag.length === 0).map((decision) => decision.sourceId)))
      .toEqual(new Set([m1.id, m3.id, m4.id, m5.id, m6.id]));
  });

  it('AND criterion: a rule only runs for the candidates the cheaper rules satisfied', async () => {
    const [criterion] = pirAndOrder.pir_criteria;
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const calls: { ruleIndex: number; candidateIds: Set<string> }[] = [];
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , evaluatedCriterion, ruleIndex, , candidates] = args;
      if (evaluatedCriterion.id === criterion.id) {
        calls.push({
          ruleIndex,
          candidateIds: new Set(candidates.map((candidate) => candidate.id)),
        });
      }

      return originalEvaluateRule(...args);
    });
    try {
      const { decisions } = await evaluate(pirAndOrder, firstBatch);

      // The ids rule (answered from the candidate) runs first over every candidate, M4 using P1 included.
      expect(calls.map(({ ruleIndex }) => ruleIndex)).toEqual([1, 0]);
      expect(calls[0].candidateIds).toEqual(new Set([m1.id, m2.id, m3.id, m4.id, m5.id, m6.id]));
      // The regardingOf rule (Elasticsearch) only runs for M2 and M3: M1 and M4 use P1 but are never queried.
      expect(calls[1].candidateIds).toEqual(new Set([m2.id, m3.id]));
      // M3 uses nothing: only M2 satisfies both rules, the entity to flag is the evidence of both. The others get a "no
      // flag".
      expect(new Set(decisions.filter((decision) => decision.flag.length === 0).map((decision) => decision.sourceId)))
        .toEqual(new Set([m1.id, m3.id, m4.id, m5.id, m6.id]));
      expect(decisions.filter((decision) => decision.flag.length > 0)).toEqual([{
        sourceId: m2.id,
        flag: [{
          criterion: { id: criterion.id },
          dependencies: [{
            element_id: m2.id,
            author_id: null,
          }],
        }],
        unflagCriterionIds: [],
      }]);
    } finally {
      evaluateSpy.mockRestore();
    }
  });

  it('updates re-flag a changed explanation and unflag a criterion no longer matched', async () => {
    const [criterion] = pirE9.pir_criteria;
    const firstCursorU = await currentCursor();
    const mA = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} MA`,
      malware_types: ['trojan'],
    }, ENTITY_TYPE_MALWARE);
    const mB = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} MB`,
      malware_types: ['spyware'],
    }, ENTITY_TYPE_MALWARE);
    try {
      const mAUsesP1 = await createRelation(testContext, ADMIN_USER, {
        fromId: mA.id,
        toId: p1.id,
        relationship_type: 'uses',
      });

      // MA is flagged by behaviour only, MB by type only.
      const { decisions: firstDecisions } = await evaluate(pirE9, await readEventsSince(firstCursorU));
      expect(flaggedElementIds(decisionOf(firstDecisions, mA.id))).toEqual(new Set([mAUsesP1.id]));
      expect(flaggedElementIds(decisionOf(firstDecisions, mB.id))).toEqual(new Set([mB.id]));
      await applyDecisions(pirE9, firstDecisions);

      // MA becomes a spyware: its explanation now holds MA itself too. MB stops being a spyware: unflagged.
      const secondCursorU = await currentCursor();
      await updateAttribute(testContext, ADMIN_USER, mA.id, ENTITY_TYPE_MALWARE, [{
        key: 'malware_types',
        value: ['spyware'],
      }]);
      await updateAttribute(testContext, ADMIN_USER, mB.id, ENTITY_TYPE_MALWARE, [{
        key: 'malware_types',
        value: ['trojan'],
      }]);
      const { decisions } = await evaluate(pirE9, await readEventsSince(secondCursorU));

      expect(flaggedElementIds(decisionOf(decisions, mA.id))).toEqual(new Set([mA.id, mAUsesP1.id]));
      expect(decisionOf(decisions, mB.id)).toEqual({
        sourceId: mB.id,
        flag: [],
        unflagCriterionIds: [criterion.id],
      });
      await applyDecisions(pirE9, decisions);
      const inPirs = await fullRelationsList<BasicStoreRelationPir>(testContext, ADMIN_USER, RELATION_IN_PIR, {
        fromId: [mA.id, mB.id],
        toId: pirE9.id,
      });
      expect(inPirs.map((inPir) => inPir.fromId)).toEqual([mA.id]);
    } finally {
      await deleteElementById(testContext, ADMIN_USER, mA.id, ENTITY_TYPE_MALWARE);
      await deleteElementById(testContext, ADMIN_USER, mB.id, ENTITY_TYPE_MALWARE);
    }
  });

  it('container rule: a report flags its objects, removing an object unflags it', async () => {
    const [criterion] = pirContainer.pir_criteria;
    const mC = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} MC` }, ENTITY_TYPE_MALWARE);
    let report: BasicStoreEntity | undefined;
    try {
      const firstCursorC = await currentCursor();
      report = await createEntity(testContext, ADMIN_USER, {
        name: `${PREFIX} report`,
        published: '2026-12-03T00:00:00.000Z',
        objects: [mC.id],
      }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity;
      const { decisions: firstDecisions } = await evaluate(pirContainer, await readEventsSince(firstCursorC));
      expect(firstDecisions).toEqual([{
        sourceId: mC.id,
        flag: [{
          criterion: { id: criterion.id },
          dependencies: [{
            element_id: report.id,
            author_id: null,
          }],
        }],
        unflagCriterionIds: [],
      }]);
      await applyDecisions(pirContainer, firstDecisions);

      const secondCursorC = await currentCursor();
      await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, report.id, mC.id, RELATION_OBJECT);
      const { decisions } = await evaluate(pirContainer, await readEventsSince(secondCursorC));

      expect(decisions).toEqual([{
        sourceId: mC.id,
        flag: [],
        unflagCriterionIds: [criterion.id],
      }]);
    } finally {
      if (report) {
        await deleteElementById(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
      }
      await deleteElementById(testContext, ADMIN_USER, mC.id, ENTITY_TYPE_MALWARE);
    }
  });

  it('entity rule using regardingOf on a report: adding the entity to the report flags it, removing it unflags it', async () => {
    const mReported = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M reported` }, ENTITY_TYPE_MALWARE);
    const report = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} report of the entity rule`,
      published: '2026-12-03T00:00:00.000Z',
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity;
    try {
      const pirReported = await addPir('regarding of a report', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
        kind: PirRuleKind.Entity,
        filters: buildFilters([['regardingOf', [{ key: 'id', values: [report.id] }, { key: 'relationship_type', values: [RELATION_OBJECT] }]]]),
      }])]);
      const [criterion] = pirReported.pir_criteria;

      const addCursor = await currentCursor();
      await stixDomainObjectAddRelation(testContext, ADMIN_USER, report.id, {
        toId: mReported.id,
        relationship_type: RELATION_OBJECT,
      });
      const { decisions: addDecisions } = await evaluate(pirReported, await readEventsSince(addCursor));

      expect(addDecisions).toEqual([{
        sourceId: mReported.id,
        flag: [{
          criterion: { id: criterion.id },
          dependencies: [{
            element_id: mReported.id,
            author_id: null,
          }],
        }],
        unflagCriterionIds: [],
      }]);

      const removeCursor = await currentCursor();
      await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, report.id, mReported.id, RELATION_OBJECT);
      const { decisions: removeDecisions } = await evaluate(pirReported, await readEventsSince(removeCursor));

      expect(removeDecisions).toEqual([{
        sourceId: mReported.id,
        flag: [],
        unflagCriterionIds: [criterion.id],
      }]);
    } finally {
      await deleteElementById(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
      await deleteElementById(testContext, ADMIN_USER, mReported.id, ENTITY_TYPE_MALWARE);
    }
  });

  it('deleting the only uses relationship unflags the criterion', async () => {
    const [criterion] = pirUses.pir_criteria;
    const { decisions: firstDecisions } = await evaluate(pirUses, firstBatch);
    expect(flaggedElementIds(decisionOf(firstDecisions, m4.id))).toEqual(new Set([m4UsesP1.id, m4UsesP2.id]));
    await applyDecisions(pirUses, firstDecisions);

    // M4 still uses P2: the criterion stays flagged, its explanation is replaced.
    const secondCursor = await currentCursor();
    await deleteElementById(testContext, ADMIN_USER, m4UsesP1.id, 'uses');
    const { decisions: secondDecisions } = await evaluate(pirUses, await readEventsSince(secondCursor));
    expect(secondDecisions).toEqual([{
      sourceId: m4.id,
      flag: [{
        criterion: { id: criterion.id },
        dependencies: [{
          element_id: m4UsesP2.id,
          author_id: null,
        }],
      }],
      unflagCriterionIds: [],
    }]);
    await applyDecisions(pirUses, secondDecisions);

    // M4 uses nothing anymore.
    const thirdCursor = await currentCursor();
    await deleteElementById(testContext, ADMIN_USER, m4UsesP2.id, 'uses');
    const { decisions: thirdDecisions } = await evaluate(pirUses, await readEventsSince(thirdCursor));
    expect(thirdDecisions).toEqual([{
      sourceId: m4.id,
      flag: [],
      unflagCriterionIds: [criterion.id],
    }]);
    await applyDecisions(pirUses, thirdDecisions);
    const inPirs = await fullRelationsList<BasicStoreRelationPir>(testContext, ADMIN_USER, RELATION_IN_PIR, {
      fromId: m4.id,
      toId: pirUses.id,
    });
    expect(inPirs).toHaveLength(0);
  });

  it('unchanged explanation is sent again and counted as unchanged', async () => {
    const { decisions: firstDecisions } = await evaluate(pirE8, firstBatch);
    expect(firstDecisions).toHaveLength(1);
    await applyDecisions(pirE8, firstDecisions);

    const {
      decisions,
      metrics,
    } = await evaluate(pirE8, firstBatch);

    expect(decisions).toEqual(firstDecisions);
    expect(metrics.flags).toBe(1);
  });

  it('label added later on V1 flags M2 through other-end expansion', async () => {
    // M5 plays the part of the spec's M2 here: it exploits V1, which is not labelled yet. Its "no flag" is sent.
    const { decisions: firstDecisions } = await evaluate(pirLabelled, firstBatch);
    expect(firstDecisions).toEqual([{
      sourceId: m5.id,
      flag: [],
      unflagCriterionIds: [pirLabelled.pir_criteria[0].id],
    }]);

    const secondCursor = await currentCursor();
    await stixDomainObjectAddRelation(testContext, ADMIN_USER, v1.id, {
      toId: label.id,
      relationship_type: RELATION_OBJECT_LABEL,
    });
    const { decisions } = await evaluate(pirLabelled, await readEventsSince(secondCursor));

    expect(decisions).toEqual([{
      sourceId: m5.id,
      flag: [{
        criterion: { id: pirLabelled.pir_criteria[0].id },
        dependencies: [{
          element_id: m5ExploitsV1.id,
          author_id: null,
        }],
      }],
      unflagCriterionIds: [],
    }]);
  });

  it('negative sighting removes its evidence', async () => {
    const [criterion] = pirSighting.pir_criteria;
    const { decisions: firstDecisions } = await evaluate(pirSighting, firstBatch);
    expect(flaggedElementIds(decisionOf(firstDecisions, m6.id))).toEqual(new Set([m6Sighting.id]));
    await applyDecisions(pirSighting, firstDecisions);

    const secondCursor = await currentCursor();
    await updateAttribute(testContext, ADMIN_USER, m6Sighting.id, STIX_SIGHTING_RELATIONSHIP, [{
      key: 'x_opencti_negative',
      value: [true],
    }]);
    const { decisions } = await evaluate(pirSighting, await readEventsSince(secondCursor));

    expect(decisions).toEqual([{
      sourceId: m6.id,
      flag: [],
      unflagCriterionIds: [criterion.id],
    }]);
  });

  it('a relationship that does not match is decided from its payload alone', async () => {
    const cursor = await currentCursor();
    await createRelation(testContext, ADMIN_USER, {
      fromId: m1.id,
      toId: o1.id,
      relationship_type: 'targets',
    });

    const {
      decisions,
      metrics,
    } = await evaluate(pirE1, await readEventsSince(cursor));

    expect(decisions).toEqual([]);
    // The current flags lookup only: M1 is not flagged and only this relationship made it a candidate.
    expect(metrics.elasticQueries).toBe(1);
  });

  it('sends nothing for a pair the payload gate decided', async () => {
    const mGated = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M gated` }, ENTITY_TYPE_MALWARE);
    try {
      const cursor = await currentCursor();
      await createRelation(testContext, ADMIN_USER, {
        fromId: mGated.id,
        toId: o1.id,
        relationship_type: 'targets',
      });

      const {
        decisions,
        metrics,
      } = await evaluate(pirE1, await readEventsSince(cursor));

      // Not flagged, made a candidate only by a relationship of the rule whose only event is its create: the payload
      // decides no, and no "no flag" is sent, as a flag of the malware still in the queue would rest on other objects.
      expect(decisions).toEqual([]);
      expect(metrics.unflags).toBe(0);
    } finally {
      await deleteElementById(testContext, ADMIN_USER, mGated.id, ENTITY_TYPE_MALWARE);
    }
  });

  it('a rule value missing from the resolved-filters cache is not decided from the payload', async () => {
    const a2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A2` }, ENTITY_TYPE_INTRUSION_SET);
    const originalGetEntitiesMapFromCache = cache.getEntitiesMapFromCache;
    // Without S1 in the cache, the payload check compares its internal id with the STIX id of the target: false "no".
    const cacheSpy = vi.spyOn(cache, 'getEntitiesMapFromCache').mockImplementation(async (context, user, type) => {
      if (type === ENTITY_TYPE_RESOLVED_FILTERS) {
        return new Map();
      }

      return originalGetEntitiesMapFromCache(context, user, type);
    });
    try {
      const cursor = await currentCursor();
      const a2TargetsS1 = await createRelation(testContext, ADMIN_USER, {
        fromId: a2.id,
        toId: s1.id,
        relationship_type: 'targets',
      });

      const { decisions } = await evaluate(pirE1, await readEventsSince(cursor));

      expect(decisions).toEqual([{
        sourceId: a2.id,
        flag: [{
          criterion: { id: pirE1.pir_criteria[0].id },
          dependencies: [{
            element_id: a2TargetsS1.id,
            author_id: null,
          }],
        }],
        unflagCriterionIds: [],
      }]);
    } finally {
      cacheSpy.mockRestore();
      await deleteElementById(testContext, ADMIN_USER, a2.id, ENTITY_TYPE_INTRUSION_SET);
    }
  });

  it('AND criterion: an entity rule using regardingOf keeps a relationship rule from deciding no from the payload', async () => {
    const sector = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} regarding of sector` }, ENTITY_TYPE_IDENTITY_SECTOR);
    const mRegarding = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M regarding of` }, ENTITY_TYPE_MALWARE);
    try {
      const pirRegardingOf = await addPir('and regarding of', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
        {
          kind: PirRuleKind.Entity,
          filters: buildFilters([['regardingOf', [{ key: 'id', values: [p1.id] }, { key: 'relationship_type', values: ['uses'] }]]]),
        },
        {
          kind: PirRuleKind.Relationship,
          relationship_side: PirRelationshipSide.From,
          filters: buildFilters([['entity_type', ['targets']], ['toId', [sector.id]]]),
        },
      ])]);
      resetCacheForEntity(ENTITY_TYPE_PIR);
      // An earlier batch: the targets relationship alone, the malware does not use P1 yet.
      const mRegardingTargetsSector = await createRelation(testContext, ADMIN_USER, {
        fromId: mRegarding.id,
        toId: sector.id,
        relationship_type: 'targets',
      });

      // This batch only holds the uses relationship: the targets rule must be read from Elasticsearch.
      const cursor = await currentCursor();
      await createRelation(testContext, ADMIN_USER, {
        fromId: mRegarding.id,
        toId: p1.id,
        relationship_type: 'uses',
      });
      const { decisions } = await evaluate(pirRegardingOf, await readEventsSince(cursor));

      expect(decisions.map((decision) => decision.sourceId)).toEqual([mRegarding.id]);
      expect(flaggedElementIds(decisionOf(decisions, mRegarding.id))).toEqual(new Set([mRegarding.id, mRegardingTargetsSector.id]));
    } finally {
      await deleteElementById(testContext, ADMIN_USER, mRegarding.id, ENTITY_TYPE_MALWARE);
      await deleteElementById(testContext, ADMIN_USER, sector.id, ENTITY_TYPE_IDENTITY_SECTOR);
    }
  });

  describe('decisions not applied yet, through the manager', () => {
    /**
     * Build the batch handler of the manager for a PIR, as pirManagerHandler does.
     *
     * @param pir The parsed PIR.
     * @returns The batch handler.
     */
    const managerBatchHandler = (pir: ParsedPir) => async (events: SseEvent<DataEvent>[]) => processStreamEventsForPir(
      testContext,
      storedPirs.find((storedPir) => storedPir.id === pir.id) as BasicStoreEntityPir,
      pir,
      buildPirRuleProfiles(pir, await loadPirTesterKeys(testContext)),
    )(events);

    /**
     * Spy on the queue: pushes are kept in the spy, the worker applies none of them (it is late).
     *
     * @returns The spy.
     */
    const mockLateWorker = () => vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(true as never);

    /**
     * Flag a new malware through a sighting with the batch handler of the manager, the flag left in the queue.
     *
     * @param name The name of the malware.
     * @param pushSpy The spy on the queue.
     * @returns The batch handler, the malware, its sighting and the queued flag entry.
     */
    const queueSightingFlag = async (name: string, pushSpy: ReturnType<typeof mockLateWorker>) => {
      const [criterion] = pirPending.pir_criteria;
      const malware = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} ${name}` }, ENTITY_TYPE_MALWARE);
      const handleBatch = managerBatchHandler(pirPending);
      const cursor = await currentCursor();
      const sighting = await createRelation(testContext, ADMIN_USER, {
        fromId: malware.id,
        toId: o1.id,
        relationship_type: STIX_SIGHTING_RELATIONSHIP,
        attribute_count: 1,
      });
      await handleBatch(await readEventsSince(cursor));
      const flagEntry: PirDecisionInput = {
        sourceId: malware.id,
        explanations: [{
          criterion_id: criterion.id,
          dependencies: [{
            element_id: sighting.id,
            author_id: null,
          }],
        }],
        unflagCriterionIds: [],
      };
      expect(pushedOperations(pushSpy).map(({ operation }) => operation)).toEqual(['pir_apply_decisions']);
      expect(pushedDecisionEntries(pushSpy)).toEqual([flagEntry]);
      pushSpy.mockClear();

      return {
        handleBatch,
        malware,
        sighting,
        flagEntry,
      };
    };

    /**
     * Assert that the next batch unflags a malware whose flag is still in the queue, and that applying the queued
     * flag then the unflag leaves it not flagged.
     *
     * @param pushSpy The spy on the queue.
     * @param malware The malware.
     * @param flagEntry The queued flag entry.
     */
    const expectQueuedFlagUndone = async (
      pushSpy: ReturnType<typeof mockLateWorker>,
      malware: BasicStoreEntity,
      flagEntry: PirDecisionInput,
    ) => {
      const unflagEntry: PirDecisionInput = {
        sourceId: malware.id,
        explanations: [],
        unflagCriterionIds: [pirPending.pir_criteria[0].id],
      };
      expect(pushedDecisionEntries(pushSpy)).toEqual([unflagEntry]);

      await pirApplyDecisions(testContext, PIR_MANAGER_USER, pirPending.id, [flagEntry]);
      await pirApplyDecisions(testContext, PIR_MANAGER_USER, pirPending.id, [unflagEntry]);
      expect(await fullRelationsList(testContext, ADMIN_USER, RELATION_IN_PIR, {
        fromId: malware.id,
        toId: pirPending.id,
      })).toEqual([]);
    };

    it('pushes the decisions of a batch in messages of 200 entries', async () => {
      const [criterion] = pirPending.pir_criteria;
      const decisions = fakeDecisions(criterion.id, 'batched', 450);
      const pushSpy = mockLateWorker();
      const evaluateSpy = vi.spyOn(engineModule, 'evaluatePirBatch').mockResolvedValue(decisions);
      try {
        const handleBatch = managerBatchHandler(pirPending);

        await handleBatch([{} as SseEvent<DataEvent>]);

        const messages = pushedOperations(pushSpy);
        expect(messages.map(({ operation }) => operation)).toEqual(['pir_apply_decisions', 'pir_apply_decisions', 'pir_apply_decisions']);
        expect(messages.map(({ input }) => (input as PirDecisionInput[]).length)).toEqual([200, 200, 50]);
        expect(pushedDecisionEntries(pushSpy)).toEqual(toPirDecisionInputs(decisions));
      } finally {
        evaluateSpy.mockRestore();
        pushSpy.mockRestore();
      }
    });

    it('pushPirDecisionsToQueue cuts the entries in messages, pushed in order', async () => {
      const [criterion] = pirPending.pir_criteria;
      const inputs = toPirDecisionInputs(fakeDecisions(criterion.id, 'chunked', 450));
      const storedPir = storedPirs.find((stored) => stored.id === pirPending.id) as BasicStoreEntityPir;
      const pushSpy = mockLateWorker();
      try {
        const messages = await pushPirDecisionsToQueue(
          testContext,
          storedPir,
          inputs,
        );

        expect(messages).toBe(3);
        expect(pushSpy.mock.calls.map(([, , queueId]) => queueId)).toEqual([storedPir.internal_id, storedPir.internal_id, storedPir.internal_id]);
        expect(pushedOperations(pushSpy).map(({ input }) => input)).toEqual([
          inputs.slice(0, 200),
          inputs.slice(200, 400),
          inputs.slice(400),
        ]);
      } finally {
        pushSpy.mockRestore();
      }
    });

    it('pushPirDecisionsToQueue closes a message before it outgrows the size cap', async () => {
      const [criterion] = pirPending.pir_criteria;
      const storedPir = storedPirs.find((stored) => stored.id === pirPending.id) as BasicStoreEntityPir;
      // Each entry holds a bit more than a third of the cap: two of them fit in a message, not three.
      const dependencies = Array.from({ length: 17000 }, (_, index) => ({
        element_id: `sized-element-${String(index).padStart(36, '0')}`,
        author_id: null,
      }));
      const inputs: PirDecisionInput[] = ['first', 'second', 'third'].map((name) => ({
        sourceId: `sized-source-${name}`,
        explanations: [{
          criterion_id: criterion.id,
          dependencies,
        }],
        unflagCriterionIds: [],
      }));
      const entryBytes = Buffer.byteLength(JSON.stringify(inputs[0]));
      expect(entryBytes * 3).toBeGreaterThan(PIR_DECISIONS_MESSAGE_MAX_BYTES);
      expect(entryBytes * 2).toBeLessThan(PIR_DECISIONS_MESSAGE_MAX_BYTES);
      const pushSpy = mockLateWorker();
      try {
        expect(await pushPirDecisionsToQueue(testContext, storedPir, inputs)).toBe(2);

        expect(pushedOperations(pushSpy).map(({ input }) => (input as PirDecisionInput[]).map(({ sourceId }) => sourceId))).toEqual([
          ['sized-source-first', 'sized-source-second'],
          ['sized-source-third'],
        ]);
      } finally {
        pushSpy.mockRestore();
      }
    });

    it('pushPirDecisionsToQueue merges the entries of the same entity, and pushes nothing for no entry', async () => {
      const [criterion] = pirPending.pir_criteria;
      const storedPir = storedPirs.find((stored) => stored.id === pirPending.id) as BasicStoreEntityPir;
      const pushSpy = mockLateWorker();
      try {
        expect(await pushPirDecisionsToQueue(testContext, storedPir, [])).toBe(0);
        expect(pushSpy).not.toHaveBeenCalled();

        const messages = await pushPirDecisionsToQueue(testContext, storedPir, [
          {
            sourceId: 'merged-source',
            explanations: [{
              criterion_id: criterion.id,
              dependencies: [],
            }],
            unflagCriterionIds: [],
          },
          {
            sourceId: 'merged-source',
            explanations: [],
            unflagCriterionIds: [criterion.id],
          },
        ]);

        expect(messages).toBe(1);
        expect(pushedDecisionEntries(pushSpy)).toEqual([{
          sourceId: 'merged-source',
          explanations: [],
          unflagCriterionIds: [criterion.id],
        }]);
      } finally {
        pushSpy.mockRestore();
      }
    });

    it('a queued flag is unflagged when its only relationship is deleted in the next batch', async () => {
      const pushSpy = mockLateWorker();
      let malware: BasicStoreEntity | undefined;
      try {
        // Batch N: the sighting flags M8, the flag stays in the queue.
        const queued = await queueSightingFlag('M8', pushSpy);
        malware = queued.malware;

        // Batch N+1: the sighting is deleted. Elasticsearch has no in-pir yet, but the deleted sighting existed
        // before the batch: the payload gate does not apply, and the queued flag is undone.
        const cursor = await currentCursor();
        await deleteElementById(testContext, ADMIN_USER, queued.sighting.id, STIX_SIGHTING_RELATIONSHIP);
        await queued.handleBatch(await readEventsSince(cursor));

        await expectQueuedFlagUndone(pushSpy, queued.malware, queued.flagEntry);
      } finally {
        pushSpy.mockRestore();
        if (malware) {
          await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
        }
      }
    });

    it('a queued flag is unflagged when an update of its only relationship makes it stop matching', async () => {
      const pushSpy = mockLateWorker();
      let malware: BasicStoreEntity | undefined;
      try {
        // Batch N: the sighting flags M8b, the flag stays in the queue.
        const queued = await queueSightingFlag('M8b', pushSpy);
        malware = queued.malware;

        // Batch N+1: the sighting becomes negative. Elasticsearch has no in-pir yet, but the sighting existed before
        // the batch: the payload gate does not apply, and the queued flag is undone.
        const cursor = await currentCursor();
        await updateAttribute(testContext, ADMIN_USER, queued.sighting.id, STIX_SIGHTING_RELATIONSHIP, [{
          key: 'x_opencti_negative',
          value: [true],
        }]);
        await queued.handleBatch(await readEventsSince(cursor));

        await expectQueuedFlagUndone(pushSpy, queued.malware, queued.flagEntry);
      } finally {
        pushSpy.mockRestore();
        if (malware) {
          await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
        }
      }
    });

    it('a queued flag resting on a relationship created after its batch is unflagged when that relationship is deleted', async () => {
      const [criterion] = pirPending.pir_criteria;
      const m12 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M12` }, ENTITY_TYPE_MALWARE);
      const pushSpy = mockLateWorker();
      try {
        const handleBatch = managerBatchHandler(pirPending);
        const m12OldSighting = await createRelation(testContext, ADMIN_USER, {
          fromId: m12.id,
          toId: o1.id,
          relationship_type: STIX_SIGHTING_RELATIONSHIP,
          attribute_count: 1,
        });

        // Batch N: the older sighting becomes negative. Its events are read before the next sighting is created.
        const batchCursor = await currentCursor();
        await updateAttribute(testContext, ADMIN_USER, m12OldSighting.id, STIX_SIGHTING_RELATIONSHIP, [{
          key: 'x_opencti_negative',
          value: [true],
        }]);
        const batchN = await readEventsSince(batchCursor);
        const batchNEnd = batchN[batchN.length - 1].id;

        // The next sighting is written to Elasticsearch while batch N is evaluated: the re-check of M12, made through
        // Elasticsearch as the older sighting existed before the batch, finds it and flags M12 with it as evidence.
        // It is sighted in S1, not O1, so that it is not merged into the older sighting.
        const m12NewSighting = await createRelation(testContext, ADMIN_USER, {
          fromId: m12.id,
          toId: s1.id,
          relationship_type: STIX_SIGHTING_RELATIONSHIP,
          attribute_count: 1,
        });
        await handleBatch(batchN);
        const flagEntry: PirDecisionInput = {
          sourceId: m12.id,
          explanations: [{
            criterion_id: criterion.id,
            dependencies: [{
              element_id: m12NewSighting.id,
              author_id: null,
            }],
          }],
          unflagCriterionIds: [],
        };
        expect(pushedDecisionEntries(pushSpy)).toEqual([flagEntry]);
        pushSpy.mockClear();

        // Batch N+1 holds the create and the delete of the new sighting. Elasticsearch has no in-pir yet, but the
        // queued flag rests on that sighting: its pair is not eligible for the payload gate, and the flag is undone.
        await deleteElementById(testContext, ADMIN_USER, m12NewSighting.id, STIX_SIGHTING_RELATIONSHIP);
        await handleBatch(await readEventsSince(batchNEnd));

        await expectQueuedFlagUndone(pushSpy, m12, flagEntry);
      } finally {
        pushSpy.mockRestore();
        await deleteElementById(testContext, ADMIN_USER, m12.id, ENTITY_TYPE_MALWARE);
      }
    });

    it('a queued unflag is flagged again when the same explanation matches in the next batch', async () => {
      const [criterion] = pirPending.pir_criteria;
      const m9 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M9` }, ENTITY_TYPE_MALWARE);
      const pushSpy = mockLateWorker();
      try {
        // M9 is flagged through its sighting, and the worker has applied it.
        const flagCursor = await currentCursor();
        const m9Sighting = await createRelation(testContext, ADMIN_USER, {
          fromId: m9.id,
          toId: o1.id,
          relationship_type: STIX_SIGHTING_RELATIONSHIP,
          attribute_count: 1,
        });
        const { decisions } = await evaluate(pirPending, await readEventsSince(flagCursor));
        await applyDecisions(pirPending, decisions);
        const handleBatch = managerBatchHandler(pirPending);

        // Batch N: the sighting becomes negative, the unflag stays in the queue.
        const firstCursorB = await currentCursor();
        await updateAttribute(testContext, ADMIN_USER, m9Sighting.id, STIX_SIGHTING_RELATIONSHIP, [{
          key: 'x_opencti_negative',
          value: [true],
        }]);
        await handleBatch(await readEventsSince(firstCursorB));
        expect(pushedDecisionEntries(pushSpy)).toEqual([{
          sourceId: m9.id,
          explanations: [],
          unflagCriterionIds: [criterion.id],
        }]);
        pushSpy.mockClear();

        // Batch N+1: the sighting is positive again. Elasticsearch still holds the same explanation, but the queued
        // unflag will remove it: the flag must be sent again.
        const secondCursorB = await currentCursor();
        await updateAttribute(testContext, ADMIN_USER, m9Sighting.id, STIX_SIGHTING_RELATIONSHIP, [{
          key: 'x_opencti_negative',
          value: [false],
        }]);
        await handleBatch(await readEventsSince(secondCursorB));

        expect(pushedDecisionEntries(pushSpy)).toEqual([{
          sourceId: m9.id,
          explanations: [{
            criterion_id: criterion.id,
            dependencies: [{
              element_id: m9Sighting.id,
              author_id: null,
            }],
          }],
          unflagCriterionIds: [],
        }]);
      } finally {
        pushSpy.mockRestore();
        await deleteElementById(testContext, ADMIN_USER, m9.id, ENTITY_TYPE_MALWARE);
      }
    });

    it('a queued flag is kept when a relationship that does not match comes in the next batch', async () => {
      const sector = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} queued sector` }, ENTITY_TYPE_IDENTITY_SECTOR);
      const m10 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M10` }, ENTITY_TYPE_MALWARE);
      const pirQueued = await addPir('queued flag', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([['entity_type', ['targets']], ['toId', [sector.id]]]),
      }])]);
      resetCacheForEntity(ENTITY_TYPE_PIR);
      const [criterion] = pirQueued.pir_criteria;
      const pushSpy = mockLateWorker();
      try {
        const handleBatch = managerBatchHandler(pirQueued);

        // Batch N: M10 targets the sector, the flag stays in the queue.
        const firstCursorQ = await currentCursor();
        const m10TargetsSector = await createRelation(testContext, ADMIN_USER, {
          fromId: m10.id,
          toId: sector.id,
          relationship_type: 'targets',
        });
        await handleBatch(await readEventsSince(firstCursorQ));
        expect(pushedDecisionEntries(pushSpy)).toEqual([{
          sourceId: m10.id,
          explanations: [{
            criterion_id: criterion.id,
            dependencies: [{
              element_id: m10TargetsSector.id,
              author_id: null,
            }],
          }],
          unflagCriterionIds: [],
        }]);
        pushSpy.mockClear();

        // Batch N+1: M10 targets O1, a new relationship that does not match. Elasticsearch has no in-pir yet: the
        // payload alone decides no, and that "no" is not sent, so the queued flag, still explained by the first
        // relationship, stays.
        const secondCursorQ = await currentCursor();
        await createRelation(testContext, ADMIN_USER, {
          fromId: m10.id,
          toId: o1.id,
          relationship_type: 'targets',
        });
        await handleBatch(await readEventsSince(secondCursorQ));

        expect(pushSpy).not.toHaveBeenCalled();
      } finally {
        pushSpy.mockRestore();
        await deleteElementById(testContext, ADMIN_USER, m10.id, ENTITY_TYPE_MALWARE);
        await deleteElementById(testContext, ADMIN_USER, sector.id, ENTITY_TYPE_IDENTITY_SECTOR);
      }
    });

    it('a decision holding a flag and an unflag pushes one entry with both, and both again for the same events', async () => {
      const pirTwoCriteria = await addPir('flag and unflag', [
        buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
          kind: PirRuleKind.Entity,
          filters: buildFilters([['malware_types', ['trojan']]]),
        }]),
        buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
          kind: PirRuleKind.Entity,
          filters: buildFilters([['malware_types', ['spyware']]]),
        }]),
      ]);
      resetCacheForEntity(ENTITY_TYPE_PIR);
      const [trojanCriterion, spywareCriterion] = pirTwoCriteria.pir_criteria;
      const flagCursor = await currentCursor();
      const m11 = await createEntity(testContext, ADMIN_USER, {
        name: `${PREFIX} M11`,
        malware_types: ['spyware'],
      }, ENTITY_TYPE_MALWARE);
      const pushSpy = mockLateWorker();
      try {
        // M11 is flagged as a spyware, and the worker has applied it.
        const { decisions } = await evaluate(pirTwoCriteria, await readEventsSince(flagCursor));
        await applyDecisions(pirTwoCriteria, decisions);
        const handleBatch = managerBatchHandler(pirTwoCriteria);

        // Batch N: M11 becomes a trojan. The trojan criterion starts matching, the spyware one stops.
        const cursor = await currentCursor();
        await updateAttribute(testContext, ADMIN_USER, m11.id, ENTITY_TYPE_MALWARE, [{
          key: 'malware_types',
          value: ['trojan'],
        }]);
        const events = await readEventsSince(cursor);
        await handleBatch(events);
        const operations = pushedOperations(pushSpy);
        expect(operations).toEqual([{
          operation: 'pir_apply_decisions',
          input: [{
            sourceId: m11.id,
            explanations: [{
              criterion_id: trojanCriterion.id,
              dependencies: [{
                element_id: m11.id,
                author_id: null,
              }],
            }],
            unflagCriterionIds: [spywareCriterion.id],
          }],
        }]);
        pushSpy.mockClear();

        // Batch N+1: the same events again. Both operations are still in the queue: the full state is sent again.
        await handleBatch(events);

        expect(pushedOperations(pushSpy)).toEqual(operations);
      } finally {
        pushSpy.mockRestore();
        await deleteElementById(testContext, ADMIN_USER, m11.id, ENTITY_TYPE_MALWARE);
      }
    });
  });

  it('an entity deleted in the batch is not evaluated', async () => {
    const cursor = await currentCursor();
    const m7 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M7` }, ENTITY_TYPE_MALWARE);
    await createRelation(testContext, ADMIN_USER, {
      fromId: a1.id,
      toId: m7.id,
      relationship_type: 'uses',
    });
    await deleteElementById(testContext, ADMIN_USER, m7.id, ENTITY_TYPE_MALWARE);

    const {
      decisions,
      metrics,
    } = await evaluate(pirE8, await readEventsSince(cursor));

    // Deleting an entity deletes its in-pir relationship: nothing to evaluate, nothing to send.
    expect(decisions).toEqual([]);
    expect(metrics.elasticQueries).toBe(0);
  });

  it('an evaluation error on one candidate is logged and skipped', async () => {
    const { decisions: expectedDecisions } = await evaluate(pirE9, firstBatch);
    expect(decisionOf(expectedDecisions, m3.id)).toBeDefined();
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , , , , candidates] = args;
      if (candidates.some((candidate) => candidate.id === m3.id)) {
        throw FunctionalError('Evaluation failure for the test');
      }

      return originalEvaluateRule(...args);
    });
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const {
        decisions,
        metrics,
      } = await evaluate(pirE9, firstBatch);

      expect(decisions).toEqual(expectedDecisions.filter((decision) => decision.sourceId !== m3.id));
      expect(metrics.candidateErrors).toBe(1);
      expect(errorSpy).toHaveBeenCalledTimes(1);
      expect(errorSpy.mock.calls[0][1]).toMatchObject({
        pirId: pirE9.id,
        candidateId: m3.id,
      });
    } finally {
      evaluateSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('sends nothing for a pair whose evaluation failed', async () => {
    const { decisions: expectedDecisions } = await evaluate(pirE9, firstBatch);
    // M5 matches neither rule: when its evaluation succeeds, its "no flag" is sent.
    expect(decisionOf(expectedDecisions, m5.id)).toEqual({
      sourceId: m5.id,
      flag: [],
      unflagCriterionIds: [pirE9.pir_criteria[0].id],
    });
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , , , , candidates] = args;
      if (candidates.some((candidate) => candidate.id === m5.id)) {
        throw FunctionalError('Evaluation failure for the test');
      }

      return originalEvaluateRule(...args);
    });
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const {
        decisions,
        metrics,
      } = await evaluate(pirE9, firstBatch);

      expect(decisions).toEqual(expectedDecisions.filter((decision) => decision.sourceId !== m5.id));
      expect(metrics.candidateErrors).toBe(1);
      expect(metrics.unflags).toBe(expectedDecisions.filter((decision) => decision.unflagCriterionIds.length > 0).length - 1);
    } finally {
      evaluateSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('an evaluation error on a flagged candidate keeps its flag', async () => {
    const pirFlaggedFailing = await addPir('flagged then failing', [buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [{
      kind: PirRuleKind.Entity,
      filters: buildFilters([['malware_types', ['rootkit']]]),
    }])]);
    resetCacheForEntity(ENTITY_TYPE_PIR);
    const flagCursor = await currentCursor();
    const mFailing = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M failing`,
      malware_types: ['rootkit'],
    }, ENTITY_TYPE_MALWARE);
    const mHealthy = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M healthy`,
      malware_types: ['rootkit'],
    }, ENTITY_TYPE_MALWARE);
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      // Both malware are flagged, and the worker has applied it.
      const { decisions: flagDecisions } = await evaluate(pirFlaggedFailing, await readEventsSince(flagCursor));
      expect(new Set(flagDecisions.map((decision) => decision.sourceId))).toEqual(new Set([mFailing.id, mHealthy.id]));
      await applyDecisions(pirFlaggedFailing, flagDecisions);

      // Both are updated, the evaluation of one of them fails: nothing is sent for it, it is not unflagged. The other
      // one still matches: its flag is sent again.
      const updateCursor = await currentCursor();
      for (const malware of [mFailing, mHealthy]) {
        await updateAttribute(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE, [{
          key: 'description',
          value: [`${PREFIX} updated`],
        }]);
      }
      const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
        const [, , , , , candidates] = args;
        if (candidates.some((candidate) => candidate.id === mFailing.id)) {
          throw FunctionalError('Evaluation failure for the test');
        }

        return originalEvaluateRule(...args);
      });
      try {
        const {
          decisions,
          metrics,
        } = await evaluate(pirFlaggedFailing, await readEventsSince(updateCursor));

        expect(decisions).toEqual(flagDecisions.filter((decision) => decision.sourceId === mHealthy.id));
        expect(metrics.candidateErrors).toBe(1);
        expect(metrics.unflags).toBe(0);
      } finally {
        evaluateSpy.mockRestore();
      }
    } finally {
      errorSpy.mockRestore();
      await deleteElementById(testContext, ADMIN_USER, mFailing.id, ENTITY_TYPE_MALWARE);
      await deleteElementById(testContext, ADMIN_USER, mHealthy.id, ENTITY_TYPE_MALWARE);
    }
  });

  it('a database error fails the whole batch', async () => {
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockRejectedValue(DatabaseError('Engine down for the test'));
    try {
      await expect(evaluate(pirE9, firstBatch)).rejects.toThrow('Engine down for the test');
    } finally {
      evaluateSpy.mockRestore();
    }
  });

  it('a database error while running a failed criterion again candidate by candidate fails the whole batch', async () => {
    // The first run, over several candidates, fails with a functional error: the criterion is run again candidate by
    // candidate, and the database fails then.
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , , , , candidates] = args;
      if (candidates.length > 1) {
        throw FunctionalError('First run failure for the test');
      }

      throw DatabaseError('Engine down during the retry for the test');
    });
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      await expect(evaluate(pirE9, firstBatch)).rejects.toThrow('Engine down during the retry for the test');
      expect(errorSpy).not.toHaveBeenCalled();
    } finally {
      evaluateSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('an evaluation error on every candidate of a criterion fails the whole batch', async () => {
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockRejectedValue(FunctionalError('Evaluation failure for the test'));
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      await expect(evaluate(pirE9, firstBatch)).rejects.toThrow('Evaluation failure for the test');
    } finally {
      evaluateSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('a criterion run that fails is run again candidate by candidate, with the same decisions', async () => {
    const { decisions: expectedDecisions } = await evaluate(pirE9, firstBatch);
    const originalEvaluateRule = evaluateModule.evaluateRule;
    // The first run of the criterion, over several candidates, fails; the runs of one candidate succeed.
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , , , , candidates] = args;
      if (candidates.length > 1) {
        throw FunctionalError('First run failure for the test');
      }

      return originalEvaluateRule(...args);
    });
    try {
      const {
        decisions,
        metrics,
      } = await evaluate(pirE9, firstBatch);

      expect(decisions).toEqual(expectedDecisions);
      expect(metrics.candidateErrors).toBe(0);
    } finally {
      evaluateSpy.mockRestore();
    }
  });

  describe('pirManagerHandler()', () => {
    const originalGetEntitiesListFromCache = cache.getEntitiesListFromCache;

    /**
     * Make the PIR cache return some PIRs, the other caches as they are.
     *
     * @param pirs The PIRs to return.
     */
    const mockPirCache = (pirs: BasicStoreEntityPir[]) => {
      vi.spyOn(cache, 'getEntitiesListFromCache').mockImplementation(async (context, user, type) => {
        if (type === ENTITY_TYPE_PIR) {
          return pirs;
        }

        return originalGetEntitiesListFromCache(context, user, type);
      });
    };

    /**
     * Find the stored PIR of a parsed PIR.
     *
     * @param pir The parsed PIR.
     * @returns The stored PIR, with its cursor set before the fixtures.
     */
    const storedPirOf = (pir: ParsedPir): BasicStoreEntityPir => ({
      ...storedPirs.find((storedPir) => storedPir.id === pir.id) as BasicStoreEntityPir,
      lastEventId: firstCursor,
    });

    it('pushes the flags to the PIR queue, logs the batch and moves the cursor', async () => {
      const storedPir = storedPirOf(pirE1);
      mockPirCache([storedPir]);
      const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(true as never);
      const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as never);
      const debugSpy = vi.spyOn(logApp, 'debug');
      try {
        await pirManagerHandler();

        // Every push goes to the queue of the PIR. The other candidates re-checked get a "no flag".
        expect(pushSpy.mock.calls.map(([, , queueId]) => queueId)).toEqual(pushSpy.mock.calls.map(() => storedPir.internal_id));
        expect(pushedDecisionEntries(pushSpy).filter(({ explanations }) => explanations.length > 0)).toEqual([{
          sourceId: a1.id,
          explanations: [{
            criterion_id: pirE1.pir_criteria[0].id,
            dependencies: [{
              element_id: a1TargetsS1.id,
              author_id: null,
            }],
          }],
          unflagCriterionIds: [],
        }]);
        const batchLogs = debugSpy.mock.calls.filter(([message]) => message === '[OPENCTI-MODULE] PIR manager batch');
        expect(batchLogs).toHaveLength(1);
        expect((batchLogs[0][1] as { pir_batch: PirEngineMetrics }).pir_batch).toMatchObject({
          pirId: storedPir.id,
          flags: 1,
        });
        expect((batchLogs[0][1] as { pir_batch: PirEngineMetrics }).pir_batch.events).toBeGreaterThan(0);
        expect(updatePirSpy).toHaveBeenCalledTimes(1);
        expect(updatePirSpy.mock.calls[0][4]).toEqual({ auditLogEnabled: false });
        expect(updatePirSpy.mock.calls[0][3][0].value[0]).not.toBe(firstCursor);
      } finally {
        vi.mocked(cache.getEntitiesListFromCache).mockRestore();
        pushSpy.mockRestore();
        updatePirSpy.mockRestore();
        debugSpy.mockRestore();
      }
    });

    it('does not move the cursor when the evaluation of the batch fails, and logs the metrics of the failed batch', async () => {
      const storedPir = storedPirOf(pirE1);
      mockPirCache([storedPir]);
      const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockRejectedValue(DatabaseError('Engine down for the test'));
      const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as never);
      const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
      const debugSpy = vi.spyOn(logApp, 'debug');
      try {
        await pirManagerHandler();

        expect(updatePirSpy).not.toHaveBeenCalled();
        const batchLogs = debugSpy.mock.calls.filter(([message]) => message === '[OPENCTI-MODULE] PIR manager batch');
        expect(batchLogs).toHaveLength(1);
        expect((batchLogs[0][1] as { pir_batch: PirEngineMetrics }).pir_batch).toMatchObject({
          pirId: storedPir.id,
          failed: true,
        });
      } finally {
        vi.mocked(cache.getEntitiesListFromCache).mockRestore();
        evaluateSpy.mockRestore();
        updatePirSpy.mockRestore();
        errorSpy.mockRestore();
        debugSpy.mockRestore();
      }
    });

    it('a push failing on the second message fails the batch, the cursor does not move', async () => {
      const pushFailingPir = await addPir('handler push failing', [buildCriterion([ENTITY_TYPE_INTRUSION_SET], FilterMode.And, [{
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([['entity_type', ['targets']], ['toId', [s1.id]]]),
      }])]);
      resetCacheForEntity(ENTITY_TYPE_PIR);
      const storedPir = storedPirOf(pushFailingPir);
      mockPirCache([storedPir]);
      const [criterion] = pushFailingPir.pir_criteria;
      const decisions = fakeDecisions(criterion.id, 'push-failing', 450);
      const evaluateSpy = vi.spyOn(engineModule, 'evaluatePirBatch').mockResolvedValue(decisions);
      const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(true as never);
      pushSpy
        .mockResolvedValueOnce(true as never)
        .mockRejectedValueOnce(new Error('Queue down for the test'));
      const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as never);
      const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
      try {
        await pirManagerHandler();

        expect(pushSpy).toHaveBeenCalledTimes(2);
        expect(updatePirSpy).not.toHaveBeenCalled();
        const failureLogs = errorSpy.mock.calls
          .filter(([message]) => message === '[OPENCTI-MODULE] Pir batch evaluation failed, the Pir cursor does not move');
        expect(failureLogs).toHaveLength(1);
        expect(failureLogs[0][1]).toMatchObject({ pirId: storedPir.id });
      } finally {
        vi.mocked(cache.getEntitiesListFromCache).mockRestore();
        evaluateSpy.mockRestore();
        pushSpy.mockRestore();
        updatePirSpy.mockRestore();
        errorSpy.mockRestore();
      }
    });

    it('does not update the cursor when the stream does not advance', async () => {
      const storedPir = storedPirOf(pirE1);
      mockPirCache([storedPir]);
      const fetchSpy = vi.spyOn(streamHandler, 'fetchStreamEventsRangeFromEventId').mockResolvedValue({ lastEventId: storedPir.lastEventId });
      const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as never);
      try {
        await pirManagerHandler();

        expect(updatePirSpy).not.toHaveBeenCalled();
      } finally {
        vi.mocked(cache.getEntitiesListFromCache).mockRestore();
        fetchSpy.mockRestore();
        updatePirSpy.mockRestore();
      }
    });

    it('skips a PIR stored with old-shape criteria with one warning, and serves the other PIRs in the same run', async () => {
      const storedPir = storedPirOf(pirNeighbour);
      const oldShapePirId = uuidv4();
      const oldShapePir = {
        ...storedPir,
        id: oldShapePirId,
        internal_id: oldShapePirId,
        pir_criteria: [{
          filters: JSON.stringify(buildFilters([['entity_type', ['targets']], ['toId', [s1.id]]])),
          weight: 1,
        }],
      } as unknown as BasicStoreEntityPir;
      mockPirCache([oldShapePir, storedPir]);
      const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(true as never);
      const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as never);
      const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

      /**
       * List the PIRs reported as skipped because of their criteria shape.
       *
       * @returns The ids of the reported PIRs, one per warning.
       */
      const skippedPirIds = () => warnSpy.mock.calls
        .filter(([message]) => message === '[OPENCTI-MODULE] Pir criteria are not in the rules shape, Pir skipped')
        .map(([, meta]) => (meta as { pirId: string }).pirId);
      try {
        await pirManagerHandler();

        // The valid PIR flags A1 in the same run (the other candidates re-checked get a "no flag"), and only its cursor
        // moves.
        expect(pushedDecisionEntries(pushSpy).filter(({ explanations }) => explanations.length > 0)).toEqual([{
          sourceId: a1.id,
          explanations: [{
            criterion_id: pirNeighbour.pir_criteria[0].id,
            dependencies: [{
              element_id: a1TargetsS1.id,
              author_id: null,
            }],
          }],
          unflagCriterionIds: [],
        }]);
        expect(new Set(pushSpy.mock.calls.map(([, , queueId]) => queueId))).toEqual(new Set([storedPir.internal_id]));
        expect(updatePirSpy).toHaveBeenCalledTimes(1);
        expect(updatePirSpy.mock.calls[0][2]).toBe(storedPir.id);
        expect(skippedPirIds()).toEqual([oldShapePirId]);

        // The next run does not report the old-shape PIR again.
        await pirManagerHandler();

        expect(skippedPirIds()).toEqual([oldShapePirId]);
        expect(updatePirSpy.mock.calls.map(([, , pirId]) => pirId)).toEqual([storedPir.id, storedPir.id]);
      } finally {
        vi.mocked(cache.getEntitiesListFromCache).mockRestore();
        pushSpy.mockRestore();
        updatePirSpy.mockRestore();
        warnSpy.mockRestore();
      }
    });

    it('a PIR whose batch fails does not stop the other PIRs', async () => {
      /**
       * Build the criterion of threats targeting the sector S1.
       *
       * @returns The criterion input.
       */
      const targetsS1Criterion = () => buildCriterion([ENTITY_TYPE_INTRUSION_SET], FilterMode.And, [{
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: buildFilters([['entity_type', ['targets']], ['toId', [s1.id]]]),
      }]);
      const failingPir = await addPir('handler failing', [targetsS1Criterion()]);
      const servedPir = await addPir('handler served', [targetsS1Criterion()]);
      resetCacheForEntity(ENTITY_TYPE_PIR);
      const storedFailingPir = storedPirOf(failingPir);
      const storedServedPir = storedPirOf(servedPir);
      mockPirCache([storedFailingPir, storedServedPir]);
      const [failingCriterion] = failingPir.pir_criteria;
      const originalEvaluateRule = evaluateModule.evaluateRule;
      const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
        const [, , evaluatedCriterion] = args;
        if (evaluatedCriterion.id === failingCriterion.id) {
          throw DatabaseError('Engine down for one PIR for the test');
        }

        return originalEvaluateRule(...args);
      });
      const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(true as never);
      const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as never);
      const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
      try {
        await pirManagerHandler();

        // The served PIR flags A1 and moves its cursor, the failing one does neither.
        expect(pushedOperations(pushSpy)).toEqual([{
          operation: 'pir_apply_decisions',
          input: [{
            sourceId: a1.id,
            explanations: [{
              criterion_id: servedPir.pir_criteria[0].id,
              dependencies: [{
                element_id: a1TargetsS1.id,
                author_id: null,
              }],
            }],
            unflagCriterionIds: [],
          }],
        }]);
        expect(pushSpy.mock.calls.map(([, , queueId]) => queueId)).toEqual([storedServedPir.internal_id]);
        expect(updatePirSpy.mock.calls.map(([, , pirId]) => pirId)).toEqual([storedServedPir.id]);
      } finally {
        vi.mocked(cache.getEntitiesListFromCache).mockRestore();
        evaluateSpy.mockRestore();
        pushSpy.mockRestore();
        updatePirSpy.mockRestore();
        errorSpy.mockRestore();
      }
    });
  });
});
