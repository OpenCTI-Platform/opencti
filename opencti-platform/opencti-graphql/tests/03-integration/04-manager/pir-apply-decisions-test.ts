import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { GraphQLError } from 'graphql';
import { ADMIN_USER, buildStandardUser, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { createEntity, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import * as middlewareLoader from '../../../src/database/middleware-loader';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import * as cache from '../../../src/database/cache';
import { resetCacheForEntity } from '../../../src/database/cache';
import { buildRelationData } from '../../../src/database/data-builder';
import { inferIndexFromConceptType } from '../../../src/database/utils';
import * as engine from '../../../src/database/engine';
import { elUpdate } from '../../../src/database/engine';
import * as streamHandler from '../../../src/database/stream/stream-handler';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo, storeDeleteEvent } from '../../../src/database/stream/stream-handler';
import * as masterLock from '../../../src/lock/master-lock';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { unregisterConnector } from '../../../src/modules/connector/connector-rabbitmq';
import { deletePir, pirAdd, pirFlagElement, pirUnflagElement, updatePir } from '../../../src/modules/pir/pir-domain';
import { PIR_GROUP_DEADLINE_MS, pirApplyDecisions, pirGroupClock } from '../../../src/modules/pir/pir-apply-decisions';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import { logApp } from '../../../src/config/conf';
import { DatabaseError, FORBIDDEN_ACCESS, FUNCTIONAL_ERROR, FunctionalError, PIR_BATCH_RETRY, PirBatchRetryError, TYPE_LOCK_ERROR } from '../../../src/config/errors';
import { hideGraphqlErrorDetails } from '../../../src/graphql/graphql';
import { type FilterGroup, FilterMode, FilterOperator, type PirDecisionInput, PirRuleKind, PirRelationshipSide, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import {
  type BasicStoreEntityPir,
  type BasicStoreRelationPir,
  ENTITY_TYPE_PIR,
  type PirExplanation,
  type PirInformation,
  pirDecisionsLockId,
} from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, StoreObject } from '../../../src/types/store';
import type { DataEvent, SseEvent, UpdateEvent } from '../../../src/types/event';
import type { StixRelation } from '../../../src/types/stix-2-1-sro';

const PREFIX = 'pir-apply-decisions';

const IN_PIR_REFS_FIELD = `rel_${RELATION_IN_PIR}.internal_id`;

// The entities deleted by their test.
const DELETED_BY_TEST = new Set(['D1', 'D2', 'S3', 'S6', 'S7']);

const APPLY_DECISIONS_QUERY = `
  mutation pirApplyDecisions($id: ID!, $input: [PirDecisionInput!]!) {
    pirApplyDecisions(id: $id, input: $input) {
      applied
      skipped
    }
  }
`;

/**
 * Build a filter group whose filters are AND-ed, each filter given as [key, values].
 *
 * @param filters The filters of the group.
 * @returns A filter group.
 */
const buildFilters = (filters: [string, string[]][]): FilterGroup => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: filters.map(([key, values]) => ({
    key: [key],
    values,
    operator: FilterOperator.Eq,
    mode: FilterMode.Or,
  })),
});

/**
 * Read the stream events published after a cursor, the internal ones included: in-pir events are internal.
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
    {
      streamBatchSize: 10000,
      withInternal: true,
    },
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
 * Run a painless script on a stored source, to build a stored state the platform leaves after a half-done write.
 *
 * @param source The source.
 * @param script The painless source of the script.
 * @param params The params of the script.
 */
const scriptOnSource = async (source: BasicStoreEntity, script: string, params: Record<string, unknown>) => {
  const stored = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, source.id);
  await elUpdate(
    testContext,
    stored._index,
    stored.internal_id,
    {
      script: {
        source: script,
        lang: 'painless',
        params,
      },
    },
  );
};

/**
 * Delete an entity in the store and in the stream, as a deletion does, but without taking its lock: a call
 * already holding the lock of the entity finds it gone.
 *
 * @param source The entity.
 */
const deleteWithoutLock = async (source: BasicStoreEntity) => {
  const stored = await storeLoadByIdWithRefs(testContext, ADMIN_USER, source.id) as StoreObject;
  await engine.elDeleteElements(testContext, ADMIN_USER, [stored]);
  await storeDeleteEvent(testContext, ADMIN_USER, stored);
};

/**
 * Index one more in-pir relationship between a source and a PIR, as a merge of two flagged entities leaves it: the
 * source then holds two relationships with the PIR.
 *
 * @param target The PIR.
 * @param source The source.
 * @param explanations The explanations of the relationship.
 * @param score The score of the relationship.
 */
const addInPirDuplicate = async (
  target: BasicStoreEntityPir,
  source: BasicStoreEntity,
  explanations: PirExplanation[],
  score: number,
) => {
  const from = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, source.id);
  const {
    element,
    relations,
  } = await buildRelationData(
    testContext,
    ADMIN_USER,
    {
      _index: inferIndexFromConceptType(RELATION_IN_PIR),
      relationship_type: RELATION_IN_PIR,
      confidence: 100,
      fromId: null,
      toId: null,
      pir_explanation: explanations,
      pir_score: score,
      entity_type: RELATION_IN_PIR,
      from,
      to: target,
    },
  );
  await engine.elIndexElements(testContext, ADMIN_USER, RELATION_IN_PIR, [element, ...relations]);
};

describe('PIR apply decisions in batches', () => {
  const malwares: Record<string, BasicStoreEntity> = {};
  let a1: BasicStoreEntity;
  let pir: BasicStoreEntityPir;
  // A PIR with the same criteria, written through the single-entity mutations.
  let twin: BasicStoreEntityPir;
  // Two PIRs whose light criterion alone scores 0, the second one written through the single-entity mutations.
  let tiny: BasicStoreEntityPir;
  let tinyTwin: BasicStoreEntityPir;

  /**
   * The decision flagging an entity for some criteria of a PIR, A1 as the dependency of each one.
   *
   * @param target The PIR.
   * @param sourceId The id of the entity.
   * @param criteria The positions of the criteria to flag.
   * @returns The decision.
   */
  const flag = (target: BasicStoreEntityPir, sourceId: string, criteria: number[]): PirDecisionInput => ({
    sourceId,
    explanations: criteria.map((criterion) => ({
      criterion_id: target.pir_criteria[criterion].id,
      dependencies: [{ element_id: a1.id }],
    })),
    unflagCriterionIds: [],
  });

  /**
   * The decision unflagging an entity for some criteria of a PIR.
   *
   * @param target The PIR.
   * @param sourceId The id of the entity.
   * @param criteria The positions of the criteria to unflag.
   * @returns The decision.
   */
  const unflag = (target: BasicStoreEntityPir, sourceId: string, criteria: number[]): PirDecisionInput => ({
    sourceId,
    explanations: [],
    unflagCriterionIds: criteria.map((criterion) => target.pir_criteria[criterion].id),
  });

  /**
   * Apply decisions one by one through the single-entity mutations, as the worker did before the batches.
   *
   * @param target The PIR.
   * @param decisions The decisions.
   */
  const applyOneByOne = async (target: BasicStoreEntityPir, decisions: PirDecisionInput[]) => {
    for (const {
      sourceId,
      explanations,
      unflagCriterionIds,
    } of decisions) {
      if (unflagCriterionIds.length > 0) {
        await pirUnflagElement(
          testContext,
          PIR_MANAGER_USER,
          target.id,
          {
            sourceId,
            criterionIds: unflagCriterionIds,
          },
        );
      }
      if (explanations.length > 0) {
        await pirFlagElement(
          testContext,
          PIR_MANAGER_USER,
          target.id,
          {
            sourceId,
            explanations,
          },
        );
      }
    }
  };

  /**
   * The in-pir relationships between an entity and a PIR.
   *
   * @param target The PIR.
   * @param sourceId The id of the entity.
   * @returns The relationships.
   */
  const inPirOf = (target: BasicStoreEntityPir, sourceId: string) => fullRelationsList<BasicStoreRelationPir>(
    testContext,
    ADMIN_USER,
    RELATION_IN_PIR,
    {
      fromId: sourceId,
      toId: target.id,
    },
  );

  /**
   * The stored state of an entity for a PIR, the criteria given by their position so that two PIRs compare.
   *
   * @param target The PIR.
   * @param sourceId The id of the entity.
   * @returns Its relationships (criteria, dependencies, score), the score of its PIR information and its in-pir refs.
   */
  const storedStateOf = async (target: BasicStoreEntityPir, sourceId: string) => {
    const criteria = target.pir_criteria.map((criterion) => criterion.id);
    const relationships = await inPirOf(target, sourceId);
    const source = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, sourceId);
    const information = ((source.pir_information ?? []) as PirInformation[]).filter((item) => item.pir_id === target.id);
    const refs = ((source[RELATION_IN_PIR] ?? []) as string[]).filter((id) => id === target.id);

    return {
      relationships: relationships.map((relationship) => ({
        explanations: relationship.pir_explanation
          .map((explanation) => ({
            criterion: criteria.indexOf(explanation.criterion.id),
            dependencies: explanation.dependencies.map((dependency) => dependency.element_id),
          }))
          .sort((left, right) => left.criterion - right.criterion),
        score: relationship.pir_score,
      })),
      scores: information.map((item) => item.pir_score),
      refs: refs.length,
    };
  };

  /**
   * The expected stored state of an entity flagged for some criteria.
   *
   * @param criteria The positions of the criteria explained.
   * @param score The score.
   * @returns The stored state.
   */
  const flaggedState = (criteria: number[], score: number) => ({
    relationships: [{
      explanations: criteria.map((criterion) => ({
        criterion,
        dependencies: [a1.id],
      })),
      score,
    }],
    scores: [score],
    refs: 1,
  });

  const NOT_FLAGGED = {
    relationships: [],
    scores: [],
    refs: 0,
  };

  /**
   * Apply decisions expecting some of them to be reported for retry.
   *
   * @param target The PIR.
   * @param decisions The decisions.
   * @returns The source ids reported, sorted.
   */
  const applyExpectingRetry = async (target: BasicStoreEntityPir, decisions: PirDecisionInput[]): Promise<string[]> => {
    const error = await pirApplyDecisions(testContext, PIR_MANAGER_USER, target.id, decisions)
      .catch((err: GraphQLError) => err);

    expect(error).toMatchObject({
      extensions: {
        code: PIR_BATCH_RETRY,
        data: { pirId: target.id },
      },
    });
    const { sourceIds } = (error as GraphQLError).extensions.data as { sourceIds: string[] };

    return [...sourceIds].sort();
  };

  /**
   * The in-pir events of a PIR among stream events.
   *
   * @param events The stream events.
   * @param target The PIR.
   * @returns The type of each event and the id of the entity of its relationship, in stream order.
   */
  const inPirEvents = (events: SseEvent<DataEvent>[], target: BasicStoreEntityPir) => events
    .map((event) => ({
      type: event.data.type,
      relationship: event.data.data as unknown as StixRelation,
    }))
    .filter(({ relationship }) => relationship.relationship_type === RELATION_IN_PIR
      && relationship.extensions[STIX_EXT_OCTI].target_ref === target.id)
    .map(({
      type,
      relationship,
    }) => ({
      type,
      sourceId: relationship.extensions[STIX_EXT_OCTI].source_ref,
    }));

  /**
   * The shape of the in-pir events of a PIR, by event type: what two PIRs written the same way have in common.
   *
   * @param events The stream events.
   * @param target The PIR.
   * @returns For each event type: its message, its keys, the keys of its STIX data and of its extension, the keys of
   * its context, the operations of its patch and the fields of its changes.
   */
  const inPirEventShapes = (events: SseEvent<DataEvent>[], target: BasicStoreEntityPir) => {
    const shapes = events
      .map((event) => event.data as UpdateEvent)
      .filter((data) => (data.data as unknown as StixRelation).relationship_type === RELATION_IN_PIR
        && (data.data as unknown as StixRelation).extensions[STIX_EXT_OCTI].target_ref === target.id)
      .map((data) => {
        const extension = (data.data as unknown as StixRelation).extensions[STIX_EXT_OCTI];

        return [data.type, {
          message: data.message.replaceAll(target.name, '<pir>'),
          keys: Object.keys(data).sort(),
          stixKeys: Object.keys(data.data).sort(),
          // The in-pir refs of the source depend on the other PIR, flagged by the other path: left out.
          extensionKeys: Object.keys(extension)
            .filter((key) => key !== 'source_ref_pir_refs')
            .sort(),
          contextKeys: Object.keys(data.context ?? {}).sort(),
          patch: (data.context?.patch ?? []).map((operation) => `${operation.op} ${operation.path}`).sort(),
          changes: (data.context?.changes ?? []).map((change) => change.field).sort(),
        }] as const;
      });

    return Object.fromEntries(shapes);
  };

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    a1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A1` }, ENTITY_TYPE_INTRUSION_SET);
    const names = [
      'M1', 'M2', 'M3', 'U1', 'U2', 'I1', 'D1', 'D2', 'R1', 'R2', 'R3', 'R4', 'K1', 'Z1', 'Z2', 'G1',
      'L1', 'L2', 'L3', 'L4', 'P1', 'P2', 'W1', 'W2', 'W3', 'W4', 'X1', 'E1', 'E2', 'G2', 'C1', 'C2',
      'S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7', 'N1', 'F1', 'Y1', 'Y2', 'Y3', 'Y4', 'Y5', 'Y6',
      'J1', 'J2', 'O1', 'O2', 'RS1', 'RS2', 'RS3', 'RS4', 'RS5',
    ];
    for (const name of names) {
      malwares[name] = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} ${name}` }, ENTITY_TYPE_MALWARE);
    }

    const rule = {
      kind: PirRuleKind.Relationship,
      relationship_side: PirRelationshipSide.To,
      filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
    };
    /**
     * Create a PIR with two criteria, light and heavy.
     *
     * @param name The name of the PIR.
     * @param heavyWeight The weight of the heavy criterion, the light one weighing 1.
     * @returns The PIR.
     */
    const addPir = async (name: string, heavyWeight: number) => await pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} ${name}`,
        pir_type: PirType.ThreatLandscape,
        pir_rescan_days: 0,
        pir_filters: buildFilters([]),
        pir_criteria: [
          {
            name: `${PREFIX} light`,
            weight: 1,
            entity_types_to_flag: [ENTITY_TYPE_MALWARE],
            mode: FilterMode.And,
            rules: [rule],
          },
          {
            name: `${PREFIX} heavy`,
            weight: heavyWeight,
            entity_types_to_flag: [ENTITY_TYPE_MALWARE],
            mode: FilterMode.And,
            rules: [rule],
          },
        ],
      },
    ) as BasicStoreEntityPir;
    pir = await addPir('pir', 3);
    twin = await addPir('twin', 3);
    // 1 out of 301 rounds down to a score of 0.
    tiny = await addPir('tiny', 300);
    tinyTwin = await addPir('tiny twin', 300);
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  afterAll(async () => {
    for (const created of [pir, twin, tiny, tinyTwin]) {
      if (created) {
        await deletePir(testContext, ADMIN_USER, created.id);
      }
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    // Deleting the entities deletes their relationships.
    for (const [name, malware] of Object.entries(malwares)) {
      if (!DELETED_BY_TEST.has(name)) {
        await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
      }
    }
    if (a1) {
      await deleteElementById(testContext, ADMIN_USER, a1.id, ENTITY_TYPE_INTRUSION_SET);
    }
    vi.restoreAllMocks();
  });

  it('creates, updates and deletes as the single-entity mutations do, with one event per written entry', async () => {
    const {
      M1,
      M2,
      M3,
    } = malwares;
    // M1 and M2 are flagged for the light criterion.
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, M1.id, [0]), flag(pir, M2.id, [0])]))
      .toEqual({ applied: 2, skipped: 0 });
    await applyOneByOne(twin, [flag(twin, M1.id, [0]), flag(twin, M2.id, [0])]);
    const [flaggedM1] = await inPirOf(pir, M1.id);
    const cursor = await currentCursor();

    // M1 gains the heavy criterion, M2 loses the light one, M3 is flagged for both.
    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [
      flag(pir, M1.id, [1]),
      unflag(pir, M2.id, [0]),
      flag(pir, M3.id, [0, 1]),
    ]);
    await applyOneByOne(twin, [
      flag(twin, M1.id, [1]),
      unflag(twin, M2.id, [0]),
      flag(twin, M3.id, [0, 1]),
    ]);

    expect(result).toEqual({ applied: 3, skipped: 0 });
    expect(await storedStateOf(pir, M1.id)).toEqual(flaggedState([0, 1], 100));
    expect(await storedStateOf(pir, M2.id)).toEqual(NOT_FLAGGED);
    expect(await storedStateOf(pir, M3.id)).toEqual(flaggedState([0, 1], 100));
    for (const source of [M1, M2, M3]) {
      expect(await storedStateOf(pir, source.id)).toEqual(await storedStateOf(twin, source.id));
    }

    // The created relationship holds the same fields as the one created by the single-entity flag.
    const [batchCreated] = await inPirOf(pir, M3.id);
    const [singleCreated] = await inPirOf(twin, M3.id);
    expect(Object.keys(await internalLoadById(testContext, ADMIN_USER, batchCreated.id)).sort())
      .toEqual(Object.keys(await internalLoadById(testContext, ADMIN_USER, singleCreated.id)).sort());
    // As the single-entity path, an update of an in-pir relationship does not move its update date.
    const [updatedM1] = await inPirOf(pir, M1.id);
    expect(updatedM1.updated_at).toEqual(flaggedM1.updated_at);

    const events = await readEventsSince(cursor);
    expect(inPirEvents(events, pir)).toEqual([
      { type: 'create', sourceId: M3.id },
      { type: 'update', sourceId: M1.id },
      { type: 'delete', sourceId: M2.id },
    ]);
    // The single-entity mutations emit the same events, with the same content.
    expect(inPirEvents(events, twin).map(({ type }) => type).sort()).toEqual(['create', 'delete', 'update']);
    const batchShapes = inPirEventShapes(events, pir);
    expect(batchShapes.update.changes).toEqual(['in-pir--pir_explanation', 'in-pir--pir_score']);
    expect(batchShapes).toEqual(inPirEventShapes(events, twin));
  });

  it('applied twice, writes nothing and emits nothing the second time', async () => {
    const {
      U1,
      U2,
    } = malwares;
    const decisions = [flag(pir, U1.id, [0]), flag(pir, U2.id, [0, 1])];
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions)).toEqual({ applied: 2, skipped: 0 });
    const [firstU1] = await inPirOf(pir, U1.id);
    const [firstU2] = await inPirOf(pir, U2.id);
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(result).toEqual({ applied: 0, skipped: 0 });
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
    const [secondU1] = await inPirOf(pir, U1.id);
    const [secondU2] = await inPirOf(pir, U2.id);
    expect(secondU1.updated_at).toEqual(firstU1.updated_at);
    expect(secondU2.updated_at).toEqual(firstU2.updated_at);
    expect(await storedStateOf(pir, U1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, U2.id)).toEqual(flaggedState([0, 1], 100));
  });

  it('writes nothing and emits no event for a full-state message on unchanged sources', async () => {
    const {
      O1,
      O2,
    } = malwares;
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, O1.id, [0])])).toEqual({ applied: 1, skipped: 0 });
    const [firstO1] = await inPirOf(pir, O1.id);
    const cursor = await currentCursor();

    // O1: its flag as stored, and an unflag of the heavy criterion it does not hold. O2: never flagged, unflagged.
    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [
      {
        ...flag(pir, O1.id, [0]),
        unflagCriterionIds: [pir.pir_criteria[1].id],
      },
      unflag(pir, O2.id, [0]),
    ]);

    expect(result).toEqual({ applied: 0, skipped: 0 });
    expect(await currentCursor()).toEqual(cursor);
    const [secondO1] = await inPirOf(pir, O1.id);
    expect(secondO1.updated_at).toEqual(firstO1.updated_at);
    expect(await storedStateOf(pir, O1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, O2.id)).toEqual(NOT_FLAGGED);
  });

  it('an unflag-only entry on a source never flagged writes nothing and emits nothing', async () => {
    // K1 is never flagged for the PIR by this file.
    const { K1 } = malwares;
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [unflag(pir, K1.id, [0, 1])]);

    expect(result).toEqual({ applied: 0, skipped: 0 });
    expect(await storedStateOf(pir, K1.id)).toEqual(NOT_FLAGGED);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('applies once a source sent under its standard id and its internal id', async () => {
    const { I1 } = malwares;
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [
      flag(pir, I1.standard_id, [0]),
      flag(pir, I1.id, [1]),
    ]);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, I1.id)).toEqual(flaggedState([0, 1], 100));
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([{ type: 'create', sourceId: I1.id }]);
  });

  it('skips the sources deleted before the call, without locking', async () => {
    const {
      D1,
      D2,
    } = malwares;
    await deleteElementById(testContext, ADMIN_USER, D1.id, ENTITY_TYPE_MALWARE);
    await deleteElementById(testContext, ADMIN_USER, D2.id, ENTITY_TYPE_MALWARE);
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    const cursor = await currentCursor();
    try {
      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, D1.id, [0]), flag(pir, D2.id, [0])]);

      expect(result).toEqual({ applied: 0, skipped: 2 });
      expect(lockSpy).not.toHaveBeenCalled();
      expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
    } finally {
      lockSpy.mockRestore();
    }
  });

  it('loads nothing for an empty input', async () => {
    const findSpy = vi.spyOn(middlewareLoader, 'internalFindByIds');
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    try {
      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, []);

      expect(result).toEqual({ applied: 0, skipped: 0 });
      expect(findSpy).not.toHaveBeenCalled();
      expect(lockSpy).not.toHaveBeenCalled();
    } finally {
      findSpy.mockRestore();
      lockSpy.mockRestore();
    }
  });

  it('puts back the in-pir ref of a source that lost it, without event', async () => {
    const { R1 } = malwares;
    const decisions = [flag(pir, R1.id, [0])];
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions)).toEqual({ applied: 1, skipped: 0 });
    await scriptOnSource(
      R1,
      'if (ctx._source[params.field] != null) { ctx._source[params.field].removeIf(id -> id == params.id); }',
      {
        field: IN_PIR_REFS_FIELD,
        id: pir.id,
      },
    );
    expect((await storedStateOf(pir, R1.id)).refs).toBe(0);
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, R1.id)).toEqual(flaggedState([0], 25));
    // The relationship does not change: only its source is repaired.
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('leaves the PIR id once on a source holding it twice, without event', async () => {
    const { R2 } = malwares;
    const decisions = [flag(pir, R2.id, [1])];
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions)).toEqual({ applied: 1, skipped: 0 });
    await scriptOnSource(
      R2,
      'ctx._source[params.field].add(params.id);',
      {
        field: IN_PIR_REFS_FIELD,
        id: pir.id,
      },
    );
    expect((await storedStateOf(pir, R2.id)).refs).toBe(2);
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, R2.id)).toEqual(flaggedState([1], 75));
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('cleans the ref and the PIR information of a source with no relationship, without event', async () => {
    const { R3 } = malwares;
    await scriptOnSource(
      R3,
      'if (ctx._source[params.field] == null) { ctx._source[params.field] = []; } ctx._source[params.field].add(params.id);'
      + ' ctx._source.pir_information = [params.information];',
      {
        field: IN_PIR_REFS_FIELD,
        id: pir.id,
        information: {
          pir_id: pir.id,
          pir_score: 25,
          last_pir_score_date: new Date().toISOString(),
        },
      },
    );
    expect(await storedStateOf(pir, R3.id)).toEqual({
      relationships: [],
      scores: [25],
      refs: 1,
    });
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [unflag(pir, R3.id, [0])]);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, R3.id)).toEqual(NOT_FLAGGED);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('creates the relationship of a source holding a leftover ref, the ref left once', async () => {
    const { R4 } = malwares;
    await scriptOnSource(
      R4,
      'if (ctx._source[params.field] == null) { ctx._source[params.field] = []; } ctx._source[params.field].add(params.id);',
      {
        field: IN_PIR_REFS_FIELD,
        id: pir.id,
      },
    );
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, R4.id, [0])]);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, R4.id)).toEqual(flaggedState([0], 25));
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([{ type: 'create', sourceId: R4.id }]);
  });

  it('applies to a source stored without stix ids', async () => {
    // Deleted with the others.
    malwares.T1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} T1` }, ENTITY_TYPE_MALWARE);
    const { T1 } = malwares;
    await scriptOnSource(T1, 'ctx._source.remove(params.field);', { field: 'x_opencti_stix_ids' });
    expect((await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, T1.id)).x_opencti_stix_ids).toBeUndefined();

    try {
      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, T1.id, [0])]);

      expect(result).toEqual({ applied: 1, skipped: 0 });
      expect(await storedStateOf(pir, T1.id)).toEqual(flaggedState([0], 25));
    } finally {
      // As stored by the platform, for the deletion event of the entity.
      await scriptOnSource(T1, 'ctx._source[params.field] = [];', { field: 'x_opencti_stix_ids' });
    }
  });

  it('updates the score alone of a relationship scored with other weights, with one update event', async () => {
    // Deleted with the others.
    malwares.T2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} T2` }, ENTITY_TYPE_MALWARE);
    const { T2 } = malwares;
    const decisions = [flag(pir, T2.id, [0])];
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions)).toEqual({ applied: 1, skipped: 0 });
    // The relationship and its source as a PIR weighing its criteria otherwise left them.
    const [relationship] = await inPirOf(pir, T2.id);
    await elUpdate(
      testContext,
      relationship._index,
      relationship.internal_id,
      { doc: { pir_score: 50 } },
    );
    await scriptOnSource(
      T2,
      'ctx._source.pir_information.find(item -> item.pir_id == params.id).pir_score = params.score;',
      {
        id: pir.id,
        score: 50,
      },
    );
    expect(await storedStateOf(pir, T2.id)).toEqual(flaggedState([0], 50));
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, T2.id)).toEqual(flaggedState([0], 25));
    const events = await readEventsSince(cursor);
    expect(inPirEvents(events, pir)).toEqual([{ type: 'update', sourceId: T2.id }]);
    // As updateAttributeRaw: the explanations do not change, only the score is in the changes.
    const update = events
      .map((event) => event.data as UpdateEvent)
      .find((event) => {
        const stixRelationship = event.data as unknown as StixRelation;

        return stixRelationship.relationship_type === RELATION_IN_PIR
          && stixRelationship.extensions[STIX_EXT_OCTI].source_ref === T2.id;
      }) as UpdateEvent;
    expect(update.context.changes.map((change) => change.field)).toEqual([`${RELATION_IN_PIR}--pir_score`]);
  });

  it('applies under its source an entry sent under an alias id, and reports it under that id to retry', async () => {
    // Deleted with the others.
    malwares.T3 = await createEntity(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} T3`,
        aliases: [`${PREFIX} T3 alias`],
      },
      ENTITY_TYPE_MALWARE,
    );
    const { T3 } = malwares;
    const stored = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, T3.id);
    const [aliasId] = stored.i_aliases_ids ?? [];
    expect(aliasId).toBeDefined();
    const decisions = [flag(pir, aliasId, [0])];

    // The decisions of the PIR locked longer than the wait: the entry is reported under the id it was sent under.
    const held = await masterLock.lockResources([pirDecisionsLockId(pir.id)]);
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, decisions);
    } finally {
      await held.unlock();
    }
    expect(failed).toEqual([aliasId]);
    expect(await storedStateOf(pir, T3.id)).toEqual(NOT_FLAGGED);

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, T3.id)).toEqual(flaggedState([0], 25));
  });

  describe('the guards of the rescan entries', () => {
    /**
     * Create an entity to be a dependency, then delete it: its id stands for evidence deleted since the scan read it.
     *
     * @param name The name of the entity.
     * @returns The id of the deleted entity.
     */
    const deletedDependencyId = async (name: string): Promise<string> => {
      const element = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} ${name}` }, ENTITY_TYPE_MALWARE);
      await deleteElementById(testContext, ADMIN_USER, element.id, ENTITY_TYPE_MALWARE);

      return element.id;
    };

    it('a rescan flag drops the evidence deleted since the scan read it', async () => {
      const { RS1 } = malwares;
      const deletedId = await deletedDependencyId('RS1 evidence');

      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [{
        sourceId: RS1.id,
        explanations: [{
          criterion_id: pir.pir_criteria[0].id,
          dependencies: [{ element_id: a1.id }, { element_id: deletedId }],
        }],
        unflagCriterionIds: [],
        fromRescan: true,
      }]);

      expect(result).toEqual({ applied: 1, skipped: 0 });
      expect(await storedStateOf(pir, RS1.id)).toEqual(flaggedState([0], 25));
    });

    it('a rescan flag whose evidence is all deleted writes nothing', async () => {
      const { RS2 } = malwares;
      const deletedId = await deletedDependencyId('RS2 evidence');
      const cursor = await currentCursor();

      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [{
        sourceId: RS2.id,
        explanations: [{
          criterion_id: pir.pir_criteria[0].id,
          dependencies: [{ element_id: deletedId }],
        }],
        unflagCriterionIds: [],
        fromRescan: true,
      }]);

      expect(result).toEqual({ applied: 0, skipped: 0 });
      expect(await storedStateOf(pir, RS2.id)).toEqual(NOT_FLAGGED);
      expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
    });

    it('a rescan unflag is skipped when a live flag changed the explanation since the scan read it', async () => {
      const { RS3 } = malwares;
      const other = malwares.RS5;
      // The scan read the explanation holding A1 (E0); a live flag then stored one holding RS5 (E1).
      await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [{
        sourceId: RS3.id,
        explanations: [{
          criterion_id: pir.pir_criteria[0].id,
          dependencies: [{ element_id: other.id }],
        }],
        unflagCriterionIds: [],
      }]);

      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [{
        ...unflag(pir, RS3.id, [0]),
        fromRescan: true,
        seenExplanations: [{
          criterion_id: pir.pir_criteria[0].id,
          dependencies: [{ element_id: a1.id }],
        }],
      }]);

      expect(result).toEqual({ applied: 0, skipped: 0 });
      const [relationship] = await inPirOf(pir, RS3.id);
      expect(relationship.pir_explanation).toHaveLength(1);
      expect(relationship.pir_explanation[0].dependencies.map(({ element_id }) => element_id)).toEqual([other.id]);
    });

    it('a rescan unflag applies when the explanation is the one the scan read', async () => {
      const { RS4 } = malwares;
      await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, RS4.id, [0])]);

      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [{
        ...unflag(pir, RS4.id, [0]),
        fromRescan: true,
        seenExplanations: [{
          criterion_id: pir.pir_criteria[0].id,
          dependencies: [{ element_id: a1.id }],
        }],
      }]);

      expect(result).toEqual({ applied: 1, skipped: 0 });
      expect(await storedStateOf(pir, RS4.id)).toEqual(NOT_FLAGGED);
    });

    it('rejects a call mixing rescan and live entries, and writes nothing', async () => {
      const { RS1 } = malwares;
      const before = await storedStateOf(pir, RS1.id);

      await expect(pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [
        { ...flag(pir, RS1.id, [1]), fromRescan: true },
        flag(pir, malwares.RS2.id, [1]),
      ])).rejects.toMatchObject({ extensions: { code: FUNCTIONAL_ERROR } });

      expect(await storedStateOf(pir, RS1.id)).toEqual(before);
      expect(await storedStateOf(pir, malwares.RS2.id)).toEqual(NOT_FLAGGED);
    });

    it('a live entry is never checked against deleted evidence', async () => {
      const { RS5 } = malwares;
      const deletedId = await deletedDependencyId('RS5 evidence');

      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [{
        sourceId: RS5.id,
        explanations: [{
          criterion_id: pir.pir_criteria[0].id,
          dependencies: [{ element_id: deletedId }],
        }],
        unflagCriterionIds: [],
      }]);

      expect(result).toEqual({ applied: 1, skipped: 0 });
      const [relationship] = await inPirOf(pir, RS5.id);
      expect(relationship.pir_explanation[0].dependencies.map(({ element_id }) => element_id)).toEqual([deletedId]);
    });
  });

  it('writes nothing for an entry holding only criteria the PIR does not have, with a warning', async () => {
    const { K1 } = malwares;
    const warnSpy = vi.spyOn(logApp, 'warn');
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    const cursor = await currentCursor();
    try {
      // The criteria of the twin PIR are unknown to the PIR.
      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(twin, K1.id, [0, 1])]);

      expect(result).toEqual({ applied: 0, skipped: 0 });
      expect(lockSpy).not.toHaveBeenCalled();
      expect(warnSpy).toHaveBeenCalledWith('[OPENCTI-MODULE] PIR decisions with criteria not found', {
        pirId: pir.id,
        count: 2,
      });
    } finally {
      warnSpy.mockRestore();
      lockSpy.mockRestore();
    }
    expect(await storedStateOf(pir, K1.id)).toEqual(NOT_FLAGGED);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('creates and updates to a score of 0 as the single-entity mutations do, then leaves them unchanged', async () => {
    const {
      Z1,
      Z2,
    } = malwares;
    // Z1 is flagged for both criteria.
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, tiny.id, [flag(tiny, Z1.id, [0, 1])]))
      .toEqual({ applied: 1, skipped: 0 });
    await applyOneByOne(tinyTwin, [flag(tinyTwin, Z1.id, [0, 1])]);

    // Z1 keeps only the light criterion, Z2 is flagged for it: both score 0.
    /**
     * The decisions leaving Z1 and Z2 at a score of 0.
     *
     * @param target The PIR.
     * @returns The decisions.
     */
    const toZero = (target: BasicStoreEntityPir) => [unflag(target, Z1.id, [1]), flag(target, Z2.id, [0])];
    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, tiny.id, toZero(tiny));
    await applyOneByOne(tinyTwin, toZero(tinyTwin));

    expect(result).toEqual({ applied: 2, skipped: 0 });
    const atZero = {
      relationships: [{
        explanations: [{
          criterion: 0,
          dependencies: [a1.id],
        }],
        score: 0,
      }],
      scores: [],
      refs: 1,
    };
    for (const source of [Z1, Z2]) {
      expect(await storedStateOf(tiny, source.id)).toEqual(atZero);
      expect(await storedStateOf(tinyTwin, source.id)).toEqual(atZero);
    }

    // The same decisions again: nothing to write.
    const cursor = await currentCursor();
    const again = await pirApplyDecisions(testContext, PIR_MANAGER_USER, tiny.id, toZero(tiny));

    expect(again).toEqual({ applied: 0, skipped: 0 });
    expect(inPirEvents(await readEventsSince(cursor), tiny)).toEqual([]);
  });

  it('refuses a user that is not a bypass user', async () => {
    const user = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE' }]);

    await expect(pirApplyDecisions(testContext, user, pir.id, [flag(pir, malwares.G1.id, [0])]))
      .rejects.toMatchObject({ extensions: { code: FORBIDDEN_ACCESS } });
  });

  it('retries every entry when the PIR cannot be loaded, and fails as before when the PIR is not found', async () => {
    const { K1 } = malwares;
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    const cacheSpy = vi.spyOn(cache, 'getEntitiesMapFromCache')
      .mockRejectedValueOnce(new Error('Elasticsearch failure for the test'));
    let failed: string[];
    try {
      // Every id as received, once.
      failed = await applyExpectingRetry(pir, [flag(pir, K1.id, [0]), flag(pir, K1.standard_id, [1]), flag(pir, K1.id, [1])]);
      expect(lockSpy).not.toHaveBeenCalled();
    } finally {
      cacheSpy.mockRestore();
      lockSpy.mockRestore();
    }
    expect(failed).toEqual([K1.id, K1.standard_id].sort());

    await expect(pirApplyDecisions(testContext, PIR_MANAGER_USER, 'unknown-pir-id', [flag(pir, K1.id, [0])]))
      .rejects.toMatchObject({
        message: 'No PIR found',
        extensions: { code: FUNCTIONAL_ERROR },
      });
    expect(await storedStateOf(pir, K1.id)).toEqual(NOT_FLAGGED);
  });

  it('applies decisions through the GraphQL mutation', async () => {
    const { G1 } = malwares;
    const cursor = await currentCursor();

    const result = await queryAsAdmin({
      query: APPLY_DECISIONS_QUERY,
      variables: {
        id: pir.id,
        input: [flag(pir, G1.id, [0, 1])],
      },
    });

    expect(result.errors).toBeUndefined();
    expect(result.data?.pirApplyDecisions).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, G1.id)).toEqual(flaggedState([0, 1], 100));
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([{ type: 'create', sourceId: G1.id }]);
  });

  it('applies the free half of a group whose lock is refused, and reports the other half under the ids sent', async () => {
    const {
      L1,
      L2,
      L3,
      L4,
    } = malwares;
    const held = await masterLock.lockResources([L4.id]);
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, [
        flag(pir, L1.id, [0]),
        flag(pir, L2.id, [0]),
        flag(pir, L3.standard_id, [0]),
        flag(pir, L4.id, [0]),
      ]);
    } finally {
      await held.unlock();
    }

    // The half holding L4 is refused once more: both its entries are reported.
    expect(failed).toEqual([L3.standard_id, L4.id].sort());
    expect(await storedStateOf(pir, L1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, L2.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, L3.id)).toEqual(NOT_FLAGGED);
    expect(await storedStateOf(pir, L4.id)).toEqual(NOT_FLAGGED);

    // Sending again only the entries reported applies them.
    const retried = await pirApplyDecisions(
      testContext,
      PIR_MANAGER_USER,
      pir.id,
      [flag(pir, L3.standard_id, [0]), flag(pir, L4.id, [0])],
    );

    expect(retried).toEqual({ applied: 2, skipped: 0 });
    expect(await storedStateOf(pir, L3.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, L4.id)).toEqual(flaggedState([0], 25));
  });

  it('reports every entry and writes nothing when the decisions of the PIR are locked longer than the wait', async () => {
    const {
      P1,
      P2,
    } = malwares;
    const cursor = await currentCursor();
    const held = await masterLock.lockResources([pirDecisionsLockId(pir.id)]);
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, [flag(pir, P1.id, [0]), flag(pir, P2.standard_id, [0])]);
    } finally {
      await held.unlock();
    }

    expect(failed).toEqual([P1.id, P2.standard_id].sort());
    expect(await storedStateOf(pir, P1.id)).toEqual(NOT_FLAGGED);
    expect(await storedStateOf(pir, P2.id)).toEqual(NOT_FLAGGED);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('applies a group while the PIR itself is locked: only the decisions of the PIR are locked', async () => {
    const { J1 } = malwares;
    // An update of the PIR (its stream cursor, its name) holds the lock of the PIR.
    const held = await masterLock.lockResources([pir.id]);
    try {
      const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, J1.id, [0])]);

      expect(result).toEqual({ applied: 1, skipped: 0 });
    } finally {
      await held.unlock();
    }
    expect(await storedStateOf(pir, J1.id)).toEqual(flaggedState([0], 25));
  });

  it('flags one entity while the PIR itself is locked: only the decisions of the PIR are locked', async () => {
    const { J2 } = malwares;
    const held = await masterLock.lockResources([pir.id]);
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    try {
      await pirFlagElement(
        testContext,
        PIR_MANAGER_USER,
        pir.id,
        {
          sourceId: J2.id,
          explanations: flag(pir, J2.id, [0]).explanations,
        },
      );

      expect(lockSpy).toHaveBeenCalledWith([J2.id, pirDecisionsLockId(pir.id)]);
    } finally {
      lockSpy.mockRestore();
      await held.unlock();
    }
    expect(await storedStateOf(pir, J2.id)).toEqual(flaggedState([0], 25));
  });

  it('updates the PIR while its decisions are locked', async () => {
    const held = await masterLock.lockResources([pirDecisionsLockId(pir.id)]);
    const start = Date.now();
    try {
      await updatePir(
        testContext,
        PIR_MANAGER_USER,
        pir.id,
        [{
          key: 'description',
          value: [`${PREFIX} updated while its decisions are locked`],
        }],
        { auditLogEnabled: false },
      );
    } finally {
      await held.unlock();
    }

    // Far below the wait of a lock (about 25 s): the update did not wait on the decisions.
    expect(Date.now() - start).toBeLessThan(5000);
    const stored = await internalLoadById<BasicStoreEntityPir>(testContext, ADMIN_USER, pir.id, { type: ENTITY_TYPE_PIR });
    expect(stored.description).toEqual(`${PREFIX} updated while its decisions are locked`);
  });

  it('deletes a PIR under the lock of its decisions, whatever path deletes it', async () => {
    const throwaway = await pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} deleted`,
        pir_type: PirType.ThreatLandscape,
        pir_rescan_days: 0,
        pir_filters: buildFilters([]),
        pir_criteria: [{
          name: `${PREFIX} deleted criterion`,
          weight: 1,
          entity_types_to_flag: [ENTITY_TYPE_MALWARE],
          mode: FilterMode.And,
          rules: [{
            kind: PirRuleKind.Relationship,
            relationship_side: PirRelationshipSide.To,
            filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
          }],
        }],
      },
    ) as BasicStoreEntityPir;
    const lockSpy = vi.spyOn(masterLock, 'lockResources');
    try {
      // The generic deletion, as a background task would call it.
      await deleteElementById(testContext, ADMIN_USER, throwaway.id, ENTITY_TYPE_PIR);

      expect(lockSpy).toHaveBeenCalledWith([throwaway.id, pirDecisionsLockId(throwaway.id)]);
    } finally {
      lockSpy.mockRestore();
      // The generic deletion leaves the queue of the PIR, deletePir removes it.
      await unregisterConnector(throwaway.id);
      resetCacheForEntity(ENTITY_TYPE_PIR);
    }
  });

  it('applies again in halves a group whose write fails, down to the failing entry, repaired by the next call', async () => {
    const {
      W1,
      W2,
      W3,
      W4,
    } = malwares;
    const decisions = [
      flag(pir, W1.id, [0]),
      flag(pir, W2.id, [0]),
      flag(pir, W3.id, [0]),
      flag(pir, W4.standard_id, [0]),
    ];
    const { elIndexElements: originalIndex } = engine;
    // The creation of the relationship of W4 always fails.
    const indexSpy = vi.spyOn(engine, 'elIndexElements').mockImplementation(async (context, user, type, elements) => {
      if (JSON.stringify(elements).includes(W4.id)) {
        throw new Error('Indexing failure for the test');
      }

      return originalIndex(context, user, type, elements);
    });
    const errorSpy = vi.spyOn(logApp, 'error');
    const cursor = await currentCursor();
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, decisions);
      // One error log for the whole group, not one per half.
      const groupErrors = errorSpy.mock.calls.filter(([message]) => message === '[OPENCTI-MODULE] PIR decisions not applied, to retry');
      expect(groupErrors).toHaveLength(1);
      expect(groupErrors[0][1]).toMatchObject({
        pirId: pir.id,
        count: 4,
        applied: 3,
        failed: 1,
      });
    } finally {
      indexSpy.mockRestore();
      errorSpy.mockRestore();
    }

    expect(failed).toEqual([W4.standard_id]);
    for (const source of [W1, W2, W3]) {
      expect(await storedStateOf(pir, source.id)).toEqual(flaggedState([0], 25));
    }
    // W4 is written half-way: its score, but not its relationship.
    expect(await storedStateOf(pir, W4.id)).toEqual({
      relationships: [],
      scores: [25],
      refs: 0,
    });
    // Once: an entry applied again in a half does not emit its event again.
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([
      { type: 'create', sourceId: W1.id },
      { type: 'create', sourceId: W2.id },
      { type: 'create', sourceId: W3.id },
      { type: 'create', sourceId: W4.id },
    ]);

    // The same input again: the others are unchanged, W4 is repaired.
    const again = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(again).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, W4.id)).toEqual(flaggedState([0], 25));
  });

  it('writes no in-pir relationship when the lock is lost before the in-pir writes, applied by the next call', async () => {
    const { X1 } = malwares;
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, X1.id, [0])]))
      .toEqual({ applied: 1, skipped: 0 });
    const before = await storedStateOf(pir, X1.id);
    const decisions = [flag(pir, X1.id, [1])];

    // The lock of the group is lost while its events are emitted.
    const controller = new AbortController();
    const { lockResources: originalLock } = masterLock;
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementation(async (ids, args) => ({
      ...(await originalLock(ids, args)),
      signal: controller.signal,
    }));
    const { storeUpdateEvent: originalUpdateEvent } = streamHandler;
    const eventSpy = vi.spyOn(streamHandler, 'storeUpdateEvent').mockImplementation(async (...args) => {
      controller.abort({ name: TYPE_LOCK_ERROR });

      return originalUpdateEvent(...args);
    });
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, decisions);
      // The update event of X1 is emitted once: no other attempt under the lost lock.
      expect(eventSpy).toHaveBeenCalledTimes(1);
    } finally {
      lockSpy.mockRestore();
      eventSpy.mockRestore();
    }

    expect(failed).toEqual([X1.id]);
    expect((await storedStateOf(pir, X1.id)).relationships).toEqual(before.relationships);

    const again = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(again).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, X1.id)).toEqual(flaggedState([0, 1], 100));
  });

  it('applies nothing again when the lock is lost during a write that fails', async () => {
    const {
      Y1,
      Y2,
    } = malwares;
    const controller = new AbortController();
    const { lockResources: originalLock } = masterLock;
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementation(async (ids, args) => ({
      ...(await originalLock(ids, args)),
      signal: controller.signal,
    }));
    // The lock is lost while the in-pir relationships are written, and the write fails.
    const indexSpy = vi.spyOn(engine, 'elIndexElements').mockImplementation(async () => {
      controller.abort({ name: TYPE_LOCK_ERROR });
      throw new Error('Indexing failure for the test');
    });
    const cursor = await currentCursor();
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, [flag(pir, Y1.id, [0]), flag(pir, Y2.id, [0])]);
      // No second attempt under the lost lock.
      expect(indexSpy).toHaveBeenCalledTimes(1);
    } finally {
      lockSpy.mockRestore();
      indexSpy.mockRestore();
    }

    expect(failed).toEqual([Y1.id, Y2.id].sort());
    expect((await storedStateOf(pir, Y1.id)).relationships).toEqual([]);
    expect((await storedStateOf(pir, Y2.id)).relationships).toEqual([]);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([
      { type: 'create', sourceId: Y1.id },
      { type: 'create', sourceId: Y2.id },
    ]);
  });

  it('applies no other half once the lock is lost while applying a group again in halves', async () => {
    const {
      Y3,
      Y4,
      Y5,
      Y6,
    } = malwares;
    const controller = new AbortController();
    const { lockResources: originalLock } = masterLock;
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementation(async (ids, args) => ({
      ...(await originalLock(ids, args)),
      signal: controller.signal,
    }));
    // The whole group fails to write; the lock is lost while the first half writes, which fails too.
    let indexCalls = 0;
    const indexSpy = vi.spyOn(engine, 'elIndexElements').mockImplementation(async () => {
      indexCalls += 1;
      if (indexCalls === 2) {
        controller.abort({ name: TYPE_LOCK_ERROR });
      }
      throw new Error('Indexing failure for the test');
    });
    const cursor = await currentCursor();
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, [
        flag(pir, Y3.id, [0]),
        flag(pir, Y4.id, [0]),
        flag(pir, Y5.id, [0]),
        flag(pir, Y6.id, [0]),
      ]);
      // The whole group, then its first half: the second half is never applied again.
      expect(indexSpy).toHaveBeenCalledTimes(2);
    } finally {
      lockSpy.mockRestore();
      indexSpy.mockRestore();
    }

    expect(failed).toEqual([Y3.id, Y4.id, Y5.id, Y6.id].sort());
    for (const source of [Y3, Y4, Y5, Y6]) {
      expect((await storedStateOf(pir, source.id)).relationships).toEqual([]);
    }
    // Each entry emits its event once: the first half does not emit again, no event under the lost lock.
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([
      { type: 'create', sourceId: Y3.id },
      { type: 'create', sourceId: Y4.id },
      { type: 'create', sourceId: Y5.id },
      { type: 'create', sourceId: Y6.id },
    ]);
  });

  it('retries the entries when loading the sources fails with a functional error', async () => {
    const { F1 } = malwares;
    const findSpy = vi.spyOn(middlewareLoader, 'internalFindByIds')
      .mockRejectedValueOnce(FunctionalError('Functional failure for the test'));
    try {
      expect(await applyExpectingRetry(pir, [flag(pir, F1.standard_id, [0])])).toEqual([F1.standard_id]);
    } finally {
      findSpy.mockRestore();
    }

    expect(await storedStateOf(pir, F1.id)).toEqual(NOT_FLAGGED);
  });

  it('reports every entry when the sources cannot be loaded or locked', async () => {
    const {
      E1,
      E2,
    } = malwares;
    const decisions = [flag(pir, E1.id, [0]), flag(pir, E2.standard_id, [0])];
    const { internalFindByIds: originalFind } = middlewareLoader;

    // Before any group.
    const findSpy = vi.spyOn(middlewareLoader, 'internalFindByIds')
      .mockRejectedValueOnce(new Error('Elasticsearch failure for the test'));
    try {
      expect(await applyExpectingRetry(pir, decisions)).toEqual([E1.id, E2.standard_id].sort());
    } finally {
      findSpy.mockRestore();
    }

    // Under the lock of the group, where the whole sources are loaded again.
    const lockedFindSpy = vi.spyOn(middlewareLoader, 'internalFindByIds').mockImplementation(async (context, user, ids, args) => {
      if (args?.withoutRels === false) {
        throw new Error('Elasticsearch failure for the test');
      }

      return originalFind(context, user, ids, args);
    });
    try {
      expect(await applyExpectingRetry(pir, decisions)).toEqual([E1.id, E2.standard_id].sort());
    } finally {
      lockedFindSpy.mockRestore();
    }

    // The lock fails for another reason than a refusal: no split.
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockRejectedValueOnce(new Error('Redis failure for the test'));
    try {
      expect(await applyExpectingRetry(pir, decisions)).toEqual([E1.id, E2.standard_id].sort());
      expect(lockSpy).toHaveBeenCalledTimes(1);
    } finally {
      lockSpy.mockRestore();
    }

    expect(await storedStateOf(pir, E1.id)).toEqual(NOT_FLAGGED);
    expect(await storedStateOf(pir, E2.id)).toEqual(NOT_FLAGGED);
  });

  it('fails with a functional error and writes nothing when the PIR is gone under the lock', async () => {
    const { G2 } = malwares;
    const { internalLoadById: originalLoad } = middlewareLoader;
    // The PIR is deleted while the call waits for the lock: the reload under the lock finds nothing.
    const loadSpy = vi.spyOn(middlewareLoader, 'internalLoadById').mockImplementation((async (context, user, id, opts) => {
      return opts?.type === ENTITY_TYPE_PIR ? undefined : originalLoad(context, user, id, opts);
    }) as typeof middlewareLoader.internalLoadById);
    const cursor = await currentCursor();
    try {
      await expect(pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, G2.id, [0])]))
        .rejects.toMatchObject({
          message: 'No PIR found',
          extensions: { code: FUNCTIONAL_ERROR },
        });
    } finally {
      loadSpy.mockRestore();
    }

    expect(await storedStateOf(pir, G2.id)).toEqual(NOT_FLAGGED);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('applies two calls on the same source at once one after the other, without error', async () => {
    const {
      C1,
      C2,
    } = malwares;
    /**
     * The decision flagging C1 for the light criterion, explained by one element.
     *
     * @param elementId The id of the element explaining the flag.
     * @returns The decision.
     */
    const flagBy = (elementId: string): PirDecisionInput => ({
      sourceId: C1.id,
      explanations: [{
        criterion_id: pir.pir_criteria[0].id,
        dependencies: [{ element_id: elementId }],
      }],
      unflagCriterionIds: [],
    });

    const results = await Promise.all([
      pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flagBy(a1.id)]),
      pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flagBy(C2.id)]),
    ]);

    expect(results).toEqual([{ applied: 1, skipped: 0 }, { applied: 1, skipped: 0 }]);
    const state = await storedStateOf(pir, C1.id);
    expect(state.relationships).toHaveLength(1);
    expect([[a1.id], [C2.id]]).toContainEqual(state.relationships[0].explanations[0].dependencies);
    expect(state.scores).toEqual([25]);
    expect(state.refs).toBe(1);
  });

  it('drops a source deleted while the call waits for the lock, the lock refusing it', async () => {
    const {
      S1,
      S2,
      S3,
    } = malwares;
    const { lockResources: originalLock } = masterLock;
    // A source deleted in the last seconds makes the lock refused.
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementationOnce(async (ids, args) => {
      await deleteElementById(testContext, ADMIN_USER, S3.id, ENTITY_TYPE_MALWARE);

      return originalLock(ids, args);
    });
    let result;
    try {
      result = await pirApplyDecisions(
        testContext,
        PIR_MANAGER_USER,
        pir.id,
        [flag(pir, S1.id, [0]), flag(pir, S2.id, [0]), flag(pir, S3.id, [0])],
      );
    } finally {
      lockSpy.mockRestore();
    }

    expect(result).toEqual({ applied: 2, skipped: 1 });
    expect(await storedStateOf(pir, S1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, S2.id)).toEqual(flaggedState([0], 25));
  });

  it('skips a source deleted while the call waits for the lock, found missing under the lock', async () => {
    const {
      S4,
      S5,
      S6,
    } = malwares;
    const { lockResources: originalLock } = masterLock;
    // Deleted long enough before the lock is given for the lock not to refuse it.
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementationOnce(async (ids, args) => {
      const lock = await originalLock(ids, args);
      await deleteWithoutLock(S6);

      return lock;
    });
    let result;
    try {
      result = await pirApplyDecisions(
        testContext,
        PIR_MANAGER_USER,
        pir.id,
        [flag(pir, S4.id, [0]), flag(pir, S5.id, [0]), flag(pir, S6.id, [0])],
      );
    } finally {
      lockSpy.mockRestore();
    }

    expect(result).toEqual({ applied: 2, skipped: 1 });
    expect(await storedStateOf(pir, S4.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, S5.id)).toEqual(flaggedState([0], 25));
  });

  it('skips every source of a group deleted while the call waits for the lock, writing nothing', async () => {
    const { S7 } = malwares;
    const { lockResources: originalLock } = masterLock;
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementationOnce(async (ids, args) => {
      const lock = await originalLock(ids, args);
      await deleteWithoutLock(S7);

      return lock;
    });
    const cursor = await currentCursor();
    let result;
    try {
      result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, S7.id, [0])]);
    } finally {
      lockSpy.mockRestore();
    }

    expect(result).toEqual({ applied: 0, skipped: 1 });
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([]);
  });

  it('applies a group whose unlock fails, with a warning', async () => {
    const { N1 } = malwares;
    const { lockResources: originalLock } = masterLock;
    // The lock is released, but its release is reported as failed.
    const lockSpy = vi.spyOn(masterLock, 'lockResources').mockImplementationOnce(async (ids, args) => {
      const lock = await originalLock(ids, args);

      return {
        ...lock,
        unlock: async () => {
          await lock.unlock();
          throw new Error('Unlock failure for the test');
        },
      };
    });
    const warnSpy = vi.spyOn(logApp, 'warn');
    let result;
    try {
      result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, N1.id, [0])]);
      expect(warnSpy).toHaveBeenCalledWith('[OPENCTI-MODULE] PIR decisions: unlock failed', expect.objectContaining({ pirId: pir.id }));
    } finally {
      lockSpy.mockRestore();
      warnSpy.mockRestore();
    }

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(await storedStateOf(pir, N1.id)).toEqual(flaggedState([0], 25));
  });

  it('deletes every in-pir relationship of a source left with no explanation, and keeps one of a source still flagged', async () => {
    // Deleted with the others.
    malwares.H1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} H1` }, ENTITY_TYPE_MALWARE);
    malwares.H2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} H2` }, ENTITY_TYPE_MALWARE);
    const {
      H1,
      H2,
    } = malwares;
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, H1.id, [0]), flag(pir, H2.id, [0])]))
      .toEqual({ applied: 2, skipped: 0 });
    const explanations = [{
      criterion: { id: pir.pir_criteria[0].id },
      dependencies: [{ element_id: a1.id }],
    }];
    await addInPirDuplicate(pir, H1, explanations, 25);
    await addInPirDuplicate(pir, H2, explanations, 25);
    expect((await storedStateOf(pir, H1.id)).relationships).toHaveLength(2);
    expect((await storedStateOf(pir, H2.id)).relationships).toHaveLength(2);
    const cursor = await currentCursor();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [unflag(pir, H1.id, [0]), flag(pir, H2.id, [0])]);

    expect(result).toEqual({ applied: 2, skipped: 0 });
    // As deleteRelationsByFromAndTo: every relationship of H1 is deleted.
    expect(await storedStateOf(pir, H1.id)).toEqual(NOT_FLAGGED);
    // H2 keeps one relationship, its source written as for one.
    expect(await storedStateOf(pir, H2.id)).toEqual(flaggedState([0], 25));
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([
      { type: 'delete', sourceId: H1.id },
      { type: 'delete', sourceId: H1.id },
      { type: 'delete', sourceId: H2.id },
    ]);

    // Nothing left to write.
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [unflag(pir, H1.id, [0]), flag(pir, H2.id, [0])]))
      .toEqual({ applied: 0, skipped: 0 });
  });

  it('emits the event of each entry once when a write failure applies a group again in halves', async () => {
    // Deleted with the others.
    malwares.Q1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Q1` }, ENTITY_TYPE_MALWARE);
    malwares.Q2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Q2` }, ENTITY_TYPE_MALWARE);
    malwares.Q3 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Q3` }, ENTITY_TYPE_MALWARE);
    const {
      Q1,
      Q2,
      Q3,
    } = malwares;
    // Q2 gets an update and Q3 a deletion, next to the creation of Q1.
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, Q2.id, [0]), flag(pir, Q3.id, [0])]))
      .toEqual({ applied: 2, skipped: 0 });
    const { elIndexElements: originalIndex } = engine;
    // The first write of the relationships fails, the next ones succeed.
    const indexSpy = vi.spyOn(engine, 'elIndexElements')
      .mockRejectedValueOnce(new Error('Indexing failure for the test'))
      .mockImplementation(originalIndex);
    const warnSpy = vi.spyOn(logApp, 'warn');
    const cursor = await currentCursor();
    let result;
    try {
      result = await pirApplyDecisions(
        testContext,
        PIR_MANAGER_USER,
        pir.id,
        [flag(pir, Q1.id, [0]), flag(pir, Q2.id, [1]), unflag(pir, Q3.id, [0])],
      );
      expect(warnSpy).toHaveBeenCalledWith(
        '[OPENCTI-MODULE] PIR decisions applied again in halves after a write failure',
        expect.objectContaining({
          pirId: pir.id,
          count: 3,
          applied: 2,
        }),
      );
    } finally {
      indexSpy.mockRestore();
      warnSpy.mockRestore();
    }

    // The update of Q2, written before the failure, is found unchanged by its half.
    expect(result).toEqual({ applied: 2, skipped: 0 });
    expect(await storedStateOf(pir, Q1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, Q2.id)).toEqual(flaggedState([0, 1], 100));
    expect(await storedStateOf(pir, Q3.id)).toEqual(NOT_FLAGGED);
    expect(inPirEvents(await readEventsSince(cursor), pir)).toEqual([
      { type: 'create', sourceId: Q1.id },
      { type: 'update', sourceId: Q2.id },
      { type: 'delete', sourceId: Q3.id },
    ]);
  });

  it('reports a whole group at once, without applying it again in halves, when the engine ran out of its retries', async () => {
    // Deleted with the others.
    malwares.V1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} V1` }, ENTITY_TYPE_MALWARE);
    malwares.V2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} V2` }, ENTITY_TYPE_MALWARE);
    const {
      V1,
      V2,
    } = malwares;
    const decisions = [flag(pir, V1.id, [0]), flag(pir, V2.standard_id, [0])];
    // As elBulk throws once its retries are spent on items failing transiently, and as a request failing
    // transiently is thrown once its retries are spent.
    const exhausted = [
      DatabaseError(
        'Bulk indexing fail',
        {
          bulkId: 'test',
          attempts: engine.BULK_MAX_RETRIES + 1,
          errors: [{ type: 'es_rejected_execution_exception' }],
        },
      ),
      Object.assign(new Error('Too many requests for the test'), { statusCode: 429 }),
    ];
    for (const error of exhausted) {
      const indexSpy = vi.spyOn(engine, 'elIndexElements').mockRejectedValue(error);
      let failed: string[];
      try {
        failed = await applyExpectingRetry(pir, decisions);
        expect(indexSpy).toHaveBeenCalledTimes(1);
      } finally {
        indexSpy.mockRestore();
      }

      expect(failed).toEqual([V1.id, V2.standard_id].sort());
    }

    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions)).toEqual({ applied: 2, skipped: 0 });
    expect(await storedStateOf(pir, V1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, V2.id)).toEqual(flaggedState([0], 25));
  });

  it('stops applying a group again in halves once its deadline is passed, and releases its lock', async () => {
    // Deleted with the others.
    for (const name of ['B1', 'B2', 'B3', 'B4']) {
      malwares[name] = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} ${name}` }, ENTITY_TYPE_MALWARE);
    }
    const {
      B1,
      B2,
      B3,
      B4,
    } = malwares;
    const decisions = [flag(pir, B1.id, [0]), flag(pir, B2.id, [0]), flag(pir, B3.id, [0]), flag(pir, B4.id, [0])];
    let elapsed = 0;
    const clockSpy = vi.spyOn(pirGroupClock, 'now').mockImplementation(() => Date.now() + elapsed);
    const { elIndexElements: originalIndex } = engine;
    // The creation of the relationship of B4 always fails; the deadline passes while the half holding it fails.
    const indexSpy = vi.spyOn(engine, 'elIndexElements').mockImplementation(async (context, user, type, elements) => {
      const written = JSON.stringify(elements);
      if (written.includes(B4.id)) {
        if (!written.includes(B1.id)) {
          elapsed = PIR_GROUP_DEADLINE_MS;
        }
        throw new Error('Indexing failure for the test');
      }

      return originalIndex(context, user, type, elements);
    });
    let failed: string[];
    try {
      failed = await applyExpectingRetry(pir, decisions);
      // The whole group, its first half, its second half: the halves of the second half are not applied.
      expect(indexSpy).toHaveBeenCalledTimes(3);
    } finally {
      clockSpy.mockRestore();
      indexSpy.mockRestore();
    }

    // B3 is reported with B4: not applied before the deadline.
    expect(failed).toEqual([B3.id, B4.id].sort());
    expect(await storedStateOf(pir, B1.id)).toEqual(flaggedState([0], 25));
    expect(await storedStateOf(pir, B2.id)).toEqual(flaggedState([0], 25));
    expect((await storedStateOf(pir, B3.id)).relationships).toEqual([]);

    // The lock is released: the entries reported are applied at once.
    expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(pir, B3.id, [0]), flag(pir, B4.id, [0])]))
      .toEqual({ applied: 2, skipped: 0 });
  });

  it('keeps the source ids of a retry error when the error details are hidden', () => {
    const error = PirBatchRetryError({
      pirId: pir.id,
      sourceIds: [malwares.L3.standard_id],
    });

    const hidden = hideGraphqlErrorDetails(
      {
        message: error.message,
        extensions: error.extensions,
      },
      error,
    );

    expect(hidden).toMatchObject({
      message: error.message,
      extensions: {
        code: PIR_BATCH_RETRY,
        data: {
          pirId: pir.id,
          sourceIds: [malwares.L3.standard_id],
        },
      },
    });
  });
});
