import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, buildStandardUser, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { createEntity, deleteElementById } from '../../../src/database/middleware';
import * as middlewareLoader from '../../../src/database/middleware-loader';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { resetCacheForEntity } from '../../../src/database/cache';
import { elUpdate } from '../../../src/database/engine';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import * as masterLock from '../../../src/lock/master-lock';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { deletePir, pirAdd, pirFlagElement, pirUnflagElement } from '../../../src/modules/pir/pir-domain';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import { logApp } from '../../../src/config/conf';
import { FORBIDDEN_ACCESS } from '../../../src/config/errors';
import { type FilterGroup, FilterMode, FilterOperator, type PirDecisionInput, PirRuleKind, PirRelationshipSide, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirInformation } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity } from '../../../src/types/store';
import type { DataEvent, SseEvent, UpdateEvent } from '../../../src/types/event';
import type { StixRelation } from '../../../src/types/stix-2-1-sro';

const PREFIX = 'pir-apply-decisions';

const IN_PIR_REFS_FIELD = `rel_${RELATION_IN_PIR}.internal_id`;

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
    const names = ['M1', 'M2', 'M3', 'U1', 'U2', 'I1', 'D1', 'D2', 'R1', 'R2', 'R3', 'R4', 'K1', 'Z1', 'Z2', 'G1'];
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
    // Deleting the entities deletes their relationships. D1 and D2 are deleted by their test.
    for (const [name, malware] of Object.entries(malwares)) {
      if (name !== 'D1' && name !== 'D2') {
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
});
