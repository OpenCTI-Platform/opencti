import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, buildStandardUser, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { createEntity, deleteElementById } from '../../../src/database/middleware';
import * as middlewareLoader from '../../../src/database/middleware-loader';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { resetCacheForEntity } from '../../../src/database/cache';
import * as streamHandler from '../../../src/database/stream/stream-handler';
import * as engine from '../../../src/database/engine';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { lockResources } from '../../../src/lock/master-lock';
import * as pirDomain from '../../../src/modules/pir/pir-domain';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import { FORBIDDEN_ACCESS, PIR_BATCH_RETRY } from '../../../src/config/errors';
import { type FilterGroup, FilterMode, FilterOperator, type PirDecisionInput, PirRuleKind, PirSubjectSide } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirInformation } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity } from '../../../src/types/store';

const PREFIX = 'pir-apply-decisions';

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

describe('PIR apply decisions in batches', () => {
  const malwares: Record<string, BasicStoreEntity> = {};
  let a1: BasicStoreEntity;
  let pir: BasicStoreEntityPir;
  let c1: string;
  let c2: string;

  /**
   * The decision flagging an entity for some criteria, A1 as the dependency of each one.
   *
   * @param sourceId The id of the entity.
   * @param criterionIds The criteria to flag.
   * @returns The decision.
   */
  const flag = (sourceId: string, criterionIds: string[]): PirDecisionInput => ({
    sourceId,
    explanations: criterionIds.map((criterionId) => ({
      criterion_id: criterionId,
      dependencies: [{ element_id: a1.id }],
    })),
    unflagCriterionIds: [],
  });

  /**
   * The decision unflagging an entity for some criteria.
   *
   * @param sourceId The id of the entity.
   * @param criterionIds The criteria to unflag.
   * @returns The decision.
   */
  const unflag = (sourceId: string, criterionIds: string[]): PirDecisionInput => ({
    sourceId,
    explanations: [],
    unflagCriterionIds: criterionIds,
  });

  /**
   * The in-pir relationships between an entity and the PIR.
   *
   * @param sourceId The id of the entity.
   * @returns The relationships.
   */
  const inPirOf = (sourceId: string) => fullRelationsList<BasicStoreRelationPir>(testContext, ADMIN_USER, RELATION_IN_PIR, {
    fromId: sourceId,
    toId: pir.id,
  });

  /**
   * The PIR information of an entity for the PIR.
   *
   * @param sourceId The id of the entity.
   * @returns The information of the PIR, undefined when there is none.
   */
  const pirInformationOf = async (sourceId: string) => {
    const source = await internalLoadById<BasicStoreEntity & { pir_information?: PirInformation[] }>(testContext, ADMIN_USER, sourceId);

    return (source.pir_information ?? []).find((information) => information.pir_id === pir.id);
  };

  /**
   * Check the in-pir state of an entity: its only relationship, the criteria explained, its score and PIR information.
   *
   * @param sourceId The id of the entity.
   * @param criterionIds The criteria expected to be explained.
   * @param score The expected score.
   */
  const expectFlagged = async (sourceId: string, criterionIds: string[], score: number) => {
    const relationships = await inPirOf(sourceId);
    expect(relationships).toHaveLength(1);
    expect(relationships[0].pir_explanation.map((explanation) => explanation.criterion.id).sort()).toEqual([...criterionIds].sort());
    relationships[0].pir_explanation.forEach((explanation) => {
      expect(explanation.dependencies.map((dependency) => dependency.element_id)).toEqual([a1.id]);
    });
    expect(relationships[0].pir_score).toBe(score);
    expect((await pirInformationOf(sourceId))?.pir_score).toBe(score);
  };

  /**
   * Check an entity has no in-pir relationship nor PIR information for the PIR.
   *
   * @param sourceId The id of the entity.
   */
  const expectNotFlagged = async (sourceId: string) => {
    expect(await inPirOf(sourceId)).toHaveLength(0);
    expect(await pirInformationOf(sourceId)).toBeUndefined();
  };

  const storeCreateRelationEventOriginal = streamHandler.storeCreateRelationEvent;
  const createEventSpy = vi.spyOn(streamHandler, 'storeCreateRelationEvent');
  const updateEventSpy = vi.spyOn(streamHandler, 'storeUpdateEvent');
  const deleteEventSpy = vi.spyOn(streamHandler, 'storeDeleteEvent');

  /**
   * The ids of the entities whose in-pir relationship with the PIR was given to an event function.
   *
   * @param spy The spy of the event function.
   * @param instanceIndex The position of the published instance in the arguments.
   * @returns The ids of the entities, one per event.
   */
  const inPirEventSources = (spy: { mock: { calls: any[][] } }, instanceIndex: number) => spy.mock.calls
    .map((call) => call[instanceIndex])
    .filter((instance) => instance.entity_type === RELATION_IN_PIR && instance.toId === pir.id)
    .map((instance) => instance.fromId)
    .sort();

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    a1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A1` }, ENTITY_TYPE_INTRUSION_SET);
    const names = ['M1', 'M2', 'M3', 'D1', 'D2', 'L1', 'L2', 'L3', 'L4', 'F1', 'F2', 'E1', 'E2', 'S1', 'G1', 'R1', 'R2', 'R3', 'R4', 'R5', 'P1'];
    for (const name of names) {
      malwares[name] = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} ${name}` }, ENTITY_TYPE_MALWARE);
    }

    const rule = {
      kind: PirRuleKind.Relationship,
      subject_side: PirSubjectSide.To,
      filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
    };
    pir = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} pir`,
      pir_rescan_days: 0,
      pir_filters: buildFilters([]),
      pir_criteria: [
        { weight: 1, subject_types: [ENTITY_TYPE_MALWARE], mode: FilterMode.And, rules: [rule] },
        { weight: 3, subject_types: [ENTITY_TYPE_MALWARE], mode: FilterMode.And, rules: [rule] },
      ],
    }) as BasicStoreEntityPir;
    [c1, c2] = pir.pir_criteria.map((criterion) => criterion.id);
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  beforeEach(() => {
    createEventSpy.mockClear();
    updateEventSpy.mockClear();
    deleteEventSpy.mockClear();
  });

  afterAll(async () => {
    if (pir) {
      await deletePir(testContext, ADMIN_USER, pir.id);
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    // Deleting the entities deletes their relationships. D1 is deleted by its test.
    for (const [name, malware] of Object.entries(malwares)) {
      if (name !== 'D1') {
        await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
      }
    }
    if (a1) {
      await deleteElementById(testContext, ADMIN_USER, a1.id, ENTITY_TYPE_INTRUSION_SET);
    }
    vi.restoreAllMocks();
  });

  it('flags new entities with one created relationship each', async () => {
    const { M1, M2 } = malwares;

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(M1.id, [c1]), flag(M2.id, [c1])]);

    expect(result).toEqual({ applied: 2, skipped: 0 });
    await expectFlagged(M1.id, [c1], 25);
    await expectFlagged(M2.id, [c1], 25);
    expect(inPirEventSources(createEventSpy, 2)).toEqual([M1.id, M2.id].sort());
    expect(inPirEventSources(updateEventSpy, 3)).toEqual([]);
  });

  it('applied again, updates the relationships and emits their events again', async () => {
    const { M1, M2 } = malwares;

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(M1.id, [c1]), flag(M2.id, [c1])]);

    expect(result).toEqual({ applied: 2, skipped: 0 });
    await expectFlagged(M1.id, [c1], 25);
    await expectFlagged(M2.id, [c1], 25);
    expect(inPirEventSources(createEventSpy, 2)).toEqual([]);
    expect(inPirEventSources(updateEventSpy, 3)).toEqual([M1.id, M2.id].sort());
  });

  it('deletes, updates, and leaves an unflagged entity untouched', async () => {
    const { M1, M2, M3 } = malwares;

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [
      unflag(M1.id, [c1]),
      flag(M2.id, [c2]),
      unflag(M3.id, [c1]),
    ]);

    // M3 has nothing to write: neither applied nor skipped.
    expect(result).toEqual({ applied: 2, skipped: 0 });
    await expectNotFlagged(M1.id);
    await expectFlagged(M2.id, [c1, c2], 100);
    await expectNotFlagged(M3.id);
    expect(inPirEventSources(deleteEventSpy, 2)).toEqual([M1.id]);
    expect(inPirEventSources(updateEventSpy, 3)).toEqual([M2.id]);
    expect(inPirEventSources(createEventSpy, 2)).toEqual([]);
    // The update event of M2 carries its new explanations and score, and the previous ones.
    const [, , previous, instance] = updateEventSpy.mock.calls.find((call) => (call[3] as any).fromId === M2.id) as any[];
    expect(instance.pir_explanation.map((explanation: any) => explanation.criterion.id).sort()).toEqual([c1, c2].sort());
    expect(instance.pir_score).toBe(100);
    expect(previous.pir_explanation.map((explanation: any) => explanation.criterion.id)).toEqual([c1]);
    expect(previous.pir_score).toBe(25);
  });

  it('skips a source deleted before the call', async () => {
    const { D1, D2 } = malwares;
    await deleteElementById(testContext, ADMIN_USER, D1.id, ENTITY_TYPE_MALWARE);

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(D1.id, [c1]), flag(D2.id, [c1])]);

    expect(result).toEqual({ applied: 1, skipped: 1 });
    await expectFlagged(D2.id, [c1], 25);
    expect(inPirEventSources(createEventSpy, 2)).toEqual([D2.id]);
  });

  it('refuses a user that is not a bypass user', async () => {
    const user = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE' }]);

    await expect(pirApplyDecisions(testContext, user, pir.id, [flag(malwares.M3.id, [c1])]))
      .rejects.toMatchObject({ extensions: { code: FORBIDDEN_ACCESS } });
  });

  it('applies the free half of a batch whose source is locked, lists the rest as received, then applies only the rest', async () => {
    const { L1, L2, L3, L4 } = malwares;
    // L3 is given by its standard id: the error lists it as received.
    const decisions = [flag(L1.id, [c1]), flag(L2.id, [c1]), flag(L3.standard_id, [c1]), flag(L4.id, [c1])];

    const lock = await lockResources([L4.id]);
    let error: any;
    try {
      error = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions).catch((err) => err);
    } finally {
      await lock.unlock();
    }

    expect(error).toMatchObject({ extensions: { code: PIR_BATCH_RETRY } });
    // Exactly the entries of the locked half, by the ids they were sent with.
    expect([...error.extensions.data.sourceIds].sort()).toEqual([L3.standard_id, L4.id].sort());
    await expectFlagged(L1.id, [c1], 25);
    await expectFlagged(L2.id, [c1], 25);
    await expectNotFlagged(L3.id);
    await expectNotFlagged(L4.id);

    const failed = new Set(error.extensions.data.sourceIds);
    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions.filter((decision) => failed.has(decision.sourceId)));

    expect(result).toEqual({ applied: 2, skipped: 0 });
    await expectFlagged(L3.id, [c1], 25);
    await expectFlagged(L4.id, [c1], 25);
    expect(inPirEventSources(createEventSpy, 2)).toEqual([L1.id, L2.id, L3.id, L4.id].sort());
    // The entries already applied are not applied a second time.
    expect(inPirEventSources(updateEventSpy, 3)).toEqual([]);
  }, 60000);

  it('creates the relationships without resolving their references one by one', async () => {
    const { R1, R2, R3, R4, R5 } = malwares;
    const findSpy = vi.spyOn(middlewareLoader, 'internalFindByIds');
    try {
      expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(R1.id, [c1])])).toEqual({ applied: 1, skipped: 0 });
      const searchesForOne = findSpy.mock.calls.length;
      findSpy.mockClear();

      const decisions = [flag(R2.id, [c1]), flag(R3.id, [c1]), flag(R4.id, [c1]), flag(R5.id, [c1])];
      expect(await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions)).toEqual({ applied: 4, skipped: 0 });

      // As many searches for four creations as for one.
      expect(findSpy.mock.calls.length).toBe(searchesForOne);
    } finally {
      findSpy.mockRestore();
    }
    await expectFlagged(R5.id, [c1], 25);
  });

  it('creates the same in-pir relationship as the single-entity flag', async () => {
    const { R1, P1 } = malwares;
    await pirDomain.pirFlagElement(testContext, PIR_MANAGER_USER, pir.id, {
      sourceId: P1.id,
      explanations: [{ criterion_id: c1, dependencies: [{ element_id: a1.id }] }],
    });
    await expectFlagged(P1.id, [c1], 25);

    const [batchListed] = await inPirOf(R1.id);
    const [singleListed] = await inPirOf(P1.id);
    const batchCreated = await internalLoadById<any>(testContext, ADMIN_USER, batchListed.id);
    const singleCreated = await internalLoadById<any>(testContext, ADMIN_USER, singleListed.id);

    expect(Object.keys(batchCreated).sort()).toEqual(Object.keys(singleCreated).sort());
    const sameFields = ['_index', 'entity_type', 'relationship_type', 'base_type', 'parent_types', 'toId', 'fromType', 'toType', 'fromRole', 'toRole',
      'creator_id', 'pir_score', 'pir_explanation', 'createdBy', 'objectMarking', 'connections'];
    sameFields.forEach((field) => {
      const normalize = (value: any) => JSON.parse(JSON.stringify(value ?? null)
        .replaceAll(R1.id, '<source>')
        .replaceAll(P1.id, '<source>')
        .replaceAll(R1.name, '<name>')
        .replaceAll(P1.name, '<name>'));
      expect({ field, value: normalize(batchCreated[field]) }).toEqual({ field, value: normalize(singleCreated[field]) });
    });
    expect(batchCreated.fromId).toBe(R1.id);
    expect(batchCreated.standard_id).toMatch(/^internal-relationship--/);

    // The in-pir ref denormalized on the source, as by the single-entity flag.
    const batchSource = await internalLoadById<any>(testContext, ADMIN_USER, R1.id);
    const singleSource = await internalLoadById<any>(testContext, ADMIN_USER, P1.id);
    expect(batchSource[`rel_${RELATION_IN_PIR}.internal_id`]).toEqual([pir.id]);
    expect(singleSource[`rel_${RELATION_IN_PIR}.internal_id`]).toEqual([pir.id]);
  });

  it('writes the PIR information of a source before emitting its create event', async () => {
    const { S1 } = malwares;
    let scoreSeenByTheEvent: number | undefined;
    createEventSpy.mockImplementationOnce(async (context, user, instance, opts) => {
      scoreSeenByTheEvent = (await pirInformationOf(instance.fromId))?.pir_score;
      return storeCreateRelationEventOriginal(context, user, instance, opts);
    });

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(S1.id, [c1])]);

    expect(result).toEqual({ applied: 1, skipped: 0 });
    expect(scoreSeenByTheEvent).toBe(25);
    await expectFlagged(S1.id, [c1], 25);
  });

  it('emits the events before the in-pir writes, then falls back to the single-entity mutations when they fail', async () => {
    const { F1, F2 } = malwares;
    // The creations are the in-pir write of this batch: elIndexElements, after the events.
    const bulkSpy = vi.spyOn(engine, 'elIndexElements').mockRejectedValueOnce(new Error('Bulk down for the test'));
    const flagSpy = vi.spyOn(pirDomain, 'pirFlagElement');

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, [flag(F1.id, [c1]), flag(F2.id, [c1])]);

    expect(result).toEqual({ applied: 2, skipped: 0 });
    expect(flagSpy.mock.calls.map((call) => call[3].sourceId).sort()).toEqual([F1.id, F2.id].sort());
    await expectFlagged(F1.id, [c1], 25);
    await expectFlagged(F2.id, [c1], 25);
    // The batch emitted the events before its bulk failed, the fallback emitted them again.
    const firstBulkCall = bulkSpy.mock.invocationCallOrder[0];
    const eventsBeforeBulk = createEventSpy.mock.calls
      .filter((_, index) => createEventSpy.mock.invocationCallOrder[index] < firstBulkCall)
      .map((call) => call[2])
      .filter((instance) => instance.entity_type === RELATION_IN_PIR && instance.toId === pir.id)
      .map((instance) => instance.fromId)
      .sort();
    expect(eventsBeforeBulk).toEqual([F1.id, F2.id].sort());
    expect(inPirEventSources(createEventSpy, 2)).toEqual([F1.id, F1.id, F2.id, F2.id].sort());
  });

  it('writes no in-pir relationship when an event fails, and applies everything on retry', async () => {
    const { E1, E2 } = malwares;
    const decisions = [flag(E1.id, [c1]), flag(E2.id, [c1])];
    createEventSpy.mockRejectedValueOnce(new Error('Stream down for the test'));

    await expect(pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions))
      .rejects.toMatchObject({ extensions: { code: PIR_BATCH_RETRY } });

    // Only the silent PIR information, written before the events, has landed: the retry converges.
    expect(await inPirOf(E1.id)).toHaveLength(0);
    expect(await inPirOf(E2.id)).toHaveLength(0);
    expect((await pirInformationOf(E1.id))?.pir_score).toBe(25);
    createEventSpy.mockClear();

    const result = await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, decisions);

    expect(result).toEqual({ applied: 2, skipped: 0 });
    await expectFlagged(E1.id, [c1], 25);
    await expectFlagged(E2.id, [c1], 25);
    expect(inPirEventSources(createEventSpy, 2)).toEqual([E1.id, E2.id].sort());
  });

  it('applies decisions through the GraphQL mutation', async () => {
    const { G1 } = malwares;

    const result = await queryAsAdmin({
      query: APPLY_DECISIONS_QUERY,
      variables: { id: pir.id, input: [flag(G1.id, [c1, c2])] },
    });

    expect(result.errors).toBeUndefined();
    expect(result.data?.pirApplyDecisions).toEqual({ applied: 1, skipped: 0 });
    await expectFlagged(G1.id, [c1, c2], 100);
  });
});
