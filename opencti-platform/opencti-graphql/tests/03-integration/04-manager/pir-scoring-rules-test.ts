import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById } from '../../../src/database/middleware';
import { resetCacheForEntity } from '../../../src/database/cache';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { deletePir, pirAdd, pirFlagElement, pirUnflagElement } from '../../../src/modules/pir/pir-domain';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { evaluatePirBatch, type PirDecision, toPirFlagElementInput, toPirUnflagElementInput } from '../../../src/modules/pir/engine/pir-engine';
import { newPirEngineMetrics } from '../../../src/modules/pir/engine/pir-engine-metrics';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type ParsedPir } from '../../../src/modules/pir/pir-types';
import { FilterMode, FilterOperator, PirRuleKind, PirScoringConditionKind, PirScoringDirection } from '../../../src/generated/graphql';
import { ENTITY_TYPE_IDENTITY_SECTOR, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { DataEvent, SseEvent } from '../../../src/types/event';

const PREFIX = 'pir-scoring-rules';

/**
 * Read the stream events published after a cursor.
 *
 * @param cursor The id of the last event already read.
 * @returns The events after the cursor, in stream order.
 */
const readEventsSince = async (cursor: string): Promise<SseEvent<DataEvent>[]> => {
  const events: SseEvent<DataEvent>[] = [];
  await fetchStreamEventsRangeFromEventId<DataEvent>(cursor, (batch) => {
    events.push(...batch);
  }, { streamBatchSize: 10000 });

  return events;
};

/**
 * Get the id of the last event of the stream.
 *
 * @returns The stream cursor.
 */
const currentCursor = async (): Promise<string> => (await fetchStreamInfo()).lastEventId;

// TAS-1478 US.3 (link rule), US.4 (path rule), US.6 (the score follows the relationships of a flagged entity).
describe('Pir manager: scoring rules', () => {
  let pir: ParsedPir;
  let storedPir: BasicStoreEntityPir | undefined;
  let financialServices: BasicStoreEntity;
  let intrusionSet: BasicStoreEntity;
  let malware: BasicStoreEntity | undefined;
  let cursor: string;

  /**
   * Evaluate the events published since the cursor as the manager does, apply the decisions as the worker does,
   * and move the cursor.
   *
   * @returns The decisions of the batch.
   */
  const runManager = async (): Promise<PirDecision[]> => {
    const events = await readEventsSince(cursor);
    cursor = await currentCursor();
    const decisions = await evaluatePirBatch(testContext, pir, events, newPirEngineMetrics(pir.id));
    for (const decision of decisions) {
      if (decision.flag.length > 0) {
        await pirFlagElement(testContext, PIR_MANAGER_USER, pir.id, toPirFlagElementInput(decision));
      }
      if (decision.unflagCriterionIds.length > 0) {
        await pirUnflagElement(testContext, PIR_MANAGER_USER, pir.id, toPirUnflagElementInput(decision));
      }
    }

    return decisions;
  };

  /**
   * Read the score of the intrusion set in the PIR.
   *
   * @returns The score, undefined when it is not flagged.
   */
  const scoreOfIntrusionSet = async () => {
    const [inPir] = await fullRelationsList<BasicStoreRelationPir>(testContext, ADMIN_USER, RELATION_IN_PIR, {
      fromId: intrusionSet.id,
      toId: pir.id,
    });

    return inPir?.pir_score;
  };

  beforeAll(async () => {
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    financialServices = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Financial services` }, ENTITY_TYPE_IDENTITY_SECTOR);
    cursor = await currentCursor();
    intrusionSet = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} IS` }, ENTITY_TYPE_INTRUSION_SET);
    // Criterion A flags the intrusion set (weight 2); targeting financial services adds 5, using a malware that
    // targets financial services adds 3: the maximum of an intrusion set is 10.
    storedPir = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} PIR`,
      pir_rescan_days: 0,
      pir_filters: { mode: FilterMode.And, filters: [], filterGroups: [] },
      pir_criteria: [{
        name: 'A',
        weight: 2,
        subject_types: [ENTITY_TYPE_INTRUSION_SET],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Entity,
          filters: {
            mode: FilterMode.And,
            filters: [{ key: ['ids'], values: [intrusionSet.id], operator: FilterOperator.Eq, mode: FilterMode.Or }],
            filterGroups: [],
          },
        }],
        scoring_rules: [
          {
            points: 5,
            condition: {
              kind: PirScoringConditionKind.Link,
              relationship_type: 'targets',
              direction: PirScoringDirection.From,
              target_ids: [financialServices.id],
            },
          },
          {
            points: 3,
            condition: {
              kind: PirScoringConditionKind.Path,
              relationship_type: 'uses',
              direction: PirScoringDirection.From,
              intermediate_type: ENTITY_TYPE_MALWARE,
              second_relationship_type: 'targets',
              target_ids: [financialServices.id],
            },
          },
        ],
      }],
    }) as BasicStoreEntityPir;
    pir = parsePir(storedPir);
    // The flag mutations read the PIRs from the cache.
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  afterAll(async () => {
    try {
      if (storedPir) {
        await deletePir(testContext, ADMIN_USER, storedPir.id);
        resetCacheForEntity(ENTITY_TYPE_PIR);
      }
      const created: [BasicStoreEntity | undefined, string][] = [
        [malware, ENTITY_TYPE_MALWARE],
        [intrusionSet, ENTITY_TYPE_INTRUSION_SET],
        [financialServices, ENTITY_TYPE_IDENTITY_SECTOR],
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

  it('flags the intrusion set by criterion A, without scoring rule', async () => {
    await runManager();

    expect(await scoreOfIntrusionSet()).toBe(20);
  });

  it('raises the score when the intrusion set targets financial services, and lowers it back on delete (US.3, US.6)', async () => {
    const [linkRule] = pir.pir_criteria[0].scoring_rules;
    const targets = await createRelation(testContext, ADMIN_USER, {
      fromId: intrusionSet.id,
      toId: financialServices.id,
      relationship_type: 'targets',
    }) as BasicStoreRelation;
    const decisions = await runManager();

    expect(decisions.find((decision) => decision.sourceId === intrusionSet.id)?.flag[0].scoring_rule_ids).toEqual([linkRule.id]);
    expect(await scoreOfIntrusionSet()).toBe(70);

    await deleteElementById(testContext, ADMIN_USER, targets.id, 'targets');
    await runManager();

    expect(await scoreOfIntrusionSet()).toBe(20);
  });

  it('applies the path rule when the malware the intrusion set uses targets financial services (US.4, US.6)', async () => {
    const [, pathRule] = pir.pir_criteria[0].scoring_rules;
    const createdMalware: BasicStoreEntity = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} Malware` }, ENTITY_TYPE_MALWARE);
    malware = createdMalware;
    await createRelation(testContext, ADMIN_USER, { fromId: intrusionSet.id, toId: createdMalware.id, relationship_type: 'uses' });
    await runManager();
    // The malware does not target financial services yet.
    expect(await scoreOfIntrusionSet()).toBe(20);

    // Second hop: the relationship does not touch the intrusion set.
    await createRelation(testContext, ADMIN_USER, { fromId: createdMalware.id, toId: financialServices.id, relationship_type: 'targets' });
    const decisions = await runManager();

    expect(decisions.find((decision) => decision.sourceId === intrusionSet.id)?.flag[0].scoring_rule_ids).toEqual([pathRule.id]);
    expect(await scoreOfIntrusionSet()).toBe(50);
  });
});
