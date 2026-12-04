import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById } from '../../../src/database/middleware';
import { internalLoadById } from '../../../src/database/middleware-loader';
import { resetCacheForEntity } from '../../../src/database/cache';
import * as cache from '../../../src/database/cache';
import * as rabbitmq from '../../../src/database/rabbitmq';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import * as pirDomain from '../../../src/modules/pir/pir-domain';
import { cancelPirRescan, deletePir, findPirHistory, pirAdd, requestPirRescan } from '../../../src/modules/pir/pir-domain';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { parsePirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-state';
import * as pirRescan from '../../../src/modules/pir/rescan/pir-rescan';
import { pirRescanManagerHandler } from '../../../src/manager/pirRescanManager';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import { logApp } from '../../../src/config/conf';
import { FunctionalError } from '../../../src/config/errors';
import { type FilterGroup, FilterMode, FilterOperator, type PirAddInput, type PirDecisionInput, PirRuleKind, PirSubjectSide } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { PirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-types';

const PREFIX = 'pir-rescan-manager';

/**
 * Build a filter group whose filters are AND-ed, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @returns A filter group.
 */
const buildFilters = (filters: [string, string[], FilterOperator?][]): FilterGroup => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: filters.map(([key, values, operator]) => ({
    key: [key],
    values,
    operator: operator ?? FilterOperator.Eq,
    mode: FilterMode.Or,
  })),
});

// A PIR operation pushed to the queue: a pir_apply_decisions message holds the entries of a batch.
interface PushedOperation {
  pirId: string;
  operation: string;
  entries: PirDecisionInput[];
}

/**
 * Decode the PIR operation of a call to pushBundleToWorker.
 *
 * @param call The arguments of the call.
 * @returns The PIR, the operation and the entries of its input.
 */
const decodePush = (call: unknown[]): PushedOperation => {
  const message = call[3] as { content: string };
  const bundle = JSON.parse(Buffer.from(message.content, 'base64').toString('utf-8'));
  const [pirObject] = bundle.objects;

  return {
    pirId: call[2] as string,
    operation: pirObject.extensions[STIX_EXT_OCTI].opencti_operation,
    entries: pirObject.input as PirDecisionInput[],
  };
};

// What a run of the handler did for a PIR.
interface HandlerRun {
  // The operations pushed for the PIR, in push order.
  pushed: PushedOperation[];
  // The data of the '[PIR-POC] rescan' lines logged for the PIR, one per finished scan.
  scans: Record<string, unknown>[];
}

/**
 * Run the handler once with pushBundleToWorker spied, and give what it pushed and logged for a PIR.
 *
 * @param pirId The PIR whose pushes and logs are returned.
 * @param onPush Called inside each push, with the decoded operation and the number of pushes so far for the PIR.
 * @returns What the handler did for the PIR.
 */
const runHandler = async (
  pirId: string,
  onPush?: (pushed: PushedOperation, count: number) => Promise<void>,
): Promise<HandlerRun> => {
  const pushed: PushedOperation[] = [];
  const infoSpy = vi.spyOn(logApp, 'info');
  const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockImplementation(async (...args: unknown[]) => {
    const operation = decodePush(args);
    if (operation.pirId === pirId) {
      pushed.push(operation);
      await onPush?.(operation, pushed.length);
    }

    return true as never;
  });
  let scans: Record<string, unknown>[];
  try {
    await pirRescanManagerHandler();
    scans = infoSpy.mock.calls
      .filter(([message, meta]) => message === '[PIR-POC] rescan' && (meta as { pirId?: string }).pirId === pirId)
      .map(([, meta]) => meta as Record<string, unknown>);
  } finally {
    pushSpy.mockRestore();
    infoSpy.mockRestore();
    resetCacheForEntity(ENTITY_TYPE_PIR);
  }

  return {
    pushed,
    scans,
  };
};

/**
 * Read the rescan state stored on a PIR, fresh from the database.
 *
 * @param pirId The PIR.
 * @returns The state, null when there is none.
 */
const loadState = async (pirId: string): Promise<PirRescanState | null> => {
  const pir = await internalLoadById<BasicStoreEntityPir>(
    testContext,
    PIR_MANAGER_USER,
    pirId,
    { type: ENTITY_TYPE_PIR },
  );

  return parsePirRescanState(pir);
};

describe('Pir rescan manager: pirRescanManagerHandler()', () => {
  let m1: BasicStoreEntity;
  let m2: BasicStoreEntity;
  let a1: BasicStoreEntity;
  let a1UsesM1: BasicStoreRelation;
  const pirIds: string[] = [];

  /**
   * The criteria of the scanned PIRs: C1 = entity malware_types spyware, C2 = A1 uses the subject.
   *
   * @returns The criteria.
   */
  const scanCriteria = (): PirAddInput['pir_criteria'] => [
    {
      weight: 1,
      subject_types: [ENTITY_TYPE_MALWARE],
      mode: FilterMode.And,
      rules: [{
        kind: PirRuleKind.Entity,
        filters: buildFilters([['malware_types', ['spyware']]]),
      }],
    },
    {
      weight: 1,
      subject_types: [ENTITY_TYPE_MALWARE],
      mode: FilterMode.And,
      rules: [{
        kind: PirRuleKind.Relationship,
        subject_side: PirSubjectSide.To,
        filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
      }],
    },
  ];

  /**
   * Create a PIR with pirAdd, deleted after the tests, and reset the PIR cache.
   *
   * @param name The name of the PIR.
   * @param rescanDays The days to rescan at creation, 0 for no rescan.
   * @returns The stored PIR.
   */
  const addPir = async (name: string, rescanDays: number) => {
    const stored = await pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} ${name}`,
        pir_rescan_days: rescanDays,
        pir_filters: buildFilters([]),
        pir_criteria: scanCriteria(),
      },
    ) as BasicStoreEntityPir;
    pirIds.push(stored.id);
    resetCacheForEntity(ENTITY_TYPE_PIR);

    return stored;
  };

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    m1 = await createEntity(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} M1`,
        malware_types: ['spyware'],
      },
      ENTITY_TYPE_MALWARE,
    );
    m2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M2` }, ENTITY_TYPE_MALWARE);
    a1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A1` }, ENTITY_TYPE_INTRUSION_SET);
    a1UsesM1 = await createRelation(
      testContext,
      ADMIN_USER,
      {
        fromId: a1.id,
        toId: m1.id,
        relationship_type: 'uses',
      },
    );
  });

  afterAll(async () => {
    for (const pirId of pirIds) {
      const stored = await internalLoadById(testContext, PIR_MANAGER_USER, pirId, { type: ENTITY_TYPE_PIR });
      if (stored) {
        await deletePir(testContext, ADMIN_USER, pirId);
      }
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    // Deleting the entities deletes their relationships. Skipped when beforeAll failed before creating them.
    const created: [BasicStoreEntity | undefined, string][] = [
      [m1, ENTITY_TYPE_MALWARE],
      [m2, ENTITY_TYPE_MALWARE],
      [a1, ENTITY_TYPE_INTRUSION_SET],
    ];
    for (const [entity, type] of created) {
      if (entity) {
        await deleteElementById(testContext, ADMIN_USER, entity.id, type);
      }
    }
    vi.restoreAllMocks();
  });

  describe('a PIR created with a rescan', () => {
    let pir: BasicStoreEntityPir;
    let firstPushed: PushedOperation[];

    it('is scanned once: completed, with the flags of M1 pushed, then nothing more', async () => {
      pir = await addPir('created with rescan', 1);
      const [c1Id, c2Id] = pir.pir_criteria.map((criterion) => criterion.id);
      expect((await loadState(pir.id))?.status).toBe('pending');

      const first = await runHandler(pir.id);
      firstPushed = first.pushed;

      expect(first.scans).toHaveLength(1);
      expect(first.scans[0]).toMatchObject({
        status: 'completed',
        stopped: false,
      });
      const state = await loadState(pir.id);
      expect(state?.status).toBe('completed');
      expect(state?.started_at).not.toBeNull();
      expect(state?.ended_at).not.toBeNull();
      expect(state?.error).toBeNull();
      expect(state?.flagged).toBeGreaterThanOrEqual(2);
      const entries = firstPushed.flatMap((message) => message.entries);
      expect(state?.published).toBe(firstPushed.length);
      expect(state?.published).toBeGreaterThanOrEqual(1);
      expect(state?.decisions).toBe(entries.length);
      expect(state?.decisions).toBeGreaterThanOrEqual(2);
      expect(first.scans[0]).toMatchObject({
        decisions: entries.length,
        published: firstPushed.length,
      });
      expect(firstPushed.every(({ operation }) => operation === 'pir_apply_decisions')).toBe(true);
      expect(entries.filter(({ sourceId }) => sourceId === m1.id)).toEqual([
        {
          sourceId: m1.id,
          explanations: [{ criterion_id: c1Id, dependencies: [{ element_id: m1.id, author_id: null }], scoring_rule_ids: [] }],
          unflagCriterionIds: [],
        },
        {
          sourceId: m1.id,
          explanations: [{ criterion_id: c2Id, dependencies: [{ element_id: a1UsesM1.id, author_id: null }], scoring_rule_ids: [] }],
          unflagCriterionIds: [],
        },
      ]);
      expect(entries.filter(({ sourceId }) => sourceId === m2.id)).toEqual([]);

      const second = await runHandler(pir.id);

      expect(second.pushed).toEqual([]);
      expect(second.scans).toEqual([]);
      expect((await loadState(pir.id))?.status).toBe('completed');
    });

    it('rescanned on an unchanged platform, sends no flag (Review Focus 5)', async () => {
      await pirApplyDecisions(
        testContext,
        PIR_MANAGER_USER,
        pir.id,
        firstPushed.flatMap((message) => message.entries),
      );
      await requestPirRescan(testContext, ADMIN_USER, pir.id, { start_date: null, recheck_flagged: false });
      resetCacheForEntity(ENTITY_TYPE_PIR);

      const { pushed } = await runHandler(pir.id);

      expect(pushed).toEqual([]);
      const state = await loadState(pir.id);
      expect(state?.status).toBe('completed');
      expect(state?.flagged).toBe(0);
      expect(state?.decisions).toBe(0);
      expect(state?.published).toBe(0);
      expect(state?.unchanged).toBeGreaterThanOrEqual(2);
    });
  });

  it('a completed re-check writes the entities it removed to the history of the PIR', async () => {
    const pir = await addPir('recheck history', 0);
    await requestPirRescan(testContext, ADMIN_USER, pir.id, { start_date: null, recheck_flagged: true });
    resetCacheForEntity(ENTITY_TYPE_PIR);
    const { scans } = await runHandler(pir.id);
    expect(scans[0]).toMatchObject({ status: 'completed', mode: 'recheck' });
    const logs = await findPirHistory(testContext, ADMIN_USER, { pirId: pir.id, first: 10 });
    const entries = logs.edges.map((edge: { node: { context_data?: unknown } }) => edge.node.context_data);
    expect(entries).toContainEqual(expect.objectContaining({
      entity_type: ENTITY_TYPE_PIR,
      pir_ids: [pir.id],
      pir_removed_count: 0,
      pir_removed_ids: [],
    }));
  });

  it('a rescan cancelled before the handler runs is not scanned', async () => {
    const pir = await addPir('cancelled before', 0);
    await requestPirRescan(testContext, ADMIN_USER, pir.id, { start_date: null, recheck_flagged: false });
    await cancelPirRescan(testContext, ADMIN_USER, pir.id);
    resetCacheForEntity(ENTITY_TYPE_PIR);

    const { pushed, scans } = await runHandler(pir.id);

    expect(pushed).toEqual([]);
    expect(scans).toEqual([]);
    expect((await loadState(pir.id))?.status).toBe('cancelled');
  });

  it('a rescan cancelled after the first push stays cancelled (ruling R2-3)', async () => {
    const pir = await addPir('cancelled after first push', 1);

    const { pushed, scans } = await runHandler(pir.id, async (_, count) => {
      if (count === 1) {
        await cancelPirRescan(testContext, ADMIN_USER, pir.id);
      }
    });

    expect(pushed).toHaveLength(1);
    expect(scans).toHaveLength(1);
    expect(scans[0]).toMatchObject({
      status: 'cancelled',
      stopped: true,
    });
    const state = await loadState(pir.id);
    expect(state?.status).toBe('cancelled');
    expect(state?.processed).toBe(0);
  });

  it('a rescan cancelled during its last step stays cancelled: the cancel wins over completed (ruling R2-3)', async () => {
    const pir = await addPir('cancelled during last step', 1);
    const c2Id = pir.pir_criteria[1].id;
    let cancelled = false;

    // C2 has no entity rule: it is scanned by the sweep, the last step, in a single page.
    const { pushed, scans } = await runHandler(pir.id, async ({ entries }) => {
      if (!cancelled && entries.some(({ explanations }) => explanations[0].criterion_id === c2Id)) {
        cancelled = true;
        await cancelPirRescan(testContext, ADMIN_USER, pir.id);
      }
    });

    expect(cancelled).toBe(true);
    expect(pushed.length).toBeGreaterThanOrEqual(2);
    // The scan reached its end: it is the final write that the cancel won over.
    expect(scans).toHaveLength(1);
    expect(scans[0]).toMatchObject({
      status: 'cancelled',
      stopped: false,
    });
    expect((await loadState(pir.id))?.status).toBe('cancelled');
  });

  it('a PIR deleted while its scan runs stops the scan without failing the handler (Review Focus 1)', async () => {
    const pir = await addPir('deleted while scanned', 1);
    const errorSpy = vi.spyOn(logApp, 'error');
    const warnSpy = vi.spyOn(logApp, 'warn');
    try {
      const { pushed, scans } = await runHandler(pir.id, async (_, count) => {
        if (count === 1) {
          await deletePir(testContext, ADMIN_USER, pir.id);
        }
      });

      expect(pushed).toHaveLength(1);
      expect(scans).toHaveLength(1);
      expect(scans[0]).toMatchObject({
        status: 'deleted',
        stopped: true,
      });
      expect(await internalLoadById(testContext, PIR_MANAGER_USER, pir.id, { type: ENTITY_TYPE_PIR })).toBeFalsy();
      expect(errorSpy.mock.calls.filter(([message]) => message === '[PIR-POC] Rescan failed')).toEqual([]);
      expect(warnSpy.mock.calls.some(([message]) => message === '[PIR-POC] Rescan state not saved, the PIR no longer exists')).toBe(true);
    } finally {
      errorSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it('a scan that throws is failed, with its error and end date', async () => {
    const pir = await addPir('failing scan', 1);
    const scanSpy = vi.spyOn(pirRescan, 'runPirScan').mockRejectedValue(FunctionalError('Scan failure for the test'));
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const { pushed, scans } = await runHandler(pir.id);

      expect(pushed).toEqual([]);
      expect(scans).toHaveLength(1);
      expect(scans[0]).toMatchObject({ status: 'failed' });
      const state = await loadState(pir.id);
      expect(state?.status).toBe('failed');
      expect(state?.error).toBe('Scan failure for the test');
      expect(state?.ended_at).not.toBeNull();
      expect(errorSpy.mock.calls.filter(([message]) => message === '[PIR-POC] Rescan failed')).toHaveLength(1);
    } finally {
      scanSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('a PIR whose state cannot be written does not keep the next PIR from being scanned', async () => {
    const broken = await addPir('state write failing', 1);
    const next = await addPir('scanned after the failing one', 1);
    const originalGetEntitiesListFromCache = cache.getEntitiesListFromCache;
    const originalSavePirRescanState = pirDomain.savePirRescanState;
    // The broken PIR comes first, so a failure escaping the handler would skip the next one.
    const cacheSpy = vi.spyOn(cache, 'getEntitiesListFromCache').mockImplementation(async (context, user, type) => {
      if (type === ENTITY_TYPE_PIR) {
        return [broken, next];
      }

      return originalGetEntitiesListFromCache(context, user, type);
    });
    const saveSpy = vi.spyOn(pirDomain, 'savePirRescanState').mockImplementation(async (context, pirId, state) => {
      if (pirId === broken.id) {
        throw FunctionalError('State write failure for the test');
      }

      return originalSavePirRescanState(context, pirId, state);
    });
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const { scans } = await runHandler(next.id);

      expect(scans).toHaveLength(1);
      expect(scans[0]).toMatchObject({ status: 'completed' });
      expect((await loadState(next.id))?.status).toBe('completed');
      expect((await loadState(broken.id))?.status).toBe('pending');
      const failedLogs = errorSpy.mock.calls.filter(([message]) => message === '[PIR-POC] Rescan failed');
      expect(failedLogs.some(([, meta]) => (meta as { pirId?: string }).pirId === broken.id)).toBe(true);
    } finally {
      cacheSpy.mockRestore();
      saveSpy.mockRestore();
      errorSpy.mockRestore();
      // Left pending, the broken PIR would be scanned by the next runs of the handler.
      await cancelPirRescan(testContext, ADMIN_USER, broken.id);
      resetCacheForEntity(ENTITY_TYPE_PIR);
    }
  });
});
