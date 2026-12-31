import { afterAll, afterEach, beforeAll, describe, expect, it, type MockInstance, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { internalLoadById } from '../../../src/database/middleware-loader';
import * as cache from '../../../src/database/cache';
import { resetCacheForEntity } from '../../../src/database/cache';
import * as rabbitmq from '../../../src/database/rabbitmq';
import * as connectorRabbitmq from '../../../src/modules/connector/connector-rabbitmq';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import * as pirDomain from '../../../src/modules/pir/pir-domain';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import * as pirRescan from '../../../src/modules/pir/rescan/pir-rescan';
import { parsePirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-state';
import { pirRescanManagerHandler, type PirRescanManagerOptions } from '../../../src/manager/pirRescanManager';
import * as pirManager from '../../../src/manager/pirManager';
import * as engine from '../../../src/modules/pir/engine/pir-engine';
import * as databaseUtils from '../../../src/database/utils';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import { logApp } from '../../../src/config/conf';
import { FunctionalError } from '../../../src/config/errors';
import { type FilterGroup, FilterMode, FilterOperator, type PirDecisionInput, PirRuleKind, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity } from '../../../src/types/store';
import type { PirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-types';

const PREFIX = 'pir-rescan-manager';

// Malware of the test dataset: the scans read them, nothing is created, so the stream counters do not move.
const PARADISE_RANSOMWARE = 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c';
const SPELEVO_EK = 'malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88';

// Wide enough for the dataset, whenever the test platform was initialized.
const RESCAN_DAYS = 3650;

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

/**
 * Read the rescan state stored on a PIR, fresh from the database.
 *
 * @param pirId The PIR.
 * @returns The state, null when there is none or the PIR no longer exists.
 */
const loadState = async (pirId: string): Promise<PirRescanState | null> => {
  const pir = await internalLoadById<BasicStoreEntityPir>(
    testContext,
    PIR_MANAGER_USER,
    pirId,
    { type: ENTITY_TYPE_PIR },
  );

  return pir ? parsePirRescanState(pir) : null;
};

/**
 * Give the source ids of the entries pushed, in push order.
 *
 * @param pushed The operations pushed.
 * @returns The source ids.
 */
const pushedSources = (pushed: PushedOperation[]) => pushed.flatMap(({ entries }) => entries.map(({ sourceId }) => sourceId));

describe('Pir rescan manager: pirRescanManagerHandler()', () => {
  let paradise: BasicStoreEntity;
  let spelevo: BasicStoreEntity;
  // The PIRs of this file: the handler is shown these only, not the PIRs other test files left.
  const pirs: BasicStoreEntityPir[] = [];
  // The queue size stubs of a test, restored after it.
  const spies: MockInstance[] = [];

  /**
   * Create a PIR with pirAdd, whose single criterion matches the two dataset malware by id: one entity step, then
   * the flagged step.
   *
   * @param name The name of the PIR.
   * @returns The stored PIR.
   */
  const addPir = async (name: string) => {
    const filters: FilterGroup = {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [{
        key: ['id'],
        values: [paradise.id, spelevo.id],
        operator: FilterOperator.Eq,
        mode: FilterMode.Or,
      }],
    };
    const stored = await pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} ${name}`,
        pir_type: PirType.ThreatCustom,
        pir_rescan_days: RESCAN_DAYS,
        pir_filters: {
          mode: FilterMode.And,
          filterGroups: [],
          filters: [],
        },
        pir_criteria: [{
          name: 'Dataset malware',
          weight: 1,
          entity_types_to_flag: [ENTITY_TYPE_MALWARE],
          mode: FilterMode.And,
          rules: [{
            kind: PirRuleKind.Entity,
            filters,
          }],
        }],
      },
    ) as BasicStoreEntityPir;
    pirs.push(stored);
    resetCacheForEntity(ENTITY_TYPE_PIR);

    return stored;
  };

  /**
   * Run the handler with pushBundleToWorker spied, and give what it pushed per PIR. The PIR cache shows the PIRs of
   * this file only.
   *
   * @param options The options of the handler.
   * @param lock The lock of the manager, none by default.
   * @param onPush Called inside each push, with the decoded operation and the number of pushes so far for its PIR.
   * @returns The operations pushed, per PIR id.
   */
  const runHandler = async (
    options: Partial<PirRescanManagerOptions> = {},
    lock?: { signal: AbortSignal },
    onPush?: (pushed: PushedOperation, count: number) => Promise<void> | void,
  ): Promise<Map<string, PushedOperation[]>> => {
    const pushed = new Map<string, PushedOperation[]>();
    const originalGetEntitiesListFromCache = cache.getEntitiesListFromCache;
    const cacheSpy = vi.spyOn(cache, 'getEntitiesListFromCache').mockImplementation(async (context, user, type) => {
      const list = await originalGetEntitiesListFromCache(context, user, type);

      return type === ENTITY_TYPE_PIR
        ? list.filter((pir) => pirs.some(({ id }) => id === pir.id))
        : list;
    });
    const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockImplementation(async (...args: unknown[]) => {
      const operation = decodePush(args);
      const pirPushed = [...(pushed.get(operation.pirId) ?? []), operation];
      pushed.set(operation.pirId, pirPushed);
      await onPush?.(operation, pirPushed.length);

      return true as never;
    });
    try {
      await pirRescanManagerHandler(lock, options);
    } finally {
      cacheSpy.mockRestore();
      pushSpy.mockRestore();
      resetCacheForEntity(ENTITY_TYPE_PIR);
    }

    return pushed;
  };

  /**
   * Make the queue of every PIR look empty, or give a function telling the size of each queue.
   *
   * @param size The size of the queue of a PIR, 0 for every PIR by default.
   */
  const stubQueueSize = (size: (pirId: string) => number = () => 0) => {
    spies.push(vi.spyOn(connectorRabbitmq, 'getConnectorQueueSize').mockImplementation(async (_context, _user, pirId) => size(pirId)));
  };

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    paradise = await internalLoadById(testContext, ADMIN_USER, PARADISE_RANSOMWARE) as BasicStoreEntity;
    spelevo = await internalLoadById(testContext, ADMIN_USER, SPELEVO_EK) as BasicStoreEntity;
  });

  afterEach(() => {
    spies.splice(0).forEach((spy) => spy.mockRestore());
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  afterAll(async () => {
    for (const pir of pirs) {
      if (await internalLoadById(testContext, PIR_MANAGER_USER, pir.id, { type: ENTITY_TYPE_PIR })) {
        await deletePir(testContext, ADMIN_USER, pir.id);
      }
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    vi.restoreAllMocks();
  });

  it('scans a pending pir to completion and publishes its decisions', async () => {
    const pir = await addPir('completed');
    const [criterion] = pir.pir_criteria;
    expect((await loadState(pir.id))?.status).toBe('pending');
    stubQueueSize();

    const first = await runHandler();

    const pushed = first.get(pir.id) ?? [];
    expect(pushed.length).toBeGreaterThanOrEqual(1);
    expect(pushed.every(({ operation }) => operation === 'pir_apply_decisions')).toBe(true);
    const entries = pushed.flatMap((message) => message.entries);
    expect(entries.map(({ sourceId }) => sourceId).sort()).toEqual([paradise.id, spelevo.id].sort());
    expect(entries.every((entry) => entry.fromRescan === true)).toBe(true);
    expect(entries.every((entry) => entry.explanations.map(({ criterion_id }) => criterion_id).join() === criterion.id)).toBe(true);
    const state = await loadState(pir.id);
    expect(state).toMatchObject({
      status: 'completed',
      step: state?.step_count,
      checked: 2,
      flagged: 2,
      failures: 0,
      retry_at: null,
      error: null,
    });
    expect(state?.started_at).not.toBeNull();
    expect(state?.ended_at).not.toBeNull();

    // A completed scan is not run again.
    const second = await runHandler();

    expect(second.get(pir.id)).toBeUndefined();
    expect((await loadState(pir.id))?.status).toBe('completed');
  });

  it('a pir deleted mid-scan stops the scan without writing', async () => {
    const pir = await addPir('deleted mid-scan');
    stubQueueSize();
    const saveSpy = vi.spyOn(pirDomain, 'savePirRescanState');
    const errorSpy = vi.spyOn(logApp, 'error');
    let savesBeforeDeletion = 0;
    try {
      // One malware per page: the PIR is deleted while the first page is published.
      const pushed = await runHandler({ pageSize: 1 }, undefined, async (_, count) => {
        if (count === 1) {
          savesBeforeDeletion = saveSpy.mock.calls.length;
          await deletePir(testContext, ADMIN_USER, pir.id);
        }
      });

      expect(pushed.get(pir.id)).toHaveLength(1);
      expect(saveSpy.mock.calls.length).toBe(savesBeforeDeletion);
      expect(await internalLoadById(testContext, PIR_MANAGER_USER, pir.id, { type: ENTITY_TYPE_PIR })).toBeFalsy();
      expect(errorSpy).not.toHaveBeenCalled();
    } finally {
      saveSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('a restarted scan resumes from the saved state', async () => {
    const pir = await addPir('restarted');
    stubQueueSize();
    // Each page is saved; the manager loses its lock while the second page is published: that page is not saved, the
    // scan stops before the next one, as on a node going down.
    const lock = new AbortController();

    const beforeRestart = await runHandler({
      pageSize: 1,
      saveIntervalMs: 0,
    }, lock, (_, count) => {
      if (count === 2) {
        lock.abort();
      }
    });

    const [firstSource] = pushedSources(beforeRestart.get(pir.id) ?? []);
    expect(pushedSources(beforeRestart.get(pir.id) ?? [])).toHaveLength(2);
    const saved = await loadState(pir.id);
    expect(saved).toMatchObject({
      status: 'running',
      step: 0,
      checked: 1,
      flagged: 1,
    });
    expect(saved?.after).not.toBeNull();

    const afterRestart = await runHandler({ pageSize: 1 });

    // The first malware is not read again: the scan goes on from the saved cursor, its counters from the saved values.
    // The second one, published but not saved, is published again.
    const otherSource = firstSource === paradise.id ? spelevo.id : paradise.id;
    expect(pushedSources(afterRestart.get(pir.id) ?? [])).toEqual([otherSource]);
    const state = await loadState(pir.id);
    expect(state).toMatchObject({
      status: 'completed',
      checked: 2,
      flagged: 2,
      started_at: saved?.started_at,
    });
  });

  it('a scan stopped by a lost lock writes nothing more', async () => {
    const pir = await addPir('lock lost');
    stubQueueSize();
    const saveSpy = vi.spyOn(pirDomain, 'savePirRescanState');
    const lock = new AbortController();
    let savesBeforeLoss = 0;
    try {
      await runHandler({ pageSize: 1 }, lock, () => {
        savesBeforeLoss = saveSpy.mock.calls.length;
        lock.abort();
      });

      // Only the start of the scan was saved: another node may own the scan once the lock is lost.
      expect(saveSpy.mock.calls.length).toBe(savesBeforeLoss);
      expect(await loadState(pir.id)).toMatchObject({
        status: 'running',
        step: 0,
        step_count: 2,
        checked: 0,
        after: null,
      });
    } finally {
      saveSpy.mockRestore();
    }
  });

  it('a lock lost while a chunk is evaluated stops the scan before it publishes the chunk', async () => {
    const pir = await addPir('lock lost before publish');
    stubQueueSize();
    const lock = new AbortController();
    const originalEvaluatePirEntitiesToFlag = engine.evaluatePirEntitiesToFlag;
    spies.push(vi.spyOn(engine, 'evaluatePirEntitiesToFlag').mockImplementation(async (context, evaluated, profiles, entitiesToFlag, metrics) => {
      const evaluation = await originalEvaluatePirEntitiesToFlag(context, evaluated, profiles, entitiesToFlag, metrics);
      if (evaluated.id === pir.id) {
        lock.abort();
      }

      return evaluation;
    }));

    const pushed = await runHandler({ pageSize: 1 }, lock);

    // Another node may own the scan now: it publishes the decisions of the chunk itself.
    expect(pushed.get(pir.id)).toBeUndefined();
    expect((await loadState(pir.id))?.status).toBe('running');
  });

  it('a pending pir starts while another scan is still running', async () => {
    const held = await addPir('held by its queue');
    const quick = await addPir('quick');
    const waiting = await addPir('waiting for a slot');
    // The queue of the held PIR stays full until released: its scan waits before its first publish.
    let released = false;
    stubQueueSize((pirId) => (pirId === held.id && !released ? 100 : 0));

    const handler = runHandler({
      maxConcurrency: 2,
      maxQueueMessages: 10,
    });

    // The third PIR gets the slot of the quick one while the held scan still runs.
    await vi.waitFor(async () => expect((await loadState(waiting.id))?.status).toBe('completed'), {
      timeout: 30_000,
      interval: 200,
    });
    expect((await loadState(quick.id))?.status).toBe('completed');
    expect((await loadState(held.id))?.status).toBe('running');
    released = true;
    const pushed = await handler;

    expect(pushed.get(held.id)?.length).toBeGreaterThanOrEqual(1);
    const heldState = await loadState(held.id);
    const waitingState = await loadState(waiting.id);
    expect(heldState?.status).toBe('completed');
    expect(new Date(waitingState?.ended_at as string).getTime()).toBeLessThan(new Date(heldState?.ended_at as string).getTime());
  });

  it('waits while the pir queue is above max_queue_messages', async () => {
    const pir = await addPir('throttled');
    const events: string[] = [];
    const sizes = [11, 10];
    stubQueueSize((pirId) => {
      const size = pirId === pir.id ? (sizes.shift() ?? 0) : 0;
      events.push(`size ${size}`);

      return size;
    });
    const originalEvaluatePirEntitiesToFlag = engine.evaluatePirEntitiesToFlag;
    spies.push(vi.spyOn(engine, 'evaluatePirEntitiesToFlag').mockImplementation(async (context, evaluated, profiles, entitiesToFlag, metrics) => {
      if (evaluated.id === pir.id) {
        events.push('evaluate');
      }

      return originalEvaluatePirEntitiesToFlag(context, evaluated, profiles, entitiesToFlag, metrics);
    }));

    const pushed = await runHandler({
      maxQueueMessages: 10,
      queueWaitMs: 10,
    }, undefined, () => {
      events.push('push');
    });

    expect(pushed.get(pir.id)?.length).toBeGreaterThanOrEqual(1);
    // Read and evaluated once the queue is back to max_queue_messages, not before: the decisions published are fresh.
    expect(events.slice(0, 4)).toEqual(['size 11', 'size 10', 'evaluate', 'push']);
    expect((await loadState(pir.id))?.status).toBe('completed');
  });

  it('counts the messages it published while the queue size read is not up to date yet', async () => {
    const pir = await addPir('queue size behind');
    const events: string[] = [];
    // The size read stays at 0, as a cached size read before the scan published.
    stubQueueSize((pirId) => {
      if (pirId === pir.id) {
        events.push('size 0');
      }

      return 0;
    });

    const pushed = await runHandler({
      pageSize: 1,
      maxQueueMessages: 0,
      queueWaitMs: 10,
      queueSizeLagMs: 300,
    }, undefined, (operation) => {
      if (operation.pirId === pir.id) {
        events.push('push');
      }
    });

    expect(pushedSources(pushed.get(pir.id) ?? [])).toHaveLength(2);
    // The message of the first chunk counts until the size read can show it: the second chunk waits for it.
    const [first, second] = events.reduce<number[]>((indexes, event, index) => (event === 'push' ? [...indexes, index] : indexes), []);
    expect(events.slice(first + 1, second).length).toBeGreaterThan(1);
    expect((await loadState(pir.id))?.status).toBe('completed');
  });

  it('a queue size that cannot be read slows the scan down by a fixed delay per chunk, and is reported once', async () => {
    const pir = await addPir('queue size unavailable');
    spies.push(vi.spyOn(connectorRabbitmq, 'getConnectorQueueSize').mockRejectedValue(new Error('Queue metrics down for the test')));
    const waitSpy = vi.spyOn(databaseUtils, 'wait');
    const warnSpy = vi.spyOn(logApp, 'warn');
    try {
      const pushed = await runHandler({
        pageSize: 1,
        queueWaitMs: 37,
      });

      expect(pushedSources(pushed.get(pir.id) ?? [])).toHaveLength(2);
      expect((await loadState(pir.id))?.status).toBe('completed');
      // One chunk per page of the entity step, the flagged step lists nothing (the decisions are not applied).
      expect(waitSpy.mock.calls.filter(([delay]) => delay === 37)).toHaveLength(2);
      const queueWarnings = warnSpy.mock.calls.filter(([message, meta]) => (
        message === '[PIR] Rescan queue size not available, the scan waits a fixed delay per chunk'
        && (meta as { pirId?: string }).pirId === pir.id
      ));
      expect(queueWarnings).toHaveLength(1);
    } finally {
      waitSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it('a pir whose criteria cannot be evaluated is failed, and picked again later', async () => {
    const pir = await addPir('criteria not evaluable');
    stubQueueSize();
    const originalParsePirForStream = pirManager.parsePirForStream;
    spies.push(vi.spyOn(pirManager, 'parsePirForStream').mockImplementation((stored) => (stored.id === pir.id
      ? null
      : originalParsePirForStream(stored))));
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    try {
      const before = Date.now();

      const pushed = await runHandler();

      expect(pushed.get(pir.id)).toBeUndefined();
      const state = await loadState(pir.id);
      expect(state).toMatchObject({
        status: 'failed',
        failures: 1,
        error: 'PIR criteria cannot be evaluated',
      });
      const retryIn = new Date(state?.retry_at as string).getTime() - before;
      expect(retryIn).toBeGreaterThanOrEqual(10 * 60_000);
      expect(retryIn).toBeLessThan(11 * 60_000);
      // Its criteria stay unparsable until someone fixes them: reported at each attempt, as a warning.
      const isFailureOfPir = ([message, meta]: unknown[]) => message === '[PIR] Rescan failed' && (meta as { pirId?: string }).pirId === pir.id;
      expect(warnSpy.mock.calls.filter(isFailureOfPir)).toHaveLength(1);
      expect(errorSpy.mock.calls.filter(isFailureOfPir)).toHaveLength(0);
    } finally {
      errorSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it('a scan failing after its retries is failed, with its error and the date of its next attempt', async () => {
    const pir = await addPir('failing');
    stubQueueSize();
    const scanSpy = vi.spyOn(pirRescan, 'runPirScan').mockRejectedValue(FunctionalError('Scan failure for the test'));
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const before = Date.now();

      await runHandler({ retryDelayMs: 0 });

      const attempts = scanSpy.mock.calls.length;
      expect(attempts).toBeGreaterThan(1);
      const state = await loadState(pir.id);
      expect(state).toMatchObject({
        status: 'failed',
        failures: 1,
        error: 'Scan failure for the test',
      });
      const retryIn = new Date(state?.retry_at as string).getTime() - before;
      expect(retryIn).toBeGreaterThanOrEqual(10 * 60_000);
      expect(retryIn).toBeLessThan(11 * 60_000);
      expect(errorSpy.mock.calls.filter(([message]) => message === '[PIR] Rescan failed')).toHaveLength(1);

      // Not due yet: the next run leaves it.
      await runHandler({ retryDelayMs: 0 });

      expect(scanSpy.mock.calls.length).toBe(attempts);
      expect((await loadState(pir.id))?.status).toBe('failed');
    } finally {
      scanSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('failures on different pages never fail the scan', async () => {
    const pir = await addPir('failures on different pages');
    stubQueueSize();
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    // The first PIR_RESCAN_PAGE_RETRIES (3) pushes of each page fail: 6 failures, never 4 on the same page.
    const failuresBySource = new Map<string, number>();
    try {
      await runHandler({
        pageSize: 1,
        retryDelayMs: 0,
      }, undefined, ({ entries }) => {
        const [{ sourceId }] = entries;
        const failures = failuresBySource.get(sourceId) ?? 0;
        if (failures < 3) {
          failuresBySource.set(sourceId, failures + 1);
          throw new Error('Push failure for the test');
        }
      });

      expect([...failuresBySource.values()]).toEqual([3, 3]);
      expect(await loadState(pir.id)).toMatchObject({
        status: 'completed',
        checked: 2,
        flagged: 2,
        failures: 0,
        error: null,
      });
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('failures repeated on one page fail the scan', async () => {
    const pir = await addPir('failures on one page');
    stubQueueSize();
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    let firstSource: string | undefined;
    let secondPageAttempts = 0;
    try {
      // The first page goes through, every push of the second one fails.
      await runHandler({
        pageSize: 1,
        retryDelayMs: 0,
      }, undefined, ({ entries }) => {
        const [{ sourceId }] = entries;
        firstSource ??= sourceId;
        if (sourceId !== firstSource) {
          secondPageAttempts += 1;
          throw new Error('Push failure for the test');
        }
      });

      expect(secondPageAttempts).toBe(4);
      expect(await loadState(pir.id)).toMatchObject({
        status: 'failed',
        step: 0,
        checked: 1,
        failures: 1,
        error: 'Push failure for the test',
      });
    } finally {
      warnSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('a failed scan whose retry date has passed starts again while another scan runs', async () => {
    const held = await addPir('held while another fails');
    const failing = await addPir('failing then due');
    // The queue of the held PIR stays full until released: its scan runs for the whole test.
    let released = false;
    stubQueueSize((pirId) => (pirId === held.id && !released ? 100 : 0));
    // Every attempt of the first scan of the failing PIR fails, the next scan goes through.
    const originalRunPirScan = pirRescan.runPirScan;
    let failingCalls = 0;
    const scanSpy = vi.spyOn(pirRescan, 'runPirScan').mockImplementation(async (context, scanned, state, hooks, options) => {
      if (scanned.id === failing.id) {
        failingCalls += 1;
        if (failingCalls <= 4) {
          throw FunctionalError('Scan failure for the test');
        }
      }

      return originalRunPirScan(context, scanned, state, hooks, options);
    });
    // Its retry date is stored in the past, as if the delay had elapsed.
    const originalSave = pirDomain.savePirRescanState;
    const saveSpy = vi.spyOn(pirDomain, 'savePirRescanState').mockImplementation(async (context, pirId, state) => {
      const stored = pirId === failing.id && state.status === 'failed'
        ? {
            ...state,
            retry_at: new Date(Date.now() - 60_000).toISOString(),
          }
        : state;

      return originalSave(context, pirId, stored);
    });
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const handler = runHandler({
        maxConcurrency: 2,
        maxQueueMessages: 10,
        retryDelayMs: 0,
      });

      await vi.waitFor(async () => expect((await loadState(failing.id))?.status).toBe('completed'), {
        timeout: 30_000,
        interval: 200,
      });
      expect(failingCalls).toBe(5);
      expect((await loadState(held.id))?.status).toBe('running');
      released = true;
      await handler;

      expect(await loadState(failing.id)).toMatchObject({
        status: 'completed',
        failures: 0,
        error: null,
      });
      expect((await loadState(held.id))?.status).toBe('completed');
    } finally {
      released = true;
      scanSpy.mockRestore();
      saveSpy.mockRestore();
      warnSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });
});
