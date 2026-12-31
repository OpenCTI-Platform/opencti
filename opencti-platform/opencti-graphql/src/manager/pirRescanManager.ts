/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import { type ManagerDefinition, registerManager } from './managerModule';
import { parsePirForStream, pushPirDecisionsToQueue } from './pirManager';
import { executionContext, PIR_MANAGER_USER } from '../utils/access';
import type { AuthContext } from '../types/user';
import { getEntitiesListFromCache } from '../database/cache';
import { internalLoadById } from '../database/middleware-loader';
import { wait } from '../database/utils';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR, type ParsedPir } from '../modules/pir/pir-types';
import { savePirRescanState } from '../modules/pir/pir-domain';
import { parsePirRescanState } from '../modules/pir/rescan/pir-rescan-state';
import { PIR_RESCAN_PAGE_SIZE, type PirScanHooks, runPirScan } from '../modules/pir/rescan/pir-rescan';
import { planPirScan } from '../modules/pir/rescan/pir-rescan-plan';
import type { PirRescanState } from '../modules/pir/rescan/pir-rescan-types';
import { getConnectorQueueSize } from '../modules/connector/connector-rabbitmq';
import conf, { booleanConf, logApp } from '../config/conf';

const PIR_RESCAN_MANAGER_ID = 'PIR_RESCAN_MANAGER';
const PIR_RESCAN_MANAGER_LABEL = 'Pir Rescan Manager';
const PIR_RESCAN_MANAGER_CONTEXT = 'pir_rescan_manager';

const PIR_RESCAN_MANAGER_INTERVAL = conf.get('pir_rescan_manager:interval') ?? 10000;
const PIR_RESCAN_MANAGER_LOCK_KEY = conf.get('pir_rescan_manager:lock_key');
const PIR_RESCAN_MANAGER_ENABLED = booleanConf('pir_rescan_manager:enabled', false);

// The state of a scan is saved at most once per interval, plus at each step end and at the end.
const PIR_RESCAN_SAVE_INTERVAL_MS = 10_000;
// While the queue of the PIR is too full, its size is read again after this delay
// (the RabbitMQ metrics it comes from are cached 15 s). When it cannot be read, each chunk waits this delay.
const PIR_RESCAN_QUEUE_WAIT_MS = 5000;
// The queue size read is this late at most: the RabbitMQ metrics are cached 15 s, and RabbitMQ refreshes them every 5 s.
// The messages a scan published within this delay are added to the size read.
const PIR_RESCAN_QUEUE_SIZE_LAG_MS = 20_000;
// A failing page is attempted again this many times, after a delay doubling each time, before the scan is failed.
const PIR_RESCAN_PAGE_RETRIES = 3;
const PIR_RESCAN_PAGE_RETRY_DELAY_MS = 2000;
// A failed scan is picked again after a delay doubling with each failure, capped.
const PIR_RESCAN_FAILED_DELAY_MS = 10 * 60 * 1000;
const PIR_RESCAN_FAILED_MAX_DELAY_MS = 60 * 60 * 1000;
// The error kept in the state is a short message.
const PIR_RESCAN_ERROR_MAX_LENGTH = 500;
// The error of a scan whose PIR criteria cannot be parsed (reported by parsePirForStream).
const PIR_RESCAN_UNPARSABLE_ERROR = 'PIR criteria cannot be evaluated';

// What a run of the handler may be given, the configuration by default.
export interface PirRescanManagerOptions {
  // Scans running at the same time.
  maxConcurrency: number;
  // A scan publishes only while the queue of its PIR holds at most this many messages.
  maxQueueMessages: number;
  // Entities listed, evaluated and saved at a time.
  pageSize: number;
  // How late the queue size read may be: the messages the scan published within this delay are added to it.
  queueSizeLagMs: number;
  // Delay before the queue size is read again, and the wait of each chunk while it cannot be read.
  queueWaitMs: number;
  // Delay before the first new attempt of a failing page.
  retryDelayMs: number;
  // The state is saved at most once per this delay, plus at each step end and at the end.
  saveIntervalMs: number;
}

const PIR_RESCAN_MANAGER_OPTIONS: PirRescanManagerOptions = {
  maxConcurrency: conf.get('pir_rescan_manager:max_concurrency') ?? 3,
  maxQueueMessages: conf.get('pir_rescan_manager:max_queue_messages') ?? 10,
  pageSize: PIR_RESCAN_PAGE_SIZE,
  queueSizeLagMs: PIR_RESCAN_QUEUE_SIZE_LAG_MS,
  queueWaitMs: PIR_RESCAN_QUEUE_WAIT_MS,
  retryDelayMs: PIR_RESCAN_PAGE_RETRY_DELAY_MS,
  saveIntervalMs: PIR_RESCAN_SAVE_INTERVAL_MS,
};

// Set when the platform stops: the scans stop at their next page.
let shuttingDown = false;

// Tells a run of the handler whether its scans must stop: the platform stops, or the manager lost its lock.
interface PirRescanControl {
  isStopping: () => boolean;
  // Another node may own the scans now: a stopped scan writes nothing more.
  isLockLost: () => boolean;
}

// Thrown by the hooks when the scan must stop: while it waits for room in the queue, the chunk is not read; once the
// manager lost its lock, the chunk is not published.
class PirScanStoppedError extends Error {
  /**
   * Build the error stopping a scan.
   */
  constructor() {
    super('Pir scan stopped');
    this.name = 'PirScanStoppedError';
  }
}

/**
 * Tell whether a scan must run now: pending, running (interrupted by a restart, it resumes), or failed and due.
 *
 * @param state The stored state of the scan.
 * @param now The current date.
 * @returns True when the scan must run.
 */
const isScanDue = (state: PirRescanState, now: Date): boolean => {
  if (state.status === 'pending' || state.status === 'running') {
    return true;
  }

  return state.status === 'failed'
    && (!state.retry_at || new Date(state.retry_at).getTime() <= now.getTime());
};

/**
 * Select the scans to start in the free slots: the pending and running ones first, oldest request first; then the failed
 * ones whose retry date is reached, earliest retry date first. A PIR failing forever never takes a slot ahead of a
 * pending one. A scan already running is never selected.
 *
 * @param pirs The PIRs having a scan state.
 * @param runningIds The PIRs whose scan runs.
 * @param freeSlots The scans that can start.
 * @param now The current date.
 * @returns The ids of the PIRs to scan, in start order.
 */
export const selectScansToStart = (
  pirs: { id: string; state: PirRescanState }[],
  runningIds: Set<string>,
  freeSlots: number,
  now: Date,
): string[] => {
  if (freeSlots <= 0) {
    return [];
  }

  const due = pirs.filter(({ id, state }) => !runningIds.has(id) && isScanDue(state, now));
  const requested = due
    .filter(({ state }) => state.status !== 'failed')
    .sort((a, b) => new Date(a.state.requested_at).getTime() - new Date(b.state.requested_at).getTime());
  const failed = due
    .filter(({ state }) => state.status === 'failed')
    .sort((a, b) => new Date(a.state.retry_at ?? 0).getTime() - new Date(b.state.retry_at ?? 0).getTime());

  return [...requested, ...failed]
    .slice(0, freeSlots)
    .map(({ id }) => id);
};

/**
 * Compute when a failed scan is picked again: 10 minutes after the first failure, doubling with each failure, at most
 * 1 hour.
 *
 * @param failures The consecutive failures of the scan, this one included.
 * @param now The date of the failure.
 * @returns The date of the next attempt (ISO date).
 */
export const nextRetryAt = (failures: number, now: Date): string => {
  const delay = Math.min(
    PIR_RESCAN_FAILED_DELAY_MS * 2 ** (Math.max(failures, 1) - 1),
    PIR_RESCAN_FAILED_MAX_DELAY_MS,
  );

  return new Date(now.getTime() + delay).toISOString();
};

/**
 * Give the short message of an error, never its stack.
 *
 * @param err The error.
 * @returns The message, cut to PIR_RESCAN_ERROR_MAX_LENGTH characters.
 */
const shortErrorMessage = (err: unknown): string => {
  const message = err instanceof Error
    ? err.message
    : String(err);

  return message.slice(0, PIR_RESCAN_ERROR_MAX_LENGTH);
};

/**
 * Load a PIR fresh from the database (not the cache), as the PIR manager.
 *
 * @param context To call internal stuff.
 * @param pirId The id of the PIR.
 * @returns The stored PIR, undefined when it no longer exists.
 */
const loadPirFresh = async (context: AuthContext, pirId: string): Promise<BasicStoreEntityPir | undefined> => {
  return internalLoadById<BasicStoreEntityPir>(
    context,
    PIR_MANAGER_USER,
    pirId,
    { type: ENTITY_TYPE_PIR },
  );
};

// Messages a scan pushed to the queue of its PIR, and when.
interface PirScanPublish {
  at: number;
  messages: number;
}

/**
 * Give the messages a scan published that the queue size read may not show yet, and forget the older publishes.
 *
 * @param publishes The publishes of the scan, oldest first. The ones older than lagMs are removed.
 * @param lagMs How late the queue size read may be.
 * @returns The messages published within lagMs.
 */
const recentlyPublishedMessages = (publishes: PirScanPublish[], lagMs: number): number => {
  const since = Date.now() - lagMs;
  while (publishes.length > 0 && publishes[0].at < since) {
    publishes.shift();
  }

  return publishes.reduce((total, { messages }) => total + messages, 0);
};

/**
 * Wait until the queue of a PIR holds at most maxQueueMessages messages: the scan shares the queue with the live
 * decisions, it must not put hours of messages ahead of them. The size read may be up to lagMs late (cached
 * metrics), so the messages the scan published within lagMs are added to it: without them, a scan reading a size
 * from before its own publishes would publish chunk after chunk. When the queue size cannot be read, the scan waits a
 * fixed delay instead, so that it is still slowed down.
 *
 * @param context To call internal stuff.
 * @param pirId The id of the PIR.
 * @param maxQueueMessages The messages the queue may hold.
 * @param publishes The publishes of the scan, oldest first.
 * @param lagMs How late the queue size read may be.
 * @param waitMs The delay before the queue size is read again, and the wait when it cannot be read.
 * @param shouldStop Asked while waiting: true stops the scan.
 * @param onUnavailable Called when the queue size cannot be read.
 */
const waitForQueueRoom = async (
  context: AuthContext,
  pirId: string,
  maxQueueMessages: number,
  publishes: PirScanPublish[],
  lagMs: number,
  waitMs: number,
  shouldStop: () => Promise<boolean>,
  onUnavailable: (err: unknown) => void,
) => {
  for (;;) {
    let size: number;
    try {
      size = await getConnectorQueueSize(context, PIR_MANAGER_USER, pirId);
    } catch (err) {
      onUnavailable(err);
      await wait(waitMs);
      return;
    }
    if (size + recentlyPublishedMessages(publishes, lagMs) <= maxQueueMessages) {
      return;
    }
    if (await shouldStop()) {
      throw new PirScanStoppedError();
    }
    await wait(waitMs);
  }
};

/**
 * Give where a scan stands: its step and its cursor in the step.
 *
 * @param state The state of the scan.
 * @returns The resume point, as a comparable key.
 */
const resumePoint = (state: PirRescanState): string => `${state.step}:${state.after ?? ''}`;

/**
 * Run the scan of a PIR from its stored state, to its end or until it must stop:
 * - before each page, the PIR is read fresh: once it is deleted, the scan stops and writes nothing more;
 * - before each chunk is read and evaluated, the scan waits for room in the queue of the PIR, its own recent
 *   messages counted until the size read can show them;
 * - the state is saved at most every saveIntervalMs, at each step end and at the end;
 * - a failing page is attempted again from the last page done; after PIR_RESCAN_PAGE_RETRIES failures of the same
 *   page, the scan is failed and picked again after nextRetryAt;
 * - stopped because the platform stops, the scan saves where it is, still running, and resumes there on the next run;
 *   stopped because the manager lost its lock, it writes and publishes nothing more (another node may own it now).
 * Its start and end are logged, with its counters and duration.
 *
 * @param context To call internal stuff.
 * @param pir The PIR, as stored.
 * @param parsedPir The PIR, with its criteria parsed.
 * @param requested The stored state of the scan, due.
 * @param control Tells whether the scans must stop.
 * @param options The options of the run.
 */
const runScan = async (
  context: AuthContext,
  pir: BasicStoreEntityPir,
  parsedPir: ParsedPir,
  requested: PirRescanState,
  control: PirRescanControl,
  options: PirRescanManagerOptions,
) => {
  const start = Date.now();
  let deleted = false;
  let queueSizeWarned = false;
  // The publishes the queue size read may not show yet.
  const publishes: PirScanPublish[] = [];
  let savedState: PirRescanState | null = null;
  let savedAt = 0;
  // The state reached: the resume point of a new attempt, saved at the end.
  let last: PirRescanState = {
    ...requested,
    // Known from the start, so that the first save does not show a scan of 0 steps.
    step_count: planPirScan(parsedPir).length,
    status: 'running',
    started_at: requested.started_at ?? new Date().toISOString(),
    ended_at: null,
    retry_at: null,
  };

  /**
   * Save a state, unless the PIR no longer exists or the manager lost its lock (another node may own the scan now).
   *
   * @param state The state.
   */
  const write = async (state: PirRescanState) => {
    if (deleted || control.isLockLost()) {
      return;
    }
    try {
      await savePirRescanState(context, pir.id, state);
      savedState = state;
      savedAt = Date.now();
    } catch (err) {
      // The PIR may have been deleted since it was last read.
      if (await loadPirFresh(context, pir.id)) {
        throw err;
      }
      deleted = true;
    }
  };

  /**
   * Tell whether the scan must stop: the platform stops, or the PIR no longer exists.
   *
   * @returns True to stop.
   */
  const shouldStop = async () => {
    if (control.isStopping()) {
      return true;
    }
    if (!deleted && !await loadPirFresh(context, pir.id)) {
      deleted = true;
    }

    return deleted;
  };

  const hooks: PirScanHooks = {
    waitForRoom: () => waitForQueueRoom(
      context,
      pir.id,
      options.maxQueueMessages,
      publishes,
      options.queueSizeLagMs,
      options.queueWaitMs,
      shouldStop,
      (err) => {
        if (!queueSizeWarned) {
          queueSizeWarned = true;
          logApp.warn('[PIR] Rescan queue size not available, the scan waits a fixed delay per chunk', {
            cause: err,
            pirId: pir.id,
          });
        }
      },
    ),
    publish: async (inputs) => {
      // Another node may own the scan now, and publish the chunk itself.
      if (control.isLockLost()) {
        throw new PirScanStoppedError();
      }
      const messages = await pushPirDecisionsToQueue(context, pir, inputs);
      publishes.push({
        at: Date.now(),
        messages,
      });

      return messages;
    },
    save: async (state) => {
      // A page or a step went through: the error of a previous attempt is over.
      last = {
        ...state,
        error: null,
      };
      const isStepEnd = last.step !== savedState?.step;
      if (isStepEnd || Date.now() - savedAt >= options.saveIntervalMs) {
        await write(last);
      }
    },
    shouldStop,
  };

  logApp.info('[PIR] Rescan started', {
    pirId: pir.id,
    step: last.step,
    failures: last.failures,
  });
  await write(last);

  let stopped = deleted;
  let failure: unknown = null;
  // New attempts of the failing page: back to 0 once a page goes through.
  let retries = 0;
  while (!stopped && !failure) {
    const attemptFrom = resumePoint(last);
    try {
      const result = await runPirScan(context, parsedPir, last, hooks, { pageSize: options.pageSize });
      // The result is a copy of the state given: the error is the one the hooks kept.
      last = {
        ...result.state,
        error: last.error,
      };
      stopped = result.stopped;
      break;
    } catch (err) {
      if (err instanceof PirScanStoppedError || await shouldStop()) {
        stopped = true;
      } else {
        if (resumePoint(last) !== attemptFrom) {
          // A page went through since the previous attempt: this failure is the first one of another page.
          retries = 0;
        }
        if (retries >= PIR_RESCAN_PAGE_RETRIES) {
          failure = err;
        } else {
          retries += 1;
          logApp.warn('[PIR] Rescan page failed, attempted again', {
            cause: err,
            pirId: pir.id,
            attempt: retries,
          });
          await wait(options.retryDelayMs * 2 ** (retries - 1));
        }
      }
    }
  }

  const now = new Date();
  let status = 'completed';
  if (deleted) {
    status = 'deleted';
  } else if (stopped) {
    status = 'stopped';
    if (last !== savedState) {
      await write(last);
    }
  } else if (failure) {
    status = 'failed';
    const failures = last.failures + 1;
    last = {
      ...last,
      status: 'failed',
      ended_at: now.toISOString(),
      failures,
      retry_at: nextRetryAt(failures, now),
      error: shortErrorMessage(failure),
    };
    logApp.error('[PIR] Rescan failed', {
      cause: failure,
      pirId: pir.id,
      failures,
      retry_at: last.retry_at,
    });
    await write(last);
  } else {
    last = {
      ...last,
      status: 'completed',
      ended_at: now.toISOString(),
      failures: 0,
      retry_at: null,
      error: null,
    };
    await write(last);
  }

  logApp.info('[PIR] Rescan ended', {
    pirId: pir.id,
    // A scan deleted while it ran ends as deleted, even when it was saving its end.
    status: deleted ? 'deleted' : status,
    step: last.step,
    step_count: last.step_count,
    checked: last.checked,
    flagged: last.flagged,
    unflagged: last.unflagged,
    refreshed: last.refreshed,
    unchanged: last.unchanged,
    out_of_period: last.out_of_period,
    duration_ms: Date.now() - start,
  });
};

/**
 * Fail the due scan of a PIR whose criteria cannot be parsed: it is picked again after nextRetryAt, as any failed scan,
 * instead of staying due forever.
 *
 * @param context To call internal stuff.
 * @param pirId The id of the PIR.
 * @param state The stored state of the scan, due.
 * @param now The current date.
 */
const failUnparsableScan = async (
  context: AuthContext,
  pirId: string,
  state: PirRescanState,
  now: Date,
) => {
  const failures = state.failures + 1;
  const failed: PirRescanState = {
    ...state,
    status: 'failed',
    ended_at: now.toISOString(),
    failures,
    retry_at: nextRetryAt(failures, now),
    error: PIR_RESCAN_UNPARSABLE_ERROR,
  };
  // A warning, as for the live manager: the criteria stay unparsable until someone fixes them, and each attempt reports.
  logApp.warn('[PIR] Rescan failed', {
    cause: PIR_RESCAN_UNPARSABLE_ERROR,
    pirId,
    failures,
    retry_at: failed.retry_at,
  });
  await savePirRescanState(context, pirId, failed);
};

/**
 * Start the due scans in the free slots, without waiting for them: the PIRs to look at come from the cache, each one
 * is read fresh before its scan starts, and is skipped when its stored scan is not due (the cache may be late) or its
 * criteria cannot be parsed (its scan is then failed). The next ones then take the slot. A scan that ended (completed,
 * failed) is started again only when its fresh state says it is due (a failed scan whose retry date is reached).
 *
 * @param context To call internal stuff.
 * @param running The scans running, per PIR id: each started scan is added, and removed when it ends.
 * @param interrupted The PIRs whose scan was interrupted during this run of the handler without saving its end: not
 * started again before the next run, its stored state still says it is due.
 * @param control Tells whether the scans must stop.
 * @param options The options of the run.
 */
const startDueScans = async (
  context: AuthContext,
  running: Map<string, Promise<void>>,
  interrupted: Set<string>,
  control: PirRescanControl,
  options: PirRescanManagerOptions,
) => {
  const now = new Date();
  const pirs = await getEntitiesListFromCache<BasicStoreEntityPir>(context, PIR_MANAGER_USER, ENTITY_TYPE_PIR);
  let candidates = pirs.flatMap((pir) => {
    const state = parsePirRescanState(pir);

    return state
      ? [{ id: pir.id, state }]
      : [];
  });
  /**
   * Select the next scans to start.
   *
   * @returns The ids of the PIRs.
   */
  const select = () => selectScansToStart(
    candidates,
    new Set([...running.keys(), ...interrupted]),
    options.maxConcurrency - running.size,
    now,
  );

  let selected = select();
  while (selected.length > 0 && !control.isStopping()) {
    const skipped = new Set<string>();
    for (const pirId of selected) {
      const pir = await loadPirFresh(context, pirId);
      const state = pir ? parsePirRescanState(pir) : null;
      const isDue = !!state && isScanDue(state, now);
      // A PIR whose criteria cannot be parsed is reported by parsePirForStream.
      const parsedPir = pir && isDue
        ? parsePirForStream(pir)
        : null;
      if (pir && state && isDue && !parsedPir) {
        await failUnparsableScan(context, pirId, state, now);
      }
      if (pir && state && parsedPir) {
        // Its failures are handled by the scan: what reaches here could not even be saved (database unavailable).
        const scan = runScan(context, pir, parsedPir, state, control, options)
          .catch((err) => {
            interrupted.add(pirId);
            logApp.error('[PIR] Rescan interrupted', {
              cause: err,
              pirId,
            });
          })
          .finally(() => {
            running.delete(pirId);
          });
        running.set(pirId, scan);
      } else {
        skipped.add(pirId);
      }
    }
    candidates = candidates.filter(({ id }) => !skipped.has(id));
    selected = select();
  }
};

/**
 * Wait until one of the scans ends, or the interval elapses.
 *
 * @param running The scans running.
 * @param interval The longest wait, in milliseconds.
 */
const waitForAnyScanEnd = async (running: Map<string, Promise<void>>, interval: number) => {
  let timer: NodeJS.Timeout | undefined;
  const elapsed = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, interval);
  });
  try {
    await Promise.race([elapsed, ...running.values()]);
  } finally {
    clearTimeout(timer);
  }
};

/**
 * Handler of the manager, run while it holds its lock: starts the due scans (selectScansToStart) in the free slots
 * and, while scans run, starts new ones each time a scan ends and every {PIR_RESCAN_MANAGER_INTERVAL}, so a PIR
 * created while every slot is busy starts as soon as one frees. The lock is kept until every scan has stopped: no
 * other node can scan the same PIR meanwhile. It returns once no scan runs, or once its scans stopped because the
 * platform stops or the lock is lost.
 *
 * @param lock The lock of the manager: once it is lost, the scans stop.
 * @param options The options of the run, the configuration by default.
 */
export const pirRescanManagerHandler = async (
  lock?: { signal: AbortSignal },
  options: Partial<PirRescanManagerOptions> = {},
) => {
  const context = executionContext(PIR_RESCAN_MANAGER_CONTEXT);
  const runOptions: PirRescanManagerOptions = {
    ...PIR_RESCAN_MANAGER_OPTIONS,
    ...options,
  };
  const control: PirRescanControl = {
    isStopping: () => shuttingDown || !!lock?.signal.aborted,
    isLockLost: () => !!lock?.signal.aborted,
  };
  const running = new Map<string, Promise<void>>();
  const interrupted = new Set<string>();

  while (!control.isStopping()) {
    try {
      await startDueScans(context, running, interrupted, control, runOptions);
    } catch (err) {
      logApp.error('[PIR] Rescans not started', { cause: err });
    }
    if (running.size === 0) {
      break;
    }
    await waitForAnyScanEnd(running, PIR_RESCAN_MANAGER_INTERVAL);
  }

  await Promise.all(running.values());
};

// Configuration of the manager.
const PIR_RESCAN_MANAGER_DEFINITION: ManagerDefinition = {
  id: PIR_RESCAN_MANAGER_ID,
  label: PIR_RESCAN_MANAGER_LABEL,
  executionContext: PIR_RESCAN_MANAGER_CONTEXT,
  enabledByConfig: PIR_RESCAN_MANAGER_ENABLED,
  enabled(): boolean {
    return this.enabledByConfig && !!PIR_RESCAN_MANAGER_LOCK_KEY;
  },
  enabledToStart(): boolean {
    return this.enabledByConfig && !!PIR_RESCAN_MANAGER_LOCK_KEY;
  },
  enterpriseEditionOnly: true,
  cronSchedulerHandler: {
    handler: pirRescanManagerHandler,
    interval: PIR_RESCAN_MANAGER_INTERVAL,
    lockKey: PIR_RESCAN_MANAGER_LOCK_KEY,
    // The lock is given to the handler, which keeps it while its scans run.
    lockInHandlerParams: true,
    shutdown: () => {
      shuttingDown = true;
    },
  },
};

// Automatically register manager on start.
registerManager(PIR_RESCAN_MANAGER_DEFINITION);
