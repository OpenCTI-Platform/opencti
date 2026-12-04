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
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR } from '../modules/pir/pir-types';
import { savePirRescanState } from '../modules/pir/pir-domain';
import { buildPirRecheckHistoryEntry, writePirHistoryEntry } from '../modules/pir/pir-history';
import { parsePirRescanState } from '../modules/pir/rescan/pir-rescan-state';
import { type PirScanHooks, runPirScan } from '../modules/pir/rescan/pir-rescan';
import type { PirRescanState } from '../modules/pir/rescan/pir-rescan-types';
import conf, { booleanConf, logApp } from '../config/conf';

const PIR_RESCAN_MANAGER_ID = 'PIR_RESCAN_MANAGER';
const PIR_RESCAN_MANAGER_LABEL = 'Pir Rescan Manager';
const PIR_RESCAN_MANAGER_CONTEXT = 'pir_rescan_manager';

const PIR_RESCAN_MANAGER_INTERVAL = conf.get('pir_rescan_manager:interval') ?? 10000;
const PIR_RESCAN_MANAGER_LOCK_KEY = conf.get('pir_rescan_manager:lock_key');
const PIR_RESCAN_MANAGER_ENABLED = booleanConf('pir_rescan_manager:enabled', false);

// What a guarded write of the state did.
type PirRescanWriteOutcome = 'written' | 'not_owned' | 'deleted';

/**
 * Tell whether a rescan state is waiting for the manager: pending, or running (interrupted by a restart, it resumes).
 *
 * @param state The stored state.
 * @returns True when the manager must scan.
 */
const isScanToRun = (state: PirRescanState | null): state is PirRescanState => {
  return state?.status === 'pending' || state?.status === 'running';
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

/**
 * Tell whether the stored state of a PIR is still the one of the scan: not cancelled, nor replaced by a new request.
 *
 * @param stored The PIR, as stored now.
 * @param requestedAt When the scan was requested.
 * @returns True when the scan may go on and write its state.
 */
const isScanOwned = (stored: BasicStoreEntityPir, requestedAt: string): boolean => {
  const storedState = parsePirRescanState(stored);

  return !!storedState
    && storedState.status !== 'cancelled'
    && storedState.requested_at === requestedAt;
};

/**
 * Write the state of a scan, unless the stored state is no longer the scan's (a concurrent cancel wins, ruling R2-3)
 * or the PIR no longer exists (logged at warn level). Request, cancel and these writes are not locked: the stored
 * state is read fresh just before writing.
 *
 * @param context To call internal stuff.
 * @param pirId The id of the PIR.
 * @param state The state to write.
 * @returns What was done.
 */
const writeOwnedScanState = async (
  context: AuthContext,
  pirId: string,
  state: PirRescanState,
): Promise<PirRescanWriteOutcome> => {
  const stored = await loadPirFresh(context, pirId);
  if (!stored) {
    logApp.warn('[PIR-POC] Rescan state not saved, the PIR no longer exists', { pirId });

    return 'deleted';
  }
  if (!isScanOwned(stored, state.requested_at)) {
    return 'not_owned';
  }

  try {
    await savePirRescanState(context, pirId, state);
  } catch (err) {
    // The PIR may have been deleted between the read and the write.
    if (await loadPirFresh(context, pirId)) {
      throw err;
    }
    logApp.warn('[PIR-POC] Rescan state not saved, the PIR no longer exists', { pirId });

    return 'deleted';
  }

  return 'written';
};

/**
 * Run the scan of a PIR whose rescan is pending or running: set it running, run runPirScan from the stored resume
 * point, then set it completed, or failed with the error. Once its PIR is deleted or its rescan no longer its own
 * (cancelled), a scan writes nothing more and stops at the next page. A finished scan is logged with its final
 * status, whether it stopped before its end, its counters and its duration.
 *
 * @param context To call internal stuff.
 * @param pir The PIR, as stored.
 * @param requested The stored state of its rescan, pending or running.
 */
const scanPir = async (context: AuthContext, pir: BasicStoreEntityPir, requested: PirRescanState) => {
  const parsedPir = parsePirForStream(pir);
  if (!parsedPir) {
    return;
  }

  const start = Date.now();
  // Set once the scan must write nothing more: its PIR is deleted, or its rescan is no longer its own.
  let ending: Exclude<PirRescanWriteOutcome, 'written'> | null = null;
  let last: PirRescanState = {
    ...requested,
    status: 'running',
    started_at: requested.started_at ?? new Date().toISOString(),
  };
  /**
   * Write a state of the scan, remembered as the last one reached.
   *
   * @param state The state.
   */
  const save = async (state: PirRescanState) => {
    last = state;
    if (ending) {
      return;
    }
    const outcome = await writeOwnedScanState(context, pir.id, state);
    if (outcome !== 'written') {
      ending = outcome;
    }
  };
  /**
   * Tell whether the scan must stop: its PIR is deleted, or its rescan is no longer its own.
   *
   * @returns True to stop.
   */
  const shouldStop = async () => {
    if (!ending) {
      const stored = await loadPirFresh(context, pir.id);
      if (!stored) {
        ending = 'deleted';
      } else if (!isScanOwned(stored, requested.requested_at)) {
        ending = 'not_owned';
      }
    }

    return ending !== null;
  };
  const hooks: PirScanHooks = {
    publish: (inputs) => pushPirDecisionsToQueue(context, pir, inputs),
    save,
    shouldStop,
  };

  let status: PirRescanState['status'] = 'completed';
  let stopped = false;
  try {
    await save(last);
    const result = await runPirScan(context, parsedPir, last, hooks);
    last = result.state;
    stopped = result.stopped;
  } catch (err) {
    logApp.error('[PIR-POC] Rescan failed', {
      cause: err,
      pirId: pir.id,
    });
    status = 'failed';
    last = {
      ...last,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  if (!stopped) {
    // Not written when a cancel arrived meanwhile: the cancel wins (ruling R2-3).
    await save({
      ...last,
      status,
      ended_at: new Date().toISOString(),
    });
  }

  // The end of a re-check after an edit goes to the history of the PIR, with the entities it removed.
  if (!stopped && !ending && status === 'completed' && last.mode === 'recheck') {
    try {
      await writePirHistoryEntry(context, buildPirRecheckHistoryEntry(pir, PIR_MANAGER_USER.id, last, new Date()));
    } catch (err) {
      logApp.error('[PIR-POC] Rescan history entry not written', { cause: err, pirId: pir.id });
    }
  }

  let finalStatus: PirRescanState['status'] | 'deleted' = status;
  if (ending === 'deleted') {
    finalStatus = 'deleted';
  } else if (ending === 'not_owned') {
    finalStatus = 'cancelled';
  }
  logApp.info('[PIR-POC] rescan', {
    pirId: pir.id,
    status: finalStatus,
    stopped,
    step: last.step,
    expected: last.expected,
    processed: last.processed,
    flagged: last.flagged,
    decisions: last.decisions,
    published: last.published,
    unchanged: last.unchanged,
    out_of_period: last.out_of_period,
    mode: last.mode,
    removed: last.removed,
    duration_ms: Date.now() - start,
  });
};

/**
 * Handler called every {PIR_RESCAN_MANAGER_INTERVAL}: scan, one at a time, the PIRs whose rescan is pending or
 * running. The cache only tells which PIRs to look at: each one is read fresh before its scan. A PIR whose scan
 * fails beyond its own handling (its state cannot be written) is logged and skipped, the next PIRs are scanned.
 */
export const pirRescanManagerHandler = async () => {
  const context = executionContext(PIR_RESCAN_MANAGER_CONTEXT);
  const allPirs = await getEntitiesListFromCache<BasicStoreEntityPir>(context, PIR_MANAGER_USER, ENTITY_TYPE_PIR);
  const cachedToScan = allPirs.filter((pir) => isScanToRun(parsePirRescanState(pir)));

  for (const cachedPir of cachedToScan) {
    try {
      const pir = await loadPirFresh(context, cachedPir.id);
      const requested = pir ? parsePirRescanState(pir) : null;
      if (pir && isScanToRun(requested)) {
        await scanPir(context, pir, requested);
      }
    } catch (err) {
      logApp.error('[PIR-POC] Rescan failed', {
        cause: err,
        pirId: cachedPir.id,
      });
    }
  }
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
  },
};

// Automatically register manager on start.
registerManager(PIR_RESCAN_MANAGER_DEFINITION);
