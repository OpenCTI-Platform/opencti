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

import { Promise as BluePromise } from 'bluebird';
import { GraphQLError } from 'graphql';
import { type ManagerDefinition, registerManager } from './managerModule';
import { executionContext, PIR_MANAGER_USER } from '../utils/access';
import type { DataEvent, SseEvent } from '../types/event';
import { checkSavedFilterGroupForStixMatch } from '../utils/filtering/filtering-stix/stix-filtering';
import type { AuthContext } from '../types/user';
import { error, UNSUPPORTED_ERROR } from '../config/errors';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR, type ParsedPir } from '../modules/pir/pir-types';
import { parsePir } from '../modules/pir/pir-utils';
import { getEntitiesListFromCache } from '../database/cache';
import { fetchStreamEventsRangeFromEventId } from '../database/stream/stream-handler';
import { updatePir } from '../modules/pir/pir-domain';
import conf, { booleanConf, logApp } from '../config/conf';

const PIR_MANAGER_ID = 'PIR_MANAGER';
const PIR_MANAGER_LABEL = 'Pir Manager';
const PIR_MANAGER_CONTEXT = 'pir_manager';

const PIR_MANAGER_INTERVAL = conf.get('pir_manager:interval') ?? 10000;
const PIR_MANAGER_STREAM_BATCH_SIZE = conf.get('pir_manager:stream_batch_size') ?? 7500;
const PIR_MANAGER_LOCK_KEY = conf.get('pir_manager:lock_key');
const PIR_MANAGER_ENABLED = booleanConf('pir_manager:enabled', false);
const PIR_MANAGER_MAX_CONCURRENCY = conf.get('pir_manager:max_concurrency') ?? 5;

// A skipped Pir is reported again at this interval, so the warning stays in recent logs.
export const PIR_NOT_MATCHABLE_WARNING_INTERVAL = 60 * 60 * 1000; // 1 hour

type PirStreamMatchability = { matchable: true } | {
  matchable: false;
  cause: GraphQLError; // Why the Pir cannot be matched, without the filter values
  filtersLocation: string; // Which filters of the Pir cannot be matched
  lastWarnedAt?: number;
};

// The filters of a Pir cannot be modified after its creation (see updatePir),
// so whether a Pir can be matched on stream events is checked once and kept by Pir id.
const pirStreamMatchabilities = new Map<string, PirStreamMatchability>();

const checkPirStreamMatchability = async (context: AuthContext, pir: ParsedPir): Promise<PirStreamMatchability> => {
  // Only the Pir filters are evaluated on stream events, the criteria rules are not stix filters.
  const pirFilterGroups = [
    { filtersLocation: 'pir_filters', filterGroup: pir.pir_filters },
  ];
  for (const { filtersLocation, filterGroup } of pirFilterGroups) {
    try {
      await checkSavedFilterGroupForStixMatch(context, PIR_MANAGER_USER, filterGroup);
    } catch (err) {
      // Only an invalid filter makes the Pir not matchable, any other error must surface as before
      if (!(err instanceof GraphQLError && err.extensions.code === UNSUPPORTED_ERROR)) throw err;
      // Keep only the filter key: the other error data (filter, availableFilters) may hold intelligence values
      const { key } = (err.extensions.data ?? {}) as { key?: string };
      const cause = error(UNSUPPORTED_ERROR, err.message, { key });
      cause.stack = err.stack;
      return { matchable: false, cause, filtersLocation };
    }
  }
  return { matchable: true };
};

/**
 * Check that the filters of a PIR can be evaluated on stream events.
 * A PIR created through the API may hold filters not supported in stix matching:
 * it would fail on every batch without ever moving its lastEventId, so it must be skipped.
 * A skipped PIR is reported with a warning every PIR_NOT_MATCHABLE_WARNING_INTERVAL.
 *
 * @param context To call internal stuff.
 * @param pir The PIR to check.
 * @returns true if the PIR filters can be evaluated on stream events.
 */
export const isPirMatchableOnStream = async (context: AuthContext, pir: ParsedPir) => {
  let matchability = pirStreamMatchabilities.get(pir.id);
  if (!matchability) {
    matchability = await checkPirStreamMatchability(context, pir);
    pirStreamMatchabilities.set(pir.id, matchability);
  }
  if (matchability.matchable) return true;
  const now = Date.now();
  if (matchability.lastWarnedAt === undefined || now - matchability.lastWarnedAt >= PIR_NOT_MATCHABLE_WARNING_INTERVAL) {
    matchability.lastWarnedAt = now;
    const { cause, filtersLocation } = matchability;
    logApp.warn('[OPENCTI-MODULE] Pir filters cannot be evaluated on stream events, Pir skipped', { cause, pirId: pir.id, filtersLocation });
  }
  return false;
};

/**
 * Forget the stream matchability of the PIRs that no longer exist.
 *
 * @param existingPirIds Ids of all the current PIRs.
 */
export const forgetDeletedPirsStreamMatchability = (existingPirIds: string[]) => {
  const existingPirIdsSet = new Set(existingPirIds);
  for (const pirId of pirStreamMatchabilities.keys()) {
    if (!existingPirIdsSet.has(pirId)) pirStreamMatchabilities.delete(pirId);
  }
};

/**
 * Stream events handler of a PIR.
 * TODO a later task rewrites the manager: for now no event is evaluated,
 * the PIR only advances over the stream.
 *
 * @returns A handler ignoring the events of the batch.
 */
const processStreamEventsForPir = () => {
  return async (_streamEvents: Array<SseEvent<DataEvent>>) => {};
};

/**
 * Handler called every {PIR_MANAGER_INTERVAL} and studying a range of stream events.
 */
export const pirManagerHandler = async () => {
  const context = executionContext(PIR_MANAGER_CONTEXT);
  const allPirs = await getEntitiesListFromCache<BasicStoreEntityPir>(context, PIR_MANAGER_USER, ENTITY_TYPE_PIR);
  forgetDeletedPirsStreamMatchability(allPirs.map((pir) => pir.id));

  // Loop through all Pirs by group
  await BluePromise.map(allPirs, async (pir) => {
    const parsedPir = parsePir(pir);
    if (!await isPirMatchableOnStream(context, parsedPir)) return;
    // Fetch stream events since last event id caught by the Pir.
    const { lastEventId } = await fetchStreamEventsRangeFromEventId(
      pir.lastEventId,
      processStreamEventsForPir(),
      { streamBatchSize: PIR_MANAGER_STREAM_BATCH_SIZE },
    );
      // Update pir last event id.
    if (lastEventId !== pir.lastEventId) {
      await updatePir(context, PIR_MANAGER_USER, pir.id, [{ key: 'lastEventId', value: [lastEventId] }], { auditLogEnabled: false });
    }
  }, { concurrency: PIR_MANAGER_MAX_CONCURRENCY });
};

// Configuration of the manager.
const PIR_MANAGER_DEFINITION: ManagerDefinition = {
  id: PIR_MANAGER_ID,
  label: PIR_MANAGER_LABEL,
  executionContext: PIR_MANAGER_CONTEXT,
  enabledByConfig: PIR_MANAGER_ENABLED,
  enabled(): boolean {
    return this.enabledByConfig && !!PIR_MANAGER_LOCK_KEY;
  },
  enabledToStart(): boolean {
    return this.enabledByConfig && !!PIR_MANAGER_LOCK_KEY;
  },
  enterpriseEditionOnly: true,
  cronSchedulerHandler: {
    handler: pirManagerHandler,
    interval: PIR_MANAGER_INTERVAL,
    lockKey: PIR_MANAGER_LOCK_KEY,
  },
};

// Automatically register manager on start.
registerManager(PIR_MANAGER_DEFINITION);
