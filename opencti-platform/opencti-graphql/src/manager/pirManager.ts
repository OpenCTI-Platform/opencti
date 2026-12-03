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
import { getFullFilterKeyTestersMap } from '../utils/filtering/filtering-stix/stix-testers';
import type { AuthContext } from '../types/user';
import { error, UNSUPPORTED_ERROR } from '../config/errors';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR, type ParsedPir, type StoreEntityPir } from '../modules/pir/pir-types';
import { parsePir } from '../modules/pir/pir-utils';
import { getEntitiesListFromCache } from '../database/cache';
import { fetchStreamEventsRangeFromEventId } from '../database/stream/stream-handler';
import { updatePir } from '../modules/pir/pir-domain';
import { pushBundleToWorker } from '../database/rabbitmq';
import convertEntityPirToStix from '../modules/pir/pir-converter';
import { buildStixBundle } from '../database/stix-2-1-converter';
import { STIX_EXT_OCTI } from '../types/stix-2-1-extensions';
import type { PirFlagElementInput, PirUnflagElementInput } from '../generated/graphql';
import { evaluatePirBatch, toPirFlagElementInput, toPirUnflagElementInput } from '../modules/pir/engine/pir-engine';
import { newPirEngineMetrics, reportPirBatchMetrics } from '../modules/pir/engine/pir-engine-metrics';
import { buildPirRuleProfiles, ruleProfileKey } from '../modules/pir/engine/pir-engine-rules';
import { createPirPendingDecisions } from '../modules/pir/engine/pir-engine-pending';
import { isRelationshipPayloadAnswerable, payloadMatchedFilters } from '../modules/pir/engine/pir-engine-evaluate';
import type { RuleProfile } from '../modules/pir/engine/pir-engine-types';
import { getConnectorQueueSize } from '../modules/connector/connector-rabbitmq';
import conf, { booleanConf, logApp } from '../config/conf';

const PIR_MANAGER_ID = 'PIR_MANAGER';
const PIR_MANAGER_LABEL = 'Pir Manager';
const PIR_MANAGER_CONTEXT = 'pir_manager';

const PIR_MANAGER_INTERVAL = conf.get('pir_manager:interval') ?? 10000;
const PIR_MANAGER_STREAM_BATCH_SIZE = conf.get('pir_manager:stream_batch_size') ?? 7500;
const PIR_MANAGER_LOCK_KEY = conf.get('pir_manager:lock_key');
const PIR_MANAGER_ENABLED = booleanConf('pir_manager:enabled', false);
const PIR_MANAGER_MAX_CONCURRENCY = conf.get('pir_manager:max_concurrency') ?? 5;

/**
 * Push a PIR operation to the queue of the PIR, for the worker to call the matching mutation as PIR_MANAGER_USER.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param operation The operation: pir_flag_element or pir_unflag_element.
 * @param input The input of the mutation.
 */
const pushPirOperationToQueue = async (
  context: AuthContext,
  pir: BasicStoreEntityPir,
  operation: 'pir_flag_element' | 'pir_unflag_element',
  input: PirFlagElementInput | PirUnflagElementInput,
) => {
  const stixPir = convertEntityPirToStix(pir as StoreEntityPir);
  stixPir.extensions[STIX_EXT_OCTI].opencti_operation = operation;
  const pirBundle = {
    ...stixPir,
    input,
  };
  const stixPirBundle = buildStixBundle([pirBundle]);
  const jsonBundle = JSON.stringify(stixPirBundle);
  const content = Buffer.from(jsonBundle, 'utf-8').toString('base64');
  const message = {
    type: 'bundle',
    applicant_id: PIR_MANAGER_USER.id,
    update: true,
    content,
  };
  await pushBundleToWorker(context, PIR_MANAGER_USER, pir.internal_id, message);
};

/**
 * Ask the worker to flag an entity: the new explanations of its re-checked criteria that match.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param input The source and its explanations.
 */
const pirFlagElementToQueue = async (context: AuthContext, pir: BasicStoreEntityPir, input: PirFlagElementInput) => {
  await pushPirOperationToQueue(context, pir, 'pir_flag_element', input);
};

/**
 * Ask the worker to unflag an entity for the criteria that no longer match.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param input The source and the criteria to unflag.
 */
const pirUnflagElementFromQueue = async (context: AuthContext, pir: BasicStoreEntityPir, input: PirUnflagElementInput) => {
  await pushPirOperationToQueue(context, pir, 'pir_unflag_element', input);
};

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

/**
 * Check that the filters a PIR evaluates on stream payloads can be matched in memory: its global filters, applied to
 * the relationships and containers of the payloads, and the rules the engine answers from the payload (every key has
 * a STIX tester; for a relationship rule, dynamicFrom / dynamicTo aside, see isRelationshipPayloadAnswerable). A rule
 * with dynamic filters is checked as the engine matches it, its dynamic filters replaced (see payloadMatchedFilters).
 * The other rules are answered by Elasticsearch, which supports every key.
 *
 * @param context To call internal stuff.
 * @param pir The PIR to check.
 * @returns Whether the PIR can be matched, with the cause and the location of the failing filters if not.
 */
const checkPirStreamMatchability = async (context: AuthContext, pir: ParsedPir): Promise<PirStreamMatchability> => {
  const testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(context, PIR_MANAGER_USER)));
  const profiles = buildPirRuleProfiles(pir, testerKeys);
  const pirFilterGroups = [{
    filtersLocation: 'pir_filters',
    filterGroup: pir.pir_filters,
  }];
  for (const [criterionIndex, criterion] of pir.pir_criteria.entries()) {
    for (const [ruleIndex, rule] of criterion.rules.entries()) {
      const profile = profiles.get(ruleProfileKey(criterion.id, ruleIndex)) as RuleProfile;
      // The same test as the engine: a relationship rule with dynamicFrom / dynamicTo is answered from the payload
      // too, matched with its dynamic filters replaced once they are looked up.
      const payloadAnswerable = rule.kind === 'relationship'
        ? await isRelationshipPayloadAnswerable(context, profile)
        : profile.payloadAnswerable;
      if (payloadAnswerable) {
        pirFilterGroups.push({
          filtersLocation: `pir_criteria[${criterionIndex}].rules[${ruleIndex}]`,
          filterGroup: profile.dynamicEnds.length > 0
            ? payloadMatchedFilters(rule.filters)
            : rule.filters,
        });
      }
    }
  }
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
 * Check that the filters of a PIR evaluated on stream payloads can be matched in memory (see checkPirStreamMatchability).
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
    const {
      cause,
      filtersLocation,
    } = matchability;
    logApp.warn('[OPENCTI-MODULE] Pir filters cannot be evaluated on stream events, Pir skipped', { cause, pirId: pir.id, filtersLocation });
  }
  return false;
};

// The PIRs skipped because their criteria cannot be parsed in the rules shape, with when they were last reported.
const pirUnparsableWarnedAt = new Map<string, number>();

/**
 * Parse a PIR for the stream, or skip it when its criteria are not in the rules shape: a PIR stored before the rules
 * model (criteria { filters, weight } without rules), or whose filters cannot be parsed. Such a PIR would throw on
 * every run, so it is skipped and reported with a warning every PIR_NOT_MATCHABLE_WARNING_INTERVAL, without the
 * filter values.
 *
 * @param pir The PIR, as stored.
 * @returns The parsed PIR, or null if it is skipped.
 */
export const parsePirForStream = (pir: BasicStoreEntityPir): ParsedPir | null => {
  const isRulesShape = (pir.pir_criteria ?? []).every((criterion) => Array.isArray(criterion.rules));
  let reason = 'criteria without rules (old shape)';
  if (isRulesShape) {
    try {
      return parsePir(pir);
    } catch {
      reason = 'filters cannot be parsed';
    }
  }

  const now = Date.now();
  const lastWarnedAt = pirUnparsableWarnedAt.get(pir.id);
  if (lastWarnedAt === undefined || now - lastWarnedAt >= PIR_NOT_MATCHABLE_WARNING_INTERVAL) {
    pirUnparsableWarnedAt.set(pir.id, now);
    logApp.warn('[OPENCTI-MODULE] Pir criteria are not in the rules shape, Pir skipped', {
      pirId: pir.id,
      reason,
    });
  }

  return null;
};

/**
 * Forget the stream matchability of the PIRs that no longer exist, and whether they were reported as unparsable.
 *
 * @param existingPirIds Ids of all the current PIRs.
 */
export const forgetDeletedPirsStreamMatchability = (existingPirIds: string[]) => {
  const existingPirIdsSet = new Set(existingPirIds);
  for (const pirId of pirStreamMatchabilities.keys()) {
    if (!existingPirIdsSet.has(pirId)) pirStreamMatchabilities.delete(pirId);
  }
  for (const pirId of pirUnparsableWarnedAt.keys()) {
    if (!existingPirIdsSet.has(pirId)) {
      pirUnparsableWarnedAt.delete(pirId);
    }
  }
};

// The decisions each PIR pushed to its queue, until the worker has applied them (see createPirPendingDecisions).
// Per process: after a failover of the manager, the next node starts with none.
const pirPendingDecisions = createPirPendingDecisions();

/**
 * Forget the pending decisions of a PIR the worker has applied: with its queue empty, the ones pushed long enough
 * ago (see forgetApplied). When the queue size cannot be read, they are all kept.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 */
const forgetAppliedPendingDecisions = async (context: AuthContext, pir: BasicStoreEntityPir) => {
  if (!pirPendingDecisions.get(pir.id)) {
    return;
  }
  try {
    const queueSize = await getConnectorQueueSize(context, PIR_MANAGER_USER, pir.id);
    pirPendingDecisions.forgetApplied(pir.id, queueSize);
  } catch (err) {
    logApp.warn('[OPENCTI-MODULE] Queue size of the Pir not available, its pending decisions are kept', {
      cause: err,
      pirId: pir.id,
    });
  }
};

/**
 * Stream events handler of a PIR: evaluate the batch (evaluatePirBatch), push the flags and unflags to the queue of
 * the PIR, then log the metrics of the batch (with failed: true when it fails). Every pushed decision is kept as
 * pending until the queue of the PIR is drained, and the next batches evaluate on top of it (ruling R-T5-2).
 * An error fails the batch: the PIR cursor does not move, and the batch is read again on the next run.
 *
 * @param context To call internal stuff.
 * @param pir The PIR, as stored.
 * @param parsedPir The PIR, with its filters parsed.
 * @returns The handler of a batch of stream events.
 */
export const processStreamEventsForPir = (context: AuthContext, pir: BasicStoreEntityPir, parsedPir: ParsedPir) => {
  return async (streamEvents: Array<SseEvent<DataEvent>>) => {
    if (streamEvents.length === 0) {
      return;
    }
    const start = Date.now();
    const metrics = newPirEngineMetrics(pir.id);
    try {
      await forgetAppliedPendingDecisions(context, pir);
      const decisions = await evaluatePirBatch(
        context,
        parsedPir,
        streamEvents,
        metrics,
        { pending: pirPendingDecisions.get(pir.id) },
      );
      for (const decision of decisions) {
        if (decision.flag.length > 0) {
          await pirFlagElementToQueue(context, pir, toPirFlagElementInput(decision));
        }
        if (decision.unflagCriterionIds.length > 0) {
          await pirUnflagElementFromQueue(context, pir, toPirUnflagElementInput(decision));
        }
        pirPendingDecisions.record(pir.id, decision);
      }
    } catch (err) {
      metrics.totalMs = Date.now() - start;
      metrics.failed = true;
      reportPirBatchMetrics(metrics, PIR_MANAGER_INTERVAL);
      logApp.error('[OPENCTI-MODULE] Pir batch evaluation failed, the Pir cursor does not move', {
        cause: err,
        pirId: pir.id,
      });
      throw err;
    }
    metrics.totalMs = Date.now() - start;
    reportPirBatchMetrics(metrics, PIR_MANAGER_INTERVAL);
  };
};

/**
 * Handler called every {PIR_MANAGER_INTERVAL} and studying a range of stream events: for each PIR that can be
 * parsed and matched on stream events, evaluate the events since its cursor, then move its cursor.
 */
export const pirManagerHandler = async () => {
  const context = executionContext(PIR_MANAGER_CONTEXT);
  const allPirs = await getEntitiesListFromCache<BasicStoreEntityPir>(context, PIR_MANAGER_USER, ENTITY_TYPE_PIR);
  forgetDeletedPirsStreamMatchability(allPirs.map((pir) => pir.id));
  pirPendingDecisions.forgetDeleted(allPirs.map((pir) => pir.id));

  // Loop through all Pirs by group
  await BluePromise.map(allPirs, async (pir) => {
    const parsedPir = parsePirForStream(pir);
    if (!parsedPir || !await isPirMatchableOnStream(context, parsedPir)) return;
    // Fetch stream events since last event id caught by the Pir.
    const { lastEventId } = await fetchStreamEventsRangeFromEventId(
      pir.lastEventId,
      processStreamEventsForPir(context, pir, parsedPir),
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
