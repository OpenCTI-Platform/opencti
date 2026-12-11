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

import { logApp } from '../../../config/conf';
import { meterManager } from '../../../config/tracing';

// What the engine did for one PIR on one batch of stream events.
export interface PirEngineMetrics {
  pirId: string;
  // Stream events read, batch elements kept, candidates collected and criteria re-checked.
  events: number;
  elements: number;
  candidates: number;
  criteriaRechecked: number;
  // Rule evaluations that answered at least one candidate from the candidate alone, the payload or Elasticsearch.
  rulesFromCandidate: number;
  rulesFromPayload: number;
  rulesFromElastic: number;
  // Candidates a failed payload check decided "not satisfied" without an Elasticsearch query (payloadDecidesNo).
  payloadDecidedNo: number;
  // Logical Elasticsearch list calls (dynamic end lookups included) and the time spent in them. Not Elasticsearch requests:
  // one call to fullEntitiesList / fullRelationsList / internalFindByIds pages internally, so it may send several.
  elasticQueries: number;
  elasticMs: number;
  // Lookups by ids on the ends read by dynamicFrom / dynamicTo, and other-end expansion queries.
  dynamicEndLookups: number;
  otherEndExpansions: number;
  // Second step: changed other ends found (ends whose relationships or container membership read by a rule changed,
  // counted once per rule), and the other-end expansion queries holding at least one of them (one listing per rule
  // and per chunk of PIR_ENGINE_IDS_CHUNK ends).
  secondStepTriggers: number;
  secondStepExpansions: number;
  // Candidates whose evaluation of a criterion failed: logged and skipped, the rest of the batch goes on (unless every
  // candidate of the criterion failed: the batch then fails).
  candidateErrors: number;
  // Rule evaluations (rulesFrom*) of a criterion run that failed and was run again candidate by candidate: set aside,
  // so that rulesFrom* only count the retry. Its Elasticsearch calls stay in elasticQueries / elasticMs / dynamicEndLookups.
  retriedRuleEvaluations: number;
  // Decisions sent, per re-checked (candidate, criterion): flag entries and "no flag" entries. unchanged counts the
  // flags sent whose explanation equals the stored one (a subset of flags, sent anyway).
  flags: number;
  unflags: number;
  unchanged: number;
  totalMs: number;
  // Set when the batch failed: the PIR cursor does not move, the batch is read again on the next run.
  failed?: boolean;
}

/**
 * Create empty metrics for one batch of a PIR.
 *
 * @param pirId The id of the PIR.
 * @returns Metrics with every counter at zero.
 */
export const newPirEngineMetrics = (pirId: string): PirEngineMetrics => ({
  pirId,
  events: 0,
  elements: 0,
  candidates: 0,
  criteriaRechecked: 0,
  rulesFromCandidate: 0,
  rulesFromPayload: 0,
  rulesFromElastic: 0,
  payloadDecidedNo: 0,
  elasticQueries: 0,
  elasticMs: 0,
  dynamicEndLookups: 0,
  otherEndExpansions: 0,
  secondStepTriggers: 0,
  secondStepExpansions: 0,
  candidateErrors: 0,
  retriedRuleEvaluations: 0,
  flags: 0,
  unflags: 0,
  unchanged: 0,
  totalMs: 0,
});

/**
 * Run one logical Elasticsearch list call, counting it and its duration in the metrics (failed calls included).
 * The call may page internally: elasticQueries counts the calls, not the Elasticsearch requests they send.
 *
 * @param metrics The metrics of the batch.
 * @param query The call to run.
 * @returns The result of the call.
 */
export const timeElastic = async <T>(metrics: PirEngineMetrics, query: () => Promise<T>): Promise<T> => {
  const start = Date.now();
  try {
    return await query();
  } finally {
    metrics.elasticQueries += 1;
    metrics.elasticMs += Date.now() - start;
  }
};

// The rule evaluation counters a failed criterion run sets aside (see setAsideRuleCounters).
const RULE_EVALUATION_COUNTERS = ['rulesFromCandidate', 'rulesFromPayload', 'rulesFromElastic'] as const;

type RuleCounters = Pick<PirEngineMetrics, typeof RULE_EVALUATION_COUNTERS[number] | 'payloadDecidedNo'>;

/**
 * Read the rule evaluation counters, before a criterion run that may fail.
 *
 * @param metrics The metrics of the batch.
 * @returns A copy of the counters.
 */
export const snapshotRuleCounters = (metrics: PirEngineMetrics): RuleCounters => ({
  rulesFromCandidate: metrics.rulesFromCandidate,
  rulesFromPayload: metrics.rulesFromPayload,
  rulesFromElastic: metrics.rulesFromElastic,
  payloadDecidedNo: metrics.payloadDecidedNo,
});

/**
 * Set aside what a failed criterion run counted since a snapshot, before it is run again candidate by candidate:
 * its rule evaluations move to retriedRuleEvaluations, its payloadDecidedNo candidates are dropped (the retry
 * counts them again).
 *
 * @param metrics The metrics of the batch, changed in place.
 * @param snapshot The counters before the failed run.
 */
export const setAsideRuleCounters = (metrics: PirEngineMetrics, snapshot: RuleCounters) => {
  RULE_EVALUATION_COUNTERS.forEach((counter) => {
    metrics.retriedRuleEvaluations += metrics[counter] - snapshot[counter];
    metrics[counter] = snapshot[counter];
  });
  metrics.payloadDecidedNo = snapshot.payloadDecidedNo;
};

/**
 * Report the metrics of a batch: a debug log, a warning when the batch failed or took longer than the manager
 * interval, and the meter. Metrics hold only counts, durations and the PIR id.
 *
 * @param metrics The metrics of the batch.
 * @param intervalMs The interval of the PIR manager, in milliseconds.
 */
export const reportPirBatchMetrics = (metrics: PirEngineMetrics, intervalMs: number): void => {
  logApp.debug('[OPENCTI-MODULE] PIR manager batch', { pir_batch: metrics });
  if (metrics.failed) {
    logApp.warn('[OPENCTI-MODULE] PIR manager batch failed', { pir_batch: metrics });
  } else if (metrics.totalMs > intervalMs) {
    logApp.warn('[OPENCTI-MODULE] PIR manager batch slower than the manager interval', {
      pir_batch: metrics,
      intervalMs,
    });
  }
  meterManager.pirManagerBatch({
    pirId: metrics.pirId,
    failed: !!metrics.failed,
    events: metrics.events,
    elasticQueries: metrics.elasticQueries,
    flags: metrics.flags,
    unflags: metrics.unflags,
    durationMs: metrics.totalMs,
  });
};
