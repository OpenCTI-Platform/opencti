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

// What the engine did for one PIR on one batch of stream events: what the log and the meter report.
export interface PirEngineMetrics {
  pirId: string;
  // Stream events read.
  events: number;
  // Logical Elasticsearch list calls and the time spent in them. Not Elasticsearch requests: one call to
  // fullEntitiesList / fullRelationsList / internalFindByIds pages internally, so it may send several.
  elasticQueries: number;
  elasticMs: number;
  // Candidates whose evaluation of a criterion failed: logged and skipped, the rest of the batch goes on (unless every
  // candidate of the criterion failed: the batch then fails).
  candidateErrors: number;
  // Decisions sent, per re-checked (candidate, criterion): flag entries and "no flag" entries.
  flags: number;
  unflags: number;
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
  elasticQueries: 0,
  elasticMs: 0,
  candidateErrors: 0,
  flags: 0,
  unflags: 0,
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
