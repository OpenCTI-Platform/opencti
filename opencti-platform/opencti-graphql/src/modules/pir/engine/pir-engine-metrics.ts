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
  // Logical Elasticsearch list calls (D24 lookups included) and the time spent in them. Not Elasticsearch requests:
  // one call to fullEntitiesList / fullRelationsList / internalFindByIds pages internally, so it may send several.
  elasticQueries: number;
  elasticMs: number;
  // D24: lookups by ids on the ends read by dynamicFrom / dynamicTo, and other-end expansion queries.
  d24Lookups: number;
  otherEndExpansions: number;
  // Decisions.
  flags: number;
  unflags: number;
  unchanged: number;
  totalMs: number;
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
  d24Lookups: 0,
  otherEndExpansions: 0,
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

/**
 * Log the metrics of a batch.
 *
 * @param metrics The metrics of the batch.
 */
export const logPirEngineMetrics = (metrics: PirEngineMetrics) => {
  logApp.info('[PIR-POC] batch', { pir_poc_metrics: metrics });
};
