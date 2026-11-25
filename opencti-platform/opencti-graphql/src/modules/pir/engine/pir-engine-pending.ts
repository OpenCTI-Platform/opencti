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

import type { PirExplanation } from '../pir-types';
import type { PirDecision } from './pir-engine';

// Decisions pushed to the queue of a PIR and maybe not applied yet by the worker:
// source id → criterion id → the explanation sent with a flag, or null for an unflag.
export type PendingDecisions = Map<string, Map<string, PirExplanation | null>>;

// How long after its last push a PIR keeps its pending decisions even when its queue looks empty. The queue size
// comes from the RabbitMQ management API, cached for 15 seconds (getCachedRabbitmqMetrics) and refreshed by RabbitMQ
// every few seconds: a message pushed just now may not be counted yet.
export const PIR_PENDING_GRACE_MS = 30 * 1000;

interface PirPending {
  decisions: PendingDecisions;
  lastPushAt: number;
}

/**
 * Create the store of the decisions each PIR pushed to its queue (ruling R-T5-2). The manager reads the explanations
 * stored in Elasticsearch, which the worker only updates once it has drained the queue of the PIR: the next batches
 * must see the decisions already sent on top of them, or they would skip an unflag (the flag is not stored yet) or a
 * flag (the unflag is not applied yet).
 * The store lives in the memory of the manager's process. After a failover of the manager to another node, it starts
 * empty and the decisions rely on Elasticsearch alone until the queue is drained (accepted for the POC). While the
 * queue of a PIR never drains (worker down, continuous ingestion), its pending decisions keep growing.
 *
 * @returns The store.
 */
export const createPirPendingDecisions = () => {
  const pirs = new Map<string, PirPending>();

  return {
    /**
     * Record a decision pushed to the queue of a PIR.
     *
     * @param pirId The PIR id.
     * @param decision The decision.
     * @param now The time of the push.
     */
    record: (pirId: string, decision: PirDecision, now = Date.now()) => {
      const pending = pirs.get(pirId) ?? {
        decisions: new Map(),
        lastPushAt: now,
      };
      const sourceDecisions = pending.decisions.get(decision.sourceId) ?? new Map<string, PirExplanation | null>();
      decision.flag.forEach((explanation) => sourceDecisions.set(explanation.criterion.id, explanation));
      decision.unflagCriterionIds.forEach((criterionId) => sourceDecisions.set(criterionId, null));
      pending.decisions.set(decision.sourceId, sourceDecisions);
      pending.lastPushAt = now;
      pirs.set(pirId, pending);
    },

    /**
     * Get the pending decisions of a PIR.
     *
     * @param pirId The PIR id.
     * @returns The pending decisions, undefined if there are none.
     */
    get: (pirId: string): PendingDecisions | undefined => pirs.get(pirId)?.decisions,

    /**
     * Forget the pending decisions of a PIR once the worker has applied them: its queue is empty, and its last push
     * is older than PIR_PENDING_GRACE_MS. Elasticsearch is then current.
     *
     * @param pirId The PIR id.
     * @param queueSize The number of messages in the queue of the PIR (ready and unacknowledged).
     * @param now The current time.
     * @returns True if the pending decisions were forgotten.
     */
    clearIfDrained: (pirId: string, queueSize: number, now = Date.now()) => {
      const pending = pirs.get(pirId);
      if (!pending || queueSize > 0 || now - pending.lastPushAt < PIR_PENDING_GRACE_MS) {
        return false;
      }
      pirs.delete(pirId);

      return true;
    },

    /**
     * Forget the pending decisions of the PIRs that no longer exist.
     *
     * @param existingPirIds Ids of all the current PIRs.
     */
    forgetDeleted: (existingPirIds: string[]) => {
      const existing = new Set(existingPirIds);
      [...pirs.keys()]
        .filter((pirId) => !existing.has(pirId))
        .forEach((pirId) => pirs.delete(pirId));
    },
  };
};

export type PirPendingDecisions = ReturnType<typeof createPirPendingDecisions>;

/**
 * Merge the pending decisions of a PIR on top of the explanations stored in Elasticsearch. For each (source,
 * criterion) with a pending decision, the decision wins: a flag replaces the stored explanation, an unflag removes
 * it. A source left without explanation is not flagged.
 *
 * @param stored The explanations stored in Elasticsearch, by source id.
 * @param pending The pending decisions of the PIR.
 * @returns The current explanations, by source id, for the flagged sources only.
 */
export const mergePendingExplanations = (
  stored: Map<string, PirExplanation[]>,
  pending: PendingDecisions | undefined,
): Map<string, PirExplanation[]> => {
  const merged = new Map(stored);
  pending?.forEach((sourceDecisions, sourceId) => {
    const explanations = (merged.get(sourceId) ?? []).filter((explanation) => !sourceDecisions.has(explanation.criterion.id));
    sourceDecisions.forEach((explanation) => {
      if (explanation) {
        explanations.push(explanation);
      }
    });
    if (explanations.length > 0) {
      merged.set(sourceId, explanations);
    } else {
      merged.delete(sourceId);
    }
  });

  return merged;
};
