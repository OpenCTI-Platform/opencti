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

// A decision pushed to the queue of a PIR for one (source, criterion): the explanation sent with a flag, or null for
// an unflag, and when it was pushed.
export interface PendingDecision {
  explanation: PirExplanation | null;
  pushedAt: number;
}

// Decisions pushed to the queue of a PIR and maybe not applied yet by the worker: source id → criterion id → decision.
export type PendingDecisions = Map<string, Map<string, PendingDecision>>;

// How long after its push a decision is kept even when the queue of its PIR looks empty. The queue size comes from
// the RabbitMQ management API, cached for 15 seconds (getCachedRabbitmqMetrics) and refreshed by RabbitMQ every few
// seconds: a message pushed just now may not be counted yet.
export const PIR_PENDING_GRACE_MS = 30 * 1000;

/**
 * Create the store of the decisions each PIR pushed to its queue. The manager reads the explanations stored in
 * Elasticsearch, which only change once the worker has applied the messages of the PIR: the next batches must see the
 * decisions already sent on top of them, or they would skip an unflag (the flag is not stored yet) or a flag (the
 * unflag is not applied yet).
 * Each decision expires on its own: once the queue of its PIR is seen empty more than PIR_PENDING_GRACE_MS after its
 * push, the worker has consumed it, and Elasticsearch holds it, or never will (a message lost or dead-lettered, sent
 * again by a later batch). A PIR deciding something on every batch thus keeps its recent decisions only.
 * The store lives in the memory of the manager's process. After a failover of the manager to another node, it starts
 * empty and the decisions rely on Elasticsearch alone until the queue is drained. While the queue of a PIR is never
 * seen empty (worker down), its pending decisions keep growing.
 *
 * @returns The store.
 */
export const createPirPendingDecisions = () => {
  const pirs = new Map<string, PendingDecisions>();

  return {
    /**
     * Record a decision pushed to the queue of a PIR.
     *
     * @param pirId The PIR id.
     * @param decision The decision.
     * @param now The time of the push.
     */
    record: (pirId: string, decision: PirDecision, now = Date.now()) => {
      const decisions: PendingDecisions = pirs.get(pirId) ?? new Map();
      const sourceDecisions = decisions.get(decision.sourceId) ?? new Map<string, PendingDecision>();
      decision.flag.forEach((explanation) => sourceDecisions.set(explanation.criterion.id, {
        explanation,
        pushedAt: now,
      }));
      decision.unflagCriterionIds.forEach((criterionId) => sourceDecisions.set(criterionId, {
        explanation: null,
        pushedAt: now,
      }));
      decisions.set(decision.sourceId, sourceDecisions);
      pirs.set(pirId, decisions);
    },

    /**
     * Get the pending decisions of a PIR.
     *
     * @param pirId The PIR id.
     * @returns The pending decisions, undefined if there are none.
     */
    get: (pirId: string): PendingDecisions | undefined => pirs.get(pirId),

    /**
     * Forget the decisions of a PIR the worker has applied: with its queue seen empty, every decision pushed at least
     * PIR_PENDING_GRACE_MS ago. The more recent ones are kept.
     *
     * @param pirId The PIR id.
     * @param queueSize The number of messages in the queue of the PIR (ready and unacknowledged).
     * @param now The current time.
     * @returns The number of decisions forgotten.
     */
    forgetApplied: (pirId: string, queueSize: number, now = Date.now()) => {
      const decisions = pirs.get(pirId);
      if (!decisions || queueSize > 0) {
        return 0;
      }

      let forgotten = 0;
      decisions.forEach((sourceDecisions, sourceId) => {
        sourceDecisions.forEach((decision, criterionId) => {
          if (now - decision.pushedAt >= PIR_PENDING_GRACE_MS) {
            sourceDecisions.delete(criterionId);
            forgotten += 1;
          }
        });
        if (sourceDecisions.size === 0) {
          decisions.delete(sourceId);
        }
      });
      if (decisions.size === 0) {
        pirs.delete(pirId);
      }

      return forgotten;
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

/**
 * Merge the pending decisions of a PIR on top of the explanations stored in Elasticsearch, for the given sources only.
 * For each (source, criterion) with a pending decision, the decision wins: a flag replaces the stored explanation, an
 * unflag removes it. A source left without explanation is not flagged.
 *
 * @param stored The explanations stored in Elasticsearch, by source id.
 * @param pending The pending decisions of the PIR.
 * @param sourceIds The ids of the sources to merge, the candidates of the batch.
 * @returns The current explanations, by source id, for the flagged sources only.
 */
export const mergePendingExplanations = (
  stored: Map<string, PirExplanation[]>,
  pending: PendingDecisions | undefined,
  sourceIds: string[],
): Map<string, PirExplanation[]> => {
  const merged = new Map(stored);
  if (!pending) {
    return merged;
  }

  sourceIds.forEach((sourceId) => {
    const sourceDecisions = pending.get(sourceId);
    if (!sourceDecisions) {
      return;
    }
    const explanations = (merged.get(sourceId) ?? []).filter((explanation) => !sourceDecisions.has(explanation.criterion.id));
    sourceDecisions.forEach(({ explanation }) => {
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
