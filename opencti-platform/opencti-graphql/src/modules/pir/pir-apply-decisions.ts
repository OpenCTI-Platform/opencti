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
import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreObject, StoreObject, StoreRelation } from '../../types/store';
import { fullRelationsList, internalFindByIds, internalLoadById } from '../../database/middleware-loader';
import { loadElementsWithDependencies } from '../../database/middleware';
import { buildRelationData } from '../../database/data-builder';
import { buildChanges } from '../../database/data-changes';
import {
  BULK_TIMEOUT,
  buildReplaceScriptParams,
  EL_REPLACE_SCRIPT_SOURCE,
  elBulk,
  elDeleteElements,
  elIndexElements,
  ES_MAX_CONCURRENCY,
  ES_RETRY_ON_CONFLICT,
  prepareElementForIndexing,
} from '../../database/engine';
import { storeCreateRelationEvent, storeDeleteEvent, storeUpdateEvent } from '../../database/stream/stream-handler';
import { redisAddDeletions } from '../../database/redis';
import { lockResources } from '../../lock/master-lock';
import { ForbiddenAccess, LOCK_ERROR, MissingReferenceError, PirBatchRetryError, TYPE_LOCK_ERROR } from '../../config/errors';
import { logApp } from '../../config/conf';
import { now } from '../../utils/format';
import { isBypassUser } from '../../utils/access';
import { getDraftContext } from '../../utils/draftContext';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { inferIndexFromConceptType } from '../../database/utils';
import type { PirDecisionInput } from '../../generated/graphql';
import { getPirWithAccessCheck } from './pir-checkPirAccess';
import { pirFlagElement, pirUnflagElement } from './pir-domain';
import { mergePirDecisionInputs, type PirDecisionWritePlan, planPirDecisionWrites } from './pir-decisions';
import { buildPirInformationScript } from './pir-utils';
import type { BasicStoreEntityPir, PirExplanation, StoreRelationPir } from './pir-types';

// About 5 seconds with the default retry delay: a batch does not wait as long as a single write.
export const PIR_BATCH_LOCK_RETRY_COUNT = 20;

interface PirSources {
  // The entries whose source exists, with the internal id of their source.
  entries: PirDecisionInput[];
  // The number of entries whose source no longer exists.
  skipped: number;
  // The sources, by internal id.
  sources: Map<string, BasicStoreObject>;
  // The source ids of the entries as received, by internal id of their source.
  receivedIds: Map<string, string[]>;
}

interface PirGroupOutcome {
  // The entries written: created, updated or deleted.
  applied: number;
  skipped: number;
  // The sources whose entry was not applied.
  failedSourceIds: string[];
  // The lock of the group was refused: nothing was applied.
  lockFailed: boolean;
}

interface PirCreatedRelation {
  resolvedInput: Record<string, any>;
  element: Record<string, any>;
  relations: Record<string, any>[];
}

/**
 * Tell whether an error is the refusal of a lock: still taken after the retries, or taken on a source just deleted.
 *
 * @param err The error.
 * @returns True for a lock refusal.
 */
const isLockError = (err: any) => err?.name === TYPE_LOCK_ERROR || err?.extensions?.code === LOCK_ERROR;

/**
 * Keep the entries whose source still exists, the source id becoming its internal id.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param entries The entries, one per source.
 * @returns The entries kept, the number of the others, the sources loaded and the ids received for each.
 */
const keepExistingSources = async (
  context: AuthContext,
  user: AuthUser,
  entries: PirDecisionInput[],
): Promise<PirSources> => {
  const loaded = await internalFindByIds<BasicStoreObject>(context, user, entries.map((entry) => entry.sourceId)) as BasicStoreObject[];
  const sourcesByAnyId = new Map<string, BasicStoreObject>();
  loaded.forEach((source) => {
    [source.internal_id, source.standard_id, ...(source.x_opencti_stix_ids ?? [])]
      .forEach((id) => sourcesByAnyId.set(id, source));
  });

  const receivedIds = new Map<string, string[]>();
  const existing = entries
    .filter((entry) => sourcesByAnyId.has(entry.sourceId))
    .map((entry) => {
      const internalId = (sourcesByAnyId.get(entry.sourceId) as BasicStoreObject).internal_id;
      receivedIds.set(internalId, [...(receivedIds.get(internalId) ?? []), entry.sourceId]);

      return {
        ...entry,
        sourceId: internalId,
      };
    });

  return {
    // Two ids of the same source make one entry.
    entries: mergePirDecisionInputs(existing),
    skipped: entries.length - existing.length,
    sources: new Map(loaded.map((source) => [source.internal_id, source])),
    receivedIds,
  };
};

/**
 * Load the in-pir relationships between sources and a PIR, with their from and to, in one query.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR.
 * @param sourceIds The internal ids of the sources.
 * @returns The relationships, by internal id of their source.
 */
const loadInPirRelationships = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  sourceIds: string[],
) => {
  // An empty fromId filter would list every in-pir relationship of the PIR.
  if (sourceIds.length === 0) {
    return new Map<string, StoreRelationPir>();
  }

  const relationships = await fullRelationsList<StoreRelationPir>(context, user, RELATION_IN_PIR, {
    fromId: sourceIds,
    toId: pir.id,
  });
  const withRefs = await loadElementsWithDependencies(context, user, relationships) as unknown as StoreRelationPir[];

  return new Map(withRefs.map((relationship) => [relationship.fromId, relationship]));
};

/**
 * Build the in-pir relationships to create, as createRelationRaw does for a new relationship. The input is
 * resolved as inputResolveRefs does, from the sources already loaded and the PIR loaded once for all: an
 * in-pir input has no other reference to resolve than its from and its to.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR.
 * @param creates The relationships to create.
 * @param sources The sources, by internal id.
 * @returns The resolved inputs and the built relationships.
 */
const buildInPirRelationships = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  creates: PirDecisionWritePlan['creates'],
  sources: Map<string, BasicStoreObject>,
): Promise<PirCreatedRelation[]> => {
  if (creates.length === 0) {
    return [];
  }

  // The stored PIR, as inputResolveRefs resolves it: its cached version may come from an event.
  const target = await internalLoadById<BasicStoreObject>(context, user, pir.id);
  if (!target) {
    throw MissingReferenceError({ unresolvedIds: [pir.id], doc_code: 'ELEMENT_NOT_FOUND' });
  }

  return BluePromise.map(creates, async ({ sourceId, explanations, score }) => {
    const resolvedInput = {
      _index: inferIndexFromConceptType(RELATION_IN_PIR),
      relationship_type: RELATION_IN_PIR,
      // Resolved into from and to, as inputResolveRefs does.
      fromId: null,
      toId: null,
      pir_explanation: explanations,
      pir_score: score,
      entity_type: RELATION_IN_PIR,
      from: sources.get(sourceId) as BasicStoreObject,
      to: target,
    };
    const { element, relations } = await buildRelationData(context, user, resolvedInput);

    return {
      resolvedInput,
      element,
      relations,
    };
  }, { concurrency: ES_MAX_CONCURRENCY });
};

/**
 * Build the bulk lines replacing the explanations, the score and the update date of an in-pir relationship,
 * as elReplace does.
 *
 * @param relationship The relationship.
 * @param explanations The new explanations.
 * @param score The new score.
 * @param updatedAt The update date.
 * @returns The action line and the script line.
 */
const buildInPirUpdateLines = async (
  relationship: StoreRelationPir,
  explanations: PirExplanation[],
  score: number,
  updatedAt: string,
) => {
  const doc = await prepareElementForIndexing({
    pir_explanation: explanations,
    pir_score: score,
    updated_at: updatedAt,
  });

  return [
    { update: { _index: relationship._index, _id: relationship._id ?? relationship.internal_id, retry_on_conflict: ES_RETRY_ON_CONFLICT } },
    { script: { source: EL_REPLACE_SCRIPT_SOURCE, params: buildReplaceScriptParams(doc) } },
  ];
};

/**
 * Write the PIR information of every source of a plan in one bulk, before the events: a listener that
 * reloads the source on an in-pir event reads its new score. The scripted updates are silent and idempotent.
 *
 * @param context To be able to call engine.
 * @param pir The PIR.
 * @param plan The writes to do.
 * @param sources The sources, by internal id.
 */
const writePirInformation = async (
  context: AuthContext,
  pir: BasicStoreEntityPir,
  plan: PirDecisionWritePlan,
  sources: Map<string, BasicStoreObject>,
) => {
  const scores: [string, number][] = [
    ...plan.creates.map(({ sourceId, score }): [string, number] => [sourceId, score]),
    ...plan.updates.map(({ relation, score }): [string, number] => [relation.fromId, score]),
    ...plan.deletes.map(({ relation }): [string, number] => [relation.fromId, 0]),
  ];
  const body = scores.flatMap(([sourceId, score]) => {
    const source = sources.get(sourceId) as BasicStoreObject;

    return [
      { update: { _index: source._index, _id: source._id ?? source.internal_id, retry_on_conflict: ES_RETRY_ON_CONFLICT } },
      // A scripted update, as updatePirInformationOnEntity: no event and no updated_at change on the source.
      { script: buildPirInformationScript(pir.id, score) },
    ];
  });
  if (body.length > 0) {
    await elBulk(context, {
      refresh: true,
      timeout: BULK_TIMEOUT,
      body,
    });
  }
};

/**
 * Write the in-pir relationships of a plan: the updates in one bulk, the creations in one indexing,
 * the deletions in one deletion.
 * Every update moves the update date of its relationship, even when its explanations do not change:
 * its update event, always emitted, needs a change to carry.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param plan The writes to do.
 * @param created The relationships to create, already built.
 * @param updatedAt The update date of the updated relationships.
 */
const writeInPirRelationships = async (
  context: AuthContext,
  user: AuthUser,
  plan: PirDecisionWritePlan,
  created: PirCreatedRelation[],
  updatedAt: string,
) => {
  const body: Record<string, any>[] = [];
  for (let index = 0; index < plan.updates.length; index += 1) {
    const { relation, explanations, score } = plan.updates[index];
    body.push(...await buildInPirUpdateLines(relation as StoreRelationPir, explanations, score, updatedAt));
  }
  if (body.length > 0) {
    await elBulk(context, {
      refresh: true,
      timeout: BULK_TIMEOUT,
      body,
    });
  }

  if (created.length > 0) {
    await elIndexElements(
      context,
      user,
      RELATION_IN_PIR,
      created.flatMap(({ element, relations }) => [element, ...(relations ?? [])]),
    );
  }

  if (plan.deletes.length > 0) {
    const deleted = plan.deletes.map(({ relation }) => relation);
    await elDeleteElements(context, user, deleted);
    // Like a single deletion: a relationship just deleted cannot be locked for a while.
    await redisAddDeletions(deleted.map((relation) => relation.internal_id), getDraftContext(context, user));
  }
};

/**
 * Emit one event per entry to write: create, update (even when its explanations are unchanged) or delete.
 * The events are emitted before the in-pir writes: a write that fails after them can only duplicate an
 * event, through the single-entity fallback or a retry, never lose it.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param plan The writes done.
 * @param created The created relationships.
 * @param updatedAt The update date of the updated relationships.
 */
const emitPirDecisionEvents = async (
  context: AuthContext,
  user: AuthUser,
  plan: PirDecisionWritePlan,
  created: PirCreatedRelation[],
  updatedAt: string,
) => {
  for (let index = 0; index < created.length; index += 1) {
    const { resolvedInput, element } = created[index];
    await storeCreateRelationEvent(context, user, { ...resolvedInput, ...element } as StoreRelation);
  }

  for (let index = 0; index < plan.updates.length; index += 1) {
    const { relation, explanations, score } = plan.updates[index];
    const previous = relation as StoreRelationPir;
    const instance = {
      ...previous,
      pir_explanation: explanations,
      pir_score: score,
      updated_at: updatedAt,
    };
    const inputs = [
      { key: 'pir_explanation', value: explanations, previous: previous.pir_explanation },
      { key: 'pir_score', value: [score], previous: [previous.pir_score] },
    ];
    const changes = await buildChanges(context, user, RELATION_IN_PIR, inputs);
    await storeUpdateEvent(context, user, previous as StoreObject, instance as unknown as StoreObject, changes);
  }

  for (let index = 0; index < plan.deletes.length; index += 1) {
    await storeDeleteEvent(context, user, plan.deletes[index].relation as StoreRelationPir as StoreObject);
  }
};

/**
 * Apply entries one by one through the single-entity mutations, which emit their own events.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR.
 * @param entries The entries.
 * @returns The ids of the sources whose entry failed again.
 */
const applyPirDecisionsOneByOne = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  entries: PirDecisionInput[],
) => {
  const failedSourceIds: string[] = [];
  for (let index = 0; index < entries.length; index += 1) {
    const { sourceId, explanations, unflagCriterionIds } = entries[index];
    try {
      if (unflagCriterionIds.length > 0) {
        await pirUnflagElement(context, user, pir.id, {
          sourceId,
          criterionIds: unflagCriterionIds,
        });
      }
      if (explanations.length > 0) {
        await pirFlagElement(context, user, pir.id, {
          sourceId,
          explanations,
        });
      }
    } catch (err) {
      logApp.error('[PIR-POC] apply decisions: single-entity fallback failed', { cause: err, pirId: pir.id, sourceId });
      failedSourceIds.push(sourceId);
    }
  }

  return failedSourceIds;
};

/**
 * Apply a group of entries under one lock of their sources. The sources and their in-pir relationships
 * are read again under the lock; the PIR information is written, the events are emitted, then the in-pir
 * relationships are written if the lock is still held. When a bulk write fails, the group is applied one
 * by one once unlocked, which may emit a second event per entry.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR.
 * @param entries The entries, one per source, with the internal id of their source.
 * @returns What was applied, skipped, not applied, and whether the lock was refused.
 */
const applyPirDecisionGroup = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  entries: PirDecisionInput[],
): Promise<PirGroupOutcome> => {
  const outcome: PirGroupOutcome = { applied: 0, skipped: 0, failedSourceIds: [], lockFailed: false };
  if (entries.length === 0) {
    return outcome;
  }

  let lock;
  let fallbackEntries: PirDecisionInput[] = [];
  try {
    lock = await lockResources(entries.map((entry) => entry.sourceId), { retryCount: PIR_BATCH_LOCK_RETRY_COUNT });

    // A source may have been deleted while waiting for the lock.
    const { entries: present, skipped, sources } = await keepExistingSources(context, user, entries);
    outcome.skipped = skipped;
    const current = await loadInPirRelationships(context, user, pir, present.map((entry) => entry.sourceId));
    const entityTypes = new Map([...sources.values()].map((source) => [source.internal_id, source.entity_type]));
    const plan = planPirDecisionWrites(pir, present, current, entityTypes);

    const written = plan.creates.length + plan.updates.length + plan.deletes.length;
    const updatedAt = now();
    const created = await buildInPirRelationships(context, user, pir, plan.creates, sources);

    // 1. The scores, read by the listeners of the events. 2. The events: when one fails, the in-pir
    // relationships are not written and the group is retried as a whole. 3. The in-pir relationships.
    let writeError;
    try {
      await writePirInformation(context, pir, plan, sources);
    } catch (err) {
      writeError = err;
    }
    if (!writeError) {
      await emitPirDecisionEvents(context, user, plan, created, updatedAt);

      try {
        lock.signal.throwIfAborted();
      } catch (reason) {
        throw PirBatchRetryError({ pirId: pir.id, cause: reason }, 'The lock of the group was lost before the in-pir writes');
      }

      try {
        await writeInPirRelationships(context, user, plan, created, updatedAt);
        outcome.applied = written;
      } catch (err) {
        writeError = err;
      }
    }
    if (writeError) {
      logApp.warn('[PIR-POC] apply decisions: bulk write failed, applying one by one', { cause: writeError, pirId: pir.id, size: written });
      // The entries with nothing to write stay untouched.
      const noops = new Set(plan.noops);
      fallbackEntries = present.filter((entry) => !noops.has(entry.sourceId));
    }
  } catch (err) {
    if (isLockError(err)) {
      outcome.lockFailed = true;
    } else {
      logApp.error('[PIR-POC] apply decisions: group not applied', { cause: err, pirId: pir.id, size: entries.length });
      outcome.failedSourceIds = entries.map((entry) => entry.sourceId);
    }
  } finally {
    if (lock) {
      // The entries are written: a lock not released expires by itself.
      await lock.unlock().catch((err: any) => logApp.warn('[PIR-POC] apply decisions: unlock failed', { cause: err, pirId: pir.id }));
    }
  }

  // The single-entity mutations take their own lock: they run once the group lock is released.
  if (fallbackEntries.length > 0) {
    const failedSourceIds = await applyPirDecisionsOneByOne(context, user, pir, fallbackEntries);
    outcome.applied = fallbackEntries.length - failedSourceIds.length;
    outcome.failedSourceIds = failedSourceIds;
  }

  return outcome;
};

/**
 * Apply entries under the lock of their sources. When the lock is refused, the entries are split in two
 * halves, each one applied under its own lock once more. A half still refused is not applied.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR.
 * @param entries The entries, one per source, with the internal id of their source.
 * @returns What was applied, skipped and the sources whose entry was not applied.
 */
const applyPirDecisionsWithSplit = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  entries: PirDecisionInput[],
) => {
  const whole = await applyPirDecisionGroup(context, user, pir, entries);
  if (!whole.lockFailed) {
    return whole;
  }

  // The lock also refuses a source deleted a few seconds ago: drop the deleted sources before splitting.
  const { entries: remaining, skipped } = await keepExistingSources(context, user, entries);
  const middle = Math.ceil(remaining.length / 2);
  const halves = [remaining.slice(0, middle), remaining.slice(middle)];
  const outcome = { applied: 0, skipped, failedSourceIds: [] as string[] };
  for (let index = 0; index < halves.length; index += 1) {
    const half = halves[index];
    const halfOutcome = await applyPirDecisionGroup(context, user, pir, half);
    outcome.applied += halfOutcome.applied;
    outcome.skipped += halfOutcome.skipped;
    outcome.failedSourceIds.push(...halfOutcome.failedSourceIds);
    if (halfOutcome.lockFailed) {
      outcome.failedSourceIds.push(...half.map((entry) => entry.sourceId));
    }
  }

  return outcome;
};

/**
 * Apply a batch of PIR decisions: the in-pir relationships are created, updated or deleted in bulk, with
 * one stream event per written entry, emitted before the writes. An entry whose source no longer exists is
 * skipped; an entry with no relationship and nothing to flag writes nothing and is neither applied nor
 * skipped. When some entries could not be applied, the call fails with a PirBatchRetryError after applying
 * the others: its data lists the source ids, as received, of the entries not applied, the only ones to send
 * again. Sending the whole batch again also reaches the same state, at the cost of rewriting the others.
 *
 * @param context To be able to call engine.
 * @param user User making the request, a bypass user.
 * @param pirStandardId The id of the PIR.
 * @param inputs The decisions, the same source may appear several times.
 * @returns The number of entries written (created, updated or deleted) and skipped, one entry per source.
 */
export const pirApplyDecisions = async (
  context: AuthContext,
  user: AuthUser,
  pirStandardId: string,
  inputs: PirDecisionInput[],
): Promise<{ applied: number; skipped: number }> => {
  if (!isBypassUser(user)) {
    throw ForbiddenAccess();
  }
  const pir = await getPirWithAccessCheck(context, user, pirStandardId);
  const start = Date.now();

  const merged = mergePirDecisionInputs(inputs);
  let applied = 0;
  let skipped = 0;
  let failedSourceIds: string[] = [];
  if (merged.length > 0) {
    try {
      // The source may have been deleted since the decision: it is skipped, and not locked.
      const existing = await keepExistingSources(context, user, merged);
      const outcome = await applyPirDecisionsWithSplit(context, user, pir, existing.entries);
      applied = outcome.applied;
      skipped = existing.skipped + outcome.skipped;
      // The ids as received: the caller sends again the entries it gave for these sources, and only them.
      failedSourceIds = outcome.failedSourceIds.flatMap((sourceId) => existing.receivedIds.get(sourceId) ?? [sourceId]);
    } catch (err) {
      // Elasticsearch unavailable to load the sources: nothing is known to be applied.
      logApp.error('[PIR-POC] apply decisions: batch not applied', { cause: err, pirId: pir.id, size: merged.length });
      applied = 0;
      failedSourceIds = merged.map((entry) => entry.sourceId);
    }
  }

  logApp.info('[PIR-POC] apply decisions', {
    pirId: pir.id,
    entries: merged.length,
    applied,
    skipped,
    failed: failedSourceIds.length,
    durationMs: Date.now() - start,
  });
  if (failedSourceIds.length > 0) {
    throw PirBatchRetryError({ pirId: pir.id, sourceIds: failedSourceIds });
  }

  return {
    applied,
    skipped,
  };
};
