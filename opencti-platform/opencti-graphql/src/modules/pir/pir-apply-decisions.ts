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
import { ForbiddenAccess, FunctionalError } from '../../config/errors';
import { logApp } from '../../config/conf';
import { isBypassUser } from '../../utils/access';
import { getDraftContext } from '../../utils/draftContext';
import { controlCreateInputWithUserConfidence } from '../../utils/confidence-level';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { inferIndexFromConceptType } from '../../database/utils';
import type { PirDecisionInput } from '../../generated/graphql';
import { getPirWithAccessCheck } from './pir-checkPirAccess';
import { mergePirDecisionInputs, type PirDecisionWritePlan, planPirDecisionWrites } from './pir-decisions';
import { arePirExplanationsUnchanged, buildPirSourceScript } from './pir-utils';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirSourceAction, type StoreRelationPir } from './pir-types';

// About 5 seconds with the default retry delay: a batch does not wait as long as a single write.
export const PIR_BATCH_LOCK_RETRY_COUNT = 20;

// The ids a source can be sent under.
type PirSourceWithIds = BasicStoreObject & { i_aliases_ids?: string[] };

type PirRelationUpdate = PirDecisionWritePlan['updates'][number];

interface PirSources {
  // The entries whose source exists, one per source, with the internal id of their source.
  entries: PirDecisionInput[];
  // The number of entries whose source no longer exists.
  skipped: number;
  // The sources, by internal id.
  sources: Map<string, BasicStoreObject>;
  // The source ids of the entries as received, by internal id of their source.
  receivedIds: Map<string, string[]>;
}

interface PirGroupOutcome {
  // The entries written: in-pir relationship created, updated or deleted, or source repaired or cleaned.
  applied: number;
  // The entries whose source was deleted while waiting for the lock.
  skipped: number;
  // The entries whose whole stored state already matched.
  unchanged: number;
}

interface PirCreatedRelation {
  sourceId: string;
  score: number;
  resolvedInput: Record<string, any>;
  element: Record<string, any>;
  relations: Record<string, any>[];
}

/**
 * Drop the explanations of criteria the PIR does not have, as pirFlagElement does. An entry left with nothing
 * to flag nor to unflag is dropped: the single-entity path writes nothing for it.
 *
 * @param pir The PIR.
 * @param inputs The entries.
 * @returns The entries with known criteria only.
 */
const keepKnownCriteria = (pir: BasicStoreEntityPir, inputs: PirDecisionInput[]): PirDecisionInput[] => {
  const criterionIds = new Set(pir.pir_criteria.map(({ id }) => id));
  let unknownCount = 0;

  const kept = inputs.flatMap((input) => {
    const explanations = input.explanations.filter((explanation) => criterionIds.has(explanation.criterion_id));
    unknownCount += input.explanations.length - explanations.length;
    if (explanations.length === 0 && input.explanations.length > 0 && input.unflagCriterionIds.length === 0) {
      return [];
    }

    return [{
      ...input,
      explanations,
    }];
  });

  if (unknownCount > 0) {
    logApp.warn('[OPENCTI-MODULE] PIR decisions with criteria not found', {
      pirId: pir.id,
      count: unknownCount,
    });
  }

  return kept;
};

/**
 * Keep the entries whose source still exists, the source id becoming its internal id. Two ids of the same
 * source make one entry.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param entries The entries, one per id received.
 * @param withRefs True to load the whole sources with their denormalized refs as stored, duplicates included;
 * false to load only what tells their existence and their ids.
 * @returns The entries kept, the number of the others, the sources loaded and the ids received for each.
 */
const findExistingSources = async (
  context: AuthContext,
  user: AuthUser,
  entries: PirDecisionInput[],
  withRefs: boolean,
): Promise<PirSources> => {
  const loaded = await internalFindByIds<PirSourceWithIds>(
    context,
    user,
    entries.map((entry) => entry.sourceId),
    withRefs
      ? { withoutRels: false }
      : {
          baseData: true,
          baseFields: ['x_opencti_stix_ids', 'i_aliases_ids'],
        },
  ) as PirSourceWithIds[];
  const sourcesByAnyId = new Map<string, BasicStoreObject>();
  loaded.forEach((source) => {
    [source.internal_id, source.standard_id, ...(source.x_opencti_stix_ids ?? []), ...(source.i_aliases_ids ?? [])]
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
    entries: mergePirDecisionInputs(existing),
    skipped: entries.length - existing.length,
    sources: new Map(loaded.map((source) => [source.internal_id, source])),
    receivedIds,
  };
};

/**
 * List the in-pir relationships between sources and a PIR in one query, as stored: enough to plan.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param sourceIds The internal ids of the sources.
 * @returns The relationships, by internal id of their source.
 */
const listInPirRelationships = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  sourceIds: string[],
): Promise<Map<string, BasicStoreRelationPir>> => {
  // An empty fromId filter would list every in-pir relationship of the PIR.
  if (sourceIds.length === 0) {
    return new Map();
  }

  const relationships = await fullRelationsList<BasicStoreRelationPir>(
    context,
    user,
    RELATION_IN_PIR,
    {
      fromId: sourceIds,
      toId: pirId,
    },
  );

  return new Map(relationships.map((relationship) => [relationship.fromId, relationship]));
};

/**
 * Tell whether an update changes the in-pir relationship itself, or only repairs its source.
 *
 * @param update The planned update.
 * @returns True when the explanations or the score of the relationship change.
 */
const isPirRelationChanged = (update: PirRelationUpdate): boolean => {
  return !arePirExplanationsUnchanged(update.relation.pir_explanation, update.explanations)
    || update.relation.pir_score !== update.score;
};

/**
 * Load the relationships whose event is emitted with their from, their to and their refs, as the single-entity
 * path does before emitting: only the changed and deleted ones.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param relationships The relationships.
 * @returns The relationships with their dependencies, by internal id.
 */
const loadRelationshipsForEvents = async (
  context: AuthContext,
  user: AuthUser,
  relationships: BasicStoreRelationPir[],
): Promise<Map<string, StoreRelationPir>> => {
  if (relationships.length === 0) {
    return new Map();
  }

  const loaded = await loadElementsWithDependencies(context, user, relationships) as unknown as StoreRelationPir[];

  return new Map(loaded.map((relationship) => [relationship.internal_id, relationship]));
};

/**
 * Build an in-pir relationship to create, as createRelationRaw does for a new relationship. The input is
 * resolved as inputResolveRefs does, from the source and the PIR already loaded: an in-pir input has no
 * other reference to resolve than its from and its to.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR, as stored.
 * @param create The relationship to create.
 * @param sources The sources, by internal id.
 * @returns The resolved input and the built relationship.
 */
const buildInPirRelationship = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  create: PirDecisionWritePlan['creates'][number],
  sources: Map<string, BasicStoreObject>,
): Promise<PirCreatedRelation> => {
  const {
    sourceId,
    explanations,
    score,
  } = create;
  // As createRelationRaw: the confidence of the new relationship is the one of the user.
  const { confidenceLevelToApply } = controlCreateInputWithUserConfidence(
    user,
    {
      id: sourceId,
      entity_type: RELATION_IN_PIR,
    },
    RELATION_IN_PIR,
  );
  const resolvedInput = {
    _index: inferIndexFromConceptType(RELATION_IN_PIR),
    relationship_type: RELATION_IN_PIR,
    confidence: confidenceLevelToApply,
    // Resolved into from and to, as inputResolveRefs does.
    fromId: null,
    toId: null,
    pir_explanation: explanations,
    pir_score: score,
    entity_type: RELATION_IN_PIR,
    from: sources.get(sourceId) as BasicStoreObject,
    to: pir,
  };
  const {
    element,
    relations,
  } = await buildRelationData(context, user, resolvedInput);

  return {
    sourceId,
    score,
    resolvedInput,
    element,
    relations,
  };
};

/**
 * Build the in-pir relationships to create.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR, as stored.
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
  return BluePromise.map(
    creates,
    (create) => buildInPirRelationship(context, user, pir, create, sources),
    { concurrency: ES_MAX_CONCURRENCY },
  );
};

/**
 * Build the bulk lines replacing the explanations and the score of an in-pir relationship, as elReplace does.
 * The update date does not move: the single-entity path does not move it on an in-pir relationship.
 *
 * @param update The planned update.
 * @returns The action line and the script line.
 */
const buildInPirUpdateLines = async (update: PirRelationUpdate) => {
  const doc = await prepareElementForIndexing({
    pir_explanation: update.explanations,
    pir_score: update.score,
  });

  return [
    {
      update: {
        _index: update.relation._index,
        _id: update.relation._id,
        retry_on_conflict: ES_RETRY_ON_CONFLICT,
      },
    },
    {
      script: {
        source: EL_REPLACE_SCRIPT_SOURCE,
        params: buildReplaceScriptParams(doc),
      },
    },
  ];
};

/**
 * Run scripted updates of the source side of a PIR in one bulk: no event, no update date moved on the sources.
 *
 * @param context To be able to call engine.
 * @param pirId The id of the PIR.
 * @param writes The writes: the source, its new score (0 drops its PIR information) and what to do with its ref.
 * @param sources The sources, by internal id.
 */
const bulkWritePirSources = async (
  context: AuthContext,
  pirId: string,
  writes: Array<{ sourceId: string; score: number; refAction: PirSourceAction }>,
  sources: Map<string, BasicStoreObject>,
) => {
  const body = writes.flatMap(({
    sourceId,
    score,
    refAction,
  }) => {
    const source = sources.get(sourceId) as BasicStoreObject;

    return [
      {
        update: {
          _index: source._index,
          _id: source._id,
          retry_on_conflict: ES_RETRY_ON_CONFLICT,
        },
      },
      { script: buildPirSourceScript(pirId, score, refAction) },
    ];
  });

  if (body.length > 0) {
    await elBulk(
      context,
      {
        refresh: true,
        timeout: BULK_TIMEOUT,
        body,
      },
    );
  }
};

/**
 * Write the source side of every written entry, before the events: a listener reloading the source on an in-pir
 * event reads its new score. The created sources lose any leftover in-pir ref (the creation appends it again),
 * the updated ones get it as planned, the deleted and cleaned ones lose it.
 *
 * @param context To be able to call engine.
 * @param pirId The id of the PIR.
 * @param plan The writes to do.
 * @param sources The sources, by internal id.
 */
const writePirSources = async (
  context: AuthContext,
  pirId: string,
  plan: PirDecisionWritePlan,
  sources: Map<string, BasicStoreObject>,
) => {
  await bulkWritePirSources(
    context,
    pirId,
    [
      ...plan.creates.map(({
        sourceId,
        score,
      }) => ({
        sourceId,
        score,
        refAction: 'remove' as const,
      })),
      ...plan.updates.map(({
        relation,
        score,
        refAction,
      }) => ({
        sourceId: relation.fromId,
        score,
        refAction,
      })),
      ...plan.deletes.map(({ relation }) => ({
        sourceId: relation.fromId,
        score: 0,
        refAction: 'remove' as const,
      })),
      ...plan.cleanups.map((sourceId) => ({
        sourceId,
        score: 0,
        refAction: 'remove' as const,
      })),
    ],
    sources,
  );
};

/**
 * Emit one event per created, changed and deleted relationship, before the in-pir writes: a write that fails
 * after them can only make a retry emit an event again, never lose it. The events carry the same content as
 * the single-entity path. A source repaired or cleaned emits nothing: its relationship does not change.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param created The relationships to create, already built.
 * @param changed The updates changing their relationship.
 * @param deleted The relationships to delete.
 * @param withDependencies The changed and deleted relationships with their dependencies, by internal id.
 */
const emitPirDecisionEvents = async (
  context: AuthContext,
  user: AuthUser,
  created: PirCreatedRelation[],
  changed: PirRelationUpdate[],
  deleted: BasicStoreRelationPir[],
  withDependencies: Map<string, StoreRelationPir>,
) => {
  for (const {
    resolvedInput,
    element,
  } of created) {
    const instance = {
      ...resolvedInput,
      ...element,
    } as StoreRelation;
    await storeCreateRelationEvent(context, user, instance);
  }

  for (const update of changed) {
    const previous = withDependencies.get(update.relation.internal_id) as StoreRelationPir;
    const instance: StoreRelationPir = {
      ...previous,
      pir_explanation: update.explanations,
      pir_score: update.score,
    };
    // As updateAttributeRaw: only the attributes whose value changes.
    const inputs = [
      ...(arePirExplanationsUnchanged(previous.pir_explanation, update.explanations)
        ? []
        : [{
            key: 'pir_explanation',
            value: update.explanations,
            previous: previous.pir_explanation,
          }]),
      ...(previous.pir_score === update.score
        ? []
        : [{
            key: 'pir_score',
            value: [update.score],
            previous: [previous.pir_score],
          }]),
    ];
    const changes = await buildChanges(context, user, RELATION_IN_PIR, inputs);
    await storeUpdateEvent(
      context,
      user,
      previous as StoreObject,
      instance as StoreObject,
      changes,
      {
        related_restrictions: { markings: [] },
        pir_ids: [],
      },
    );
  }

  for (const relation of deleted) {
    const instance: StoreObject = withDependencies.get(relation.internal_id) as StoreRelationPir;
    await storeDeleteEvent(context, user, instance);
  }
};

/**
 * Write the in-pir relationships: the changed ones in one bulk, the creations in one indexing (which also
 * appends the in-pir ref and the score of their sources), the deletions in one deletion.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param created The relationships to create, already built.
 * @param changed The updates changing their relationship.
 * @param deleted The relationships to delete.
 * @param sources The sources, by internal id.
 */
const writeInPirRelationships = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  created: PirCreatedRelation[],
  changed: PirRelationUpdate[],
  deleted: BasicStoreRelationPir[],
  sources: Map<string, BasicStoreObject>,
) => {
  const body: Record<string, any>[] = [];
  for (const update of changed) {
    body.push(...await buildInPirUpdateLines(update));
  }
  if (body.length > 0) {
    await elBulk(
      context,
      {
        refresh: true,
        timeout: BULK_TIMEOUT,
        body,
      },
    );
  }

  if (created.length > 0) {
    await elIndexElements(
      context,
      user,
      RELATION_IN_PIR,
      created.flatMap(({
        element,
        relations,
      }) => [element, ...relations]),
    );
    // The indexing writes a PIR information of score 0 too; the single-entity path drops it right after.
    await bulkWritePirSources(
      context,
      pirId,
      created
        .filter(({ score }) => score === 0)
        .map(({ sourceId }) => ({
          sourceId,
          score: 0,
          refAction: 'none' as const,
        })),
      sources,
    );
  }

  if (deleted.length > 0) {
    await elDeleteElements(context, user, deleted);
    // Like a single deletion: a relationship just deleted cannot be locked for a while.
    await redisAddDeletions(
      deleted.map((relation) => relation.internal_id),
      getDraftContext(context, user),
    );
  }
};

/**
 * Apply a group of entries under one lock of their sources and of the PIR. The PIR, the sources and their
 * in-pir relationships are read again under the lock; then the sources are written, the events emitted, and
 * the in-pir relationships written if the lock is still held. The entries already in their target state
 * write nothing and emit nothing.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param entries The entries, one per source, with the internal id of their source.
 * @returns What was applied, skipped and found unchanged.
 */
const applyPirDecisionGroup = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  entries: PirDecisionInput[],
): Promise<PirGroupOutcome> => {
  const lock = await lockResources(
    [...entries.map((entry) => entry.sourceId), pirId],
    { retryCount: PIR_BATCH_LOCK_RETRY_COUNT },
  );
  try {
    // The PIR may have been deleted while waiting for the lock: the stored one, not the cached one.
    const pir = await internalLoadById<BasicStoreEntityPir>(
      context,
      user,
      pirId,
      { type: ENTITY_TYPE_PIR },
    );
    if (!pir) {
      throw FunctionalError('No PIR found', { pirId });
    }

    // A source may also have been deleted while waiting for the lock.
    const {
      entries: present,
      skipped,
      sources,
    } = await findExistingSources(context, user, entries, true);
    const current = await listInPirRelationships(context, user, pirId, present.map((entry) => entry.sourceId));
    const plan = planPirDecisionWrites(pir, present, current, sources);

    const changed = plan.updates.filter(isPirRelationChanged);
    const deleted = plan.deletes.map(({ relation }) => relation);
    const withDependencies = await loadRelationshipsForEvents(
      context,
      user,
      [...changed.map(({ relation }) => relation), ...deleted],
    );
    const created = await buildInPirRelationships(context, user, pir, plan.creates, sources);

    await writePirSources(context, pirId, plan, sources);
    await emitPirDecisionEvents(context, user, created, changed, deleted, withDependencies);
    lock.signal.throwIfAborted();
    await writeInPirRelationships(context, user, pirId, created, changed, deleted, sources);

    return {
      applied: plan.creates.length + plan.updates.length + plan.deletes.length + plan.cleanups.length,
      skipped,
      unchanged: plan.unchanged.length,
    };
  } finally {
    // The writes are done: a lock not released expires by itself.
    await lock.unlock().catch((err: unknown) => {
      logApp.warn('[OPENCTI-MODULE] PIR decisions: unlock failed', {
        cause: err,
        pirId,
      });
    });
  }
};

/**
 * Apply a batch of PIR decisions: the in-pir relationships are created, updated or deleted in bulk, with one
 * stream event per relationship written, emitted before the in-pir writes. An entry whose source no longer
 * exists is skipped; an entry whose stored state already matches writes nothing and emits nothing; an entry
 * with no relationship and nothing stored for the PIR, or with only criteria the PIR does not have, is neither
 * applied nor skipped.
 *
 * @param context To be able to call engine.
 * @param user User making the request, a bypass user.
 * @param pirStandardId The id of the PIR.
 * @param inputs The decisions, the same source may appear several times and under several ids.
 * @returns The number of entries written (created, updated, deleted, repaired or cleaned) and skipped.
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

  const merged = mergePirDecisionInputs(keepKnownCriteria(pir, inputs));
  const outcome: PirGroupOutcome = {
    applied: 0,
    skipped: 0,
    unchanged: 0,
  };
  if (merged.length > 0) {
    // A source deleted since the decision is skipped, and not locked: the lock of an entity deleted in the
    // last seconds is refused.
    const existing = await findExistingSources(context, user, merged, false);
    outcome.skipped = existing.skipped;

    if (existing.entries.length > 0) {
      const group = await applyPirDecisionGroup(context, user, pir.id, existing.entries);
      outcome.applied = group.applied;
      outcome.skipped += group.skipped;
      outcome.unchanged = group.unchanged;
    }
  }

  logApp.info('[OPENCTI-MODULE] PIR decisions applied', {
    pirId: pir.id,
    entries: merged.length,
    applied: outcome.applied,
    skipped: outcome.skipped,
    unchanged: outcome.unchanged,
    failed: 0,
    durationMs: Date.now() - start,
  });

  return {
    applied: outcome.applied,
    skipped: outcome.skipped,
  };
};
