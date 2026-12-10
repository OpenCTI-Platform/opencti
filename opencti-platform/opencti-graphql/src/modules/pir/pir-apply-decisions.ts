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
import type { GraphQLError } from 'graphql';
import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreObject, StoreObject, StoreRelation } from '../../types/store';
import { fullRelationsList, internalFindByIds, internalLoadById } from '../../database/middleware-loader';
import { loadElementsWithDependencies } from '../../database/middleware';
import { buildRelationData } from '../../database/data-builder';
import { buildChanges } from '../../database/data-changes';
import {
  BULK_MAX_RETRIES,
  BULK_TIMEOUT,
  buildReplaceScriptParams,
  EL_REPLACE_SCRIPT_SOURCE,
  elBulk,
  elDeleteElements,
  elIndexElements,
  ES_MAX_CONCURRENCY,
  ES_RETRY_ON_CONFLICT,
  isTransitoryError,
  prepareElementForIndexing,
} from '../../database/engine';
import { storeCreateRelationEvent, storeDeleteEvent, storeUpdateEvent } from '../../database/stream/stream-handler';
import { type LockHandle, redisAddDeletions } from '../../database/redis';
import { lockResources } from '../../lock/master-lock';
import { ForbiddenAccess, FUNCTIONAL_ERROR, FunctionalError, LOCK_ERROR, PirBatchRetryError, TYPE_LOCK_ERROR, UNSUPPORTED_ERROR } from '../../config/errors';
import { logApp } from '../../config/conf';
import { isBypassUser, PIR_MANAGER_USER } from '../../utils/access';
import { getDraftContext } from '../../utils/draftContext';
import { controlCreateInputWithUserConfidence } from '../../utils/confidence-level';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { inferIndexFromConceptType } from '../../database/utils';
import type { PirDecisionInput } from '../../generated/graphql';
import { getPirWithAccessCheck } from './pir-checkPirAccess';
import { assertPirDecisionInputsKind, guardPirRescanInputs, mergePirDecisionInputs, type PirDecisionWritePlan, planPirDecisionWrites } from './pir-decisions';
import { arePirExplanationsUnchanged, buildPirSourceScript } from './pir-utils';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, pirDecisionsLockId, type PirSourceAction, type StoreRelationPir } from './pir-types';

// About 5 seconds with the default retry delay: a batch does not wait as long as a single write.
export const PIR_BATCH_LOCK_RETRY_COUNT = 20;

// The longest a group applies its entries again in halves after a write failure, from the moment its lock is taken.
// Past it, the entries not applied yet are reported for retry: the lock of the group (its sources and the decisions
// of the PIR) is released well before the worker gives up on the request (300 s).
export const PIR_GROUP_DEADLINE_MS = 60 * 1000;

// The clock of the group deadline, replaced in tests.
export const pirGroupClock = { now: () => Date.now() };

// The ids a source can be sent under.
type PirSourceWithIds = BasicStoreObject & { i_aliases_ids?: string[] };

type PirRelationUpdate = PirDecisionWritePlan['updates'][number];

// A write of the source side of a PIR: the source, its new score (0 drops its PIR information) and what to do with
// its in-pir ref.
interface PirSourceWrite {
  sourceId: string;
  score: number;
  refAction: PirSourceAction;
}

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
  // The internal ids of the sources whose entry was not applied, to retry.
  failed: string[];
}

// The parts of the lock of a group it uses: the direct lock and the lock of the child process both have them.
type PirGroupLock = Pick<LockHandle, 'signal' | 'unlock'>;

// The state of a group shared by the applications of its halves.
interface PirGroupRun {
  // The lock of the group.
  lock: PirGroupLock;
  // When the group stops applying its entries again in halves, in pirGroupClock time.
  deadline: number;
  // The keys of the events already emitted: an entry applied again in a half does not emit its event again.
  emitted: Set<string>;
  // The last error met, logged once for the group.
  cause?: unknown;
}

// Marks the error of a PIR deleted while waiting for the lock: the only error of a batch not to retry.
const PIR_GONE = Symbol('pirGone');

type PirGoneError = GraphQLError & { [PIR_GONE]?: boolean };

interface PirCreatedRelation {
  sourceId: string;
  score: number;
  resolvedInput: Record<string, any>;
  element: Record<string, any>;
  relations: Record<string, any>[];
}

/**
 * The outcome of entries none of which was applied.
 *
 * @param entries The entries, with the internal id of their source.
 * @returns The outcome listing every entry as failed.
 */
const failedOutcome = (entries: PirDecisionInput[]): PirGroupOutcome => ({
  applied: 0,
  skipped: 0,
  unchanged: 0,
  failed: entries.map((entry) => entry.sourceId),
});

/**
 * Add up the outcomes of two parts of a group.
 *
 * @param left The outcome of the first part.
 * @param right The outcome of the second part.
 * @returns The outcome of both parts.
 */
const addOutcomes = (left: PirGroupOutcome, right: PirGroupOutcome): PirGroupOutcome => ({
  applied: left.applied + right.applied,
  skipped: left.skipped + right.skipped,
  unchanged: left.unchanged + right.unchanged,
  failed: [...left.failed, ...right.failed],
});

/**
 * Split entries in two halves, the first one holding the extra entry; an empty half is left out.
 *
 * @param entries The entries.
 * @returns The halves.
 */
const splitInHalves = (entries: PirDecisionInput[]): PirDecisionInput[][] => {
  const middle = Math.ceil(entries.length / 2);

  return [entries.slice(0, middle), entries.slice(middle)].filter((half) => half.length > 0);
};

/**
 * Build the error of a PIR deleted while waiting for the lock: the functional error of getPirWithAccessCheck,
 * marked so that it is not turned into a retry.
 *
 * @param pirId The id of the PIR.
 * @returns The error.
 */
const pirGoneError = (pirId: string): PirGoneError => {
  const error: PirGoneError = FunctionalError('No PIR found', { pirId });
  error[PIR_GONE] = true;

  return error;
};

/**
 * Tell whether an error is the one of a PIR deleted while waiting for the lock.
 *
 * @param err The error.
 * @returns True for the error built by pirGoneError only.
 */
const isPirGoneError = (err: unknown): boolean => (err as PirGoneError | undefined)?.[PIR_GONE] === true;

/**
 * Tell whether an error is a refused lock: the lock waited too long, or one of its ids was deleted in the last
 * seconds.
 *
 * @param err The error.
 * @returns True when the lock was refused.
 */
const isLockError = (err: unknown): boolean => {
  return (err as Error).name === TYPE_LOCK_ERROR
    || (err as GraphQLError).extensions?.code === LOCK_ERROR;
};

/**
 * Tell whether an error comes from the engine having spent its retries on a transient failure: a bulk whose items
 * kept failing (elBulk throws with its attempts at their maximum), or a request that kept failing (thrown as it is
 * once retryElOperations gives up). Elasticsearch is overloaded: applying the entries again in halves would only
 * spend the retries again under the lock.
 *
 * @param err The error.
 * @returns True when the engine already retried the failing write.
 */
const isEngineRetriesExhausted = (err: unknown): boolean => {
  const data = (err as GraphQLError).extensions?.data as { attempts?: number } | undefined;

  return data?.attempts === BULK_MAX_RETRIES + 1
    || isTransitoryError(err);
};

/**
 * Load the PIR of a batch and check its access. The errors getPirWithAccessCheck throws by design (PIR not found,
 * access refused, no Enterprise Edition) are thrown as they are. Any other one (Elasticsearch unavailable to fill
 * the cache, for instance) becomes a PirBatchRetryError listing every entry, so that the batch is retried rather
 * than dropped.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirStandardId The id of the PIR, as received.
 * @param inputs The decisions, as received.
 * @returns The PIR.
 */
const getPirToApply = async (
  context: AuthContext,
  user: AuthUser,
  pirStandardId: string,
  inputs: PirDecisionInput[],
): Promise<BasicStoreEntityPir> => {
  try {
    return await getPirWithAccessCheck(context, user, pirStandardId);
  } catch (err) {
    if ([FUNCTIONAL_ERROR, UNSUPPORTED_ERROR].includes((err as GraphQLError).extensions?.code as string)) {
      throw err;
    }

    logApp.error('[OPENCTI-MODULE] PIR decisions not applied, to retry', {
      cause: err,
      pirId: pirStandardId,
      count: inputs.length,
    });
    throw PirBatchRetryError({
      pirId: pirStandardId,
      sourceIds: [...new Set(inputs.map(({ sourceId }) => sourceId))],
    });
  }
};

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
 * List which of the dependency elements of the rescan entries still exist, in one load.
 *
 * @param context To be able to call engine.
 * @param entries The entries; the live ones are not looked at.
 * @returns The internal ids of the elements that exist.
 */
const findExistingDependencyIds = async (
  context: AuthContext,
  entries: PirDecisionInput[],
): Promise<Set<string>> => {
  const elementIds = [...new Set(entries
    .filter((entry) => entry.fromRescan)
    .flatMap((entry) => entry.explanations)
    .flatMap((explanation) => explanation.dependencies.map((dependency) => dependency.element_id)))];
  if (elementIds.length === 0) {
    return new Set();
  }

  const elements = await internalFindByIds<BasicStoreObject>(
    context,
    PIR_MANAGER_USER,
    elementIds,
    { baseData: true },
  ) as BasicStoreObject[];

  return new Set(elements.map((element) => element.internal_id));
};

/**
 * List the in-pir relationships between sources and a PIR in one query, as stored: enough to plan. A source may hold
 * several of them (two flagged entities merged, for instance).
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
): Promise<Map<string, BasicStoreRelationPir[]>> => {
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

  const bySource = new Map<string, BasicStoreRelationPir[]>();
  relationships.forEach((relationship) => {
    bySource.set(relationship.fromId, [...(bySource.get(relationship.fromId) ?? []), relationship]);
  });

  return bySource;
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
 * @param writes The writes.
 * @param sources The sources, by internal id.
 */
const bulkWritePirSources = async (
  context: AuthContext,
  pirId: string,
  writes: PirSourceWrite[],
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
 * The key of the creation event of an in-pir relationship: its source and its target state.
 *
 * @param created The relationship to create.
 * @returns The key.
 */
const createdEventKey = (created: PirCreatedRelation): string => JSON.stringify([
  'create',
  created.sourceId,
  created.resolvedInput.pir_explanation,
  created.score,
]);

/**
 * The key of the update event of an in-pir relationship: its source and its target state.
 *
 * @param update The planned update.
 * @returns The key.
 */
const changedEventKey = (update: PirRelationUpdate): string => JSON.stringify([
  'update',
  update.relation.fromId,
  update.explanations,
  update.score,
]);

/**
 * The key of the deletion event of an in-pir relationship: its source and the relationship, a source holding
 * several of them.
 *
 * @param relation The relationship to delete.
 * @returns The key.
 */
const deletedEventKey = (relation: BasicStoreRelationPir): string => JSON.stringify([
  'delete',
  relation.fromId,
  relation.internal_id,
]);

/**
 * Emit one event per created, changed and deleted relationship, before the in-pir writes: a write that fails
 * after them can only make a retry emit an event again, never lose it. The events carry the same content as
 * the single-entity path. A source repaired or cleaned emits nothing: its relationship does not change. An event
 * already emitted for the group is not emitted again when its entry is applied again in a half.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param created The relationships to create, already built.
 * @param changed The updates changing their relationship.
 * @param deleted The relationships to delete.
 * @param withDependencies The changed and deleted relationships with their dependencies, by internal id.
 * @param emitted The keys of the events already emitted for the group, completed with the ones emitted here.
 */
const emitPirDecisionEvents = async (
  context: AuthContext,
  user: AuthUser,
  created: PirCreatedRelation[],
  changed: PirRelationUpdate[],
  deleted: BasicStoreRelationPir[],
  withDependencies: Map<string, StoreRelationPir>,
  emitted: Set<string>,
) => {
  for (const creation of created.filter((item) => !emitted.has(createdEventKey(item)))) {
    const instance = {
      ...creation.resolvedInput,
      ...creation.element,
    } as StoreRelation;
    await storeCreateRelationEvent(context, user, instance);
    emitted.add(createdEventKey(creation));
  }

  for (const update of changed.filter((item) => !emitted.has(changedEventKey(item)))) {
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
    emitted.add(changedEventKey(update));
  }

  for (const relation of deleted.filter((item) => !emitted.has(deletedEventKey(item)))) {
    const instance: StoreObject = withDependencies.get(relation.internal_id) as StoreRelationPir;
    await storeDeleteEvent(context, user, instance);
    emitted.add(deletedEventKey(relation));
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
 * @param deleted The relationships to delete, the duplicates included.
 * @param keptSources The source side of the sources keeping one relationship once their duplicates are deleted.
 * @param sources The sources, by internal id.
 */
const writeInPirRelationships = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  created: PirCreatedRelation[],
  changed: PirRelationUpdate[],
  deleted: BasicStoreRelationPir[],
  keptSources: PirSourceWrite[],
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
    // Deleting a relationship drops the PIR information and one in-pir ref of its source: the sources keeping one
    // are written again.
    await bulkWritePirSources(context, pirId, keptSources, sources);
  }
};

/**
 * Apply entries under the lock of their group. The sources and their in-pir relationships are read again;
 * then the sources are written, the events emitted, and the in-pir relationships written if the lock is still
 * held. The entries already in their target state write nothing and emit nothing. When a write fails, the
 * entries are applied again in two halves, each one read and planned again from the stored state, while the
 * deadline of the group is not passed. A write is not tried again when the lock is lost, when it failed for a
 * single entry, or when the engine already spent its retries on it. The entries that cannot be applied are
 * reported, never thrown.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pir The PIR, read under the lock.
 * @param entries The entries, one per source, with the internal id of their source.
 * @param run The state of the group: its lock, its deadline, the events it emitted and its last error.
 * @returns What was applied, skipped, found unchanged and not applied.
 */
const applyLockedEntries = async (
  context: AuthContext,
  user: AuthUser,
  pir: BasicStoreEntityPir,
  entries: PirDecisionInput[],
  run: PirGroupRun,
): Promise<PirGroupOutcome> => {
  try {
    // Checked before each application too: nothing is written under a lock lost.
    run.lock.signal.throwIfAborted();

    // A source may also have been deleted while waiting for the lock.
    const {
      entries: present,
      skipped,
      sources,
    } = await findExistingSources(context, user, entries, true);
    const current = await listInPirRelationships(context, user, pir.id, present.map((entry) => entry.sourceId));
    // The rescan entries are checked against what the live writes did since the scan read the data.
    const {
      entries: guarded,
      emptied,
    } = guardPirRescanInputs(present, await findExistingDependencyIds(context, present), current);
    const plan = planPirDecisionWrites(pir, guarded, current, sources);

    const changed = plan.updates.filter(isPirRelationChanged);
    const deleted = [...plan.deletes.map(({ relation }) => relation), ...plan.duplicates];
    const duplicatedSourceIds = new Set(plan.duplicates.map(({ fromId }) => fromId));
    const keptSources = plan.updates
      .filter(({ relation }) => duplicatedSourceIds.has(relation.fromId))
      .map(({
        relation,
        score,
      }) => ({
        sourceId: relation.fromId,
        score,
        refAction: 'set' as const,
      }));
    const withDependencies = await loadRelationshipsForEvents(
      context,
      user,
      [...changed.map(({ relation }) => relation), ...deleted],
    );
    const created = await buildInPirRelationships(context, user, pir, plan.creates, sources);

    try {
      await writePirSources(context, pir.id, plan, sources);
      await emitPirDecisionEvents(context, user, created, changed, deleted, withDependencies, run.emitted);
      run.lock.signal.throwIfAborted();
      await writeInPirRelationships(context, user, pir.id, created, changed, deleted, keptSources, sources);
    } catch (err) {
      run.cause = err;
      // A lock lost, a write failing for a single entry, or the engine out of its retries: reported at once.
      if (run.lock.signal.aborted || present.length < 2 || isEngineRetriesExhausted(err)) {
        return {
          applied: 0,
          skipped,
          unchanged: 0,
          failed: present.map((entry) => entry.sourceId),
        };
      }

      let outcome: PirGroupOutcome = {
        applied: 0,
        skipped,
        unchanged: 0,
        failed: [],
      };
      for (const half of splitInHalves(present)) {
        // Past the deadline, the entries not applied yet are reported, so that the lock is released.
        const halfOutcome = pirGroupClock.now() < run.deadline
          ? await applyLockedEntries(context, user, pir, half, run)
          : failedOutcome(half);
        outcome = addOutcomes(outcome, halfOutcome);
      }

      return outcome;
    }

    return {
      applied: plan.creates.length + plan.updates.length + plan.deletes.length + plan.cleanups.length,
      skipped,
      unchanged: plan.unchanged.length + emptied,
      failed: [],
    };
  } catch (err) {
    run.cause = err;

    return failedOutcome(entries);
  }
};

/**
 * Log the error of a group once, with its counts: the halves it was applied in log nothing themselves.
 *
 * @param pirId The id of the PIR.
 * @param count The number of entries of the group.
 * @param outcome What the group applied and did not.
 * @param cause The last error met by the group, if any.
 */
const logPirGroupError = (pirId: string, count: number, outcome: PirGroupOutcome, cause: unknown) => {
  if (cause === undefined) {
    return;
  }

  const meta = {
    cause,
    pirId,
    count,
    applied: outcome.applied,
    failed: outcome.failed.length,
  };
  if (outcome.failed.length > 0) {
    logApp.error('[OPENCTI-MODULE] PIR decisions not applied, to retry', meta);
  } else {
    logApp.warn('[OPENCTI-MODULE] PIR decisions applied again in halves after a write failure', meta);
  }
};

/**
 * Apply a group of entries under one lock of their sources and of the decisions of the PIR (so the PIR cannot be
 * deleted meanwhile), the PIR read again under the lock.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param entries The entries, one per source, with the internal id of their source.
 * @returns What was applied, skipped, found unchanged and not applied; undefined when the lock is refused.
 */
const applyPirDecisionGroup = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  entries: PirDecisionInput[],
): Promise<PirGroupOutcome | undefined> => {
  let lock: PirGroupLock;
  try {
    lock = await lockResources(
      [...entries.map((entry) => entry.sourceId), pirDecisionsLockId(pirId)],
      { retryCount: PIR_BATCH_LOCK_RETRY_COUNT },
    );
  } catch (err) {
    if (isLockError(err)) {
      return undefined;
    }
    throw err;
  }

  try {
    const run: PirGroupRun = {
      lock,
      deadline: pirGroupClock.now() + PIR_GROUP_DEADLINE_MS,
      emitted: new Set(),
    };

    // The PIR may have been deleted while waiting for the lock: the stored one, not the cached one.
    const pir = await internalLoadById<BasicStoreEntityPir>(
      context,
      user,
      pirId,
      { type: ENTITY_TYPE_PIR },
    );
    if (!pir) {
      throw pirGoneError(pirId);
    }

    const outcome = await applyLockedEntries(context, user, pir, entries, run);
    logPirGroupError(pirId, entries.length, outcome, run.cause);

    return outcome;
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
 * Apply entries as one group. When its lock is refused, the sources deleted meanwhile are dropped, and each half
 * of the others is applied once more under its own lock; a half refused again is reported as not applied.
 *
 * @param context To be able to call engine.
 * @param user User making the request.
 * @param pirId The id of the PIR.
 * @param entries The entries, one per source, with the internal id of their source.
 * @returns What was applied, skipped, found unchanged and not applied.
 */
const applyPirDecisionsWithSplit = async (
  context: AuthContext,
  user: AuthUser,
  pirId: string,
  entries: PirDecisionInput[],
): Promise<PirGroupOutcome> => {
  const whole = await applyPirDecisionGroup(context, user, pirId, entries);
  if (whole) {
    return whole;
  }

  // The lock also refuses a source deleted in the last seconds.
  const {
    entries: remaining,
    skipped,
  } = await findExistingSources(context, user, entries, false);
  logApp.warn('[OPENCTI-MODULE] PIR decisions lock refused, applying them in two halves', {
    pirId,
    count: remaining.length,
  });
  let outcome: PirGroupOutcome = {
    applied: 0,
    skipped,
    unchanged: 0,
    failed: [],
  };
  for (const half of splitInHalves(remaining)) {
    const halfOutcome = await applyPirDecisionGroup(context, user, pirId, half);
    outcome = addOutcomes(outcome, halfOutcome ?? failedOutcome(half));
  }

  return outcome;
};

/**
 * Apply a batch of PIR decisions: the in-pir relationships are created, updated or deleted in bulk, with one
 * stream event per relationship written, emitted before the in-pir writes. An entry whose source no longer
 * exists is skipped; an entry whose stored state already matches writes nothing and emits nothing; an entry
 * with no relationship and nothing stored for the PIR, or with only criteria the PIR does not have, is neither
 * applied nor skipped. When some entries could not be applied, the call fails with a PirBatchRetryError after
 * applying the others: its data lists the source ids, as received, of the entries to send again. So does a PIR
 * that cannot be loaded for another reason than a functional one, every entry listed.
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
  // A functional error: the worker reports the item as rejected and does not retry it.
  assertPirDecisionInputsKind(inputs);
  const pir = await getPirToApply(context, user, pirStandardId, inputs);
  const start = Date.now();

  const merged = mergePirDecisionInputs(keepKnownCriteria(pir, inputs));
  let outcome: PirGroupOutcome = {
    applied: 0,
    skipped: 0,
    unchanged: 0,
    failed: [],
  };
  let failedSourceIds: string[] = [];
  if (merged.length > 0) {
    try {
      // A source deleted since the decision is skipped, and not locked: the lock of an entity deleted in the
      // last seconds is refused.
      const existing = await findExistingSources(context, user, merged, false);
      outcome.skipped = existing.skipped;

      if (existing.entries.length > 0) {
        outcome = addOutcomes(outcome, await applyPirDecisionsWithSplit(context, user, pir.id, existing.entries));
        // The ids as received: the caller sends again the entries it gave for these sources, and only them. A failed
        // id is always one of these internal ids: the sources are only ever looked up again by them, which can drop
        // a source deleted meanwhile but never map it to another one.
        failedSourceIds = outcome.failed.flatMap((sourceId) => existing.receivedIds.get(sourceId) as string[]);
      }
    } catch (err) {
      // The PIR deleted while waiting for the lock: nothing to retry. Any other error is retried.
      if (isPirGoneError(err)) {
        throw err;
      }

      // Elasticsearch unavailable to load the sources, for instance: no entry is known to be applied.
      logApp.error('[OPENCTI-MODULE] PIR decisions not applied, to retry', {
        cause: err,
        pirId: pir.id,
        count: merged.length,
      });
      failedSourceIds = merged.map((entry) => entry.sourceId);
    }
  }

  logApp.info('[OPENCTI-MODULE] PIR decisions applied', {
    pirId: pir.id,
    entries: merged.length,
    applied: outcome.applied,
    skipped: outcome.skipped,
    unchanged: outcome.unchanged,
    failed: failedSourceIds.length,
    durationMs: Date.now() - start,
  });
  if (failedSourceIds.length > 0) {
    throw PirBatchRetryError({
      pirId: pir.id,
      sourceIds: failedSourceIds,
    });
  }

  return {
    applied: outcome.applied,
    skipped: outcome.skipped,
  };
};
