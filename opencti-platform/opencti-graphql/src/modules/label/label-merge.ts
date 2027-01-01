// Merge of labels: checked here, then run in a background task by the task manager.
// The backend picks the kept label, never the client: the most used one, the oldest on a tie.
// Entry points are gated by LABEL_MERGE_FEATURE_FLAG.
// The merge is run by executeLabelMerge, for the task and for a merge replayed from the stream of another platform.
import type { AuthContext, AuthUser } from '../../types/user';
import type { StoreObject } from '../../types/store';
import type { BasicStoreEntityLabel } from './label-types';
import type { MergeEvent } from '../../types/event';
import { BUS_TOPICS, isFeatureEnabled, LABEL_MERGE_FEATURE_FLAG, logApp } from '../../config/conf';
import { ForbiddenAccess, FunctionalError, LockTimeoutError, TYPE_LOCK_ERROR } from '../../config/errors';
import { enforceEnableFeatureFlag, isUserHasCapability, SETTINGS_SETLABELS, SYSTEM_USER } from '../../utils/access';
import { getDraftContext } from '../../utils/draftContext';
import { internalFindByIds, internalFindByIdsMapped } from '../../database/middleware-loader';
import { elDeleteInstances, elRawCount, elRawSearch, elReplace } from '../../database/engine';
import { storeLoadByIdsWithRefs, storeLoadByIdWithRefs } from '../../database/middleware';
import { type BulkRefProgress, redirectRefsInBulk } from '../../database/meta-ref-bulk';
import { notify, redisAddDeletions, redisDeleteLabelMergePendingEvent, redisGetLabelMergePendingEvent, redisSetLabelMergePendingEvent } from '../../database/redis';
import { buildMergeEvent } from '../../database/stream/stream-utils';
import { publishMergeEventToStream } from '../../database/stream/stream-handler';
import { now } from '../../utils/format';
import { READ_DATA_INDICES } from '../../database/utils';
import { lockResources } from '../../lock/master-lock';
import { buildRefRelationSearchKey } from '../../schema/general';
import { ENTITY_TYPE_LABEL } from '../../schema/stixMetaObject';
import { RELATION_OBJECT_LABEL } from '../../schema/stixRefRelationship';
import { BackgroundTaskScope } from '../../generated/graphql';
import { createListTask } from '../../domain/backgroundTask-common';
import { ACTION_TYPE_LABEL_MERGE, checkLabelsNotMerging, findRunningLabelMerges } from './label-merge-guard';

export const LABEL_MERGE_MIN_LABELS = 2;
export const LABEL_MERGE_MAX_LABELS = 5;
// Taken while a merge is checked and its task created: two requests at the same time can't both start one
const LABEL_MERGE_CREATION_LOCK = 'label-merge-creation';
const LABEL_REF_FIELD = buildRefRelationSearchKey(RELATION_OBJECT_LABEL);

export interface LabelUsage {
  label: BasicStoreEntityLabel;
  entitiesCount: number;
}

export interface LabelMergePreview {
  target: LabelUsage;
  sources: LabelUsage[];
  // Entities that carry a merged label and not the kept one: the merge re-labels them and changes their updated_at
  relabelledCount: number;
}

// region usage
// Every entity, relationship and inference that carries the labels, whoever can see them: the merge changes them all
export const countEntitiesByLabel = async (context: AuthContext, labelIds: string[]): Promise<Map<string, number>> => {
  const query = {
    index: READ_DATA_INDICES,
    size: 0,
    track_total_hits: false,
    body: {
      query: { terms: { [LABEL_REF_FIELD]: labelIds } },
      aggs: { labels: { terms: { field: LABEL_REF_FIELD, include: labelIds, size: labelIds.length } } },
    },
  };
  const data = await elRawSearch(context, SYSTEM_USER, null, query);
  const counts = new Map<string, number>(labelIds.map((id) => [id, 0]));
  (data.aggregations?.labels?.buckets ?? []).forEach((bucket: { key: string; doc_count: number }) => {
    counts.set(bucket.key, bucket.doc_count);
  });
  return counts;
};

export const countRelabelledEntities = async (targetId: string, sourceIds: string[]): Promise<number> => {
  return elRawCount({
    index: READ_DATA_INDICES,
    body: {
      query: {
        bool: {
          filter: [{ terms: { [LABEL_REF_FIELD]: sourceIds } }],
          must_not: [{ term: { [LABEL_REF_FIELD]: targetId } }],
        },
      },
    },
    // A shard that fails must fail the count: the number announced to the user has to be the real one
  }, { failOnShardFailures: true });
};

// Labels ranked for the merge: the most used first, then the oldest by platform creation date, then the smallest id so
// the order never changes. The first one is kept, the others are merged into it in this order.
export const rankLabelUsages = (usages: LabelUsage[]): LabelUsage[] => {
  return [...usages].sort((a, b) => {
    if (a.entitiesCount !== b.entitiesCount) return b.entitiesCount - a.entitiesCount;
    const createdA = String(a.label.created_at);
    const createdB = String(b.label.created_at);
    if (createdA !== createdB) return createdA < createdB ? -1 : 1;
    return a.label.internal_id < b.label.internal_id ? -1 : 1;
  });
};
// endregion

// region checks
const loadLabelsToMerge = async (context: AuthContext, user: AuthUser, ids: string[]) => {
  if (getDraftContext(context, user)) {
    throw FunctionalError('Labels cannot be merged in a draft');
  }
  // A label may have no color, which BasicStoreObject doesn't allow: the loader can't be typed with BasicStoreEntityLabel
  const labels = await internalFindByIds(context, user, ids, { type: ENTITY_TYPE_LABEL }) as unknown as BasicStoreEntityLabel[];
  const uniqueLabels = [...new Map(labels.map((label) => [label.internal_id, label])).values()];
  if (labels.length !== new Set(ids).size || uniqueLabels.length !== labels.length) {
    throw FunctionalError('Cannot find all the labels to merge', { ids });
  }
  if (uniqueLabels.length < LABEL_MERGE_MIN_LABELS || uniqueLabels.length > LABEL_MERGE_MAX_LABELS) {
    throw FunctionalError(`A merge takes ${LABEL_MERGE_MIN_LABELS} to ${LABEL_MERGE_MAX_LABELS} labels`, { count: uniqueLabels.length });
  }
  return uniqueLabels;
};

const checkNoRunningLabelMerge = async (context: AuthContext) => {
  const [running] = await findRunningLabelMerges(context);
  if (running) {
    throw FunctionalError('A merge is in progress', { taskId: running.internal_id });
  }
};
// endregion

export const labelMergePreview = async (context: AuthContext, user: AuthUser, ids: string[]): Promise<LabelMergePreview> => {
  enforceEnableFeatureFlag(LABEL_MERGE_FEATURE_FLAG);
  const labels = await loadLabelsToMerge(context, user, ids);
  const counts = await countEntitiesByLabel(context, labels.map((label) => label.internal_id));
  const [target, ...sources] = rankLabelUsages(labels.map((label) => ({ label, entitiesCount: counts.get(label.internal_id) ?? 0 })));
  const relabelledCount = await countRelabelledEntities(target.label.internal_id, sources.map((usage) => usage.label.internal_id));
  return { target, sources, relabelledCount };
};

export const mergeLabels = async (context: AuthContext, user: AuthUser, ids: string[]) => {
  enforceEnableFeatureFlag(LABEL_MERGE_FEATURE_FLAG);
  const lock = await lockResources([LABEL_MERGE_CREATION_LOCK]);
  try {
    await checkNoRunningLabelMerge(context);
    const { target, sources } = await labelMergePreview(context, user, ids);
    const sourceValues = sources.map((usage) => usage.label.value).join(', ');
    return await createListTask(context, user, {
      description: `Merge labels ${sourceValues} into ${target.label.value}`,
      actions: [{ type: ACTION_TYPE_LABEL_MERGE, context: { values: sources.map((usage) => usage.label.internal_id) } }],
      ids: [target.label.internal_id],
      scope: BackgroundTaskScope.Settings,
    });
  } finally {
    await lock.unlock();
  }
};

// region execution
// What a merge keeps until its last pass is done, so that a run that stopped can finish it: its sources, even once
// deleted, and its event, built before anything changed so that it counts the re-labelled entities
interface PendingLabelMerge {
  sourceIds: string[];
  event: MergeEvent;
  published?: boolean;
}

const loadPendingLabelMerge = async (targetId: string) => {
  return await redisGetLabelMergePendingEvent(targetId) as PendingLabelMerge | null;
};

const publishPendingLabelMerge = async (context: AuthContext, user: AuthUser, targetId: string, pending: PendingLabelMerge) => {
  if (!pending.published) {
    await publishMergeEventToStream(context, user, pending.event);
    await redisSetLabelMergePendingEvent(targetId, { ...pending, published: true });
  }
};

const loadExistingLabels = async (context: AuthContext, ids: string[]) => {
  return ids.length > 0 ? storeLoadByIdsWithRefs(context, SYSTEM_USER, ids, { type: ENTITY_TYPE_LABEL }) : [];
};

// Merges the source labels into the target: their refs are moved in bulk, then they are deleted and the merge is published
// as one event. Replayable: a run that stopped goes on from where it was, and a merge already done changes nothing.
export const executeLabelMerge = async (
  context: AuthContext,
  user: AuthUser,
  targetId: string,
  sourceIds: string[],
  onProgress: (progress: BulkRefProgress) => Promise<void> = async () => {},
) => {
  // Also checked here: a task created before the flag was turned off must not run
  enforceEnableFeatureFlag(LABEL_MERGE_FEATURE_FLAG);
  const startTime = Date.now();
  let lock: { signal: AbortSignal; unlock: () => Promise<void> } | undefined;
  try {
    // Locks the labels themselves, not the entities that carry them: labelling an entity goes on during the merge.
    // A deleted source can't be locked, and doesn't need to be.
    const knownPending = await loadPendingLabelMerge(targetId);
    const existingIds = (await loadExistingLabels(context, [...new Set([...sourceIds, ...(knownPending?.sourceIds ?? [])])])).map((label) => label.internal_id);
    const currentLock = await lockResources([targetId, ...existingIds]);
    lock = currentLock;
    const initialTarget = await storeLoadByIdWithRefs<StoreObject>(context, SYSTEM_USER, targetId, { type: ENTITY_TYPE_LABEL });
    if (!initialTarget) {
      throw FunctionalError('Cannot find the label to keep', { targetId });
    }
    const target = initialTarget as unknown as BasicStoreEntityLabel;
    const bulkTarget = { id: target.internal_id, name: target.value };
    let pending = await loadPendingLabelMerge(targetId);
    let previousSourceIds: string[] = [];
    if (pending) {
      // Another merge into this label stopped and ran out of retries. While any label of it is still there, this
      // request must name exactly those: one left out would be merged and deleted although it was never named here,
      // and one added would be merged under the previous event, which does not name it either. Both are refused, and
      // that merge is run again first. Once they are all deleted the merge is done but for its last steps, which this
      // one finishes: its event is published before the new merge builds its own.
      const pendingSourceIds = pending.sourceIds;
      const previousLeft = await loadExistingLabels(context, pendingSourceIds);
      const leavesOneOut = previousLeft.some((label) => !sourceIds.includes(label.internal_id));
      const addsAnother = !sourceIds.every((id) => pendingSourceIds.includes(id));
      if (previousLeft.length > 0 && (leavesOneOut || addsAnother)) {
        throw FunctionalError('A previous merge into this label is not finished: merge its labels again first', {
          targetId,
          sourceIds: pendingSourceIds,
        });
      }
      if (previousLeft.length === 0 && !sourceIds.every((id) => pending?.sourceIds.includes(id))) {
        await publishPendingLabelMerge(context, user, targetId, pending);
        previousSourceIds = pending.sourceIds;
        pending = null;
      }
    }
    const allSourceIds = [...new Set([...sourceIds, ...(pending?.sourceIds ?? []), ...previousSourceIds])].filter((id) => id !== targetId);
    // The sources a previous run didn't delete yet
    const sources = await loadExistingLabels(context, allSourceIds);
    // The ids of the sources stay known: an import that names one of them finds the kept label
    const sourceStixIds = sources.flatMap((source) => [source.standard_id, ...(source.x_opencti_stix_ids ?? [])]);
    const stixIds = [...new Set([...(target.x_opencti_stix_ids ?? []), ...sourceStixIds])].filter((id) => id !== target.standard_id);
    const doc = { x_opencti_stix_ids: stixIds, updated_at: now() };
    if (sources.length > 0 && !pending) {
      // Built once, before any ref moves: a resumed run keeps the event of the whole merge, and its count
      const relabelledCount = await countRelabelledEntities(targetId, sources.map((source) => source.internal_id));
      const merged = Object.assign(structuredClone(initialTarget), doc);
      const event = await buildMergeEvent(user, initialTarget, merged, sources);
      event.message = `${event.message} (${relabelledCount} re-labelled ${relabelledCount === 1 ? 'entity' : 'entities'})`;
      pending = { sourceIds: allSourceIds, event };
      await redisSetLabelMergePendingEvent(targetId, pending);
    }
    await redirectRefsInBulk(context, RELATION_OBJECT_LABEL, allSourceIds, bulkTarget, onProgress, currentLock.signal);
    if (sources.length > 0) {
      currentLock.signal.throwIfAborted();
      await elReplace(context, target._index, target.internal_id, { doc });
      // Only the labels: a relation added to a source since the first pass stays, and the next pass redirects it
      await elDeleteInstances(context, sources);
      await redisAddDeletions(sources.map((source) => source.internal_id));
    }
    if (pending) {
      await publishPendingLabelMerge(context, user, targetId, pending);
    }
    // Refs added to a source since the first pass. The merge is forgotten only once this pass is done.
    await redirectRefsInBulk(context, RELATION_OBJECT_LABEL, allSourceIds, bulkTarget, undefined, currentLock.signal);
    await redisDeleteLabelMergePendingEvent(targetId);
    const mergedTarget = await storeLoadByIdWithRefs<StoreObject>(context, SYSTEM_USER, targetId, { type: ENTITY_TYPE_LABEL });
    await notify(BUS_TOPICS[ENTITY_TYPE_LABEL].EDIT_TOPIC, mergedTarget, user);
    logApp.info('[OPENCTI] Labels merged', { targetId, sourceIds: allSourceIds, duration: Date.now() - startTime });
    return mergedTarget;
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ participantIds: [targetId, ...sourceIds] });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }
};

// A merge of labels asked through the generic merge: a merge replayed from the stream of another platform, or an API call.
// Run as the same bulk merge, with the kept label it names. Returns undefined when the merge is not one of labels.
export const mergeAsLabelMerge = async (context: AuthContext, user: AuthUser, targetId: string, sourceIds: string[]) => {
  if (!isFeatureEnabled(LABEL_MERGE_FEATURE_FLAG)) {
    return undefined;
  }
  const [target] = await internalFindByIds(context, user, [targetId], { type: ENTITY_TYPE_LABEL }) as unknown as BasicStoreEntityLabel[];
  if (!target) {
    return undefined;
  }
  const requestedIds = [...new Set(sourceIds)];
  // Mapped by every id a label answers to: labels already merged into the target all resolve to it through their
  // former ids, so a merge replayed from another platform's stream finds them instead of failing on the count below
  const sourcesById = await internalFindByIdsMapped(context, user, requestedIds, { mapWithAllIds: true }) as unknown as Record<string, BasicStoreEntityLabel>;
  const sources = requestedIds.map((id) => sourcesById[id]).filter((source) => source !== undefined);
  // Nothing to merge, or not labels: the generic merge takes it, and says itself what it cannot read
  if (sources.length === 0 || sources.some((source) => source.entity_type !== ENTITY_TYPE_LABEL)) {
    return undefined;
  }
  // A label merge whose ids do not all resolve stops here, as the generic merge would, instead of merging the rest
  if (sources.length !== requestedIds.length) {
    throw FunctionalError('Cannot access all the labels to merge', { targetId, sourceIds: requestedIds });
  }
  if (getDraftContext(context, user)) {
    throw FunctionalError('Labels cannot be merged in a draft');
  }
  if (!isUserHasCapability(user, SETTINGS_SETLABELS)) {
    throw ForbiddenAccess('You are not allowed to merge labels.', { capability: SETTINGS_SETLABELS });
  }
  await checkLabelsNotMerging(context, [...new Set([target.internal_id, ...sources.map((source) => source.internal_id)])]);
  // A source already merged resolves to the target through its former id: the merge resumes with the others, if any
  const sourceInternalIds = [...new Set(sources.map((source) => source.internal_id))].filter((id) => id !== target.internal_id);
  return executeLabelMerge(context, user, target.internal_id, sourceInternalIds);
};
// endregion
