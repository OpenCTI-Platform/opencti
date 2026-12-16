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
import { internalFindByIds } from '../../database/middleware-loader';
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
  });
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
// The event of a merge, kept with its sources until it is published
interface PendingLabelMerge {
  sourceIds: string[];
  event: MergeEvent;
}

const publishPendingLabelMergeEvent = async (context: AuthContext, user: AuthUser, targetId: string) => {
  const pending = await redisGetLabelMergePendingEvent(targetId) as PendingLabelMerge | null;
  if (pending) {
    await publishMergeEventToStream(context, user, pending.event);
    await redisDeleteLabelMergePendingEvent(targetId);
  }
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
    // Locks the labels themselves, not the entities that carry them: labelling an entity goes on during the merge
    const currentLock = await lockResources([targetId, ...sourceIds]);
    lock = currentLock;
    const initialTarget = await storeLoadByIdWithRefs<StoreObject>(context, SYSTEM_USER, targetId, { type: ENTITY_TYPE_LABEL });
    if (!initialTarget) {
      throw FunctionalError('Cannot find the label to keep', { targetId });
    }
    const target = initialTarget as unknown as BasicStoreEntityLabel;
    const bulkTarget = { id: target.internal_id, name: target.value };
    // The sources a previous run didn't delete yet
    const sources = await storeLoadByIdsWithRefs(context, SYSTEM_USER, sourceIds, { type: ENTITY_TYPE_LABEL });
    await redirectRefsInBulk(context, RELATION_OBJECT_LABEL, sourceIds, bulkTarget, onProgress);
    if (sources.length > 0) {
      currentLock.signal.throwIfAborted();
      // The ids of the sources stay known: an import that names one of them finds the kept label
      const sourceStixIds = sources.flatMap((source) => [source.standard_id, ...(source.x_opencti_stix_ids ?? [])]);
      const stixIds = [...new Set([...(target.x_opencti_stix_ids ?? []), ...sourceStixIds])].filter((id) => id !== target.standard_id);
      const doc = { x_opencti_stix_ids: stixIds, updated_at: now() };
      // Built once, before the first source is deleted: a resumed run keeps the event of the whole merge.
      // An event left by another merge into this label, whose retries ran out, is published first.
      const pending = await redisGetLabelMergePendingEvent(targetId) as PendingLabelMerge | null;
      const isSameMerge = pending && sources.every((source) => pending.sourceIds.includes(source.internal_id));
      if (pending && !isSameMerge) {
        await publishPendingLabelMergeEvent(context, user, targetId);
      }
      if (!isSameMerge) {
        const merged = Object.assign(structuredClone(initialTarget), doc);
        const event = await buildMergeEvent(user, initialTarget, merged, sources);
        await redisSetLabelMergePendingEvent(targetId, { sourceIds: sources.map((source) => source.internal_id), event });
      }
      await elReplace(context, target._index, target.internal_id, { doc });
      // Only the labels: a relation added to a source since the first pass stays, and the next pass redirects it
      await elDeleteInstances(context, sources);
      await redisAddDeletions(sources.map((source) => source.internal_id));
    }
    await publishPendingLabelMergeEvent(context, user, targetId);
    // Refs added to a source since the first pass
    await redirectRefsInBulk(context, RELATION_OBJECT_LABEL, sourceIds, bulkTarget);
    const mergedTarget = await storeLoadByIdWithRefs<StoreObject>(context, SYSTEM_USER, targetId, { type: ENTITY_TYPE_LABEL });
    await notify(BUS_TOPICS[ENTITY_TYPE_LABEL].EDIT_TOPIC, mergedTarget, user);
    logApp.info('[OPENCTI] Labels merged', { targetId, sourceIds, duration: Date.now() - startTime });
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
  const sources = await internalFindByIds(context, user, sourceIds) as unknown as BasicStoreEntityLabel[];
  if (sources.some((source) => source.entity_type !== ENTITY_TYPE_LABEL)) {
    return undefined;
  }
  if (getDraftContext(context, user)) {
    throw FunctionalError('Labels cannot be merged in a draft');
  }
  if (!isUserHasCapability(user, SETTINGS_SETLABELS)) {
    throw ForbiddenAccess('You are not allowed to merge labels.', { capability: SETTINGS_SETLABELS });
  }
  await checkLabelsNotMerging(context, [target.internal_id, ...sources.map((source) => source.internal_id)]);
  // A source already merged resolves to the target through its former id: the merge resumes with the others, if any
  const sourceInternalIds = [...new Set(sources.map((source) => source.internal_id))].filter((id) => id !== target.internal_id);
  return executeLabelMerge(context, user, target.internal_id, sourceInternalIds);
};
// endregion
