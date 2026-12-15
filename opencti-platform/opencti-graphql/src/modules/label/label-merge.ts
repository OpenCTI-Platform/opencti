// Merge of labels: checked here, then run in a background task by the task manager.
// The backend picks the kept label, never the client: the most used one, the oldest on a tie.
// Entry points are gated by LABEL_MERGE_FEATURE_FLAG.
import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreEntity } from '../../types/store';
import type { BasicStoreEntityLabel } from './label-types';
import { LABEL_MERGE_FEATURE_FLAG } from '../../config/conf';
import { FunctionalError } from '../../config/errors';
import { enforceEnableFeatureFlag, SYSTEM_USER } from '../../utils/access';
import { getDraftContext } from '../../utils/draftContext';
import { fullEntitiesList, internalFindByIds } from '../../database/middleware-loader';
import { elRawCount, elRawSearch } from '../../database/engine';
import { READ_DATA_INDICES } from '../../database/utils';
import { lockResources } from '../../lock/master-lock';
import { buildRefRelationSearchKey } from '../../schema/general';
import { ENTITY_TYPE_LABEL } from '../../schema/stixMetaObject';
import { ENTITY_TYPE_BACKGROUND_TASK } from '../../schema/internalObject';
import { RELATION_OBJECT_LABEL } from '../../schema/stixRefRelationship';
import { BackgroundTaskScope } from '../../generated/graphql';
import { ACTION_TYPE_LABEL_MERGE, createListTask } from '../../domain/backgroundTask-common';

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

// The task of the running label merge, if any. A task that ends, failed included, is completed: the labels are free again.
export const findRunningLabelMerge = async (context: AuthContext) => {
  const filters = { mode: 'and', filters: [{ key: ['completed'], values: [false] }], filterGroups: [] };
  const tasks = await fullEntitiesList<BasicStoreEntity>(context, SYSTEM_USER, [ENTITY_TYPE_BACKGROUND_TASK], { filters, noFiltersChecking: true } as any);
  return tasks.find((task: any) => (task.actions ?? []).some((action: any) => action.type === ACTION_TYPE_LABEL_MERGE));
};

const checkNoRunningLabelMerge = async (context: AuthContext) => {
  const running = await findRunningLabelMerge(context);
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
