// While a label merge runs, its labels are neither edited, deleted nor merged again: the merge moves their refs and then
// deletes the merged ones. Kept apart from label-merge.ts, without its dependencies, so the middleware can call it.
import type { AuthContext } from '../../types/user';
import type { BasicStoreEntity } from '../../types/store';
import { isFeatureEnabled, LABEL_MERGE_FEATURE_FLAG } from '../../config/conf';
import { FunctionalError } from '../../config/errors';
import { SYSTEM_USER } from '../../utils/access';
import { fullEntitiesList } from '../../database/middleware-loader';
import { ENTITY_TYPE_BACKGROUND_TASK } from '../../schema/internalObject';

// Merge of labels, run by the task manager itself: the task's id is the kept label, its values the merged ones
export const ACTION_TYPE_LABEL_MERGE = 'LABEL_MERGE';

// The tasks of the running label merges: one, plus the task that resumes it after an error. A task that ends, failed
// included, is completed: its labels are free again.
export const findRunningLabelMerges = async (context: AuthContext) => {
  const filters = { mode: 'and', filters: [{ key: ['completed'], values: [false] }], filterGroups: [] };
  const tasks = await fullEntitiesList<BasicStoreEntity>(context, SYSTEM_USER, [ENTITY_TYPE_BACKGROUND_TASK], { filters, noFiltersChecking: true } as any);
  return tasks.filter((task: any) => (task.actions ?? []).some((action: any) => action.type === ACTION_TYPE_LABEL_MERGE));
};

export const checkLabelsNotMerging = async (context: AuthContext, labelIds: string[]) => {
  if (!isFeatureEnabled(LABEL_MERGE_FEATURE_FLAG) || labelIds.length === 0) {
    return;
  }
  const running = await findRunningLabelMerges(context);
  const merging = running.find((task: any) => {
    const taskLabelIds = [...(task.task_ids ?? []), ...(task.actions ?? []).flatMap((action: any) => action.context?.values ?? [])];
    return labelIds.some((id) => taskLabelIds.includes(id));
  });
  if (merging) {
    throw FunctionalError('A merge is in progress', { taskId: merging.internal_id, labelIds });
  }
};
