import { checkApiFilterGroupString } from '../utils/filtering/filtering-utils';
import { deleteTask, createQueryTask, findBackgroundTaskPaginated, findById } from '../domain/backgroundTask';
import { createListTask, rejectChangeTypeAction, rejectLabelMergeAction } from '../domain/backgroundTask-common';
import { ENTITY_TYPE_WORK } from '../schema/internalObject';
import { loadCreator } from '../database/members';

const taskResolvers = {
  Query: {
    backgroundTask: (_, { id }, context) => findById(context, context.user, id),
    backgroundTasks: (_, args, context) => findBackgroundTaskPaginated(context, context.user, args),
  },
  Mutation: {
    listTaskAdd: (_, { input }, context) => {
      rejectChangeTypeAction(input);
      rejectLabelMergeAction(input);
      return createListTask(context, context.user, input);
    },
    queryTaskAdd: (_, { input }, context) => {
      rejectChangeTypeAction(input);
      rejectLabelMergeAction(input);
      checkApiFilterGroupString(context.user, input.filters);
      return createQueryTask(context, context.user, input);
    },
    deleteBackgroundTask: (_, { id }, context) => deleteTask(context, context.user, id),
  },
  BackgroundTask: {
    __resolveType(obj) {
      if (obj.type === 'QUERY') return 'QueryTask';
      if (obj.type === 'LIST') return 'ListTask';
      if (obj.type === 'RULE') return 'RuleTask';
      /* v8 ignore next */
      return 'Unknown';
    },
    initiator: (task, _, context) => loadCreator(context, context.user, task.initiator_id),
    work: (task, _, context) => {
      return task.work_id ? context.batch.idsBatchLoader.load({ id: task.work_id, type: ENTITY_TYPE_WORK }) : undefined;
    },
  },
};

export default taskResolvers;
