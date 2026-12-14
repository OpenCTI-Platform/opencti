import type { Resolvers } from '../../generated/graphql';
import { addDataTableView, deleteDataTableView, fieldPatchDataTableView, findDataTableView } from './dataTableView-domain';

const dataTableViewResolver: Resolvers = {
  Query: {
    dataTableView: (_, { id }, context) => findDataTableView(context, context.user, id),
  },
  DataTableView: {
    creator_id: (dataTableView) => {
      const { creator_id } = dataTableView;
      return Array.isArray(creator_id) ? creator_id[0] : creator_id;
    },
  },
  Mutation: {
    dataTableViewAdd: (_, { input }, context) => addDataTableView(context, context.user, input),
    dataTableViewDelete: (_, { id }, context) => deleteDataTableView(context, context.user, id),
    dataTableViewFieldPatch: (_, args, context) => fieldPatchDataTableView(context, context.user, args),
  },
};

export default dataTableViewResolver;
