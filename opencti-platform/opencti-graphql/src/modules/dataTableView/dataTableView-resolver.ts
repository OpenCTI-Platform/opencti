import type { Resolvers } from '../../generated/graphql';
import {
  addDataTableView,
  deleteDataTableView,
  fieldPatchDataTableView,
  findDataTableView,
  findDataTableViewPaginated,
  getCurrentUserAccessRight,
  dataTableViewEditAuthorizedMembers,
} from './dataTableView-domain';
import { getAuthorizedMembers } from '../../utils/authorizedMembers';
import { findDataTableAttributes, findDataTableAttributeValues, getDataTableAttributeValue, loadDataTableAttributeRefs } from './dataTableView-attributes';

const dataTableViewResolver: Resolvers = {
  Query: {
    dataTableView: (_, { id }, context) => findDataTableView(context, context.user, id),
    dataTableViews: (_, args, context) => findDataTableViewPaginated(context, context.user, args),
    dataTableAttributes: (_, { entityType }, context) => findDataTableAttributes(context, context.user, entityType),
    dataTableAttributeValues: (_, { ids, attributes }, context) => findDataTableAttributeValues(context, context.user, ids, attributes),
  },
  DataTableAttributeValue: {
    value: (source) => getDataTableAttributeValue(source),
    refs: (source, _, context) => loadDataTableAttributeRefs(context, context.user, source),
  },
  DataTableView: {
    creator_id: (dataTableView) => {
      const { creator_id } = dataTableView;
      return Array.isArray(creator_id) ? creator_id[0] : creator_id;
    },
    authorizedMembers: (dataTableView, _, context) => getAuthorizedMembers(context, context.user, dataTableView),
    currentUserAccessRight: (dataTableView, _, context) => getCurrentUserAccessRight(context.user, dataTableView),
  },
  Mutation: {
    dataTableViewAdd: (_, { input }, context) => addDataTableView(context, context.user, input),
    dataTableViewDelete: (_, { id }, context) => deleteDataTableView(context, context.user, id),
    dataTableViewFieldPatch: (_, args, context) => fieldPatchDataTableView(context, context.user, args),
    dataTableViewEditAuthorizedMembers: (_, { id, input }, context) => dataTableViewEditAuthorizedMembers(context, context.user, id, input),
  },
};

export default dataTableViewResolver;
