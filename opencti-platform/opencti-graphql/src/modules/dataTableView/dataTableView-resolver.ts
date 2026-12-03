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
import { findDataTableAttributeNames, findDataTableAttributeValues, getCustomFieldValue } from './dataTableView-attributes';
import { loadAssignees, loadCreators, loadParticipants } from '../../database/members';
import { loadThroughDenormalized } from '../../resolvers/stix';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import type { BasicStoreBase, BasicStoreEntity } from '../../types/store';

const dataTableViewResolver: Resolvers = {
  Query: {
    dataTableView: (_, { id }, context) => findDataTableView(context, context.user, id),
    dataTableViews: (_, args, context) => findDataTableViewPaginated(context, context.user, args),
    dataTableAttributes: (_, { entityType }, context) => findDataTableAttributeNames(context, context.user, entityType),
    dataTableAttributeValues: (_, { ids, attributes }, context) => findDataTableAttributeValues(context, context.user, ids, attributes),
  },
  DataTableAttributeValue: {
    value: ({ element, attribute }) => {
      if (attribute.ref || attribute.members) return null;
      if (attribute.customField) return getCustomFieldValue(element, attribute.name);
      return (element as unknown as Record<string, unknown>)[attribute.name] ?? null;
    },
    // Resolved as the fields of the API: batched, restricted when the user cannot see the object,
    // hidden when the user cannot see the field, users filtered by organization.
    refs: async ({ element, attribute }, _, context) => {
      if (!attribute.ref && !attribute.members) return null;
      const entity = element as BasicStoreEntity;
      let loaded: unknown;
      if (attribute.members === 'creators') loaded = await loadCreators(context, context.user, entity);
      else if (attribute.members === 'assignees') loaded = await loadAssignees(context, context.user, entity);
      else if (attribute.members === 'participants') loaded = await loadParticipants(context, context.user, entity);
      else loaded = await loadThroughDenormalized(context, context.user, element, attribute.name);
      const refs = ((Array.isArray(loaded) ? loaded : [loaded]) as (BasicStoreBase | undefined)[]).filter((ref) => !!ref) as BasicStoreBase[];
      return refs.map((ref) => {
        const { color, x_opencti_color } = ref as unknown as { color?: string; x_opencti_color?: string };
        return { ref_id: ref.id, entity_type: ref.entity_type, name: extractEntityRepresentativeName(ref), color: color ?? x_opencti_color ?? null };
      });
    },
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
