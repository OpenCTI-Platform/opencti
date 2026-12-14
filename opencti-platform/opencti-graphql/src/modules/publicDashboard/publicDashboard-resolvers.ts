import type { EditUserContext, Resolvers } from '../../generated/graphql';
import type { AuthContext, AuthUser } from '../../types/user';
import { ForbiddenAccess } from '../../config/errors';
import {
  addPublicDashboard,
  canReadPrivateFields,
  findPublicDashboardPaginated,
  findById,
  getAllowedMarkings,
  getEnabledPublicDashboardByUriKey,
  publicBookmarks,
  publicDashboardDelete,
  publicDashboardEditField,
  publicStixCoreObjectsPaginated,
  publicStixCoreObjectsDistribution,
  publicStixCoreObjectsMultiTimeSeries,
  publicStixCoreObjectsNumber,
  publicStixCoreObjectsTimeSeriesBreakdown,
  publicStixRelationships,
  publicStixRelationshipsDistribution,
  publicStixRelationshipsMultiTimeSeries,
  publicStixRelationshipsNumber,
  publicStixRelationshipsTimeSeriesBreakdown,
} from './publicDashboard-domain';
import { findById as findWorkspaceById } from '../workspace/workspace-domain';
import { loadCreator } from '../../database/members';
import { getServedPublicManifest } from './publicDashboard-utils';

// Private fields: resolved only for a caller with access to the backing workspace.
// A field that cannot be null is refused, as @auth does, the others resolve to null.
type PublicDashboardParent = Parameters<typeof canReadPrivateFields>[1];
type PrivateResolve<P, R> = (publicDashboard: P, context: AuthContext, user: AuthUser) => R | Promise<R>;
const isAllowed = async (publicDashboard: PublicDashboardParent, context: AuthContext) => {
  return !!context.user && await canReadPrivateFields(context, publicDashboard);
};
const privateField = <P extends PublicDashboardParent, R>(resolve: PrivateResolve<P, R>) => {
  return async (publicDashboard: P, _: unknown, context: AuthContext): Promise<R | null> => {
    return await isAllowed(publicDashboard, context) ? resolve(publicDashboard, context, context.user as AuthUser) : null;
  };
};
const requiredPrivateField = <P extends PublicDashboardParent, R>(resolve: PrivateResolve<P, R>) => {
  return async (publicDashboard: P, _: unknown, context: AuthContext): Promise<R> => {
    if (!await isAllowed(publicDashboard, context)) {
      throw ForbiddenAccess();
    }
    return resolve(publicDashboard, context, context.user as AuthUser);
  };
};

const publicDashboardResolvers: Resolvers = {
  Query: {
    publicDashboard: (_, { id }, context) => findById(context, context.user, id),
    publicDashboards: (_, args, context) => findPublicDashboardPaginated(context, context.user, args),
    publicDashboardByUriKey: (_, { uri_key }, context) => getEnabledPublicDashboardByUriKey(context, uri_key),
    publicStixCoreObjectsNumber: (_, args, context) => publicStixCoreObjectsNumber(context, args),
    publicStixCoreObjectsMultiTimeSeries: (_, args, context) => publicStixCoreObjectsMultiTimeSeries(context, args),
    publicStixCoreObjectsTimeSeriesBreakdown: (_, args, context) => publicStixCoreObjectsTimeSeriesBreakdown(context, args),
    publicStixRelationshipsMultiTimeSeries: (_, args, context) => publicStixRelationshipsMultiTimeSeries(context, args),
    publicStixRelationshipsTimeSeriesBreakdown: (_, args, context) => publicStixRelationshipsTimeSeriesBreakdown(context, args),
    publicStixRelationshipsNumber: (_, args, context) => publicStixRelationshipsNumber(context, args),
    publicStixCoreObjectsDistribution: (_, args, context) => publicStixCoreObjectsDistribution(context, args),
    publicStixRelationshipsDistribution: (_, args, context) => publicStixRelationshipsDistribution(context, args),
    publicBookmarks: (_, args, context) => publicBookmarks(context, args),
    publicStixCoreObjects: (_, args, context) => publicStixCoreObjectsPaginated(context, args),
    publicStixRelationships: (_, args, context) => publicStixRelationships(context, args),
  },
  PublicDashboard: {
    public_manifest: (publicDashboard) => getServedPublicManifest(publicDashboard),
    // false while DASHBOARD_COLORS is off (@ff soft fail)
    dashboard_colors_enabled: () => true,
    private_manifest: privateField((publicDashboard) => publicDashboard.private_manifest),
    allowed_markings_ids: privateField((publicDashboard) => publicDashboard.allowed_markings_ids),
    allowed_markings: privateField((publicDashboard, context, user) => getAllowedMarkings(context, user, publicDashboard)),
    owner: privateField((publicDashboard, context, user) => loadCreator(context, user, publicDashboard.user_id)),
    user_id: requiredPrivateField((publicDashboard) => publicDashboard.user_id),
    dashboard_id: requiredPrivateField((publicDashboard) => publicDashboard.dashboard_id),
    dashboard: requiredPrivateField((publicDashboard, context, user) => findWorkspaceById(context, user, publicDashboard.dashboard_id)),
    created_at: privateField((publicDashboard) => publicDashboard.created_at),
    updated_at: privateField((publicDashboard) => publicDashboard.updated_at),
    editContext: privateField((publicDashboard) => (publicDashboard as { editContext?: EditUserContext[] }).editContext),
  },
  Mutation: {
    publicDashboardAdd: (_, { input }, context) => {
      return addPublicDashboard(context, context.user, input);
    },
    publicDashboardDelete: (_, { id }, context) => {
      return publicDashboardDelete(context, context.user, id);
    },
    publicDashboardFieldPatch: (_, { id, input }, context) => {
      return publicDashboardEditField(context, context.user, id, input);
    },
  },
};

export default publicDashboardResolvers;
