import { loadAssignees, loadCreators, loadParticipants } from '../../database/members';
import { findById as findWorkById, worksForDraft } from '../../domain/work';
import type { Resolvers, StixRefRelationshipAddInput } from '../../generated/graphql';
import { getAuthorizedMembers } from '../../utils/authorizedMembers';
import { hasPublishedWorkflowDefinition, initializeEntityWorkflow } from '../workflow/domain/workflow-domain';
import { FunctionalError } from '../../config/errors';
import { SYSTEM_USER } from '../../utils/access';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from './draftWorkspace-types';
import {
  addDraftWorkspace,
  deleteDraftWorkspace,
  draftWorkspaceAddRelation,
  draftWorkspaceDeleteRelation,
  draftWorkspaceEditAuthorizedMembers,
  draftWorkspaceEditContext,
  draftWorkspaceEditField,
  draftWorkspacesDistribution,
  draftWorkspacesNumber,
  draftWorkspacesTimeSeries,
  findById,
  findDraftWorkspacePaginated,
  findDraftWorkspaceRestrictedPaginated,
  getCurrentUserAccessRight,
  getEntityContainerRefs,
  getEntityFields,
  getEntityRelations,
  getObjectsCount,
  getProcessingCount,
  listDraftObjects,
  listDraftRelations,
  listDraftSightingRelations,
  listDraftContainerObjects,
  resolveIdRepresentatives,
  validateDraftWorkspace,
} from './draftWorkspace-domain';
import { loadThroughDenormalized } from '../../resolvers/stix';
import { INPUT_CREATED_BY } from '../../schema/general';

const draftWorkspaceResolvers: Resolvers = {
  Query: {
    draftWorkspace: (_, { id }, context) => findById(context, context.user, id),
    draftWorkspaces: (_, args, context) => findDraftWorkspacePaginated(context, context.user, args),
    draftWorkspacesRestricted: (_, args, context) => findDraftWorkspaceRestrictedPaginated(context, context.user, args),
    draftWorkspaceEntities: (_, args, context) => listDraftObjects(context, context.user, args),
    draftWorkspaceRelationships: async (_, args, context) => {
      context.changeDraftContext(args.draftId);
      return listDraftRelations(context, context.user, args);
    },
    draftWorkspaceSightingRelationships: async (_, args, context) => {
      context.changeDraftContext(args.draftId);
      return listDraftSightingRelations(context, context.user, args);
    },
    draftWorkspaceContainerObjects: (_, args, context) => listDraftContainerObjects(context, context.user, args),
    draftWorkspaceResolveIds: (_, args, context) => resolveIdRepresentatives(context, context.user, args),
    draftWorkspaceEntityFields: (_, args, context) => getEntityFields(context, context.user, args),
    draftWorkspaceEntityRelations: (_, args, context) => getEntityRelations(context, context.user, args),
    draftWorkspaceEntityContainerRefs: (_, args, context) => getEntityContainerRefs(context, context.user, args),
    draftWorkspacesNumber: (_, args, context) => draftWorkspacesNumber(context, context.user, args),
    draftWorkspacesTimeSeries: (_, args, context) => draftWorkspacesTimeSeries(context, context.user, args),
    draftWorkspacesDistribution: (_, args, context) => draftWorkspacesDistribution(context, context.user, args),
  },
  DraftWorkspace: {
    creators: async (draft, _, context) => loadCreators(context, context.user, draft),
    objectsCount: (draft, _, context) => getObjectsCount(context, context.user, draft),
    processingCount: (draft, _, context) => getProcessingCount(context, context.user, draft),
    works: (draft, args, context) => {
      return worksForDraft(context, context.user, draft.id, args) as unknown as any;
    },
    validationWork: (draft, _, context) => (draft.validation_work_id ? findWorkById(context, context.user, draft.validation_work_id) as any : null),
    authorizedMembers: (workspace, _, context) => getAuthorizedMembers(context, context.user, workspace),
    currentUserAccessRight: (workspace, _, context) => getCurrentUserAccessRight(context.user, workspace),
    objectParticipant: async (workspace, _, context) => loadParticipants(context, context.user, workspace),
    objectAssignee: async (workspace, _, context) => loadAssignees(context, context.user, workspace),
    createdBy: (rel, _, context) => loadThroughDenormalized(context, context.user, rel, INPUT_CREATED_BY),
  },
  Mutation: {
    draftWorkspaceAdd: async (_, { input }, context) => {
      const draft = await addDraftWorkspace(context, context.user, input);
      await initializeEntityWorkflow(context, context.user, draft);
      return draft;
    },
    draftWorkspaceEdit: (_, { id }, context): any => ({
      relationAdd: ({ input }: { input: StixRefRelationshipAddInput }) => draftWorkspaceAddRelation(context, context.user, id, input),
      relationDelete: (
        { toId, relationship_type: relationshipType }: { toId: string; relationship_type: string },
      ) => draftWorkspaceDeleteRelation(context, context.user, id, toId, relationshipType),
    }),
    draftWorkspaceFieldPatch: (_, { id, input }, context) => draftWorkspaceEditField(context, context.user, id, input),
    draftWorkspaceEditAuthorizedMembers: (_, { id, input }, context) => {
      return draftWorkspaceEditAuthorizedMembers(context, context.user, id, input);
    },
    draftWorkspaceValidate: async (_, { id }, context) => {
      // A published draft workflow owns publication (its validateDraft action calls validateDraftWorkspace directly).
      // Checked as SYSTEM_USER so a read-rights change can never turn it into "no workflow".
      if (await hasPublishedWorkflowDefinition(context, SYSTEM_USER, ENTITY_TYPE_DRAFT_WORKSPACE)) {
        throw FunctionalError('This draft must be approved through the draft workflow', { draftId: id });
      }
      return validateDraftWorkspace(context, context.user, id);
    },
    draftWorkspaceDelete: (_, { id }, context) => {
      return deleteDraftWorkspace(context, context.user, id);
    },
    draftWorkspaceContextPatch: (_, { id, input }, context) => {
      return draftWorkspaceEditContext(context, context.user, id, input);
    },
  },
};

export default draftWorkspaceResolvers;
