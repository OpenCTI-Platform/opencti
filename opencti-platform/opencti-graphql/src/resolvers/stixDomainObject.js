import { BUS_TOPICS } from '../config/conf';
import {
  addStixDomainObject,
  findById,
  findStixDomainObjectPaginated,
  stixDomainObjectAddRelation,
  stixDomainObjectAvatar,
  stixDomainObjectCleanContext,
  stixDomainObjectDelete,
  stixDomainObjectDeleteRelation,
  stixDomainObjectEditAuthorizedMembers,
  stixDomainObjectEditContext,
  stixDomainObjectEditField,
  stixDomainObjectExportAsk,
  stixDomainObjectFileEdit,
  stixDomainObjectPirInformation,
  stixDomainObjectsDelete,
  stixDomainObjectsDistributionByEntity,
  stixDomainObjectsExportAsk,
  stixDomainObjectsNumber,
  stixDomainObjectsTimeSeries,
  stixDomainObjectsTimeSeriesByAuthor,
  getFilesFromTemplate,
  getFintelTemplates,
  stixDomainObjectsExportFiles,
} from '../domain/stixDomainObject';
import { findById as findStatusById, findByType } from '../domain/status';
import { subscribeToInstanceEvents } from '../graphql/subscriptionWrapper';
import { ABSTRACT_STIX_DOMAIN_OBJECT, INPUT_ASSIGNEE, INPUT_PARTICIPANT } from '../schema/general';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { stixDomainObjectOptions as StixDomainObjectsOptions } from '../schema/stixDomainObjectOptions';
import { stixCoreObjectExportPush, stixCoreObjectImportPush, stixCoreObjectImportPushRef, stixCoreObjectsExportPush } from '../domain/stixCoreObject';
import { loadAssignees, loadCreator, loadParticipants } from '../database/members';
import {
  stixDomainObjectChangeType,
  stixDomainObjectChangeTypePreview,
  stixDomainObjectChangeTypePreviewRelations,
  stixDomainObjectChangeTypeTargets,
  stixDomainObjectsMergePreview,
  stixDomainObjectStopRedirect,
  listAbsorbedEntities,
  typeChangePreviewGroupRelations,
} from '../domain/change-type';

const stixDomainObjectResolvers = {
  Query: {
    stixDomainObject: (_, { id }, context) => findById(context, context.user, id),
    stixDomainObjects: (_, args, context) => findStixDomainObjectPaginated(context, context.user, args),
    stixDomainObjectsTimeSeries: (_, args, context) => {
      if (args.authorId && args.authorId.length > 0) {
        return stixDomainObjectsTimeSeriesByAuthor(context, context.user, args);
      }
      return stixDomainObjectsTimeSeries(context, context.user, args);
    },
    stixDomainObjectsNumber: (_, args, context) => stixDomainObjectsNumber(context, context.user, args),
    stixDomainObjectsDistribution: (_, args, context) => {
      if (args.objectId && args.objectId.length > 0) {
        return stixDomainObjectsDistributionByEntity(context, context.user, args);
      }
      return [];
    },
    stixDomainObjectsExportFiles: (_, { exportContext, first }, context) => stixDomainObjectsExportFiles(context, context.user, exportContext, { first }),
    stixDomainObjectChangeTypeTargets: (_, { entityType }) => stixDomainObjectChangeTypeTargets(entityType),
    stixDomainObjectChangeTypePreview: (_, { id, newType }, context) => stixDomainObjectChangeTypePreview(context, context.user, id, newType),
    stixDomainObjectChangeTypePreviewRelations: (_, { id, relationshipType, side, otherType, otherId, excludedId, first, after }, context) => {
      return stixDomainObjectChangeTypePreviewRelations(context, context.user, id, { relationshipType, side, otherType, otherId, excludedId }, { first, after });
    },
    stixDomainObjectsMergePreview: (_, { survivorId, sourceId }, context) => stixDomainObjectsMergePreview(context, context.user, survivorId, sourceId),
  },
  TypeChangePreviewRelationGroup: {
    relations: (group, args, context) => typeChangePreviewGroupRelations(context, context.user, group, args),
  },
  StixDomainObjectsOrdering: StixDomainObjectsOptions.StixDomainObjectsOrdering,
  StixDomainObject: {
    __resolveType(obj) {
      if (obj.entity_type) {
        return obj.entity_type.replace(/(?:^|-)(\w)/g, (matches, letter) => letter.toUpperCase());
      }
      return 'Unknown';
    },
    avatar: (stixDomainObject) => stixDomainObjectAvatar(stixDomainObject),
    status: (stixDomainObject, _, context) => (stixDomainObject.x_opencti_workflow_id ? findStatusById(context, context.user, stixDomainObject.x_opencti_workflow_id) : null),
    objectAssignee: async (stixDomainObject, _, context) => {
      // The API declares the field on every domain object, the DB schema only on those that can be assigned (not a Note, for instance)
      if (!schemaRelationsRefDefinition.getRelationRef(stixDomainObject.entity_type, INPUT_ASSIGNEE)) return [];
      return loadAssignees(context, context.user, stixDomainObject);
    },
    objectParticipant: async (stixDomainObject, _, context) => {
      // Same API/schema misalignment as objectAssignee: only some entity types (Feedback, for instance, is not one) carry the participant ref
      if (!schemaRelationsRefDefinition.getRelationRef(stixDomainObject.entity_type, INPUT_PARTICIPANT)) return [];
      return loadParticipants(context, context.user, stixDomainObject);
    },
    workflowEnabled: async (stixDomainObject, _, context) => {
      const statusesType = await findByType(context, context.user, stixDomainObject.entity_type);
      return statusesType.length > 0;
    },
    pirInformation: (stixDomainObject, { pirId }, context) => stixDomainObjectPirInformation(context, context.user, stixDomainObject, pirId),
    filesFromTemplate: (stixDomainObject, { first, prefixMimeType }, context) => getFilesFromTemplate(context, context.user, stixDomainObject, { first, prefixMimeType }),
    fintelTemplates: (stixDomainObject, _, context) => getFintelTemplates(context, context.user, stixDomainObject),
    customFieldValues: (stixDomainObject) => stixDomainObject.custom_field_values ?? [],
    absorbedEntities: (stixDomainObject) => listAbsorbedEntities(stixDomainObject),
  },
  AbsorbedEntity: {
    merged_by: (absorbed, _, context) => loadCreator(context, context.user, absorbed.user_id),
  },
  Mutation: {
    stixDomainObjectEdit: (_, { id }, context) => ({
      delete: () => stixDomainObjectDelete(context, context.user, id, ABSTRACT_STIX_DOMAIN_OBJECT),
      changeType: ({ newType, mergeInto }) => stixDomainObjectChangeType(context, context.user, id, newType, mergeInto),
      stopRedirect: ({ absorbedId }) => stixDomainObjectStopRedirect(context, context.user, id, absorbedId),
      fieldPatch: ({ input, commitMessage, references }) => stixDomainObjectEditField(context, context.user, id, input, { commitMessage, references }),
      contextPatch: ({ input }) => stixDomainObjectEditContext(context, context.user, id, input),
      contextClean: () => stixDomainObjectCleanContext(context, context.user, id),
      relationAdd: ({ input }) => stixDomainObjectAddRelation(context, context.user, id, input),
      relationDelete: ({ toId, relationship_type: relationshipType }) => stixDomainObjectDeleteRelation(context, context.user, id, toId, relationshipType),
      editAuthorizedMembers: ({ input }) => stixDomainObjectEditAuthorizedMembers(context, context.user, id, input),
      importPush: (args) => stixCoreObjectImportPush(context, context.user, id, args.file, args),
      importPushRef: (args) => stixCoreObjectImportPushRef(context, context.user, id, args.fileRef),
      exportAsk: ({ input }) => stixDomainObjectExportAsk(context, context.user, id, input),
      exportPush: (args) => stixCoreObjectExportPush(context, context.user, id, args),
      stixDomainObjectFileEdit: ({ input }) => stixDomainObjectFileEdit(context, context.user, id, input),
    }),
    stixDomainObjectsDelete: (_, { id }, context) => stixDomainObjectsDelete(context, context.user, id),
    stixDomainObjectAdd: (_, { input }, context) => addStixDomainObject(context, context.user, input),
    stixDomainObjectsExportAsk: (_, args, context) => stixDomainObjectsExportAsk(context, context.user, args),
    stixDomainObjectsExportPush: (_, { entity_id, entity_type, file, file_markings, listFilters }, context) => {
      return stixCoreObjectsExportPush(context, context.user, entity_id, entity_type, file, file_markings, listFilters);
    },
  },
  Subscription: {
    stixDomainObject: {
      resolve: /* v8 ignore next */ (payload) => payload.instance,
      subscribe: /* v8 ignore next */ (_, { id }, context) => {
        const preFn = () => stixDomainObjectEditContext(context, context.user, id);
        const cleanFn = () => stixDomainObjectCleanContext(context, context.user, id);
        const bus = BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT];
        return subscribeToInstanceEvents(_, context, id, [bus.EDIT_TOPIC], { type: ABSTRACT_STIX_DOMAIN_OBJECT, preFn, cleanFn });
      },
    },
  },
};

export default stixDomainObjectResolvers;
