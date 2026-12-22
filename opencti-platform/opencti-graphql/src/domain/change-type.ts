// Change of type of an entity in place (opencti#3571): checked here, then run in a background task by the task manager.
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreEntity } from '../types/store';
import { CROSS_TYPE_MERGE_FEATURE_FLAG } from '../config/conf';
import { enforceEnableFeatureFlag } from '../utils/access';
import { FunctionalError } from '../config/errors';
import { storeLoadById } from '../database/middleware-loader';
import { checkChangeType, checkChangeTypeAllowed } from '../database/change-type';
import { getTypeConversionTargets } from '../database/type-conversion';
import { pagePreviewGroupRelations, PreviewRelationAction, previewChangeType, previewMerge, type PreviewRelationGroup } from '../database/change-type-preview';
import { extractEntityRepresentativeName } from '../database/entity-representative';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../schema/general';
import { BackgroundTaskScope } from '../generated/graphql';
import { ACTION_TYPE_CHANGE_TYPE, createListTask } from './backgroundTask-common';

export const stixDomainObjectChangeType = async (context: AuthContext, user: AuthUser, id: string, newType: string) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  const entity = await storeLoadById<BasicStoreEntity>(context, user, id, ABSTRACT_STIX_DOMAIN_OBJECT);
  if (!entity) {
    throw FunctionalError('Cannot find the entity to change', { id });
  }
  // Checked now for an immediate answer, and again when the task runs
  await checkChangeType(context, user, entity, newType);
  return createListTask(context, user, {
    description: `Change type of ${extractEntityRepresentativeName(entity)} from ${entity.entity_type} to ${newType}`,
    actions: [{ type: ACTION_TYPE_CHANGE_TYPE, context: { values: [newType], options: { fromType: entity.entity_type } } }],
    ids: [entity.internal_id],
    scope: BackgroundTaskScope.Knowledge,
  });
};

// The types an entity of this type can be changed into: the other types of its group, none outside a group
export const stixDomainObjectChangeTypeTargets = (entityType: string) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  return getTypeConversionTargets(entityType);
};

// What a change of type or a merge of two entities of different types will do, without writing anything
export const stixDomainObjectChangeTypePreview = (context: AuthContext, user: AuthUser, id: string, newType: string) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  return previewChangeType(context, user, id, newType);
};

export const stixDomainObjectsMergePreview = (context: AuthContext, user: AuthUser, survivorId: string, sourceId: string) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  return previewMerge(context, user, survivorId, sourceId);
};

// The relations of one group of a change of type preview, a page at a time: the drawer lists them without computing the
// whole preview again
export const stixDomainObjectChangeTypePreviewRelations = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  group: { relationshipType: string; side: 'from' | 'to'; otherType: string },
  args: { first?: number | null; after?: string | null },
) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  checkChangeTypeAllowed(context, user);
  const entity = await storeLoadById<BasicStoreEntity>(context, user, id, ABSTRACT_STIX_DOMAIN_OBJECT);
  if (!entity) {
    throw FunctionalError('Cannot access the entity', { id });
  }
  const previewGroup: PreviewRelationGroup = {
    ...group,
    entityId: entity.internal_id,
    excludedId: null,
    otherId: null,
    action: PreviewRelationAction.Kept,
    newRelationshipType: null,
    count: 0,
    combined: 0,
  };
  return pagePreviewGroupRelations(context, user, previewGroup, args);
};

export const typeChangePreviewGroupRelations = (
  context: AuthContext,
  user: AuthUser,
  group: PreviewRelationGroup,
  args: { first?: number | null; after?: string | null },
) => pagePreviewGroupRelations(context, user, group, args);
