// Change of type of an entity in place (opencti#3571): checked here, then run in a background task by the task manager.
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreEntity } from '../types/store';
import { CROSS_TYPE_MERGE_FEATURE_FLAG } from '../config/conf';
import { enforceEnableFeatureFlag } from '../utils/access';
import { FunctionalError } from '../config/errors';
import { storeLoadById } from '../database/middleware-loader';
import { checkChangeType, checkChangeTypeAllowed, checkTypeConversion } from '../database/change-type';
import { controlUserConfidenceAgainstElement } from '../utils/confidence-level';
import { getTypeConversionTargets } from '../database/type-conversion';
import { pagePreviewGroupRelations, PreviewRelationAction, previewChangeType, previewMerge, type PreviewRelationGroup } from '../database/change-type-preview';
import { extractEntityRepresentativeName } from '../database/entity-representative';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../schema/general';
import { BackgroundTaskScope } from '../generated/graphql';
import { ACTION_TYPE_CHANGE_TYPE, createListTask } from './backgroundTask-common';

// mergeInto: the survivor of a merge of two entities of different types, of the new type. The entity is then absorbed
// into it by the same task (see mergeAcrossTypes).
export const stixDomainObjectChangeType = async (context: AuthContext, user: AuthUser, id: string, newType: string, mergeInto?: string | null) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  const entity = await storeLoadById<BasicStoreEntity>(context, user, id, ABSTRACT_STIX_DOMAIN_OBJECT);
  if (!entity) {
    throw FunctionalError('Cannot find the entity to change', { id });
  }
  const name = extractEntityRepresentativeName(entity);
  // Checked now for an immediate answer, and again when the task runs
  if (mergeInto) {
    const survivor = await storeLoadById<BasicStoreEntity>(context, user, mergeInto, ABSTRACT_STIX_DOMAIN_OBJECT);
    if (!survivor) {
      throw FunctionalError('Cannot access the entity to merge into', { id: mergeInto });
    }
    if (survivor.internal_id === entity.internal_id) {
      throw FunctionalError('Cannot merge an entity into itself', { id });
    }
    if (survivor.entity_type !== newType) {
      throw FunctionalError('The new type must be the type of the entity to merge into', { newType, targetType: survivor.entity_type });
    }
    controlUserConfidenceAgainstElement(user, survivor);
    await checkTypeConversion(context, user, entity, newType);
    return createListTask(context, user, {
      description: `Merge ${entity.entity_type} ${name} into ${survivor.entity_type} ${extractEntityRepresentativeName(survivor)}`,
      actions: [{ type: ACTION_TYPE_CHANGE_TYPE, context: { values: [newType], options: { fromType: entity.entity_type, merge_into: survivor.internal_id } } }],
      ids: [entity.internal_id],
      scope: BackgroundTaskScope.Knowledge,
    });
  }
  await checkChangeType(context, user, entity, newType);
  return createListTask(context, user, {
    description: `Change type of ${name} from ${entity.entity_type} to ${newType}`,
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
  group: { relationshipType: string; side: 'from' | 'to'; otherType: string; otherId?: string | null; excludedId?: string | null },
  args: { first?: number | null; after?: string | null },
) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  checkChangeTypeAllowed(context, user);
  const entity = await storeLoadById<BasicStoreEntity>(context, user, id, ABSTRACT_STIX_DOMAIN_OBJECT);
  if (!entity) {
    throw FunctionalError('Cannot access the entity', { id });
  }
  const previewGroup: PreviewRelationGroup = {
    relationshipType: group.relationshipType,
    side: group.side,
    otherType: group.otherType,
    entityId: entity.internal_id,
    excludedId: group.excludedId ?? null,
    otherId: group.otherId ?? null,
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
