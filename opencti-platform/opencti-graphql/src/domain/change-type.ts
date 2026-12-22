// Change of type of an entity in place (opencti#3571): checked here, then run in a background task by the task manager.
import type { AuthContext, AuthUser } from '../types/user';
import type { AbsorbedEntity, BasicStoreEntity, StoreEntity } from '../types/store';
import { BUS_TOPICS, CROSS_TYPE_MERGE_FEATURE_FLAG } from '../config/conf';
import { enforceEnableFeatureFlag, SYSTEM_USER, userFilterStoreElements } from '../utils/access';
import { FunctionalError, LockTimeoutError, TYPE_LOCK_ERROR } from '../config/errors';
import { internalFindByIds, storeLoadById } from '../database/middleware-loader';
import { storeLoadByIdWithRefs, updateAttributeMetaResolved } from '../database/middleware';
import { getExistenceLookupTypes, isRedirectedImport, keepReceivedTypeFirst, releaseInputs, selectRedirectTarget } from '../database/absorbed-entities';
import { lockResources } from '../lock/master-lock';
import { notify } from '../database/redis';
import { isEmptyField } from '../database/utils';
import { getInputIds, getInstanceIds } from '../schema/identifier';
import { checkChangeType, checkChangeTypeAllowed, checkChangeTypeExecution, checkTypeConversion } from '../database/change-type';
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

// region absorbed entities
// What the survivor absorbed, by a merge or a change of type: read by whoever can see it (opencti#20693)
export const listAbsorbedEntities = (entity: { absorbed_entities?: AbsorbedEntity[] }) => {
  return (entity.absorbed_entities ?? []).map(({ id, entity_type, name, user_id, date }) => ({ id, entity_type, name, user_id, merged_at: date }));
};

// Later imports of the absorbed entity create a new one. Nothing moves back from the survivor.
// absorbedId: the key of the entry, its former standard id.
export const stixDomainObjectStopRedirect = async (context: AuthContext, user: AuthUser, id: string, absorbedId: string) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  const loadSurvivor = async () => {
    const entity = await storeLoadByIdWithRefs<StoreEntity>(context, user, id, { type: ABSTRACT_STIX_DOMAIN_OBJECT });
    if (!entity) {
      throw FunctionalError('Cannot find the entity to change', { id });
    }
    await checkChangeTypeExecution(context, user, entity as unknown as BasicStoreEntity);
    return entity;
  };
  // The ids of the survivor include those that redirect to it: a merge or an import that uses one of them waits, and so do we
  const lockIds = getInstanceIds(await loadSurvivor());
  let lock;
  try {
    lock = await lockResources(lockIds);
    // Read again: an import may have taught new ids to the entry in the meantime
    const survivor = await loadSurvivor();
    const inputs = releaseInputs(survivor, absorbedId);
    if (!inputs) {
      throw FunctionalError('This entity is not redirected here', { id, absorbedId });
    }
    // Not an edition of the entity's knowledge: no external reference to give
    const { element } = await updateAttributeMetaResolved<StoreEntity>(context, user, survivor, inputs, { locks: lockIds, skipReferenceEnforcement: true });
    return await notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].EDIT_TOPIC, element, user);
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ participantIds: lockIds });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }
};

// The entity a creation would update instead of creating one: the lookup of the creation, read only.
// Null when nothing is redirected, or when the user can't see the survivor: its existence isn't disclosed.
export const stixCoreObjectRedirectTarget = async (context: AuthContext, user: AuthUser, entityType: string, input: string) => {
  enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
  if (getTypeConversionTargets(entityType).length === 0) {
    return null;
  }
  let values;
  try {
    values = JSON.parse(input);
  } catch (cause) {
    throw FunctionalError('The values of the entity are not a valid JSON', { cause });
  }
  // Only what identifies an entity: ids are not values of a creation form
  const identity = { entity_type: entityType, name: values?.name, aliases: values?.aliases ?? [] };
  if (typeof identity.name !== 'string' || isEmptyField(identity.name.trim()) || !Array.isArray(identity.aliases)) {
    return null;
  }
  const ids = getInputIds(entityType, identity, false);
  const found = await internalFindByIds<BasicStoreEntity>(context, SYSTEM_USER, ids, { type: getExistenceLookupTypes(entityType) }) as BasicStoreEntity[];
  const visible = await userFilterStoreElements(context, user, keepReceivedTypeFirst(entityType, found)) as BasicStoreEntity[];
  return isRedirectedImport(entityType, visible) ? selectRedirectTarget(ids[0], undefined, visible) : null;
};
// endregion
