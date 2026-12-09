// Change of type of an entity in place (opencti#3571): checked here, then run in a background task by the task manager.
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreEntity } from '../types/store';
import { CROSS_TYPE_MERGE_FEATURE_FLAG } from '../config/conf';
import { enforceEnableFeatureFlag } from '../utils/access';
import { FunctionalError } from '../config/errors';
import { storeLoadById } from '../database/middleware-loader';
import { checkChangeType } from '../database/change-type';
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
