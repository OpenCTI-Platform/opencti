import { getEntityFromCache } from './cache';
import { ForbiddenAccess, FunctionalError } from '../config/errors';
import { FilterMode } from '../generated/graphql';
import { buildRelationsFilter, countAllThings, internalFindByIds, internalLoadById, pageRegardingEntitiesConnection } from './middleware-loader';
import { elCount } from './engine';
import { type BasicStoreEntityOrganization, ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../modules/organization/organization-types';
import { ENTITY_TYPE_SETTINGS, ENTITY_TYPE_USER } from '../schema/internalObject';
import { RELATION_PARTICIPATE_TO } from '../schema/internalRelationship';
import { ENTITY_TYPE_IDENTITY_INDIVIDUAL } from '../schema/stixDomainObject';
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreEntity, BasicStoreObject, StoreObject } from '../types/store';
import type { BasicStoreSettings } from '../types/settings';
import { isEmptyField, READ_INDEX_INTERNAL_OBJECTS, READ_INDEX_INTERNAL_RELATIONSHIPS } from './utils';
import { isUserHasCapability, SETTINGS_SET_ACCESSES, SYSTEM_USER } from '../utils/access';

export const isIndividualAssociatedToUser = async (context: AuthContext, individual: BasicStoreEntity) => {
  const individualContactInformation = individual.contact_information;
  if (isEmptyField(individualContactInformation)) {
    return false;
  }
  const args = {
    filters: {
      mode: FilterMode.And,
      filters: [{ key: ['user_email'], values: [individualContactInformation] }],
      filterGroups: [],
    },
    noFiltersChecking: true,
    indices: [READ_INDEX_INTERNAL_OBJECTS],
  };
  const usersCount = await countAllThings(context, SYSTEM_USER, args);
  return usersCount > 0;
};

export const verifyCanDeleteIndividual = async (context: AuthContext, user: AuthUser, individual: BasicStoreEntity, throwErrors = true) => {
  const isAssociatedToUser = await isIndividualAssociatedToUser(context, individual);
  if (isAssociatedToUser) {
    if (throwErrors) throw FunctionalError('Cannot delete an individual corresponding to a user', { id: individual.id });
    return false;
  }
  return true;
};

export const verifyCanDeleteOrganization = async (context: AuthContext, user: AuthUser, organization: BasicStoreEntityOrganization, throwErrors = true) => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  if (organization.id === settings.platform_organization) {
    if (throwErrors) throw FunctionalError('Cannot delete the platform organization.');
    return false;
  }
  if (organization.authorized_authorities && organization.authorized_authorities.length > 0) {
    if (isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
      if (throwErrors) throw FunctionalError('Cannot delete an organization that has an administrator.', { id: organization.id });
      return false;
    }
    // no information leakage about the organization administrators or members
    if (throwErrors) throw FunctionalError('Cannot delete the organization.', { id: organization.id });
    return false;
  }
  // organizationMembersPaginated
  const members = await pageRegardingEntitiesConnection(
    context,
    user,
    organization.id,
    RELATION_PARTICIPATE_TO,
    ENTITY_TYPE_USER,
    true,
    { first: 1, indices: [READ_INDEX_INTERNAL_OBJECTS] },
  );
  if (members.pageInfo.globalCount > 0) {
    if (isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
      if (throwErrors) throw FunctionalError('Cannot delete an organization that has members.', { id: organization.id });
      return false;
    }
    // no information leakage about the organization administrators or members
    if (throwErrors) throw FunctionalError('Cannot delete the organization.', { id: organization.id });
    return false;
  }
  return true;
};

/**
 * Checks that the user may merge the given entities when some of them are organizations.
 * A source organization is deleted by the merge, so it must not be
 * the platform organization and must not have members left: they would silently lose their organization.
 * Refuses when some entities cannot be loaded, and does nothing when no merged entity is an organization.
 */
export const verifyCanMergeOrganizations = async (context: AuthContext, user: AuthUser, targetId: string, sourceIds: string[]) => {
  // Loaded the same way as the merge, which accepts any id of an entity, alias ids included
  const mergedIds = [targetId, ...sourceIds];
  const mergedInstances = await internalFindByIds<BasicStoreObject>(context, user, mergedIds) as BasicStoreObject[];
  if (mergedInstances.length !== mergedIds.length) {
    throw FunctionalError('Cannot access all entities for merging');
  }
  const organizations = mergedInstances
    .filter((instance) => instance.entity_type === ENTITY_TYPE_IDENTITY_ORGANIZATION) as BasicStoreEntityOrganization[];
  if (organizations.length === 0) {
    return;
  }
  const target = await internalLoadById<BasicStoreObject>(context, user, targetId);

  // Members are counted with the system user: the count must not depend on which users the user can see
  const membersCounts = await Promise.all(organizations.map((organization) => elCount(
    context,
    SYSTEM_USER,
    READ_INDEX_INTERNAL_RELATIONSHIPS,
    buildRelationsFilter(RELATION_PARTICIPATE_TO, { toId: organization.internal_id }),
  )));
  const organizationIdsWithMembers = new Set(organizations
    .filter((_, index) => membersCounts[index] > 0)
    .map((organization) => organization.internal_id));
  if (organizationIdsWithMembers.size > 0 && !isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    throw ForbiddenAccess();
  }

  const sourceOrganizations = organizations.filter((organization) => organization.internal_id !== target.internal_id);
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const platformSource = sourceOrganizations.find((source) => source.internal_id === settings.platform_organization);
  if (platformSource) {
    throw FunctionalError('Cannot merge the platform organization.', { id: platformSource.internal_id });
  }

  const sourcesWithMembers = sourceOrganizations.filter((source) => organizationIdsWithMembers.has(source.internal_id));
  if (sourcesWithMembers.length > 0) {
    const names = sourcesWithMembers.map((source) => `"${source.name}"`).join(', ');
    const message = sourcesWithMembers.length === 1
      ? `Cannot merge: the organization ${names} has users in it. Please ensure that this org does not have any members to merge.`
      : `Cannot merge: the organizations ${names} have users in it. Please ensure that those orgs do not have any members to merge.`;
    throw FunctionalError(message, {
      organizations: sourcesWithMembers.map((source) => ({
        id: source.internal_id,
        name: source.name,
      })),
    });
  }
};

export const canDeleteElement = async (context: AuthContext, user: AuthUser, element: StoreObject) => {
  if (element.entity_type === ENTITY_TYPE_IDENTITY_INDIVIDUAL) {
    return verifyCanDeleteIndividual(context, user, element as BasicStoreEntity, false);
  }
  if (element.entity_type === ENTITY_TYPE_IDENTITY_ORGANIZATION) {
    return verifyCanDeleteOrganization(context, user, element as unknown as BasicStoreEntityOrganization, false);
  }
  return true;
};
