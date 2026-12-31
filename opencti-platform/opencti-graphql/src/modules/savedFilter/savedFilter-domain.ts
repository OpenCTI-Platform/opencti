import { publishUserAction } from '../../listener/UserActionListener';
import { ForbiddenAccess, FunctionalError } from '../../config/errors';
import { updateAttribute } from '../../database/middleware';
import { type BasicStoreEntitySavedFilter, ENTITY_TYPE_SAVED_FILTER, type StoreEntitySavedFilter } from './savedFilter-types';
import type { AuthContext, AuthUser } from '../../types/user';
import { type EntityOptions, fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import {
  FilterMode,
  type InputMaybe,
  type MemberAccessInput,
  type MutationSavedFilterFieldPatchArgs,
  type QuerySavedFiltersArgs,
  type SavedFilterAddInput,
} from '../../generated/graphql';
import { createInternalObject, deleteInternalObject } from '../../domain/internalObject';
import { getUserAccessRight, isUserHasCapability, KNOWLEDGE_KNSHAREFILTERS, MEMBER_ACCESS_CREATOR, MEMBER_ACCESS_RIGHT_ADMIN } from '../../utils/access';
import { addSharedSavedFiltersPermissionChangesCount } from '../../manager/telemetryManager';
import { editAuthorizedMembers } from '../../utils/authorizedMembers';
import { containsDashboardVariableToken } from '../dashboard/dashboard-variables-resolution';

// saved filters with other members than the creator in restricted_members are considered shared
export const isSavedFilterShared = (savedFilter: BasicStoreEntitySavedFilter) => {
  const creatorId = Array.isArray(savedFilter.creator_id) ? savedFilter.creator_id[0] : savedFilter.creator_id;
  return (savedFilter.restricted_members ?? [])
    .some((m) => m.id && m.id !== creatorId && m.id !== MEMBER_ACCESS_CREATOR);
};

export const findSavedFilter = (context: AuthContext, user: AuthUser, id: string) => {
  return storeLoadById<BasicStoreEntitySavedFilter>(context, user, id, ENTITY_TYPE_SAVED_FILTER);
};

export const findSavedFilterPaginated = (context: AuthContext, user: AuthUser, args: QuerySavedFiltersArgs) => {
  return pageEntitiesConnection<BasicStoreEntitySavedFilter>(context, user, [ENTITY_TYPE_SAVED_FILTER], args);
};

export const findAllSavedFilters = (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntitySavedFilter> = {}) => {
  return fullEntitiesList<BasicStoreEntitySavedFilter>(context, user, [ENTITY_TYPE_SAVED_FILTER], args);
};

// The name is not unique: every saved filter of the scope that has exactly this name (the scope is not filterable, it is compared here)
export const findSavedFiltersByNameAndScope = async (context: AuthContext, user: AuthUser, name: string, scope: string) => {
  const savedFilters = await findAllSavedFilters(context, user, {
    filters: { mode: FilterMode.And, filters: [{ key: ['name'], values: [name] }], filterGroups: [] },
  });
  return savedFilters.filter((savedFilter) => savedFilter.name === name && savedFilter.scope === scope);
};

const initializeAuthorizedMembers = (
  authorizedMembers: InputMaybe<MemberAccessInput[]> | undefined,
  user: AuthUser,
) => {
  const initializedAuthorizedMembers = authorizedMembers ?? [];
  if (!authorizedMembers?.some((e) => e.id === user.id)) {
    // add creator to authorized_members on creation
    initializedAuthorizedMembers.push({
      id: user.id,
      access_right: MEMBER_ACCESS_RIGHT_ADMIN,
    });
  }
  return initializedAuthorizedMembers;
};

// A saved filter is shareable and detached from any dashboard: a variable token would lose its context.
const assertNoDashboardVariable = (filters: unknown) => {
  if (typeof filters !== 'string') return;
  // Checked on the parsed structure: a JSON escape (\u0024var:) hides a token from the raw string
  let serialized = filters;
  try {
    serialized = JSON.stringify(JSON.parse(filters));
  } catch {
    // Not JSON: checked as is
  }
  if (containsDashboardVariableToken(serialized)) {
    throw FunctionalError('Dashboard variables cannot be used in a saved filter');
  }
};

export const addSavedFilter = (context: AuthContext, user: AuthUser, input: SavedFilterAddInput) => {
  assertNoDashboardVariable(input.filters);
  // Force context out of draft to force creation in live index
  const contextOutOfDraft = { ...context, draft_context: '' };
  // construct final creation input
  const canShare = isUserHasCapability(user, KNOWLEDGE_KNSHAREFILTERS);
  // authorized_members must not be forwarded: entity creation would copy it over restricted_members
  const { authorized_members, ...attributes } = input;
  const savedFiltersToCreate = {
    ...attributes,
    restricted_members: initializeAuthorizedMembers(canShare ? authorized_members : undefined, user),
  };
  return createInternalObject<StoreEntitySavedFilter>(contextOutOfDraft, user, savedFiltersToCreate, ENTITY_TYPE_SAVED_FILTER);
};

export const deleteSavedFilter = async (context: AuthContext, user: AuthUser, savedFilterId: string) => {
  // Only the creator can delete a saved filter unless the user has the KNOWLEDGE_KNSHAREFILTERS capability
  if (!isUserHasCapability(user, KNOWLEDGE_KNSHAREFILTERS)) {
    const savedFilter = await findSavedFilter(context, user, savedFilterId);
    if (!savedFilter || savedFilter.creator_id?.[0] !== user.id) {
      throw ForbiddenAccess('You do not have the permission to delete this saved filter');
    }
  }
  // Force context out of draft to force creation in live index
  const contextOutOfDraft = { ...context, draft_context: '' };
  return deleteInternalObject(contextOutOfDraft, user, savedFilterId, ENTITY_TYPE_SAVED_FILTER);
};

// Sharing is only done through savedFilterEditAuthorizedMembers, which requires KNOWLEDGE_KNSHAREFILTERS
const PATCHABLE_SAVED_FILTER_KEYS = ['name', 'filters', 'scope'];

export const fieldPatchSavedFilter = async (context: AuthContext, user: AuthUser, args: MutationSavedFilterFieldPatchArgs) => {
  const { id, input } = args;
  const savedFilter = await findSavedFilter(context, user, id);
  if (!savedFilter) throw FunctionalError('Saved filter cannot be found', { id });
  if (!input) throw FunctionalError('No input given for field patch', { input });
  if (input.some((editInput) => !PATCHABLE_SAVED_FILTER_KEYS.includes(editInput.key))) {
    throw ForbiddenAccess('These saved filter attributes cannot be updated', { keys: input.map((i) => i.key) });
  }
  input.filter((editInput) => editInput.key === 'filters').forEach((editInput) => editInput.value.forEach(assertNoDashboardVariable));

  // Only the creator can update a saved filter unless the user has the KNOWLEDGE_KNSHAREFILTERS capability
  if (!isUserHasCapability(user, KNOWLEDGE_KNSHAREFILTERS)) {
    if (savedFilter.creator_id?.[0] !== user.id) {
      throw ForbiddenAccess('You do not have the permission to update this saved filter');
    }
  }

  const { element } = await updateAttribute<StoreEntitySavedFilter>(context, user, id, ENTITY_TYPE_SAVED_FILTER, input);

  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for saved filters \`${element.name}\``,
    context_data: { id, entity_type: ENTITY_TYPE_SAVED_FILTER, input },
  });

  return element;
};

export const savedFilterEditAuthorizedMembers = async (
  context: AuthContext,
  user: AuthUser,
  savedFilterId: string,
  input: MemberAccessInput[],
) => {
  const args = {
    entityId: savedFilterId,
    input,
    requiredCapabilities: [KNOWLEDGE_KNSHAREFILTERS],
    entityType: ENTITY_TYPE_SAVED_FILTER,
  };
  const before = await findSavedFilter(context, user, savedFilterId);
  const result = await editAuthorizedMembers(context, user, args);
  if ((before && isSavedFilterShared(before)) || isSavedFilterShared(result)) addSharedSavedFiltersPermissionChangesCount();
  return result;
};

export const getCurrentUserAccessRight = (
  user: AuthUser,
  savedFilter: BasicStoreEntitySavedFilter,
) => {
  return getUserAccessRight(user, savedFilter);
};
