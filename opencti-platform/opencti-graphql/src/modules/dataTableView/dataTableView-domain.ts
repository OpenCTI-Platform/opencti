import { publishUserAction } from '../../listener/UserActionListener';
import { DATATABLE_VIEWS_FEATURE_FLAG } from '../../config/conf';
import { ForbiddenAccess, FunctionalError, ValidationError } from '../../config/errors';
import { updateAttribute } from '../../database/middleware';
import { pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { createInternalObject, deleteInternalObject } from '../../domain/internalObject';
import type { AuthContext, AuthUser } from '../../types/user';
import type { DataTableViewAddInput, EditInput, InputMaybe, MemberAccessInput, MutationDataTableViewFieldPatchArgs, QueryDataTableViewsArgs } from '../../generated/graphql';
import { enforceEnableFeatureFlag, getUserAccessRight, isUserHasCapability, KNOWLEDGE_KNSHAREDATATABLEVIEWS, MEMBER_ACCESS_RIGHT_ADMIN } from '../../utils/access';
import { editAuthorizedMembers, sanitizeAuthorizedMembers } from '../../utils/authorizedMembers';
import { type BasicStoreEntityDataTableView, ENTITY_TYPE_DATATABLE_VIEW, type StoreEntityDataTableView } from './dataTableView-types';
import { validateColumnsJson, validateListKey, validatePageSize, validateRedirectionMode, validateSort } from './dataTableView-columns';
import { validateFiltersJson } from './dataTableView-filters';

const NAME_MIN_LENGTH = 2;
const NAME_MAX_LENGTH = 255;
// The attributes of a view that can be changed once it is created: the list it is for and the members it is shared with have their own rules.
const PATCHABLE_ATTRIBUTES = ['name', 'columns', 'filters', 'page_size', 'order_by', 'order_mode', 'redirection_mode'];

const invalid = (field: string) => (reason: string) => ValidationError(`The table view is not valid: ${reason}`, field);

const validateName = (name: unknown) => {
  if (typeof name !== 'string' || name.trim().length < NAME_MIN_LENGTH || name.length > NAME_MAX_LENGTH) {
    throw invalid('name')(`the name must have between ${NAME_MIN_LENGTH} and ${NAME_MAX_LENGTH} characters`);
  }
};

export const findDataTableView = (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(DATATABLE_VIEWS_FEATURE_FLAG);
  return storeLoadById<BasicStoreEntityDataTableView>(context, user, id, ENTITY_TYPE_DATATABLE_VIEW);
};

export const findDataTableViewPaginated = (context: AuthContext, user: AuthUser, args: QueryDataTableViewsArgs) => {
  enforceEnableFeatureFlag(DATATABLE_VIEWS_FEATURE_FLAG);
  return pageEntitiesConnection<BasicStoreEntityDataTableView>(context, user, [ENTITY_TYPE_DATATABLE_VIEW], args);
};

// The members of a new view: the ones requested (valid access rights, no duplicate), and the creator as its admin, whatever was requested for them.
const buildInitialMembers = (requestedMembers: InputMaybe<MemberAccessInput[]> | undefined, user: AuthUser) => {
  const otherMembers = sanitizeAuthorizedMembers(requestedMembers ?? []).filter(({ id }) => id !== user.id);
  return [...otherMembers, { id: user.id, access_right: MEMBER_ACCESS_RIGHT_ADMIN }];
};

export const addDataTableView = (context: AuthContext, user: AuthUser, input: DataTableViewAddInput) => {
  enforceEnableFeatureFlag(DATATABLE_VIEWS_FEATURE_FLAG);
  validateName(input.name);
  validateListKey(input.scope, invalid('scope'));
  validateColumnsJson(input.columns, invalid('columns'));
  validateFiltersJson(input.filters, invalid('filters'));
  validatePageSize(input.page_size, invalid('page_size'));
  validateSort(input.order_by, input.order_mode, invalid('order_by'));
  validateRedirectionMode(input.redirection_mode, invalid('redirection_mode'));
  // Force context out of draft to force creation in live index
  const contextOutOfDraft = { ...context, draft_context: '' };
  // authorized_members is taken out of the input: createEntity would turn it into restricted_members,
  // whatever the user is allowed to do. Only users who can share choose the members of a view.
  const { authorized_members: requestedMembers, ...viewInput } = input;
  const canShare = isUserHasCapability(user, KNOWLEDGE_KNSHAREDATATABLEVIEWS);
  const viewToCreate = {
    ...viewInput,
    restricted_members: buildInitialMembers(canShare ? requestedMembers : undefined, user),
  };
  return createInternalObject<StoreEntityDataTableView>(contextOutOfDraft, user, viewToCreate, ENTITY_TYPE_DATATABLE_VIEW);
};

// A view is changed, shared or deleted by its admins ("can manage"): its creator (added as admin when the view is created) and the
// members it is shared with as admins. The other members only see it. It is the rule of the platform, applied by updateAttribute
// and deleteElementById on the access right of the user: the check here gives the user a clear error before them.
const canManage = (user: AuthUser, view: BasicStoreEntityDataTableView) => {
  return getUserAccessRight(user, view) === MEMBER_ACCESS_RIGHT_ADMIN;
};

const assertCanManage = (user: AuthUser, view: BasicStoreEntityDataTableView, action: 'update' | 'delete') => {
  if (!canManage(user, view)) {
    throw ForbiddenAccess(`You do not have the permission to ${action} this table view`);
  }
};

export const deleteDataTableView = async (context: AuthContext, user: AuthUser, dataTableViewId: string) => {
  enforceEnableFeatureFlag(DATATABLE_VIEWS_FEATURE_FLAG);
  const view = await findDataTableView(context, user, dataTableViewId);
  if (!view) throw ForbiddenAccess('You do not have the permission to delete this table view');
  assertCanManage(user, view, 'delete');
  // Force context out of draft to force creation in live index
  const contextOutOfDraft = { ...context, draft_context: '' };
  return deleteInternalObject(contextOutOfDraft, user, dataTableViewId, ENTITY_TYPE_DATATABLE_VIEW);
};

const validatePatch = (editInput: EditInput) => {
  const { key, value } = editInput;
  if (!PATCHABLE_ATTRIBUTES.includes(key)) {
    throw FunctionalError('This attribute of a table view cannot be updated', { key });
  }
  const [firstValue] = value;
  if (key === 'name') validateName(firstValue);
  if (key === 'columns') validateColumnsJson(firstValue, invalid('columns'));
  if (key === 'filters') validateFiltersJson(firstValue, invalid('filters'));
  if (key === 'page_size') validatePageSize(firstValue, invalid('page_size'));
  if (key === 'order_by') validateSort(firstValue, undefined, invalid('order_by'));
  if (key === 'order_mode') validateSort(undefined, firstValue, invalid('order_mode'));
  if (key === 'redirection_mode') validateRedirectionMode(firstValue, invalid('redirection_mode'));
};

export const fieldPatchDataTableView = async (context: AuthContext, user: AuthUser, args: MutationDataTableViewFieldPatchArgs) => {
  enforceEnableFeatureFlag(DATATABLE_VIEWS_FEATURE_FLAG);
  const { id, input } = args;
  const view = await findDataTableView(context, user, id);
  if (!view) throw FunctionalError('Table view cannot be found', { id });
  if (!input) throw FunctionalError('No input given for field patch', { input });
  input.forEach(validatePatch);
  assertCanManage(user, view, 'update');

  const { element } = await updateAttribute<StoreEntityDataTableView>(context, user, id, ENTITY_TYPE_DATATABLE_VIEW, input);

  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for table view \`${element.name}\``,
    context_data: { id, entity_type: ENTITY_TYPE_DATATABLE_VIEW, input },
  });

  return element;
};

export const dataTableViewEditAuthorizedMembers = async (
  context: AuthContext,
  user: AuthUser,
  dataTableViewId: string,
  input: MemberAccessInput[],
) => {
  enforceEnableFeatureFlag(DATATABLE_VIEWS_FEATURE_FLAG);
  const args = {
    entityId: dataTableViewId,
    input,
    requiredCapabilities: [KNOWLEDGE_KNSHAREDATATABLEVIEWS],
    entityType: ENTITY_TYPE_DATATABLE_VIEW,
  };
  return editAuthorizedMembers(context, user, args);
};

export const getCurrentUserAccessRight = (user: AuthUser, view: BasicStoreEntityDataTableView) => {
  return getUserAccessRight(user, view);
};
