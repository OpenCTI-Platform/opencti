import { publishUserAction } from '../../listener/UserActionListener';
import { DATATABLE_COLUMNS_FEATURE_FLAG } from '../../config/conf';
import { ForbiddenAccess, FunctionalError, ValidationError } from '../../config/errors';
import { updateAttribute } from '../../database/middleware';
import { storeLoadById } from '../../database/middleware-loader';
import { createInternalObject, deleteInternalObject } from '../../domain/internalObject';
import type { AuthContext, AuthUser } from '../../types/user';
import type { DataTableViewAddInput, EditInput, MutationDataTableViewFieldPatchArgs } from '../../generated/graphql';
import { enforceEnableFeatureFlag, getUserAccessRight, MEMBER_ACCESS_RIGHT_ADMIN } from '../../utils/access';
import { type BasicStoreEntityDataTableView, ENTITY_TYPE_DATATABLE_VIEW, type StoreEntityDataTableView } from './dataTableView-types';
import { validateColumnsJson, validateListKey, validateSort } from './dataTableView-columns';

const NAME_MIN_LENGTH = 2;
const NAME_MAX_LENGTH = 255;
// The attributes of a view that can be changed once it is created: the list it is for never changes.
const PATCHABLE_ATTRIBUTES = ['name', 'columns', 'order_by', 'order_mode'];

const invalid = (field: string) => (reason: string) => ValidationError(`The table view is not valid: ${reason}`, field);

const validateName = (name: unknown) => {
  if (typeof name !== 'string' || name.trim().length < NAME_MIN_LENGTH || name.length > NAME_MAX_LENGTH) {
    throw invalid('name')(`the name must have between ${NAME_MIN_LENGTH} and ${NAME_MAX_LENGTH} characters`);
  }
};

export const findDataTableView = (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
  return storeLoadById<BasicStoreEntityDataTableView>(context, user, id, ENTITY_TYPE_DATATABLE_VIEW);
};

export const addDataTableView = (context: AuthContext, user: AuthUser, input: DataTableViewAddInput) => {
  enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
  validateName(input.name);
  validateListKey(input.scope, invalid('scope'));
  validateColumnsJson(input.columns, invalid('columns'));
  validateSort(input.order_by, input.order_mode, invalid('order_by'));
  // Force context out of draft to force creation in live index
  const contextOutOfDraft = { ...context, draft_context: '' };
  // A view is private: only its creator, as its admin, can see it. It is never shared.
  const viewToCreate = {
    ...input,
    restricted_members: [{ id: user.id, access_right: MEMBER_ACCESS_RIGHT_ADMIN }],
  };
  return createInternalObject<StoreEntityDataTableView>(contextOutOfDraft, user, viewToCreate, ENTITY_TYPE_DATATABLE_VIEW);
};

// A view is changed or deleted by its admin: its creator. It is the rule of the platform, applied by updateAttribute
// and deleteElementById on the access right of the user: the check here gives the user a clear error before them.
const assertCanManage = (user: AuthUser, view: BasicStoreEntityDataTableView, action: 'update' | 'delete') => {
  if (getUserAccessRight(user, view) !== MEMBER_ACCESS_RIGHT_ADMIN) {
    throw ForbiddenAccess(`You do not have the permission to ${action} this table view`);
  }
};

export const deleteDataTableView = async (context: AuthContext, user: AuthUser, dataTableViewId: string) => {
  enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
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
  if (key === 'order_by') validateSort(firstValue, undefined, invalid('order_by'));
  if (key === 'order_mode') validateSort(undefined, firstValue, invalid('order_mode'));
};

export const fieldPatchDataTableView = async (context: AuthContext, user: AuthUser, args: MutationDataTableViewFieldPatchArgs) => {
  enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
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
