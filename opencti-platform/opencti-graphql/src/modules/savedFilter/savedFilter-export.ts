import type { AuthContext, AuthUser } from '../../types/user';
import type { FilterGroup } from '../../generated/graphql';
import { FunctionalError } from '../../config/errors';
import { convertFilterGroupIds } from '../workspace/workspace-utils';
import type { BasicStoreEntitySavedFilter } from './savedFilter-types';
import type { SavedFilterImportConfiguration } from './savedFilter-import-schema';
import { CONFIG_IMPORT_MEMBER_TYPES, exportConfigImportMembers } from '../configImport/configImport-members';

export const SAVED_FILTER_MEMBER_TYPES = CONFIG_IMPORT_MEMBER_TYPES;

export const exportSavedFilterMembers = (context: AuthContext, savedFilter: BasicStoreEntitySavedFilter) => {
  return exportConfigImportMembers(context, savedFilter.restricted_members);
};

// A saved filter in the import format: the ids of its filter values are standard ids, so that another platform finds the same entities
export const exportSavedFilter = async (
  context: AuthContext,
  user: AuthUser,
  savedFilter: BasicStoreEntitySavedFilter,
): Promise<SavedFilterImportConfiguration> => {
  let filters: FilterGroup;
  try {
    filters = JSON.parse(savedFilter.filters);
  } catch {
    throw FunctionalError('Saved filter has invalid filters', { id: savedFilter.id });
  }
  await convertFilterGroupIds(context, user, filters, 'internal');
  return {
    name: savedFilter.name,
    scope: savedFilter.scope,
    filters: filters as SavedFilterImportConfiguration['filters'],
    authorized_members: await exportSavedFilterMembers(context, savedFilter) as SavedFilterImportConfiguration['authorized_members'],
  };
};
