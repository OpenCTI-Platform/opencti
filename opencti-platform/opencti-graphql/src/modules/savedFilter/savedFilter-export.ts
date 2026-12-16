import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreObject } from '../../types/store';
import type { FilterGroup } from '../../generated/graphql';
import { internalFindByIdsMapped } from '../../database/middleware-loader';
import { FunctionalError } from '../../config/errors';
import { SYSTEM_USER } from '../../utils/access';
import { ENTITY_TYPE_GROUP } from '../../schema/internalObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';
import { convertFilterGroupIds } from '../workspace/workspace-utils';
import type { BasicStoreEntitySavedFilter } from './savedFilter-types';
import { isAllMembers, type SavedFilterImportConfiguration } from './savedFilter-import-schema';

export const SAVED_FILTER_MEMBER_TYPES = [ENTITY_TYPE_GROUP, ENTITY_TYPE_IDENTITY_ORGANIZATION];

// The groups and organizations by standard id, the whole platform as is. The users (the creator first) are left out: they are not configuration
export const exportSavedFilterMembers = async (context: AuthContext, savedFilter: BasicStoreEntitySavedFilter) => {
  const members = savedFilter.restricted_members ?? [];
  const ids = members.map((member) => member.id).filter((id) => !isAllMembers(id));
  const found = ids.length > 0 ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids, { baseData: true }) : {};
  return members.flatMap((member) => {
    if (isAllMembers(member.id)) {
      return [{ id: member.id, access_right: member.access_right }];
    }
    const entity = found[member.id];
    return entity && SAVED_FILTER_MEMBER_TYPES.includes(entity.entity_type) ? [{ id: entity.standard_id, access_right: member.access_right }] : [];
  });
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
