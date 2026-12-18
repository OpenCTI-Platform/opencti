import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));
vi.mock('../../../../src/modules/workspace/workspace-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/workspace/workspace-utils')>()),
  convertFilterGroupIds: vi.fn(),
}));

import { internalFindByIdsMapped } from '../../../../src/database/middleware-loader';
import { convertFilterGroupIds } from '../../../../src/modules/workspace/workspace-utils';
import { exportSavedFilter, exportSavedFilterMembers } from '../../../../src/modules/savedFilter/savedFilter-export';
import type { BasicStoreEntitySavedFilter } from '../../../../src/modules/savedFilter/savedFilter-types';
import { ENTITY_TYPE_GROUP } from '../../../../src/schema/internalObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_USER } from '../../../../src/modules/user/user-types';
import { MEMBER_ACCESS_ALL, MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_VIEW } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const filters = { mode: 'and', filters: [{ key: ['objectLabel'], values: ['internal-label-id'] }], filterGroups: [] };
const entities = {
  'group-internal': { internal_id: 'group-internal', standard_id: 'group--std', entity_type: ENTITY_TYPE_GROUP },
  'org-internal': { internal_id: 'org-internal', standard_id: 'identity--org', entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION },
  'user-internal': { internal_id: 'user-internal', standard_id: 'user--std', entity_type: ENTITY_TYPE_USER },
};
const savedFilter = (overrides: Record<string, unknown> = {}) => ({
  id: 'saved-filter-id',
  name: 'Phishing',
  scope: 'reports',
  filters: JSON.stringify(filters),
  restricted_members: [],
  ...overrides,
}) as unknown as BasicStoreEntitySavedFilter;

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(internalFindByIdsMapped).mockImplementation(async (_c, _u, ids) => (
    Object.fromEntries((ids as string[]).filter((id) => id in entities).map((id) => [id, entities[id as keyof typeof entities]])) as never
  ));
});

describe('exportSavedFilterMembers', () => {
  it('exports the groups and the organizations by standard id, keeps the whole platform and drops the users', async () => {
    const members = await exportSavedFilterMembers(context, savedFilter({
      restricted_members: [
        { id: 'user-internal', access_right: MEMBER_ACCESS_RIGHT_ADMIN },
        { id: 'group-internal', access_right: MEMBER_ACCESS_RIGHT_VIEW },
        { id: 'org-internal', access_right: MEMBER_ACCESS_RIGHT_EDIT },
        { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW },
        { id: 'unknown', access_right: MEMBER_ACCESS_RIGHT_VIEW },
      ],
    }));
    expect(members).toEqual([
      { id: 'group--std', access_right: MEMBER_ACCESS_RIGHT_VIEW },
      { id: 'identity--org', access_right: MEMBER_ACCESS_RIGHT_EDIT },
      { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW },
    ]);
  });

  it('exports the restriction groups by standard id', async () => {
    const members = await exportSavedFilterMembers(context, savedFilter({
      restricted_members: [
        { id: 'org-internal', access_right: MEMBER_ACCESS_RIGHT_EDIT, groups_restriction_ids: ['group-internal'] },
        { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: ['group-internal'] },
        { id: 'group-internal', access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [] },
      ],
    }));
    expect(members).toEqual([
      { id: 'identity--org', access_right: MEMBER_ACCESS_RIGHT_EDIT, groups_restriction_ids: ['group--std'] },
      { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: ['group--std'] },
      { id: 'group--std', access_right: MEMBER_ACCESS_RIGHT_VIEW },
    ]);
  });

  it('leaves out a member restricted to a group that is not found or not a group', async () => {
    const members = await exportSavedFilterMembers(context, savedFilter({
      restricted_members: [
        { id: 'org-internal', access_right: MEMBER_ACCESS_RIGHT_EDIT, groups_restriction_ids: ['group-internal', 'unknown'] },
        { id: 'org-internal', access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: ['user-internal'] },
        { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: ['unknown'] },
        { id: 'group-internal', access_right: MEMBER_ACCESS_RIGHT_VIEW },
      ],
    }));
    expect(members).toEqual([{ id: 'group--std', access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
  });

  it('does not look anything up for a saved filter without members', async () => {
    expect(await exportSavedFilterMembers(context, savedFilter({ restricted_members: undefined }))).toEqual([]);
    expect(internalFindByIdsMapped).not.toHaveBeenCalled();
  });
});

describe('exportSavedFilter', () => {
  it('exports the parsed filters, converted to standard ids, with the members', async () => {
    vi.mocked(convertFilterGroupIds).mockImplementation(async (_c, _u, group) => {
      (group.filters[0] as { values: string[] }).values = ['label--std'];
      return { unresolvedIds: [] };
    });
    const exported = await exportSavedFilter(context, user, savedFilter({ restricted_members: [{ id: 'group-internal', access_right: MEMBER_ACCESS_RIGHT_VIEW }] }));
    expect(convertFilterGroupIds).toHaveBeenCalledWith(context, user, expect.objectContaining({ mode: 'and' }), 'internal');
    expect(exported).toEqual({
      name: 'Phishing',
      scope: 'reports',
      filters: { mode: 'and', filters: [{ key: ['objectLabel'], values: ['label--std'] }], filterGroups: [] },
      authorized_members: [{ id: 'group--std', access_right: MEMBER_ACCESS_RIGHT_VIEW }],
    });
  });

  it('throws on filters that are not valid JSON', async () => {
    await expect(exportSavedFilter(context, user, savedFilter({ filters: '{not json' }))).rejects.toThrow('Saved filter has invalid filters');
    expect(convertFilterGroupIds).not.toHaveBeenCalled();
  });
});
