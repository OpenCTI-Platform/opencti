import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getEntityFromCache } from '../../../src/database/cache';
import { pageEntitiesConnection } from '../../../src/database/middleware-loader';
import { filterMembersUsersWithUsersOrgs, FilterMembersMode, SETTINGS_SET_ACCESSES, SYSTEM_USER } from '../../../src/utils/access';

// Plain factories: with importOriginal, the circular import between middleware-loader and access gives access the real module
vi.mock('../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn(),
}));
vi.mock('../../../src/database/middleware-loader', () => ({
  pageEntitiesConnection: vi.fn(),
}));

// Direct organizations of each user
const organizationsByUser: Record<string, string[]> = {
  'viewer-id': ['organization-a'],
  'colleague-id': ['organization-a', 'organization-b'],
  'stranger-id': ['organization-b'],
  'orphan-id': [],
  'connector-id': ['organization-b'],
};

const context = {} as never;
const viewer = { id: 'viewer-id', capabilities: [{ name: 'KNOWLEDGE' }] } as never;
const member = (id: string, extra = {}) => ({ id, name: `name of ${id}`, user_email: `${id}@test.io`, ...extra }) as never;
const withSettings = (settings: object) => vi.mocked(getEntityFromCache).mockResolvedValue(settings as never);
const visibleNames = async (user: never, members: never[], mode?: FilterMembersMode) => {
  const result = await filterMembersUsersWithUsersOrgs(context, user, members, mode);
  return result.map((m) => m.name);
};

describe('filterMembersUsersWithUsersOrgs', () => {
  beforeEach(() => {
    vi.mocked(getEntityFromCache).mockReset();
    vi.mocked(pageEntitiesConnection).mockReset();
    vi.mocked(pageEntitiesConnection).mockImplementation(async (_context, _user, _types, args) => {
      const filters = JSON.stringify(args?.filters);
      const userId = Object.keys(organizationsByUser).find((id) => filters.includes(`"${id}"`)) as string;
      return { edges: organizationsByUser[userId].map((id) => ({ node: { id } })) } as never;
    });
    withSettings({ platform_organization: 'platform-organization', view_all_users: false });
  });

  it('keeps the names of the members of a shared organization and of the members without organization', async () => {
    expect(await visibleNames(viewer, [member('colleague-id'), member('orphan-id')]))
      .toEqual(['name of colleague-id', 'name of orphan-id']);
  });

  it('restricts the name and the email of a member of another organization only', async () => {
    const [restricted] = await filterMembersUsersWithUsersOrgs(context, viewer, [member('stranger-id')]);

    expect(restricted).toMatchObject({ id: 'stranger-id', name: 'Restricted', user_email: 'Restricted' });
    expect(restricted.representative).toEqual({ main: 'Restricted', secondary: 'Restricted' });
  });

  it('removes a member of another organization in exclude mode', async () => {
    expect(await visibleNames(viewer, [member('stranger-id'), member('colleague-id')], FilterMembersMode.EXCLUDE))
      .toEqual(['name of colleague-id']);
  });

  it('keeps the names of the viewer, of internal users and of service accounts', async () => {
    const members = [member('viewer-id'), member(SYSTEM_USER.id), member('connector-id', { user_service_account: true })];

    expect(await visibleNames(viewer, members))
      .toEqual(['name of viewer-id', `name of ${SYSTEM_USER.id}`, 'name of connector-id']);
  });

  it('keeps every name for a user who manages accesses', async () => {
    const administrator = { id: 'viewer-id', capabilities: [{ name: SETTINGS_SET_ACCESSES }] } as never;

    expect(await visibleNames(administrator, [member('stranger-id')])).toEqual(['name of stranger-id']);
  });

  it('keeps every name without platform organization when all users are visible', async () => {
    withSettings({ view_all_users: true });

    expect(await visibleNames(viewer, [member('stranger-id')])).toEqual(['name of stranger-id']);
  });

  it('applies the restriction without platform organization when all users are not visible', async () => {
    withSettings({ view_all_users: false });

    expect(await visibleNames(viewer, [member('stranger-id')])).toEqual(['Restricted']);
  });
});
