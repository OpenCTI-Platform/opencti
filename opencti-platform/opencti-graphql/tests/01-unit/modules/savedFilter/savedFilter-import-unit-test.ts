import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/modules/savedFilter/savedFilter-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/savedFilter/savedFilter-domain')>()),
  addSavedFilter: vi.fn(),
  fieldPatchSavedFilter: vi.fn(),
  findSavedFiltersByNameAndScope: vi.fn(),
}));
vi.mock('../../../../src/utils/authorizedMembers', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/utils/authorizedMembers')>()),
  editAuthorizedMembers: vi.fn(),
}));
vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));
vi.mock('../../../../src/modules/workspace/workspace-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/workspace/workspace-utils')>()),
  convertFilterGroupIds: vi.fn(),
}));

import { addSavedFilter, fieldPatchSavedFilter, findSavedFiltersByNameAndScope } from '../../../../src/modules/savedFilter/savedFilter-domain';
import { editAuthorizedMembers } from '../../../../src/utils/authorizedMembers';
import { internalFindByIdsMapped } from '../../../../src/database/middleware-loader';
import { convertFilterGroupIds } from '../../../../src/modules/workspace/workspace-utils';
import { importSavedFilter } from '../../../../src/modules/savedFilter/savedFilter-import';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { ENTITY_TYPE_GROUP } from '../../../../src/schema/internalObject';
import { ENTITY_TYPE_USER } from '../../../../src/modules/user/user-types';
import { ENTITY_TYPE_SAVED_FILTER } from '../../../../src/modules/savedFilter/savedFilter-types';
import { KNOWLEDGE_KNSHAREFILTERS, MEMBER_ACCESS_ALL, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_VIEW } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test', draft_context: 'draft-id' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const GROUP_STANDARD = 'group--11111111-1111-4111-8111-111111111111';
const GROUP_INTERNAL = '22222222-2222-4222-8222-222222222222';
const COPY_STANDARD = 'group--33333333-3333-4333-8333-333333333333';
const COPY_INTERNAL = '44444444-4444-4444-8444-444444444444';
const USER_INTERNAL = '55555555-5555-4555-8555-555555555555';
const filters = { mode: 'and', filters: [{ key: ['entity_type'], values: ['Report'], operator: 'eq', mode: 'or' }], filterGroups: [] };
const configuration = (overrides: Record<string, unknown> = {}) => ({
  name: 'Phishing',
  scope: 'reports',
  filters,
  authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW }],
  ...overrides,
});
const entities = {
  [GROUP_STANDARD]: { internal_id: GROUP_INTERNAL, standard_id: GROUP_STANDARD, entity_type: ENTITY_TYPE_GROUP },
  [GROUP_INTERNAL]: { internal_id: GROUP_INTERNAL, standard_id: GROUP_STANDARD, entity_type: ENTITY_TYPE_GROUP },
  [COPY_STANDARD]: { internal_id: COPY_INTERNAL, standard_id: COPY_STANDARD, entity_type: ENTITY_TYPE_GROUP },
  [USER_INTERNAL]: { internal_id: USER_INTERNAL, standard_id: 'user--x', entity_type: ENTITY_TYPE_USER },
};
const existing = (overrides: Record<string, unknown> = {}) => ({
  id: 'saved-filter-id',
  name: 'Phishing',
  scope: 'reports',
  filters: JSON.stringify(filters),
  restricted_members: [{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }],
  ...overrides,
});
const run = (config: unknown, options: Record<string, unknown> = {}) => importSavedFilter(context, user, config, { mode: ConfigImportMode.Overwrite, ...options } as never);

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([]);
  vi.mocked(convertFilterGroupIds).mockResolvedValue({ unresolvedIds: [] });
  vi.mocked(internalFindByIdsMapped).mockImplementation(async (_c, _u, ids) => (
    Object.fromEntries((ids as string[]).filter((id) => id in entities).map((id) => [id, entities[id as keyof typeof entities]])) as never
  ));
});

describe('importSavedFilter', () => {
  describe('validation', () => {
    it('refuses an invalid configuration', async () => {
      const result = await run({ name: '', scope: 'reports', filters });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid', exists: false });
      expect(result.reason).toContain('name: Name is required');
      expect(addSavedFilter).not.toHaveBeenCalled();
    });

    it('refuses a dashboard variable in the filters', async () => {
      const withVariable = { mode: 'and', filters: [{ key: ['objectLabel'], values: ['$var:11111111-1111-4111-8111-111111111111'] }], filterGroups: [] };
      expect(await run(configuration({ filters: withVariable }))).toMatchObject({ status: 'failed', code: 'invalid', reason: 'Dashboard variables cannot be used in a saved filter' });
      expect(addSavedFilter).not.toHaveBeenCalled();
    });
  });

  describe('schema', () => {
    it('refuses a filter group mode that is not and/or', async () => {
      const result = await run(configuration({ filters: { ...filters, mode: 'xor' } }));
      expect(result).toMatchObject({ status: 'failed', code: 'invalid', exists: false });
      expect(addSavedFilter).not.toHaveBeenCalled();
    });

    it('refuses a filter operator or mode that is not a known one', async () => {
      const withOperator = { ...filters, filters: [{ key: ['entity_type'], values: ['Report'], operator: 'foo' }] };
      expect(await run(configuration({ filters: withOperator }))).toMatchObject({ status: 'failed', code: 'invalid' });
      const withMode = { ...filters, filters: [{ key: ['entity_type'], values: ['Report'], mode: 'xor' }] };
      expect(await run(configuration({ filters: withMode }))).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(addSavedFilter).not.toHaveBeenCalled();
    });

    it('accepts members with restriction groups', async () => {
      const members = [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [GROUP_STANDARD] }];
      expect(await run(configuration({ authorized_members: members }))).toMatchObject({ status: 'created' });
    });
  });

  describe('overwrite', () => {
    it('creates a saved filter that does not exist, with its filters and its members by internal id', async () => {
      const result = await run(configuration());
      expect(result).toMatchObject({ status: 'created', exists: false });
      expect(convertFilterGroupIds).toHaveBeenCalledWith({ ...context, draft_context: '' }, user, expect.anything(), 'stix');
      expect(addSavedFilter).toHaveBeenCalledWith(
        { ...context, draft_context: '' },
        user,
        { name: 'Phishing', scope: 'reports', filters: JSON.stringify(filters), authorized_members: [{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] },
      );
    });

    it('writes nothing in a dry run, and reserves the name', async () => {
      const reservedNames = new Set<string>();
      expect(await run(configuration(), { dryRun: true, reservedNames })).toMatchObject({ status: 'created', exists: false });
      expect(addSavedFilter).not.toHaveBeenCalled();
      expect(reservedNames).toEqual(new Set(['reports/Phishing']));
    });

    it('skips a saved filter that has the same filters and the same members', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing()] as never);
      expect(await run(configuration())).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
      expect(fieldPatchSavedFilter).not.toHaveBeenCalled();
      expect(editAuthorizedMembers).not.toHaveBeenCalled();
    });

    it('overwrites the filters of a saved filter that has other ones', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing({ filters: JSON.stringify({ mode: 'or', filters: [], filterGroups: [] }) })] as never);
      expect(await run(configuration())).toMatchObject({ status: 'overwritten', exists: true });
      expect(fieldPatchSavedFilter).toHaveBeenCalledWith({ ...context, draft_context: '' }, user, { id: 'saved-filter-id', input: [{ key: 'filters', value: [JSON.stringify(filters)] }] });
      expect(editAuthorizedMembers).not.toHaveBeenCalled();
    });

    it('overwrites the members, and keeps the users of the saved filter', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing({
        restricted_members: [{ id: USER_INTERNAL, access_right: 'admin' }, { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }],
      })] as never);
      const config = configuration({ authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_EDIT }] });
      expect(await run(config)).toMatchObject({ status: 'overwritten', exists: true });
      expect(fieldPatchSavedFilter).not.toHaveBeenCalled();
      expect(editAuthorizedMembers).toHaveBeenCalledWith({ ...context, draft_context: '' }, user, {
        entityId: 'saved-filter-id',
        input: [{ id: USER_INTERNAL, access_right: 'admin' }, { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_EDIT }],
        requiredCapabilities: [KNOWLEDGE_KNSHAREFILTERS],
        entityType: ENTITY_TYPE_SAVED_FILTER,
      });
    });

    it('keeps a user of the saved filter with its restriction groups unchanged', async () => {
      const restricted = { id: USER_INTERNAL, access_right: 'admin', groups_restriction_ids: [GROUP_INTERNAL] };
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing({
        restricted_members: [restricted, { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }],
      })] as never);
      const config = configuration({ authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_EDIT }] });
      expect(await run(config)).toMatchObject({ status: 'overwritten' });
      expect(editAuthorizedMembers).toHaveBeenCalledWith(expect.anything(), user, expect.objectContaining({
        input: [restricted, { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_EDIT }],
      }));
    });

    it('treats the same member with other restrictions as another rule, and deduplicates the same one', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing({ restricted_members: [] })] as never);
      const config = configuration({
        authorized_members: [
          { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW },
          { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [COPY_STANDARD] },
          { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [COPY_STANDARD] },
          { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW },
        ],
      });
      await run(config);
      expect(editAuthorizedMembers).toHaveBeenCalledWith(expect.anything(), user, expect.objectContaining({
        input: [
          { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW },
          { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [COPY_INTERNAL] },
        ],
      }));
    });

    it('is changed when only the restrictions of a member differ', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing()] as never);
      const config = configuration({ authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [COPY_STANDARD] }] });
      expect(await run(config)).toMatchObject({ status: 'overwritten' });
    });

    it('writes nothing to an existing saved filter in a dry run', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing({ filters: '{}' })] as never);
      expect(await run(configuration(), { dryRun: true })).toMatchObject({ status: 'overwritten', exists: true });
      expect(fieldPatchSavedFilter).not.toHaveBeenCalled();
      expect(editAuthorizedMembers).not.toHaveBeenCalled();
    });

    it('refuses two saved filters with the same name in the scope', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing(), existing({ id: 'other' })] as never);
      expect(await run(configuration())).toMatchObject({ status: 'failed', code: 'ambiguous', exists: true });
      expect(fieldPatchSavedFilter).not.toHaveBeenCalled();
    });

    it('refuses a name that an earlier item of the bundle holds', async () => {
      const reservedNames = new Set(['reports/Phishing']);
      expect(await run(configuration(), { reservedNames })).toMatchObject({ status: 'failed', code: 'duplicate', exists: false });
      expect(addSavedFilter).not.toHaveBeenCalled();
    });
  });

  describe('bundle keys', () => {
    it.each([ConfigImportMode.Overwrite, ConfigImportMode.Copy])('refuses a second item with the same scope and name in %s mode', async (mode) => {
      const bundleKeys = new Set<string>();
      expect(await run(configuration(), { mode, dryRun: true, bundleKeys })).toMatchObject({ status: 'created' });
      expect(bundleKeys).toEqual(new Set(['reports/Phishing']));
      expect(await run(configuration(), { mode, dryRun: true, bundleKeys })).toMatchObject({
        status: 'failed',
        code: 'duplicate',
        reason: 'Another saved filter of the bundle has this name',
        exists: false,
      });
    });

    it('refuses an overwrite after a copy of the same name, with one shared set', async () => {
      const bundleKeys = new Set<string>();
      await run(configuration(), { mode: ConfigImportMode.Copy, dryRun: true, bundleKeys });
      expect(await run(configuration(), { mode: ConfigImportMode.Overwrite, dryRun: true, bundleKeys })).toMatchObject({ status: 'failed', code: 'duplicate' });
    });

    it('accepts the same name in another scope', async () => {
      const bundleKeys = new Set(['reports/Phishing']);
      expect(await run(configuration({ scope: 'malwares' }), { bundleKeys })).toMatchObject({ status: 'created' });
    });
  });

  describe('copy', () => {
    it('adds the saved filter under its name when it is free', async () => {
      const result = await run(configuration(), { mode: ConfigImportMode.Copy });
      expect(result).toMatchObject({ status: 'created', exists: false });
      expect(result.reason).toBeUndefined();
      expect(addSavedFilter).toHaveBeenCalledWith(expect.anything(), user, expect.objectContaining({ name: 'Phishing' }));
    });

    it('adds the saved filter under a free name when it is taken', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockImplementation(async (_c, _u, name) => (name === 'Phishing' ? [existing()] : []) as never);
      const result = await run(configuration(), { mode: ConfigImportMode.Copy });
      expect(result).toMatchObject({ status: 'created', exists: true, reason: 'Added as "Phishing (1)"' });
      expect(addSavedFilter).toHaveBeenCalledWith(expect.anything(), user, expect.objectContaining({ name: 'Phishing (1)' }));
    });

    it('does not take a name reserved by an earlier item, and reserves its own in a dry run', async () => {
      const reservedNames = new Set(['reports/Phishing']);
      const result = await run(configuration(), { mode: ConfigImportMode.Copy, dryRun: true, reservedNames });
      expect(result).toMatchObject({ status: 'created', reason: 'Added as "Phishing (1)"' });
      expect(reservedNames).toEqual(new Set(['reports/Phishing', 'reports/Phishing (1)']));
      expect(addSavedFilter).not.toHaveBeenCalled();
    });
  });

  describe('references', () => {
    it('keeps the filter values the platform does not have, and reports them', async () => {
      vi.mocked(convertFilterGroupIds).mockResolvedValue({ unresolvedIds: ['identity--missing-1', 'identity--missing-2'] });
      const result = await run(configuration());
      expect(result).toMatchObject({ status: 'created', reason: 'Filter values not found, kept as they are: identity--missing-1, identity--missing-2' });
      expect(addSavedFilter).toHaveBeenCalledOnce();
    });

    it('does not report a filter value that an earlier item of a dry run creates', async () => {
      vi.mocked(convertFilterGroupIds).mockResolvedValue({ unresolvedIds: ['label--planned', 'label--missing'] });
      const result = await run(configuration(), { dryRun: true, plannedIds: new Set(['label--planned']) });
      expect(result.reason).toBe('Filter values not found, kept as they are: label--missing');
    });

    it('leaves out a member the platform does not have, and reports it', async () => {
      const config = configuration({ authorized_members: [{ id: 'group--missing', access_right: MEMBER_ACCESS_RIGHT_VIEW }, { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW }] });
      const result = await run(config);
      expect(result).toMatchObject({ status: 'created', reason: 'Members not found, left out: group--missing' });
      expect(addSavedFilter).toHaveBeenCalledWith(
        expect.anything(),
        user,
        expect.objectContaining({ authorized_members: [{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] }),
      );
    });

    it('does not report a member that an earlier item of a dry run creates', async () => {
      const config = configuration({ authorized_members: [{ id: 'group--planned', access_right: MEMBER_ACCESS_RIGHT_VIEW }] });
      const result = await run(config, { dryRun: true, plannedIds: new Set(['group--planned']) });
      expect(result.reason).toBeUndefined();
    });

    it('keeps the whole platform as a member, without looking it up', async () => {
      const config = configuration({ authorized_members: [{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] });
      await run(config);
      expect(internalFindByIdsMapped).not.toHaveBeenCalled();
      expect(addSavedFilter).toHaveBeenCalledWith(
        expect.anything(),
        user,
        expect.objectContaining({ authorized_members: [{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] }),
      );
    });

    it('shares the saved filter with the copy of a group imported as a copy', async () => {
      const targets = new Map([[GROUP_STANDARD, COPY_STANDARD]]);
      await run(configuration(), { targets });
      expect(addSavedFilter).toHaveBeenCalledWith(
        expect.anything(),
        user,
        expect.objectContaining({ authorized_members: [{ id: COPY_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] }),
      );
    });

    it('resolves the restriction groups, through the targets too', async () => {
      const members = [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [GROUP_STANDARD, COPY_STANDARD] }];
      await run(configuration({ authorized_members: members }), { targets: new Map([[GROUP_STANDARD, COPY_STANDARD]]) });
      expect(addSavedFilter).toHaveBeenCalledWith(expect.anything(), user, expect.objectContaining({
        authorized_members: [{ id: COPY_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [COPY_INTERNAL, COPY_INTERNAL] }],
      }));
    });

    it('leaves out a member whose restriction group is missing or is not a group, and reports it', async () => {
      const config = configuration({
        authorized_members: [
          { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: ['group--missing'] },
          { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [USER_INTERNAL] },
          { id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_EDIT },
        ],
      });
      const result = await run(config);
      expect(result.reason).toBe(`Members not found, left out: ${GROUP_STANDARD}, ${MEMBER_ACCESS_ALL}`);
      expect(addSavedFilter).toHaveBeenCalledWith(expect.anything(), user, expect.objectContaining({
        authorized_members: [{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_EDIT }],
      }));
    });

    it('does not report nor push a member restricted to a group planned by an earlier item of a dry run', async () => {
      const members = [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: ['group--planned'] }];
      const result = await run(configuration({ authorized_members: members }), { dryRun: true, plannedIds: new Set(['group--planned']) });
      expect(result.reason).toBeUndefined();
    });

    it('reports the missing references after the unchanged reason', async () => {
      vi.mocked(findSavedFiltersByNameAndScope).mockResolvedValue([existing()] as never);
      vi.mocked(convertFilterGroupIds).mockResolvedValue({ unresolvedIds: ['label--missing'] });
      const config = configuration({ authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW }, { id: 'group--missing', access_right: MEMBER_ACCESS_RIGHT_VIEW }] });
      expect(await run(config)).toMatchObject({
        status: 'skipped',
        code: 'unchanged',
        reason: 'Already up to date\nFilter values not found, kept as they are: label--missing\nMembers not found, left out: group--missing',
      });
    });

    it('leaves out a member whose group is not imported', async () => {
      const targets = new Map([[GROUP_STANDARD, null]]);
      expect(await run(configuration(), { targets })).toMatchObject({ reason: `Members not found, left out: ${GROUP_STANDARD}` });
    });
  });
});
