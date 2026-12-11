import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  addDataTableView,
  dataTableViewEditAuthorizedMembers,
  deleteDataTableView,
  fieldPatchDataTableView,
  findDataTableView,
  findDataTableViewPaginated,
} from '../../../../src/modules/dataTableView/dataTableView-domain';
import { ENTITY_TYPE_DATATABLE_VIEW } from '../../../../src/modules/dataTableView/dataTableView-types';
import { createInternalObject, deleteInternalObject } from '../../../../src/domain/internalObject';
import { updateAttribute } from '../../../../src/database/middleware';
import { storeLoadById } from '../../../../src/database/middleware-loader';
import { enforceEnableFeatureFlag, isUserHasCapability } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/utils/access', async () => {
  const actual: any = await vi.importActual('../../../../src/utils/access');
  return { ...actual, enforceEnableFeatureFlag: vi.fn(), isUserHasCapability: vi.fn() };
});
vi.mock('../../../../src/domain/internalObject', () => ({
  createInternalObject: vi.fn().mockResolvedValue({ id: 'view-id' }),
  deleteInternalObject: vi.fn().mockResolvedValue('view-id'),
}));
vi.mock('../../../../src/database/middleware', () => ({
  updateAttribute: vi.fn().mockResolvedValue({ element: { id: 'view-id', name: 'My view' } }),
}));
vi.mock('../../../../src/database/middleware-loader', () => ({
  storeLoadById: vi.fn(),
  pageEntitiesConnection: vi.fn(),
}));
vi.mock('../../../../src/listener/UserActionListener', () => ({ publishUserAction: vi.fn() }));

const context = { user: { id: 'user-id' } } as AuthContext;
const user = { id: 'user-id', groups: [], organizations: [], roles: [], capabilities: [] } as unknown as AuthUser;
const columns = JSON.stringify([{ id: 'name', visible: true, percentWidth: 30 }]);
const validInput = { name: 'My view', scope: 'view-reports', columns };

// A view is always restricted: its creator is its admin, the other members have the access right they were given.
const viewCreatedBy = (creatorId: string, members: { id: string; access_right: string }[] = []) => ({
  id: 'view-id',
  creator_id: [creatorId],
  restricted_members: [{ id: creatorId, access_right: 'admin' }, ...members],
});

describe('DataTableView domain', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(isUserHasCapability).mockReturnValue(false);
  });

  describe('when the feature is disabled', () => {
    it.each([
      ['find', () => findDataTableView(context, user, 'view-id')],
      ['list', () => findDataTableViewPaginated(context, user, {})],
      ['patch', () => fieldPatchDataTableView(context, user, { id: 'view-id', input: [] })],
      ['delete', () => deleteDataTableView(context, user, 'view-id')],
      ['share', () => dataTableViewEditAuthorizedMembers(context, user, 'view-id', [])],
    ])('should refuse to %s a view', async (_name, call) => {
      vi.mocked(enforceEnableFeatureFlag).mockImplementationOnce(() => {
        throw new Error('Feature is disabled');
      });
      await expect(Promise.resolve().then(call)).rejects.toThrowError('Feature is disabled');
      expect(enforceEnableFeatureFlag).toHaveBeenCalledWith('DATATABLE_VIEWS');
      expect(storeLoadById).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
      expect(deleteInternalObject).not.toHaveBeenCalled();
    });
  });

  describe('addDataTableView', () => {
    it('should be refused when the feature is disabled', () => {
      vi.mocked(enforceEnableFeatureFlag).mockImplementationOnce(() => {
        throw new Error('Feature is disabled');
      });
      expect(() => addDataTableView(context, user, validInput)).toThrowError('Feature is disabled');
      expect(enforceEnableFeatureFlag).toHaveBeenCalledWith('DATATABLE_VIEWS');
      expect(createInternalObject).not.toHaveBeenCalled();
    });

    it('should make the creator the admin of the view', async () => {
      await addDataTableView(context, user, validInput);
      const [, , created, entityType] = vi.mocked(createInternalObject).mock.calls[0];
      expect(entityType).toEqual(ENTITY_TYPE_DATATABLE_VIEW);
      expect(created.restricted_members).toEqual([{ id: 'user-id', access_right: 'admin' }]);
    });

    it('should make the creator the admin even when the members chosen list them with a lower right, and drop invalid rights', async () => {
      vi.mocked(isUserHasCapability).mockReturnValue(true);
      await addDataTableView(context, user, {
        ...validInput,
        authorized_members: [
          { id: 'user-id', access_right: 'view' },
          { id: 'other-id', access_right: 'view' },
          { id: 'third-id', access_right: 'not-a-right' },
        ],
      });
      const [, , created] = vi.mocked(createInternalObject).mock.calls[0];
      expect(created.restricted_members).toEqual([
        { id: 'other-id', access_right: 'view' },
        { id: 'user-id', access_right: 'admin' },
      ]);
    });

    it('should ignore the members chosen by a user who cannot share, and never pass them on', async () => {
      await addDataTableView(context, user, { ...validInput, authorized_members: [{ id: 'other-id', access_right: 'view' }] });
      const [, , created] = vi.mocked(createInternalObject).mock.calls[0];
      expect(created.restricted_members).toEqual([{ id: 'user-id', access_right: 'admin' }]);
      expect(created).not.toHaveProperty('authorized_members');
    });

    it('should keep the members chosen by a user who can share, with the creator as admin', async () => {
      vi.mocked(isUserHasCapability).mockReturnValue(true);
      await addDataTableView(context, user, { ...validInput, authorized_members: [{ id: 'other-id', access_right: 'view' }] });
      const [, , created] = vi.mocked(createInternalObject).mock.calls[0];
      expect(created.restricted_members).toEqual([
        { id: 'other-id', access_right: 'view' },
        { id: 'user-id', access_right: 'admin' },
      ]);
      expect(created).not.toHaveProperty('authorized_members');
    });

    it('should create the view out of the draft', async () => {
      await addDataTableView({ ...context, draft_context: 'draft-id' }, user, validInput);
      expect(vi.mocked(createInternalObject).mock.calls[0][0].draft_context).toEqual('');
    });

    it('should refuse an invalid name, list, columns or sort', () => {
      expect(() => addDataTableView(context, user, { ...validInput, name: ' a ' })).toThrowError('name must have');
      expect(() => addDataTableView(context, user, { ...validInput, scope: '' })).toThrowError('list key');
      expect(() => addDataTableView(context, user, { ...validInput, columns: '{}' })).toThrowError('must be an array');
      expect(() => addDataTableView(context, user, { ...validInput, order_mode: 'up' })).toThrowError('asc or desc');
      expect(createInternalObject).not.toHaveBeenCalled();
    });

    it('should create a view with its filters and its number of rows per page', async () => {
      const filters = JSON.stringify({ mode: 'and', filters: [{ key: 'entity_type', values: ['Report'], operator: 'eq', mode: 'or' }], filterGroups: [] });
      await addDataTableView(context, user, { ...validInput, filters, page_size: 50 });
      const [, , created] = vi.mocked(createInternalObject).mock.calls[0];
      expect(created).toMatchObject({ filters, page_size: 50 });
    });

    it('should keep the redirection mode of the list, and refuse a value that is not a short lowercase name', async () => {
      await addDataTableView(context, user, { ...validInput, redirection_mode: 'knowledge' });
      expect(vi.mocked(createInternalObject).mock.calls[0][2]).toMatchObject({ redirection_mode: 'knowledge' });
      expect(() => addDataTableView(context, user, { ...validInput, redirection_mode: 'Not A Mode!' })).toThrowError('redirection mode');
    });

    it('should refuse invalid filters or number of rows per page', () => {
      expect(() => addDataTableView(context, user, { ...validInput, filters: '{}' })).toThrowError('mode of a filter group');
      expect(() => addDataTableView(context, user, { ...validInput, page_size: 0 })).toThrowError('rows per page');
      expect(createInternalObject).not.toHaveBeenCalled();
    });
  });

  describe('deleteDataTableView', () => {
    it('should let the creator delete the view', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      await deleteDataTableView(context, user, 'view-id');
      expect(deleteInternalObject).toHaveBeenCalled();
    });

    it('should refuse a user who can share views but is only a member who sees the view', async () => {
      vi.mocked(isUserHasCapability).mockReturnValue(true);
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id', [{ id: 'user-id', access_right: 'view' }]) as never);
      await expect(deleteDataTableView(context, user, 'view-id')).rejects.toThrowError('permission to delete');
      expect(deleteInternalObject).not.toHaveBeenCalled();
    });

    it('should let a member who can manage the view delete it', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id', [{ id: 'user-id', access_right: 'admin' }]) as never);
      await deleteDataTableView(context, user, 'view-id');
      expect(deleteInternalObject).toHaveBeenCalled();
    });

    it('should refuse another user without the capability to share', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id') as never);
      await expect(deleteDataTableView(context, user, 'view-id')).rejects.toThrowError('permission to delete');
      expect(deleteInternalObject).not.toHaveBeenCalled();
    });

    it('should refuse a member who can only see or edit the view', async () => {
      for (const access_right of ['view', 'use', 'edit']) {
        vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id', [{ id: 'user-id', access_right }]) as never);
        await expect(deleteDataTableView(context, user, 'view-id')).rejects.toThrowError('permission to delete');
      }
      expect(deleteInternalObject).not.toHaveBeenCalled();
    });

    it('should refuse a view that cannot be seen', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(undefined as never);
      await expect(deleteDataTableView(context, user, 'view-id')).rejects.toThrowError('permission to delete');
    });
  });

  describe('fieldPatchDataTableView', () => {
    const patch = (input: { key: string; value: unknown[] }[]) => fieldPatchDataTableView(context, user, { id: 'view-id', input: input as never });

    it('should update the columns of a view for its creator', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      await patch([{ key: 'columns', value: [columns] }, { key: 'order_by', value: ['created_at'] }]);
      expect(updateAttribute).toHaveBeenCalled();
    });

    it('should update the redirection mode, and refuse an invalid one', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      await patch([{ key: 'redirection_mode', value: ['content'] }]);
      expect(updateAttribute).toHaveBeenCalledTimes(1);
      await expect(patch([{ key: 'redirection_mode', value: ['../etc'] }])).rejects.toThrowError('redirection mode');
      expect(updateAttribute).toHaveBeenCalledTimes(1);
    });

    it('should update the filters and the number of rows per page, and clear the filters', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      const filters = JSON.stringify({ mode: 'or', filters: [], filterGroups: [] });
      await patch([{ key: 'filters', value: [filters] }, { key: 'page_size', value: [100] }]);
      await patch([{ key: 'filters', value: [null] }]);
      expect(updateAttribute).toHaveBeenCalledTimes(2);
    });

    it('should let a member who can manage the view update it', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id', [{ id: 'user-id', access_right: 'admin' }]) as never);
      await patch([{ key: 'name', value: ['Renamed view'] }]);
      expect(updateAttribute).toHaveBeenCalled();
    });

    it('should refuse a member who can only see the view', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id', [{ id: 'user-id', access_right: 'view' }]) as never);
      await expect(patch([{ key: 'name', value: ['Renamed view'] }])).rejects.toThrowError('permission to update');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should refuse invalid filters or number of rows per page', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      await expect(patch([{ key: 'filters', value: ['not json'] }])).rejects.toThrowError('not a JSON');
      await expect(patch([{ key: 'page_size', value: ['25'] }])).rejects.toThrowError('rows per page');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should refuse a user who can share views but is only a member who sees the view', async () => {
      vi.mocked(isUserHasCapability).mockReturnValue(true);
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id', [{ id: 'user-id', access_right: 'view' }]) as never);
      await expect(patch([{ key: 'name', value: ['Renamed view'] }])).rejects.toThrowError('permission to update');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should refuse an attribute that cannot be updated', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      await expect(patch([{ key: 'scope', value: ['another-list'] }])).rejects.toThrowError('cannot be updated');
      await expect(patch([{ key: 'restricted_members', value: ['{}'] }])).rejects.toThrowError('cannot be updated');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should refuse invalid values', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('user-id') as never);
      await expect(patch([{ key: 'columns', value: ['not json'] }])).rejects.toThrowError('not a JSON');
      await expect(patch([{ key: 'name', value: [''] }])).rejects.toThrowError('name must have');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should refuse another user without the capability to share', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(viewCreatedBy('other-id') as never);
      await expect(patch([{ key: 'name', value: ['Renamed view'] }])).rejects.toThrowError('permission to update');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should refuse a view that cannot be seen', async () => {
      vi.mocked(storeLoadById).mockResolvedValue(undefined as never);
      await expect(patch([{ key: 'name', value: ['Renamed view'] }])).rejects.toThrowError('cannot be found');
    });
  });
});
