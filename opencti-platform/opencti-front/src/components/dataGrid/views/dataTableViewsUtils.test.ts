import { describe, expect, it } from 'vitest';
import {
  buildViewOptions,
  canManageView,
  type DataTableViewLike,
  getSavableSort,
  getViewSort,
  isViewModified,
  parseViewColumns,
  selectionFromDefault,
  selectionFromView,
} from './dataTableViewsUtils';

const column = (id: string, visible = true, percentWidth = 20) => ({ id, visible, percentWidth });
const view = (columns: unknown, extra: Partial<DataTableViewLike> = {}): DataTableViewLike => ({
  id: 'view-id',
  name: 'My view',
  columns: JSON.stringify(columns),
  ...extra,
});
const options = {
  catalogIds: ['name', 'createdBy', 'created', 'objectAssignee', 'x_opencti_cf_score'],
  defaultColumnIds: ['name', 'createdBy', 'created'],
  lockedColumnId: 'name',
};

describe('parseViewColumns', () => {
  it('should return the well formed columns', () => {
    expect(parseViewColumns(JSON.stringify([column('name'), column('created', false, 12.5)]))).toEqual([column('name'), column('created', false, 12.5)]);
  });

  it('should never throw on a malformed value', () => {
    expect(parseViewColumns('not json')).toEqual([]);
    expect(parseViewColumns('{}')).toEqual([]);
    expect(parseViewColumns(JSON.stringify([{ id: 'name' }, 'created', null, column('created')]))).toEqual([column('created')]);
  });
});

describe('getViewSort', () => {
  it('should read the sort of a view, ascending unless it is desc', () => {
    expect(getViewSort({ order_by: 'created', order_mode: 'desc' })).toEqual({ sortBy: 'created', orderAsc: false });
    expect(getViewSort({ order_by: 'name', order_mode: 'asc' })).toEqual({ sortBy: 'name', orderAsc: true });
    expect(getViewSort({ order_by: 'name' })).toEqual({ sortBy: 'name', orderAsc: true });
  });

  it('should have no sort without an attribute', () => {
    expect(getViewSort({ order_mode: 'desc' })).toBeUndefined();
    expect(getViewSort({ order_by: null, order_mode: null })).toBeUndefined();
  });
});

describe('selectionFromView', () => {
  it('should keep the order and the visibility of the view, custom fields included', () => {
    const selection = selectionFromView(view([column('name'), column('x_opencti_cf_score'), column('created', false), column('createdBy')]), options);
    expect(selection).toEqual([
      { id: 'name', visible: true },
      { id: 'x_opencti_cf_score', visible: true },
      { id: 'created', visible: false },
      { id: 'createdBy', visible: true },
    ]);
  });

  it('should ignore an attribute that is not in the catalog any more', () => {
    const selection = selectionFromView(view([column('name'), column('x_opencti_cf_deleted'), column('created')]), options);
    expect(selection.map(({ id }) => id)).not.toContain('x_opencti_cf_deleted');
  });

  it('should keep hidden the default columns the view does not know', () => {
    const selection = selectionFromView(view([column('name'), column('objectAssignee')]), options);
    expect(selection).toEqual([
      { id: 'name', visible: true },
      { id: 'objectAssignee', visible: true },
      { id: 'createdBy', visible: false },
      { id: 'created', visible: false },
    ]);
  });

  it('should keep the main column visible and a column only once', () => {
    const selection = selectionFromView(view([column('name', false), column('created'), column('created', false)]), options);
    expect(selection.find(({ id }) => id === 'name')?.visible).toBe(true);
    expect(selection.filter(({ id }) => id === 'created')).toHaveLength(1);
  });
});

describe('selectionFromDefault', () => {
  it('should display every default column', () => {
    expect(selectionFromDefault(['name', 'created'])).toEqual([{ id: 'name', visible: true }, { id: 'created', visible: true }]);
  });
});

describe('isViewModified', () => {
  const saved = view([column('name'), column('created'), column('createdBy', false)], { order_by: 'created', order_mode: 'desc' });
  const sameSelection = [{ id: 'name', visible: true }, { id: 'created', visible: true }, { id: 'createdBy', visible: false }];
  const sameSort = { sortBy: 'created', orderAsc: false };

  it('should not be modified when the displayed columns and the sort are the same', () => {
    expect(isViewModified(saved, sameSelection, options, sameSort)).toBe(false);
  });

  it('should not count a hidden column, nor an attribute that is not in the catalog', () => {
    const selection = [...sameSelection, { id: 'objectAssignee', visible: false }];
    expect(isViewModified(saved, selection, options, sameSort)).toBe(false);
  });

  it('should be modified when a column is shown, hidden or moved', () => {
    expect(isViewModified(saved, [...sameSelection, { id: 'objectAssignee', visible: true }], options, sameSort)).toBe(true);
    expect(isViewModified(saved, [{ id: 'name', visible: true }, { id: 'created', visible: false }, { id: 'createdBy', visible: false }], options, sameSort)).toBe(true);
    expect(isViewModified(saved, [{ id: 'created', visible: true }, { id: 'name', visible: true }, { id: 'createdBy', visible: false }], options, sameSort)).toBe(true);
  });

  it('should be modified when the sort is not the one of the view', () => {
    expect(isViewModified(saved, sameSelection, options, { sortBy: 'created', orderAsc: true })).toBe(true);
    expect(isViewModified(saved, sameSelection, options, { sortBy: 'name', orderAsc: false })).toBe(true);
    expect(isViewModified(saved, sameSelection, options, undefined)).toBe(true);
  });

  it('should ignore the sort when the view has none', () => {
    const withoutSort = view([column('name'), column('created'), column('createdBy', false)]);
    expect(isViewModified(withoutSort, sameSelection, options, { sortBy: 'name', orderAsc: true })).toBe(false);
  });
});

describe('buildViewOptions', () => {
  const views = [
    view([], { id: '1', name: 'Zeta', creator_id: 'me' }),
    view([], { id: '2', name: 'Alpha', creator_id: 'someone' }),
    view([], { id: '3', name: 'Beta', creator_id: 'me' }),
    view([], { id: '4', name: 'Aardvark', creator_id: 'someone-else' }),
  ];

  it('should list the views of the user first, then the shared ones, alphabetically', () => {
    const { mine, shared } = buildViewOptions(views, 'me');
    expect(mine.map(({ name }) => name)).toEqual(['Beta', 'Zeta']);
    expect(shared.map(({ name }) => name)).toEqual(['Aardvark', 'Alpha']);
  });
});

describe('canManageView', () => {
  it('should let the creator, or whoever can share views, manage a view', () => {
    expect(canManageView({ creator_id: 'me' }, 'me', false)).toBe(true);
    expect(canManageView({ creator_id: 'someone' }, 'me', true)).toBe(true);
    expect(canManageView({ creator_id: 'someone' }, 'me', false)).toBe(false);
    // A member shared as admin ("can manage") manages the view, a member who can only see it does not
    expect(canManageView({ creator_id: 'someone', currentUserAccessRight: 'admin' }, 'me', false)).toBe(true);
    expect(canManageView({ creator_id: 'someone', currentUserAccessRight: 'view' }, 'me', false)).toBe(false);
  });
});

describe('getSavableSort', () => {
  const isSortable = (id: string) => ['created', 'name'].includes(id);

  it('should keep the sort of a sortable column', () => {
    expect(getSavableSort({ sortBy: 'created', orderAsc: false }, isSortable)).toEqual({ sortBy: 'created', orderAsc: false });
    expect(getSavableSort({ sortBy: 'name' }, isSortable)).toEqual({ sortBy: 'name', orderAsc: true });
  });

  it('should drop the sort of a column that cannot be sorted or no sort', () => {
    expect(getSavableSort({ sortBy: 'objectAssignee', orderAsc: true }, isSortable)).toBeUndefined();
    expect(getSavableSort(undefined, isSortable)).toBeUndefined();
    expect(getSavableSort({ orderAsc: true }, isSortable)).toBeUndefined();
  });
});
