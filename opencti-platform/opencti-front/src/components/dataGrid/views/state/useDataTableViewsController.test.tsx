import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { resolveOpenView } from '../model/dataTableOpenView';
import useDataTableViewsController from './useDataTableViewsController';
import type { DataTableViewsSource } from '../model/dataTableViewTypes';
import useDataTableViewMutations from '../api/useDataTableViewMutations';
import useAuth from '../../../../utils/hooks/useAuth';
import useGranted from '../../../../utils/hooks/useGranted';
import { MESSAGING$ } from '../../../../relay/environment';
import type { ViewDefaults, ViewState } from '../model/dataTableViewState';
import type { DataTableViewNode } from '../model/dataTableViewTypes';

vi.mock('../api/useDataTableViewMutations', () => ({ default: vi.fn() }));
vi.mock('../../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useAuth')>()),
  default: vi.fn(),
}));
vi.mock('../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useGranted')>()),
  default: vi.fn(),
}));
vi.mock('../../../i18n', () => ({
  useFormatter: () => ({
    t_i18n: (message: string, options?: { values?: Record<string, string> }) => Object.entries(options?.values ?? {})
      .reduce((text, [key, value]) => text.replace(`{${key}}`, value), message),
  }),
}));

const KEY = 'view-reports';
const defaults: ViewDefaults = { initialSortBy: 'created_at', initialOrderAsc: false, defaultColumnIds: ['name', 'createdBy'] };
const column = (id: string) => ({ id, visible: true, percentWidth: 20 });
const working: ViewState = { columns: [column('name'), column('confidence')], sortBy: 'name', orderAsc: true, pageSize: 50 };
const view = (id: string, name: string) => ({ id, name, scope: KEY, columns: '[]', filters: null, page_size: null, order_by: null, order_mode: null, creator_id: 'me', currentUserAccessRight: 'admin', authorizedMembers: [] }) as unknown as DataTableViewNode;

describe('useDataTableViewsController', () => {
  const mutations = {
    addView: vi.fn(),
    updateView: vi.fn(),
    editView: vi.fn(),
    deleteView: vi.fn(),
    isSaving: false,
    isDeleting: false,
  };
  const source: DataTableViewsSource = {
    initialViewId: 'default',
    views: [view('v1', 'Daily triage')],
    preferences: { pinned: ['default', 'v1'] },
    savePreferences: vi.fn(),
    addView: vi.fn(),
    replaceView: vi.fn(),
    removeView: vi.fn(),
  };
  const applyWorking = vi.fn();
  const applyFilters = vi.fn();

  const setup = (overrides: Partial<Parameters<typeof useDataTableViewsController>[0]> = {}) => {
    const viewsSource = overrides.source ?? source;
    const openView = resolveOpenView(KEY, viewsSource.initialViewId, viewsSource.views, defaults);
    return renderHook(() => useDataTableViewsController({
      storageKey: KEY,
      source,
      openView,
      defaults,
      working,
      applyWorking,
      applyFilters,
      getDefaultColumns: () => defaults.defaultColumnIds.map(column),
      isSortable: (id) => id === 'name',
      listLabel: 'Reports',
      ...overrides,
    }));
  };

  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    (useDataTableViewMutations as Mock).mockReturnValue(mutations);
    (useAuth as Mock).mockReturnValue({ me: { id: 'me' } });
    (useGranted as Mock).mockReturnValue(false);
  });

  describe('createView', () => {
    it('creates a private view at once with the default filters and columns of the list, named after the list', () => {
      const { result } = setup();
      act(() => result.current.createView());
      const [name, content, members] = mutations.addView.mock.calls[0];
      expect(name).toEqual('My Reports view');
      expect(members).toBeUndefined();
      // Not the columns, sort or rows per page of what the list shows
      expect(JSON.parse(content.columns).map(({ id }: { id: string }) => id)).toEqual(['name', 'createdBy']);
      expect(content.page_size).toBeUndefined();
      expect(content.filters).toBeUndefined();
    });

    it('opens the new view as a tab, with its name ready to type, and keeps the changes of the view that was open', () => {
      const { result } = setup({ source: { ...source, initialViewId: 'v1' } });
      act(() => result.current.createView());
      const created = view('v2', 'My Reports view');
      act(() => mutations.addView.mock.calls[0][3](created));
      expect(source.addView).toHaveBeenCalledWith(created);
      expect(result.current.activeViewId).toEqual('v2');
      expect(result.current.renamingViewId).toEqual('v2');
      expect(source.savePreferences).toHaveBeenCalledWith(expect.objectContaining({ pinned: expect.arrayContaining(['default', 'v1', 'v2']) }));
      // The changes of v1 are in its draft, not in the new view
      expect(JSON.parse(window.localStorage.getItem(`${KEY}_views`) ?? '{}').drafts.v1.pageSize).toEqual(50);
    });
  });

  describe('sort of a view while a search is typed', () => {
    const searching: ViewState = { ...working, sortBy: '_score', orderAsc: false };
    const sortedView = { ...view('v1', 'Daily triage'), order_by: 'name', order_mode: 'desc' } as unknown as DataTableViewNode;

    it('saves the sort of the list behind the search, not the relevance', () => {
      const { result } = setup({ working: searching, sortBeforeSearch: { sortBy: 'name', orderAsc: true } });
      act(() => result.current.saveAsNewView());
      expect(mutations.addView.mock.calls[0][1]).toMatchObject({ order_by: 'name', order_mode: 'asc' });
    });

    it('keeps the sort the view had when the list has none behind the search', () => {
      const { result } = setup({
        source: { ...source, initialViewId: 'v1', views: [sortedView] },
        working: searching,
        sortBeforeSearch: { sortBy: '_score' },
      });
      act(() => result.current.saveView());
      expect(mutations.updateView.mock.calls[0][1]).toMatchObject({ order_by: 'name', order_mode: 'desc' });
    });

    it('does not make up a sort for a view that has none', () => {
      const { result } = setup({ working: searching });
      act(() => result.current.saveAsNewView());
      expect(mutations.addView.mock.calls[0][1].order_by).toBeUndefined();
    });
  });

  describe('saveAsNewView', () => {
    it('creates a private view from what the list shows: its filters, columns, sort and rows per page', () => {
      const { result } = setup();
      act(() => result.current.saveAsNewView());
      const [name, content, members] = mutations.addView.mock.calls[0];
      expect(name).toEqual('My Reports view');
      expect(members).toBeUndefined();
      expect(content).toMatchObject({ page_size: 50, order_by: 'name', order_mode: 'asc' });
      expect(JSON.parse(content.columns).map(({ id }: { id: string }) => id)).toEqual(['name', 'confidence']);
    });

    it('takes the changes of the list to the new view, which opens with its name ready to type', () => {
      const { result } = setup();
      act(() => result.current.saveAsNewView());
      act(() => mutations.addView.mock.calls[0][3](view('v2', 'My Reports view')));
      expect(result.current.activeViewId).toEqual('v2');
      expect(result.current.renamingViewId).toEqual('v2');
      expect(JSON.parse(window.localStorage.getItem(`${KEY}_views`) ?? '{}').drafts.default).toBeUndefined();
    });

    it('leaves the changes of the view the user created from in it when another view opened before the new one was created', () => {
      const { result } = setup();
      act(() => result.current.saveAsNewView());
      act(() => result.current.openView('v1'));
      act(() => mutations.addView.mock.calls[0][3](view('v2', 'My Reports view')));
      expect(result.current.activeViewId).toEqual('v2');
      // The changes of the list were the ones of the default view: they stay there as changes not saved
      expect(JSON.parse(window.localStorage.getItem(`${KEY}_views`) ?? '{}').drafts.default).toMatchObject({ pageSize: 50 });
    });

    it('proposes the name of the saved filter the filters come from', () => {
      const { result } = setup();
      act(() => result.current.applySavedFilter({ name: 'Alice test', filters: '{"mode":"and","filters":[],"filterGroups":[]}' }));
      expect(applyFilters).toHaveBeenCalled();
      act(() => result.current.saveAsNewView());
      expect(mutations.addView.mock.calls[0][0]).toEqual('Alice test');
    });

    it('leaves the list as it is when a saved filter cannot be read', () => {
      const { result } = setup();
      act(() => result.current.applySavedFilter({ name: 'Broken', filters: 'not json' }));
      expect(applyFilters).not.toHaveBeenCalled();
      expect(result.current.suggestedName).toBeUndefined();
    });
  });

  describe('duplicateView', () => {
    it('creates a private copy of the view as it is saved, which opens as a tab with its name ready to type', () => {
      const saved = {
        ...view('v1', 'Daily triage'),
        columns: JSON.stringify([column('name'), column('confidence')]),
        filters: '{"mode":"and","filters":[],"filterGroups":[]}',
        page_size: 100,
        order_by: 'name',
        order_mode: 'desc',
      } as unknown as DataTableViewNode;
      const { result } = setup({ source: { ...source, views: [saved] } });
      act(() => result.current.duplicateView('v1'));
      const [name, content, members] = mutations.addView.mock.calls[0];
      expect(name).toEqual('Daily triage (copy)');
      expect(members).toBeUndefined();
      expect(JSON.parse(content.columns).map(({ id }: { id: string }) => id)).toEqual(['name', 'confidence']);
      expect(content).toMatchObject({ page_size: 100, order_by: 'name', order_mode: 'desc' });
      act(() => mutations.addView.mock.calls[0][3](view('v2', 'Daily triage (copy)')));
      expect(result.current.activeViewId).toEqual('v2');
      expect(result.current.renamingViewId).toEqual('v2');
    });

    it('copies what the open view shows, with its changes not saved, which stay in the view it comes from', () => {
      const saved = { ...view('v1', 'Daily triage'), columns: JSON.stringify([column('name')]), page_size: 25 } as unknown as DataTableViewNode;
      const { result } = setup({ source: { ...source, initialViewId: 'v1', views: [saved] } });
      act(() => result.current.duplicateView('v1'));
      const [, content] = mutations.addView.mock.calls[0];
      // What the list shows (the working copy), not what the view holds
      expect(JSON.parse(content.columns).map(({ id }: { id: string }) => id)).toEqual(['name', 'confidence']);
      expect(content).toMatchObject({ page_size: 50, order_by: 'name', order_mode: 'asc' });
      act(() => mutations.addView.mock.calls[0][3]({ ...saved, id: 'v2', name: 'Daily triage (copy)' }));
      expect(JSON.parse(window.localStorage.getItem(`${KEY}_views`) ?? '{}').drafts.v1.pageSize).toEqual(50);
    });

    it('copies the changes not saved of a tab that is not open', () => {
      const saved = { ...view('v1', 'Daily triage'), columns: JSON.stringify([column('name')]) } as unknown as DataTableViewNode;
      window.localStorage.setItem(`${KEY}_views`, JSON.stringify({ drafts: { v1: { columns: [column('name'), column('createdBy')], pageSize: 100 } } }));
      const { result } = setup({ source: { ...source, views: [saved] } });
      act(() => result.current.duplicateView('v1'));
      const [, content] = mutations.addView.mock.calls[0];
      expect(JSON.parse(content.columns).map(({ id }: { id: string }) => id)).toEqual(['name', 'createdBy']);
      expect(content.page_size).toEqual(100);
    });

    it('shows the filters, columns and sort of the copy once it is created, which the list of views does not hold yet', () => {
      const filters = '{"mode":"and","filters":[{"key":"entity_type","values":["Report"],"operator":"eq","mode":"or"}],"filterGroups":[]}';
      const saved = {
        ...view('v1', 'Daily triage'),
        columns: JSON.stringify([column('name'), column('confidence')]),
        filters,
        order_by: 'name',
        order_mode: 'desc',
      } as unknown as DataTableViewNode;
      const { result } = setup({ source: { ...source, views: [saved] } });
      act(() => result.current.duplicateView('v1'));
      expect(JSON.parse(mutations.addView.mock.calls[0][1].filters).filters).toHaveLength(1);
      // The API answers with the new view, the list of views is not rendered again yet when it opens
      act(() => mutations.addView.mock.calls[0][3]({ ...saved, id: 'v2', name: 'Daily triage (copy)' }));
      const [shown, shownViewId] = applyWorking.mock.calls.at(-1) ?? [];
      expect(shownViewId).toEqual('v2');
      expect(shown.filters.filters).toHaveLength(1);
      expect(shown.columns.map(({ id }: { id: string }) => id)).toEqual(['name', 'confidence']);
      expect(shown).toMatchObject({ sortBy: 'name', orderAsc: false });
    });

    it('keeps the name of the copy within the limit of the API', () => {
      const { result } = setup({ source: { ...source, views: [view('v1', 'a'.repeat(255))] } });
      act(() => result.current.duplicateView('v1'));
      expect(mutations.addView.mock.calls[0][0]).toHaveLength(255);
    });

    it('does nothing for a view that is not there', () => {
      const { result } = setup();
      act(() => result.current.duplicateView('unknown'));
      expect(mutations.addView).not.toHaveBeenCalled();
    });
  });

  describe('renameView', () => {
    it('renames a view with a new name of at least 2 characters, trimmed, showing it at once', () => {
      const { result } = setup();
      act(() => result.current.startRename('v1'));
      act(() => result.current.renameView('v1', '  Morning triage '));
      // The tab leaves the typing mode and shows the new name before the API answers
      expect(result.current.renamingViewId).toBeUndefined();
      expect(source.replaceView).toHaveBeenCalledWith({ id: 'v1', name: 'Morning triage' });
      expect(mutations.editView).toHaveBeenCalledWith('v1', { name: 'Morning triage' }, expect.any(Function), expect.any(Function));
      act(() => mutations.editView.mock.calls[0][2]({ name: 'Morning triage', page_size: null }));
      expect(source.replaceView).toHaveBeenLastCalledWith({ name: 'Morning triage', page_size: null, id: 'v1' });
    });

    it('shows the old name again when the API refuses the new one', () => {
      const { result } = setup();
      act(() => result.current.renameView('v1', 'Morning triage'));
      act(() => mutations.editView.mock.calls[0][3]());
      expect(source.replaceView).toHaveBeenLastCalledWith({ id: 'v1', name: expect.any(String) });
      expect(source.replaceView).not.toHaveBeenLastCalledWith({ id: 'v1', name: 'Morning triage' });
    });

    it('keeps the view as it is for an empty, too short or unchanged name', () => {
      const { result } = setup();
      ['', ' a ', 'Daily triage'].forEach((name) => {
        act(() => result.current.startRename('v1'));
        act(() => result.current.renameView('v1', name));
        expect(result.current.renamingViewId).toBeUndefined();
      });
      expect(mutations.editView).not.toHaveBeenCalled();
      expect(source.replaceView).not.toHaveBeenCalled();
    });
  });

  describe('views of the list', () => {
    it('pins the open view once, and not again when the tabs change because the preferences could not be saved', () => {
      const unpinned = { ...source, initialViewId: 'v3', views: [view('v1', 'Daily triage'), view('v3', 'Other')], preferences: { pinned: ['default', 'v1'] } };
      const { rerender } = setup({ source: unpinned });
      expect(source.savePreferences).toHaveBeenCalledTimes(1);
      // The save failed: the list shows the tabs the profile holds again
      unpinned.preferences = { pinned: ['default'] };
      rerender();
      expect(source.savePreferences).toHaveBeenCalledTimes(1);
    });

    it('has the default view and the pinned views as tabs', () => {
      const { result } = setup();
      expect(result.current.tabIds).toEqual(['default', 'v1']);
    });

    it('opens a view that is not a tab and pins it', () => {
      const { result } = setup({ source: { ...source, views: [view('v1', 'Daily triage'), view('v3', 'Other')] } });
      act(() => result.current.openView('v3'));
      expect(source.savePreferences).toHaveBeenCalledWith(expect.objectContaining({ pinned: ['default', 'v1', 'v3'] }));
      expect(result.current.activeViewId).toEqual('v3');
    });

    it('closes a tab to make room when the tabs are full, and tells it: its view stays in All views', () => {
      const notify = vi.spyOn(MESSAGING$, 'notifySuccess').mockImplementation(() => undefined);
      const names = ['v1', 'v2', 'v3', 'v4', 'v5'];
      const { result } = setup({
        source: {
          ...source,
          views: names.map((id) => view(id, `View ${id}`)),
          preferences: { pinned: ['default', 'v1', 'v2', 'v3', 'v4'] },
        },
      });
      act(() => result.current.openView('v5'));
      expect(source.savePreferences).toHaveBeenCalledWith(expect.objectContaining({ pinned: ['default', 'v2', 'v3', 'v4', 'v5'] }));
      expect(notify).toHaveBeenCalledWith('View v1 was closed to make room, it stays in All views');
      notify.mockRestore();
    });

    it('keeps the view that was open when a new view is created with the tabs full: the first other tab closes', () => {
      const notify = vi.spyOn(MESSAGING$, 'notifySuccess').mockImplementation(() => undefined);
      const { result } = setup({
        source: {
          ...source,
          initialViewId: 'v1',
          views: ['v1', 'v2', 'v3', 'v4'].map((id) => view(id, `View ${id}`)),
          preferences: { pinned: ['default', 'v1', 'v2', 'v3', 'v4'] },
        },
      });
      act(() => result.current.createView());
      act(() => mutations.addView.mock.calls[0][3](view('v5', 'My Reports view')));
      expect(source.savePreferences).toHaveBeenCalledWith(expect.objectContaining({ pinned: ['default', 'v1', 'v3', 'v4', 'v5'] }));
      expect(notify).toHaveBeenCalledWith('View v2 was closed to make room, it stays in All views');
      notify.mockRestore();
    });

    it('moves a tab one place to the left or to the right, and not out of the row', () => {
      const { result } = setup({ source: { ...source, views: [view('v1', 'A'), view('v2', 'B')], preferences: { pinned: ['default', 'v1', 'v2'] } } });
      act(() => result.current.moveTabBy('v2', -1));
      expect(source.savePreferences).toHaveBeenLastCalledWith({ pinned: ['default', 'v2', 'v1'] });
      act(() => result.current.moveTabBy('v1', 1));
      expect(source.savePreferences).toHaveBeenLastCalledWith({ pinned: ['default', 'v2', 'v1'] });
      vi.mocked(source.savePreferences).mockClear();
      act(() => result.current.moveTabBy('v2', 1));
      act(() => result.current.moveTabBy('default', -1));
      expect(source.savePreferences).not.toHaveBeenCalled();
    });

    it('saves the changes in the open view, and replaces it by what the API gives back', () => {
      const { result } = setup({ source: { ...source, initialViewId: 'v1' } });
      act(() => result.current.saveView());
      expect(mutations.updateView.mock.calls[0][0]).toEqual('v1');
      act(() => mutations.updateView.mock.calls[0][2]({ name: 'Daily triage' }));
      expect(source.replaceView).toHaveBeenCalledWith({ name: 'Daily triage', id: 'v1' });
    });

    it('closes a tab without deleting the view, never the default view', () => {
      const { result } = setup();
      act(() => result.current.closeViewTab('default'));
      expect(source.savePreferences).not.toHaveBeenCalled();
      act(() => result.current.closeViewTab('v1'));
      expect(source.savePreferences).toHaveBeenCalledWith({ pinned: ['default'] });
      expect(mutations.deleteView).not.toHaveBeenCalled();
    });

    it('forgets a view that is deleted, and opens the default view when it was the open one', () => {
      const { result } = setup({ source: { ...source, initialViewId: 'v1' } });
      act(() => result.current.deleteView('v1', vi.fn(), vi.fn()));
      act(() => mutations.deleteView.mock.calls[0][1]());
      expect(source.removeView).toHaveBeenCalledWith('v1');
      expect(result.current.activeViewId).toEqual('default');
    });

    it('lets a user manage the views the user created, the ones shared as admin, and all of them with the capability to share', () => {
      const { result } = setup();
      expect(result.current.canManage(view('v1', 'Mine'))).toBe(true);
      expect(result.current.canManage({ ...view('v9', 'Theirs'), creator_id: 'other', currentUserAccessRight: 'view' } as DataTableViewNode)).toBe(false);
      expect(result.current.canManage({ ...view('v9', 'Theirs'), creator_id: 'other', currentUserAccessRight: 'admin' } as DataTableViewNode)).toBe(true);
    });

    it('gives a link that opens the view', () => {
      const { result } = setup();
      expect(result.current.getViewLink('v1')).toMatch(/\?dtview=v1$/);
    });
  });
});
