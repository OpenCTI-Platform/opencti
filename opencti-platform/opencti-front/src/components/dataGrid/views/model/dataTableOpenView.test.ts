import { renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import useLocalStorage from '../../../../utils/hooks/useLocalStorage';
import { resolveOpenView } from './dataTableOpenView';
import { DEFAULT_VIEW_ID, type ViewDefaults, type ViewState } from './dataTableViewState';
import type { DataTableViewNode } from './dataTableViewTypes';

const KEY = 'view-reports';
const defaults: ViewDefaults = { initialSortBy: 'created_at', initialOrderAsc: false, defaultColumnIds: ['name', 'createdBy'] };
const column = (id: string, visible = true) => ({ id, visible, percentWidth: 20 });
const saved = { id: 'v1', name: 'v1', scope: KEY, columns: JSON.stringify([column('name'), column('confidence')]), filters: null } as unknown as DataTableViewNode;
const store = (value: object) => window.localStorage.setItem(`${KEY}_views`, JSON.stringify(value));

describe('resolveOpenView', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.history.replaceState({}, '', '/');
  });

  it('opens a list that never had a view on its default view, with the working copy it already has', () => {
    const openView = resolveOpenView(KEY, DEFAULT_VIEW_ID, [saved], defaults);
    expect(openView).toMatchObject({ viewId: DEFAULT_VIEW_ID, isWorkingCopy: true, columns: undefined, hasUrlListParams: false });
  });

  it('shows the columns the browser kept when the working copy already is the one of the view', () => {
    store({ workingViewId: 'v1', workingColumns: [column('name'), column('confidence'), column('attribute:x')] });
    const openView = resolveOpenView(KEY, 'v1', [saved], defaults);
    expect(openView.isWorkingCopy).toBe(true);
    expect(openView.columns).toEqual([column('name'), column('confidence'), column('attribute:x')]);
  });

  it('shows the changes not saved of the view to open, then the view as saved, when the working copy is the one of another view', () => {
    store({ workingViewId: 'default', drafts: { v1: { columns: [column('name')] } as ViewState } });
    expect(resolveOpenView(KEY, 'v1', [saved], defaults)).toMatchObject({ isWorkingCopy: false, columns: [column('name')] });
    store({ workingViewId: 'default' });
    expect(resolveOpenView(KEY, 'v1', [saved], defaults).columns).toEqual([column('name'), column('confidence')]);
    // The platform default: the default columns of the list
    store({ workingViewId: 'v1', workingColumns: [column('name')] });
    expect(resolveOpenView(KEY, DEFAULT_VIEW_ID, [saved], defaults)).toMatchObject({ isWorkingCopy: false, columns: undefined });
  });

  it('keeps what the browser kept, to give it to the engine as it was when the list was displayed', () => {
    store({ workingViewId: 'v1', workingColumns: [column('name')], drafts: { default: { sortBy: 'name' } } });
    expect(resolveOpenView(KEY, DEFAULT_VIEW_ID, [saved], defaults).stored).toEqual({
      workingViewId: 'v1',
      workingColumns: [column('name')],
      drafts: { default: { sortBy: 'name' } },
    });
  });

  it('tells a link to a filtered list, that has no view', () => {
    window.history.replaceState({}, '', '/dashboard/analyses/reports?filters=%7B%22mode%22%3A%22and%22%2C%22filters%22%3A%5B%5D%2C%22filterGroups%22%3A%5B%5D%7D');
    renderHook(() => useLocalStorage(KEY, {}));
    expect(resolveOpenView(KEY, DEFAULT_VIEW_ID, [saved], defaults).hasUrlListParams).toBe(true);
    window.history.replaceState({}, '', '/dashboard/analyses/reports?dtview=v1&filters=%7B%22mode%22%3A%22and%22%2C%22filters%22%3A%5B%5D%2C%22filterGroups%22%3A%5B%5D%7D');
    renderHook(() => useLocalStorage(KEY, {}));
    expect(resolveOpenView(KEY, 'v1', [saved], defaults).hasUrlListParams).toBe(false);
  });

  it('does not take a visit from the menu for a link, whatever the list rewrote in the url from what the browser kept', () => {
    window.localStorage.setItem(KEY, JSON.stringify({ sortBy: 'name', orderAsc: true }));
    window.history.replaceState({}, '', '/dashboard/analyses/reports');
    renderHook(() => useLocalStorage(KEY, {}));
    expect(window.location.search).toContain('sortBy=name');
    expect(resolveOpenView(KEY, DEFAULT_VIEW_ID, [saved], defaults).hasUrlListParams).toBe(false);
  });
});
