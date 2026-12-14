import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useDataTableViewsEngine from './useDataTableViewsEngine';
import { DEFAULT_VIEW_ID, type ViewDefaults, type ViewState } from '../model/dataTableViewState';
import { readViewsStorage } from '../model/dataTableViewStorage';
import { resolveOpenView } from '../model/dataTableOpenView';
import useLocalStorage from '../../../../utils/hooks/useLocalStorage';
import type { DataTableViewNode } from '../model/dataTableViewTypes';

const KEY = 'view-reports';
const defaults: ViewDefaults = { initialSortBy: 'created_at', initialOrderAsc: false, defaultColumnIds: ['name', 'createdBy'] };
const column = (id: string, visible = true) => ({ id, visible, percentWidth: 20 });
const group = (value: string) => ({ mode: 'and', filters: [{ id: 'f', key: 'entity_type', values: [value], operator: 'eq', mode: 'or' }], filterGroups: [] });
const platformState: ViewState = { sortBy: 'created_at', orderAsc: false };
const view = (id: string, overrides: Partial<DataTableViewNode> = {}) => ({
  id,
  name: id,
  scope: KEY,
  columns: JSON.stringify([column('name'), column('confidence')]),
  filters: JSON.stringify(group('Report')),
  page_size: null,
  order_by: null,
  order_mode: null,
  creator_id: 'me',
  currentUserAccessRight: 'admin',
  authorizedMembers: [],
  ...overrides,
}) as unknown as DataTableViewNode;
const views = [view('v1'), view('v2', { filters: null })];

// initialViewId: the view the list opens with, from what the browser kept when it is displayed
type Params = Partial<Omit<Parameters<typeof useDataTableViewsEngine>[0], 'openView'>> & { initialViewId?: string };
const setup = ({ initialViewId = DEFAULT_VIEW_ID, ...params }: Params = {}) => {
  const applyWorking = vi.fn();
  const openView = resolveOpenView(KEY, initialViewId, params.views ?? views, defaults);
  const hook = renderHook((props: Params) => useDataTableViewsEngine({
    storageKey: KEY,
    enabled: true,
    openView,
    views,
    defaults,
    working: platformState,
    applyWorking,
    ...props,
  }), { initialProps: params });
  return { ...hook, applyWorking };
};

describe('useDataTableViewsEngine', () => {
  beforeEach(() => window.localStorage.clear());

  it('should leave the list alone without views, and when the default view opens a list that never had a view', () => {
    const disabled = setup({ enabled: false });
    expect(disabled.result.current.isReady).toBe(true);
    const first = setup();
    expect(first.result.current.isReady).toBe(true);
    expect(first.applyWorking).not.toHaveBeenCalled();
    expect(first.result.current.activeViewId).toEqual(DEFAULT_VIEW_ID);
  });

  it('should show a saved view on the first display, the working copy of the default view being kept as its draft', () => {
    const changes: ViewState = { ...platformState, filters: group('Malware') };
    const { result, applyWorking } = setup({ initialViewId: 'v1', working: changes });
    expect(result.current.isReady).toBe(true);
    expect(applyWorking).toHaveBeenCalledTimes(1);
    const [shown, viewId] = applyWorking.mock.calls[0];
    expect(viewId).toEqual('v1');
    expect(shown.filters.filters[0].values).toEqual(['Report']);
    expect(shown.columns).toEqual([column('name'), column('confidence')]);
    expect(readViewsStorage(KEY)).toMatchObject({ workingViewId: 'v1', drafts: { default: changes } });
  });

  it('should keep the columns of the view left open in its draft, whatever the list showed before it knew the view', () => {
    // The browser keeps the columns of v1 (with an added attribute); the list comes back on the default view and shows the default columns
    const added = [column('name'), column('confidence'), column('attribute:x')];
    window.localStorage.setItem(`${KEY}_views`, JSON.stringify({ workingViewId: 'v1', workingColumns: added }));
    setup({ initialViewId: DEFAULT_VIEW_ID, working: { ...platformState, columns: undefined } });
    // The columns displayed before the engine is ready are the ones of another view: they are not kept for the view that opens
    expect(readViewsStorage(KEY)).toMatchObject({ workingViewId: DEFAULT_VIEW_ID, drafts: { v1: { columns: added } } });
  });

  it('should show the filters of a link as the working copy of the view to open, not as a draft of the view left open', () => {
    window.history.replaceState({}, '', '/dashboard/analyses/reports?filters=%7B%22mode%22%3A%22and%22%2C%22filters%22%3A%5B%5D%2C%22filterGroups%22%3A%5B%5D%7D');
    // The list reads its url when it is displayed, before the views are known
    renderHook(() => useLocalStorage(KEY, {}));
    try {
      window.localStorage.setItem(`${KEY}_views`, JSON.stringify({ workingViewId: 'v1', workingColumns: [column('name')] }));
      const linked: ViewState = { ...platformState, filters: group('Malware') };
      const { result, applyWorking } = setup({ initialViewId: DEFAULT_VIEW_ID, working: linked });
      expect(result.current.isReady).toBe(true);
      const [shown, viewId] = applyWorking.mock.calls[0];
      expect(viewId).toEqual(DEFAULT_VIEW_ID);
      expect(shown.filters).toEqual(linked.filters);
      expect(readViewsStorage(KEY).drafts?.v1).toBeUndefined();
    } finally {
      window.history.replaceState({}, '', '/');
    }
  });

  it('should keep the working copy when the list was already showing the view', () => {
    window.localStorage.setItem(`${KEY}_views`, JSON.stringify({ workingViewId: 'v1', workingColumns: [column('name')] }));
    const { result, applyWorking } = setup({ initialViewId: 'v1' });
    expect(result.current.isReady).toBe(true);
    expect(applyWorking).not.toHaveBeenCalled();
  });

  it('should put the changes of the open view in a draft when another view opens, and show its draft or the view as saved', () => {
    const { result, applyWorking, rerender } = setup({ working: { ...platformState, filters: group('Malware') } });
    act(() => result.current.selectView('v1'));
    expect(result.current.activeViewId).toEqual('v1');
    expect(applyWorking.mock.calls[0][0].filters.filters[0].values).toEqual(['Report']);
    expect(readViewsStorage(KEY).drafts?.default?.filters).toEqual(group('Malware'));
    // The draft of the default view comes back
    rerender({ working: applyWorking.mock.calls[0][0] });
    act(() => result.current.selectView(DEFAULT_VIEW_ID));
    expect(applyWorking.mock.calls[1][0].filters).toEqual(group('Malware'));
    expect(readViewsStorage(KEY).drafts?.default).toBeUndefined();
  });

  it('should keep a draft only for a view left with changes: a view left as it is saved opens as saved again, as its owner may have changed it', () => {
    const asSaved: ViewState = { filters: group('Report'), columns: [column('name'), column('confidence')] };
    const unchanged = setup({ initialViewId: 'v1', working: asSaved });
    act(() => unchanged.result.current.selectView('v2'));
    expect(readViewsStorage(KEY).drafts?.v1).toBeUndefined();

    window.localStorage.clear();
    const changed = setup({ initialViewId: 'v1', working: { ...asSaved, filters: group('Malware') } });
    act(() => changed.result.current.selectView('v2'));
    expect(readViewsStorage(KEY).drafts?.v1?.filters?.filters[0].values).toEqual(['Malware']);
  });

  it('should tell the views that have changes not saved, the open one or the ones in a draft', () => {
    const v1State: ViewState = { filters: group('Report'), columns: [column('name'), column('confidence')], sortBy: 'created_at', orderAsc: false };
    // The list showed the default view, then shows v1
    const { result, rerender } = setup({ initialViewId: 'v1', working: platformState });
    rerender({ working: v1State });
    expect(result.current.isViewModified('v1')).toBe(false);
    expect(result.current.isViewModified(DEFAULT_VIEW_ID)).toBe(false);
    rerender({ working: { ...v1State, filters: group('Malware') } });
    expect(result.current.isViewModified('v1')).toBe(true);
    act(() => result.current.selectView(DEFAULT_VIEW_ID));
    // The list now shows the default view: the draft of v1 stays, and is told apart from the view
    rerender({ working: platformState });
    expect(result.current.isViewModified('v1')).toBe(true);
    expect(result.current.isViewModified(DEFAULT_VIEW_ID)).toBe(false);
  });

  it('should go back to the view as saved on reset', () => {
    const { result, applyWorking } = setup({ initialViewId: 'v2', working: { ...platformState, filters: group('Malware') } });
    applyWorking.mockClear();
    act(() => result.current.resetView());
    expect(applyWorking).toHaveBeenCalledTimes(1);
    expect(applyWorking.mock.calls[0][1]).toEqual('v2');
    expect(applyWorking.mock.calls[0][0].filters).toBeUndefined();
  });

  it('should move the changes to the view they were saved in, leaving the view they were made in as it is', () => {
    const changes: ViewState = { ...platformState, filters: group('Malware') };
    const { result, applyWorking } = setup({ working: changes });
    act(() => result.current.moveWorkingToView('v3'));
    expect(result.current.activeViewId).toEqual('v3');
    expect(applyWorking).toHaveBeenLastCalledWith(changes, 'v3');
    expect(readViewsStorage(KEY)).toMatchObject({ workingViewId: 'v3', drafts: {} });
  });

  it('should take the changes of a saved view to the view created from them, and give the view back as it is saved', () => {
    const changes: ViewState = { filters: group('Malware'), columns: [column('name'), column('confidence')], sortBy: 'created_at', orderAsc: false };
    const { result, rerender } = setup({ initialViewId: 'v1', working: platformState });
    rerender({ working: changes });
    expect(result.current.isViewModified('v1')).toBe(true);
    act(() => result.current.moveWorkingToView('v3'));
    // v1 has no draft any more: the changes are the ones of v3
    expect(readViewsStorage(KEY).drafts?.v1).toBeUndefined();
    expect(result.current.activeViewId).toEqual('v3');
  });

  it('should open the default view when the open view is deleted, and only forget the draft of another one', () => {
    const { result, applyWorking } = setup({ initialViewId: 'v1', working: { filters: group('Report'), columns: [column('name'), column('confidence')] } });
    act(() => result.current.selectView('v2'));
    act(() => result.current.forgetView('v1'));
    expect(result.current.activeViewId).toEqual('v2');
    expect(readViewsStorage(KEY).drafts?.v1).toBeUndefined();
    act(() => result.current.forgetView('v2'));
    expect(result.current.activeViewId).toEqual(DEFAULT_VIEW_ID);
    expect(applyWorking.mock.calls.at(-1)?.[1]).toEqual(DEFAULT_VIEW_ID);
  });

  it('should keep the columns of the working copy for the next display, once the working copy belongs to the open view', () => {
    const { rerender } = setup({ initialViewId: 'v1' });
    expect(readViewsStorage(KEY).workingViewId).toEqual('v1');
    rerender({ working: { ...platformState, columns: [column('name')] } });
    expect(readViewsStorage(KEY).workingColumns).toEqual([column('name')]);
    rerender({ working: platformState });
    expect(readViewsStorage(KEY).workingColumns).toBeUndefined();
  });

  it('should mark a list that never had a view as using them, so that its old column configuration is only read once', () => {
    setup();
    expect(readViewsStorage(KEY).workingViewId).toEqual(DEFAULT_VIEW_ID);
  });
});
