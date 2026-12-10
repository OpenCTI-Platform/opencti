import { useCallback, useEffect, useRef, useState } from 'react';
import { DEFAULT_VIEW_ID, getDefaultViewState, isSameViewState, viewToState, type ViewDefaults, type ViewState } from './dataTableViewState';
import { hasListParamsInUrl, readViewsStorage, type ViewsStorage, writeViewsStorage } from './dataTableViewStorage';
import type { DataTableViewNode } from './useDataTableViewsList';
import type { ListColumnConfig } from '../dataTableColumnsConfig';

/** What a saved view holds, or the platform default for the default view. */
export const getBaselineState = (viewId: string, views: DataTableViewNode[] | undefined, defaults: ViewDefaults): ViewState => {
  const view = viewId === DEFAULT_VIEW_ID ? undefined : views?.find(({ id }) => id === viewId);
  return view ? viewToState(view) : getDefaultViewState(defaults);
};

/** The state to show when a view is opened: its draft (changes not saved), otherwise the view as saved. */
export const getStateToShow = (
  viewId: string,
  drafts: ViewsStorage['drafts'],
  views: DataTableViewNode[] | undefined,
  defaults: ViewDefaults,
): ViewState => drafts?.[viewId] ?? getBaselineState(viewId, views, defaults);

type ViewsEngineParams = {
  storageKey: string;
  /** Without views (the feature is off, or the list has none), the list is the one of the platform. */
  enabled: boolean;
  /** The view to open: the one of the url, the one the user opens first, or the default view. */
  initialViewId: string;
  /** The views the user can read, undefined while they load. */
  views?: DataTableViewNode[];
  defaults: ViewDefaults;
  /** The working copy of the list, as it is displayed. */
  working: ViewState;
  /** Shows a state in the list: it writes the filters, sort and rows per page of the list, its columns, and the view in the url. */
  applyWorking: (state: ViewState, viewId: string) => void;
};

/**
 * The view a list shows. The list keeps working as before: its filters, sort, rows per page and columns are the working copy
 * of the open view. Opening another view puts the changes not saved yet of the current one in a draft (in the browser) and
 * shows the draft of the other one, or the view as it is saved. The default view is the platform default and is never saved.
 */
const useDataTableViewsEngine = ({ storageKey, enabled, initialViewId, views, defaults, working, applyWorking }: ViewsEngineParams) => {
  const [store, setStore] = useState<ViewsStorage>(() => (enabled ? readViewsStorage(storageKey) : {}));
  const storeRef = useRef(store);
  storeRef.current = store;
  const [activeViewId, setActiveViewId] = useState(initialViewId);
  // The working copy belongs to the view to open: nothing to show before it is applied. Before the views existed,
  // the working copy of the list is the one of the default view: a list that opens it has nothing to apply.
  const [isReady, setIsReady] = useState(() => !enabled
    || store.workingViewId === initialViewId
    || (store.workingViewId === undefined && initialViewId === DEFAULT_VIEW_ID));

  // A link to a filtered list (filters in the url, no view): its filters are the working copy of the view to open,
  // not the changes of the view the browser left open. Read before the list rewrites the url from its own state.
  const [hasUrlListParams] = useState(() => enabled && hasListParamsInUrl());
  // The columns are kept in the browser once the working copy belongs to the view that opens: before, they are the ones of another view.
  const isReadyRef = useRef(isReady);
  isReadyRef.current = isReady;

  const updateStore = useCallback((change: (current: ViewsStorage) => ViewsStorage) => {
    const next = change(storeRef.current);
    storeRef.current = next;
    writeViewsStorage(storageKey, next);
    setStore(next);
  }, [storageKey]);

  const baselineOf = (viewId: string): ViewState => getBaselineState(viewId, views, defaults);
  const stateToShow = (viewId: string, drafts?: ViewsStorage['drafts']): ViewState => getStateToShow(viewId, drafts, views, defaults);

  const getWorking = () => working;
  const workingRef = useRef(working);
  workingRef.current = working;

  // First display: the working copy of the list is the one of another view (or of none), it shows the view to open.
  useEffect(() => {
    if (!enabled || isReady) return;
    const current = storeRef.current;
    const drafts = { ...current.drafts };
    if (hasUrlListParams) {
      const toShow: ViewState = { ...workingRef.current, columns: stateToShow(initialViewId, drafts).columns };
      delete drafts[initialViewId];
      isReadyRef.current = true;
      updateStore(() => ({ workingViewId: initialViewId, workingColumns: toShow.columns, drafts }));
      applyWorking(toShow, initialViewId);
      setIsReady(true);
      return;
    }
    // The working copy kept before the views existed is the one of the default view. The columns of the view left open are the
    // ones kept by the browser: the list has just shown the default columns, as it does not know the view yet.
    const leftViewId = current.workingViewId ?? DEFAULT_VIEW_ID;
    drafts[leftViewId] = current.workingViewId !== undefined
      ? { ...workingRef.current, columns: current.workingColumns }
      : workingRef.current;
    const toShow = stateToShow(initialViewId, drafts);
    delete drafts[initialViewId];
    isReadyRef.current = true;
    updateStore(() => ({ workingViewId: initialViewId, workingColumns: toShow.columns, drafts }));
    applyWorking(toShow, initialViewId);
    setIsReady(true);
  }, []);

  /**
   * Opens a view (the default view or a saved one). A view that has just been created is given: the list of views does not hold it
   * yet when it opens, and it would show the default view instead of what the view holds.
   */
  const selectView = (viewId: string, created?: DataTableViewNode) => {
    if (viewId === activeViewId) return;
    const current = storeRef.current;
    const drafts = { ...current.drafts, [activeViewId]: workingRef.current };
    const toShow = created ? viewToState(created) : stateToShow(viewId, drafts);
    delete drafts[viewId];
    updateStore(() => ({ workingViewId: viewId, workingColumns: toShow.columns, drafts }));
    setActiveViewId(viewId);
    applyWorking(toShow, viewId);
  };

  // While a search is typed, the list is sorted by relevance: it is not a change of the sort of the view
  const isModifiedState = (state: ViewState, viewId: string) => !isSameViewState(state, baselineOf(viewId), defaults, state.sortBy === '_score');
  /** What a tab shows: the list for the open view, the changes not saved of another view, otherwise the view as it is saved. */
  const stateOf = (viewId: string): ViewState => (
    viewId === activeViewId ? working : stateToShow(viewId, store.drafts)
  );
  /** Whether the changes not saved of a view differ from the view (the working copy for the open one). */
  const isViewModified = (viewId: string): boolean => {
    if (viewId === activeViewId) return isModifiedState(working, viewId);
    const draft = store.drafts?.[viewId];
    return !!draft && isModifiedState(draft, viewId);
  };

  /** Goes back to what the view holds: the changes not saved are dropped. */
  const resetView = () => {
    const toShow = baselineOf(activeViewId);
    updateStore((current) => ({ ...current, workingColumns: toShow.columns }));
    applyWorking(toShow, activeViewId);
  };

  /** The working copy has been saved in a new view: the changes leave the view they were made in, and the new view is open. */
  const moveWorkingToView = (viewId: string) => {
    const drafts = { ...storeRef.current.drafts };
    delete drafts[activeViewId];
    delete drafts[viewId];
    updateStore(() => ({ workingViewId: viewId, workingColumns: workingRef.current.columns, drafts }));
    setActiveViewId(viewId);
    applyWorking(workingRef.current, viewId);
  };

  /** A view no longer exists: its changes go away, and the default view opens when it was the open one. */
  const forgetView = (viewId: string) => {
    const drafts = { ...storeRef.current.drafts };
    delete drafts[viewId];
    if (viewId !== activeViewId) {
      updateStore((current) => ({ ...current, drafts }));
      return;
    }
    const toShow = stateToShow(DEFAULT_VIEW_ID, drafts);
    delete drafts[DEFAULT_VIEW_ID];
    updateStore(() => ({ workingViewId: DEFAULT_VIEW_ID, workingColumns: toShow.columns, drafts }));
    setActiveViewId(DEFAULT_VIEW_ID);
    applyWorking(toShow, DEFAULT_VIEW_ID);
  };

  /** The columns of the working copy are kept in the browser, to show them again when the list is displayed again. */
  const persistColumns = useCallback((columns: ListColumnConfig[] | undefined) => {
    if (!enabled || !isReadyRef.current) return;
    updateStore((current) => ({ ...current, workingColumns: columns }));
  }, [enabled, updateStore]);

  return {
    isReady,
    activeViewId,
    baselineOf,
    stateOf,
    /** The columns to show the first time the list is displayed. */
    initialColumns: store.workingViewId === initialViewId ? store.workingColumns : undefined,
    isViewModified,
    getWorking,
    selectView,
    resetView,
    moveWorkingToView,
    forgetView,
    persistColumns,
  };
};

export default useDataTableViewsEngine;
