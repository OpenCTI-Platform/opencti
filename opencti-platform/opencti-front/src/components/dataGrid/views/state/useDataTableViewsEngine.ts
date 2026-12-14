import { useCallback, useEffect, useRef, useState } from 'react';
import { DEFAULT_VIEW_ID, isSameViewState, viewToState, type ViewDefaults, type ViewState } from '../model/dataTableViewState';
import { type ViewsStorage, writeViewsStorage } from '../model/dataTableViewStorage';
import { getBaselineState, getStateToShow, type OpenView } from '../model/dataTableOpenView';
import type { DataTableViewNode } from '../model/dataTableViewTypes';

type ViewsEngineParams = {
  storageKey: string;
  /** Without views (the feature is off, or the list has none), the list is the one of the platform. */
  enabled: boolean;
  /** The view to open, worked out once for the first display (see useDataTableOpenView). */
  openView?: OpenView;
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
const useDataTableViewsEngine = ({ storageKey, enabled, openView, views, defaults, working, applyWorking }: ViewsEngineParams) => {
  const initialViewId = openView?.viewId ?? DEFAULT_VIEW_ID;
  const [store, setStore] = useState<ViewsStorage>(() => (enabled && openView ? openView.stored : {}));
  const storeRef = useRef(store);
  storeRef.current = store;
  const [activeViewId, setActiveViewIdState] = useState(initialViewId);
  // The open view, as it is now: a callback that waits for the API (a view being created) holds the one of the render that started it.
  const activeViewRef = useRef(activeViewId);
  const setActiveViewId = (viewId: string) => {
    activeViewRef.current = viewId;
    setActiveViewIdState(viewId);
  };
  // The working copy belongs to the view to open: nothing to show before it is applied.
  const [isReady, setIsReady] = useState(() => !enabled || !openView || openView.isWorkingCopy);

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
    if (!enabled || !openView || isReady) return;
    // What the browser kept when the list was displayed, not what the list shows now: the list started on other columns
    const { stored } = openView;
    const drafts = { ...stored.drafts };
    if (openView.hasUrlListParams) {
      // A link to a filtered list: its filters are the working copy of the view to open, not the changes of the view left open
      const toShow: ViewState = { ...workingRef.current, columns: stateToShow(initialViewId, drafts).columns };
      delete drafts[initialViewId];
      updateStore(() => ({ workingViewId: initialViewId, workingColumns: toShow.columns, drafts }));
      applyWorking(toShow, initialViewId);
      setIsReady(true);
      return;
    }
    // The working copy kept before the views existed is the one of the default view. The columns of the view left open are the
    // ones the browser kept for it (the working copy of the list does not hold them any more).
    const leftViewId = stored.workingViewId ?? DEFAULT_VIEW_ID;
    keepDraft(drafts, leftViewId, stored.workingViewId !== undefined
      ? { ...workingRef.current, columns: stored.workingColumns }
      : workingRef.current);
    const toShow = stateToShow(initialViewId, drafts);
    delete drafts[initialViewId];
    updateStore(() => ({ workingViewId: initialViewId, workingColumns: toShow.columns, drafts }));
    applyWorking(toShow, initialViewId);
    setIsReady(true);
  }, []);

  // The columns of the working copy are kept in the browser, to show them again when the list is displayed again. Before the working
  // copy belongs to the view to open, the columns displayed are the ones of another view: they are not kept. It also marks the list
  // as using the views, so that the configuration kept before them is only read once.
  const workingColumnsKey = JSON.stringify(working.columns);
  useEffect(() => {
    if (!enabled || !isReady) return;
    updateStore((current) => ({ ...current, workingViewId: current.workingViewId ?? activeViewId, workingColumns: workingRef.current.columns }));
  }, [enabled, isReady, workingColumnsKey]);

  /**
   * Opens a view (the default view or a saved one). A view that has just been created is given: the list of views does not hold it
   * yet when it opens, and it would show the default view instead of what the view holds.
   */
  const selectView = (viewId: string, created?: DataTableViewNode) => {
    if (viewId === activeViewRef.current) return;
    const current = storeRef.current;
    const drafts = { ...current.drafts };
    keepDraft(drafts, activeViewRef.current, workingRef.current);
    const toShow = created ? viewToState(created) : stateToShow(viewId, drafts);
    delete drafts[viewId];
    updateStore(() => ({ workingViewId: viewId, workingColumns: toShow.columns, drafts }));
    setActiveViewId(viewId);
    applyWorking(toShow, viewId);
  };

  // While a search is typed, the list is sorted by relevance: it is not a change of the sort of the view
  const isModifiedState = (state: ViewState, viewId: string) => !isSameViewState(state, baselineOf(viewId), defaults, state.sortBy === '_score');
  /**
   * A view that is left keeps its changes not saved, and only those: a view without changes shows the view as it is saved when it is
   * opened again, which may have been changed by its owner since.
   */
  const keepDraft = (drafts: NonNullable<ViewsStorage['drafts']>, viewId: string, state: ViewState) => {
    if (isModifiedState(state, viewId)) drafts[viewId] = state;
    else delete drafts[viewId];
  };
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
    delete drafts[activeViewRef.current];
    delete drafts[viewId];
    updateStore(() => ({ workingViewId: viewId, workingColumns: workingRef.current.columns, drafts }));
    setActiveViewId(viewId);
    applyWorking(workingRef.current, viewId);
  };

  /** A view no longer exists: its changes go away, and the default view opens when it was the open one. */
  const forgetView = (viewId: string) => {
    const drafts = { ...storeRef.current.drafts };
    delete drafts[viewId];
    if (viewId !== activeViewRef.current) {
      updateStore((current) => ({ ...current, drafts }));
      return;
    }
    const toShow = stateToShow(DEFAULT_VIEW_ID, drafts);
    delete drafts[DEFAULT_VIEW_ID];
    updateStore(() => ({ workingViewId: DEFAULT_VIEW_ID, workingColumns: toShow.columns, drafts }));
    setActiveViewId(DEFAULT_VIEW_ID);
    applyWorking(toShow, DEFAULT_VIEW_ID);
  };

  return {
    isReady,
    activeViewId,
    baselineOf,
    stateOf,
    isViewModified,
    getWorking,
    selectView,
    resetView,
    moveWorkingToView,
    isActiveView: (viewId: string) => activeViewRef.current === viewId,
    forgetView,
  };
};

export default useDataTableViewsEngine;
