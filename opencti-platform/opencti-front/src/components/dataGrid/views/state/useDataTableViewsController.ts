import { useEffect, useState } from 'react';
import type { ListColumnConfig } from '../../dataTableColumnsConfig';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { ensureFilterIds } from '../../../../utils/filters/filtersUtils';
import useGranted, { KNOWLEDGE_KNSHAREDATATABLEVIEWS } from '../../../../utils/hooks/useGranted';
import { MESSAGING$ } from '../../../../relay/environment';
import { useFormatter } from '../../../i18n';
import { describeViewChanges } from '../model/dataTableViewChanges';
import { canManageView, VIEW_NAME_MAX_LENGTH } from '../model/dataTableViewsUtils';
import useDataTableViewMutations from '../api/useDataTableViewMutations';
import useDataTableViewsEngine from './useDataTableViewsEngine';
import type { OpenView } from '../model/dataTableOpenView';
import { closeTab, getTabIds, moveTab, pinView, setDefaultView } from '../model/dataTableViewPreferences';
import { DEFAULT_VIEW_ID, getDefaultViewState, stateToViewContent, type ViewDefaults, type ViewState } from '../model/dataTableViewState';
import type { DataTableViewNode, DataTableViewsSource } from '../model/dataTableViewTypes';
import type { MemberAccessInput } from '../api/__generated__/useDataTableViewMutationsEditMembersMutation.graphql';

type ControllerParams = {
  storageKey: string;
  /** Without it, the list has no views. */
  source?: DataTableViewsSource;
  /** The view the list opens with, worked out once for the first display. */
  openView?: OpenView;
  defaults: ViewDefaults;
  /** The working copy of the list, as it is displayed. */
  working: ViewState;
  /** Shows a state in the list: it writes the filters, sort and rows per page of the list, its columns, and the view in the url. */
  applyWorking: (state: ViewState, viewId: string) => void;
  /** Shows these filters in the list, the rest of its working copy staying as it is. */
  applyFilters: (filters: FilterGroup) => void;
  /** The sort of the list behind a search: while one is typed the list is sorted by relevance, which a view does not hold. */
  sortBeforeSearch?: { sortBy?: string; orderAsc?: boolean };
  /** The default columns of the list with their widths: saved when a view shows the default columns. */
  getDefaultColumns: () => ListColumnConfig[];
  isSortable: (columnId: string) => boolean;
  /** Name of the list (e.g. Reports): in the name of a view created without one. */
  listLabel?: string;
};

/** The dialog open on the views of a list: to share a view, or to delete one. */
export type DataTableViewDialogState = { type: 'share' | 'delete'; viewId: string };

const NO_VIEWS: DataTableViewsSource = {
  initialViewId: DEFAULT_VIEW_ID,
  savePreferences: () => {},
  addView: () => {},
  replaceView: () => {},
  removeView: () => {},
};

/**
 * The views of a list for its screens: the tabs, the view shown and what it can do (change, save, rename, share, delete...).
 * It brings together the working copy of the list (engine), what the user keeps of the views (tabs, default view) and the API.
 * A view is created at once, and named in its tab: no form comes first.
 */
const useDataTableViewsController = ({
  storageKey,
  source,
  openView: viewToOpen,
  defaults,
  working,
  applyWorking,
  applyFilters,
  sortBeforeSearch,
  getDefaultColumns,
  isSortable,
  listLabel,
}: ControllerParams) => {
  const { t_i18n } = useFormatter();
  const { views, preferences, savePreferences, addView, replaceView, removeView } = source ?? NO_VIEWS;
  const engine = useDataTableViewsEngine({ storageKey, enabled: !!source, openView: viewToOpen, views, defaults, working, applyWorking });
  const mutations = useDataTableViewMutations(storageKey);
  const { activeViewId } = engine;
  const canShare = useGranted([KNOWLEDGE_KNSHAREDATATABLEVIEWS]);
  const [dialog, setDialog] = useState<DataTableViewDialogState>();
  // The tab whose name is being typed (a view just created, or a view being renamed)
  const [renamingViewId, setRenamingViewId] = useState<string>();
  // The name of the saved filter the filters of the list come from, proposed for the view they are saved in
  const [suggestedName, setSuggestedName] = useState<string>();

  const readableViewIds = (views ?? []).map(({ id }) => id);
  /** The tabs: the default view and the views pinned. */
  const tabIds = getTabIds(preferences, readableViewIds);
  const activeView = views?.find(({ id }) => id === activeViewId);
  const canManage = (view?: DataTableViewNode) => !!view && canManageView(view);
  const isActiveModified = engine.isViewModified(activeViewId);
  /** What the list shows that the open view does not hold. */
  const changes = describeViewChanges(working, engine.baselineOf(activeViewId), defaults);

  /**
   * The state of a view as it is saved. While a search is typed the list is sorted by relevance, which a view does not hold: the view
   * keeps the sort of the list behind the search, otherwise the sort it had.
   */
  const withSavableSort = (state: ViewState, viewId: string): ViewState => {
    if (state.sortBy !== '_score') return state;
    const behind = viewId === activeViewId && sortBeforeSearch?.sortBy && sortBeforeSearch.sortBy !== '_score' ? sortBeforeSearch : undefined;
    const { sortBy, orderAsc } = behind ?? engine.baselineOf(viewId);
    return { ...state, sortBy, orderAsc };
  };

  const getContent = () => stateToViewContent(withSavableSort(engine.getWorking(), activeViewId), getDefaultColumns(), isSortable);

  /**
   * Pins a view as a tab. When the tabs were full, one of them is closed to make room: the user is told, as the view
   * is not lost (it is in the menu of all the views).
   */
  const pinAsTab = (viewId: string, readable: string[], activeId?: string) => {
    const next = pinView(preferences, viewId, readable, activeId);
    const closedId = tabIds.find((id) => !getTabIds(next, readable).includes(id));
    savePreferences(next);
    if (closedId) {
      const closedName = views?.find(({ id }) => id === closedId)?.name ?? closedId;
      MESSAGING$.notifySuccess(t_i18n('{name} was closed to make room, it stays in All views', { values: { name: closedName } }));
    }
  };

  // A view opened from a link, or that was the one the user opens first, has its tab (as when it is opened from the views menu).
  // It runs when the views or the open view change, not when the tabs do: a tab that could not be saved comes back to the list of
  // tabs, and pinning it again at once would send the same change over and over. The open view is never the tab closed to make room.
  useEffect(() => {
    if (!views || activeViewId === DEFAULT_VIEW_ID || tabIds.includes(activeViewId) || !readableViewIds.includes(activeViewId)) return;
    pinAsTab(activeViewId, readableViewIds, activeViewId);
  }, [views, activeViewId]);

  /** Opens a view, and pins it as a tab when it is not one. */
  const openView = (viewId: string) => {
    setSuggestedName(undefined);
    setRenamingViewId(undefined);
    if (viewId !== DEFAULT_VIEW_ID && !tabIds.includes(viewId)) pinAsTab(viewId, readableViewIds, activeViewId);
    engine.selectView(viewId);
  };

  /** Closes a tab: the view stays reachable from the views menu. */
  const closeViewTab = (viewId: string) => {
    setSuggestedName(undefined);
    if (viewId === DEFAULT_VIEW_ID) return;
    savePreferences(closeTab(preferences, viewId, readableViewIds));
    if (viewId === activeViewId) engine.selectView(DEFAULT_VIEW_ID);
  };

  /** Saves the changes in the view that is open. */
  const saveView = (onSaved?: () => void) => {
    if (!activeView) return;
    mutations.updateView(activeView.id, getContent(), (view) => {
      replaceView({ ...view, id: activeView.id });
      onSaved?.();
    });
  };

  const getDefaultContent = () => stateToViewContent(getDefaultViewState(defaults), getDefaultColumns(), isSortable);

  /**
   * Creates a private view at once, which opens as a tab with its name ready to type: sharing is for later, from the menu of
   * the tab. The "+" starts a view from the default of the list (the changes of the view that was open stay in it), and the
   * changes of the list are kept in a new view with "Save as new view".
   */
  const createViewWith = (name: string, content: ReturnType<typeof getContent>, keepsListChanges: boolean) => {
    const createdFromViewId = activeViewId;
    mutations.addView(name, content, undefined, (view) => {
      setSuggestedName(undefined);
      addView(view);
      // The changes of the list are the ones of the view the user created from: when another view opened since, they are in its
      // changes not saved, and the list shows that other view.
      if (keepsListChanges && engine.isActiveView(createdFromViewId)) engine.moveWorkingToView(view.id);
      else engine.selectView(view.id, view);
      pinAsTab(view.id, [...readableViewIds, view.id], activeViewId);
      setRenamingViewId(view.id);
    });
  };
  const defaultName = listLabel ? t_i18n('My {list} view', { values: { list: listLabel } }) : t_i18n('My view');

  /** A view with the default filters and columns of the list. */
  const createView = () => createViewWith(defaultName, getDefaultContent(), false);

  /**
   * A copy of what the tab of a view shows, with its changes not saved if it has some, which opens as a tab with its name ready
   * to type. The view it comes from stays as it was, with its changes not saved.
   */
  const duplicateView = (viewId: string) => {
    const view = views?.find(({ id }) => id === viewId);
    if (!view) return;
    const name = t_i18n('{name} (copy)', { values: { name: view.name } }).slice(0, VIEW_NAME_MAX_LENGTH);
    createViewWith(name, stateToViewContent(withSavableSort(engine.stateOf(viewId), viewId), getDefaultColumns(), isSortable), false);
  };

  /** A view with what the list shows: its changes leave the view they were made in, and are kept in the new one. */
  const saveAsNewView = () => createViewWith(suggestedName ?? defaultName, getContent(), true);

  /**
   * Changes the name of a view; a name that is empty, too short or the same leaves the view as it is. The tab shows the new name
   * at once, without waiting for the API, so that nothing stays in the way of what the user does next.
   */
  const renameView = (viewId: string, name: string) => {
    const view = views?.find(({ id }) => id === viewId);
    const trimmed = name.trim();
    setRenamingViewId(undefined);
    if (!view || trimmed.length < 2 || trimmed === view.name) return;
    replaceView({ id: viewId, name: trimmed });
    mutations.editView(
      viewId,
      { name: trimmed },
      (updated) => replaceView({ ...updated, id: viewId }),
      // The API refused the name: the tab shows the name the view really has
      () => replaceView({ id: viewId, name: view.name }),
    );
  };

  /** Changes who a view is shared with. */
  const shareView = (viewId: string, authorizedMembers: MemberAccessInput[], onDone: () => void) => {
    mutations.editView(viewId, { authorizedMembers }, (updated) => {
      replaceView({ ...updated, id: viewId });
      onDone();
    });
  };

  const deleteView = (viewId: string, onDone: () => void, onError: () => void) => {
    mutations.deleteView(viewId, () => {
      removeView(viewId);
      engine.forgetView(viewId);
      savePreferences(closeTab(preferences, viewId, readableViewIds));
      onDone();
    }, onError);
  };

  /** Shows the filters of a saved filter as changes not saved of the open view: they can be kept in a view. */
  const applySavedFilter = (savedFilter: { name: string; filters?: string | null }) => {
    try {
      applyFilters(ensureFilterIds(JSON.parse(savedFilter.filters ?? '')));
      setSuggestedName(savedFilter.name);
    } catch {
      // A saved filter that cannot be read leaves the list as it is
    }
  };

  /** The view the user opens first on this list (undefined: the default view). */
  const setDefault = (viewId?: string) => {
    savePreferences(setDefaultView(preferences, viewId, readableViewIds, activeViewId));
  };

  const reorderTabs = (fromIndex: number, toIndex: number) => {
    savePreferences(moveTab(preferences, fromIndex, toIndex, readableViewIds));
  };

  /** Moves a tab one place to the left (-1) or to the right (1), for the keyboard: a tab at the end of the row stays there. */
  const moveTabBy = (viewId: string, step: -1 | 1) => {
    const index = tabIds.indexOf(viewId);
    const target = index + step;
    if (index < 0 || target < 0 || target >= tabIds.length) return;
    reorderTabs(index, target);
  };

  /** A link that opens a view for the users who can read it. */
  const getViewLink = (viewId: string) => `${window.location.origin}${window.location.pathname}?dtview=${encodeURIComponent(viewId)}`;

  return {
    ...engine,
    views,
    activeView,
    defaultViewId: preferences?.default,
    tabIds,
    dialog,
    openDialog: setDialog,
    closeDialog: () => setDialog(undefined),
    renamingViewId,
    startRename: setRenamingViewId,
    stopRename: () => setRenamingViewId(undefined),
    canManage,
    canShare,
    isActiveModified,
    changes,
    openView,
    closeViewTab,
    saveView,
    createView,
    saveAsNewView,
    duplicateView,
    renameView,
    shareView,
    applySavedFilter,
    suggestedName,
    deleteView,
    setDefault,
    reorderTabs,
    moveTabBy,
    getViewLink,
    isSaving: mutations.isSaving,
    isDeleting: mutations.isDeleting,
  };
};

export type DataTableViewsController = ReturnType<typeof useDataTableViewsController>;

export default useDataTableViewsController;
