import type { ListColumnConfig } from '../../dataTableColumnsConfig';
import { DEFAULT_VIEW_ID, getDefaultViewState, viewToState, type ViewDefaults, type ViewState } from './dataTableViewState';
import { consumeUrlListParams } from '../../../../utils/hooks/useLocalStorage';
import { readViewsStorage, type ViewsStorage } from './dataTableViewStorage';
import type { DataTableViewNode } from './dataTableViewTypes';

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

/**
 * The view a list opens with, worked out once when the list is displayed: it is the only place that reads what the browser keeps
 * of the views of the list, and that decides, for the first display, which view it is, which columns it shows, and whether the
 * working copy of the list (filters, sort...) already belongs to it. The precedence is: the view of the url, then the view the user
 * opens first, then the default view; and for that view: its changes not saved, then the view as saved, then the platform default.
 */
export type OpenView = {
  viewId: string;
  /** What the browser kept of the views of the list when it was displayed. */
  stored: ViewsStorage;
  /** The working copy of the list (the filters, sort and rows per page it starts with) already is the one of this view. */
  isWorkingCopy: boolean;
  /** The columns to show first. Undefined: the default columns of the list. */
  columns?: ListColumnConfig[];
  /** The url is a link to a filtered list (filters in the url, no view): they are the working copy of the view to open. */
  hasUrlListParams: boolean;
};

export const resolveOpenView = (
  storageKey: string,
  viewId: string,
  views: DataTableViewNode[] | undefined,
  defaults: ViewDefaults,
): OpenView => {
  const stored = readViewsStorage(storageKey);
  const hasUrlListParams = consumeUrlListParams(storageKey);
  // Before the views existed, the working copy of a list was the one of its default view
  const isWorkingCopy = stored.workingViewId === viewId || (stored.workingViewId === undefined && viewId === DEFAULT_VIEW_ID);
  let columns: ListColumnConfig[] | undefined;
  if (stored.workingViewId === viewId) {
    columns = stored.workingColumns;
  } else if (!isWorkingCopy) {
    columns = getStateToShow(viewId, stored.drafts, views, defaults).columns;
  }
  return { viewId, stored, isWorkingCopy, columns, hasUrlListParams };
};
