import type { ListColumnConfig } from '../../dataTableColumnsConfig';
import type { ViewState } from './dataTableViewState';

/**
 * What the browser keeps of the views of a list, next to the working copy of the open view (the filters, sort and rows per page
 * of the list, and its columns): which view the working copy belongs to, and the changes not saved yet in the other views.
 */
export type ViewsStorage = {
  /** The view the working copy belongs to (the default view, a saved view or the new view). */
  workingViewId?: string;
  /** The columns of the working copy: undefined are the default columns of the list. */
  workingColumns?: ListColumnConfig[];
  /** The changes not saved yet of the views that are not open, by view. */
  drafts?: Record<string, ViewState>;
};

const storageKeyOf = (listKey: string) => `${listKey}_views`;

export const readViewsStorage = (listKey: string): ViewsStorage => {
  try {
    const value = window.localStorage.getItem(storageKeyOf(listKey));
    const parsed = value ? JSON.parse(value) : undefined;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
};

export const writeViewsStorage = (listKey: string, storage: ViewsStorage) => {
  try {
    window.localStorage.setItem(storageKeyOf(listKey), JSON.stringify(storage));
  } catch {
    // The browser storage is not available: the changes are only kept while the list is open.
  }
};

/** The view in the url of the page, read before the list rewrites the url from its own state. */
export const readViewInUrl = (): string | undefined => {
  try {
    return new URLSearchParams(window.location.search).get('dtview') ?? undefined;
  } catch {
    return undefined;
  }
};

/** Whether the url of the page carries the state of a list (filters, sort...) without a view: a link to a filtered list. */
export const hasListParamsInUrl = (): boolean => {
  try {
    const params = new URLSearchParams(window.location.search);
    return !params.get('dtview') && ['filters', 'searchTerm', 'sortBy', 'orderAsc', 'pageSize'].some((key) => params.has(key));
  } catch {
    return false;
  }
};
