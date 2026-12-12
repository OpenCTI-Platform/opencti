import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { ensureFilterIds, isFilterGroupNotEmpty } from '../../../../utils/filters/filtersUtils';
import { serializeSavedFilterGroup } from '../../../saved_filters/savedFiltersUtils';
import type { ListColumnConfig } from '../../dataTableColumnsConfig';
import { getViewSort, parseViewColumns } from './dataTableViewsUtils';
import type { DataTableViewLike } from './dataTableViewTypes';

/** The platform default view of a list: always there, the same for everybody, never changed. */
export const DEFAULT_VIEW_ID = 'default';

/**
 * The view of the url of the list: a reload or a link opens the same view. The platform default view has no view in the url, unless
 * the user opens another view first: without it, a reload on the default view would open that view.
 */
export const getViewUrlParam = (viewId: string, userDefaultViewId?: string) => (
  viewId === DEFAULT_VIEW_ID && !userDefaultViewId ? undefined : viewId
);

export const DEFAULT_PAGE_SIZE = 25;

/**
 * What a view of a list holds, and so what the list shows when it is open: the working copy of a view.
 * An absent value is the default of the list.
 */
export type ViewState = {
  filters?: FilterGroup;
  /** The columns, in their order (a hidden column keeps its place). Undefined: the default columns of the list. */
  columns?: ListColumnConfig[];
  sortBy?: string;
  orderAsc?: boolean;
  /** Rows per page. */
  pageSize?: number;
  /** What a click on a row opens, for the lists that offer it. Undefined: the default of the list. */
  redirectionMode?: string;
};

/** What a list gives to tell its default view: the values it starts with. */
export type ViewDefaults = {
  initialFilters?: FilterGroup;
  initialSortBy?: string;
  initialOrderAsc?: boolean;
  initialRedirectionMode?: string;
  /** Ids of the default columns of the list, in their order. */
  defaultColumnIds: string[];
  /** Ids of the columns the list can display now. A column a view holds that is not one of them (a deleted custom field) is not displayed. */
  knownColumnIds?: string[];
};

/** The platform default view of a list. */
export const getDefaultViewState = ({ initialFilters, initialSortBy, initialOrderAsc }: ViewDefaults): ViewState => ({
  filters: initialFilters,
  columns: undefined,
  sortBy: initialSortBy,
  orderAsc: initialOrderAsc,
  pageSize: undefined,
  redirectionMode: undefined,
});

const parseViewFilters = (filters?: string | null): FilterGroup | undefined => {
  if (!filters) return undefined;
  try {
    const parsed = JSON.parse(filters);
    // The filters of a view are written by the front, but a malformed value must never break the list
    return parsed && typeof parsed === 'object' && Array.isArray(parsed.filters) && Array.isArray(parsed.filterGroups) ? ensureFilterIds(parsed) : undefined;
  } catch {
    return undefined;
  }
};

/** The state of a list showing a saved view. */
export const viewToState = (view: Pick<DataTableViewLike, 'columns' | 'filters' | 'page_size' | 'order_by' | 'order_mode' | 'redirection_mode'>): ViewState => {
  const sort = getViewSort(view);
  return {
    filters: parseViewFilters(view.filters),
    columns: parseViewColumns(view.columns),
    sortBy: sort?.sortBy,
    orderAsc: sort?.orderAsc,
    pageSize: view.page_size ?? undefined,
    redirectionMode: view.redirection_mode ?? undefined,
  };
};

/** The ids of the columns a state displays, in order. */
export const visibleColumnIds = (columns: ListColumnConfig[] | undefined, { defaultColumnIds, knownColumnIds }: ViewDefaults) => (
  columns
    ? columns.filter(({ id, visible }) => visible && (!knownColumnIds || knownColumnIds.includes(id))).map(({ id }) => id)
    : defaultColumnIds
);

// Filters compared as they are saved (without the ids only the front uses), an empty group being no filter.
const filtersKey = (filters?: FilterGroup) => (isFilterGroupNotEmpty(filters) ? serializeSavedFilterGroup(filters) : '');

/**
 * Whether the working copy of a list differs from what a view holds.
 * Only the displayed columns and their order count: a hidden column or a width is not a change of the view.
 * A view without sort (or rows per page, or redirection mode) is compared to the defaults of the list. The sort can be left out: while a search is typed,
 * the list is sorted by relevance, which is not a change of the view.
 */
export const isSameViewState = (a: ViewState, b: ViewState, defaults: ViewDefaults, ignoreSort = false): boolean => {
  if (filtersKey(a.filters) !== filtersKey(b.filters)) return false;
  const aIds = visibleColumnIds(a.columns, defaults);
  const bIds = visibleColumnIds(b.columns, defaults);
  if (aIds.length !== bIds.length || aIds.some((id, index) => id !== bIds[index])) return false;
  const sortOf = ({ sortBy, orderAsc }: ViewState) => [sortBy ?? defaults.initialSortBy, sortBy ? (orderAsc ?? true) : (defaults.initialOrderAsc ?? true)];
  if (!ignoreSort && JSON.stringify(sortOf(a)) !== JSON.stringify(sortOf(b))) return false;
  if ((a.pageSize ?? DEFAULT_PAGE_SIZE) !== (b.pageSize ?? DEFAULT_PAGE_SIZE)) return false;
  return (a.redirectionMode ?? defaults.initialRedirectionMode) === (b.redirectionMode ?? defaults.initialRedirectionMode);
};

export type ViewContent = {
  /** JSON of the columns (id, visible, percentWidth). */
  columns: string;
  /** JSON of the filters, without the ids only the front uses. */
  filters?: string;
  page_size?: number;
  order_by?: string;
  order_mode?: string;
  redirection_mode?: string;
};

/**
 * What is saved in a view from the working copy of a list. The sort is only saved when the list can sort on its column,
 * and the default columns are saved when the columns are the default ones, so that they are saved at all (hidden ones included).
 */
export const stateToViewContent = (
  state: ViewState,
  defaultColumns: ListColumnConfig[],
  isSortable: (columnId: string) => boolean,
): ViewContent => {
  const sort = state.sortBy && isSortable(state.sortBy) ? { sortBy: state.sortBy, orderAsc: state.orderAsc ?? true } : undefined;
  return {
    columns: JSON.stringify(state.columns ?? defaultColumns),
    filters: isFilterGroupNotEmpty(state.filters) ? serializeSavedFilterGroup(state.filters) : undefined,
    page_size: state.pageSize,
    order_by: sort?.sortBy,
    order_mode: sort ? (sort.orderAsc ? 'asc' : 'desc') : undefined,
    redirection_mode: state.redirectionMode,
  };
};
