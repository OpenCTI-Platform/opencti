import { isFilterGroupNotEmpty } from '../../../../utils/filters/filtersUtils';
import { serializeSavedFilterGroup } from '../../../saved_filters/savedFiltersUtils';
import type { ListColumnConfig } from '../../dataTableColumnsConfig';
import { DEFAULT_PAGE_SIZE, type ViewDefaults, type ViewState } from './dataTableViewState';

export type ViewChanges = {
  filters: boolean;
  /** Ids of the columns displayed now that the view does not display. */
  columnsAdded: string[];
  /** Ids of the columns the view displays that are not displayed now. */
  columnsRemoved: string[];
  columnsReordered: boolean;
  sort: boolean;
  pageSize: boolean;
  redirectionMode: boolean;
};

const displayedIds = (columns: ListColumnConfig[] | undefined, defaultColumnIds: string[]) => (
  columns ? columns.filter(({ visible }) => visible).map(({ id }) => id) : defaultColumnIds
);

const filtersKey = (state: ViewState) => (isFilterGroupNotEmpty(state.filters) ? serializeSavedFilterGroup(state.filters) : '');

/** What changed between what a view holds and what the list shows, to tell the user what saving would change. */
export const describeViewChanges = (working: ViewState, baseline: ViewState, defaults: ViewDefaults): ViewChanges => {
  const workingIds = displayedIds(working.columns, defaults.defaultColumnIds);
  const baselineIds = displayedIds(baseline.columns, defaults.defaultColumnIds);
  const columnsAdded = workingIds.filter((id) => !baselineIds.includes(id));
  const columnsRemoved = baselineIds.filter((id) => !workingIds.includes(id));
  const common = (ids: string[], others: string[]) => ids.filter((id) => others.includes(id));
  const sortOf = ({ sortBy, orderAsc }: ViewState) => JSON.stringify([sortBy ?? defaults.initialSortBy, sortBy ? (orderAsc ?? true) : (defaults.initialOrderAsc ?? true)]);
  return {
    filters: filtersKey(working) !== filtersKey(baseline),
    columnsAdded,
    columnsRemoved,
    columnsReordered: JSON.stringify(common(workingIds, baselineIds)) !== JSON.stringify(common(baselineIds, workingIds)),
    // While a search is typed, the list is sorted by relevance: it is not a change of the sort of the view
    sort: working.sortBy !== '_score' && sortOf(working) !== sortOf(baseline),
    pageSize: (working.pageSize ?? DEFAULT_PAGE_SIZE) !== (baseline.pageSize ?? DEFAULT_PAGE_SIZE),
    redirectionMode: (working.redirectionMode ?? defaults.initialRedirectionMode) !== (baseline.redirectionMode ?? defaults.initialRedirectionMode),
  };
};

export const hasViewChanges = (changes: ViewChanges) => changes.filters
  || changes.columnsAdded.length > 0
  || changes.columnsRemoved.length > 0
  || changes.columnsReordered
  || changes.sort
  || changes.pageSize
  || changes.redirectionMode;
