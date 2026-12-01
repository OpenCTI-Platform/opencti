import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';

/**
 * Filters of a "remove from the container" task restricted to the members of the container.
 *
 * Needed when the list holds rows that are not members (e.g. relationships only linked to the container):
 * removing those from the container's `objects` would do nothing. The membership filter is added last,
 * so cleaning the list filters can never widen the task to non-members.
 *
 * @param listFilters filters of the list, already cleaned (used when everything is selected)
 * @param containerId the container the elements are removed from
 * @param selectedIds the selected ids, when the selection is explicit (not "select all")
 */
export const buildContainerMembersTaskFilters = (
  listFilters: FilterGroup | undefined,
  containerId: string,
  selectedIds: string[] | undefined,
): FilterGroup => ({
  mode: 'and',
  filters: [
    { key: 'objects', values: [containerId], operator: 'eq', mode: 'or' },
    ...(selectedIds ? [{ key: 'ids', values: selectedIds, operator: 'eq', mode: 'or' as const }] : []),
  ],
  filterGroups: listFilters ? [listFilters] : [],
});
