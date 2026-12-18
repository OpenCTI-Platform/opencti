import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';

interface ContainerMembersTaskFiltersArgs {
  // Filters of the list, already cleaned: only used when everything is selected
  listFilters: FilterGroup | undefined;
  containerId: string;
  // The selected ids, when the selection is explicit (not "select all"). Only `objects` and `ids` then apply.
  selectedIds: string[] | undefined;
  entityTypes: string[];
}

/**
 * Filters of a "remove from the container" task restricted to the members of the container.
 *
 * Needed when the list holds rows that are not members (e.g. relationships only linked to the container):
 * removing those from the container's `objects` would do nothing. The membership filter is added last,
 * so cleaning the list filters can never widen the task to non-members.
 *
 * The entity type stays at the top level: the backend reads it there to check the task is allowed.
 */
export const buildContainerMembersTaskFilters = ({
  listFilters,
  containerId,
  selectedIds,
  entityTypes,
}: ContainerMembersTaskFiltersArgs): FilterGroup => ({
  mode: 'and',
  filters: [
    ...(entityTypes.length > 0 ? [{ key: 'entity_type', values: entityTypes, operator: 'eq', mode: 'or' as const }] : []),
    { key: 'objects', values: [containerId], operator: 'eq', mode: 'or' },
    ...(selectedIds ? [{ key: 'ids', values: selectedIds, operator: 'eq', mode: 'or' as const }] : []),
  ],
  filterGroups: !selectedIds && listFilters ? [listFilters] : [],
});
