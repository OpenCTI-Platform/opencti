import type { HuntRunsQuery$variables } from './__generated__/HuntRunsQuery.graphql';

export interface HuntRunsFilters {
  status: string;
  result: string;
  verdict: string;
}

type FilterGroup = NonNullable<HuntRunsQuery$variables['filters']>;
type Filter = FilterGroup['filters'][number];

const filterOn = (key: string, values: string[], operator: Filter['operator'] = 'eq'): Filter => ({ key: [key], values, operator, mode: 'or' });

// The filters of the list, as the server reads them.
export const huntRunsFiltersOf = ({ status, result, verdict }: HuntRunsFilters): FilterGroup | null => {
  const filters: Filter[] = [];
  const filterGroups: FilterGroup[] = [];
  if (status !== 'any') filters.push(filterOn('hunt_status', [status]));
  if (verdict !== 'any') filters.push(filterOn('hunt_verdict', [verdict]));
  if (result === 'seen') filters.push(filterOn('hunt_matched_count', ['0'], 'gt'));
  // Only a search that ended can say that nothing was seen.
  if (result === 'nothing_seen') {
    filters.push(filterOn('hunt_status', ['completed', 'partial']), filterOn('hunt_matched_count', ['0']));
  }
  if (result === 'no_result') {
    filters.push(filterOn('hunt_status', ['failed', 'cancelled']));
    filterGroups.push({ mode: 'or', filters: [filterOn('hunt_matched_count', ['0']), filterOn('hunt_matched_count', [], 'nil')], filterGroups: [] });
  }
  return filters.length > 0 ? { mode: 'and', filters, filterGroups } : null;
};
