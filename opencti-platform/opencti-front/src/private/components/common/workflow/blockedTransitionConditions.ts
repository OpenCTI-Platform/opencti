import type { Filter, FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import type { GqlFilterGroup } from '../../../../utils/filters/filtersUtils';
import { normalizeFilterGroupForFrontend } from '../../../../utils/filters/filtersUtils';

// The backend sends a blocked transition's conditions as a JSON filter group
// whose keys may be arrays (e.g. `key: ['objectAssignee']`). The front end
// expects one string key per filter.

const keyOf = (filter: Filter): string => {
  const key = filter.key as string | string[];
  return Array.isArray(key) ? key[0] : key;
};

// A condition without key cannot be shown.
const withoutKeylessFilters = (group: FilterGroup): FilterGroup => ({
  ...group,
  filters: (group.filters ?? []).filter((f) => !!f.key),
  filterGroups: (group.filterGroups ?? []).map(withoutKeylessFilters),
});

export const parseBlockingConditions = (blockingConditions: string | null | undefined): FilterGroup | null => {
  if (!blockingConditions) return null;
  try {
    const parsed = JSON.parse(blockingConditions) as GqlFilterGroup | null;
    return parsed && typeof parsed === 'object' ? withoutKeylessFilters(normalizeFilterGroupForFrontend(parsed)) : null;
  } catch {
    return null;
  }
};

export const blockingConditionKeys = (filters: FilterGroup | null): string[] => {
  if (!filters) return [];
  const keys: string[] = [];
  const visit = (group: FilterGroup) => {
    (group.filters ?? []).forEach((f) => {
      const key = keyOf(f);
      if (key && !keys.includes(key)) keys.push(key);
    });
    (group.filterGroups ?? []).forEach(visit);
  };
  visit(filters);
  return keys;
};
