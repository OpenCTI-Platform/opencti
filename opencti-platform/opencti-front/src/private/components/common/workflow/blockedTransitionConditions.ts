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

const hasCondition = (group: FilterGroup) => group.filters.length > 0 || group.filterGroups.length > 0;

// A condition without key cannot be shown, and a group left without any
// condition would be an empty row. A group without mode gets the default "and",
// which the conditions query requires.
const cleaned = (group: FilterGroup): FilterGroup => ({
  ...group,
  mode: group.mode ?? 'and',
  filters: (group.filters ?? []).filter((f) => !!f.key),
  filterGroups: (group.filterGroups ?? []).map(cleaned).filter(hasCondition),
});

// Null when there is nothing to show: invalid JSON, or no condition at all.
export const parseBlockingConditions = (blockingConditions: string | null | undefined): FilterGroup | null => {
  if (!blockingConditions) return null;
  try {
    const parsed = JSON.parse(blockingConditions) as GqlFilterGroup | null;
    if (!parsed || typeof parsed !== 'object') return null;
    const group = cleaned(normalizeFilterGroupForFrontend(parsed));
    return hasCondition(group) ? group : null;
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
