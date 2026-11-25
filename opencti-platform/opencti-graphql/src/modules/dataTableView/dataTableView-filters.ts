import { isPlainObject } from './dataTableView-columns';

// Structure of the filters saved in a view. Like the columns, only the structure and the limits are checked, never
// the keys the filters designate: custom fields are created and deleted at runtime, so a saved filter can legitimately
// designate a key that no longer exists, and the list ignores what it cannot resolve.
// The filters of a view are a copy (a snapshot): they do not depend on a saved filter they may come from.
export const FILTERS_MAX_SIZE = 64 * 1024;
export const FILTERS_MAX_DEPTH = 10;
export const FILTERS_MAX_NODES = 500;
const FILTER_KEY_MAX_LENGTH = 128;
const FILTER_MODES = ['and', 'or'];

type Counter = { nodes: number };

const validateFilterKey = (key: unknown, fail: (reason: string) => Error) => {
  const keys = Array.isArray(key) ? key : [key];
  if (keys.length === 0 || keys.some((k) => typeof k !== 'string' || k.length === 0 || k.length > FILTER_KEY_MAX_LENGTH)) {
    throw fail('a filter has an invalid key');
  }
};

const validateFilterGroup = (group: unknown, depth: number, counter: Counter, fail: (reason: string) => Error) => {
  if (depth > FILTERS_MAX_DEPTH) throw fail(`the filter groups exceed ${FILTERS_MAX_DEPTH} levels`);
  if (!isPlainObject(group)) throw fail('a filter group must be an object');
  if (typeof group.mode !== 'string' || !FILTER_MODES.includes(group.mode)) throw fail('the mode of a filter group must be and or or');
  if (!Array.isArray(group.filters) || !Array.isArray(group.filterGroups)) throw fail('a filter group must have filters and filterGroups arrays');
  group.filters.forEach((filter) => {
    counter.nodes += 1;
    if (counter.nodes > FILTERS_MAX_NODES) throw fail(`the filters exceed ${FILTERS_MAX_NODES} filters and groups`);
    if (!isPlainObject(filter)) throw fail('a filter must be an object');
    validateFilterKey(filter.key, fail);
    if (!Array.isArray(filter.values)) throw fail('the values of a filter must be an array');
    if (filter.operator !== undefined && typeof filter.operator !== 'string') throw fail('the operator of a filter must be a string');
    if (filter.mode !== undefined && (typeof filter.mode !== 'string' || !FILTER_MODES.includes(filter.mode))) {
      throw fail('the mode of a filter must be and or or');
    }
  });
  group.filterGroups.forEach((subGroup) => {
    counter.nodes += 1;
    if (counter.nodes > FILTERS_MAX_NODES) throw fail(`the filters exceed ${FILTERS_MAX_NODES} filters and groups`);
    validateFilterGroup(subGroup, depth + 1, counter, fail);
  });
};

/** Checks the JSON string of the filters of a view (a filter group): optional, a view can have no filter. */
export const validateFiltersJson = (value: unknown, fail: (reason: string) => Error): void => {
  if (value === undefined || value === null) return;
  if (typeof value !== 'string') throw fail('a JSON string is expected');
  if (value.length > FILTERS_MAX_SIZE) throw fail(`it exceeds ${FILTERS_MAX_SIZE} characters`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw fail('it is not a JSON');
  }
  validateFilterGroup(parsed, 0, { nodes: 0 }, fail);
};
