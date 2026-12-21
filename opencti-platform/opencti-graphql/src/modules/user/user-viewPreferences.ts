import { ValidationError } from '../../config/errors';
import { isPlainObject, validateListKey } from '../dataTableView/dataTableView-columns';

// What a user keeps of the views of each list (GitHub #6734): the view that holds their columns, opened by default.
// Only the structure and the limits are checked: a view that no longer exists (deleted) is ignored by the front.
export const VIEW_PREFERENCES_MAX_SIZE = 32 * 1024;
export const VIEW_PREFERENCES_MAX_LISTS = 200;
const VIEW_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;
const PREFERENCE_KEYS = ['default'];

const invalid = (reason: string) => ValidationError(`The view preferences are not valid: ${reason}`, 'datatable_view_preferences');

const validateViewId = (id: unknown) => {
  if (typeof id !== 'string' || !VIEW_ID_REGEX.test(id)) throw invalid('a view has an invalid id');
};

/**
 * Checks the value of datatable_view_preferences: a JSON object, keyed by list, of { default?: view id }.
 * Throws a validation error when it is not.
 */
export const validateViewPreferences = (value: unknown): void => {
  if (typeof value !== 'string') throw invalid('a JSON string is expected');
  if (value.length > VIEW_PREFERENCES_MAX_SIZE) throw invalid(`it exceeds ${VIEW_PREFERENCES_MAX_SIZE} characters`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw invalid('it is not a JSON');
  }
  if (!isPlainObject(parsed)) throw invalid('a JSON object keyed by list is expected');
  const lists = Object.entries(parsed);
  if (lists.length > VIEW_PREFERENCES_MAX_LISTS) throw invalid(`it exceeds ${VIEW_PREFERENCES_MAX_LISTS} lists`);
  lists.forEach(([listKey, preferences]) => {
    validateListKey(listKey, invalid);
    if (!isPlainObject(preferences)) throw invalid('the preferences of a list must be an object');
    if (Object.keys(preferences).some((key) => !PREFERENCE_KEYS.includes(key))) throw invalid('the preferences of a list have an unknown property');
    if (preferences.default !== undefined) validateViewId(preferences.default);
  });
};
