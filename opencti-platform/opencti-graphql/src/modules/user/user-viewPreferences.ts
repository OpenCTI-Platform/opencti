import { ValidationError } from '../../config/errors';
import { isPlainObject, validateListKey } from '../dataTableView/dataTableView-columns';

// What a user keeps of the views of each list (GitHub #6734): the view that opens by default ("my default view") and
// the views pinned as tabs. They belong to the user, not to a view: a shared view can be the default of one member only.
// Only the structure and the limits are checked: a view that no longer exists (deleted, no longer shared) is ignored by the front.
export const VIEW_PREFERENCES_MAX_SIZE = 32 * 1024;
export const VIEW_PREFERENCES_MAX_LISTS = 200;
export const VIEW_PREFERENCES_MAX_PINNED = 20;
const VIEW_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;
const PREFERENCE_KEYS = ['default', 'pinned'];

const invalid = (reason: string) => ValidationError(`The view preferences are not valid: ${reason}`, 'datatable_view_preferences');

const validateViewId = (id: unknown) => {
  if (typeof id !== 'string' || !VIEW_ID_REGEX.test(id)) throw invalid('a view has an invalid id');
};

/**
 * Checks the value of datatable_view_preferences: a JSON object, keyed by list, of { default?: view id, pinned?: view ids }.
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
    if (preferences.pinned !== undefined) {
      if (!Array.isArray(preferences.pinned)) throw invalid('the pinned views of a list must be an array');
      if (preferences.pinned.length > VIEW_PREFERENCES_MAX_PINNED) throw invalid(`a list exceeds ${VIEW_PREFERENCES_MAX_PINNED} pinned views`);
      preferences.pinned.forEach(validateViewId);
    }
  });
};
