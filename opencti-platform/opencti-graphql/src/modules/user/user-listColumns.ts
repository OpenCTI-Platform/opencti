import { ValidationError } from '../../config/errors';
import { COLUMNS_MAX_PER_LIST, isPlainObject, validateColumns, validateListKey } from '../dataTableView/dataTableView-columns';

// Limits on what a user can store in the list_columns attribute of its profile.
// The structure of the columns is shared with the views of a list (see dataTableView-columns).
export const LIST_COLUMNS_MAX_SIZE = 64 * 1024;
export const LIST_COLUMNS_MAX_LISTS = 200;
export const LIST_COLUMNS_MAX_COLUMNS = COLUMNS_MAX_PER_LIST;

const invalid = (reason: string) => ValidationError(`The list columns are not valid: ${reason}`, 'list_columns');

/**
 * Checks the value of list_columns: a JSON object, keyed by list, of arrays of { id, visible, percentWidth }.
 * Throws a validation error when it is not.
 */
export const validateListColumns = (value: unknown): void => {
  if (typeof value !== 'string') throw invalid('a JSON string is expected');
  if (value.length > LIST_COLUMNS_MAX_SIZE) throw invalid(`it exceeds ${LIST_COLUMNS_MAX_SIZE} characters`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw invalid('it is not a JSON');
  }
  if (!isPlainObject(parsed)) throw invalid('a JSON object keyed by list is expected');
  const lists = Object.entries(parsed);
  if (lists.length > LIST_COLUMNS_MAX_LISTS) throw invalid(`it exceeds ${LIST_COLUMNS_MAX_LISTS} lists`);
  lists.forEach(([listKey, columns]) => {
    validateListKey(listKey, invalid);
    validateColumns(columns, invalid);
  });
};
