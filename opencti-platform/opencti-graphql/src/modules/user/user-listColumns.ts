import { ValidationError } from '../../config/errors';

// Limits on what a user can store in the list_columns attribute of its profile.
// Only the structure is checked, never the attributes a column designates: custom fields are created,
// detached and deleted at runtime, so a saved column can legitimately designate an attribute that no
// longer exists, and the front ignores the columns it cannot resolve.
export const LIST_COLUMNS_MAX_SIZE = 64 * 1024;
export const LIST_COLUMNS_MAX_LISTS = 200;
export const LIST_COLUMNS_MAX_COLUMNS = 100;
const LIST_COLUMNS_MAX_KEY_LENGTH = 200;
const COLUMN_ID_REGEX = /^[A-Za-z0-9_.-]{1,128}$/;
const COLUMN_KEYS = ['id', 'visible', 'percentWidth'];

const isPlainObject = (value: unknown): value is Record<string, unknown> => (
  typeof value === 'object' && value !== null && !Array.isArray(value)
);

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
    if (listKey.length === 0 || listKey.length > LIST_COLUMNS_MAX_KEY_LENGTH) throw invalid('a list key has an invalid length');
    if (!Array.isArray(columns)) throw invalid('the columns of a list must be an array');
    if (columns.length > LIST_COLUMNS_MAX_COLUMNS) throw invalid(`a list exceeds ${LIST_COLUMNS_MAX_COLUMNS} columns`);
    columns.forEach((column) => {
      if (!isPlainObject(column)) throw invalid('a column must be an object');
      if (Object.keys(column).some((key) => !COLUMN_KEYS.includes(key))) throw invalid('a column has an unknown property');
      if (typeof column.id !== 'string' || !COLUMN_ID_REGEX.test(column.id)) throw invalid('a column has an invalid id');
      if (typeof column.visible !== 'boolean') throw invalid('the visibility of a column must be a boolean');
      const { percentWidth } = column;
      if (typeof percentWidth !== 'number' || !Number.isFinite(percentWidth) || percentWidth < 0 || percentWidth > 100) {
        throw invalid('the width of a column must be a number between 0 and 100');
      }
    });
  });
};
