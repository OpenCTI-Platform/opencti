// Structure of the columns of a list saved in a view, and checks shared with what a user keeps of the views of a list.
// Only the structure and the limits are checked, never the attributes the columns designate: custom fields
// are created, detached and deleted at runtime, so a saved column can legitimately designate an attribute
// that no longer exists, and the front ignores the columns it cannot resolve.
export const COLUMNS_MAX_PER_LIST = 100;
export const COLUMNS_MAX_SIZE = 32 * 1024;
export const LIST_KEY_MAX_LENGTH = 200;
const COLUMN_ID_REGEX = /^[A-Za-z0-9_.-]{1,128}$/;
const COLUMN_KEYS = ['id', 'visible', 'percentWidth'];
const ORDER_MODES = ['asc', 'desc'];
export const PAGE_SIZE_MAX = 500;
const REDIRECTION_MODE_REGEX = /^[a-z][a-z-]{0,29}$/;

export const isPlainObject = (value: unknown): value is Record<string, unknown> => (
  typeof value === 'object' && value !== null && !Array.isArray(value)
);

/** Checks an array of { id, visible, percentWidth }; fail builds the error to throw from the reason. */
export const validateColumns = (columns: unknown, fail: (reason: string) => Error): void => {
  if (!Array.isArray(columns)) throw fail('the columns of a list must be an array');
  if (columns.length > COLUMNS_MAX_PER_LIST) throw fail(`a list exceeds ${COLUMNS_MAX_PER_LIST} columns`);
  columns.forEach((column) => {
    if (!isPlainObject(column)) throw fail('a column must be an object');
    if (Object.keys(column).some((key) => !COLUMN_KEYS.includes(key))) throw fail('a column has an unknown property');
    if (typeof column.id !== 'string' || !COLUMN_ID_REGEX.test(column.id)) throw fail('a column has an invalid id');
    if (typeof column.visible !== 'boolean') throw fail('the visibility of a column must be a boolean');
    const { percentWidth } = column;
    if (typeof percentWidth !== 'number' || !Number.isFinite(percentWidth) || percentWidth < 0 || percentWidth > 100) {
      throw fail('the width of a column must be a number between 0 and 100');
    }
  });
};

/** Checks the JSON string of the columns of a single list (the columns of a view). */
export const validateColumnsJson = (value: unknown, fail: (reason: string) => Error): void => {
  if (typeof value !== 'string') throw fail('a JSON string is expected');
  if (value.length > COLUMNS_MAX_SIZE) throw fail(`it exceeds ${COLUMNS_MAX_SIZE} characters`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw fail('it is not a JSON');
  }
  validateColumns(parsed, fail);
};

export const validateListKey = (listKey: unknown, fail: (reason: string) => Error): void => {
  if (typeof listKey !== 'string' || listKey.length === 0 || listKey.length > LIST_KEY_MAX_LENGTH) {
    throw fail('a list key has an invalid length');
  }
};

/** Checks the sort of a list: an attribute id and a direction, both optional. */
export const validateSort = (orderBy: unknown, orderMode: unknown, fail: (reason: string) => Error): void => {
  if (orderBy !== undefined && orderBy !== null && (typeof orderBy !== 'string' || !COLUMN_ID_REGEX.test(orderBy))) {
    throw fail('the sort attribute is invalid');
  }
  if (orderMode !== undefined && orderMode !== null && (typeof orderMode !== 'string' || !ORDER_MODES.includes(orderMode))) {
    throw fail('the sort direction must be asc or desc');
  }
};

/** Checks the number of rows per page of a list: a whole number of rows, optional. */
export const validatePageSize = (pageSize: unknown, fail: (reason: string) => Error): void => {
  if (pageSize === undefined || pageSize === null) return;
  if (typeof pageSize !== 'number' || !Number.isInteger(pageSize) || pageSize < 1 || pageSize > PAGE_SIZE_MAX) {
    throw fail(`the number of rows per page must be a whole number between 1 and ${PAGE_SIZE_MAX}`);
  }
};

/** Checks what a click on a row opens (overview, knowledge, content...): a short name, optional. Which ones exist is up to the list. */
export const validateRedirectionMode = (redirectionMode: unknown, fail: (reason: string) => Error): void => {
  if (redirectionMode === undefined || redirectionMode === null) return;
  if (typeof redirectionMode !== 'string' || !REDIRECTION_MODE_REGEX.test(redirectionMode)) {
    throw fail('the redirection mode must be a short lowercase name');
  }
};
