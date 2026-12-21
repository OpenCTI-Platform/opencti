import type { ColumnsSort } from '../dataTableTypes';
import type { ListColumnConfig } from '../dataTableColumnsConfig';

// What the user keeps for each list: the id of the private view that holds the columns (and the sort) of the list.
export type ViewPreferences = Record<string, { default?: string }>;

export const parseViewPreferences = (value: string | null | undefined): ViewPreferences => {
  if (!value) return {};
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
};

export const serializeViewPreferences = (preferences: ViewPreferences) => JSON.stringify(preferences);

/** The preferences once the view of a list is recorded (or forgotten when no id is given). */
export const withListView = (preferences: ViewPreferences, listKey: string, viewId: string | undefined): ViewPreferences => {
  const { [listKey]: _removed, ...others } = preferences;
  return viewId ? { ...others, [listKey]: { default: viewId } } : others;
};

/** The columns and the sort a view holds, as the list displays them. */
export type DefaultViewContent = { columns: ListColumnConfig[]; sort: ColumnsSort };

export type DefaultViewNode = { readonly id: string; readonly columns: string; readonly order_by?: string | null; readonly order_mode?: string | null };

// A column the view holds that is malformed is ignored, as the one of an attribute that does not exist any more.
const isColumnConfig = (column: unknown): column is ListColumnConfig => {
  const { id, visible, percentWidth } = (column ?? {}) as Partial<ListColumnConfig>;
  return typeof id === 'string' && typeof visible === 'boolean' && typeof percentWidth === 'number';
};

export const fromViewNode = ({ columns, order_by, order_mode }: DefaultViewNode): DefaultViewContent => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(columns);
  } catch {
    parsed = [];
  }
  return {
    columns: Array.isArray(parsed) ? parsed.filter(isColumnConfig) : [],
    sort: order_by ? { sortBy: order_by, orderAsc: order_mode !== 'desc' } : {},
  };
};

/** The attributes of a view for the columns and the sort of a list (a list without sort saves none). */
export const toViewAttributes = ({ columns, sort }: DefaultViewContent) => ({
  columns: JSON.stringify(columns.map(({ id, visible, percentWidth }) => ({ id, visible, percentWidth }))),
  order_by: sort.sortBy,
  order_mode: sort.sortBy ? (sort.orderAsc ? 'asc' : 'desc') : undefined,
});

export const isSameViewContent = (a: DefaultViewContent, b: DefaultViewContent) => {
  const first = toViewAttributes(a);
  const second = toViewAttributes(b);
  return first.columns === second.columns && first.order_by === second.order_by && first.order_mode === second.order_mode;
};
