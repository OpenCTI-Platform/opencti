import type { ListColumnConfig } from '../dataTableColumnsConfig';

// What the list needs of a view of its columns (DataTableView of the API).
export type DataTableViewLike = {
  id: string;
  name: string;
  columns: string;
  filters?: string | null;
  page_size?: number | null;
  order_by?: string | null;
  order_mode?: string | null;
  redirection_mode?: string | null;
  creator_id?: string | null;
};

export type ColumnSelection = { id: string; visible: boolean };
export type ListSort = { sortBy: string; orderAsc: boolean };

type SelectionOptions = {
  /** Every column the list can display: the default ones and the attributes that can be added. */
  catalogIds: string[];
  defaultColumnIds: string[];
  /** The main identifying column, which cannot be hidden. */
  lockedColumnId?: string;
};

// The columns of a view are written by the front, but a malformed value must never break the list.
export const parseViewColumns = (columns: string): ListColumnConfig[] => {
  try {
    const parsed = JSON.parse(columns);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((column): column is ListColumnConfig => (
      typeof column?.id === 'string' && typeof column.visible === 'boolean' && typeof column.percentWidth === 'number'
    ));
  } catch {
    return [];
  }
};

export const getViewSort = (view: Pick<DataTableViewLike, 'order_by' | 'order_mode'>): ListSort | undefined => (
  view.order_by ? { sortBy: view.order_by, orderAsc: view.order_mode !== 'desc' } : undefined
);

/**
 * The columns of a list showing a view, in the format of the columns panel.
 * An attribute that is not in the catalog (e.g. a deleted custom field) is ignored, a default column
 * the view does not know is kept hidden so that it can be shown again, and the main column stays visible.
 */
export const selectionFromView = (
  view: Pick<DataTableViewLike, 'columns'>,
  { catalogIds, defaultColumnIds, lockedColumnId }: SelectionOptions,
): ColumnSelection[] => {
  const configured = parseViewColumns(view.columns)
    .filter(({ id }) => catalogIds.includes(id))
    .filter(({ id }, index, all) => all.findIndex((column) => column.id === id) === index)
    .map(({ id, visible }) => ({ id, visible }));
  const missingDefaults = defaultColumnIds
    .filter((id) => !configured.some((column) => column.id === id))
    .map((id) => ({ id, visible: false }));
  return [...configured, ...missingDefaults].map((column) => (
    column.id === lockedColumnId ? { ...column, visible: true } : column
  ));
};

export const selectionFromDefault = (defaultColumnIds: string[]): ColumnSelection[] => (
  defaultColumnIds.map((id) => ({ id, visible: true }))
);

const visibleIds = (selection: ColumnSelection[]) => selection.filter(({ visible }) => visible).map(({ id }) => id);

/**
 * Whether the columns (and the sort, when the view has one) differ from the view.
 * Only the displayed columns and their order count: a hidden column or a width is not a change of the view.
 */
export const isViewModified = (
  view: DataTableViewLike,
  selection: ColumnSelection[],
  options: SelectionOptions,
  sort?: ListSort,
): boolean => {
  const viewIds = visibleIds(selectionFromView(view, options));
  const currentIds = visibleIds(selection);
  if (viewIds.length !== currentIds.length || viewIds.some((id, index) => id !== currentIds[index])) return true;
  const viewSort = getViewSort(view);
  return !!viewSort && (viewSort.sortBy !== sort?.sortBy || viewSort.orderAsc !== sort?.orderAsc);
};

/** The views of the user first, then the ones shared with the user, alphabetically in each group. */
export const buildViewOptions = <T extends DataTableViewLike>(views: readonly T[], meId: string) => {
  const byName = (a: T, b: T) => a.name.localeCompare(b.name);
  return {
    mine: views.filter((view) => view.creator_id === meId).sort(byName),
    shared: views.filter((view) => view.creator_id !== meId).sort(byName),
  };
};

// A view is changed, shared or deleted by its admins ("can manage"): the creator is one, and the other members only see it.
// It is the rule of the API, which checks the access right of the user on the view.
export const canManageView = (view: { currentUserAccessRight?: string | null }) => view.currentUserAccessRight === 'admin';

/** The sort of the list that can be saved in a view: only a sortable column of the list. */
export const getSavableSort = (
  sort: Partial<ListSort> | undefined,
  isSortable: (columnId: string) => boolean,
): ListSort | undefined => (
  sort?.sortBy && isSortable(sort.sortBy) ? { sortBy: sort.sortBy, orderAsc: sort.orderAsc ?? true } : undefined
);
