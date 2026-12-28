import type { DataTableColumn, DataTableColumns, LocalStorageColumns } from './dataTableTypes';

// Columns that are not attributes of the listed entities: they are never configurable.
export const TECHNICAL_COLUMN_IDS = ['select', 'navigate', 'icon'];

export const isDataColumn = ({ id }: Pick<DataTableColumn, 'id'>) => !TECHNICAL_COLUMN_IDS.includes(id);

// Displayed columns of a list, in their order. A hidden column keeps its place so that it can be shown again.
export type ListColumnConfig = { id: string; visible: boolean; percentWidth: number };

const roundWidth = (percentWidth: number) => Math.round(percentWidth * 100) / 100;

export const toListColumnConfig = (columns: DataTableColumns): ListColumnConfig[] => columns
  .filter(isDataColumn)
  .map(({ id, visible, percentWidth }) => ({ id, visible: visible ?? true, percentWidth: roundWidth(percentWidth ?? 0) }));

export const isSameListColumnConfig = (a?: ListColumnConfig[], b?: ListColumnConfig[]) => JSON.stringify(a ?? []) === JSON.stringify(b ?? []);

// Configuration kept by the browser for the list: its columns, added ones included, in the order displayed (the key `index`).
export const browserListColumnConfig = (localStorageColumns: LocalStorageColumns): ListColumnConfig[] | undefined => {
  const entries = Object.entries(localStorageColumns).filter(([id]) => !TECHNICAL_COLUMN_IDS.includes(id));
  if (entries.length === 0) return undefined;
  return entries
    .map(([id, column], position) => ({ id, column, order: column.index ?? position }))
    .sort((a, b) => a.order - b.order)
    .map(({ id, column }) => ({ id, visible: column.visible ?? true, percentWidth: roundWidth(column.percentWidth) }));
};

/**
 * The configuration the columns are rebuilt from. The one displayed comes first. The one kept for the list (the browser, or
 * the saved view) is only for the first display: once the user went back to the default columns, the platform default is
 * what is left when nothing is displayed (e.g. when the list is rebuilt because its parent renders again).
 */
export const resolveStoredColumnsConfig = ({ current, isFirstDisplay, getFirstDisplay }: {
  current: ListColumnConfig[] | undefined;
  isFirstDisplay: boolean;
  getFirstDisplay: () => ListColumnConfig[] | undefined;
}): ListColumnConfig[] | undefined => current ?? (isFirstDisplay ? getFirstDisplay() : undefined);

/**
 * Whether the list must wait before it shows its columns. The default columns need nothing: the list is displayed at once, as without
 * the feature. It waits for the view of the user, and for the attributes of its type when what was kept for the list needs them: a saved
 * view (its default columns moved, hidden or resized included, which the browser may not hold), or an added attribute the browser kept
 * (it would be dropped before the attributes are known).
 */
export const isWaitingForColumns = ({ isViewLoading, areAttributesLoading, hasSavedView, keptColumns, defaultColumnIds }: {
  isViewLoading: boolean;
  areAttributesLoading: boolean;
  hasSavedView: boolean;
  keptColumns: ListColumnConfig[] | undefined;
  defaultColumnIds: string[];
}) => isViewLoading
  || (areAttributesLoading && (hasSavedView || !!keptColumns?.some(({ id }) => !defaultColumnIds.includes(id))));

// Width of each visible column in px. Columns are sized in percent of the table: when the visible ones
// take less than the table width (some are hidden), they are enlarged to fill it, without a gap at the end.
// When they take more, the table scrolls horizontally.
export const computeVisibleWidthRatio = (columns: DataTableColumns) => {
  const visiblePercent = columns
    .filter((column) => isDataColumn(column) && column.visible)
    .reduce((acc, column) => acc + (column.percentWidth ?? 0), 0);
  return visiblePercent > 0 && visiblePercent < 100 ? 100 / visiblePercent : 1;
};
