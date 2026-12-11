import type { ListColumnConfig } from './dataTableColumnsConfig';
/* eslint-disable @typescript-eslint/no-explicit-any */
import type { Dispatch, MutableRefObject, ReactNode, SetStateAction } from 'react';
import React from 'react';
import { GraphQLTaggedNode } from 'react-relay';
import { PopoverProps } from '@mui/material/Popover';
import { UsePreloadedPaginationFragment } from 'src/utils/hooks/usePreloadedPaginationFragment';
import { OperationType } from 'relay-runtime';
import type { LocalStorage } from '../../utils/hooks/useLocalStorageModel';
import { NumberOfElements, PaginationLocalStorage, UseLocalStorageHelpers } from '../../utils/hooks/useLocalStorage';
import { FilterGroup } from '../../utils/filters/filtersHelpers-types';
import { FilterSearchContext } from '../../utils/filters/filtersUtils';
import type { DataTableViewsController } from './views/state/useDataTableViewsController';
import type { DataTableViewsSource } from './views/model/dataTableViewTypes';
import type { OpenView } from './views/model/dataTableOpenView';

export type LocalStorageColumn = { percentWidth: number; visible?: boolean; index?: number };
export type LocalStorageColumns = Record<string, LocalStorageColumn>;

export enum DataTableVariant {
  default = 'default',
  inline = 'inline',
  widget = 'widget',
}

export interface UseDataTable<T = any> {
  data: T[];
  hasMore: () => boolean;
  loadMore: (count: number, options?: Record<string, any>) => void;
  isLoading: boolean;
  isLoadingMore: () => boolean;
}

export interface DataTableColumn {
  id: string;
  isSortable?: boolean;
  label?: string;
  percentWidth: number;
  render?: (v: any, helpers?: any, draftVersion?: boolean) => React.ReactNode;
  visible?: boolean;
  order: number;
  lastX?: number;
  /**
   * The query of the list does not fetch this column: the table loads it, only while it is displayed,
   * by the name of the attribute the backend gives for the rows (see DataTableExtraColumns).
   */
  onDemandField?: string;
}

export type DataTableColumns = DataTableColumn[];

export interface DataTableContextProps {
  storageKey: string;
  columns: DataTableColumns;
  availableFilterKeys?: string[] | undefined;
  initialValues: DataTableProps['initialValues'];
  setColumns: Dispatch<SetStateAction<DataTableColumns>>;
  resolvePath: (data: any) => any;
  redirectionModeEnabled?: boolean;
  useLineData: DataTableProps['useLineData'];
  dataQueryArgs: UsePreloadedPaginationFragment<OperationType>;
  data: unknown;
  useDataCellHelpers: DataTableProps['useDataCellHelpers'];
  useDataTableToggle: ReturnType<DataTableProps['useDataTableToggle']>;
  getComputeLink: (entity: any) => string | undefined;
  useDataTableColumnsLocalStorage: ReturnType<DataTableProps['useDataTableColumnsLocalStorage']>;
  useDataTablePaginationLocalStorage: ReturnType<DataTableProps['useDataTablePaginationLocalStorage']>;
  onAddFilter: DataTableProps['onAddFilter'];
  onSort: (sortBy: string, orderAsc: boolean) => void;
  formatter: DataTableProps['formatter'];
  variant: DataTableVariant;
  actions?: DataTableProps['actions'];
  icon?: DataTableProps['icon'];
  rootRef?: DataTableProps['rootRef'];
  createButton?: DataTableProps['createButton'];
  resetColumns: () => void;
  /** Columns that can be displayed: the default ones then the attributes that can be added, by id. */
  columnsCatalog: Record<string, Partial<DataTableColumn>>;
  defaultColumnIds: string[];
  /** The main identifying column (e.g. name), which cannot be hidden. */
  lockedColumnId?: string;
  isColumnsCustomized: boolean;
  /**
   * Displays these columns, in this order: the other ones of the catalog are not displayed.
   * A column without width keeps the one it has, or its default one.
   */
  applyColumnsSelection: (selection: { id: string; visible: boolean; percentWidth?: number }[]) => void;
  /** The configuration of these columns (with their widths), as it is saved in the profile or in a view. */
  getColumnsConfig: (selection: { id: string; visible: boolean; percentWidth?: number }[]) => ListColumnConfig[];
  /** Whether the lists can save views of their columns: the list has an attribute catalog and the feature is enabled. */
  isViewsAvailable: boolean;
  /** The views of the list (tabs, the view shown, what it can do), when the list has some. */
  views?: DataTableViewsController;
  columnsScopeLabel?: string;
  disableNavigation: DataTableProps['disableNavigation'];
  disableToolBar: DataTableProps['disableToolBar'];
  disableColumnMenu: DataTableProps['disableColumnMenu'];
  removeSelectAll: DataTableProps['removeSelectAll'];
  disableLineSelection: DataTableProps['disableLineSelection'];
  selectOnLineClick: DataTableProps['selectOnLineClick'];
  onLineClick: DataTableProps['onLineClick'];
  page: number;
  setPage: Dispatch<SetStateAction<number>>;
  tableWidthState: [number, Dispatch<SetStateAction<number>>];
  /** Width in px of the visible part of the table, i.e. of its horizontally scrolling container. */
  visibleWidth: number;
  startsWithAction: boolean;
  startsWithIcon: boolean;
  startColumnWidth: number;
  endsWithAction: boolean;
  endsWithNavigate: boolean;
  /** Width in px for the actions column (default: SELECT_COLUMN_SIZE). Use e.g. 72 when rendering two icon buttons. */
  actionsColumnWidth?: number;
  enableInfiniteScroll?: boolean;
}

export interface DataTableProps {
  dataColumns: Record<string, Partial<DataTableColumn>>;
  /** Attributes the user can add as columns, in addition to the default ones (dataColumns). */
  availableColumns?: Record<string, Partial<DataTableColumn>>;
  /** Name of the list in the columns panel (e.g. Reports). */
  columnsScopeLabel?: string;
  /** The views the list can show, loaded by the table: without it, the list has no views. */
  viewsSource?: DataTableViewsSource;
  /** The view the list opens with, worked out once by the table when it has views. */
  openView?: OpenView;
  resolvePath: (data: any) => any;
  storageKey: string;
  initialValues: LocalStorage;
  contextFilters?: FilterGroup;
  handleCopy?: () => void;
  lineFragment?: GraphQLTaggedNode;
  dataQueryArgs: any;
  data?: unknown;
  availableFilterKeys?: string[] | undefined;
  redirectionModeEnabled?: boolean;
  additionalFilterKeys?: string[];
  entityTypes?: string[];
  container?: any;
  settingsMessagesBannerHeight?: number;
  storageHelpers?: UseLocalStorageHelpers;
  redirectionMode?: string | undefined;
  filtersComponent?: ReactNode;
  dataTableToolBarComponent?: ReactNode;
  numberOfElements?: NumberOfElements;
  onAddFilter: (key: string) => void;
  onSort?: (sortBy: string, orderAsc: boolean) => void;
  formatter: Record<string, (args: any) => any>;
  useDataTableColumnsLocalStorage: (
    key: string,
    initialValues?: LocalStorageColumns,
    ignoreUri?: boolean,
    ignoreDispatch?: boolean,
  ) => [LocalStorageColumns, Dispatch<SetStateAction<LocalStorageColumns>>];
  useDataTablePaginationLocalStorage: <T>(
    key: string,
    initialValue: LocalStorage,
    ignoreUri?: boolean,
  ) => PaginationLocalStorage<T>;
  getComputeLink?: (entity: any) => string | undefined;
  useDataTableToggle: (key: string) => {
    selectedElements: Record<string, any>;
    deSelectedElements: Record<string, any>;
    selectAll: boolean;
    numberOfSelectedElements: number;
    onToggleEntity: (entity: any, _?: React.MouseEvent, forceRemove?: any[]) => void;
    handleClearSelectedElements: () => void;
    handleToggleSelectAll: () => void;
    setSelectedElements: (selectedElements: Record<string, any>) => void;
  };
  useLineData: (row: any) => any;
  useDataTable: (args: any) => any;
  useDataCellHelpers: (cell: DataTableColumn) => any;
  sortBy?: string | undefined;
  orderAsc?: boolean | undefined;
  variant?: DataTableVariant;
  rootRef?: HTMLDivElement;
  actions?: (row: any) => ReactNode;
  icon?: (row: any) => ReactNode;
  createButton?: ReactNode;
  pageSize?: string;
  disableNavigation?: boolean;
  disableLineSelection?: boolean;
  disableToolBar?: boolean;
  disableColumnMenu?: boolean;
  removeSelectAll?: boolean;
  removeAuthMembersEnabled?: boolean;
  removeFromDraftEnabled?: boolean;
  markAsReadEnabled?: boolean;
  selectOnLineClick?: boolean;
  onLineClick?: (line: any) => void;
  /** Width in px for the actions column (default: SELECT_COLUMN_SIZE). Use e.g. 72 when rendering two icon buttons. */
  actionsColumnWidth?: number;
  enableInfiniteScroll?: boolean;
  hideHeaders?: boolean;
  hideSavedFilters?: boolean;
  message?: string;
  isLocalStorageEnabled?: boolean;
  emptyStateMessage?: string;
  trashOperationsEnabled?: boolean;
  disableBulkEnroll?: boolean;
  deleteDisable?: boolean;
  searchTerm?: string;
}

export interface DataTableBodyProps {
  hasFilterComponent: boolean;
  dataTableToolBarComponent?: ReactNode;
  settingsMessagesBannerHeight?: DataTableProps['settingsMessagesBannerHeight'];
  pageSize: number;
  pageStart: number;
  emptyStateMessage?: string;
  hideHeaders: DataTableProps['hideHeaders'];
  searchTerm?: string;
}

export interface DataTableDisplayFiltersProps {
  entityTypes?: string[];
  availableRelationFilterTypes?: Record<string, string[]> | undefined;
  availableFilterKeys?: string[] | undefined;
  availableEntityTypes?: string[];
  searchContext?: FilterSearchContext;
}

export interface DataTableFiltersProps {
  contextFilters?: DataTableProps['contextFilters'];
  availableFilterKeys?: string[] | undefined;
  availableRelationFilterTypes?: Record<string, string[]> | undefined;
  availableEntityTypes?: string[];
  availableRelationshipTypes?: string[];
  searchContextFinal?: { entityTypes: string[]; elementId?: string[] | undefined } | undefined;
  exportContext?: { entity_type: string; entity_id?: string };
  paginationOptions: any;
  currentView?: string;
  additionalHeaderButtons?: ReactNode[];
  additionalHeaderToggleButtons?: ReactNode[];
  hideSavedFilters?: boolean;
}

export interface DataTableHeadersProps {
  dataTableToolBarComponent: ReactNode;
}

export interface DataTableHeaderProps {
  column: DataTableColumn;
  setAnchorEl: Dispatch<SetStateAction<PopoverProps['anchorEl']>>;
  setActiveColumn: Dispatch<SetStateAction<DataTableColumn | undefined>>;
  containerRef?: MutableRefObject<HTMLDivElement | null>;
  sortBy: boolean;
  orderAsc: boolean;
  isActive?: boolean;
}

export interface DataTableLineProps {
  row: any;
  index: number;
  onToggleShiftEntity: (currentIndex: number, currentEntity: { id: string }, event?: React.MouseEvent) => void;
}

export interface DataTableCellProps {
  cell: DataTableColumn;
  data: any;
  /** The column is loaded on demand and its value is not there yet. */
  isPending?: boolean;
}
