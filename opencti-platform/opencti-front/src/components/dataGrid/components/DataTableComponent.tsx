import useDataTableViewsEnabled from '../useDataTableViewsEnabled';
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import * as R from 'ramda';
import { useAppData } from '../../../utils/hooks/useAppData';
import { DataTableLinesDummy } from './DataTableLine';
import DataTableBody from './DataTableBody';
import { buildMetricsColumns, defaultColumnsMap } from '../dataTableUtils';
import { DataTableColumn, DataTableColumns, DataTableProps, DataTableVariant, LocalStorageColumns } from '../dataTableTypes';
import DataTableHeaders from './DataTableHeaders';
import { DataTableProvider } from './DataTableContext';
import {
  useDataTableComputeLink,
  useDataCellHelpers,
  useDataTableFormatter,
  useDataTableLocalStorage,
  useDataTablePaginationLocalStorage,
  useDataTableToggle,
} from '../dataTableHooks';
import { getDefaultFilterObject } from '../../../utils/filters/filtersUtils';
import { ICON_COLUMN_SIZE, SELECT_COLUMN_SIZE } from './DataTableHeader';
import callbackResizeObserver from '../../../utils/resizeObservers';
import {
  computeVisibleWidthRatio,
  isSameListColumnConfig,
  legacyListColumnConfig,
  ListColumnConfig,
  resolveStoredColumnsConfig,
  toListColumnConfig,
} from '../dataTableColumnsConfig';
import useDataTableViewsController from '../views/state/useDataTableViewsController';
import { getViewUrlParam, type ViewState } from '../views/model/dataTableViewState';
import DataTableViewTabs from '../views/ui/DataTableViewTabs';
import DataTableViewDialogs from '../views/ui/DataTableViewDialogs';

type DataTableComponentProps = Pick<DataTableProps,
  | 'dataColumns'
  | 'availableColumns'
  | 'columnsScopeLabel'
  | 'viewsSource'
  | 'openView'
  | 'settingsMessagesBannerHeight'
  | 'filtersComponent'
  | 'hideHeaders'
  | 'dataTableToolBarComponent'
  | 'variant'
  | 'actions'
  | 'icon'
  | 'availableFilterKeys'
  | 'initialValues'
  | 'disableNavigation'
  | 'storageKey'
  | 'dataQueryArgs'
  | 'resolvePath'
  | 'redirectionModeEnabled'
  | 'useLineData'
  | 'rootRef'
  | 'createButton'
  | 'disableToolBar'
  | 'disableColumnMenu'
  | 'removeSelectAll'
  | 'getComputeLink'
  | 'selectOnLineClick'
  | 'onLineClick'
  | 'onSort'
  | 'data'
  | 'emptyStateMessage'
  | 'disableLineSelection'
  | 'pageSize'
  | 'actionsColumnWidth'
  | 'enableInfiniteScroll'
  | 'searchTerm'
>;

const DataTableComponent = ({
  dataColumns,
  availableColumns,
  columnsScopeLabel,
  viewsSource,
  openView,
  resolvePath,
  storageKey,
  initialValues,
  availableFilterKeys,
  dataQueryArgs,
  data,
  redirectionModeEnabled = false,
  useLineData,
  getComputeLink,
  settingsMessagesBannerHeight,
  filtersComponent,
  hideHeaders,
  dataTableToolBarComponent,
  variant = DataTableVariant.default,
  rootRef,
  actions,
  icon,
  createButton,
  disableNavigation,
  disableLineSelection,
  disableToolBar,
  disableColumnMenu,
  removeSelectAll,
  selectOnLineClick,
  onLineClick,
  onSort,
  emptyStateMessage,
  searchTerm,
  pageSize,
  actionsColumnWidth,
  enableInfiniteScroll = false,
}: DataTableComponentProps) => {
  const { metricsDefinition } = useAppData();
  const isViewsEnabled = useDataTableViewsEnabled();

  const defaultComputeLink = useDataTableComputeLink();
  const columnsLocalStorage = useDataTableLocalStorage<LocalStorageColumns>(`${storageKey}_columns`, {}, true);
  const [localStorageColumns, setLocalStorageColumns] = columnsLocalStorage;

  const paginationLocalStorage = useDataTablePaginationLocalStorage(storageKey, initialValues, variant !== DataTableVariant.default);
  const {
    viewStorage: { pageSize: viewStoragePageSize },
    helpers,
  } = paginationLocalStorage;

  const getMetricsColumns = () => {
    if (!data || !metricsDefinition || !Array.isArray(data)) return {};

    const entityTypes: string[] = [];
    for (const item of data) {
      if (item.entity_type) {
        if (!entityTypes.includes(item.entity_type)) {
          entityTypes.push(item.entity_type);
        }
      }
    }

    const allMetrics: Record<string, DataTableColumn> = {};
    for (const entityType of entityTypes) {
      const metricsForType = buildMetricsColumns(entityType, metricsDefinition);
      Object.assign(allMetrics, metricsForType);
    }

    return allMetrics;
  };

  const metricsColumns = getMetricsColumns();

  const defaultColumnIds = Object.keys(dataColumns);
  // Every column that can be displayed, completed with its registered definition (label, rendering...).
  const columnsCatalog = useMemo(() => Object.fromEntries(
    Object.entries({ ...availableColumns, ...dataColumns })
      .map(([id, column]) => [id, { ...defaultColumnsMap.get(id), ...column }]),
  ), [availableColumns, dataColumns]);

  // Configuration currently displayed: it is the reference when the columns are rebuilt,
  // as the profile and the browser storage are only updated afterwards.
  const currentConfig = useRef<ListColumnConfig[] | undefined>(undefined);
  // The columns kept by the browser are for the first display only (see resolveStoredColumnsConfig)
  const isFirstDisplay = useRef(true);

  const getDefaultPercentWidth = (key: string) => {
    const column = columnsCatalog[key] ?? {};
    return column.percentWidth ?? defaultColumnsMap.get(key)?.percentWidth ?? metricsColumns[key]?.percentWidth ?? (isViewsEnabled ? 10 : undefined);
  };

  // The configuration kept before the views existed is only read until the list has used them once (see the engine).
  const getLegacyColumns = () => (openView && openView.stored.workingViewId !== undefined
    ? undefined
    : legacyListColumnConfig(localStorageColumns, defaultColumnIds));

  const buildColumns = (withStoredConfig = true): DataTableColumns => {
    const extendedColumnsMap = new Map(defaultColumnsMap);
    Object.entries(metricsColumns).forEach(([key, value]) => {
      extendedColumnsMap.set(key, value);
    });

    const storedConfig = withStoredConfig
      ? resolveStoredColumnsConfig({
          current: currentConfig.current,
          isFirstDisplay: isFirstDisplay.current,
          getFirstDisplay: () => openView?.columns ?? getLegacyColumns(),
        })
      : undefined;
    // An attribute that no longer exists (e.g. a deleted custom field) is ignored,
    // and a default column the configuration does not know yet is displayed at the end.
    const configuredColumns: (ListColumnConfig | { id: string })[] = storedConfig
      ? [
          ...storedConfig.filter(({ id }) => !!columnsCatalog[id]),
          ...defaultColumnIds.filter((id) => !storedConfig.some((c) => c.id === id)).map((id) => ({ id })),
        ]
      : defaultColumnIds.map((id) => ({ id }));

    return [
      // Checkbox if necessary
      ...(!disableLineSelection ? [{ id: 'select', visible: true } as DataTableColumn] : []),
      // Icon if necessary
      ...(icon ? [{ id: 'icon', visible: true } as DataTableColumn] : []),
      // Our real columns
      ...configuredColumns.map((config, index) => {
        const { id: key } = config;
        const stored = 'visible' in config ? config : undefined;
        return R.mergeDeepRight((extendedColumnsMap.get(key) ?? {}) as DataTableColumn, {
          ...columnsCatalog[key],
          id: key,
          order: index,
          // The first default column identifies a line: with the views, the panel cannot hide it, so a legacy configuration that hid it is overridden.
          visible: isViewsEnabled && key === defaultColumnIds[0] ? true : (stored?.visible ?? true),
          percentWidth: stored?.percentWidth ?? getDefaultPercentWidth(key),
        }) as DataTableColumn;
      }),
      // inject "navigate" action (chevron) if navigable and no specific actions defined
      ...((disableNavigation || actions) ? [] : [{ id: 'navigate', visible: true } as DataTableColumn]),
    ];
  };

  const [columns, setColumns] = useState(() => buildColumns());

  useEffect(() => {
    const updatedColumns = buildColumns();
    setColumns(updatedColumns);
  }, [dataColumns, availableColumns]);

  const defaultConfig = useMemo(() => toListColumnConfig(buildColumns(false)), [dataColumns, availableColumns]);
  const isColumnsCustomized = !isSameListColumnConfig(toListColumnConfig(columns), defaultConfig);

  // The columns displayed are the reference when they are rebuilt. Without views, the browser keeps them, as before the views existed
  // (with views, the engine keeps the columns of the working copy: see useDataTableViewsEngine).
  useEffect(() => {
    currentConfig.current = toListColumnConfig(columns);
    if (viewsSource) return;
    setLocalStorageColumns((curr) => {
      return columns.reduce((acc, c) => {
        acc[c.id] = {
          ...curr[c.id],
          percentWidth: c.percentWidth,
          visible: c.visible,
          index: c.order,
        };
        return acc;
      }, {} as LocalStorageColumns);
    });
  }, [columns]);

  const getColumnsConfig = (selection: { id: string; visible: boolean; percentWidth?: number }[]): ListColumnConfig[] => selection
    .filter(({ id }) => !!columnsCatalog[id])
    .map(({ id, visible, percentWidth }) => ({
      id,
      visible,
      percentWidth: percentWidth ?? columns.find((c) => c.id === id)?.percentWidth ?? getDefaultPercentWidth(id),
    }));

  const applyColumnsSelection = (selection: { id: string; visible: boolean; percentWidth?: number }[]) => {
    currentConfig.current = getColumnsConfig(selection);
    setColumns(buildColumns());
  };

  const resetColumns = () => {
    isFirstDisplay.current = false;
    currentConfig.current = undefined;
    setColumns(buildColumns(false));
  };

  // VIEWS PART: the filters, sort, rows per page and columns of the list are the working copy of the view that is open.
  const emptyFilters = { mode: 'and', filters: [], filterGroups: [] };
  const viewStorage = paginationLocalStorage.viewStorage;
  const viewsDefaults = {
    initialFilters: initialValues?.filters,
    initialSortBy: initialValues?.sortBy,
    initialOrderAsc: initialValues?.orderAsc,
    initialRedirectionMode: initialValues?.redirectionMode,
    defaultColumnIds,
    knownColumnIds: [...new Set([...Object.keys(columnsCatalog), ...defaultColumnIds])],
  };
  const working: ViewState = {
    filters: viewStorage.filters,
    columns: isColumnsCustomized ? toListColumnConfig(columns) : undefined,
    sortBy: viewStorage.sortBy,
    orderAsc: viewStorage.orderAsc,
    pageSize: viewStorage.pageSize ? Number.parseInt(viewStorage.pageSize, 10) : undefined,
    redirectionMode: viewStorage.redirectionMode,
  };
  const applyWorking = (state: ViewState, viewId: string) => {
    helpers.handleSetViewState({
      filters: state.filters ?? emptyFilters,
      sortBy: state.sortBy ?? initialValues?.sortBy,
      orderAsc: state.sortBy ? (state.orderAsc ?? true) : initialValues?.orderAsc,
      pageSize: state.pageSize ? String(state.pageSize) : undefined,
      redirectionMode: state.redirectionMode ?? initialValues?.redirectionMode,
      dtview: getViewUrlParam(viewId, viewsSource?.preferences?.default),
    });
    if (state.columns) {
      currentConfig.current = state.columns;
      setColumns(buildColumns());
    } else {
      resetColumns();
    }
  };
  const viewsController = useDataTableViewsController({
    storageKey,
    source: viewsSource,
    openView,
    defaults: viewsDefaults,
    working,
    applyWorking,
    sortBeforeSearch: paginationLocalStorage.sortBeforeSearch,
    applyFilters: (filters) => helpers.handleSetViewState({
      filters,
      sortBy: viewStorage.sortBy,
      orderAsc: viewStorage.orderAsc,
      pageSize: viewStorage.pageSize,
      redirectionMode: viewStorage.redirectionMode,
      dtview: viewStorage.dtview,
    }),
    getDefaultColumns: () => defaultConfig,
    isSortable: (columnId) => !!columnsCatalog[columnId]?.isSortable,
    listLabel: columnsScopeLabel,
  });

  const startsWithAction = useMemo(() => columns.at(0)?.id === 'select', [columns]);
  const startsWithIcon = useMemo(() => {
    return !!columns.find((column) => column.id === 'icon');
  }, [columns]);
  const endsWithNavigate = useMemo(() => columns.at(-1)?.id === 'navigate', [columns]);
  const endsWithAction = useMemo(() => endsWithNavigate || !!actions, [endsWithNavigate, actions]);

  // QUERY PART
  const [page, setPage] = useState<number>(1);
  const defaultPageSize = variant === DataTableVariant.default ? 25 : 100;

  let currentPageSize = 0;

  if (pageSize) {
    currentPageSize = Number.parseInt(pageSize, 10);
  } else if (viewStoragePageSize) {
    currentPageSize = Number.parseInt(viewStoragePageSize, 10);
  } else {
    currentPageSize = defaultPageSize;
  }

  const pageStart = useMemo(() => {
    return page ? (page - 1) * currentPageSize : 0;
  }, [page, currentPageSize]);

  const [tableWidth, setTableWidth] = useState(0);
  // Visible columns fill the table width, even when some columns are hidden.
  const visibleWidthRatio = useMemo(() => (isViewsEnabled ? computeVisibleWidthRatio(columns) : 1), [columns, isViewsEnabled]);
  const [visibleWidth, setVisibleWidth] = useState(0);
  const tableRef = useRef<HTMLDivElement | null>(null);

  const endActionsWidth = actionsColumnWidth ?? SELECT_COLUMN_SIZE;
  const startColumnWidth = useMemo(() => {
    if (startsWithIcon && startsWithAction) {
      return ICON_COLUMN_SIZE + SELECT_COLUMN_SIZE;
    }
    if (startsWithIcon) {
      return ICON_COLUMN_SIZE;
    }
    return SELECT_COLUMN_SIZE;
  }, [startsWithIcon, startsWithAction]);

  // Keep table width up to date.
  useLayoutEffect(() => {
    let observer: ResizeObserver;
    if (tableRef.current) {
      const resize = (el: Element) => {
        let offset = 10;
        if (startsWithAction) offset += SELECT_COLUMN_SIZE;
        if (startsWithIcon) offset += ICON_COLUMN_SIZE;
        if (endsWithAction) offset += endActionsWidth;
        if ((el.clientWidth - offset) !== tableWidth) {
          setTableWidth(el.clientWidth - offset);
        }
        setVisibleWidth(el.clientWidth);
      };
      resize(tableRef.current);
      observer = callbackResizeObserver(tableRef.current, resize);
    }
    return () => {
      observer?.disconnect();
    };
  }, [tableRef.current, tableWidth, endActionsWidth, endsWithAction, startsWithAction, startsWithIcon]);

  return (
    <DataTableProvider
      initialValue={{
        storageKey,
        columns,
        availableFilterKeys,
        initialValues,
        setColumns,
        resetColumns,
        columnsCatalog,
        defaultColumnIds,
        lockedColumnId: defaultColumnIds[0],
        isColumnsCustomized,
        applyColumnsSelection,
        getColumnsConfig,
        isViewsAvailable: !!availableColumns,
        views: viewsSource ? viewsController : undefined,
        columnsScopeLabel,
        resolvePath,
        redirectionModeEnabled,
        useLineData,
        dataQueryArgs,
        data,
        useDataCellHelpers: useDataCellHelpers(helpers, variant),
        useDataTableToggle: useDataTableToggle(storageKey),
        getComputeLink: getComputeLink ?? defaultComputeLink,
        useDataTableColumnsLocalStorage: columnsLocalStorage,
        useDataTablePaginationLocalStorage: paginationLocalStorage,
        onAddFilter: (id) => helpers.handleAddFilterWithEmptyValue(getDefaultFilterObject(id)),
        onSort: onSort ?? helpers.handleSort,
        formatter: useDataTableFormatter(),
        variant,
        rootRef,
        actions,
        icon,
        createButton,
        disableNavigation,
        disableToolBar,
        disableColumnMenu,
        removeSelectAll,
        selectOnLineClick,
        onLineClick,
        disableLineSelection,
        page,
        setPage,
        tableWidthState: [Math.round(tableWidth * visibleWidthRatio), setTableWidth],
        visibleWidth,
        startsWithAction,
        startsWithIcon,
        startColumnWidth,
        endsWithAction,
        endsWithNavigate,
        actionsColumnWidth: endActionsWidth,
        enableInfiniteScroll,
      }}
    >
      {viewsSource && <DataTableViewTabs />}
      {filtersComponent && <div>{filtersComponent}</div>}
      {viewsSource && <DataTableViewDialogs />}
      <div
        role="grid"
        className="datatable-container"
        style={{ width: '100%', overflow: 'auto hidden' }}
        ref={tableRef}
      >
        {/* The body is shown once the list shows the view it opens (the page has already started its own query). */}
        {viewsController.isReady ? (
          <React.Suspense
            fallback={(
              <>
                <DataTableHeaders dataTableToolBarComponent={dataTableToolBarComponent} />
                <DataTableLinesDummy number={Math.max(currentPageSize, 10)} />
              </>
            )}
          >
            <DataTableBody
              settingsMessagesBannerHeight={settingsMessagesBannerHeight}
              hasFilterComponent={!!filtersComponent}
              dataTableToolBarComponent={dataTableToolBarComponent}
              pageStart={pageStart}
              pageSize={currentPageSize}
              hideHeaders={hideHeaders}
              emptyStateMessage={emptyStateMessage}
              searchTerm={searchTerm}
            />
          </React.Suspense>
        ) : (
          <>
            <DataTableHeaders dataTableToolBarComponent={dataTableToolBarComponent} />
            <DataTableLinesDummy number={Math.max(currentPageSize, 10)} />
          </>
        )}
      </div>
    </DataTableProvider>
  );
};

export default DataTableComponent;
