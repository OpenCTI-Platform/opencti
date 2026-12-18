import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import * as R from 'ramda';
import { useAppData } from '../../../utils/hooks/useAppData';
import { DataTableLinesDummy } from './DataTableLine';
import DataTableBody from './DataTableBody';
import { buildMetricsColumns, defaultColumnsMap } from '../dataTableUtils';
import { ColumnsSort, DataTableColumn, DataTableColumns, DataTableProps, DataTableVariant, LocalStorageColumns } from '../dataTableTypes';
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
import useDataTableColumnsEnabled from '../useDataTableColumnsEnabled';
import useDebounceCallback from '../../../utils/hooks/useDebounceCallback';
import {
  browserListColumnConfig,
  computeVisibleWidthRatio,
  isSameListColumnConfig,
  ListColumnConfig,
  resolveStoredColumnsConfig,
  toListColumnConfig,
} from '../dataTableColumnsConfig';

type DataTableComponentProps = Pick<DataTableProps,
  | 'dataColumns'
  | 'availableColumns'
  | 'columnsScopeLabel'
  | 'defaultView'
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

// How long the columns of a list wait for the next change before they are saved (a column is resized in many small steps).
const COLUMNS_SAVE_DELAY = 800;

const DataTableComponent = ({
  dataColumns,
  availableColumns,
  columnsScopeLabel,
  defaultView,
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
  const isColumnsEnabled = useDataTableColumnsEnabled();

  const defaultComputeLink = useDataTableComputeLink();
  const columnsLocalStorage = useDataTableLocalStorage<LocalStorageColumns>(`${storageKey}_columns`, {}, true);
  const [localStorageColumns, setLocalStorageColumns] = columnsLocalStorage;

  const paginationLocalStorage = useDataTablePaginationLocalStorage(storageKey, initialValues, variant !== DataTableVariant.default);
  const {
    viewStorage: { pageSize: viewStoragePageSize, sortBy: storedSortBy, orderAsc: storedOrderAsc },
    helpers,
  } = paginationLocalStorage;

  // The sort of the view opens the list on a browser that has not chosen another one (a link with a sort, or a sort chosen
  // before, is not the default one of the list and is kept). The URL cannot tell a link from the others: the storage of the
  // list writes its sort in it as soon as one of its parameters is not the default one (a page size, a filter, a search).
  useEffect(() => {
    const viewSort = defaultView?.sort;
    // A sort on an attribute that is no longer a sortable column (removed, renamed) is ignored: it would make the list query fail.
    if (!viewSort?.sortBy || !columnsCatalog[viewSort.sortBy]?.isSortable) return;
    const isListDefaultSort = storedSortBy === initialValues?.sortBy && storedOrderAsc === initialValues?.orderAsc;
    if (isListDefaultSort && (viewSort.sortBy !== storedSortBy || viewSort.orderAsc !== storedOrderAsc)) {
      helpers.handleSort(viewSort.sortBy, !!viewSort.orderAsc);
    }
  }, []);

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

  // The columns of the list the user can choose: the default ones, and the attributes of the entity type that can be added.
  const hasColumnsCatalog = isColumnsEnabled && !!availableColumns;
  const defaultColumnIds = Object.keys(dataColumns);
  // The column that identifies a line, which the panel cannot hide: the name when the list has one, else its first column.
  const lockedColumnId = defaultColumnIds.includes('name') ? 'name' : defaultColumnIds[0];
  // Every column that can be displayed, completed with its registered definition (label, rendering...).
  const columnsCatalog = useMemo(() => Object.fromEntries(
    Object.entries({ ...availableColumns, ...dataColumns })
      .map(([id, column]) => [id, { ...defaultColumnsMap.get(id), ...column }]),
  ), [availableColumns, dataColumns]);
  // The configuration currently displayed: it is the reference when the columns are rebuilt, as the browser storage is only updated afterwards.
  const currentConfig = useRef<ListColumnConfig[] | undefined>(undefined);
  // The columns kept for the list are for the first display only (see resolveStoredColumnsConfig).
  const isFirstDisplay = useRef(true);

  const getDefaultPercentWidth = (key: string) => {
    const column = columnsCatalog[key] ?? {};
    return column.percentWidth ?? defaultColumnsMap.get(key)?.percentWidth ?? metricsColumns[key]?.percentWidth ?? 10;
  };

  // The columns of a list with a catalog: the configuration kept for the list (in any order, added attributes included)
  // over the default columns.
  const buildCatalogColumns = (withStoredConfig: boolean): DataTableColumns => {
    const extendedColumnsMap = new Map(defaultColumnsMap);
    Object.entries(metricsColumns).forEach(([key, value]) => {
      extendedColumnsMap.set(key, value);
    });
    const storedConfig = withStoredConfig
      ? resolveStoredColumnsConfig({
          current: currentConfig.current,
          isFirstDisplay: isFirstDisplay.current,
          getFirstDisplay: () => defaultView?.columns ?? browserListColumnConfig(localStorageColumns),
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
      ...(!disableLineSelection ? [{ id: 'select', visible: true } as DataTableColumn] : []),
      ...(icon ? [{ id: 'icon', visible: true } as DataTableColumn] : []),
      ...configuredColumns.map((config, index) => {
        const { id: key } = config;
        const stored = 'visible' in config ? config : undefined;
        return R.mergeDeepRight((extendedColumnsMap.get(key) ?? {}) as DataTableColumn, {
          ...columnsCatalog[key],
          id: key,
          order: index,
          // The locked column identifies a line: the panel cannot hide it, so a configuration that hid it is overridden.
          visible: key === lockedColumnId ? true : (stored?.visible ?? true),
          percentWidth: stored?.percentWidth ?? getDefaultPercentWidth(key),
        }) as DataTableColumn;
      }),
      ...((disableNavigation || actions) ? [] : [{ id: 'navigate', visible: true } as DataTableColumn]),
    ];
  };

  const buildColumns = (withLocalStorage = true): DataTableColumns => {
    if (hasColumnsCatalog) return buildCatalogColumns(withLocalStorage);
    const allDataColumns = { ...dataColumns, ...metricsColumns };

    const dataColumnsKeys = Object.keys(allDataColumns);
    const localStorageColumnsKeys = Object.keys(localStorageColumns)
      .filter((key) => key !== 'select' && key !== 'navigate' && key !== 'icon');

    // Check if keys order/length is the same
    const isOrderSame = dataColumnsKeys.length === localStorageColumnsKeys.length
      && dataColumnsKeys.every((key, index) => key === localStorageColumnsKeys[index]);

    // Only use localStorage if order matches and we are allowed to
    const useLocalStorage = isOrderSame && withLocalStorage;

    const extendedColumnsMap = new Map(defaultColumnsMap);
    Object.entries(metricsColumns).forEach(([key, value]) => {
      extendedColumnsMap.set(key, value);
    });

    return [
      // Checkbox if necessary
      ...(!disableLineSelection ? [{ id: 'select', visible: true } as DataTableColumn] : []),
      // Icon if necessary
      ...(icon ? [{ id: 'icon', visible: true } as DataTableColumn] : []),
      // Our real columns
      ...Object.entries(dataColumns).map(([key, column], index) => {
        const currentColumn = localStorageColumns?.[key];
        const percentWidth = column.percentWidth ?? extendedColumnsMap.get(key)?.percentWidth;

        return R.mergeDeepRight(extendedColumnsMap.get(key) as DataTableColumn, {
          ...column,
          // Override column config with what we have in local storage
          order: useLocalStorage && currentColumn?.index !== undefined ? currentColumn?.index : index,
          visible: useLocalStorage && currentColumn?.visible !== undefined ? currentColumn?.visible : true,
          percentWidth: useLocalStorage && currentColumn?.percentWidth !== undefined ? currentColumn?.percentWidth : percentWidth,
        });
      }),
      // inject "navigate" action (chevron) if navigable and no specific actions defined
      ...((disableNavigation || actions) ? [] : [{ id: 'navigate', visible: true } as DataTableColumn]),
    ].sort((a, b) => a.order - b.order);
  };

  const [columns, setColumns] = useState(() => buildColumns());

  useEffect(() => {
    const updatedColumns = buildColumns();
    setColumns(updatedColumns);
  }, [dataColumns, availableColumns]);

  const defaultConfig = useMemo(() => (hasColumnsCatalog ? toListColumnConfig(buildColumns(false)) : []), [dataColumns, availableColumns]);
  const isColumnsCustomized = hasColumnsCatalog && !isSameListColumnConfig(toListColumnConfig(columns), defaultConfig);

  useEffect(() => {
    currentConfig.current = toListColumnConfig(columns);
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

  // The columns and the sort are kept in the private view of the list. A column resized many times in a row is saved once.
  const saveSoon = useDebounceCallback((config: ListColumnConfig[], sort: ColumnsSort) => defaultView?.save(config, sort), COLUMNS_SAVE_DELAY);
  const onApplyColumns = (
    selection: { id: string; visible: boolean; percentWidth?: number }[],
    sort: ColumnsSort,
    { delaySave = false }: { delaySave?: boolean } = {},
  ) => {
    const config = getColumnsConfig(selection);
    currentConfig.current = config;
    setColumns(buildColumns());
    if (delaySave) {
      saveSoon(config, sort);
    } else {
      saveSoon.cancel();
      defaultView?.save(config, sort);
    }
  };

  const resetColumns = () => {
    isFirstDisplay.current = false;
    currentConfig.current = undefined;
    setColumns(buildColumns(false));
  };
  const onResetColumns = () => {
    saveSoon.cancel();
    resetColumns();
    defaultView?.reset();
  };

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
  // With the columns of the user, visible columns fill the table width, even when some columns are hidden.
  const visibleWidthRatio = useMemo(() => (hasColumnsCatalog ? computeVisibleWidthRatio(columns) : 1), [columns, hasColumnsCatalog]);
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
        lockedColumnId,
        isColumnsCustomized,
        hasColumnsCatalog,
        onApplyColumns,
        onResetColumns,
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
        onSort: (sortBy: string, orderAsc: boolean) => {
          (onSort ?? helpers.handleSort)(sortBy, orderAsc);
          // The sort is kept in the view too, with the columns displayed
          if (hasColumnsCatalog) {
            saveSoon.cancel();
            defaultView?.save(currentConfig.current ?? toListColumnConfig(columns), { sortBy, orderAsc });
          }
        },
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
      {filtersComponent && <div>{filtersComponent}</div>}
      <div
        role="grid"
        className="datatable-container"
        style={{ width: '100%', overflow: 'auto hidden' }}
        ref={tableRef}
      >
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
      </div>
    </DataTableProvider>
  );
};

export default DataTableComponent;
