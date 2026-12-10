import React, { ReactNode, useContext } from 'react';
import { useSettingsMessagesBannerHeight } from '@components/settings/settings_messages/SettingsMessagesBanner';
import DataTableToolBar from '@components/data/DataTableToolBar';
import { OperationType } from 'relay-runtime';
import { GraphQLTaggedNode } from 'react-relay';
import { useTheme } from '@mui/material/styles';
import DataTableFilters, { DataTableDisplayFilters } from './DataTableFilters';
import SearchInput from '../SearchInput';
import { DataTableProps, DataTableVariant } from './dataTableTypes';
import { useLineData } from './dataTableHooks';
import DataTableComponent from './components/DataTableComponent';
import { UsePreloadedPaginationFragment } from '../../utils/hooks/usePreloadedPaginationFragment';
import { FilterIconButtonProps } from '../FilterIconButton';
import { isNotEmptyField } from '../../utils/utils';
import type { Theme } from '../Theme';
import { useDataTableContext } from './components/DataTableContext';
import { FilterSearchContext, useAvailableFilterKeysForEntityTypes } from '../../utils/filters/filtersUtils';
import useDraftContext from '../../utils/hooks/useDraftContext';
import { useGetCurrentUserAccessRight } from '../../utils/authorizedMembers';
import useDataTableViewsEnabled from './useDataTableViewsEnabled';
import useDataTableAvailableColumns from './useDataTableAvailableColumns';
import useDataTableViewsSource from './views/useDataTableViewsSource';
import { getStateToShow } from './views/useDataTableViewsEngine';
import { readViewsStorage } from './views/dataTableViewStorage';
import { DataTableLinesPlaceholder } from './components/DataTableLine';
import { UserContext } from '../../utils/hooks/useAuth';
import { useFormatter } from '../i18n';

type DataTableInternalFiltersProps = Pick<DataTableProps,
  | 'contextFilters'
  | 'entityTypes'
  | 'hideSavedFilters'> & {
    hideSearch?: boolean;
    hideFilters?: boolean;
    availableRelationFilterTypes?: FilterIconButtonProps['availableRelationFilterTypes'];
    availableEntityTypes?: string[];
    availableRelationshipTypes?: string[];
    searchContextFinal?: FilterSearchContext;
    additionalHeaderButtons?: ReactNode[];
    additionalHeaderToggleButtons?: ReactNode[];
    currentView?: string;
    exportContext?: { entity_type: string; entity_id?: string };
  };

const DataTableInternalFilters = ({
  contextFilters,
  entityTypes,
  hideSearch,
  hideFilters,
  availableEntityTypes,
  availableRelationFilterTypes,
  availableRelationshipTypes,
  searchContextFinal,
  additionalHeaderButtons,
  additionalHeaderToggleButtons: additionalToggleButtons,
  currentView,
  exportContext,
  hideSavedFilters,
}: DataTableInternalFiltersProps) => {
  const theme = useTheme<Theme>();
  const {
    columns,
    availableFilterKeys,
    formatter: { t_i18n },
    useDataTablePaginationLocalStorage: {
      viewStorage: { searchTerm },
      helpers,
      paginationOptions,
    },
  } = useDataTableContext();
  const isViewsFeatureEnabled = useDataTableViewsEnabled();
  const extendedExportContext = React.useMemo(() => {
    if (!exportContext) return undefined;
    // The displayed columns, in the displayed order, including the added attributes.
    const visibleColumns = columns.filter(({ id, visible }) => !['select', 'navigate', 'icon'].includes(id) && visible);
    return {
      ...exportContext,
      visible_columns: visibleColumns.map((c) => c.id),
      // Only used to describe the "Current view" export in the dialog: never sent with the export.
      ...(isViewsFeatureEnabled ? { visible_columns_labels: visibleColumns.map((c) => t_i18n(c.label ?? c.id)) } : {}),
    };
  }, [exportContext, columns, isViewsFeatureEnabled]);
  const computedEntityTypes = entityTypes ?? (exportContext?.entity_type ? [exportContext.entity_type] : []);

  return (
    <>
      {/* Wrap div in logic so if there are no filters and no search,
        * there isn't an empty div block with 16px bottom margin.
        */}
      {(!hideFilters || !hideSearch) && (
        <div
          style={{
            display: 'flex',
            gap: theme.spacing(1),
            marginBottom: theme.spacing(2),
          }}
        >
          {!hideSearch && (
            <SearchInput
              variant="small"
              onSubmit={helpers.handleSearch}
              keyword={searchTerm}
            />
          )}

          {!hideFilters && (
            <DataTableFilters
              contextFilters={contextFilters}
              availableFilterKeys={availableFilterKeys}
              searchContextFinal={searchContextFinal}
              availableEntityTypes={availableEntityTypes}
              availableRelationshipTypes={availableRelationshipTypes}
              availableRelationFilterTypes={availableRelationFilterTypes}
              exportContext={extendedExportContext}
              paginationOptions={paginationOptions}
              additionalHeaderButtons={additionalHeaderButtons}
              additionalHeaderToggleButtons={additionalToggleButtons}
              currentView={currentView}
              hideSavedFilters={hideSavedFilters}
            />
          )}
        </div>
      )}
      {!hideFilters && (
        <DataTableDisplayFilters
          availableFilterKeys={availableFilterKeys}
          availableRelationFilterTypes={availableRelationFilterTypes}
          availableEntityTypes={availableEntityTypes}
          entityTypes={computedEntityTypes}
          searchContext={searchContextFinal}
        />
      )}
    </>
  );
};

type DataTableInternalToolbarProps = Pick<DataTableProps,
  | 'contextFilters'
  | 'handleCopy'
  | 'removeAuthMembersEnabled'
  | 'removeFromDraftEnabled'
  | 'markAsReadEnabled'
  | 'entityTypes'
  | 'trashOperationsEnabled'
  | 'disableBulkEnroll'
  | 'deleteDisable'
  | 'container'
> & {
  taskScope?: string;
  globalSearch?: string;
  displayEditButtons?: boolean;
  toolbarWarningMessage?: string;
};

const DataTableInternalToolbar = ({
  taskScope,
  handleCopy,
  contextFilters,
  globalSearch,
  removeAuthMembersEnabled,
  removeFromDraftEnabled,
  markAsReadEnabled,
  entityTypes,
  displayEditButtons,
  trashOperationsEnabled,
  disableBulkEnroll,
  deleteDisable,
  container,
  toolbarWarningMessage,
}: DataTableInternalToolbarProps) => {
  const theme = useTheme<Theme>();

  const {
    useDataTableToggle: {
      selectedElements,
      deSelectedElements,
      numberOfSelectedElements,
      selectAll,
      handleClearSelectedElements,
    },
    useDataTablePaginationLocalStorage: {
      viewStorage: { searchTerm },
    },
  } = useDataTableContext();

  return (
    <div
      style={{
        background: theme.palette.background.accent,
        flex: 1,
      }}
    >

      <DataTableToolBar
        selectedElements={selectedElements}
        deSelectedElements={deSelectedElements}
        numberOfSelectedElements={numberOfSelectedElements}
        selectAll={selectAll}
        search={globalSearch ?? searchTerm}
        filters={contextFilters}
        types={entityTypes}
        handleClearSelectedElements={handleClearSelectedElements}
        taskScope={taskScope}
        handleCopy={handleCopy}
        removeAuthMembersEnabled={removeAuthMembersEnabled}
        removeFromDraftEnabled={removeFromDraftEnabled}
        markAsReadEnabled={markAsReadEnabled}
        displayEditButtons={displayEditButtons}
        trashOperationsEnabled={trashOperationsEnabled}
        disableBulkEnroll={disableBulkEnroll}
        deleteDisable={deleteDisable}
        container={container}
        warning={!!toolbarWarningMessage}
        warningMessage={toolbarWarningMessage}
      />
    </div>
  );
};

type OCTIDataTableProps = Pick<DataTableProps,
  | 'dataColumns'
  | 'resolvePath'
  | 'storageKey'
  | 'initialValues'
  | 'availableFilterKeys'
  | 'redirectionModeEnabled'
  | 'additionalFilterKeys'
  | 'contextFilters'
  | 'variant'
  | 'actions'
  | 'hideHeaders'
  | 'emptyStateMessage'
  | 'icon'
  | 'rootRef'
  | 'onLineClick'
  | 'getComputeLink'
  | 'disableNavigation'
  | 'disableLineSelection'
  | 'disableToolBar'
  | 'disableColumnMenu'
  | 'removeSelectAll'
  | 'selectOnLineClick'
  | 'createButton'
  | 'entityTypes'
  | 'actionsColumnWidth'
  | 'enableInfiniteScroll'
  | 'container'> & {
    lineFragment: GraphQLTaggedNode;
    preloadedPaginationProps: UsePreloadedPaginationFragment<OperationType>;
    exportContext?: { entity_type: string; entity_id?: string };
    globalSearch?: string;
    createButton?: ReactNode;
  } & DataTableInternalFiltersProps & DataTableInternalToolbarProps;

const DataTable = (props: OCTIDataTableProps) => {
  const {
    availableFilterKeys: defaultAvailableFilterKeys,
    globalSearch,
    searchContextFinal,
    availableEntityTypes,
    availableRelationshipTypes,
    availableRelationFilterTypes,
    preloadedPaginationProps: dataQueryArgs,
    additionalFilterKeys,
    lineFragment,
    exportContext,
    entityTypes,
    contextFilters,
    handleCopy,
    additionalHeaderButtons,
    additionalHeaderToggleButtons,
    currentView,
    hideSearch,
    hideFilters,
    hideSavedFilters,
    taskScope,
    removeAuthMembersEnabled,
    removeFromDraftEnabled,
    markAsReadEnabled,
    trashOperationsEnabled,
    disableBulkEnroll,
    deleteDisable,
    container,
    toolbarWarningMessage,
  } = props;

  const settingsMessagesBannerHeight = useSettingsMessagesBannerHeight();

  const computedEntityTypes = entityTypes ?? (exportContext?.entity_type ? [exportContext.entity_type] : []);
  const computedSearchContextFinal = searchContextFinal?.entityTypes
    ? searchContextFinal
    : { ...searchContextFinal, entityTypes: computedEntityTypes };
  let availableFilterKeys = defaultAvailableFilterKeys ?? [];
  if (availableFilterKeys.length === 0 && isNotEmptyField(computedEntityTypes)) {
    availableFilterKeys = useAvailableFilterKeysForEntityTypes(computedEntityTypes);
  }
  if (additionalFilterKeys) {
    availableFilterKeys = availableFilterKeys.concat(additionalFilterKeys);
  }

  // Remove toolbar in Draft context without the minimal right access "canEdit"
  const draftContext = useDraftContext();
  const currentAccessRight = useGetCurrentUserAccessRight(draftContext?.currentUserAccessRight);
  const hasAuthorizedMembersCanEdit = !draftContext || currentAccessRight.canEdit;

  // A default list of one type of entity offers to add any attribute of the type as a column.
  const { t_i18n } = useFormatter();
  const { schema } = useContext(UserContext);
  const listEntityType = computedEntityTypes.length === 1 ? computedEntityTypes[0] : undefined;
  const isEntityList = React.useMemo(() => (props.variant ?? DataTableVariant.default) === DataTableVariant.default
    && !!listEntityType
    && ((schema?.sdos ?? []).some(({ id }) => id === listEntityType) || (schema?.scos ?? []).some(({ id }) => id === listEntityType)),
  [props.variant, listEntityType, schema]);
  const { dataColumns, availableColumns, isLoading } = useDataTableAvailableColumns(isEntityList ? listEntityType : undefined, props.dataColumns);
  // The views of the type of the list, loaded in parallel: the list only waits for them to show a saved view.
  const isViewsFeatureEnabled = useDataTableViewsEnabled();
  const { source: viewsSource, isWaiting: isWaitingForViews } = useDataTableViewsSource(props.storageKey, isEntityList && isViewsFeatureEnabled);
  const hasViews = isEntityList && isViewsFeatureEnabled;
  // The list only shows its columns once it knows them: before the attributes of its type are known, it would drop
  // the added ones, and save that. The default columns need nothing: the list is displayed at once, as without the feature.
  let columnsToShow: { id: string }[] | undefined;
  // Only read (a parse of the browser storage) while the attributes load: it is only used to know whether to wait for them
  if (hasViews && !isWaitingForViews && isLoading) {
    const stored = readViewsStorage(props.storageKey);
    columnsToShow = stored.workingViewId === viewsSource.initialViewId
      ? stored.workingColumns
      : getStateToShow(viewsSource.initialViewId, stored.drafts, viewsSource.views, { defaultColumnIds: Object.keys(props.dataColumns) }).columns;
  }
  if (isWaitingForViews || (isLoading && columnsToShow?.some(({ id }) => !props.dataColumns[id]))) {
    return <DataTableLinesPlaceholder />;
  }

  return (
    <>
      <DataTableComponent
        {...props}
        dataColumns={dataColumns}
        availableColumns={availableColumns}
        columnsScopeLabel={isEntityList ? t_i18n(`entity_${listEntityType}`) : undefined}
        viewsSource={hasViews ? viewsSource : undefined}
        availableFilterKeys={availableFilterKeys}
        dataQueryArgs={{ ...dataQueryArgs }}
        useLineData={useLineData(lineFragment)}
        settingsMessagesBannerHeight={settingsMessagesBannerHeight}
        searchTerm={globalSearch}
        filtersComponent={(
          <DataTableInternalFilters
            entityTypes={entityTypes}
            contextFilters={contextFilters}
            additionalHeaderButtons={additionalHeaderButtons}
            additionalHeaderToggleButtons={additionalHeaderToggleButtons}
            availableEntityTypes={availableEntityTypes}
            availableRelationFilterTypes={availableRelationFilterTypes}
            hideFilters={hideFilters}
            hideSearch={hideSearch}
            // A view holds the filters of the list: the views replace the saved filters on the lists that have some
            hideSavedFilters={hideSavedFilters || hasViews}
            availableRelationshipTypes={availableRelationshipTypes}
            currentView={currentView}
            exportContext={exportContext}
            searchContextFinal={computedSearchContextFinal}
          />
        )}
        dataTableToolBarComponent={(
          <DataTableInternalToolbar
            container={container}
            entityTypes={entityTypes}
            handleCopy={handleCopy}
            taskScope={taskScope}
            contextFilters={contextFilters}
            globalSearch={globalSearch}
            removeAuthMembersEnabled={removeAuthMembersEnabled}
            removeFromDraftEnabled={removeFromDraftEnabled}
            markAsReadEnabled={markAsReadEnabled}
            displayEditButtons={hasAuthorizedMembersCanEdit}
            trashOperationsEnabled={trashOperationsEnabled}
            disableBulkEnroll={disableBulkEnroll}
            deleteDisable={deleteDisable}
            toolbarWarningMessage={toolbarWarningMessage}
          />
        )}
      />
    </>
  );
};

export default DataTable;
