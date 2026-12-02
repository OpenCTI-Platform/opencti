import Filters from '@components/common/lists/Filters';
import StixCoreObjectsExports from '@components/common/stix_core_objects/StixCoreObjectsExports';
import StixCoreRelationshipsExports from '@components/common/stix_core_relationships/StixCoreRelationshipsExports';
import StixDomainObjectsExports from '@components/common/stix_domain_objects/StixDomainObjectsExports';
import StixCyberObservablesExports from '@components/observations/stix_cyber_observables/StixCyberObservablesExports';
import { FileDownloadOutlined } from '@mui/icons-material';
import { Stack, ToggleButtonGroup } from '@mui/material';
import { Theme } from '@mui/material/styles';
import ToggleButton from '@mui/material/ToggleButton';
import Tooltip from '@mui/material/Tooltip';
import { useTheme } from '@mui/material/styles';
import { ExportContext } from '../../utils/ExportContextProvider';
import { isFilterGroupNotEmpty, canonicalizeFilterGroupForBackend } from '../../utils/filters/filtersUtils';
import { FilterGroup } from '../../utils/filters/filtersHelpers-types';
import useEntityToggle from '../../utils/hooks/useEntityToggle';
import { KNOWLEDGE_KNGETEXPORT } from '../../utils/hooks/useGranted';
import useSchema from '../../utils/hooks/useSchema';
import Security from '../../utils/Security';
import { export_max_size } from '../../utils/utils';
import FilterIconButton from '../FilterIconButton';
import { useFormatter } from '../i18n';
import { useDataTableContext } from './components/DataTableContext';
import DataTablePagination from './DataTablePagination';
import { DataTableDisplayFiltersProps, DataTableFiltersProps, DataTableVariant } from './dataTableTypes';

export const DataTableDisplayFilters = ({
  availableFilterKeys,
  availableRelationFilterTypes,
  availableEntityTypes,
  entityTypes,
  searchContext,
}: DataTableDisplayFiltersProps) => {
  const {
    useDataTablePaginationLocalStorage: {
      helpers,
      viewStorage: { filters, savedFilters },
    },
  } = useDataTableContext();

  return (
    <div id="filter-container" style={{ display: 'flex', alignItems: 'center' }}>
      <FilterIconButton
        helpers={helpers}
        availableFilterKeys={availableFilterKeys}
        filters={filters}
        handleRemoveFilter={helpers.handleRemoveFilter}
        handleSwitchGlobalMode={helpers.handleSwitchGlobalMode}
        handleSwitchLocalMode={helpers.handleSwitchLocalMode}
        availableRelationFilterTypes={availableRelationFilterTypes}
        availableEntityTypes={availableEntityTypes}
        entityTypes={entityTypes}
        hasSavedFilters={!!savedFilters}
        redirection
        searchContext={searchContext}
      />
    </div>
  );
};

/**
 * Builds the filter group sent to the export mutations: the context filters and the current
 * filters are kept as two sibling groups, and the frontend-only ids are stripped at any depth.
 */
export const buildExportFilterGroup = (contextFilters?: FilterGroup | null, filters?: FilterGroup | null): FilterGroup => {
  const exportFilterGroups: FilterGroup[] = [];
  if (isFilterGroupNotEmpty(contextFilters)) {
    exportFilterGroups.push(canonicalizeFilterGroupForBackend(contextFilters!));
  }
  if (isFilterGroupNotEmpty(filters)) {
    exportFilterGroups.push(canonicalizeFilterGroupForBackend(filters!));
  }
  return {
    mode: 'and',
    filters: [],
    filterGroups: exportFilterGroups,
  };
};

const DataTableFilters = ({
  contextFilters,
  availableFilterKeys,
  searchContextFinal,
  availableEntityTypes,
  availableRelationshipTypes,
  availableRelationFilterTypes,
  paginationOptions,
  exportContext,
  exportMayContainRelationships,
  currentView,
  additionalHeaderButtons,
  additionalHeaderToggleButtons: additionalToggleButtons,
  hideSavedFilters = false,
}: DataTableFiltersProps) => {
  const theme = useTheme<Theme>();
  const { t_i18n } = useFormatter();

  const {
    storageKey,
    redirectionModeEnabled,
    variant,
    createButton,
    page,
    setPage,
    useDataTablePaginationLocalStorage: {
      helpers,
      viewStorage: { numberOfElements, openExports },
    },
  } = useDataTableContext();
  const { selectedElements } = useEntityToggle(storageKey);
  const { isRelationship } = useSchema();

  // A list declared as mixed (the global search) holds relationships too, but the stix core objects export
  // cannot export them: they are not sent to the export connectors.
  const mayContainRelationships = !!exportMayContainRelationships;
  const selectedIds = Object.keys(selectedElements);
  const excludedIds = mayContainRelationships
    ? selectedIds.filter((id) => {
        const entityType = selectedElements[id]?.entity_type;
        return !!entityType && isRelationship(entityType);
      })
    : [];
  const exportedIds = selectedIds.filter((id) => !excludedIds.includes(id));

  const exportDisabled = !exportContext || (numberOfElements
    && ((Object.keys(selectedElements).length > export_max_size
      && numberOfElements.number > export_max_size)
    || (Object.keys(selectedElements).length === 0
      && numberOfElements.number > export_max_size)));

  const hasFilters = availableFilterKeys && availableFilterKeys.length > 0;

  const exportPaginationOptions = {
    ...paginationOptions,
    filters: buildExportFilterGroup(contextFilters, paginationOptions.filters),
  };

  return (
    <ExportContext.Provider value={{
      selectedIds: exportedIds,
      excludedRelationshipsCount: excludedIds.length,
      mayContainRelationships,
    }}
    >
      {/* `alignItems: center`: without it the row defaults to `stretch`, so the left group (which centres its own
          children) and the right group of 36px toggles resolved to different centre lines — measured 305 against
          303 on the entity Analyses tab, which is the 2px misalignment reported there. */}
      <div style={{ display: 'flex', justifyContent: 'space-between', flex: 1, alignItems: 'center' }}>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: theme.spacing(1),
        }}
        >
          {hasFilters && (
            <Filters
              isDatatable
              helpers={helpers}
              variant={variant}
              searchContext={searchContextFinal}
              availableFilterKeys={availableFilterKeys}
              handleAddFilter={helpers.handleAddFilter}
              handleSwitchFilter={helpers.handleSwitchFilter}
              handleRemoveFilter={helpers.handleRemoveFilter}
              handleSwitchGlobalMode={helpers.handleSwitchGlobalMode}
              handleSwitchLocalMode={helpers.handleSwitchLocalMode}
              availableEntityTypes={availableEntityTypes}
              availableRelationshipTypes={availableRelationshipTypes}
              availableRelationFilterTypes={availableRelationFilterTypes}
              hideSavedFilters={hideSavedFilters}
            />
          )}
        </div>
        <div style={{ display: 'flex', gap: theme.spacing(1), flexShrink: 0 }}>
          {(variant === DataTableVariant.default) && (
            <DataTablePagination
              page={page}
              setPage={setPage}
              numberOfElements={numberOfElements}
              redirectionModeEnabled={redirectionModeEnabled}
            />
          )}

          <ToggleButtonGroup
            size="small"
            color="primary"
            value={currentView || 'lines'}
            exclusive={true}
            onChange={(_, value) => {
              if (value && value === 'export') {
                helpers.handleToggleExports();
              } else if (value && value !== 'export-csv') {
                helpers.handleChangeView(value);
              }
            }}
            sx={{
              '&:empty': {
                display: 'none',
              },
            }}
          >
            {additionalToggleButtons && [...additionalToggleButtons]}
            {!exportDisabled && (
              <ToggleButton value="export" aria-label="export">
                <Tooltip title={t_i18n('Open export panel')}>
                  <FileDownloadOutlined
                    fontSize="small"
                  />
                </Tooltip>
              </ToggleButton>
            )}
          </ToggleButtonGroup>

          {
            additionalHeaderButtons && (
              <Stack
                direction="row"
                sx={{
                  gap: 1,
                  '&:empty': {
                    display: 'none',
                  },
                }}
              >
                {[...additionalHeaderButtons]}
              </Stack>
            )
          }

          {createButton}
        </div>
      </div>
      {exportContext
        && exportContext.entity_type !== 'Stix-Core-Object'
        && exportContext.entity_type !== 'Stix-Cyber-Observable'
        && exportContext.entity_type !== 'stix-core-relationship' && (
        <Security needs={[KNOWLEDGE_KNGETEXPORT]}>
          <StixDomainObjectsExports
            open={!!openExports}
            handleToggle={helpers.handleToggleExports}
            paginationOptions={exportPaginationOptions}
            exportContext={exportContext}
          />
        </Security>
      )}
      {helpers.handleToggleExports && exportContext
        && exportContext.entity_type === 'stix-core-relationship' && (
        <Security needs={[KNOWLEDGE_KNGETEXPORT]}>
          <StixCoreRelationshipsExports
            open={openExports}
            handleToggle={helpers.handleToggleExports}
            paginationOptions={exportPaginationOptions}
            exportContext={exportContext}
          />
        </Security>
      )}
      {helpers.handleToggleExports && exportContext
        && exportContext.entity_type === 'Stix-Core-Object' && (
        <Security needs={[KNOWLEDGE_KNGETEXPORT]}>
          <StixCoreObjectsExports
            open={openExports}
            handleToggle={helpers.handleToggleExports}
            paginationOptions={exportPaginationOptions}
            exportContext={exportContext}
            exportType={undefined}
          />
        </Security>
      )}
      {helpers.handleToggleExports && exportContext
        && exportContext.entity_type === 'Stix-Cyber-Observable' && (
        <Security needs={[KNOWLEDGE_KNGETEXPORT]}>
          <StixCyberObservablesExports
            open={openExports}
            handleToggle={helpers.handleToggleExports}
            paginationOptions={exportPaginationOptions}
            exportContext={exportContext}
          />
        </Security>
      )}
    </ExportContext.Provider>
  );
};

export default DataTableFilters;
