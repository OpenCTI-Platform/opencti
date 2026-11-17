import React, { FunctionComponent, useState } from 'react';
import { graphql, PreloadedQuery, useQueryLoader } from 'react-relay';
import Tooltip from '@mui/material/Tooltip';
import { FileDownloadOutlined, UnfoldLessOutlined, UnfoldMoreOutlined, ViewColumnOutlined, VisibilityOutlined, WhatshotOutlined } from '@mui/icons-material';
import { ProgressWrench, RelationManyToMany } from 'mdi-material-ui';
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup';
import ToggleButton from '@mui/material/ToggleButton';
import {
  StixDomainObjectAttackPatternsKillChainContainer_data$data,
} from '@components/common/stix_domain_objects/__generated__/StixDomainObjectAttackPatternsKillChainContainer_data.graphql';
import Box from '@mui/material/Box';
import {
  StixDomainObjectAttackPatternsKillChainQuery,
  StixDomainObjectAttackPatternsKillChainQuery$variables,
} from '@components/common/stix_domain_objects/__generated__/StixDomainObjectAttackPatternsKillChainQuery.graphql';
import StixDomainObjectAttackPatternsKillChainMatrixInline from '@components/common/stix_domain_objects/StixDomainObjectAttackPatternsKillChainMatrixInLine';
import { ListViewIcon, SublistViewIcon } from 'filigran-icon';
import FiligranIcon from '@components/common/FiligranIcon';
import FormControl from '@mui/material/FormControl';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
  IconButton,
  Tooltip as FdsTooltip,
  TooltipContent,
  TooltipTrigger,
} from '@filigran/design-system';
import { attackPatternsMatrixColumnsFragment } from '@components/techniques/attack_patterns/attack_patterns_matrix/AttackPatternsMatrixColumns';
import * as R from 'ramda';
import { AttackPatternsMatrixColumns_data$key } from '@components/techniques/attack_patterns/attack_patterns_matrix/__generated__/AttackPatternsMatrixColumns_data.graphql';
import StixCoreRelationships from '@components/common/stix_core_relationships/StixCoreRelationships';
import { AttackPatternsMatrixQuery } from '@components/techniques/attack_patterns/attack_patterns_matrix/__generated__/AttackPatternsMatrixQuery.graphql';
import { attackPatternsMatrixQuery } from '@components/techniques/attack_patterns/attack_patterns_matrix/AttackPatternsMatrix';
import EntitySelect, { EntityOption } from '@components/common/form/EntitySelect';
import useShouldCoverOverlap from './useShouldCoverOverlap';
import StixCoreObjectsExports from '../stix_core_objects/StixCoreObjectsExports';
import SearchInput from '../../../../components/SearchInput';
import Security from '../../../../utils/Security';
import { KNOWLEDGE_KNGETEXPORT, KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';
import StixCoreRelationshipCreationFromEntity, { TargetEntity } from '../stix_core_relationships/StixCoreRelationshipCreationFromEntity';
import StixDomainObjectAttackPatternsKillChainMatrix from './StixDomainObjectAttackPatternsKillChainMatrix';
import StixDomainObjectAttackPatternsKillChainLines from './StixDomainObjectAttackPatternsKillChainLines';
import ExportButtons from '../../../../components/ExportButtons';
import Filters from '../lists/Filters';
import FilterIconButton from '../../../../components/FilterIconButton';
import { export_max_size } from '../../../../utils/utils';
import { useFormatter } from '../../../../components/i18n';
import { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { UseLocalStorageHelpers } from '../../../../utils/hooks/useLocalStorage';
import usePreloadedFragment from '../../../../utils/hooks/usePreloadedFragment';
import { containerTypes } from '../../../../utils/hooks/useAttributes';
import { useInitCreateRelationshipContext } from '../stix_core_relationships/CreateRelationshipContextProvider';
import Stack from '@mui/material/Stack';
import type {
  StixDomainObjectAttackPatternsProcedureHeatmapQuery$data,
} from '@components/common/stix_domain_objects/__generated__/StixDomainObjectAttackPatternsProcedureHeatmapQuery.graphql';
import {
  buildProcedureHeatmapFilters,
  PROCEDURE_HEATMAP_ENTITY_TYPES,
  stixDomainObjectAttackPatternsProcedureHeatmapQuery,
  toProceduresWithTechniques,
} from './StixDomainObjectAttackPatternsProcedureHeatmap';
import { fetchQuery } from '../../../../relay/environment';
import { buildProcedureUsage } from '../../techniques/attack_patterns/attack_patterns_matrix/procedureHeatmap';
import type { TechniqueUsage } from '../../workspaces/investigations/matrix/matrixTypes';

export const stixDomainObjectAttackPatternsKillChainQuery = graphql`
  query StixDomainObjectAttackPatternsKillChainQuery(
    $search: String
    $first: Int
    $cursor: ID
    $orderBy: AttackPatternsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
  ) {
    ...StixDomainObjectAttackPatternsKillChainContainer_data
    @arguments(
      search: $search
      first: $first
      cursor: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    )
  }
`;

interface StixDomainObjectAttackPatternsKillChainProps {
  data: StixDomainObjectAttackPatternsKillChainContainer_data$data;
  stixDomainObjectId: string;
  handleSearch: (value: string) => void;
  helpers: UseLocalStorageHelpers;
  filters?: FilterGroup;
  handleChangeView: (value: string) => void;
  searchTerm: string;
  currentView?: string;
  paginationOptions: StixDomainObjectAttackPatternsKillChainQuery$variables;
  openExports?: boolean;
  handleToggleExports?: () => void;
  exportContext: { entity_type: string };
  availableFilterKeys: string[];
  defaultStartTime?: string;
  defaultStopTime?: string;
  storageKey: string;
  killChainDataQueryRef: PreloadedQuery<AttackPatternsMatrixQuery>;
  entityType: string;
}

const StixDomainObjectAttackPatternsKillChain: FunctionComponent<StixDomainObjectAttackPatternsKillChainProps> = ({
  data,
  stixDomainObjectId,
  handleSearch,
  helpers,
  filters,
  handleChangeView,
  searchTerm,
  currentView,
  paginationOptions,
  openExports,
  handleToggleExports,
  exportContext,
  availableFilterKeys,
  defaultStartTime,
  defaultStopTime,
  storageKey,
  killChainDataQueryRef,
  entityType,
}) => {
  const { t_i18n } = useFormatter();
  const [targetEntities, setTargetEntities] = useState<TargetEntity[]>([]);
  const [selectedKillChain, setSelectedKillChain] = useState('mitre-attack');
  const [selectedSecurityPlatforms, setSelectedSecurityPlatforms] = useState<EntityOption[]>([]);
  const { attackPatternIdsToOverlap, setSecurityPlatformIds } = useShouldCoverOverlap();
  const [isModeOnlyActive, setIsModeOnlyActive] = useState<boolean>(false);
  const [expandAll, setExpandAll] = useState<boolean>(false);
  const [procedureUsage, setProcedureUsage] = useState<Map<string, TechniqueUsage> | undefined>();
  const [queryRef, loadQuery] = useQueryLoader<StixDomainObjectAttackPatternsKillChainQuery>(
    stixDomainObjectAttackPatternsKillChainQuery,
  );

  const isSecurityPlatform = entityType === 'SecurityPlatform';
  const canShowProcedureHeatmap = PROCEDURE_HEATMAP_ENTITY_TYPES.includes(entityType);
  const isProcedureHeatmapActive = procedureUsage !== undefined;
  const displayButtons = !containerTypes.includes(entityType);

  const refetch = React.useCallback(() => {
    loadQuery(paginationOptions, { fetchPolicy: 'store-and-network' });
  }, [queryRef, currentView]);

  useInitCreateRelationshipContext({
    onCreate: refetch,
    relationshipTypes: ['uses', 'related-to', 'should-cover'],
    reversed: false,
  });

  const handleAdd = (entity: TargetEntity) => {
    setTargetEntities([entity]);
  };

  const handleKillChainChange = (value: string) => {
    setSelectedKillChain(value);
  };

  // Loads the procedures the entity uses (direct or inferred) and the techniques they implement only when turned on.
  const handleToggleProcedureHeatmap = async () => {
    if (isProcedureHeatmapActive) {
      setProcedureUsage(undefined);
      return;
    }
    const result = await fetchQuery(
      stixDomainObjectAttackPatternsProcedureHeatmapQuery,
      { filters: buildProcedureHeatmapFilters(stixDomainObjectId) },
    ).toPromise() as StixDomainObjectAttackPatternsProcedureHeatmapQuery$data;
    setProcedureUsage(buildProcedureUsage(toProceduresWithTechniques(result)));
  };

  const handleSecurityPlatformsChange = async (newSelectedSecurityPlatforms: EntityOption[]) => {
    setSelectedSecurityPlatforms(newSelectedSecurityPlatforms);
    await setSecurityPlatformIds(newSelectedSecurityPlatforms.map(({ value }) => value));
  };

  let csvData: unknown[] | null = null;
  if (currentView === 'courses-of-action') {
    csvData = (data.attackPatterns?.edges ?? [])
      .map((n) => n.node.coursesOfAction?.edges ?? [])
      .flat()
      .map((n) => n?.node);
  }

  const killChainsData = usePreloadedFragment<AttackPatternsMatrixQuery, AttackPatternsMatrixColumns_data$key>({
    queryDef: attackPatternsMatrixQuery,
    fragmentDef: attackPatternsMatrixColumnsFragment,
    queryRef: killChainDataQueryRef,
  });

  const killChainsPhaseData = killChainsData.attackPatternsMatrix?.attackPatternsOfPhases ?? [];
  const killChains = R.uniq(killChainsPhaseData.map((a) => a.kill_chain_name))
    .sort((a, b) => a.localeCompare(b));

  if (killChains.length > 0 && !killChains.includes(selectedKillChain)) {
    setSelectedKillChain(killChains[0]);
  }

  const exportDisabled = targetEntities.length > export_max_size;

  const exportContextWithEntityType = { ...exportContext, entity_type: 'Attack-Pattern' };
  const paginationOptionsForExport = {
    orderBy: 'name',
    orderMode: 'desc',
    filters: {
      mode: 'and',
      filters: [
        {
          key: 'regardingOf',
          values: [{
            key: 'id',
            values: [stixDomainObjectId],
          }],
        },
      ],
      filterGroups: [],
    },
  };

  const matrixViewButton = (
    <Tooltip title={t_i18n('Matrix view')} key="matrix">
      <ToggleButton
        aria-label="matrix"
        onClick={() => handleChangeView('matrix')}
        value="matrix"
      >
        <ViewColumnOutlined
          fontSize="small"
        />
      </ToggleButton>
    </Tooltip>
  );

  const matrixInLineViewButton = (
    <Tooltip title={t_i18n('Matrix in line view')} key="matrix-in-line">
      <ToggleButton value="matrix-in-line" aria-label="matrix-in-line" onClick={() => handleChangeView('matrix-in-line')}>
        <FiligranIcon icon={ListViewIcon} size="small" />
      </ToggleButton>
    </Tooltip>
  );
  const killChainViewButton = (
    <Tooltip title={t_i18n('Kill chain view')} key="list">
      <ToggleButton value="list" aria-label="list" onClick={() => handleChangeView('list')}>
        <FiligranIcon icon={SublistViewIcon} size="small" />
      </ToggleButton>
    </Tooltip>
  );
  const courseOfActionView = (
    <Tooltip title={t_i18n('Courses of action view')} key="courses-of-action">
      <ToggleButton value="courses-of-action" aria-label="courses-of-action" onClick={() => handleChangeView('courses-of-action')}>
        <ProgressWrench fontSize="small" />
      </ToggleButton>
    </Tooltip>
  );
  const relationshipsView = (
    <Tooltip title={t_i18n('Relationships view')} key="relationships">
      <ToggleButton value="relationships" aria-label="relationships" onClick={() => handleChangeView('relationships')}>
        <RelationManyToMany fontSize="small" />
      </ToggleButton>
    </Tooltip>
  );

  const viewButtons = [matrixViewButton, matrixInLineViewButton, killChainViewButton, courseOfActionView, relationshipsView];

  return (
    <>
      {currentView !== 'matrix-in-line' && currentView !== 'relationships' && (
        <Stack
          sx={{
            marginBottom: 2,
            padding: 0,
            gap: 1,
          }}
        >
          {currentView === 'matrix' && (
            <Stack
              direction="row"
              sx={{
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <Stack
                direction="row"
                sx={{
                  alignItems: 'end',
                  gap: 1,
                }}
              >
                <Stack direction="row">
                  <FormControl>
                    <Select
                      value={selectedKillChain}
                      onValueChange={handleKillChainChange}
                    >
                      <SelectLabel>{t_i18n('Kill chain :')}</SelectLabel>
                      <SelectTrigger aria-label={t_i18n('Kill chain')}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent aria-label={t_i18n('Kill chain')}>
                        {killChains.map((killChainName) => (
                          <SelectItem key={killChainName} value={killChainName}>
                            {killChainName}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </FormControl>
                </Stack>

                <Tooltip
                  title={
                    isModeOnlyActive
                      ? t_i18n('Display the whole matrix')
                      : t_i18n('Display only used techniques')
                  }
                >
                  <IconButton
                    variant="default"
                    priority="tertiary"
                    active={isModeOnlyActive}
                    aria-label={
                      isModeOnlyActive
                        ? t_i18n('Display the whole matrix')
                        : t_i18n('Display only used techniques')
                    }
                    onClick={() => setIsModeOnlyActive((value) => !value)}
                    icon={<VisibilityOutlined />}
                  />
                </Tooltip>

                <FdsTooltip>
                  <TooltipTrigger asChild>
                    <IconButton
                      variant="default"
                      priority="tertiary"
                      active={expandAll}
                      aria-label={expandAll ? t_i18n('Collapse all') : t_i18n('Expand all')}
                      onClick={() => setExpandAll((value) => !value)}
                      icon={expandAll ? <UnfoldLessOutlined /> : <UnfoldMoreOutlined />}
                    />
                  </TooltipTrigger>
                  <TooltipContent>{expandAll ? t_i18n('Collapse all') : t_i18n('Expand all')}</TooltipContent>
                </FdsTooltip>

                {canShowProcedureHeatmap && (
                  <FdsTooltip>
                    <TooltipTrigger asChild>
                      <IconButton
                        variant="default"
                        priority="tertiary"
                        active={isProcedureHeatmapActive}
                        aria-label={isProcedureHeatmapActive ? t_i18n('Hide procedure heatmap') : t_i18n('Show procedure heatmap')}
                        onClick={handleToggleProcedureHeatmap}
                        icon={<WhatshotOutlined />}
                      />
                    </TooltipTrigger>
                    <TooltipContent>{isProcedureHeatmapActive ? t_i18n('Hide procedure heatmap') : t_i18n('Show procedure heatmap')}</TooltipContent>
                  </FdsTooltip>
                )}
              </Stack>

              {!isSecurityPlatform && (
                <Box
                  style={{
                    float: 'right',
                    display: 'flex',
                  }}
                >
                  <FormControl style={{ display: 'flex', minWidth: 300, maxWidth: 500 }}>
                    <EntitySelect
                      multiple
                      value={selectedSecurityPlatforms}
                      label={t_i18n('Compare with my security posture')}
                      types={['SecurityPlatform']}
                      onChange={(newSelectedSecurityPlatforms) => {
                        handleSecurityPlatformsChange(newSelectedSecurityPlatforms as EntityOption[]);
                      }}
                    />
                  </FormControl>
                </Box>
              )}
            </Stack>
          )}

          <Stack>
            <Stack
              direction="row"
              sx={{
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <Stack
                direction="row"
                sx={{
                  gap: 1,
                  alignItems: 'center',
                }}
              >
                <SearchInput
                  variant="small"
                  keyword={searchTerm}
                  onSubmit={handleSearch}
                />
                <Filters
                  availableFilterKeys={availableFilterKeys}
                  helpers={helpers}
                  searchContext={{ entityTypes: ['Attack-Pattern'] }}
                />
              </Stack>

              {displayButtons
                && (
                  <Stack
                    id="container-view-buttons"
                    direction="row"
                    sx={{
                      gap: 1,
                    }}
                  >
                    <ToggleButtonGroup
                      size="small"
                      color="primary"
                      exclusive={true}
                      value={currentView}
                    >
                      {[...viewButtons]}
                      {typeof handleToggleExports === 'function' && (
                        <Tooltip
                          key="export"
                          title={
                            exportDisabled
                              ? `${t_i18n('Export is disabled because too many entities are targeted (maximum number of entities is: ') + export_max_size})`
                              : t_i18n('Open export panel')
                          }
                        >
                          <ToggleButton
                            size="small"
                            value="export"
                            aria-label="export"
                            onClick={exportDisabled ? undefined : handleToggleExports}
                            disabled={exportDisabled}
                          >
                            <FileDownloadOutlined
                              fontSize="small"
                              color={!exportDisabled && openExports ? 'secondary' : 'primary'}
                            />
                          </ToggleButton>
                        </Tooltip>
                      )}
                    </ToggleButtonGroup>

                    <ExportButtons
                      domElementId="container"
                      name={t_i18n('Attack patterns kill chain')}
                      csvData={csvData}
                      csvFileName={`${t_i18n('Attack pattern courses of action')}.csv`}
                    />
                  </Stack>
                )}

            </Stack>

          </Stack>
          <FilterIconButton
            filters={filters}
            helpers={helpers}
            availableFilterKeys={availableFilterKeys}
            redirection
            searchContext={{ entityTypes: ['Attack-Pattern'] }}
          />
        </Stack>
      )}
      <div
        style={{
          width: '100%',
          height: '100%',
          margin: 0,
          padding: 0,
        }}
      >
        {currentView === 'list' && (
          <StixDomainObjectAttackPatternsKillChainLines
            data={data}
            paginationOptions={paginationOptions}
            onDelete={refetch}
            searchTerm={searchTerm}
          />
        )}
        {currentView === 'matrix' && (
          <StixDomainObjectAttackPatternsKillChainMatrix
            data={data}
            searchTerm={searchTerm}
            handleAdd={handleAdd}
            selectedKillChain={selectedKillChain}
            attackPatternIdsToOverlap={selectedSecurityPlatforms.length > 0 ? attackPatternIdsToOverlap : undefined}
            entityType={entityType}
            isModeOnlyActive={isModeOnlyActive}
            expandAll={expandAll}
            queryRef={killChainDataQueryRef}
            procedureUsage={procedureUsage}
          />
        )}
        {currentView === 'matrix-in-line' && (
          <StixDomainObjectAttackPatternsKillChainMatrixInline
            storageKey={storageKey}
            entityId={stixDomainObjectId}
            currentView={currentView}
            viewButtons={viewButtons}
            defaultStartTime={defaultStartTime}
            defaultStopTime={defaultStopTime}
          />
        )}
        {currentView === 'courses-of-action' && (
          <StixDomainObjectAttackPatternsKillChainLines
            data={data}
            paginationOptions={paginationOptions}
            onDelete={refetch}
            searchTerm={searchTerm}
            coursesOfAction={true}
          />
        )}
        {currentView === 'relationships' && (
          <StixCoreRelationships
            entityId={stixDomainObjectId}
            currentView={currentView}
            viewButtons={viewButtons}
            targetTypes={['Attack-Pattern']}
            direction="fromEntity"
            relationshipTypes={['uses', 'should-cover']}
            storageKey={storageKey}
            defaultStartTime={defaultStartTime}
            defaultStopTime={defaultStopTime}
          />
        )}
        {currentView !== 'relationships' && currentView !== 'matrix-in-line' && (
          <Security needs={[KNOWLEDGE_KNUPDATE]}>
            <StixCoreRelationshipCreationFromEntity
              entityId={stixDomainObjectId}
              isRelationReversed={false}
              paddingRight={displayButtons ? 220 : 0}
              onCreate={refetch}
              targetStixDomainObjectTypes={['Attack-Pattern']}
              paginationOptions={paginationOptions}
              targetEntities={targetEntities}
              defaultStartTime={defaultStartTime}
              defaultStopTime={defaultStopTime}
            />
          </Security>
        )}
        {currentView !== 'matrix-in-line' && (
          <Security needs={[KNOWLEDGE_KNGETEXPORT]}>
            <StixCoreObjectsExports
              open={openExports}
              exportType="simple"
              handleToggle={handleToggleExports}
              paginationOptions={paginationOptionsForExport}
              exportContext={exportContextWithEntityType}
            />
          </Security>
        )}
      </div>
    </>
  );
};

export default StixDomainObjectAttackPatternsKillChain;
