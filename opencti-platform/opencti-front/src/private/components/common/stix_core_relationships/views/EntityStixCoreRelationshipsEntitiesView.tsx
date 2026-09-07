import React, { FunctionComponent, useContext, useEffect, useState } from 'react';
import { graphql } from 'react-relay';
import useAuth from '../../../../../utils/hooks/useAuth';
import { useFormatter } from '../../../../../components/i18n';
import { KNOWLEDGE_KNUPDATE } from '../../../../../utils/hooks/useGranted';
import StixCoreRelationshipCreationFromEntity from '../StixCoreRelationshipCreationFromEntity';
import Security from '../../../../../utils/Security';
import { computeTargetStixCyberObservableTypes, computeTargetStixDomainObjectTypes, isStixCoreObjects, isStixCyberObservables } from '../../../../../utils/stixTypeUtils';
import { PaginationLocalStorage } from '../../../../../utils/hooks/useLocalStorage';
import { PaginationOptions } from '../../../../../components/list_lines';
import { emptyFilterGroup, isFilterGroupNotEmpty, useRemoveIdAndIncorrectKeysFromFilterGroupObject } from '../../../../../utils/filters/filtersUtils';
import { Filter, FilterGroup } from '../../../../../utils/filters/filtersHelpers-types';
import { CreateRelationshipContext, useInitCreateRelationshipContext } from '../CreateRelationshipContextProvider';
import DataTable from '../../../../../components/dataGrid/DataTable';
import { DataTableProps } from '../../../../../components/dataGrid/dataTableTypes';
import useQueryLoading from '../../../../../utils/hooks/useQueryLoading';
import { UsePreloadedPaginationFragment } from '../../../../../utils/hooks/usePreloadedPaginationFragment';
import ViewSwitchingButtons from '../../../../../components/ViewSwitchingButtons';
import {
  EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery,
  EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery$variables,
} from './__generated__/EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery.graphql';
import { EntityStixCoreRelationshipsEntitiesViewLines_data$data } from './__generated__/EntityStixCoreRelationshipsEntitiesViewLines_data.graphql';

const entityStixCoreRelationshipsEntitiesViewLineFragment = graphql`
  fragment EntityStixCoreRelationshipsEntitiesViewLine_node on StixCoreObject {
    id
    draftVersion {
      draft_id
      draft_operation
    }
    entity_type
    created_at
    representative {
      main
    }
    ... on StixDomainObject {
      created
      modified
    }
    ... on StixCyberObservable {
      observable_value
    }
    createdBy {
      ... on Identity {
        name
      }
    }
    objectMarking {
      id
      definition_type
      definition
      x_opencti_order
      x_opencti_color
    }
    objectLabel {
      id
      value
      color
    }
    creators {
      id
      name
    }
  }
`;

const entityStixCoreRelationshipsEntitiesViewLinesQuery = graphql`
  query EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery(
    $search: String
    $count: Int!
    $cursor: ID
    $orderBy: StixCoreObjectsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $types: [String]
  ) {
    ...EntityStixCoreRelationshipsEntitiesViewLines_data
    @arguments(
      search: $search
      count: $count
      cursor: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      types: $types
    )
  }
`;

const entityStixCoreRelationshipsEntitiesViewLinesFragment = graphql`
  fragment EntityStixCoreRelationshipsEntitiesViewLines_data on Query
  @argumentDefinitions(
    search: { type: "String" }
    count: { type: "Int", defaultValue: 25 }
    cursor: { type: "ID" }
    orderBy: { type: "StixCoreObjectsOrdering", defaultValue: created_at }
    orderMode: { type: "OrderingMode", defaultValue: asc }
    filters: { type: "FilterGroup" }
    types: { type: "[String]" }
  )
  @refetchable(queryName: "EntityStixCoreRelationshipsEntitiesViewLinesRefetchQuery") {
    stixCoreObjects(
      search: $search
      first: $count
      after: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      types: $types
    ) @connection(key: "Pagination_stixCoreObjects") {
      edges {
        node {
          id
          entity_type
          ...EntityStixCoreRelationshipsEntitiesViewLine_node
        }
      }
      pageInfo {
        endCursor
        hasNextPage
        globalCount
      }
    }
  }
`;

interface EntityStixCoreRelationshipsEntitiesViewProps {
  entityId: string;
  defaultStartTime?: string;
  defaultStopTime?: string;
  localStorage: PaginationLocalStorage<PaginationOptions>;
  relationshipTypes: string[];
  stixCoreObjectTypes?: string[];
  isRelationReversed: boolean;
  currentView?: string;
  enableNestedView?: boolean;
  enableContextualView?: boolean;
  paddingRightButtonAdd?: number;
  handleChangeView?: (viewMode: string) => void;
}

const EntityStixCoreRelationshipsEntitiesView: FunctionComponent<EntityStixCoreRelationshipsEntitiesViewProps> = ({
  entityId,
  defaultStartTime,
  defaultStopTime,
  localStorage,
  relationshipTypes,
  stixCoreObjectTypes = ['Stix-Core-Object'],
  isRelationReversed,
  currentView,
  enableNestedView,
  enableContextualView,
  paddingRightButtonAdd = null,
  handleChangeView,
}) => {
  const { t_i18n } = useFormatter();
  const { viewStorage, helpers: storageHelpers, localStorageKey } = localStorage;
  const {
    filters,
    searchTerm,
    sortBy,
    orderAsc,
    pageSize,
    view,
  } = viewStorage;
  const { setState: setCreateRelationshipContext } = useContext(CreateRelationshipContext);
  const { platformModuleHelpers } = useAuth();
  const isRuntimeSort = platformModuleHelpers.isRuntimeFieldEnable() ?? false;
  const isObservables = isStixCyberObservables(stixCoreObjectTypes);

  const nameColumnKey = isObservables ? 'observable_value' : 'name';
  const isNameSortable = isStixCoreObjects(stixCoreObjectTypes) ? false : (!isObservables || isRuntimeSort);
  const dataColumns: DataTableProps['dataColumns'] = {
    entity_type: { percentWidth: 12, isSortable: true },
    [nameColumnKey]: { percentWidth: 25, isSortable: isNameSortable },
    createdBy: { percentWidth: 12, isSortable: isRuntimeSort },
    creator: { percentWidth: 12, isSortable: isRuntimeSort },
    objectLabel: { percentWidth: 15, isSortable: false },
    created_at: { percentWidth: 14 },
    objectMarking: { percentWidth: 10, isSortable: isRuntimeSort },
  };

  // Filters due to screen context
  const userFilters = useRemoveIdAndIncorrectKeysFromFilterGroupObject(filters, stixCoreObjectTypes.length > 0 ? stixCoreObjectTypes : ['Stix-Core-Object']);

  const stixCoreObjectFilter: Filter[] = stixCoreObjectTypes.length > 0
    ? [{ key: 'entity_type', operator: 'eq', mode: 'or', values: stixCoreObjectTypes }]
    : [];
  const contextFilters: FilterGroup = {
    mode: 'and',
    filters: [
      ...stixCoreObjectFilter,
      { key: 'regardingOf',
        operator: 'eq',
        mode: 'and',
        values: [
          { key: 'id', values: [entityId], operator: 'eq', mode: 'or' },
          { key: 'relationship_type', values: relationshipTypes, operator: 'eq', mode: 'or' },
        ] as unknown as string[], // Workaround for typescript waiting for better solution
      },
    ],
    filterGroups: userFilters && isFilterGroupNotEmpty(userFilters) ? [userFilters] : [],
  };

  const paginationOptions = {
    search: searchTerm,
    orderBy: (sortBy && (sortBy in dataColumns) && dataColumns[sortBy].isSortable !== false) ? sortBy : 'name',
    orderMode: orderAsc ? 'asc' : 'desc',
    filters: contextFilters,
  };
  const queryPaginationOptions = {
    count: pageSize ? Number.parseInt(pageSize, 10) : 25,
    ...paginationOptions,
  } as unknown as EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery$variables; // Because of FilterMode

  const queryRef = useQueryLoading<EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery>(
    entityStixCoreRelationshipsEntitiesViewLinesQuery,
    queryPaginationOptions,
  );
  const preloadedPaginationProps = {
    linesQuery: entityStixCoreRelationshipsEntitiesViewLinesQuery,
    linesFragment: entityStixCoreRelationshipsEntitiesViewLinesFragment,
    queryRef,
    nodePath: ['stixCoreObjects', 'pageInfo', 'globalCount'],
    setNumberOfElements: storageHelpers.handleSetNumberOfElements,
  } as UsePreloadedPaginationFragment<EntityStixCoreRelationshipsEntitiesViewLinesPaginationQuery>;

  const [reversedRelation, setReversedRelation] = useState(isRelationReversed);
  const handleReverseRelation = () => {
    setReversedRelation(!reversedRelation);
  };

  useInitCreateRelationshipContext({
    reversed: false,
    stixCoreObjectTypes,
    relationshipTypes,
    connectionKey: 'Pagination_stixCoreObjects',
    handleReverseRelation,
  });

  useEffect(() => {
    setCreateRelationshipContext({
      paginationOptions,
      reversed: reversedRelation,
      handleReverseRelation,
    });
  }, [reversedRelation]);
  useEffect(() => {
    setCreateRelationshipContext({
      paginationOptions,
      handleReverseRelation,
      onCreate: undefined,
    });
  }, [localStorage]);

  const finalView = currentView || view;
  const changeView = handleChangeView || storageHelpers.handleChangeView;
  const entityTypes = stixCoreObjectTypes.length > 0 ? stixCoreObjectTypes : ['Stix-Core-Object'];

  const initialValues = {
    searchTerm: '',
    sortBy: 'name',
    orderAsc: true,
    openExports: false,
    filters: emptyFilterGroup,
    view: finalView,
  };

  return (
    <>
      {queryRef && (
        <DataTable
          dataColumns={dataColumns}
          resolvePath={(data: EntityStixCoreRelationshipsEntitiesViewLines_data$data) => data.stixCoreObjects?.edges?.map((n) => n?.node)}
          storageKey={localStorageKey}
          initialValues={initialValues}
          contextFilters={contextFilters}
          lineFragment={entityStixCoreRelationshipsEntitiesViewLineFragment}
          preloadedPaginationProps={preloadedPaginationProps}
          entityTypes={entityTypes}
          availableEntityTypes={stixCoreObjectTypes}
          availableRelationshipTypes={relationshipTypes}
          additionalFilterKeys={['entity_type']}
          availableRelationFilterTypes={{
            targets: isRelationReversed
              ? ['Position', 'City', 'Country', 'Region', 'Individual', 'System', 'Organization', 'Sector', 'Event', 'Vulnerability']
              : ['Threat-Actor', 'Intrusion-Set', 'Campaign', 'Incident', 'Malware', 'Tool', 'Malware-Analysis'],
          }}
          exportContext={{ entity_id: entityId, entity_type: 'Stix-Core-Object' }}
          knowledgeEntityId={entityId}
          toolbarWarningMessage={t_i18n('Be careful, you are about to delete the selected entities (not the relationships)')}
          additionalHeaderToggleButtons={[
            <ViewSwitchingButtons
              key="view-switching-buttons"
              handleChangeView={(value) => value && changeView(value)}
              disableCards
              currentView={finalView}
              enableEntitiesView
              enableNestedView={enableNestedView}
              enableContextualView={enableContextualView}
            />,
          ]}
        />
      )}
      <Security needs={[KNOWLEDGE_KNUPDATE]}>
        <StixCoreRelationshipCreationFromEntity
          entityId={entityId}
          allowedRelationshipTypes={relationshipTypes}
          isRelationReversed={reversedRelation}
          handleReverseRelation={handleReverseRelation}
          targetStixDomainObjectTypes={computeTargetStixDomainObjectTypes(stixCoreObjectTypes)}
          targetStixCyberObservableTypes={computeTargetStixCyberObservableTypes(stixCoreObjectTypes)}
          defaultStartTime={defaultStartTime}
          defaultStopTime={defaultStopTime}
          paginationOptions={paginationOptions}
          connectionKey="Pagination_stixCoreObjects"
          paddingRight={paddingRightButtonAdd ?? 220}
          currentView={finalView}
        />
      </Security>
    </>
  );
};

export default EntityStixCoreRelationshipsEntitiesView;
