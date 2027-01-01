import React, { FunctionComponent, useContext, useEffect, useState } from 'react';
import { graphql } from 'react-relay';
import useAuth from '../../../../../utils/hooks/useAuth';
import { KNOWLEDGE_KNUPDATE } from '../../../../../utils/hooks/useGranted';
import StixCoreRelationshipCreationFromEntity from '../StixCoreRelationshipCreationFromEntity';
import Security from '../../../../../utils/Security';
import { computeTargetStixCyberObservableTypes, computeTargetStixDomainObjectTypes, isStixCyberObservables } from '../../../../../utils/stixTypeUtils';
import { PaginationLocalStorage } from '../../../../../utils/hooks/useLocalStorage';
import { PaginationOptions } from '../../../../../components/list_lines';
import { emptyFilterGroup, isFilterGroupNotEmpty, useRemoveIdAndIncorrectKeysFromFilterGroupObject } from '../../../../../utils/filters/filtersUtils';
import { FilterGroup } from '../../../../../utils/filters/filtersHelpers-types';
import { CreateRelationshipContext, useInitCreateRelationshipContext } from '../CreateRelationshipContextProvider';
import DataTable from '../../../../../components/dataGrid/DataTable';
import { DataTableProps } from '../../../../../components/dataGrid/dataTableTypes';
import useQueryLoading from '../../../../../utils/hooks/useQueryLoading';
import { UsePreloadedPaginationFragment } from '../../../../../utils/hooks/usePreloadedPaginationFragment';
import ViewSwitchingButtons from '../../../../../components/ViewSwitchingButtons';
import useRelationshipLineDisplay, { RelationshipLine } from './useRelationshipLineDisplay';
import SecurityCoverageScores from '../../../analyses/security_coverages/security_coverage_scores/SecurityCoverageScores';
import {
  EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery,
  EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery$variables,
} from './__generated__/EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery.graphql';
import { EntityStixCoreRelationshipsRelationshipsViewLines_data$data } from './__generated__/EntityStixCoreRelationshipsRelationshipsViewLines_data.graphql';

// Both ends are fully selected: depending on the direction of the screen, the
// entity shown in a line is either the source or the target of the relationship.
// The relationship creation mutations spread this fragment too, so a created
// relationship lands in the list with every field a line reads.
export const entityStixCoreRelationshipsRelationshipsViewLineFragment = graphql`
  fragment EntityStixCoreRelationshipsRelationshipsViewLine_node on StixCoreRelationship {
    id
    draftVersion {
      draft_id
      draft_operation
    }
    entity_type
    parent_types
    relationship_type
    confidence
    start_time
    stop_time
    description
    is_inferred
    created
    created_at
    coverage_information {
      coverage_name
      coverage_score
    }
    x_opencti_inferences {
      rule {
        id
        name
      }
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
    creators {
      id
      name
    }
    killChainPhases {
      id
      phase_name
      x_opencti_order
    }
    from {
      ... on StixCoreObject {
        id
        draftVersion {
          draft_id
          draft_operation
        }
        entity_type
        representative {
          main
        }
        parent_types
        created_at
        updated_at
        objectLabel {
          id
          value
          color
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
        creators {
          id
          name
        }
      }
      ... on StixDomainObject {
        created
        modified
      }
      ... on StixCoreRelationship {
        id
        entity_type
        parent_types
        created
        created_at
        from {
          ... on StixCoreObject {
            id
            entity_type
            representative {
              main
            }
            parent_types
            created_at
            updated_at
            objectLabel {
              id
              value
              color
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
            creators {
              id
              name
            }
          }
          ... on StixDomainObject {
            created
            modified
          }
          ... on StixCoreRelationship {
            id
            entity_type
            parent_types
            created
            created_at
          }
        }
        to {
          ... on StixCoreObject {
            id
            entity_type
            representative {
              main
            }
            parent_types
            created_at
            updated_at
            objectLabel {
              id
              value
              color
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
            creators {
              id
              name
            }
          }
          ... on StixDomainObject {
            created
            modified
          }
          ... on StixCoreRelationship {
            id
            entity_type
            created
            created_at
            parent_types
          }
        }
      }
    }
    to {
      ... on StixCoreObject {
        id
        draftVersion {
          draft_id
          draft_operation
        }
        entity_type
        representative {
          main
        }
        parent_types
        created_at
        updated_at
        objectLabel {
          id
          value
          color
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
        creators {
          id
          name
        }
      }
      ... on StixDomainObject {
        created
        modified
      }
      ... on StixCoreRelationship {
        id
        entity_type
        created
        created_at
        parent_types
        from {
          ... on StixCoreObject {
            id
            entity_type
            representative {
              main
            }
            parent_types
            created_at
            updated_at
            objectLabel {
              id
              value
              color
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
            creators {
              id
              name
            }
          }
          ... on StixDomainObject {
            created
            modified
          }
          ... on StixCoreRelationship {
            id
            entity_type
            parent_types
            created
            created_at
          }
        }
        to {
          ... on StixCoreObject {
            id
            entity_type
            representative {
              main
            }
            parent_types
            created_at
            updated_at
            objectLabel {
              id
              value
              color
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
            creators {
              id
              name
            }
          }
          ... on StixDomainObject {
            created
            modified
          }
          ... on StixCoreRelationship {
            id
            entity_type
            created
            created_at
            parent_types
          }
        }
      }
    }
  }
`;

export const entityStixCoreRelationshipsRelationshipsViewLinesQuery = graphql`
  query EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery(
    $search: String
    $count: Int!
    $cursor: ID
    $orderBy: StixCoreRelationshipsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
  ) {
    ...EntityStixCoreRelationshipsRelationshipsViewLines_data
    @arguments(
      search: $search
      count: $count
      cursor: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    )
  }
`;

const entityStixCoreRelationshipsRelationshipsViewLinesFragment = graphql`
  fragment EntityStixCoreRelationshipsRelationshipsViewLines_data on Query
  @argumentDefinitions(
    search: { type: "String" }
    count: { type: "Int", defaultValue: 25 }
    cursor: { type: "ID" }
    orderBy: { type: "StixCoreRelationshipsOrdering", defaultValue: relationship_type }
    orderMode: { type: "OrderingMode", defaultValue: asc }
    filters: { type: "FilterGroup" }
  )
  @refetchable(queryName: "EntityStixCoreRelationshipsRelationshipsViewLinesRefetchQuery") {
    stixCoreRelationships(
      search: $search
      first: $count
      after: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    ) @connection(key: "Pagination_stixCoreRelationships") {
      edges {
        node {
          id
          entity_type
          ...EntityStixCoreRelationshipsRelationshipsViewLine_node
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

interface EntityStixCoreRelationshipsRelationshipsViewProps {
  entityId: string;
  entityLink: string;
  defaultStartTime?: string;
  defaultStopTime?: string;
  stixCoreObjectTypes?: string[];
  relationshipTypes: string[];
  localStorage: PaginationLocalStorage<PaginationOptions>;
  currentView: string;
  allDirections?: boolean;
  isRelationReversed?: boolean;
  enableContextualView?: boolean;
  enableEntitiesView?: boolean;
  enableNestedView?: boolean;
  paddingRightButtonAdd?: number;
  role?: string;
  handleChangeView?: (viewMode: string) => void;
  allowCreation?: boolean;
  isCoverage?: boolean;
}

const EntityStixCoreRelationshipsRelationshipsView: FunctionComponent<EntityStixCoreRelationshipsRelationshipsViewProps> = ({
  entityId,
  entityLink,
  defaultStartTime,
  defaultStopTime,
  localStorage,
  relationshipTypes = [],
  stixCoreObjectTypes = [],
  role,
  isRelationReversed,
  allDirections = true,
  currentView,
  enableNestedView,
  enableContextualView,
  enableEntitiesView = true,
  paddingRightButtonAdd = null,
  handleChangeView,
  allowCreation = true,
  isCoverage = false,
}) => {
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
  const isObservables = isStixCyberObservables(stixCoreObjectTypes);
  const isRuntimeSort = platformModuleHelpers.isRuntimeFieldEnable() ?? false;

  const lineDisplay = useRelationshipLineDisplay({ entityId, entityLink, allDirections, isRelationReversed });
  const nameColumnKey = isObservables ? 'observable_value' : 'name';
  const nameColumn = lineDisplay.nameColumn(!!isObservables);
  const commonColumns: DataTableProps['dataColumns'] = {
    createdBy: { isSortable: isRuntimeSort },
    creator: { isSortable: isRuntimeSort },
    start_time: { label: 'Start time' },
    stop_time: { label: 'Stop time' },
  };
  const dataColumns: DataTableProps['dataColumns'] = isCoverage ? {
    [nameColumnKey]: { ...nameColumn, percentWidth: 30 },
    coverage_information: {
      id: 'coverage_information',
      label: 'Coverage',
      percentWidth: 15,
      isSortable: false,
      render: ({ coverage_information }: RelationshipLine) => (
        <SecurityCoverageScores coverage_information={coverage_information ?? null} variant="header" />
      ),
    },
    createdBy: { ...commonColumns.createdBy, percentWidth: 12 },
    creator: { ...commonColumns.creator, percentWidth: 12 },
    start_time: { ...commonColumns.start_time, percentWidth: 8 },
    stop_time: { ...commonColumns.stop_time, percentWidth: 8 },
    confidence: { percentWidth: 7 },
    objectMarking: { percentWidth: 8, isSortable: isRuntimeSort },
  } : {
    relationship_type: { ...lineDisplay.relationshipTypeColumn, percentWidth: 8 },
    entity_type: { ...lineDisplay.entityTypeColumn, percentWidth: 10 },
    [nameColumnKey]: { ...nameColumn, percentWidth: 24 },
    createdBy: { ...commonColumns.createdBy, percentWidth: 10 },
    creator: { ...commonColumns.creator, percentWidth: 10 },
    start_time: { ...commonColumns.start_time, percentWidth: 8 },
    stop_time: { ...commonColumns.stop_time, percentWidth: 8 },
    created_at: { percentWidth: 8 },
    confidence: { percentWidth: 6 },
    objectMarking: { percentWidth: 8, isSortable: isRuntimeSort },
  };

  // Filters due to screen context
  const userFilters = useRemoveIdAndIncorrectKeysFromFilterGroupObject(filters, ['stix-core-relationship']);
  const predefinedFilters = [{ key: 'relationship_type', values: relationshipTypes }];
  if (allDirections) {
    predefinedFilters.push({ key: 'fromOrToId', values: [entityId] });
    predefinedFilters.push({ key: 'elementWithTargetTypes', values: stixCoreObjectTypes });
  } else if (isRelationReversed) {
    predefinedFilters.push({ key: 'toId', values: [entityId] });
    if (role) predefinedFilters.push({ key: 'toRole', values: [role] });
    predefinedFilters.push({ key: 'fromTypes', values: stixCoreObjectTypes });
  } else {
    predefinedFilters.push({ key: 'fromId', values: [entityId] });
    if (role) predefinedFilters.push({ key: 'fromRole', values: [role] });
    predefinedFilters.push({ key: 'toTypes', values: stixCoreObjectTypes });
  }
  const contextFilters: FilterGroup = {
    mode: 'and',
    filters: predefinedFilters,
    filterGroups: userFilters && isFilterGroupNotEmpty(userFilters) ? [userFilters] : [],
  };

  const paginationOptions = {
    search: searchTerm,
    orderBy: (sortBy && (sortBy in dataColumns) && dataColumns[sortBy].isSortable !== false) ? sortBy : 'relationship_type',
    orderMode: orderAsc ? 'asc' : 'desc',
    filters: contextFilters,
  };
  const queryPaginationOptions = {
    count: pageSize ? Number.parseInt(pageSize, 10) : 25,
    ...paginationOptions,
  } as unknown as EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery$variables;

  const queryRef = useQueryLoading<EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery>(
    entityStixCoreRelationshipsRelationshipsViewLinesQuery,
    queryPaginationOptions,
  );
  const preloadedPaginationProps = {
    linesQuery: entityStixCoreRelationshipsRelationshipsViewLinesQuery,
    linesFragment: entityStixCoreRelationshipsRelationshipsViewLinesFragment,
    queryRef,
    nodePath: ['stixCoreRelationships', 'pageInfo', 'globalCount'],
    setNumberOfElements: storageHelpers.handleSetNumberOfElements,
  } as UsePreloadedPaginationFragment<EntityStixCoreRelationshipsRelationshipsViewLinesPaginationQuery>;

  const [reversedRelation, setReversedRelation] = useState(isRelationReversed);
  const handleReverseRelation = () => {
    setReversedRelation(!reversedRelation);
  };

  useInitCreateRelationshipContext({
    reversed: false,
    stixCoreObjectTypes: stixCoreObjectTypes.length
      ? stixCoreObjectTypes
      : ['Stix-Core-Object'],
    relationshipTypes,
    handleReverseRelation,
    connectionKey: 'Pagination_stixCoreRelationships',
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
  // An entity screen without the entities view still names this one "relationships".
  const switcherView = (!enableEntitiesView && finalView === 'entities') ? 'relationships' : finalView;

  const initialValues = {
    searchTerm: '',
    sortBy: 'relationship_type',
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
          resolvePath={(data: EntityStixCoreRelationshipsRelationshipsViewLines_data$data) => data.stixCoreRelationships?.edges?.map((n) => n?.node)}
          storageKey={localStorageKey}
          initialValues={initialValues}
          contextFilters={contextFilters}
          lineFragment={entityStixCoreRelationshipsRelationshipsViewLineFragment}
          preloadedPaginationProps={preloadedPaginationProps}
          entityTypes={['stix-core-relationship']}
          availableEntityTypes={relationshipTypes}
          availableRelationshipTypes={relationshipTypes}
          exportContext={isCoverage ? undefined : { entity_id: entityId, entity_type: 'stix-core-relationship' }}
          knowledgeEntityId={entityId}
          hideSearch={isCoverage}
          hideFilters={isCoverage}
          getComputeLink={lineDisplay.getComputeLink}
          icon={lineDisplay.icon}
          actions={lineDisplay.actions({ paginationOptions, isCoverage })}
          additionalHeaderToggleButtons={isCoverage ? [] : [
            <ViewSwitchingButtons
              key="view-switching-buttons"
              handleChangeView={(value) => value && changeView(value)}
              disableCards
              currentView={switcherView}
              enableEntitiesView={enableEntitiesView}
              enableNestedView={enableNestedView}
              enableContextualView={enableContextualView}
            />,
          ]}
        />
      )}

      {allowCreation && (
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
            paddingRight={paddingRightButtonAdd ?? 220}
            currentView={finalView}
            isCoverage={isCoverage}
          />
        </Security>
      )}
    </>
  );
};

export default EntityStixCoreRelationshipsRelationshipsView;
