import React from 'react';
import {
  StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node$data,
} from '@components/events/stix_sighting_relationships/__generated__/StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node.graphql';
import {
  StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery,
  StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery$variables,
} from '@components/events/stix_sighting_relationships/__generated__/StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery.graphql';
import {
  StixSightingRelationshipCreationFromEntityStixDomainObjectsLines_data$data,
} from '@components/events/stix_sighting_relationships/__generated__/StixSightingRelationshipCreationFromEntityStixDomainObjectsLines_data.graphql';
import { graphql } from 'react-relay';
import DataTable from '../../../../components/dataGrid/DataTable';
import { usePaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { emptyFilterGroup, useBuildEntityTypeBasedFilterContext } from '../../../../utils/filters/filtersUtils';
import ItemIcon from '../../../../components/ItemIcon';
import { UsePreloadedPaginationFragment } from '../../../../utils/hooks/usePreloadedPaginationFragment';

const LOCAL_STORAGE_KEY = 'stixSightingRelationshipCreationFromEntity';

export const stixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery = graphql`
  query StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery(
    $search: String
    $types: [String]
    $count: Int!
    $cursor: ID
    $orderBy: StixCoreObjectsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
  ) {
    ...StixSightingRelationshipCreationFromEntityStixDomainObjectsLines_data
      @arguments(
        search: $search
        types: $types
        count: $count
        cursor: $cursor
        orderBy: $orderBy
        orderMode: $orderMode
        filters: $filters
      )
  }
`;

export const stixSightingRelationshipCreationFromEntityStixDomainObjectsLinesFragment = graphql`
  fragment StixSightingRelationshipCreationFromEntityStixDomainObjectsLines_data on Query
  @argumentDefinitions(
    search: { type: "String" }
    types: { type: "[String]" }
    count: { type: "Int", defaultValue: 25 }
    cursor: { type: "ID" }
    orderBy: { type: "StixCoreObjectsOrdering", defaultValue: created_at }
    orderMode: { type: "OrderingMode", defaultValue: desc }
    filters: { type: "FilterGroup" }
  ) @refetchable(queryName: "StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesRefetchQuery") {
    stixCoreObjects(
      search: $search
      types: $types
      first: $count
      after: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    ) @connection(key: "Pagination_stixCoreObjects") {
      edges {
        node {
          id
          entity_type
          parent_types
          ...StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node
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

export const stixSightingRelationshipCreationFromEntityStixDomainObjectsLineFragment = graphql`
  fragment StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node on StixCoreObject {
    id
    entity_type
    parent_types
    representative {
      main
    }
    ... on AttackPattern { 
      name 
      description 
      }
    ... on Campaign { 
      name 
      description 
      }
    ... on CourseOfAction { 
      name
      description 
    }
    ... on Individual { 
      name 
      description 
    }
    ... on Organization { 
      name 
      description 
    }
    ... on Sector { 
      name 
      description 
    }
    ... on System { 
      name 
      description 
    }
    ... on SecurityPlatform { 
      name 
      description 
    }
    ... on Indicator { 
      name 
      description 
    }
    ... on Infrastructure { 
      name 
      description 
    }
    ... on IntrusionSet { 
      name 
      description 
    }
    ... on Position { 
      name 
      description 
    }
    ... on City { 
      name 
      description 
    }
    ... on AdministrativeArea { 
      name 
      description 
    }
    ... on Country { 
      name 
      description 
    }
    ... on Region { 
      name 
      description 
    }
    ... on Malware { 
      name 
      description 
    }
    ... on ThreatActor { 
      name 
      description 
    }
    ... on Tool { 
      name 
      description 
    }
    ... on Vulnerability { 
      name 
      description 
    }
    ... on Incident { 
      name 
      description 
    }
    ... on StixCyberObservable {
      observable_value
    }
  }
`;

interface StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesProps {
  handleSelect: (entity: StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node$data) => void;
  search?: string;
  stixCoreObjectTypes: string[];
  entityId: string;
  rootRef?: HTMLDivElement;
}

const StixSightingRelationshipCreationFromEntityStixDomainObjectsLines = ({
  handleSelect,
  search,
  stixCoreObjectTypes,
  entityId,
  rootRef,
}: StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesProps) => {
  const storageKey = `${LOCAL_STORAGE_KEY}-${entityId ?? 'unknown'}-${stixCoreObjectTypes.join('-')}`;
  const initialValues = {
    filters: emptyFilterGroup,
    searchTerm: '',
    sortBy: 'created_at',
    orderAsc: false,
    openExports: false,
  };
  const { viewStorage, helpers } = usePaginationLocalStorage<StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery$variables>(
    storageKey,
    initialValues,
    true,
  );
  const contextFilters = useBuildEntityTypeBasedFilterContext(
    stixCoreObjectTypes,
    viewStorage.filters,
  );
  const queryRef = useQueryLoading<StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery>(
    stixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery,
    {
      search: search ?? viewStorage.searchTerm,
      types: stixCoreObjectTypes,
      count: 25,
      orderBy: viewStorage.sortBy,
      orderMode: viewStorage.orderAsc ? 'asc' : 'desc',
      filters: contextFilters,
    } as unknown as StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery$variables,
  );

  if (!queryRef) return null;

  const preloadedPaginationProps = {
    linesQuery: stixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery,
    linesFragment: stixSightingRelationshipCreationFromEntityStixDomainObjectsLinesFragment,
    queryRef,
    nodePath: ['stixCoreObjects', 'pageInfo', 'globalCount'],
    setNumberOfElements: helpers.handleSetNumberOfElements,
  } as UsePreloadedPaginationFragment<StixSightingRelationshipCreationFromEntityStixDomainObjectsLinesQuery>;

  return (
    <DataTable
      dataColumns={{
        name: {
          label: 'Name',
          percentWidth: 100,
          isSortable: false,
          render: (row: StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node$data) => (
            <span style={{ color: 'var(--text-default)', fontSize: 14, fontWeight: 500 }}>
              {row.representative?.main}
            </span>
          ),
        },
      }}
      resolvePath={(data: StixSightingRelationshipCreationFromEntityStixDomainObjectsLines_data$data) => data.stixCoreObjects?.edges?.map((edge) => edge?.node)}
      storageKey={storageKey}
      initialValues={initialValues}
      contextFilters={contextFilters}
      preloadedPaginationProps={preloadedPaginationProps}
      lineFragment={stixSightingRelationshipCreationFromEntityStixDomainObjectsLineFragment}
      entityTypes={stixCoreObjectTypes}
      availableEntityTypes={stixCoreObjectTypes}
      rootRef={rootRef}
      disableNavigation
      disableLineSelection
      disableColumnMenu
      hideSavedFilters
      onLineClick={handleSelect}
      icon={(row: StixSightingRelationshipCreationFromEntityStixDomainObjectsLine_node$data) => (
        <span style={{ display: 'flex', marginLeft: 8, transform: 'scale(1.15)' }}>
          <ItemIcon type={row.entity_type} />
        </span>
      )}
    />
  );
};

export default StixSightingRelationshipCreationFromEntityStixDomainObjectsLines;
