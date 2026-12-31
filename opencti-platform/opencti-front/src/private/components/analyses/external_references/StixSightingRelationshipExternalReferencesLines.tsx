import React from 'react';
import { graphql, PreloadedQuery, usePaginationFragment, usePreloadedQuery } from 'react-relay';
import { FIVE_SECONDS } from '../../../../utils/Time';
import ExternalReferencesList from './ExternalReferencesList';
import { toShowMorePagination } from '../../../../utils/hooks/useShowMore';
import { StixSightingRelationshipExternalReferencesLinesQuery } from './__generated__/StixSightingRelationshipExternalReferencesLinesQuery.graphql';
import { StixSightingRelationshipExternalReferencesLinesPaginationQuery } from './__generated__/StixSightingRelationshipExternalReferencesLinesPaginationQuery.graphql';
import { StixSightingRelationshipExternalReferencesLines_data$key } from './__generated__/StixSightingRelationshipExternalReferencesLines_data.graphql';

export const stixSightingRelationshipExternalReferencesLinesQuery = graphql`
  query StixSightingRelationshipExternalReferencesLinesQuery($count: Int!, $cursor: ID, $id: String!, $search: String) {
    ...StixSightingRelationshipExternalReferencesLines_data
      @arguments(count: $count, cursor: $cursor, id: $id, search: $search)
  }
`;

const stixSightingRelationshipExternalReferencesLinesFragment = graphql`
  fragment StixSightingRelationshipExternalReferencesLines_data on Query
  @argumentDefinitions(
    count: { type: "Int", defaultValue: 7 }
    cursor: { type: "ID" }
    search: { type: "String" }
    id: { type: "String!" }
  )
  @refetchable(queryName: "StixSightingRelationshipExternalReferencesLinesPaginationQuery") {
    stixSightingRelationship(id: $id) {
      id
      externalReferences(first: $count, after: $cursor, search: $search)
        @connection(key: "Pagination_externalReferences", filters: []) {
        pageInfo {
          endCursor
          hasNextPage
          globalCount
        }
        edges {
          node {
            id
            ...ExternalReferenceLine_externalReference
          }
        }
      }
    }
  }
`;

interface StixSightingRelationshipExternalReferencesLinesProps {
  stixSightingRelationshipId: string;
  queryRef: PreloadedQuery<StixSightingRelationshipExternalReferencesLinesQuery>;
  // The term searched in the references, and the search of a new term
  search?: string;
  onSearch?: (term: string) => void;
}

const StixSightingRelationshipExternalReferencesLines = ({
  stixSightingRelationshipId,
  queryRef,
  search,
  onSearch,
}: StixSightingRelationshipExternalReferencesLinesProps) => {
  const queryData = usePreloadedQuery(stixSightingRelationshipExternalReferencesLinesQuery, queryRef);
  const relayPagination = usePaginationFragment<
    StixSightingRelationshipExternalReferencesLinesPaginationQuery,
    StixSightingRelationshipExternalReferencesLines_data$key
  >(stixSightingRelationshipExternalReferencesLinesFragment, queryData);
  const externalReferences = relayPagination.data.stixSightingRelationship?.externalReferences;
  return (
    <ExternalReferencesList
      objectId={stixSightingRelationshipId}
      edges={externalReferences?.edges ?? []}
      globalCount={externalReferences?.pageInfo.globalCount}
      pagination={toShowMorePagination(relayPagination)}
      search={search}
      onSearch={onSearch}
      pollInterval={FIVE_SECONDS}
    />
  );
};

export default StixSightingRelationshipExternalReferencesLines;
