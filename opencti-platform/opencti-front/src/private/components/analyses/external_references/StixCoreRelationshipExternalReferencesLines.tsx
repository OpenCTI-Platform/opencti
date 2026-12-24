import React from 'react';
import { graphql, PreloadedQuery, usePaginationFragment, usePreloadedQuery } from 'react-relay';
import { FIVE_SECONDS } from '../../../../utils/Time';
import ExternalReferencesList from './ExternalReferencesList';
import { toShowMorePagination } from '../../../../utils/hooks/useShowMore';
import { StixCoreRelationshipExternalReferencesLinesQuery } from './__generated__/StixCoreRelationshipExternalReferencesLinesQuery.graphql';
import { StixCoreRelationshipExternalReferencesLinesPaginationQuery } from './__generated__/StixCoreRelationshipExternalReferencesLinesPaginationQuery.graphql';
import { StixCoreRelationshipExternalReferencesLines_data$key } from './__generated__/StixCoreRelationshipExternalReferencesLines_data.graphql';

export const stixCoreRelationshipExternalReferencesLinesQuery = graphql`
  query StixCoreRelationshipExternalReferencesLinesQuery($count: Int!, $cursor: ID, $id: String!, $search: String) {
    ...StixCoreRelationshipExternalReferencesLines_data
      @arguments(count: $count, cursor: $cursor, id: $id, search: $search)
  }
`;

const stixCoreRelationshipExternalReferencesLinesFragment = graphql`
  fragment StixCoreRelationshipExternalReferencesLines_data on Query
  @argumentDefinitions(
    count: { type: "Int", defaultValue: 7 }
    cursor: { type: "ID" }
    search: { type: "String" }
    id: { type: "String!" }
  )
  @refetchable(queryName: "StixCoreRelationshipExternalReferencesLinesPaginationQuery") {
    stixCoreRelationship(id: $id) {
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

interface StixCoreRelationshipExternalReferencesLinesProps {
  stixCoreRelationshipId: string;
  queryRef: PreloadedQuery<StixCoreRelationshipExternalReferencesLinesQuery>;
  // The term searched in the references, and the search of a new term
  search?: string;
  onSearch?: (term: string) => void;
}

const StixCoreRelationshipExternalReferencesLines = ({
  stixCoreRelationshipId,
  queryRef,
  search,
  onSearch,
}: StixCoreRelationshipExternalReferencesLinesProps) => {
  const queryData = usePreloadedQuery(stixCoreRelationshipExternalReferencesLinesQuery, queryRef);
  const relayPagination = usePaginationFragment<
    StixCoreRelationshipExternalReferencesLinesPaginationQuery,
    StixCoreRelationshipExternalReferencesLines_data$key
  >(stixCoreRelationshipExternalReferencesLinesFragment, queryData);
  const externalReferences = relayPagination.data.stixCoreRelationship?.externalReferences;
  return (
    <ExternalReferencesList
      objectId={stixCoreRelationshipId}
      edges={externalReferences?.edges ?? []}
      globalCount={externalReferences?.pageInfo.globalCount}
      pagination={toShowMorePagination(relayPagination)}
      search={search}
      onSearch={onSearch}
      pollInterval={FIVE_SECONDS}
    />
  );
};

export default StixCoreRelationshipExternalReferencesLines;
