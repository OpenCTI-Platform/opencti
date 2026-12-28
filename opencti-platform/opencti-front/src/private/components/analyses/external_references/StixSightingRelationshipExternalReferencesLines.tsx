import React from 'react';
import { graphql, PreloadedQuery, usePaginationFragment, usePreloadedQuery } from 'react-relay';
import { FIVE_SECONDS } from '../../../../utils/Time';
import ExternalReferencesList from './ExternalReferencesList';
import { toExternalReferencesPagination } from './useExternalReferencesShowMore';
import { StixSightingRelationshipExternalReferencesLinesQuery } from './__generated__/StixSightingRelationshipExternalReferencesLinesQuery.graphql';
import { StixSightingRelationshipExternalReferencesLinesPaginationQuery } from './__generated__/StixSightingRelationshipExternalReferencesLinesPaginationQuery.graphql';
import { StixSightingRelationshipExternalReferencesLines_data$key } from './__generated__/StixSightingRelationshipExternalReferencesLines_data.graphql';

export const stixSightingRelationshipExternalReferencesLinesQuery = graphql`
  query StixSightingRelationshipExternalReferencesLinesQuery($count: Int!, $cursor: ID, $id: String!) {
    ...StixSightingRelationshipExternalReferencesLines_data
      @arguments(count: $count, cursor: $cursor, id: $id)
  }
`;

const stixSightingRelationshipExternalReferencesLinesFragment = graphql`
  fragment StixSightingRelationshipExternalReferencesLines_data on Query
  @argumentDefinitions(
    count: { type: "Int", defaultValue: 7 }
    cursor: { type: "ID" }
    id: { type: "String!" }
  )
  @refetchable(queryName: "StixSightingRelationshipExternalReferencesLinesPaginationQuery") {
    stixSightingRelationship(id: $id) {
      id
      externalReferences(first: $count, after: $cursor)
        @connection(key: "Pagination_externalReferences") {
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
}

const StixSightingRelationshipExternalReferencesLines = ({
  stixSightingRelationshipId,
  queryRef,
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
      pagination={toExternalReferencesPagination(relayPagination)}
      pollInterval={FIVE_SECONDS}
    />
  );
};

export default StixSightingRelationshipExternalReferencesLines;
