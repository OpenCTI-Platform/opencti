import React from 'react';
import { graphql, PreloadedQuery, usePaginationFragment, usePreloadedQuery } from 'react-relay';
import { FIVE_SECONDS } from '../../../../utils/Time';
import ExternalReferencesList from './ExternalReferencesList';
import { toExternalReferencesPagination } from './useExternalReferencesShowMore';
import { StixCoreRelationshipExternalReferencesLinesQuery } from './__generated__/StixCoreRelationshipExternalReferencesLinesQuery.graphql';
import { StixCoreRelationshipExternalReferencesLinesPaginationQuery } from './__generated__/StixCoreRelationshipExternalReferencesLinesPaginationQuery.graphql';
import { StixCoreRelationshipExternalReferencesLines_data$key } from './__generated__/StixCoreRelationshipExternalReferencesLines_data.graphql';

export const stixCoreRelationshipExternalReferencesLinesQuery = graphql`
  query StixCoreRelationshipExternalReferencesLinesQuery($count: Int!, $cursor: ID, $id: String!) {
    ...StixCoreRelationshipExternalReferencesLines_data
      @arguments(count: $count, cursor: $cursor, id: $id)
  }
`;

const stixCoreRelationshipExternalReferencesLinesFragment = graphql`
  fragment StixCoreRelationshipExternalReferencesLines_data on Query
  @argumentDefinitions(
    count: { type: "Int", defaultValue: 7 }
    cursor: { type: "ID" }
    id: { type: "String!" }
  )
  @refetchable(queryName: "StixCoreRelationshipExternalReferencesLinesPaginationQuery") {
    stixCoreRelationship(id: $id) {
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

interface StixCoreRelationshipExternalReferencesLinesProps {
  stixCoreRelationshipId: string;
  queryRef: PreloadedQuery<StixCoreRelationshipExternalReferencesLinesQuery>;
}

const StixCoreRelationshipExternalReferencesLines = ({
  stixCoreRelationshipId,
  queryRef,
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
      pagination={toExternalReferencesPagination(relayPagination)}
      pollInterval={FIVE_SECONDS}
    />
  );
};

export default StixCoreRelationshipExternalReferencesLines;
