import { graphql } from 'react-relay';
import { fetchQuery } from '../../../relay/environment';
import { ObjectToParse } from './useGraphParser';
import { FilterGroup, graphExpansionRelationshipsQuery$data } from './__generated__/graphExpansionRelationshipsQuery.graphql';

export const graphExpansionRelationshipsQuery = graphql`
  query graphExpansionRelationshipsQuery($filters: FilterGroup, $first: Int, $after: ID) {
    stixRelationships(
      filters: $filters
      first: $first
      after: $after
    ) {
      pageInfo {
        endCursor
        hasNextPage
        globalCount
      }
      edges {
        node {
          id
          entity_type
          parent_types
          is_inferred
          ... on StixRefRelationship {
            created_at
          }
          ... on StixCoreRelationship {
            start_time
            stop_time
            confidence
            relationship_type
            created
            created_at
            createdBy {
              ... on Identity {
                id
                name
                entity_type
              }
            }
            objectMarking {
              id
              definition_type
              definition
              x_opencti_order
              x_opencti_color
            }
          }
          ... on StixSightingRelationship {
            first_seen
            last_seen
            created_at
            createdBy {
              ... on Identity {
                id
                name
                entity_type
              }
            }
            objectMarking {
              id
              definition_type
              definition
              x_opencti_order
              x_opencti_color
            }
          }
          ... on StixRefRelationship {
            start_time
            stop_time
            relationship_type
            created_at
          }
          from {
            ...graphNodeFragment_node @relay(mask: false)
            ... on BasicRelationship {
              id
              entity_type
              parent_types
            }
            ... on StixCoreRelationship {
              relationship_type
              start_time
              stop_time
              confidence
              created
              from {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
              to {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
              created_at
              createdBy {
                ... on Identity {
                  id
                  name
                  entity_type
                }
              }
              objectMarking {
                id
                definition_type
                definition
                x_opencti_order
                x_opencti_color
              }
            }
          }
          to {
            ...graphNodeFragment_node @relay(mask: false)
            ... on BasicRelationship {
              id
              entity_type
              parent_types
            }
            ... on StixCoreRelationship {
              relationship_type
              start_time
              stop_time
              confidence
              created
              from {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
              to {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
              created_at
              createdBy {
                ... on Identity {
                  id
                  name
                  entity_type
                }
              }
              objectMarking {
                id
                definition_type
                definition
                x_opencti_order
                x_opencti_color
              }
            }
          }
        }
      }
    }
  }
`;

// Entities per request: few requests, and a small filter for the search engine.
export const EXPANSION_BATCH_SIZE = 50;
// The platform's default page.
export const EXPANSION_PAGE_SIZE = 500;
// Beyond this, the graph becomes hard to read and slow to draw.
export const EXPANSION_MAX_ELEMENTS = 5000;

const expansionFilterGroup = (
  ids: string[],
  entityTypes: string[],
  relationshipTypes: string[],
): FilterGroup => ({
  mode: 'or',
  filterGroups: [
    {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['fromId'], values: ids },
        { key: ['toTypes'], values: entityTypes },
        { key: ['relationship_type'], values: relationshipTypes },
      ],
    },
    {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['toId'], values: ids },
        { key: ['fromTypes'], values: entityTypes },
        { key: ['relationship_type'], values: relationshipTypes },
      ],
    },
  ],
  filters: [],
});

type ExpansionRelationship = NonNullable<NonNullable<NonNullable<
  graphExpansionRelationshipsQuery$data['stixRelationships']
>['edges']>[number]>['node'];

// Every page in turn, until onPage returns false; fractionDone goes from 0 to 1.
export const fetchRelationshipPages = async (
  filters: FilterGroup,
  onPage: (relationships: ExpansionRelationship[], fractionDone: number) => boolean,
  signal?: AbortSignal,
) => {
  let after: string | null | undefined;
  let read = 0;
  do {
    signal?.throwIfAborted();
    const { stixRelationships } = (await fetchQuery(
      graphExpansionRelationshipsQuery,
      { filters, first: EXPANSION_PAGE_SIZE, after },
    ).toPromise()) as graphExpansionRelationshipsQuery$data;
    signal?.throwIfAborted();

    const relationships = (stixRelationships?.edges ?? []).flatMap((edge) => (edge?.node ? [edge.node] : []));
    read += relationships.length;
    const pageInfo = stixRelationships?.pageInfo;
    after = pageInfo?.hasNextPage ? pageInfo.endCursor : null;
    let fractionDone = 1;
    if (after) {
      fractionDone = pageInfo?.globalCount ? Math.min(read / pageInfo.globalCount, 1) : 0;
    }
    if (!onPage(relationships, fractionDone)) {
      return;
    }
  } while (after);
};

export interface FetchNeighborsOptions {
  sourceIds: string[];
  entityTypes: string[];
  relationshipTypes: string[];
  knownIds: string[];
  // How far along the expansion is, in percent.
  onProgress?: (percent: number) => void;
  signal?: AbortSignal;
}

export interface FetchNeighborsResult {
  elements: ObjectToParse[];
  // Some neighbors were left out, beyond EXPANSION_MAX_ELEMENTS.
  truncated: boolean;
}

// A batch of elements per request, every page of each.
export const fetchNeighbors = async ({
  sourceIds,
  entityTypes,
  relationshipTypes,
  knownIds,
  onProgress,
  signal,
}: FetchNeighborsOptions): Promise<FetchNeighborsResult> => {
  const sources = new Set(sourceIds);
  const known = new Set(knownIds);
  const elements = new Map<string, ObjectToParse>();
  let truncated = false;

  // Returns false once the limit is reached.
  const addNeighbors = (relationships: ExpansionRelationship[]) => {
    for (const relationship of relationships) {
      const neighbor = sources.has(relationship.from?.id ?? '') ? relationship.to : relationship.from;
      // A relationship and its neighbor fit under the limit together, or not at all.
      const newElements = [relationship, neighbor].filter((element) => (
        !!element?.id && !known.has(element.id) && !elements.has(element.id)
      )) as unknown as ObjectToParse[];
      if (elements.size + newElements.length > EXPANSION_MAX_ELEMENTS) {
        truncated = true;
        return false;
      }
      newElements.forEach((element) => elements.set(element.id, element));
    }
    return true;
  };

  const batchCount = Math.ceil(sourceIds.length / EXPANSION_BATCH_SIZE);
  for (let batchIndex = 0; batchIndex < batchCount && !truncated; batchIndex += 1) {
    const batch = sourceIds.slice(batchIndex * EXPANSION_BATCH_SIZE, (batchIndex + 1) * EXPANSION_BATCH_SIZE);
    await fetchRelationshipPages(
      expansionFilterGroup(batch, entityTypes, relationshipTypes),
      (relationships, fractionDone) => {
        if (!addNeighbors(relationships)) {
          return false;
        }
        onProgress?.(((batchIndex + fractionDone) * 100) / batchCount);
        return true;
      },
      signal,
    );
  }
  return { elements: [...elements.values()], truncated };
};
