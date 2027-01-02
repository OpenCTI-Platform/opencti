import { graphql } from 'react-relay';

// Requests of the command palette, the history and the results page.

export const searchNode = graphql`
  fragment globalSearchQueries_node on StixCoreObject @relay(mask: false) {
    id
    entity_type
    is_inferred
    created_at
    updated_at
    representative {
      main
      secondary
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
    createdBy {
      id
      name
    }
    ... on StixDomainObject {
      confidence
    }
    ... on IntrusionSet {
      aliases
    }
    ... on ThreatActor {
      aliases
    }
    ... on Malware {
      aliases
    }
    ... on Campaign {
      aliases
    }
    ... on Indicator {
      x_opencti_score
      valid_until
      pattern_type
    }
    ... on Report {
      published
    }
  }
`;

export const searchQuery = graphql`
  query globalSearchQueriesSearchQuery($search: String, $types: [String], $first: Int!, $after: ID, $orderBy: StixCoreObjectsOrdering, $orderMode: OrderingMode) {
    globalSearch(search: $search, types: $types, first: $first, after: $after, orderBy: $orderBy, orderMode: $orderMode) {
      edges {
        node {
          ...globalSearchQueries_node @relay(mask: false)
        }
      }
      pageInfo {
        globalCount
        endCursor
        hasNextPage
      }
    }
  }
`;

export const searchCountsQuery = graphql`
  query globalSearchQueriesSearchCountsQuery($search: String) {
    stixCoreObjectsDistribution(field: "entity_type", operation: count, limit: 50, types: ["Stix-Core-Object"], search: $search) {
      label
      value
    }
  }
`;

/**
 * Suggestions while typing. `stixCoreObjects`, not `globalSearch`: the latter writes a "search" entry in the activity log,
 * here for every pause in the typing. The results page, a search somebody asked for, keeps `globalSearch`.
 */
export const suggestionsQuery = graphql`
  query globalSearchQueriesSuggestionsQuery($search: String, $types: [String], $orderBy: StixCoreObjectsOrdering) {
    stixCoreObjects(search: $search, types: $types, first: 8, orderBy: $orderBy, orderMode: desc) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

/** Name of the entity on screen, for the history and the context of the palette. */
export const entityQuery = graphql`
  query globalSearchQueriesEntityQuery($id: String!) {
    stixCoreObject(id: $id) {
      id
      entity_type
      representative {
        main
      }
    }
  }
`;

/** Names of the visited entities: only those the user can still see come back. */
export const visitedQuery = graphql`
  query globalSearchQueriesVisitedQuery($filters: FilterGroup) {
    stixCoreObjects(first: 40, filters: $filters) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

/** Where the entity on screen leads and what can enrich it. Only asked for once the palette is open. */
export const pivotQuery = graphql`
  query globalSearchQueriesPivotQuery($id: String!) {
    stixCoreObject(id: $id) {
      connectors(onlyAlive: true) {
        id
      }
    }
    outgoing: stixCoreRelationshipsDistribution(fromId: [$id], field: "relationship_type", operation: count, limit: 30, relationship_type: ["stix-core-relationship"], isTo: false) {
      label
      value
    }
    incoming: stixCoreRelationshipsDistribution(toId: [$id], field: "relationship_type", operation: count, limit: 30, relationship_type: ["stix-core-relationship"], isTo: false) {
      label
      value
    }
  }
`;

export const relationsQuery = graphql`
  query globalSearchQueriesRelationsQuery($fromOrToId: [String], $fromId: [String], $toId: [String], $relationshipType: [String], $first: Int!) {
    stixCoreRelationships(
      fromOrToId: $fromOrToId
      fromId: $fromId
      toId: $toId
      relationship_type: $relationshipType
      first: $first
      orderBy: created_at
      orderMode: desc
    ) {
      edges {
        node {
          id
          relationship_type
          is_inferred
          x_opencti_inferences {
            rule {
              id
              name
              description
            }
          }
          from {
            ... on StixCoreObject {
              id
              entity_type
              representative {
                main
              }
            }
          }
          to {
            ... on StixCoreObject {
              id
              entity_type
              representative {
                main
              }
            }
          }
        }
      }
      pageInfo {
        globalCount
      }
    }
  }
`;

export const labelsQuery = graphql`
  query globalSearchQueriesLabelsQuery($search: String) {
    labels(first: 20, search: $search) {
      edges {
        node {
          id
          value
          color
        }
      }
    }
  }
`;

export const reportsQuery = graphql`
  query globalSearchQueriesReportsQuery {
    reports(first: 50, orderBy: published, orderMode: desc) {
      edges {
        node {
          id
          name
          published
        }
      }
    }
  }
`;

export const bookmarksQuery = graphql`
  query globalSearchQueriesBookmarksQuery {
    bookmarks(first: 30) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

export const stixQuery = graphql`
  query globalSearchQueriesStixQuery($id: String!) {
    stixCoreObject(id: $id) {
      toStix
    }
  }
`;

export const containerObjectAdd = graphql`
  mutation globalSearchQueriesContainerObjectAddMutation($id: ID!, $toId: StixRef!) {
    containerEdit(id: $id) {
      relationAdd(input: { toId: $toId, relationship_type: "object" }) {
        id
      }
    }
  }
`;

export const bookmarkAdd = graphql`
  mutation globalSearchQueriesBookmarkAddMutation($id: ID!, $type: String!) {
    bookmarkAdd(id: $id, type: $type) {
      id
    }
  }
`;

export const bookmarkDelete = graphql`
  mutation globalSearchQueriesBookmarkDeleteMutation($id: ID!) {
    bookmarkDelete(id: $id)
  }
`;

export const reportAdd = graphql`
  mutation globalSearchQueriesReportAddMutation($input: ReportAddInput!) {
    reportAdd(input: $input) {
      id
    }
  }
`;

export const caseAdd = graphql`
  mutation globalSearchQueriesCaseAddMutation($input: CaseIncidentAddInput!) {
    caseIncidentAdd(input: $input) {
      id
    }
  }
`;

export const workspaceAdd = graphql`
  mutation globalSearchQueriesWorkspaceAddMutation($input: WorkspaceAddInput!) {
    workspaceAdd(input: $input) {
      id
    }
  }
`;

export const enrichMutation = graphql`
  mutation globalSearchQueriesEnrichMutation($id: ID!, $connectorIds: [ID!]!) {
    stixCoreObjectEdit(id: $id) {
      askEnrichments(connectorIds: $connectorIds) {
        id
      }
    }
  }
`;
