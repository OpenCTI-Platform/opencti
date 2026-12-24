import { useEffect, useMemo, useRef } from 'react';
import { graphql } from 'react-relay';
import { fetchQuery, MESSAGING$ } from '../../../../../relay/environment';
import { useFormatter } from '../../../../../components/i18n';
import { useGraphContext } from '../../../../../components/graph/GraphContext';
import useGraphInteractions from '../../../../../components/graph/utils/useGraphInteractions';
import { ObjectToParse } from '../../../../../components/graph/utils/useGraphParser';
import { InvestigationEnrichmentWork } from './investigation-enrichment.types';
import { isRelationship, selectExpandIds } from './investigation-enrichment.utils';
import { FilterGroup, useInvestigationEnrichmentExpandTouchedElementsQuery$data } from './__generated__/useInvestigationEnrichmentExpandTouchedElementsQuery.graphql';
import { EXPANSION_MAX_ELEMENTS, fetchRelationshipPages } from '../../../../../components/graph/utils/graphExpansion';

// The touched elements of works, with what the graph needs to draw them (see graphNodeFragment).
// Fetched only on expand: the list of works is polled and only needs ids and types.
const touchedElementsQuery = graphql`
  query useInvestigationEnrichmentExpandTouchedElementsQuery(
    $id: String!
    $first: Int
    $entityIds: [String!]
    $filters: FilterGroup
  ) {
    workspace(id: $id) {
      enrichmentWorks(first: $first, entityIds: $entityIds, filters: $filters) {
        edges {
          node {
            touchedElements(first: 1000) {
              ...graphNodeFragment_node @relay(mask: false)
              ... on StixRelationship {
                id
                entity_type
                parent_types
                is_inferred
                ... on StixCoreRelationship {
                  relationship_type
                  start_time
                  stop_time
                  confidence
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
                  relationship_type
                  start_time
                  stop_time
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
                  }
                }
              }
            }
          }
        }
      }
    }
  }
`;

/**
 * Filters the relationships between one of the enriched entities and one of the entities to add,
 * in either direction, of the given types; like the expand of the graph, no type means any type.
 */
const linkingFilterGroup = (
  sourceIds: string[],
  entityIds: string[],
  relationshipTypes: string[],
): FilterGroup => ({
  mode: 'or',
  filterGroups: [
    {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['fromId'], values: sourceIds },
        { key: ['toId'], values: entityIds },
        { key: ['relationship_type'], values: relationshipTypes },
      ],
    },
    {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['toId'], values: sourceIds },
        { key: ['fromId'], values: entityIds },
        { key: ['relationship_type'], values: relationshipTypes },
      ],
    },
  ],
  filters: [],
});

/**
 * The relationships between the enriched entities and the entities to add, with what the graph
 * needs to draw them, from the same query as the expand of the graph.
 */
const fetchLinkingRelationships = async (
  sourceIds: string[],
  entityIds: string[],
  relationshipTypes: string[],
  signal: AbortSignal,
): Promise<{ relationships: ObjectToParse[]; truncated: boolean }> => {
  const relationships: ObjectToParse[] = [];
  let truncated = false;
  if (sourceIds.length > 0 && entityIds.length > 0) {
    await fetchRelationshipPages(linkingFilterGroup(sourceIds, entityIds, relationshipTypes), (page) => {
      const fresh = page as unknown as ObjectToParse[];
      // The limit of the expand of the graph: stops at the first relationship left out.
      if (relationships.length + fresh.length > EXPANSION_MAX_ELEMENTS) {
        relationships.push(...fresh.slice(0, EXPANSION_MAX_ELEMENTS - relationships.length));
        truncated = true;
        return false;
      }
      relationships.push(...fresh);
      return true;
    }, signal);
  }
  return { relationships, truncated };
};

export interface ExpandTypes {
  entityTypes?: string[];
  relationshipTypes?: string[];
}

const useInvestigationEnrichmentExpand = (
  investigationId: string,
  onExpand?: (newObjects: ObjectToParse[], signal?: AbortSignal) => Promise<void>,
) => {
  const { t_i18n } = useFormatter();
  const { rawObjects } = useGraphContext();
  const { setLinearProgress } = useGraphInteractions();
  const graphIds = useMemo(() => new Set(rawObjects.map((o) => o.id)), [rawObjects]);
  const running = useRef(new Set<AbortController>());

  // Leaving the graph stops its expansions: nothing gets added to a graph the user left.
  useEffect(() => {
    const controllers = running.current;
    return () => controllers.forEach((controller) => controller.abort());
  }, []);

  /**
   * Adds to the graph the touched entities of the given types with their relationships
   * to the enriched entities, and the touched relationships of the given types with their
   * ends, for all the works at once.
   */
  const expandWorks = async (
    works: InvestigationEnrichmentWork[],
    {
      entityTypes,
      relationshipTypes,
    }: ExpandTypes = {},
  ) => {
    const sourceIds = [...new Set(works.flatMap((work) => (work.eventSource?.id ? [work.eventSource.id] : [])))];
    if (sourceIds.length === 0) {
      return;
    }

    const controller = new AbortController();
    running.current.add(controller);
    const { signal } = controller;
    setLinearProgress(true);
    try {
      const { workspace } = (await fetchQuery(
        touchedElementsQuery,
        {
          id: investigationId,
          first: works.length,
          entityIds: sourceIds,
          filters: {
            mode: 'and',
            filters: [{ key: 'ids', values: works.map((work) => work.id) }],
            filterGroups: [],
          },
        },
      ).toPromise()) as useInvestigationEnrichmentExpandTouchedElementsQuery$data;
      signal.throwIfAborted();

      const touchedElements = (workspace?.enrichmentWorks?.edges ?? [])
        .flatMap((edge) => edge?.node.touchedElements ?? [])
        .flatMap((element) => (element?.id ? [element] : []));

      // Ends of relationships first, so that a touched element replaces the end it also is.
      const objects = new Map<string, ObjectToParse>();
      touchedElements.forEach((element) => {
        [element.from, element.to].forEach((end) => {
          if (end?.id) {
            objects.set(end.id, end as unknown as ObjectToParse);
          }
        });
      });
      touchedElements.forEach((element) => {
        objects.set(element.id!, element as unknown as ObjectToParse);
      });

      const elements = touchedElements.map((element) => ({
        id: element.id!,
        entity_type: element.entity_type ?? '',
        fromId: element.from?.id,
        toId: element.to?.id,
      }));
      const allTypes = elements.map((element) => element.entity_type);
      const ids = selectExpandIds(
        elements,
        graphIds,
        entityTypes ?? allTypes,
        relationshipTypes ?? allTypes,
      );

      // Like the expand of the graph, the entities come with their relationships to the enriched entities.
      const idsToAdd = new Set(ids);
      const entityIds = elements
        .filter((element) => !isRelationship(element) && idsToAdd.has(element.id))
        .map((element) => element.id);
      // Adding all keeps every relationship, whatever its type.
      const { relationships: linkingRelationships, truncated } = await fetchLinkingRelationships(
        sourceIds.filter((id) => graphIds.has(id)),
        entityIds,
        relationshipTypes ?? [],
        signal,
      );
      linkingRelationships.forEach((relationship) => {
        if (!graphIds.has(relationship.id) && !idsToAdd.has(relationship.id)) {
          idsToAdd.add(relationship.id);
          objects.set(relationship.id, relationship);
        }
      });

      await onExpand?.([...idsToAdd].flatMap((id) => {
        const object = objects.get(id);
        return object ? [object] : [];
      }), signal);
      if (truncated) {
        MESSAGING$.notifyWarning(t_i18n(
          'Neighbors added up to the limit of {limit, number} elements: select fewer entities or types to see the others',
          { values: { limit: EXPANSION_MAX_ELEMENTS } },
        ));
      }
    } finally {
      running.current.delete(controller);
      if (!signal.aborted) {
        setLinearProgress(false);
      }
    }
  };

  return {
    graphIds,
    expandWorks,
  };
};

export default useInvestigationEnrichmentExpand;
