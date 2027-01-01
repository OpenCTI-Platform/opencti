import React, { useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import type { Subscription } from 'relay-runtime';
import IconButton from '@common/button/IconButton';
import { ExploreOutlined } from '@mui/icons-material';
import { useFormatter } from '../../../../components/i18n';
import { fetchQuery, handleError } from '../../../../relay/environment';
import { getMainRepresentative } from '../../../../utils/defaultRepresentatives';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { addFilter, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import useAuth from '../../../../utils/hooks/useAuth';
import useDraftContext from '../../../../utils/hooks/useDraftContext';
import useStartInvestigation from './useStartInvestigation';
import StartInvestigationDialog from './StartInvestigationDialog';
import {
  hasPostFilteredKey,
  hasUnknownEnds,
  investigationDefaultName,
  investigationEntityIds,
  investigationLinks,
  InvestigationSelectionElement,
  knowledgeRelationshipTypes,
} from './investigationFromSelection';
import type { KnownLink } from './InvestigationExpandDialogContent';
import type { StartInvestigationFromSelectionQuery } from './__generated__/StartInvestigationFromSelectionQuery.graphql';
import type { StartInvestigationFromSelectionLinksQuery } from './__generated__/StartInvestigationFromSelectionLinksQuery.graphql';

// The ids of every selected element, and the name of the first one only (the default name of the investigation)
const startInvestigationFromSelectionQuery = graphql`
  query StartInvestigationFromSelectionQuery($count: Int!, $search: String, $filters: FilterGroup, $entitiesOnly: Boolean!) {
    entities: stixCoreObjects(first: $count, search: $search, filters: $filters) @include(if: $entitiesOnly) {
      edges {
        node {
          id
        }
      }
    }
    firstEntity: stixCoreObjects(first: 1, search: $search, filters: $filters) @include(if: $entitiesOnly) {
      edges {
        node {
          representative {
            main
          }
        }
      }
    }
    elements: stixObjectOrStixRelationships(first: $count, search: $search, filters: $filters) @skip(if: $entitiesOnly) {
      edges {
        node {
          ... on StixCoreObject {
            id
          }
          ... on StixCoreRelationship {
            id
            entity_type
            from {
              ... on BasicObject {
                id
                entity_type
              }
              ... on BasicRelationship {
                id
                entity_type
              }
            }
            to {
              ... on BasicObject {
                id
                entity_type
              }
              ... on BasicRelationship {
                id
                entity_type
              }
            }
          }
          ... on StixSightingRelationship {
            id
            entity_type
            from {
              ... on BasicObject {
                id
                entity_type
              }
              ... on BasicRelationship {
                id
                entity_type
              }
            }
            to {
              ... on BasicObject {
                id
                entity_type
              }
              ... on BasicRelationship {
                id
                entity_type
              }
            }
          }
        }
      }
    }
    firstElement: stixObjectOrStixRelationships(first: 1, search: $search, filters: $filters) @skip(if: $entitiesOnly) {
      edges {
        node {
          ... on StixObject {
            representative {
              main
            }
          }
          ... on StixRelationship {
            representative {
              main
            }
          }
        }
      }
    }
  }
`;

const startInvestigationFromSelectionLinksQuery = graphql`
  query StartInvestigationFromSelectionLinksQuery($count: Int!, $after: ID, $filters: FilterGroup) {
    stixCoreRelationships(first: $count, after: $after, filters: $filters) {
      edges {
        node {
          id
          entity_type
          from {
            ... on BasicObject {
              id
              entity_type
            }
            ... on BasicRelationship {
              id
              entity_type
            }
          }
          to {
            ... on BasicObject {
              id
              entity_type
            }
            ... on BasicRelationship {
              id
              entity_type
            }
          }
        }
      }
      pageInfo {
        endCursor
        hasNextPage
      }
    }
  }
`;

// The platform's default page
const LINKS_PAGE_SIZE = 500;

interface StartInvestigationFromSelectionProps {
  selectedElements: Record<string, InvestigationSelectionElement>;
  deSelectedElements?: Record<string, unknown>;
  selectAll: boolean;
  numberOfSelectedElements: number;
  maxNumberOfElements: number;
  filters?: FilterGroup;
  search?: string;
  knowledgeEntityId?: string;
  disabled?: boolean;
}

const StartInvestigationFromSelection = ({
  selectedElements,
  deSelectedElements,
  selectAll,
  numberOfSelectedElements,
  maxNumberOfElements,
  filters,
  search,
  knowledgeEntityId,
  disabled = false,
}: StartInvestigationFromSelectionProps) => {
  const { t_i18n, smhd } = useFormatter();
  const draftContext = useDraftContext();
  const { schema } = useAuth();
  const { startInvestigation, creating } = useStartInvestigation();
  const [fetching, setFetching] = useState(false);
  const [pending, setPending] = useState<{ name: string; entityIds: string[]; neighborSourceIds: string[]; knownLinks: KnownLink[]; selectedCount: number } | null>(null);
  const [creationError, setCreationError] = useState<string>();
  const request = useRef<Subscription | null>(null);

  // Leaving the list while the selection or its links are fetched creates no investigation
  useEffect(() => () => request.current?.unsubscribe(), []);
  const tooManyElements = numberOfSelectedElements > maxNumberOfElements;

  let tooltip = t_i18n('Start an investigation');
  if (draftContext) {
    tooltip = t_i18n('Not available in draft');
  } else if (tooManyElements) {
    tooltip = t_i18n('An investigation can be started from {max} elements at most', { values: { max: maxNumberOfElements } });
  }

  // `firstElement` gives the default name: the selected element itself, or the first one fetched on select all
  const start = (elements: InvestigationSelectionElement[], firstElement: unknown, links: InvestigationSelectionElement[] = []) => {
    if (!startInvestigation || elements.length === 0) {
      return;
    }
    const fallbackName = t_i18n('entity_Investigation');
    const firstName = getMainRepresentative(firstElement, fallbackName) || fallbackName;
    setPending({
      selectedCount: elements.length,
      name: investigationDefaultName(firstName, elements.length, smhd(new Date())),
      entityIds: investigationEntityIds([...elements, ...links], knowledgeEntityId),
      // The neighbors of the selection, not those of the entity whose Knowledge tab it comes from
      neighborSourceIds: investigationEntityIds(elements).filter((id) => id !== knowledgeEntityId),
      knownLinks: investigationLinks([...elements, ...links]),
    });
  };

  const finish = () => {
    request.current = null;
    setFetching(false);
  };
  const fail = (error: Error) => {
    finish();
    handleError(error);
  };

  // On a Knowledge tab Entities view, the relationships between the tab's entity and the selection, of the types the tab lists
  const startWithLinks = (elements: InvestigationSelectionElement[], firstElement: unknown) => {
    const relationshipTypes = knowledgeRelationshipTypes(filters, knowledgeEntityId);
    if (!knowledgeEntityId || !relationshipTypes || elements.length === 0) {
      finish();
      start(elements, firstElement);
      return;
    }
    const linkFilters: FilterGroup = {
      mode: 'and',
      filters: [
        { key: 'fromOrToId', values: [knowledgeEntityId], operator: 'eq', mode: 'or' },
        { key: 'fromOrToId', values: elements.map(({ id }) => id), operator: 'eq', mode: 'or' },
        ...(relationshipTypes.length > 0 ? [{ key: 'relationship_type', values: relationshipTypes, operator: 'eq', mode: 'or' }] : []),
      ],
      filterGroups: [],
    };
    const links: InvestigationSelectionElement[] = [];
    const fetchLinks = (after?: string | null) => {
      fetchQuery<StartInvestigationFromSelectionLinksQuery>(startInvestigationFromSelectionLinksQuery, {
        count: LINKS_PAGE_SIZE,
        after,
        filters: normalizeFilterGroupForBackend(linkFilters),
      }).subscribe({
        start: (subscription) => {
          request.current = subscription;
        },
        next: (data) => {
          const page = data?.stixCoreRelationships;
          links.push(...(page?.edges ?? []).flatMap((edge) => (edge?.node?.id ? [edge.node] : [])));
          if (page?.pageInfo.hasNextPage && page.pageInfo.endCursor) {
            fetchLinks(page.pageInfo.endCursor);
            return;
          }
          finish();
          start(elements, firstElement, links);
        },
        error: fail,
      });
    };
    setFetching(true);
    fetchLinks();
  };

  const fetchElements = (
    variables: { count: number; search?: string; filters?: FilterGroup; entitiesOnly: boolean },
    onFetched: (elements: InvestigationSelectionElement[], firstElement: unknown) => void,
  ) => {
    setFetching(true);
    fetchQuery<StartInvestigationFromSelectionQuery>(startInvestigationFromSelectionQuery, {
      ...variables,
      filters: normalizeFilterGroupForBackend(variables.filters),
    }).subscribe({
      start: (subscription) => {
        request.current = subscription;
      },
      next: (data) => {
        const edges = (variables.entitiesOnly ? data?.entities?.edges : data?.elements?.edges) ?? [];
        // Elements other than entities, observables, relationships and sightings come back without an id
        const elements = edges
          .map((edge) => edge?.node)
          .filter((node): node is InvestigationSelectionElement => !!node?.id);
        const firstElement = variables.entitiesOnly ? data?.firstEntity?.edges?.[0]?.node : data?.firstElement?.edges?.[0]?.node;
        onFetched(elements, firstElement);
      },
      error: fail,
    });
  };

  const handleClick = () => {
    if (!selectAll) {
      const elements = Object.values(selectedElements);
      const relationshipTypes = schema.scrs.map(({ label }) => label);
      const incompleteIds = elements.filter((element) => hasUnknownEnds(element, relationshipTypes)).map(({ id }) => id);
      if (incompleteIds.length === 0) {
        startWithLinks(elements, elements[0]);
        return;
      }
      fetchElements({
        count: incompleteIds.length,
        filters: addFilter(undefined, 'internal_id', incompleteIds),
        entitiesOnly: false,
      }, (fetched) => {
        const complete = new Map(fetched.map((element) => [element.id, element]));
        startWithLinks(elements.map((element) => complete.get(element.id) ?? element), elements[0]);
      });
      return;
    }
    // The list's filters and search, without the deselected elements (as the tasks of the toolbar exclude them)
    const excludedIds = Object.keys(deSelectedElements ?? {});
    fetchElements({
      count: numberOfSelectedElements,
      search,
      filters: excludedIds.length > 0 ? addFilter(filters, 'internal_id', excludedIds, 'not_eq', 'and') : filters,
      // Same query as the list for these filters: the other one returns a single page, short of the entities the platform drops
      entitiesOnly: hasPostFilteredKey(filters),
    }, startWithLinks);
  };

  return (
    <>
      <IconButton
        tooltip={tooltip}
        aria-label={t_i18n('Start an investigation')}
        disabled={disabled || !startInvestigation || tooManyElements || numberOfSelectedElements === 0 || creating || fetching}
        onClick={handleClick}
        size="small"
      >
        <ExploreOutlined fontSize="small" />
      </IconButton>
      {pending && startInvestigation && (
        <StartInvestigationDialog
          defaultName={pending.name}
          creating={creating}
          error={creationError}
          neighborSourceIds={pending.neighborSourceIds}
          knownLinks={pending.knownLinks}
          selectedCount={pending.selectedCount}
          onAdd={(name, description, neighbors) => {
            setCreationError(undefined);
            startInvestigation(name, pending.entityIds, description, setCreationError, neighbors);
          }}
          onClose={() => {
            setPending(null);
            setCreationError(undefined);
          }}
        />
      )}
    </>
  );
};

export default StartInvestigationFromSelection;
