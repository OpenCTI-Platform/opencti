import React, { useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { Alert, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Loader, { LoaderVariant } from '../../../../../components/Loader';
import { useFormatter } from '../../../../../components/i18n';
import { fetchQuery } from '../../../../../relay/environment';
import { relationGroupAfter, relationGroupBefore, type TypeChangePreviewRelationGroupData } from './typeChangePreviewUtils';
import { TypeChangePreviewRelationsQuery, TypeChangePreviewRelationsQuery$data } from './__generated__/TypeChangePreviewRelationsQuery.graphql';

// The relations behind each group of the preview, loaded only when the user asks for them. Each group is its own paginated
// query: "Show more" reads the next page of that group, without computing the preview again.

export const RELATIONS_PER_GROUP = 50;
const RELATIONS_TIMEOUT = 30000;

const relationsQuery = graphql`
  query TypeChangePreviewRelationsQuery(
    $id: String!
    $relationshipType: String!
    $side: TypeChangePreviewSide!
    $otherType: String!
    $otherId: String
    $excludedId: String
    $first: Int!
    $after: ID
  ) {
    stixDomainObjectChangeTypePreviewRelations(
      id: $id
      relationshipType: $relationshipType
      side: $side
      otherType: $otherType
      otherId: $otherId
      excludedId: $excludedId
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
          from {
            ... on StixCoreObject {
              id
              representative {
                main
              }
            }
          }
          to {
            ... on StixCoreObject {
              id
              representative {
                main
              }
            }
          }
        }
      }
    }
  }
`;

type Connection = NonNullable<TypeChangePreviewRelationsQuery$data['stixDomainObjectChangeTypePreviewRelations']>;
type Edge = NonNullable<Connection['edges']>[number];

interface GroupPage {
  edges: Edge[];
  endCursor: string | null;
  hasNextPage: boolean;
  total: number;
  loading: boolean;
  error: boolean;
}

const groupKey = (group: TypeChangePreviewRelationGroupData) => `${group.action}-${group.relationshipType}-${group.side}-${group.otherType}-${group.otherId ?? ''}`;

interface TypeChangePreviewRelationsProps {
  entityId: string;
  excludedId?: string | null;
  groups: ReadonlyArray<TypeChangePreviewRelationGroupData>;
}

const TypeChangePreviewRelations = ({ entityId, excludedId, groups }: TypeChangePreviewRelationsProps) => {
  const { t_i18n } = useFormatter();
  const [opened, setOpened] = useState(false);
  const [pages, setPages] = useState<Record<string, GroupPage>>({});
  // Answers of a previous entity or preview are dropped
  const generation = useRef(0);

  useEffect(() => {
    generation.current += 1;
    setOpened(false);
    setPages({});
    return () => {
      generation.current += 1;
    };
  }, [entityId, excludedId, groups]);

  const loadPage = (group: TypeChangePreviewRelationGroupData, after: string | null) => {
    const key = groupKey(group);
    const currentGeneration = generation.current;
    const update = (change: (page: GroupPage) => GroupPage) => setPages((previous) => {
      const page = previous[key] ?? { edges: [], endCursor: null, hasNextPage: false, total: group.count, loading: false, error: false };
      return { ...previous, [key]: change(page) };
    });
    update((page) => ({ ...page, loading: true, error: false }));
    let settled = false;
    const settle = (change: (page: GroupPage) => GroupPage) => {
      if (settled || generation.current !== currentGeneration) return;
      settled = true;
      clearTimeout(timeout);
      update(change);
    };
    const timeout = setTimeout(() => settle((page) => ({ ...page, loading: false, error: true })), RELATIONS_TIMEOUT);
    const variables = {
      id: entityId,
      relationshipType: group.relationshipType,
      side: group.side,
      otherType: group.otherType,
      otherId: group.otherId ?? null,
      excludedId: group.otherId ? null : (excludedId ?? null),
      first: RELATIONS_PER_GROUP,
      after,
    };
    fetchQuery<TypeChangePreviewRelationsQuery>(relationsQuery, variables, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => {
        const connection = data?.stixDomainObjectChangeTypePreviewRelations;
        settle((page) => ({
          edges: [...(after ? page.edges : []), ...(connection?.edges ?? [])],
          endCursor: connection?.pageInfo.endCursor ?? null,
          hasNextPage: connection?.pageInfo.hasNextPage ?? false,
          total: connection?.pageInfo.globalCount ?? page.total,
          loading: false,
          error: false,
        }));
      })
      .catch(() => settle((page) => ({ ...page, loading: false, error: true })));
  };

  const open = () => {
    setOpened(true);
    groups.forEach((group) => loadPage(group, null));
  };

  if (!opened) {
    return (
      <div style={{ marginTop: 8 }}>
        <Button variant="tertiary" size="small" onClick={open}>{t_i18n('View all relations')}</Button>
      </div>
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginTop: 12 }}>
      {groups.map((group) => {
        const page = pages[groupKey(group)];
        const edges = page?.edges ?? [];
        return (
          <div key={groupKey(group)}>
            <Text variant="content-compact-bold" as="h4">
              {`${relationGroupBefore(group, t_i18n)} → ${relationGroupAfter(group, t_i18n)}`}
            </Text>
            <ul style={{ margin: '4px 0 0 0', paddingLeft: 20 }}>
              {edges.map(({ node }) => {
                // The other end of the relation: the entity is the source when the group's side is "from"
                const other = group.side === 'from' ? node.to : node.from;
                return (
                  <li key={node.id}>
                    <Text variant="content-compact">{other?.representative?.main ?? t_i18n('Restricted')}</Text>
                  </li>
                );
              })}
            </ul>
            {page?.loading && <Loader variant={LoaderVariant.inElement} />}
            {page?.error && (
              <Alert
                severity="error"
                title={t_i18n('The relations could not be loaded')}
                action={(
                  <Button variant="secondary" size="small" onClick={() => loadPage(group, page.endCursor)}>
                    {t_i18n('Retry')}
                  </Button>
                )}
              />
            )}
            {page && !page.loading && !page.error && page.hasNextPage && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Text variant="content-caption">{t_i18n('and {count} more', { values: { count: page.total - edges.length } })}</Text>
                <Button variant="tertiary" size="small" onClick={() => loadPage(group, page.endCursor)}>{t_i18n('Show more')}</Button>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

export default TypeChangePreviewRelations;
