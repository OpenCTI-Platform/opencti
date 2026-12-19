import React, { useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { Alert, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Loader, { LoaderVariant } from '../../../../../components/Loader';
import { useFormatter } from '../../../../../components/i18n';
import { fetchQuery } from '../../../../../relay/environment';
import { relationGroupAfter, relationGroupBefore } from './typeChangePreviewUtils';
import { TypeChangePreviewRelationsQuery, TypeChangePreviewRelationsQuery$data } from './__generated__/TypeChangePreviewRelationsQuery.graphql';

// The relations behind each group of the preview, loaded only when the user asks for them, a page more at each request

export const RELATIONS_PER_GROUP = 50;
const RELATIONS_TIMEOUT = 30000;

const relationsQuery = graphql`
  query TypeChangePreviewRelationsQuery($id: String!, $newType: String!, $first: Int!) {
    stixDomainObjectChangeTypePreview(id: $id, newType: $newType) {
      relationGroups {
        action
        relationshipType
        newRelationshipType
        otherType
        side
        count
        combined
        relations(first: $first) {
          pageInfo {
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
    }
  }
`;

type Groups = NonNullable<TypeChangePreviewRelationsQuery$data['stixDomainObjectChangeTypePreview']>['relationGroups'];

interface TypeChangePreviewRelationsProps {
  entityId: string;
  newType: string;
}

const TypeChangePreviewRelations = ({ entityId, newType }: TypeChangePreviewRelationsProps) => {
  const { t_i18n } = useFormatter();
  const [groups, setGroups] = useState<Groups | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  // How many relations each group shows: "Show more" asks for the next page of every group
  const [first, setFirst] = useState(RELATIONS_PER_GROUP);
  const requestId = useRef(0);
  const timeoutRef = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => {
    requestId.current += 1;
    clearTimeout(timeoutRef.current);
    setGroups(null);
    setLoading(false);
    setError(false);
    setFirst(RELATIONS_PER_GROUP);
    return () => {
      requestId.current += 1;
      clearTimeout(timeoutRef.current);
    };
  }, [entityId, newType]);

  const load = (count: number) => {
    requestId.current += 1;
    const currentRequest = requestId.current;
    clearTimeout(timeoutRef.current);
    setLoading(true);
    setError(false);
    const settle = (onSettled: () => void) => {
      if (requestId.current !== currentRequest) return;
      requestId.current += 1;
      clearTimeout(timeoutRef.current);
      onSettled();
      setLoading(false);
    };
    timeoutRef.current = setTimeout(() => settle(() => setError(true)), RELATIONS_TIMEOUT);
    fetchQuery<TypeChangePreviewRelationsQuery>(relationsQuery, { id: entityId, newType, first: count }, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => settle(() => {
        setGroups(data?.stixDomainObjectChangeTypePreview?.relationGroups ?? []);
        setFirst(count);
      }))
      .catch(() => settle(() => setError(true)));
  };

  if (loading && !groups) return <Loader variant={LoaderVariant.inElement} />;
  if (error && !groups) {
    return (
      <Alert
        severity="error"
        title={t_i18n('The relations could not be loaded')}
        action={(
          <Button variant="secondary" size="small" onClick={() => load(first)}>
            {t_i18n('Retry')}
          </Button>
        )}
      />
    );
  }
  if (!groups) {
    return (
      <div style={{ marginTop: 8 }}>
        <Button variant="tertiary" size="small" onClick={() => load(first)}>{t_i18n('View all relations')}</Button>
      </div>
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginTop: 12 }}>
      {groups.map((group) => {
        const edges = group.relations?.edges ?? [];
        const total = group.relations?.pageInfo.globalCount ?? edges.length;
        return (
          <div key={`${group.action}-${group.relationshipType}-${group.side}-${group.otherType}`}>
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
            {total > edges.length && !loading && !error && (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Text variant="content-caption">{t_i18n('and {count} more', { values: { count: total - edges.length } })}</Text>
                <Button variant="tertiary" size="small" onClick={() => load(first + RELATIONS_PER_GROUP)}>{t_i18n('Show more')}</Button>
              </div>
            )}
          </div>
        );
      })}
      {loading && <Loader variant={LoaderVariant.inElement} />}
      {error && (
        <Alert
          severity="error"
          title={t_i18n('The relations could not be loaded')}
          action={(
            <Button variant="secondary" size="small" onClick={() => load(first + RELATIONS_PER_GROUP)}>
              {t_i18n('Retry')}
            </Button>
          )}
        />
      )}
    </div>
  );
};

export default TypeChangePreviewRelations;
