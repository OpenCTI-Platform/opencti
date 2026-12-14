import React, { useState } from 'react';
import { graphql } from 'react-relay';
import { Alert, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Loader, { LoaderVariant } from '../../../../../components/Loader';
import { useFormatter } from '../../../../../components/i18n';
import { fetchQuery } from '../../../../../relay/environment';
import { relationGroupAfter, relationGroupBefore } from './typeChangePreviewUtils';
import { TypeChangePreviewRelationsQuery, TypeChangePreviewRelationsQuery$data } from './__generated__/TypeChangePreviewRelationsQuery.graphql';

// The relations behind each group of the preview, loaded only when the user asks for them

const RELATIONS_PER_GROUP = 50;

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

  const load = () => {
    setLoading(true);
    setError(false);
    fetchQuery<TypeChangePreviewRelationsQuery>(relationsQuery, { id: entityId, newType, first: RELATIONS_PER_GROUP }, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => setGroups(data?.stixDomainObjectChangeTypePreview?.relationGroups ?? []))
      .catch(() => setError(true))
      .finally(() => setLoading(false));
  };

  if (loading) return <Loader variant={LoaderVariant.inElement} />;
  if (error) return <Alert severity="error" title={t_i18n('The relations could not be loaded')} />;
  if (!groups) {
    return (
      <div style={{ marginTop: 8 }}>
        <Button variant="tertiary" size="small" onClick={load}>{t_i18n('View all relations')}</Button>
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
            {total > edges.length && (
              <Text variant="content-caption">{t_i18n('and {count} more', { values: { count: total - edges.length } })}</Text>
            )}
          </div>
        );
      })}
    </div>
  );
};

export default TypeChangePreviewRelations;
