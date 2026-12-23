import React, { useEffect, useState } from 'react';
import { graphql } from 'react-relay';
import Grid from '@mui/material/Grid';
import Table from '@mui/material/Table';
import TableBody from '@mui/material/TableBody';
import TableCell from '@mui/material/TableCell';
import TableHead from '@mui/material/TableHead';
import TableRow from '@mui/material/TableRow';
import { LinkOffOutlined } from '@mui/icons-material';
import { Text } from '@filigran/design-system';
import Card from '@common/card/Card';
import IconButton from '@common/button/IconButton';
import Tag from '@common/tag/Tag';
import ItemIcon from '../../../../../components/ItemIcon';
import { useFormatter } from '../../../../../components/i18n';
import { fetchQuery } from '../../../../../relay/environment';
import useDraftContext from '../../../../../utils/hooks/useDraftContext';
import useGranted, { KNOWLEDGE_KNUPDATE_KNMERGE } from '../../../../../utils/hooks/useGranted';
import useHelper from '../../../../../utils/hooks/useHelper';
import StopRedirectDialog from './StopRedirectDialog';
import { AbsorbedEntitiesCardQuery, AbsorbedEntitiesCardQuery$data } from './__generated__/AbsorbedEntitiesCardQuery.graphql';

// What the entity absorbed, by a merge across types or a change of type (opencti#20693): later imports of these entities
// update it. Hidden when there is none.

const absorbedEntitiesQuery = graphql`
  query AbsorbedEntitiesCardQuery($id: String!) {
    stixDomainObject(id: $id) {
      id
      absorbedEntities {
        id
        entity_type
        name
        merged_at
        merged_by {
          id
          name
        }
      }
    }
  }
`;

export type AbsorbedEntity = NonNullable<NonNullable<AbsorbedEntitiesCardQuery$data['stixDomainObject']>['absorbedEntities']>[number];

interface AbsorbedEntitiesCardProps {
  entity: { id: string; entity_type: string; name: string };
}

const AbsorbedEntitiesCardContent = ({ entity }: AbsorbedEntitiesCardProps) => {
  const { t_i18n, fldt } = useFormatter();
  const canMerge = useGranted([KNOWLEDGE_KNUPDATE_KNMERGE]);
  const draftContext = useDraftContext();
  const canStopRedirect = canMerge && !draftContext;
  const [absorbedEntities, setAbsorbedEntities] = useState<readonly AbsorbedEntity[]>([]);
  const [stopping, setStopping] = useState<AbsorbedEntity | null>(null);

  useEffect(() => {
    let cancelled = false;
    setAbsorbedEntities([]);
    setStopping(null);
    // Additional information: when it can't be loaded, the overview stays as it is
    fetchQuery<AbsorbedEntitiesCardQuery>(absorbedEntitiesQuery, { id: entity.id }, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => {
        if (!cancelled) setAbsorbedEntities(data?.stixDomainObject?.absorbedEntities ?? []);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [entity.id, entity.entity_type]);

  if (absorbedEntities.length === 0) {
    return null;
  }
  return (
    <Grid size={12}>
      <Card
        title={(
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            {t_i18n('Absorbed entities')}
            <Tag label={absorbedEntities.length} />
          </span>
        )}
      >
        <Text variant="content-compact">{t_i18n('Later imports of these entities are redirected here.')}</Text>
        <Table size="small" aria-label={t_i18n('Absorbed entities')}>
          <TableHead>
            <TableRow>
              <TableCell>{t_i18n('Name')}</TableCell>
              <TableCell>{t_i18n('Original type')}</TableCell>
              <TableCell>{t_i18n('Date')}</TableCell>
              <TableCell>{t_i18n('By')}</TableCell>
              {canStopRedirect && <TableCell />}
            </TableRow>
          </TableHead>
          <TableBody>
            {absorbedEntities.map((absorbed) => (
              <TableRow key={absorbed.id}>
                <TableCell>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                    <ItemIcon type={absorbed.entity_type} />
                    {absorbed.name}
                  </span>
                </TableCell>
                <TableCell><Tag label={t_i18n(`entity_${absorbed.entity_type}`)} /></TableCell>
                <TableCell>{fldt(absorbed.merged_at)}</TableCell>
                <TableCell>{absorbed.merged_by?.name ?? '-'}</TableCell>
                {canStopRedirect && (
                  <TableCell align="right">
                    <IconButton
                      variant="secondary"
                      size="small"
                      aria-label={t_i18n('Stop redirecting {type} {name}', { values: { type: t_i18n(`entity_${absorbed.entity_type}`), name: absorbed.name } })}
                      tooltip={t_i18n('Stop redirect')}
                      onClick={() => setStopping(absorbed)}
                    >
                      <LinkOffOutlined fontSize="small" />
                    </IconButton>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
      {stopping && (
        <StopRedirectDialog
          entity={entity}
          absorbed={stopping}
          onClose={() => setStopping(null)}
          onStopped={() => {
            setAbsorbedEntities((current) => current.filter(({ id }) => id !== stopping.id));
            setStopping(null);
          }}
        />
      )}
    </Grid>
  );
};

const AbsorbedEntitiesCard = ({ entity }: AbsorbedEntitiesCardProps) => {
  const { isFeatureEnable } = useHelper();
  return isFeatureEnable('CROSS_TYPE_MERGE') ? <AbsorbedEntitiesCardContent entity={entity} /> : null;
};

export default AbsorbedEntitiesCard;
