import React from 'react';
import { Link, Navigate } from 'react-router';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Text } from '@filigran/design-system';
import Box from '@mui/material/Box';
import List from '@mui/material/List';
import ListItemButton from '@mui/material/ListItemButton';
import ListItemText from '@mui/material/ListItemText';
import { StixDomainObjectByShortIdQuery } from './__generated__/StixDomainObjectByShortIdQuery.graphql';
import { useFormatter } from '../../components/i18n';
import { useComputeLink } from '../../utils/hooks/useAppData';

// Shape of a short ID (IR-42). Internal and STIX IDs never have it: a UUID has four dashes, a standard ID two in a row.
const SHORT_ID_SHAPE = /^[A-Za-z]+-\d+$/;

export const isShortIdShaped = (id: string | undefined): id is string => !!id && SHORT_ID_SHAPE.test(id.trim());

// Same canonical form as the backend: uppercase prefix, no leading zeros (ir-042 -> IR-42)
const canonicalShortId = (shortId: string) => {
  const [prefix, sequence] = shortId.trim().split('-');
  return `${prefix.toUpperCase()}-${Number.parseInt(sequence, 10)}`;
};

const stixDomainObjectByShortIdQuery = graphql`
  query StixDomainObjectByShortIdQuery($shortId: String!) {
    stixDomainObjectsByShortId(shortId: $shortId) {
      id
      entity_type
      parent_types
      created_at
      representative {
        main
      }
    }
  }
`;

interface StixDomainObjectByShortIdProps {
  shortId: string;
  // Rendered when no accessible entity has this short ID
  notFound: React.ReactElement;
}

// A short ID is not unique (rare duplicates wait for a repair): one entity opens, several are offered to choose from.
const StixDomainObjectByShortId = ({ shortId, notFound }: StixDomainObjectByShortIdProps) => {
  const { t_i18n, fldt } = useFormatter();
  const computeLink = useComputeLink();
  const { stixDomainObjectsByShortId: entities } = useLazyLoadQuery<StixDomainObjectByShortIdQuery>(
    stixDomainObjectByShortIdQuery,
    { shortId },
    // A resolver URL must reflect the server: a duplicate may have appeared since the last visit
    { fetchPolicy: 'network-only' },
  );
  if (entities.length === 0) {
    return notFound;
  }
  if (entities.length === 1) {
    const link = computeLink(entities[0]);
    return link ? <Navigate to={link} replace={true} /> : notFound;
  }
  return (
    <Box sx={{ padding: 2 }} data-testid="short-id-picker">
      <Text variant="title-md" as="h2" style={{ margin: 0, marginBottom: 8 }}>
        {t_i18n('{shortId} is used by {count} entities', { values: { shortId: canonicalShortId(shortId), count: entities.length } })}
      </Text>
      <Text variant="content-compact" style={{ margin: 0 }}>{t_i18n('Choose the entity to open.')}</Text>
      <List aria-label={t_i18n('Entities sharing this short ID')}>
        {entities.map((entity) => {
          const link = computeLink(entity);
          const label = `${entity.representative.main} · ${t_i18n(`entity_${entity.entity_type}`)} · ${fldt(entity.created_at)}`;
          return (
            <ListItemButton key={entity.id} component={Link} to={link ?? ''} disabled={!link} divider={true}>
              <ListItemText primary={label} />
            </ListItemButton>
          );
        })}
      </List>
    </Box>
  );
};

export default StixDomainObjectByShortId;
