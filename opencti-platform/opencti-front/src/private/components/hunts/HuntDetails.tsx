import React from 'react';
import { graphql, useFragment } from 'react-relay';
import { Link as RouterLink } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Text } from '@filigran/design-system';
import Tag from '@common/tag/Tag';
import Label from '@common/label/Label';
import ExpandableMarkdown from '../../../components/ExpandableMarkdown';
import ItemAuthor from '../../../components/ItemAuthor';
import ItemIcon from '../../../components/ItemIcon';
import ItemMarkings from '../../../components/ItemMarkings';
import { useFormatter } from '../../../components/i18n';
import { huntPeriodLabel } from './huntUtils';
import { HuntDetails_hunt$key } from './__generated__/HuntDetails_hunt.graphql';

const huntDetailsFragment = graphql`
  fragment HuntDetails_hunt on Hunt {
    description
    hypothesis
    hunt_period_days
    created_at
    createdBy {
      id
      name
      entity_type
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
    huntStartsFrom {
      id
      entity_type
      representative {
        main
      }
    }
    huntLooksFor {
      id
      name
      x_mitre_id
    }
    huntScope {
      id
      name
    }
  }
`;

const EntityLinks = ({ entities }: { entities: ReadonlyArray<{ id: string; type: string; name: string }> }) => (
  <Stack spacing={0.5}>
    {entities.map((entity) => (
      <Stack key={entity.id} direction="row" spacing={1} sx={{ alignItems: 'center', minWidth: 0 }}>
        <ItemIcon type={entity.type} size="small" />
        <RouterLink to={`/dashboard/id/${entity.id}`} className="truncate text-feedback-info-primary">
          <Text variant="content-compact" as="span">{entity.name}</Text>
        </RouterLink>
      </Stack>
    ))}
  </Stack>
);

const Field = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <Box sx={{ minWidth: 0 }}>
    <Label>{label}</Label>
    {children}
  </Box>
);

// The question the hunt asks, whatever its runs found. Only what is filled in: an empty field says nothing.
const HuntDetails = ({ data }: { data: HuntDetails_hunt$key }) => {
  const { t_i18n, nsdt } = useFormatter();
  const hunt = useFragment(huntDetailsFragment, data);
  const startsFrom = (hunt.huntStartsFrom ?? []).map((entity) => ({ id: entity.id, type: entity.entity_type, name: entity.representative.main }));
  const looksFor = (hunt.huntLooksFor ?? []).map((technique) => ({
    id: technique.id,
    type: 'Attack-Pattern',
    name: technique.x_mitre_id ? `[${technique.x_mitre_id}] ${technique.name}` : technique.name,
  }));
  const platforms = (hunt.huntScope ?? []).map((platform) => ({ id: platform.id, type: 'SecurityPlatform', name: platform.name }));
  const markings = hunt.objectMarking ?? [];
  const labels = hunt.objectLabel ?? [];
  return (
    <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 3 }}>
      {hunt.description && <Field label={t_i18n('Description')}><ExpandableMarkdown source={hunt.description} limit={600} /></Field>}
      {hunt.hypothesis && <Field label={t_i18n('Hypothesis')}><ExpandableMarkdown source={hunt.hypothesis} limit={600} /></Field>}
      {startsFrom.length > 0 && <Field label={t_i18n('Starts from')}><EntityLinks entities={startsFrom} /></Field>}
      {looksFor.length > 0 && <Field label={t_i18n('Looks for')}><EntityLinks entities={looksFor} /></Field>}
      {platforms.length > 0 && <Field label={t_i18n('Security platforms')}><EntityLinks entities={platforms} /></Field>}
      <Field label={t_i18n('Time range')}><Text variant="content-compact">{t_i18n(huntPeriodLabel(hunt.hunt_period_days))}</Text></Field>
      {markings.length > 0 && <Field label={t_i18n('Marking')}><ItemMarkings markingDefinitions={markings} /></Field>}
      {hunt.createdBy && <Field label={t_i18n('Author')}><ItemAuthor createdBy={hunt.createdBy} /></Field>}
      {labels.length > 0 && (
        <Field label={t_i18n('Labels')}>
          <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
            {labels.map((label) => <Tag key={label.id} label={label.value} color={label.color} />)}
          </Stack>
        </Field>
      )}
      <Field label={t_i18n('Creation date')}><Text variant="content-compact">{nsdt(hunt.created_at)}</Text></Field>
    </Box>
  );
};

export default HuntDetails;
