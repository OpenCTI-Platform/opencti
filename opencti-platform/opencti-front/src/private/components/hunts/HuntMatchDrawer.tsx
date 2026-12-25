import React from 'react';
import { Link } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Icon, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import Drawer from '@components/common/drawer/Drawer';
import { useFormatter } from '../../../components/i18n';
import HuntQueryBlock from './HuntQueryBlock';
import { huntKindLabel } from './huntUtils';

export interface HuntMatchView {
  readonly kind: string;
  readonly value: string;
  readonly entity_id: string;
  readonly source_name: string;
  readonly events_count: number;
  readonly hosts: ReadonlyArray<string>;
  readonly host_events?: ReadonlyArray<{ readonly host: string; readonly count: number }>;
  readonly hosts_count: number;
  readonly first_seen?: string | null;
  readonly last_seen?: string | null;
  readonly link?: string | null;
  readonly query?: string | null;
  readonly examples: ReadonlyArray<{
    readonly timestamp?: string | null;
    readonly host?: string | null;
    readonly index: string;
    readonly event_id: string;
    readonly summary: string;
  }>;
}

const Field = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <Box>
    <Text variant="title-sm" as="p" className="mb-1">{label}</Text>
    {children}
  </Box>
);

interface HuntMatchDrawerProps {
  match: HuntMatchView | null;
  onClose: () => void;
}

// Events per host, as bars: where the activity concentrates is read at a glance.
const HostEvents = ({ hostEvents }: { hostEvents: ReadonlyArray<{ readonly host: string; readonly count: number }> }) => {
  const { n } = useFormatter();
  const max = Math.max(...hostEvents.map((entry) => entry.count), 1);
  return (
    <Box sx={{ display: 'grid', gridTemplateColumns: 'minmax(0, 160px) minmax(0, 1fr) 48px', columnGap: 1.5, rowGap: 0.75, alignItems: 'center' }}>
      {hostEvents.map((entry) => (
        <React.Fragment key={entry.host}>
          <Text variant="content-compact" className="truncate" title={entry.host}>{entry.host}</Text>
          <Box sx={{ height: 6, borderRadius: '3px', background: 'var(--bg-elevation-default-layer-2)' }}>
            <Box sx={{ height: '100%', width: `${Math.max(4, Math.round((entry.count / max) * 100))}%`, borderRadius: '3px' }} className="bg-feedback-warning-primary" />
          </Box>
          <Text variant="content-compact" className="text-default-secondary" style={{ textAlign: 'right' }}>{n(entry.count)}</Text>
        </React.Fragment>
      ))}
    </Box>
  );
};

// What the analyst needs to judge a match, and a way back to the original telemetry: not a SIEM in a drawer.
const HuntMatchDrawer = ({ match, onClose }: HuntMatchDrawerProps) => {
  const { t_i18n, fldt, n } = useFormatter();
  return (
    <Drawer open={!!match} onClose={onClose} title={t_i18n('Events')} size="medium">
      {match ? (
        <Stack spacing={3}>
          {/* Not in the drawer title: it capitalizes its first letter and does not wrap, which misprints a hash */}
          <Text variant="content-base-bold" as="p" className="break-all">{match.value}</Text>
          <Stack direction="row" spacing={1}>
            {match.link && (
              <Button
                variant="primary"
                component="a"
                href={match.link}
                target="_blank"
                rel="noopener noreferrer"
                startIcon={<Icon name="external-link" size={16} />}
              >
                {t_i18n('Open in {source}', { values: { source: match.source_name } })}
              </Button>
            )}
            <Button variant="secondary" component={Link} to={`/dashboard/id/${match.entity_id}`}>
              {t_i18n('Open the intelligence')}
            </Button>
          </Stack>
          <Stack direction="row" spacing={4}>
            <Field label={t_i18n('Type')}>{t_i18n(huntKindLabel(match.kind))}</Field>
            <Field label={t_i18n('Source')}>{match.source_name}</Field>
            <Field label={t_i18n('Events')}>{n(match.events_count)}</Field>
          </Stack>
          <Stack direction="row" spacing={4}>
            <Field label={t_i18n('First seen')}>{match.first_seen ? fldt(match.first_seen) : '-'}</Field>
            <Field label={t_i18n('Last seen')}>{match.last_seen ? fldt(match.last_seen) : '-'}</Field>
          </Stack>
          <Field label={t_i18n('{count, plural, one {# affected host} other {# affected hosts}}', { values: { count: match.hosts_count } })}>
            {(match.host_events ?? []).length > 0 ? (
              <HostEvents hostEvents={match.host_events ?? []} />
            ) : (
              <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                {match.hosts.map((host) => <Tag key={host} label={host} />)}
                {match.hosts.length === 0 && <Text variant="content-compact">{t_i18n('No host recorded in these events')}</Text>}
              </Stack>
            )}
            {match.hosts_count > match.hosts.length && (
              <Text variant="content-caption" as="p" className="mt-1 text-default-secondary">
                {t_i18n('and {count} more', { values: { count: match.hosts_count - match.hosts.length } })}
              </Text>
            )}
          </Field>
          {match.query && (
            <Field label={t_i18n('Query')}>
              <HuntQueryBlock query={match.query} />
            </Field>
          )}
          <Field label={t_i18n('Sample evidence')}>
            <Stack spacing={1.5}>
              {match.examples.map((example) => (
                <Box key={`${example.index}-${example.event_id}`}>
                  <Text variant="content-compact-bold" as="p">
                    {[example.timestamp ? fldt(example.timestamp) : null, example.host].filter(Boolean).join(' · ')}
                  </Text>
                  <Text variant="content-compact" as="p" className="break-words">{example.summary || '-'}</Text>
                  <Text variant="content-caption" as="p" className="text-default-secondary">{`${example.index} / ${example.event_id}`}</Text>
                </Box>
              ))}
            </Stack>
          </Field>
          <Text variant="content-caption" className="text-default-secondary">
            {t_i18n('A match is not a compromise: review the evidence before acting on it.')}
          </Text>
        </Stack>
      ) : <div />}
    </Drawer>
  );
};

export default HuntMatchDrawer;
