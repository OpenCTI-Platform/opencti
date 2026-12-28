import React from 'react';
import { Link as RouterLink } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Icon, Link, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import { copyToClipboard } from '../../../utils/utils';
import { toSafeHttpUrl } from '../../../utils/url';
import HuntDisclosure from './HuntDisclosure';
import HuntQueryBlock from './HuntQueryBlock';
import HuntVerdictForm from './HuntVerdictForm';
import type { HuntExecutionRetention, HuntItemView } from './huntUtils';
import { canJudgeHuntItem, huntKindLabel, huntOutcomeExplanations, huntSearchStatusLabel } from './huntUtils';

// Enough events to judge by. The investigation happens in the security platform, not here.
const EXAMPLES_SHOWN = 3;

interface HuntItemDetailsProps {
  runId: string;
  item: HuntItemView;
  executions: ReadonlyArray<HuntExecutionRetention>;
  onJudged: () => void;
}

// One item: the proof first, then the judgement. How it was searched stays folded.
const HuntItemDetails = ({ runId, item, executions, onJudged }: HuntItemDetailsProps) => {
  const { t_i18n, fldt, nsdt } = useFormatter();
  const [source] = item.sources;
  const indicator = item.sources.find(({ entity_type }) => entity_type === 'Indicator');
  // A rule is already named after its indicator, and so are most values.
  const named = item.type === 'value' && indicator && indicator.entity_name !== item.value;
  const searches = item.searches.map((search) => ({ ...search, link: toSafeHttpUrl(search.link ?? null) }));
  const matches = searches.filter((search) => search.events_count > 0);
  return (
    <Stack spacing={3}>
      <Box>
        <Text variant="title-sm" as="h2" className="break-all">{item.value}</Text>
        <Text variant="content-compact" as="p" className="text-default-secondary">
          {t_i18n(huntKindLabel(item.kind))}
          {named && ` · ${t_i18n('From indicator {name}', { values: { name: indicator.entity_name } })}`}
          {source && (
            <>
              {' · '}
              <RouterLink to={`/dashboard/id/${source.entity_id}`} className="text-feedback-info-primary hover:underline">
                {source.entity_type === 'Indicator' ? t_i18n('Open indicator') : t_i18n('Open observable')}
              </RouterLink>
            </>
          )}
        </Text>
      </Box>
      {huntOutcomeExplanations(item, executions).map((explanation) => (
        <Text key={`${explanation.label}-${explanation.values?.source ?? ''}`} variant="content-compact" as="p">
          {t_i18n(explanation.label, { values: explanation.values })}
        </Text>
      ))}
      {matches.map((match) => (
        <Stack key={match.source_id} spacing={1.5}>
          <Box>
            <Text variant="content-compact-bold" as="p" title={match.hosts.join(', ')}>
              {t_i18n('{events, plural, one {# event} other {# events}} on {hosts}', {
                values: { events: match.events_count, hosts: match.hosts.slice(0, 5).join(', ') + (match.hosts_count > 5 ? '…' : '') },
              })}
            </Text>
            <Text variant="content-caption" as="p" className="text-default-secondary">
              {[
                match.source_name,
                match.first_seen ? `${t_i18n('First seen')} ${nsdt(match.first_seen)}` : null,
                match.last_seen ? `${t_i18n('Last seen')} ${nsdt(match.last_seen)}` : null,
              ].filter(Boolean).join(' · ')}
            </Text>
          </Box>
          {match.examples.slice(0, EXAMPLES_SHOWN).map((example) => (
            <Box key={`${example.index}-${example.event_id}`} sx={{ pl: 1.5, borderLeft: '2px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)' }}>
              <Text variant="content-compact" as="p" className="break-words">{example.summary || '-'}</Text>
              <Text variant="content-caption" as="p" className="text-default-secondary">
                {[example.timestamp ? fldt(example.timestamp) : null, example.host].filter(Boolean).join(' · ')}
              </Text>
            </Box>
          ))}
          <Stack direction="row" spacing={1}>
            {match.link && (
              <Button
                variant="secondary"
                size="small"
                component="a"
                href={match.link}
                target="_blank"
                rel="noopener noreferrer"
                startIcon={<Icon name="external-link" size={16} />}
              >
                {t_i18n('Open in {source}', { values: { source: match.source_name } })}
              </Button>
            )}
            {match.query && (
              <Button variant={match.link ? 'tertiary' : 'secondary'} size="small" onClick={() => copyToClipboard(t_i18n, match.query ?? '')}>
                {t_i18n('Copy query')}
              </Button>
            )}
          </Stack>
        </Stack>
      ))}
      {canJudgeHuntItem(item.outcome) && <HuntVerdictForm key={item.id} runId={runId} item={item} onJudged={onJudged} />}
      {item.searches.length > 0 && (
        <HuntDisclosure title={t_i18n('How it was searched')}>
          <Stack spacing={2} sx={{ pt: 1 }}>
            {searches.map((search) => (
              <Stack key={search.source_id} spacing={0.75}>
                <Stack direction="row" spacing={1.5} sx={{ alignItems: 'baseline' }}>
                  <Text variant="content-compact-bold">{search.source_name}</Text>
                  <Text variant="content-caption" className="text-default-secondary">{t_i18n(huntSearchStatusLabel(search.status))}</Text>
                  <Box sx={{ flex: 1 }} />
                  {search.link && search.events_count === 0 && (
                    <Link href={search.link} external size="compact" target="_blank" rel="noopener noreferrer">
                      {t_i18n('Open in {source}', { values: { source: search.source_name } })}
                    </Link>
                  )}
                </Stack>
                {search.query && <HuntQueryBlock query={search.query} />}
                {search.status === 'unsupported' && (
                  <Text variant="content-caption" className="text-default-secondary">
                    {item.type === 'rule'
                      ? t_i18n('This platform cannot run this kind of rule.')
                      : t_i18n('This platform has no field for this kind of value.')}
                  </Text>
                )}
                {(search.status === 'limit_reached' || search.status === 'failed') && search.error && (
                  <Text variant="content-caption" className="text-default-secondary">{search.error}</Text>
                )}
              </Stack>
            ))}
          </Stack>
        </HuntDisclosure>
      )}
    </Stack>
  );
};

export default HuntItemDetails;
