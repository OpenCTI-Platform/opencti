import React, { useState } from 'react';
import { Link as RouterLink } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Icon, Link, Tabs, TabsList, TabsTrigger, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import { useFormatter } from '../../../components/i18n';
import HuntQueryBlock from './HuntQueryBlock';
import type { HuntMatchView } from './HuntMatchDrawer';
import HuntVerdictForm from './HuntVerdictForm';
import {
  canJudgeHuntItem,
  huntItemVerdictOf,
  huntKindLabel,
  huntOutcomeExplanations,
  huntOutcomeLabel,
  huntOutcomeSeverity,
  type HuntOutcome,
  huntSearchStatusLabel,
  huntVerdictLabel,
  huntVerdictSeverity,
  type HuntVerdictValue,
  shortenValue,
} from './huntUtils';

export interface HuntItemView {
  readonly id: string;
  readonly type: string;
  readonly kind: string;
  readonly value: string;
  readonly sources: ReadonlyArray<{ readonly entity_id: string; readonly entity_type: string; readonly entity_name: string }>;
  readonly outcome: HuntOutcome;
  readonly events_count: number;
  readonly hosts_count: number;
  readonly last_seen?: string | null;
  readonly verdict?: HuntVerdictValue | null;
  readonly verdict_date?: string | null;
  readonly verdict_comment?: string | null;
  readonly verdict_author?: { readonly name: string } | null;
  readonly searches: ReadonlyArray<{
    readonly source_id: string;
    readonly source_name: string;
    readonly status: string;
    readonly error?: string | null;
  } & Omit<HuntMatchView, 'kind' | 'value' | 'entity_id'>>;
}

type OutcomeFilter = 'all' | HuntOutcome;

const FILTERS: OutcomeFilter[] = ['all', 'seen', 'not_seen', 'incomplete', 'not_searched', 'failed', 'pending'];
const DETAIL_COLUMNS = '170px 130px 60px 130px 24px';
const ROW_COLUMNS = `minmax(0, 1fr) ${DETAIL_COLUMNS}`;
const ROW_BORDER = '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)';

interface HuntValuesProps {
  runId: string;
  executions: ReadonlyArray<{ readonly source_id: string; readonly retention_days?: number | null; readonly retention_warning: boolean }>;
  items: ReadonlyArray<HuntItemView>;
  onOpenMatch: (match: HuntMatchView) => void;
}

// Every value and rule the hunt searched for and what came of it: a value that matched nothing is an answer too.
const HuntValues = ({ runId, executions, items, onOpenMatch }: HuntValuesProps) => {
  const { t_i18n, n, rd, nsdt } = useFormatter();
  const [filter, setFilter] = useState<OutcomeFilter>('all');
  const [expanded, setExpanded] = useState<string | null>(null);
  const countOf = (outcome: OutcomeFilter) => (outcome === 'all' ? items.length : items.filter((item) => item.outcome === outcome).length);
  const shown = filter === 'all' ? items : items.filter((item) => item.outcome === filter);

  const originOf = (item: HuntItemView) => {
    const kind = t_i18n(huntKindLabel(item.kind));
    const indicator = item.sources.find(({ entity_type }) => entity_type === 'Indicator');
    // A rule is already named after its indicator.
    return item.type === 'value' && indicator
      ? `${kind} · ${t_i18n('From indicator {name}', { values: { name: indicator.entity_name } })}`
      : kind;
  };

  return (
    <Box>
      <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', mb: 1 }}>
        <Text variant="title-sm" as="h2">{t_i18n('What was hunted')}</Text>
        <Tabs value={filter} onValueChange={(next) => setFilter(next as OutcomeFilter)}>
          <TabsList>
            {FILTERS.filter((outcome) => outcome === 'all' || countOf(outcome) > 0).map((outcome) => (
              <TabsTrigger key={outcome} value={outcome}>
                {`${outcome === 'all' ? t_i18n('All') : t_i18n(huntOutcomeLabel(outcome))} ${countOf(outcome)}`}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
      </Stack>
      <Box sx={{ borderRadius: '4px', border: ROW_BORDER, background: 'var(--bg-elevation-default-layer-1)', overflow: 'hidden' }}>
        <Box sx={{ display: 'grid', gridTemplateColumns: ROW_COLUMNS, gap: 2, px: 2, py: 1 }}>
          <Text variant="content-caption" className="text-default-secondary">{t_i18n('Value and origin')}</Text>
          <Text variant="content-caption" className="text-default-secondary">{t_i18n('Outcome')}</Text>
          <Text variant="content-caption" className="text-default-secondary">{t_i18n('Verdict')}</Text>
          <Text variant="content-caption" className="text-default-secondary">{t_i18n('Hosts')}</Text>
          <Text variant="content-caption" className="text-default-secondary">{t_i18n('Last seen')}</Text>
        </Box>
        {shown.map((value) => {
          const key = value.id;
          const open = expanded === key;
          const entityId = value.sources[0]?.entity_id ?? '';
          const matches = value.searches.filter((search) => search.events_count > 0);
          const verdict = huntItemVerdictOf(value.outcome, value.verdict);
          return (
            <Box key={key} sx={{ borderTop: ROW_BORDER }}>
              {/* The value opens its intelligence; the rest of the row expands what each source did. */}
              <Box sx={{
                display: 'grid',
                gridTemplateColumns: ROW_COLUMNS,
                gap: 2,
                alignItems: 'center',
                px: 2,
                '&:hover': { background: 'var(--bg-elevation-default-layer-2)' },
              }}
              >
                <Box sx={{ minWidth: 0, py: 1.25 }}>
                  <RouterLink
                    to={`/dashboard/id/${entityId}`}
                    className="block truncate hover:underline"
                    style={{ fontFamily: 'monospace', color: 'inherit' }}
                    title={t_i18n('Open {value}', { values: { value: value.value } })}
                  >
                    <Text variant="content-compact" as="span">{shortenValue(value.value)}</Text>
                  </RouterLink>
                  <Text variant="content-caption" as="p" className="truncate text-default-secondary">{originOf(value)}</Text>
                </Box>
                <Box
                  component="button"
                  type="button"
                  aria-expanded={open}
                  aria-label={t_i18n('Details of {value}', { values: { value: value.value } })}
                  onClick={() => setExpanded(open ? null : key)}
                  sx={{
                    gridColumn: '2 / -1',
                    display: 'grid',
                    gridTemplateColumns: DETAIL_COLUMNS,
                    gap: 2,
                    alignItems: 'center',
                    alignSelf: 'stretch',
                    p: 0,
                    border: 0,
                    background: 'none',
                    color: 'inherit',
                    textAlign: 'left',
                    cursor: 'pointer',
                  }}
                >
                  <Box><Tag label={t_i18n(huntOutcomeLabel(value.outcome))} severity={huntOutcomeSeverity(value.outcome)} /></Box>
                  <Box>{verdict ? <Tag label={t_i18n(huntVerdictLabel(verdict))} severity={huntVerdictSeverity(verdict)} /> : '-'}</Box>
                  <Text variant="content-compact">{value.outcome === 'seen' ? n(value.hosts_count) : '-'}</Text>
                  <Text variant="content-compact" title={value.last_seen ? nsdt(value.last_seen) : undefined}>
                    {value.last_seen ? rd(value.last_seen) : '-'}
                  </Text>
                  <Icon name={open ? 'chevron-up' : 'chevron-down'} size={16} />
                </Box>
              </Box>
              {open && (
                <Stack spacing={2} sx={{ px: 2, pb: 2 }}>
                  {huntOutcomeExplanations(value, executions).map((explanation) => (
                    <Text key={`${explanation.label}-${explanation.values?.source ?? ''}`} variant="content-compact" as="p">
                      {t_i18n(explanation.label, { values: explanation.values })}
                    </Text>
                  ))}
                  {canJudgeHuntItem(value.outcome) && <HuntVerdictForm runId={runId} item={value} />}
                  {matches.map((match) => (
                    <Stack key={match.source_id} direction="row" spacing={2} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
                      <Text variant="content-compact">
                        {t_i18n('{events, plural, one {# event} other {# events}} on {hosts}', {
                          values: { events: match.events_count, hosts: match.hosts.slice(0, 5).join(', ') + (match.hosts_count > 5 ? '…' : '') },
                        })}
                      </Text>
                      <Button variant="secondary" size="small" onClick={() => onOpenMatch({ ...match, kind: value.kind, value: value.value, entity_id: entityId })}>{t_i18n('View events')}</Button>
                    </Stack>
                  ))}
                  {value.searches.map((search) => (
                    <Stack key={search.source_id} spacing={0.75}>
                      <Stack direction="row" spacing={1.5} sx={{ alignItems: 'baseline' }}>
                        <Text variant="content-compact-bold">{search.source_name}</Text>
                        <Text variant="content-caption" className="text-default-secondary">{t_i18n(huntSearchStatusLabel(search.status))}</Text>
                        <Box sx={{ flex: 1 }} />
                        {search.link && (
                          <Link href={search.link} external size="compact" target="_blank" rel="noopener noreferrer">
                            {t_i18n('Open in {source}', { values: { source: search.source_name } })}
                          </Link>
                        )}
                      </Stack>
                      {search.query && <HuntQueryBlock query={search.query} />}
                      {search.status === 'unsupported' && (
                        <Text variant="content-caption" className="text-default-secondary">
                          {value.type === 'rule'
                            ? t_i18n('This source cannot run this kind of rule.')
                            : t_i18n('This source has no field for this kind of value.')}
                        </Text>
                      )}
                      {search.status === 'limit_reached' && search.error && (
                        <Text variant="content-caption" className="text-default-secondary">{search.error}</Text>
                      )}
                      {search.status === 'failed' && (
                        <Text variant="content-caption" className="text-default-secondary">
                          {[t_i18n('The search failed: whether it is present is unknown.'), search.error].filter(Boolean).join(' ')}
                        </Text>
                      )}
                    </Stack>
                  ))}
                </Stack>
              )}
            </Box>
          );
        })}
      </Box>
    </Box>
  );
};

export default HuntValues;
