import React, { useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Box, Stack } from '@mui/material';
import { Card, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Text, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import { HuntStatsPanelQuery } from './__generated__/HuntStatsPanelQuery.graphql';

const STATS_PERIODS = [7, 30, 90];

const huntStatsPanelQuery = graphql`
  query HuntStatsPanelQuery($days: Int) {
    huntStats(days: $days) {
      days
      hunts_count
      values_count
      with_matches_count
      sightings_count
      cases_count
      per_day {
        date
        seen
        not_seen
        failed
        running
      }
    }
  }
`;

// Stacked bottom to top: what was seen sits on the baseline, where the eye lands first.
const SEGMENTS = [
  { key: 'seen', label: 'Seen', color: 'var(--color-feedback-warning-primary)' },
  { key: 'not_seen', label: 'Nothing seen', color: 'var(--color-feedback-neutral-tertiary)' },
  { key: 'failed', label: 'No result', color: 'var(--color-feedback-error-primary)' },
  { key: 'running', label: 'Searching', color: 'var(--color-feedback-info-primary)' },
] as const;

type Day = HuntStatsPanelQuery['response']['huntStats']['per_day'][number];

const dayTotal = (day: Day) => day.seen + day.not_seen + day.failed + day.running;

const DIVIDER = '1px solid var(--border-elevation-subtle-layer-1)';
// Every cell shares the same two rows: a label row of fixed height, then the value row. That is
// what keeps the four figures and the chart on the same lines, whatever each one holds.
const LABEL_ROW_HEIGHT = 20;
const VALUE_ROW_HEIGHT = 40;

const Legend = () => {
  const { t_i18n } = useFormatter();
  return (
    <Stack direction="row" spacing={1.5} aria-hidden>
      {SEGMENTS.slice(0, 3).map((segment) => (
        <Stack key={segment.key} direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
          <span style={{ display: 'inline-block', width: 8, height: 8, borderRadius: 2, background: segment.color }} />
          <Text variant="content-caption" className="text-default-secondary">{t_i18n(segment.label)}</Text>
        </Stack>
      ))}
    </Stack>
  );
};

// FDS-WORKAROUND #106: the library ships no bar chart yet.
// Hunts per day, stacked by outcome, drawn with the library's feedback colour tokens.
const HuntsPerDayChart = ({ days }: { days: ReadonlyArray<Day> }) => {
  const { t_i18n, fsd } = useFormatter();
  const max = Math.max(1, ...days.map(dayTotal));
  return (
    <Box
      role="img"
      aria-label={t_i18n('Hunts per day, by result')}
      sx={{ display: 'flex', alignItems: 'flex-end', gap: '3px', height: VALUE_ROW_HEIGHT }}
    >
      {days.map((day) => {
        const total = dayTotal(day);
        // The date is a UTC day: read at noon so no timezone moves it to the day before.
        const label = `${fsd(`${day.date}T12:00:00Z`)} · ${t_i18n('{count, plural, one {# hunt} other {# hunts}}', { values: { count: total } })}`;
        return (
          <Tooltip key={day.date}>
            <TooltipTrigger asChild>
              <Box sx={{ flex: 1, minWidth: 2, height: '100%', display: 'flex', flexDirection: 'column-reverse', gap: '1px' }} aria-label={label}>
                <Box sx={{ height: 2, flexShrink: 0, borderRadius: '1px', background: 'var(--border-elevation-subtle-layer-1)', display: total === 0 ? 'block' : 'none' }} />
                {SEGMENTS.map((segment) => (day[segment.key] > 0 ? (
                  <Box
                    key={segment.key}
                    sx={{ height: `${(day[segment.key] / max) * 100}%`, minHeight: 3, borderRadius: '1px', background: segment.color }}
                  />
                ) : null))}
              </Box>
            </TooltipTrigger>
            <TooltipContent>
              <Text variant="content-caption" as="p">{label}</Text>
              {SEGMENTS.filter((segment) => day[segment.key] > 0).map((segment) => (
                <Text key={segment.key} variant="content-caption" as="p">{`${t_i18n(segment.label)}: ${day[segment.key]}`}</Text>
              ))}
            </TooltipContent>
          </Tooltip>
        );
      })}
    </Box>
  );
};

const Cell = ({ label, aside, first, wide, children }: { label: string; aside?: React.ReactNode; first?: boolean; wide?: boolean; children: React.ReactNode }) => (
  <Box sx={{
    minWidth: 0,
    gridColumn: wide ? { xs: 'span 2', md: 'auto' } : undefined,
    pl: { xs: 0, md: first ? 0 : 3 },
    borderLeft: { xs: 'none', md: first ? 'none' : DIVIDER },
  }}
  >
    <Stack direction="row" spacing={2} sx={{ height: LABEL_ROW_HEIGHT, alignItems: 'center', justifyContent: 'space-between', mb: 1 }}>
      <Text variant="content-compact" as="h3" className="text-default-secondary" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{label}</Text>
      {aside}
    </Stack>
    <Box sx={{ height: VALUE_ROW_HEIGHT, display: 'flex', alignItems: 'flex-end' }}>{children}</Box>
  </Box>
);

// The analyst's own hunting: how much, what was seen, and what it turned into. The outcome that
// matters is knowledge (sightings and cases), not the count of hunts. "Seen" stays a count out of the
// hunts, never a rate to push up: a hunt that saw nothing is not a failure, nor proof of absence.
const HuntStatsPanel = () => {
  const { t_i18n } = useFormatter();
  const [days, setDays] = useState(30);
  const { huntStats } = useLazyLoadQuery<HuntStatsPanelQuery>(huntStatsPanelQuery, { days }, { fetchPolicy: 'store-and-network' });

  const figures = [
    { label: t_i18n('Hunts'), value: huntStats.hunts_count },
    { label: t_i18n('Values searched'), value: huntStats.values_count },
    { label: t_i18n('Seen'), value: huntStats.with_matches_count, unit: t_i18n('of {count}', { values: { count: huntStats.hunts_count } }) },
    {
      label: t_i18n('Turned into knowledge'),
      value: huntStats.sightings_count + huntStats.cases_count,
      unit: t_i18n('{sightings, plural, one {# sighting} other {# sightings}} · {cases, plural, one {# case} other {# cases}}', {
        values: { sightings: huntStats.sightings_count, cases: huntStats.cases_count },
      }),
    },
  ];

  // One strip, no box per number: the figures and the chart share the width and the same two lines.
  return (
    <Card padding={24}>
      <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', mb: 3 }}>
        <Text variant="title-sm" as="h2">{t_i18n('Your hunting')}</Text>
        <Select value={String(days)} onValueChange={(value) => setDays(Number(value))}>
          <SelectTrigger aria-label={t_i18n('Period')} className="w-auto">
            <SelectValue />
          </SelectTrigger>
          <SelectContent aria-label={t_i18n('Period')}>
            {STATS_PERIODS.map((period) => (
              <SelectItem key={period} value={String(period)}>{t_i18n('Last {count} days', { values: { count: period } })}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </Stack>
      <Box sx={{
        display: 'grid',
        gridTemplateColumns: { xs: 'repeat(2, minmax(0, 1fr))', md: 'repeat(4, minmax(0, 1fr)) minmax(0, 2fr)' },
        columnGap: 3,
        rowGap: 3,
      }}
      >
        {figures.map((figure, index) => (
          <Cell key={figure.label} label={figure.label} first={index === 0}>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'baseline', minWidth: 0 }}>
              <Text variant="title-xl" as="p" style={{ lineHeight: 1 }}>{figure.value}</Text>
              {figure.unit && (
                <Text variant="content-compact" className="text-default-secondary" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{figure.unit}</Text>
              )}
            </Stack>
          </Cell>
        ))}
        <Cell label={t_i18n('Hunts per day')} aside={<Legend />} wide>
          <Box sx={{ width: '100%' }}><HuntsPerDayChart days={huntStats.per_day} /></Box>
        </Cell>
      </Box>
    </Card>
  );
};

export default HuntStatsPanel;
