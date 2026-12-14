import React, { Suspense, useEffect, useMemo, useState } from 'react';
import { graphql, fetchQuery, PreloadedQuery, usePreloadedQuery, useRelayEnvironment } from 'react-relay';
import { useNavigate } from 'react-router';
import { Box, Stack } from '@mui/material';
import { SearchField, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Spinner, Text } from '@filigran/design-system';
import { DataTable, DataTableCell, type DataTableColumn } from '@filigran/design-system/data-table';
import Tag from '@common/tag/Tag';
import Breadcrumbs from '../../../components/Breadcrumbs';
import Loader from '../../../components/Loader';
import { useFormatter } from '../../../components/i18n';
import useQueryLoading from '../../../utils/hooks/useQueryLoading';
import { FIVE_SECONDS } from '../../../utils/Time';
import {
  huntPeriodShortLabel,
  huntResultOf,
  type HuntResultValue,
  huntStatusLabel,
  huntStatusRank,
  huntStatusSeverity,
  type HuntStatusValue,
  huntTriggerLabel,
  type HuntTriggerValue,
} from './huntUtils';
import HuntNewButton from './HuntNewButton';
import { HuntSourceNotice } from './HuntSuggestions';
import HuntStatsPanel from './HuntStatsPanel';
import { HuntsQuery } from './__generated__/HuntsQuery.graphql';

// Hunts are private to the analyst who launched them: the history stays short enough to sort and filter here.
const HUNTS_PAGE_SIZE = 200;
const ANY = 'any';

const huntsQuery = graphql`
  query HuntsQuery($first: Int) {
    hunts(first: $first, orderBy: created_at, orderMode: desc) {
      edges {
        node {
          id
          name
          created_at
          hunt_status
          hunt_trigger
          hunt_period_days
          hunt_observables_count
          hunt_matched_count
          hunt_hosts_count
          hunt_source_ids
          executions {
            source_id
            source_name
          }
        }
      }
    }
    huntSources {
      id
      name
      active
    }
  }
`;

interface HuntRow {
  id: string;
  name: string;
  createdAt: string;
  status: HuntStatusValue;
  trigger: HuntTriggerValue;
  periodDays: number;
  valuesCount: number;
  matchedCount: number;
  hostsCount: number;
  result: HuntResultValue;
  sourceIds: string[];
  sourceNames: string[];
  reportedCount: number;
}

interface HuntsFilters {
  search: string;
  status: string;
  result: string;
  source: string;
  trigger: string;
}

const EMPTY_FILTERS: HuntsFilters = { search: '', status: ANY, result: ANY, source: ANY, trigger: ANY };

const Muted = ({ children }: { children: React.ReactNode }) => (
  <Text variant="content-compact" className="text-default-secondary">{children}</Text>
);

// One column says how the hunt went, quietly. Completed is the normal case and says nothing more than its result;
// only a match draws the eye, and a failed search is never read as "nothing seen".
const ResultCell = ({ row }: { row: HuntRow }) => {
  const { t_i18n } = useFormatter();
  if (row.status === 'running') {
    return (
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <Spinner size="sm" />
        <Muted>{t_i18n('{reported} of {total} sources', { values: { reported: row.reportedCount, total: row.sourceIds.length } })}</Muted>
      </Stack>
    );
  }
  if (row.status === 'failed') {
    return <Tag label={t_i18n(huntStatusLabel(row.status))} severity={huntStatusSeverity(row.status)} />;
  }
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
      {row.result === 'seen' ? (
        <>
          <span className="bg-feedback-warning-primary" style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', flexShrink: 0 }} aria-hidden />
          <Text variant="content-compact">
            {`${t_i18n('Seen')} · ${t_i18n('{count, plural, one {# host} other {# hosts}}', { values: { count: row.hostsCount } })}`}
          </Text>
        </>
      ) : <Muted>{t_i18n('Nothing seen')}</Muted>}
      {row.status === 'partial' && <Tag label={t_i18n('Partial')} severity={huntStatusSeverity(row.status)} />}
    </Stack>
  );
};

interface FilterSelectProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
}

const FilterSelect = ({ label, value, onChange, options }: FilterSelectProps) => {
  const { t_i18n } = useFormatter();
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label} className="w-auto" style={{ minWidth: 140 }}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent aria-label={label}>
        <SelectItem value={ANY}>{`${label}: ${t_i18n('Any')}`}</SelectItem>
        {options.map((option) => (
          <SelectItem key={option.value} value={option.value}>{`${label}: ${option.label}`}</SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
};

const matchesFilters = (row: HuntRow, filters: HuntsFilters) => {
  if (filters.search && !row.name.toLowerCase().includes(filters.search.toLowerCase())) return false;
  if (filters.status !== ANY && row.status !== filters.status) return false;
  if (filters.result !== ANY && row.result !== filters.result) return false;
  if (filters.source !== ANY && !row.sourceIds.includes(filters.source)) return false;
  return !(filters.trigger !== ANY && row.trigger !== filters.trigger);
};

const HuntsComponent = ({ queryRef }: { queryRef: PreloadedQuery<HuntsQuery> }) => {
  const { t_i18n, rd, fldt } = useFormatter();
  const navigate = useNavigate();
  const environment = useRelayEnvironment();
  const { hunts, huntSources } = usePreloadedQuery(huntsQuery, queryRef);
  const [filters, setFilters] = useState<HuntsFilters>(EMPTY_FILTERS);
  const setFilter = (key: keyof HuntsFilters) => (value: string) => setFilters((current) => ({ ...current, [key]: value }));

  const sourceNames = useMemo(() => new Map(huntSources.map((source) => [source.id, source.name])), [huntSources]);
  const rows: HuntRow[] = useMemo(() => (hunts?.edges ?? []).map(({ node }) => ({
    id: node.id,
    name: node.name,
    createdAt: node.created_at,
    status: node.hunt_status,
    trigger: node.hunt_trigger,
    periodDays: node.hunt_period_days,
    valuesCount: node.hunt_observables_count,
    matchedCount: node.hunt_matched_count ?? 0,
    hostsCount: node.hunt_hosts_count ?? 0,
    result: huntResultOf(node.hunt_status, node.hunt_matched_count),
    sourceIds: [...node.hunt_source_ids],
    // A source removed since the hunt keeps the name its connector reported, when it reported.
    sourceNames: node.hunt_source_ids.map((id) => sourceNames.get(id) ?? node.executions.find((execution) => execution.source_id === id)?.source_name ?? t_i18n('Removed source')),
    reportedCount: new Set(node.executions.map((execution) => execution.source_id)).size,
  })), [hunts, sourceNames]);
  const runningCount = rows.filter((row) => row.status === 'running').length;
  const displayed = rows.filter((row) => matchesFilters(row, filters));
  const filtered = JSON.stringify(filters) !== JSON.stringify(EMPTY_FILTERS);

  // Running hunts finish on their own: the history follows them while any is still searching.
  useEffect(() => {
    if (runningCount === 0) return undefined;
    const interval = setInterval(() => {
      fetchQuery(environment, huntsQuery, { first: HUNTS_PAGE_SIZE }, { fetchPolicy: 'network-only' }).subscribe({});
    }, FIVE_SECONDS);
    return () => clearInterval(interval);
  }, [runningCount]);

  // Hunts launched by a schedule, an agent or another product (later quarters) get their own filter once they exist.
  const triggers = Array.from(new Set(rows.map((row) => row.trigger))).filter((trigger) => trigger !== 'manual');

  const columns: DataTableColumn<HuntRow>[] = ([
    {
      id: 'name',
      header: t_i18n('Hunt'),
      accessor: 'name',
      rowHeader: true,
      width: 'fill',
      minWidth: 220,
      sortable: true,
      cell: ({ original }) => (
        <DataTableCell.Text
          value={original.name}
          caption={[
            t_i18n('{count, plural, one {# value} other {# values}}', { values: { count: original.valuesCount } }),
            original.trigger !== 'manual' ? t_i18n(huntTriggerLabel(original.trigger)) : null,
          ].filter(Boolean).join(' · ')}
        />
      ),
    },
    {
      id: 'result',
      header: t_i18n('Result'),
      // Sorted by what came of it: matches first, then nothing seen, then what failed or still runs.
      accessor: (row) => (row.status === 'running' || row.status === 'failed' ? -1 - huntStatusRank(row.status) : row.matchedCount),
      width: 240,
      sortable: true,
      sortDescFirst: true,
      cell: ({ original }) => <ResultCell row={original} />,
    },
    {
      id: 'sources',
      header: t_i18n('Sources'),
      accessor: (row) => row.sourceNames.join(', '),
      width: 200,
      hideBelow: 'md',
      cell: ({ original }) => <DataTableCell.Text value={original.sourceNames.join(', ')} />,
    },
    {
      id: 'period',
      header: t_i18n('Window'),
      accessor: 'periodDays',
      kind: 'numeric',
      width: 130,
      sortable: true,
      hideBelow: 'md',
      cell: ({ original }) => <DataTableCell.Text value={t_i18n(huntPeriodShortLabel(original.periodDays))} />,
    },
    {
      id: 'created_at',
      header: t_i18n('Launched'),
      accessor: 'createdAt',
      kind: 'date',
      width: 150,
      sortable: true,
      sortDescFirst: true,
      cell: ({ original }) => <DataTableCell.Date value={rd(original.createdAt)} fullValue={fldt(original.createdAt)} />,
    },
  ] as DataTableColumn<HuntRow>[]).map((column) => ({ ...column, resizable: false, hideable: false })); // a short list: no column options to manage

  return (
    <Box>
      <DataTable<HuntRow>
        aria-label={t_i18n('Hunts')}
        data={displayed}
        columns={columns}
        getRowId={(row) => row.id}
        getRowLabel={(row) => row.name}
        density="compact"
        initialState={{ sort: { columnId: 'created_at', direction: 'desc' } }}
        defaultPageSize={25}
        onRowClick={(row) => navigate(`/dashboard/hunts/${row.id}`)}
      >
        <DataTable.TitleBar title={t_i18n('Hunts')} headingLevel="h2" count={rows.length} showCustomizeColumns={false} />
        <DataTable.Toolbar
          search={(
            <SearchField
              size="sm"
              value={filters.search}
              onChange={(event) => setFilter('search')(event.target.value)}
              onClear={() => setFilter('search')('')}
              placeholder={t_i18n('Search hunts')}
              aria-label={t_i18n('Search hunts')}
            />
          )}
          filters={(
            <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
              <FilterSelect
                label={t_i18n('Status')}
                value={filters.status}
                onChange={setFilter('status')}
                options={(['running', 'completed', 'partial', 'failed'] as const).map((status) => ({ value: status, label: t_i18n(huntStatusLabel(status)) }))}
              />
              <FilterSelect
                label={t_i18n('Result')}
                value={filters.result}
                onChange={setFilter('result')}
                options={[
                  { value: 'seen', label: t_i18n('Seen') },
                  { value: 'nothing_seen', label: t_i18n('Nothing seen') },
                  { value: 'no_result', label: t_i18n('No result') },
                ]}
              />
              {huntSources.length > 1 && (
                <FilterSelect
                  label={t_i18n('Source')}
                  value={filters.source}
                  onChange={setFilter('source')}
                  options={huntSources.map((source) => ({ value: source.id, label: source.name }))}
                />
              )}
              {triggers.length > 0 && (
                <FilterSelect
                  label={t_i18n('Launched')}
                  value={filters.trigger}
                  onChange={setFilter('trigger')}
                  options={['manual', ...triggers].map((trigger) => ({ value: trigger, label: t_i18n(huntTriggerLabel(trigger as HuntTriggerValue)) }))}
                />
              )}
            </Stack>
          )}
        />
        {rows.length === 0 && (
          <DataTable.EmptyState
            type="noData"
            title={t_i18n('No hunt yet')}
            description={t_i18n('Your hunts show up here, with what each one found.')}
          />
        )}
        {rows.length > 0 && displayed.length === 0 && filtered && (
          <DataTable.EmptyState type="noResults" title={t_i18n('No hunt matches these filters')} />
        )}
      </DataTable>
    </Box>
  );
};

const Hunts = () => {
  const { t_i18n } = useFormatter();
  const queryRef = useQueryLoading<HuntsQuery>(huntsQuery, { first: HUNTS_PAGE_SIZE });
  return (
    <>
      <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', mb: 3 }}>
        <Breadcrumbs elements={[{ label: t_i18n('Threat hunting'), current: true }]} />
        <HuntNewButton />
      </Stack>
      <Stack spacing={3}>
        <Suspense fallback={null}>
          <HuntSourceNotice />
        </Suspense>
        <Suspense fallback={null}>
          <HuntStatsPanel />
        </Suspense>
        <Suspense fallback={<Loader />}>
          {queryRef && <HuntsComponent queryRef={queryRef} />}
        </Suspense>
      </Stack>
    </>
  );
};

export default Hunts;
