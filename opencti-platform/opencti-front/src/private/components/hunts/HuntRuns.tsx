import React, { Suspense, useDeferredValue, useEffect, useState } from 'react';
import { graphql, fetchQuery, useLazyLoadQuery, useRelayEnvironment } from 'react-relay';
import { useNavigate } from 'react-router';
import { Box, Stack } from '@mui/material';
import { SearchField, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Text } from '@filigran/design-system';
import { DataTable, DataTableCell, type DataTableColumn, type DataTableSort } from '@filigran/design-system/data-table';
import Tag from '@common/tag/Tag';
import Breadcrumbs from '../../../components/Breadcrumbs';
import Loader from '../../../components/Loader';
import { useFormatter } from '../../../components/i18n';
import useDebounceCallback from '../../../utils/hooks/useDebounceCallback';
import { FIVE_SECONDS } from '../../../utils/Time';
import { huntPeriodShortLabel, huntStatusLabel, type HuntStatusValue, huntVerdictLabel, huntVerdictSeverity, type HuntVerdictValue, isHuntWorking } from './huntUtils';
import HuntSourceNotice from './HuntSourceNotice';
import HuntResultCell from './HuntResultCell';
import { huntRunsFiltersOf, type HuntRunsFilters } from './huntRunsFilters';
import { HuntRunsQuery, HuntRunsQuery$variables } from './__generated__/HuntRunsQuery.graphql';

const ANY = 'any';
const DEFAULT_PAGE_SIZE = 25;

// Light on purpose: no items and no events, those are on the page of a run.
export const huntRunsQuery = graphql`
  query HuntRunsQuery($first: Int, $after: ID, $search: String, $orderBy: HuntRunsOrdering, $orderMode: OrderingMode, $filters: FilterGroup) {
    huntRuns(first: $first, after: $after, search: $search, orderBy: $orderBy, orderMode: $orderMode, filters: $filters) {
      pageInfo {
        endCursor
        globalCount
      }
      edges {
        node {
          id
          hunt_id
          name
          created_at
          hunt_status
          hunt_period_days
          hunt_verdict
          hunt_observables_count
          hunt_rules_count
          hunt_matched_count
          hunt_hosts_count
          hunt_source_ids
          sources {
            id
            name
          }
        }
      }
    }
    huntSources {
      id
      name
    }
  }
`;

interface HuntRow {
  id: string;
  huntId: string;
  name: string;
  createdAt: string;
  status: HuntStatusValue;
  periodDays: number;
  itemsCount: number;
  matchedCount: number | null | undefined;
  hostsCount: number | null | undefined;
  verdict: HuntVerdictValue | null | undefined;
  platforms: string;
}

// The sortable columns, and how the server calls what they sort by.
const SORT_KEYS: Record<string, HuntRunsQuery$variables['orderBy']> = {
  name: 'name',
  result: 'hunt_matched_count',
  verdict: 'hunt_verdict',
  created_at: 'created_at',
};

const EMPTY_FILTERS: HuntRunsFilters = { status: ANY, result: ANY, verdict: ANY };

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

const HuntRunsComponent = () => {
  const { t_i18n, rd, fldt } = useFormatter();
  const navigate = useNavigate();
  const environment = useRelayEnvironment();
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState<HuntRunsFilters>(EMPTY_FILTERS);
  const [sort, setSort] = useState<DataTableSort>({ columnId: 'created_at', direction: 'desc' });
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  // The server pages by cursor: the one each visited page started after.
  const [cursors, setCursors] = useState<Array<string | null>>([null]);
  const pageIndex = cursors.length - 1;
  const firstPage = () => setCursors([null]);
  const applySearch = useDebounceCallback((value: string) => {
    setSearch(value);
    firstPage();
  }, 300);
  const changeSearch = (value: string) => {
    setSearchInput(value);
    applySearch(value);
  };
  const setFilter = (key: keyof HuntRunsFilters) => (value: string) => {
    setFilters((current) => ({ ...current, [key]: value }));
    firstPage();
  };

  const variables: HuntRunsQuery$variables = {
    first: pageSize,
    after: cursors[pageIndex],
    search: search || null,
    orderBy: SORT_KEYS[sort?.columnId ?? 'created_at'],
    orderMode: sort?.direction ?? 'desc',
    filters: huntRunsFiltersOf(filters),
  };
  // Deferred: the rows of the previous page stay while the next one loads.
  const key = JSON.stringify(variables);
  const deferredKey = useDeferredValue(key);
  const { huntRuns, huntSources } = useLazyLoadQuery<HuntRunsQuery>(huntRunsQuery, JSON.parse(deferredKey), { fetchPolicy: 'store-and-network' });

  const sourceNames = new Map(huntSources.map((source) => [source.id, source.name]));
  const rows: HuntRow[] = (huntRuns?.edges ?? []).map(({ node }) => ({
    id: node.id,
    huntId: node.hunt_id,
    name: node.name,
    createdAt: node.created_at,
    status: node.hunt_status,
    periodDays: node.hunt_period_days,
    itemsCount: node.hunt_observables_count + node.hunt_rules_count,
    matchedCount: node.hunt_matched_count,
    hostsCount: node.hunt_hosts_count,
    verdict: node.hunt_verdict,
    // A source removed since the hunt keeps the name it had then, until the details of the hunt are deleted.
    platforms: node.hunt_source_ids
      .map((id) => sourceNames.get(id) ?? node.sources.find((source) => source.id === id)?.name ?? t_i18n('Removed platform'))
      .join(', '),
  }));
  const total = huntRuns?.pageInfo.globalCount ?? rows.length;
  const working = rows.some((row) => isHuntWorking(row.status));
  const filtered = !!search || JSON.stringify(filters) !== JSON.stringify(EMPTY_FILTERS);

  // Running hunts finish on their own: the list follows them while any is still searching.
  useEffect(() => {
    if (!working) return undefined;
    const interval = setInterval(() => {
      fetchQuery(environment, huntRunsQuery, JSON.parse(deferredKey), { fetchPolicy: 'network-only' }).subscribe({});
    }, FIVE_SECONDS);
    return () => clearInterval(interval);
  }, [working, deferredKey]);

  const changePage = (next: { pageIndex: number; pageSize: number }) => {
    if (next.pageSize !== pageSize) {
      setPageSize(next.pageSize);
      firstPage();
    } else if (next.pageIndex > pageIndex && huntRuns?.pageInfo.endCursor && key === deferredKey) {
      setCursors([...cursors, huntRuns.pageInfo.endCursor]);
    } else if (next.pageIndex < pageIndex) {
      setCursors(cursors.slice(0, Math.max(1, next.pageIndex + 1)));
    }
  };

  const columns: DataTableColumn<HuntRow>[] = ([
    {
      id: 'name',
      header: t_i18n('entity_Hunt'),
      accessor: 'name',
      rowHeader: true,
      width: 'fill',
      minWidth: 220,
      sortable: true,
      cell: ({ original }) => (
        <DataTableCell.Text
          value={original.name}
          caption={t_i18n('{count, plural, one {# item} other {# items}}', { values: { count: original.itemsCount } })}
        />
      ),
    },
    {
      id: 'result',
      header: t_i18n('Result'),
      accessor: (row) => row.matchedCount ?? 0,
      width: 240,
      sortable: true,
      sortDescFirst: true,
      cell: ({ original }) => <HuntResultCell status={original.status} matchedCount={original.matchedCount} hostsCount={original.hostsCount} />,
    },
    {
      id: 'verdict',
      header: t_i18n('Verdict'),
      accessor: (row) => row.verdict ?? '',
      width: 170,
      sortable: true,
      // Only what was seen is judged.
      cell: ({ original }) => (original.verdict && original.matchedCount
        ? <Tag label={t_i18n(huntVerdictLabel(original.verdict))} severity={huntVerdictSeverity(original.verdict)} />
        : <span>-</span>),
    },
    {
      id: 'sources',
      header: t_i18n('Security platforms'),
      accessor: 'platforms',
      width: 200,
      hideBelow: 'md',
      cell: ({ original }) => <DataTableCell.Text value={original.platforms} />,
    },
    {
      id: 'period',
      header: t_i18n('Time range'),
      accessor: 'periodDays',
      kind: 'numeric',
      width: 130,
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
      <Text as="h2" id="hunts-title" variant="title-md" style={{ marginBottom: 8 }}>{`${t_i18n('Hunts')} (${total})`}</Text>
      <DataTable<HuntRow>
        aria-labelledby="hunts-title"
        data={rows}
        columns={columns}
        getRowId={(row) => row.id}
        getRowLabel={(row) => row.name}
        density="compact"
        manualSorting={true}
        manualPagination={true}
        pagination={{ showPageField: false }}
        rowCount={total}
        state={{ sort, pagination: { pageIndex, pageSize } }}
        onStateChange={(next) => {
          if (next.sort?.columnId !== sort?.columnId || next.sort?.direction !== sort?.direction) {
            setSort(next.sort);
            firstPage();
          } else {
            changePage(next.pagination);
          }
        }}
        refreshing={key !== deferredKey}
        onRowClick={({ original }) => navigate(`/dashboard/hunts/${original.huntId}/runs/${original.id}`)}
      >
        <DataTable.Toolbar>
          <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap', alignItems: 'center' }}>
            <SearchField
              size="sm"
              value={searchInput}
              onChange={(event) => changeSearch(event.target.value)}
              onClear={() => changeSearch('')}
              placeholder={t_i18n('Search hunts')}
              aria-label={t_i18n('Search hunts')}
            />
            <FilterSelect
              label={t_i18n('Status')}
              value={filters.status}
              onChange={setFilter('status')}
              options={(['to_approve', 'preparing', 'running', 'completed', 'partial', 'failed', 'cancelled'] as const).map((status) => ({ value: status, label: t_i18n(huntStatusLabel(status)) }))}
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
            <FilterSelect
              label={t_i18n('Verdict')}
              value={filters.verdict}
              onChange={setFilter('verdict')}
              options={(['to_review', 'malicious', 'benign', 'inconclusive'] as const).map((verdict) => ({ value: verdict, label: t_i18n(huntVerdictLabel(verdict)) }))}
            />
          </Stack>
        </DataTable.Toolbar>
        {total === 0 && !filtered && (
          <DataTable.EmptyState
            type="noData"
            title={t_i18n('No hunt yet')}
            description={t_i18n('Your hunts show up here, with what each one found.')}
          />
        )}
        {rows.length === 0 && filtered && (
          <DataTable.EmptyState type="noResults" title={t_i18n('No hunt matches these filters')} />
        )}
      </DataTable>
    </Box>
  );
};

const HuntRuns = () => {
  const { t_i18n } = useFormatter();
  return (
    <>
      <Breadcrumbs elements={[{ label: t_i18n('Threat hunting'), current: true }]} />
      <Stack spacing={3}>
        <Suspense fallback={null}>
          <HuntSourceNotice />
        </Suspense>
        <Suspense fallback={<Loader />}>
          <HuntRunsComponent />
        </Suspense>
      </Stack>
    </>
  );
};

export default HuntRuns;
