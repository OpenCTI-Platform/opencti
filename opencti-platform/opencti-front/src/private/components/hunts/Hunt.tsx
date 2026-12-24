import React, { Suspense, useEffect, useState } from 'react';
import { fetchQuery, graphql, useLazyLoadQuery, useRelayEnvironment } from 'react-relay';
import { Link as RouterLink, useNavigate, useParams } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Text } from '@filigran/design-system';
import { DataTable, DataTableCell, type DataTableColumn } from '@filigran/design-system/data-table';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import Card from '@common/card/Card';
import Label from '@common/label/Label';
import Breadcrumbs from '../../../components/Breadcrumbs';
import TitleMainEntity from '../../../components/common/typography/TitleMainEntity';
import Loader from '../../../components/Loader';
import ErrorNotFound from '../../../components/ErrorNotFound';
import ExpandableMarkdown from '../../../components/ExpandableMarkdown';
import ItemAuthor from '../../../components/ItemAuthor';
import ItemIcon from '../../../components/ItemIcon';
import ItemMarkings from '../../../components/ItemMarkings';
import { useFormatter } from '../../../components/i18n';
import useGranted, { KNOWLEDGE_KNHUNT } from '../../../utils/hooks/useGranted';
import { FIVE_SECONDS } from '../../../utils/Time';
import HuntResultCell from './HuntResultCell';
import { huntPeriodLabel, huntVerdictLabel, huntVerdictSeverity, type HuntStatusValue, type HuntVerdictValue, isHuntWorking } from './huntUtils';
import { HuntQuery } from './__generated__/HuntQuery.graphql';

const RUNS_STEP = 25;

// Runs need the right to hunt: without it they are not asked for, and the page still shows the hunt.
export const huntQuery = graphql`
  query HuntQuery($id: String!, $canSeeRuns: Boolean!, $runs: Int!) {
    hunt(id: $id) {
      id
      name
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
      runs(first: $runs) @include(if: $canSeeRuns) {
        pageInfo {
          globalCount
        }
        edges {
          node {
            id
            created_at
            hunt_status
            hunt_period_days
            hunt_verdict
            hunt_matched_count
            hunt_hosts_count
            sources {
              id
              name
            }
          }
        }
      }
    }
  }
`;

interface RunRow {
  id: string;
  createdAt: string;
  status: HuntStatusValue;
  periodDays: number;
  verdict: HuntVerdictValue | null | undefined;
  matchedCount: number | null | undefined;
  hostsCount: number | null | undefined;
  platforms: string;
}

const EntityLinks = ({ entities }: { entities: ReadonlyArray<{ id: string; type: string; name: string }> }) => {
  if (entities.length === 0) return <Text variant="content-compact">-</Text>;
  return (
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
};

const Field = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <Box sx={{ minWidth: 0 }}>
    <Label>{label}</Label>
    {children}
  </Box>
);

const HuntComponent = ({ huntId }: { huntId: string }) => {
  const { t_i18n, nsdt, rd, fldt } = useFormatter();
  const navigate = useNavigate();
  const environment = useRelayEnvironment();
  const canSeeRuns = useGranted([KNOWLEDGE_KNHUNT]);
  const [runsCount, setRunsCount] = useState(RUNS_STEP);
  const variables = { id: huntId, canSeeRuns, runs: runsCount };
  const { hunt } = useLazyLoadQuery<HuntQuery>(huntQuery, variables, { fetchPolicy: 'store-and-network' });

  const runs: RunRow[] = (hunt?.runs?.edges ?? []).map(({ node }) => ({
    id: node.id,
    createdAt: node.created_at,
    status: node.hunt_status,
    periodDays: node.hunt_period_days,
    verdict: node.hunt_verdict,
    matchedCount: node.hunt_matched_count,
    hostsCount: node.hunt_hosts_count,
    platforms: node.sources.map(({ name }) => name).join(', '),
  }));
  const working = runs.some((run) => isHuntWorking(run.status));
  useEffect(() => {
    if (!working) return undefined;
    const interval = setInterval(() => {
      fetchQuery(environment, huntQuery, variables, { fetchPolicy: 'network-only' }).subscribe({});
    }, FIVE_SECONDS);
    return () => clearInterval(interval);
  }, [working, huntId, runsCount]);

  if (!hunt) return <ErrorNotFound />;

  const columns: DataTableColumn<RunRow>[] = ([
    {
      id: 'created_at',
      header: t_i18n('Launched'),
      accessor: 'createdAt',
      kind: 'date',
      rowHeader: true,
      width: 160,
      cell: ({ original }) => <DataTableCell.Date value={rd(original.createdAt)} fullValue={fldt(original.createdAt)} />,
    },
    {
      id: 'result',
      header: t_i18n('Result'),
      accessor: 'status',
      width: 240,
      cell: ({ original }) => <HuntResultCell status={original.status} matchedCount={original.matchedCount} hostsCount={original.hostsCount} />,
    },
    {
      id: 'verdict',
      header: t_i18n('Verdict'),
      accessor: (row) => row.verdict ?? '',
      width: 170,
      cell: ({ original }) => (original.verdict
        ? <Tag label={t_i18n(huntVerdictLabel(original.verdict))} severity={huntVerdictSeverity(original.verdict)} />
        : <span>-</span>),
    },
    {
      id: 'sources',
      header: t_i18n('Security platforms'),
      accessor: 'platforms',
      width: 'fill',
      cell: ({ original }) => <DataTableCell.Text value={original.platforms || '-'} />,
    },
    {
      id: 'period',
      header: t_i18n('Time range'),
      accessor: 'periodDays',
      width: 150,
      cell: ({ original }) => <DataTableCell.Text value={t_i18n(huntPeriodLabel(original.periodDays))} />,
    },
  ] as DataTableColumn<RunRow>[]).map((column) => ({ ...column, resizable: false, hideable: false }));

  const startsFrom = (hunt.huntStartsFrom ?? []).map((entity) => ({ id: entity.id, type: entity.entity_type, name: entity.representative.main }));
  const looksFor = (hunt.huntLooksFor ?? []).map((technique) => ({
    id: technique.id,
    type: 'Attack-Pattern',
    name: technique.x_mitre_id ? `[${technique.x_mitre_id}] ${technique.name}` : technique.name,
  }));
  const platforms = (hunt.huntScope ?? []).map((platform) => ({ id: platform.id, type: 'SecurityPlatform', name: platform.name }));

  return (
    <>
      <Breadcrumbs elements={[
        canSeeRuns ? { label: t_i18n('Threat hunting'), link: '/dashboard/hunts' } : { label: t_i18n('Threat hunting') },
        { label: hunt.name, current: true },
      ]}
      />
      <Box sx={{ mb: 2.5 }}>
        <TitleMainEntity>{hunt.name}</TitleMainEntity>
      </Box>
      <Stack spacing={3} sx={{ pb: 3 }}>
        <Card title={t_i18n('Details')}>
          <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 3 }}>
            <Field label={t_i18n('Description')}>
              {hunt.description ? <ExpandableMarkdown source={hunt.description} limit={600} /> : <Text variant="content-compact">-</Text>}
            </Field>
            <Field label={t_i18n('Hypothesis')}>
              {hunt.hypothesis ? <ExpandableMarkdown source={hunt.hypothesis} limit={600} /> : <Text variant="content-compact">-</Text>}
            </Field>
            <Field label={t_i18n('Starts from')}><EntityLinks entities={startsFrom} /></Field>
            <Field label={t_i18n('Looks for')}><EntityLinks entities={looksFor} /></Field>
            <Field label={t_i18n('Security platforms')}><EntityLinks entities={platforms} /></Field>
            <Field label={t_i18n('Time range')}><Text variant="content-compact">{t_i18n(huntPeriodLabel(hunt.hunt_period_days))}</Text></Field>
            <Field label={t_i18n('Marking')}><ItemMarkings markingDefinitions={hunt.objectMarking ?? []} /></Field>
            <Field label={t_i18n('Author')}><ItemAuthor createdBy={hunt.createdBy} /></Field>
            <Field label={t_i18n('Labels')}>
              <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                {(hunt.objectLabel ?? []).map((label) => <Tag key={label.id} label={label.value} color={label.color} />)}
                {(hunt.objectLabel ?? []).length === 0 && <Text variant="content-compact">-</Text>}
              </Stack>
            </Field>
            <Field label={t_i18n('Creation date')}><Text variant="content-compact">{nsdt(hunt.created_at)}</Text></Field>
          </Box>
        </Card>
        {canSeeRuns && (
          <Box>
            <Text as="h2" id="hunt-runs-title" variant="title-md" style={{ marginBottom: 8 }}>{`${t_i18n('Runs')} (${hunt.runs?.pageInfo.globalCount ?? runs.length})`}</Text>
            <DataTable<RunRow>
              aria-labelledby="hunt-runs-title"
              data={runs}
              columns={columns}
              getRowId={(row) => row.id}
              getRowLabel={(row) => fldt(row.createdAt)}
              density="compact"
              defaultPageSize={100}
              onRowClick={(row) => navigate(`/dashboard/hunts/${hunt.id}/runs/${row.id}`)}
            >
              {runs.length === 0 && <DataTable.EmptyState type="noData" title={t_i18n('No run you can see')} />}
            </DataTable>
            {runs.length < (hunt.runs?.pageInfo.globalCount ?? 0) && (
              <Button variant="secondary" size="small" onClick={() => setRunsCount((count) => count + RUNS_STEP)}>{t_i18n('Load more')}</Button>
            )}
          </Box>
        )}
      </Stack>
    </>
  );
};

const Hunt = () => {
  const { huntId } = useParams() as { huntId: string };
  return (
    <Suspense fallback={<Loader />}>
      <HuntComponent key={huntId} huntId={huntId} />
    </Suspense>
  );
};

export default Hunt;
