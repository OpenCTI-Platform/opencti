import React, { Suspense, useEffect, useState } from 'react';
import { graphql, fetchQuery, PreloadedQuery, usePreloadedQuery, useRelayEnvironment } from 'react-relay';
import { Link as RouterLink, useNavigate, useParams } from 'react-router';
import { Box, Stack } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { Alert, Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle, Icon, IconButton, Menu, MenuContent, MenuItem, MenuTrigger, Text } from '@filigran/design-system';
import type { IconName } from '@filigran/design-system';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import Breadcrumbs from '../../../components/Breadcrumbs';
import TitleMainEntity from '../../../components/common/typography/TitleMainEntity';
import Loader from '../../../components/Loader';
import ErrorNotFound from '../../../components/ErrorNotFound';
import { useFormatter } from '../../../components/i18n';
import type { Theme } from '../../../components/Theme';
import useQueryLoading from '../../../utils/hooks/useQueryLoading';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import Security from '../../../utils/Security';
import { INVESTIGATION_INUPDATE, KNOWLEDGE_KNHUNT } from '../../../utils/hooks/capabilities';
import { FIVE_SECONDS } from '../../../utils/Time';
import HuntMatchDrawer, { HuntMatchView } from './HuntMatchDrawer';
import HuntValues from './HuntValues';
import HuntSources from './HuntSources';
import HuntApproval, { HuntPreparing } from './HuntApproval';
import HuntSkippedList from './HuntSkippedList';
import {
  canCancelHunt,
  huntCoverageOf,
  huntDurationMs,
  huntDurationParts,
  huntOutcomeCounts,
  huntOutcomeLabel,
  huntPeriodLabel,
  huntPeriodPhrase,
  huntRefusalOf,
  huntStatusLabel,
  huntStatusSeverity,
  huntVerdictLabel,
  huntVerdictSeverity,
  isHuntOpen,
  isHuntWorking,
} from './huntUtils';
import { HuntRunQuery } from './__generated__/HuntRunQuery.graphql';
import { HuntRunRerunMutation } from './__generated__/HuntRunRerunMutation.graphql';
import { HuntRunDeleteMutation } from './__generated__/HuntRunDeleteMutation.graphql';
import { HuntRunInvestigationMutation } from './__generated__/HuntRunInvestigationMutation.graphql';
import { HuntRunSightingsMutation } from './__generated__/HuntRunSightingsMutation.graphql';
import { HuntRunApproveMutation } from './__generated__/HuntRunApproveMutation.graphql';
import { HuntRunCancelMutation } from './__generated__/HuntRunCancelMutation.graphql';

const huntRunQuery = graphql`
  query HuntRunQuery($id: ID!) {
    huntRun(id: $id) {
      id
      name
      hunt_id
      created_at
      hunt_status
      hunt_period_days
      hunt_completed_at
      hunt_sighting_ids
      hunt_verdict
      hunt_details_deleted_at
      skipped_count
      skipped {
        entity_id
        entity_name
        reason
      }
      queries {
        source_id
        source_name
        item_id
        query
        error
      }
      sources {
        id
        name
      }
      hunt_source_ids
      hunt_observables_count
      hunt_rules_count
      hunt_matched_count
      hunt_hosts_count
      inputs {
        entity_id
        entity_type
        name
      }
      executions {
        source_id
        source_name
        status
        error
        retention_warning
        duration_ms
        index
        requests
        retention_days
        link
        fields {
          kind
          fields
        }
      }
      items {
        id
        type
        kind
        value
        sources {
          entity_id
          entity_type
          entity_name
        }
        outcome
        events_count
        hosts_count
        last_seen
        verdict
        verdict_date
        verdict_comment
        verdict_author {
          id
          name
        }
        searches {
          source_id
          source_name
          status
          error
          query
          link
          events_count
          hosts_count
          hosts
          host_events {
            host
            count
          }
          first_seen
          last_seen
          examples {
            timestamp
            host
            index
            event_id
            summary
          }
        }
      }
    }
  }
`;

const huntRunRerunMutation = graphql`
  mutation HuntRunRerunMutation($id: ID!) {
    huntRunRerun(id: $id) {
      id
      hunt_id
    }
  }
`;

const huntRunDeleteMutation = graphql`
  mutation HuntRunDeleteMutation($id: ID!) {
    huntRunDelete(id: $id)
  }
`;

const huntRunSightingsMutation = graphql`
  mutation HuntRunSightingsMutation($id: ID!) {
    huntRunCreateSightings(id: $id) {
      id
      hunt_sighting_ids
    }
  }
`;

const huntRunInvestigationMutation = graphql`
  mutation HuntRunInvestigationMutation($input: WorkspaceAddInput!) {
    workspaceAdd(input: $input) {
      id
    }
  }
`;

const huntRunApproveMutation = graphql`
  mutation HuntRunApproveMutation($id: ID!) {
    huntRunApprove(id: $id) {
      id
      hunt_status
    }
  }
`;

const huntRunCancelMutation = graphql`
  mutation HuntRunCancelMutation($id: ID!) {
    huntRunCancel(id: $id) {
      id
      hunt_status
    }
  }
`;

type HuntData = NonNullable<HuntRunQuery['response']['huntRun']>;

const FACT_TONES = { success: 'text-feedback-success-primary', warning: 'text-feedback-warning-primary', error: 'text-feedback-error-primary' };

// One quiet fact under the verdict. Only what needs attention takes a color.
const Fact = ({ icon, tone, children }: { icon: IconName; tone?: keyof typeof FACT_TONES; children: React.ReactNode }) => (
  <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
    <span className={tone ? FACT_TONES[tone] : 'text-default-secondary'} style={{ display: 'inline-flex' }}><Icon name={icon} size={16} /></span>
    <Text variant="content-compact" className="text-default-secondary">{children}</Text>
  </Stack>
);

// The answer to "was any of this seen here?", in one sentence, then what that answer rests on.
const HuntSummary = ({ hunt }: { hunt: HuntData }) => {
  const { t_i18n } = useFormatter();
  const running = isHuntOpen(hunt.hunt_status);
  // From the summary: the details of an old hunt are deleted.
  const total = hunt.hunt_observables_count + hunt.hunt_rules_count;
  const seen = hunt.hunt_matched_count ?? 0;
  const period = t_i18n(huntPeriodPhrase(hunt.hunt_period_days));
  const coverage = huntCoverageOf(hunt.items);
  // Once the details are deleted, only the counts of the summary are left.
  const detailed = !hunt.hunt_details_deleted_at;
  const outcomes = huntOutcomeCounts(hunt.items);
  const allNotSeen = detailed && outcomes.length === 1 && outcomes[0].outcome === 'not_seen';
  const sourcesCount = hunt.hunt_source_ids.length;
  const durationMs = huntDurationMs(hunt.created_at, hunt.hunt_completed_at);
  const duration = durationMs === null ? null : huntDurationParts(durationMs);

  let headline: string;
  let detail: string;
  if (hunt.hunt_status === 'preparing') {
    headline = t_i18n('Preparing the queries');
    detail = t_i18n('Nothing is searched yet.');
  } else if (hunt.hunt_status === 'to_approve') {
    headline = t_i18n('To approve');
    detail = t_i18n('Nothing is searched yet.');
  } else if (running) {
    headline = t_i18n('Searching {count, plural, one {# item} other {# items}}…', { values: { count: total } });
    detail = t_i18n('{count, plural, one {in # source} other {in # sources}}, {period}.', { values: { count: sourcesCount, period } });
  } else if (hunt.hunt_status === 'failed') {
    headline = t_i18n('The search failed');
    detail = t_i18n('Nothing could be searched: this is not a negative result.');
  } else if (seen > 0) {
    headline = t_i18n('{seen} of {total, plural, one {# item} other {# items}} seen', { values: { seen, total } });
    detail = t_i18n('{hosts, plural, one {on # host} other {on # hosts}} {period}.', { values: { hosts: hunt.hunt_hosts_count ?? 0, period } });
  } else if (hunt.hunt_status === 'cancelled') {
    headline = t_i18n('The hunt was cancelled');
    detail = t_i18n('What was not searched is unknown.');
  } else if (hunt.hunt_status === 'partial' || !allNotSeen) {
    // Part of it has no answer: "not seen" would say more than what was searched.
    headline = t_i18n('Nothing seen in what could be searched');
    detail = `${period}.`;
  } else {
    headline = t_i18n('{total, plural, one {It was not seen} other {None of the # items was seen}}', { values: { total } });
    detail = `${period}.`;
  }

  const searchedAll = coverage.searched === coverage.requested;
  return (
    <Box sx={{ px: 3, py: 2.5, borderRadius: '4px', border: '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)', background: 'var(--bg-elevation-default-layer-1)' }}>
      <Text variant="title-md" as="p">
        {headline}
        <span className="text-default-secondary">{` ${detail}`}</span>
      </Text>
      {!running && outcomes.length > 0 && !allNotSeen && (
        <Text variant="content-compact" as="p" className="mt-1">
          {outcomes.map(({ outcome, count }) => `${t_i18n(huntOutcomeLabel(outcome))}: ${count}`).join(' · ')}
        </Text>
      )}
      <Stack direction="row" spacing={3} useFlexGap sx={{ flexWrap: 'wrap', mt: 1.5 }}>
        {!running && coverage.requested > 0 && searchedAll && (
          <Fact icon="circle-check" tone="success">
            {t_i18n('All {count, plural, one {# search} other {# searches}} done', { values: { count: coverage.requested } })}
          </Fact>
        )}
        {!running && coverage.requested > 0 && !searchedAll && (
          <Fact icon="triangle-alert" tone={coverage.failed > 0 ? 'error' : 'warning'}>
            {[
              t_i18n('{searched} of {requested} searches complete', { values: { searched: coverage.searched, requested: coverage.requested } }),
              coverage.incomplete > 0 ? t_i18n('{count} incomplete', { values: { count: coverage.incomplete } }) : null,
              coverage.unsupported > 0 ? t_i18n('{count} not searchable', { values: { count: coverage.unsupported } }) : null,
              coverage.failed > 0 ? t_i18n('{count} failed', { values: { count: coverage.failed } }) : null,
            ].filter(Boolean).join(' · ')}
          </Fact>
        )}
        {hunt.executions.filter((execution) => execution.retention_warning).map((execution) => (
          <Fact key={execution.source_id} icon="history" tone="warning">
            {t_i18n('{source} keeps fewer days than this hunt covers: older events were not searched', { values: { source: execution.source_name } })}
          </Fact>
        ))}
        {!running && duration !== null && (
          <Fact icon="clock">
            {{
              ms: t_i18n('Took {count} ms', { values: { count: duration.amount } }),
              s: t_i18n('Took {seconds} s', { values: { seconds: duration.amount } }),
              min: t_i18n('Took {count} min', { values: { count: duration.amount } }),
            }[duration.unit]}
          </Fact>
        )}
      </Stack>
      {!running && seen === 0 && (hunt.hunt_status === 'completed' || hunt.hunt_status === 'partial') && (
        <Text variant="content-caption" as="p" className="text-default-secondary mt-2">
          {t_i18n('Not seen is not proof of absence: only the sources and the period of this hunt were searched.')}
        </Text>
      )}
    </Box>
  );
};

const HuntRunComponent = ({ queryRef, runId }: { queryRef: PreloadedQuery<HuntRunQuery>; runId: string }) => {
  const { t_i18n, nsdt } = useFormatter();
  const theme = useTheme<Theme>();
  const navigate = useNavigate();
  const environment = useRelayEnvironment();
  const { huntRun: hunt } = usePreloadedQuery(huntRunQuery, queryRef);
  const [selectedMatch, setSelectedMatch] = useState<HuntMatchView | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [cancelOpen, setCancelOpen] = useState(false);
  const [refusal, setRefusal] = useState<{ action: 'approve' | 'rerun'; message: string; retryAt: string | null } | null>(null);
  const [commitApprove, approving] = useApiMutation<HuntRunApproveMutation>(huntRunApproveMutation);
  const [commitCancel, cancelling] = useApiMutation<HuntRunCancelMutation>(huntRunCancelMutation);
  const [commitRerun, rerunning] = useApiMutation<HuntRunRerunMutation>(huntRunRerunMutation);
  const [commitDelete, deleting] = useApiMutation<HuntRunDeleteMutation>(huntRunDeleteMutation);
  const [commitInvestigation, creatingInvestigation] = useApiMutation<HuntRunInvestigationMutation>(huntRunInvestigationMutation);
  const [commitSightings, creatingSightings] = useApiMutation<HuntRunSightingsMutation>(huntRunSightingsMutation, undefined, {
    successMessage: t_i18n('Sightings recorded'),
  });

  const working = !!hunt && isHuntWorking(hunt.hunt_status);
  const running = !!hunt && isHuntOpen(hunt.hunt_status);
  const refresh = () => {
    fetchQuery(environment, huntRunQuery, { id: runId }, { fetchPolicy: 'network-only' }).subscribe({});
  };
  // While the sources are searched, the page follows the hunt on its own.
  useEffect(() => {
    if (!working) return undefined;
    const interval = setInterval(refresh, FIVE_SECONDS);
    return () => clearInterval(interval);
  }, [working, runId]);

  if (!hunt) return <ErrorNotFound />;

  const matchedEntityIds = Array.from(new Set(hunt.items.filter((item) => item.outcome === 'seen').flatMap((item) => item.sources.map(({ entity_id }) => entity_id))));
  const sourceNames = hunt.sources.map(({ name }) => name);
  const [firstInput, ...otherInputs] = hunt.inputs;

  const rerun = () => {
    setRefusal(null);
    commitRerun({
      variables: { id: hunt.id },
      onError: (error) => setRefusal({ action: 'rerun', ...huntRefusalOf(error) }),
      onCompleted: (response) => {
        const run = response.huntRunRerun;
        if (run) navigate(`/dashboard/hunts/${run.hunt_id}/runs/${run.id}`);
      },
    });
  };

  const approve = () => {
    setRefusal(null);
    commitApprove({
      variables: { id: hunt.id },
      onError: (error) => {
        setRefusal({ action: 'approve', ...huntRefusalOf(error) });
        refresh();
      },
      onCompleted: refresh,
    });
  };

  const cancel = () => commitCancel({
    variables: { id: hunt.id },
    onError: () => {
      setCancelOpen(false);
      refresh();
    },
    onCompleted: () => {
      setCancelOpen(false);
      refresh();
    },
  });

  const remove = () => commitDelete({
    variables: { id: hunt.id },
    onCompleted: () => {
      navigate('/dashboard/hunts');
    },
  });

  const createInvestigation = () => commitInvestigation({
    variables: {
      input: {
        type: 'investigation',
        name: `${t_i18n('entity_Hunt')}: ${hunt.name}`,
        investigated_entities_ids: matchedEntityIds,
      },
    },
    onCompleted: (response) => {
      if (response.workspaceAdd?.id) navigate(`/dashboard/workspaces/investigations/${response.workspaceAdd.id}`);
    },
  });

  const recordSightings = () => commitSightings({ variables: { id: hunt.id } });

  const sightingsCount = hunt.hunt_sighting_ids.length;
  const detailsDeleted = !!hunt.hunt_details_deleted_at;
  const waiting = hunt.hunt_status === 'preparing' || hunt.hunt_status === 'to_approve';

  return (
    <>
      <Breadcrumbs elements={[
        { label: t_i18n('Threat hunting'), link: '/dashboard/hunts' },
        { label: hunt.name, link: `/dashboard/hunts/${hunt.hunt_id}` },
        { label: nsdt(hunt.created_at), current: true },
      ]}
      />
      <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start', justifyContent: 'space-between', mb: 2.5 }}>
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center' }}>
            <TitleMainEntity>{hunt.name}</TitleMainEntity>
            {hunt.hunt_status !== 'completed' && (
              <Tag label={t_i18n(huntStatusLabel(hunt.hunt_status))} severity={huntStatusSeverity(hunt.hunt_status)} />
            )}
            {hunt.hunt_verdict && (
              <Tag label={`${t_i18n('Verdict')}: ${t_i18n(huntVerdictLabel(hunt.hunt_verdict))}`} severity={huntVerdictSeverity(hunt.hunt_verdict)} />
            )}
          </Stack>
          <Text variant="content-compact" as="p" className="mt-1 text-default-secondary">
            {firstInput && (
              <>
                {`${t_i18n('From')} `}
                <RouterLink to={`/dashboard/id/${firstInput.entity_id}`} className="text-feedback-info-primary">{firstInput.name}</RouterLink>
                {otherInputs.length > 0 && ` ${t_i18n('and {count, plural, one {# other} other {# others}}', { values: { count: otherInputs.length } })}`}
                {' · '}
              </>
            )}
            {[t_i18n(huntPeriodLabel(hunt.hunt_period_days)), sourceNames.join(', '), nsdt(hunt.created_at)].filter(Boolean).join(' · ')}
          </Text>
        </Box>
        <Stack direction="row" spacing={1} sx={{ flexShrink: 0 }}>
          <Menu>
            <MenuTrigger asChild>
              <IconButton priority="secondary" aria-label={t_i18n('More actions')} icon={<Icon name="ellipsis-vertical" size={16} />} />
            </MenuTrigger>
            <MenuContent align="end">
              {matchedEntityIds.length > 0 && (
                <Security needs={[INVESTIGATION_INUPDATE]}>
                  <MenuItem onSelect={createInvestigation} disabled={creatingInvestigation}>
                    {t_i18n('Create investigation')}
                  </MenuItem>
                </Security>
              )}
              <MenuItem
                startIcon={<Icon name="trash-2" size={16} className="text-icon-error" />}
                // FDS-WORKAROUND #64: MenuItem has no destructive tone — see fds-migration/LIBRARY-FEEDBACK.md #64
                style={{ color: theme.palette.error.main }}
                onSelect={() => setDeleteOpen(true)}
              >
                {t_i18n('Delete')}
              </MenuItem>
            </MenuContent>
          </Menu>
          {hunt.hunt_status === 'running' && (
            <Button variant="secondary" onClick={() => setCancelOpen(true)}>{t_i18n('Cancel run')}</Button>
          )}
          <Button variant="secondary" startIcon={<Icon name="refresh-cw" size={16} />} onClick={rerun} disabled={running || rerunning}>
            {t_i18n('Run again')}
          </Button>
          {sightingsCount > 0 && (
            <Text variant="content-compact" as="span" className="flex items-center gap-1 px-2 text-default-secondary">
              <Icon name="circle-check" size={16} className="text-feedback-success-primary" />
              {t_i18n('{count, plural, one {# sighting recorded} other {# sightings recorded}}', { values: { count: sightingsCount } })}
            </Text>
          )}
          {sightingsCount === 0 && matchedEntityIds.length > 0 && (
            <Security needs={[KNOWLEDGE_KNHUNT]}>
              <Button variant="secondary" onClick={recordSightings} disabled={running || creatingSightings}>
                {t_i18n('Record sightings')}
              </Button>
            </Security>
          )}
        </Stack>
      </Stack>
      <Stack spacing={3} sx={{ pb: 3 }}>
        {refusal?.action === 'rerun' && (
          <Alert
            severity="error"
            title={refusal.message}
            description={refusal.retryAt ? t_i18n('You can try again after {date}.', { values: { date: nsdt(refusal.retryAt) } }) : undefined}
          />
        )}
        {hunt.hunt_details_deleted_at && (
          <Alert
            severity="info"
            title={t_i18n('The details of this run were deleted')}
            description={t_i18n('Hosts, queries and results were deleted on {date}, after the retention period. The summary and the sightings remain.', {
              values: { date: nsdt(hunt.hunt_details_deleted_at) },
            })}
          />
        )}
        {hunt.hunt_status === 'preparing' && <HuntPreparing onCancel={() => setCancelOpen(true)} />}
        {hunt.hunt_status === 'to_approve' && (
          <HuntApproval
            items={hunt.items}
            queries={hunt.queries}
            approving={approving}
            refusal={refusal?.action === 'approve' ? refusal.message : null}
            onApprove={approve}
            onCancel={() => setCancelOpen(true)}
          />
        )}
        {!waiting && <HuntSummary hunt={hunt} />}
        <HuntSkippedList skipped={hunt.skipped} count={hunt.skipped_count} />
        {!waiting && !detailsDeleted && hunt.items.length > 0 && (
          <HuntValues runId={hunt.id} executions={hunt.executions} items={hunt.items} onOpenMatch={setSelectedMatch} />
        )}
        {!detailsDeleted && <HuntSources executions={hunt.executions} />}
      </Stack>
      <HuntMatchDrawer match={selectedMatch} onClose={() => setSelectedMatch(null)} />
      <Dialog open={cancelOpen && canCancelHunt(hunt.hunt_status)} onOpenChange={(isOpen) => !isOpen && setCancelOpen(false)}>
        <DialogContent size="sm">
          <DialogTitle>
            <Text as="span" variant="title-md">{t_i18n('Cancel this run?')}</Text>
          </DialogTitle>
          <DialogBody>
            <Text variant="content-base">{t_i18n('The platforms stop searching. What they already reported is kept, with its sightings.')}</Text>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setCancelOpen(false)}>{t_i18n('Keep running')}</Button>
            <Button intent="destructive" onClick={cancel} disabled={cancelling}>{t_i18n('Cancel run')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={deleteOpen} onOpenChange={(isOpen) => !isOpen && setDeleteOpen(false)}>
        <DialogContent size="sm">
          <DialogTitle>
            <Text as="span" variant="title-md">{t_i18n('Delete this run?')}</Text>
          </DialogTitle>
          <DialogBody>
            <Text variant="content-base">{t_i18n('This run and its results are deleted. The hunt and the intelligence it searched for are kept.')}</Text>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setDeleteOpen(false)}>{t_i18n('Cancel')}</Button>
            <Button intent="destructive" onClick={remove} disabled={deleting}>{t_i18n('Delete')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
};

const HuntRun = () => {
  const { runId } = useParams() as { runId: string };
  const queryRef = useQueryLoading<HuntRunQuery>(huntRunQuery, { id: runId });
  return (
    <Suspense fallback={<Loader />}>
      {queryRef && <HuntRunComponent key={runId} queryRef={queryRef} runId={runId} />}
    </Suspense>
  );
};

export default HuntRun;
