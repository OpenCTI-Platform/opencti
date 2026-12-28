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
import Drawer from '@components/common/drawer/Drawer';
import Security from '../../../utils/Security';
import { INVESTIGATION_INUPDATE } from '../../../utils/hooks/capabilities';
import { FIVE_SECONDS } from '../../../utils/Time';
import { handleError } from '../../../relay/environment';
import HuntTriage from './HuntTriage';
import HuntDetails from './HuntDetails';
import HuntLaunchDialog from './HuntLaunchDialog';
import HuntResultCell from './HuntResultCell';
import HuntSources from './HuntSources';
import HuntApproval, { HuntPreparing } from './HuntApproval';
import HuntSkippedList from './HuntSkippedList';
import useHuntRerun from './useHuntRerun';
import { investigatedEntityIds, seenEntityIds, withLinksBetween } from './huntInvestigation';
import {
  canCancelHunt,
  huntCoverageOf,
  huntOutcomeCounts,
  huntPeriodLabel,
  huntPeriodPhrase,
  huntRefusalOf,
  huntStatusLabel,
  huntStatusSeverity,
  isHuntOpen,
  isHuntWorking,
} from './huntUtils';
import { HuntRunQuery } from './__generated__/HuntRunQuery.graphql';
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
      hunt {
        id
        ...HuntDetails_hunt
        huntStartsFrom {
          id
        }
        huntLooksFor {
          id
        }
        huntScope {
          id
        }
        # Older runs are still in the list of hunts.
        runs(first: 50) {
          edges {
            node {
              id
              created_at
              hunt_status
              hunt_matched_count
              hunt_hosts_count
            }
          }
        }
      }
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
const HuntSummary = ({ hunt, children }: { hunt: HuntData; children?: React.ReactNode }) => {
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
    detail = t_i18n('{count, plural, one {on # platform} other {on # platforms}}, {period}.', { values: { count: sourcesCount, period } });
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
    <Box>
      <Text variant="title-md" as="p">
        {headline}
        <span className="text-default-secondary">{` ${detail}`}</span>
      </Text>
      <Stack direction="row" spacing={3} useFlexGap sx={{ flexWrap: 'wrap', alignItems: 'center', mt: 1 }}>
        {!running && coverage.requested > 0 && searchedAll && (
          <Fact icon="circle-check">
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
        {hunt.skipped_count > 0 && (
          <Fact icon="triangle-alert" tone="warning">
            {t_i18n('{count, plural, one {# object is} other {# objects are}} not searched', { values: { count: hunt.skipped_count } })}
          </Fact>
        )}
        {hunt.hunt_sighting_ids.length > 0 && (
          <Fact icon="eye">
            {t_i18n('{count, plural, one {# sighting recorded} other {# sightings recorded}}', { values: { count: hunt.hunt_sighting_ids.length } })}
          </Fact>
        )}
        {children}
      </Stack>
      {!running && seen === 0 && (hunt.hunt_status === 'completed' || hunt.hunt_status === 'partial') && (
        <Text variant="content-caption" as="p" className="text-default-secondary mt-2">
          {t_i18n('Not seen is not proof of absence: only the platforms and the period of this hunt were searched.')}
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
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [cancelOpen, setCancelOpen] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [launchOpen, setLaunchOpen] = useState(false);
  const [loadingLinks, setLoadingLinks] = useState(false);
  const [approveRefusal, setApproveRefusal] = useState<string | null>(null);
  const { rerun, rerunning, refusal: rerunRefusal } = useHuntRerun();
  const [commitApprove, approving] = useApiMutation<HuntRunApproveMutation>(huntRunApproveMutation);
  const [commitCancel, cancelling] = useApiMutation<HuntRunCancelMutation>(huntRunCancelMutation);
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

  const matchedEntityIds = seenEntityIds(hunt);
  const sourceNames = hunt.sources.map(({ name }) => name);
  const [firstInput, ...otherInputs] = hunt.inputs;

  const approve = () => {
    setApproveRefusal(null);
    commitApprove({
      variables: { id: hunt.id },
      onError: (error) => {
        setApproveRefusal(huntRefusalOf(error).message);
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
      navigate(otherRun ? `/dashboard/hunts/${hunt.hunt_id}/runs/${otherRun.id}` : '/dashboard/hunts');
    },
  });

  const createInvestigation = async () => {
    setLoadingLinks(true);
    try {
      const investigatedIds = await withLinksBetween(investigatedEntityIds(hunt));
      commitInvestigation({
        variables: {
          input: {
            type: 'investigation',
            name: `${t_i18n('entity_Hunt')}: ${hunt.name}`,
            investigated_entities_ids: investigatedIds,
          },
        },
        onCompleted: (response) => {
          if (response.workspaceAdd?.id) navigate(`/dashboard/workspaces/investigations/${response.workspaceAdd.id}`);
        },
      });
    } catch (error) {
      handleError(error);
    } finally {
      setLoadingLinks(false);
    }
  };

  const recordSightings = () => commitSightings({ variables: { id: hunt.id } });

  const runs = (hunt.hunt?.runs?.edges ?? []).map(({ node }) => node);
  const otherRun = runs.find((run) => run.id !== hunt.id);
  const detailsDeleted = !!hunt.hunt_details_deleted_at;
  const waiting = hunt.hunt_status === 'preparing' || hunt.hunt_status === 'to_approve';

  return (
    <>
      <Breadcrumbs elements={[
        { label: t_i18n('Threat hunting'), link: '/dashboard/hunts' },
        { label: hunt.name, current: true },
      ]}
      />
      <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start', justifyContent: 'space-between', mb: 2.5 }}>
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center' }}>
            <TitleMainEntity>{hunt.name}</TitleMainEntity>
            {hunt.hunt_status !== 'completed' && (
              <Tag label={t_i18n(huntStatusLabel(hunt.hunt_status))} severity={huntStatusSeverity(hunt.hunt_status)} />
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
            {/* Once it is searched, the summary tells the period. */}
            {[waiting ? t_i18n(huntPeriodLabel(hunt.hunt_period_days)) : null, sourceNames.join(', ')].filter(Boolean).join(' · ')}
          </Text>
        </Box>
        <Stack direction="row" spacing={1} sx={{ flexShrink: 0 }}>
          {runs.length > 1 ? (
            <Menu>
              <MenuTrigger asChild>
                <Button variant="tertiary" endIcon={<Icon name="chevron-down" size={16} />} aria-label={t_i18n('Choose a run')}>{nsdt(hunt.created_at)}</Button>
              </MenuTrigger>
              <MenuContent align="end" style={{ maxWidth: 'none', whiteSpace: 'nowrap' }}>
                {runs.map((run) => (
                  <MenuItem key={run.id} selected={run.id === hunt.id} onSelect={() => navigate(`/dashboard/hunts/${hunt.hunt_id}/runs/${run.id}`)}>
                    <Stack direction="row" spacing={3} sx={{ alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                      <span>{nsdt(run.created_at)}</span>
                      <HuntResultCell status={run.hunt_status} matchedCount={run.hunt_matched_count} hostsCount={run.hunt_hosts_count} />
                    </Stack>
                  </MenuItem>
                ))}
              </MenuContent>
            </Menu>
          ) : <Text variant="content-compact" as="span" className="flex items-center px-2 text-default-secondary">{nsdt(hunt.created_at)}</Text>}
          {hunt.hunt_status === 'running' ? (
            <Button variant="secondary" onClick={() => setCancelOpen(true)}>{t_i18n('Cancel run')}</Button>
          ) : (
            <Button variant="secondary" startIcon={<Icon name="refresh-cw" size={16} />} onClick={() => rerun(hunt.id)} disabled={running || rerunning}>
              {t_i18n('Run again')}
            </Button>
          )}
          <Menu>
            <MenuTrigger asChild>
              <IconButton priority="secondary" aria-label={t_i18n('More actions')} icon={<Icon name="ellipsis-vertical" size={16} />} />
            </MenuTrigger>
            <MenuContent align="end">
              <MenuItem onSelect={() => setDetailsOpen(true)}>{t_i18n('Hunt details')}</MenuItem>
              <MenuItem onSelect={() => setLaunchOpen(true)} disabled={running || hunt.inputs.length === 0}>{t_i18n('Run with other settings')}</MenuItem>
              {matchedEntityIds.length > 0 && (
                <Security needs={[INVESTIGATION_INUPDATE]}>
                  <MenuItem onSelect={createInvestigation} disabled={loadingLinks || creatingInvestigation}>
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
                {t_i18n('Delete this run')}
              </MenuItem>
            </MenuContent>
          </Menu>
        </Stack>
      </Stack>
      <Stack spacing={3} sx={{ pb: 3 }}>
        {rerunRefusal && (
          <Alert
            severity="error"
            title={rerunRefusal.message}
            description={rerunRefusal.retryAt ? t_i18n('You can try again after {date}.', { values: { date: nsdt(rerunRefusal.retryAt) } }) : undefined}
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
            refusal={approveRefusal}
            onApprove={approve}
            onCancel={() => setCancelOpen(true)}
          />
        )}
        {!waiting && (
          <HuntSummary hunt={hunt}>
            {hunt.hunt_sighting_ids.length === 0 && matchedEntityIds.length > 0 && !running && (
              <Button variant="secondary" size="small" onClick={recordSightings} disabled={creatingSightings}>{t_i18n('Record sightings')}</Button>
            )}
          </HuntSummary>
        )}
        {/* Before approving, what is left out is said in full. After, it is with the details of the hunt. */}
        {waiting && <HuntSkippedList skipped={hunt.skipped} count={hunt.skipped_count} />}
        {!waiting && !detailsDeleted && hunt.items.length > 0 && (
          <HuntTriage runId={hunt.id} executions={hunt.executions} items={hunt.items} />
        )}
      </Stack>
      <HuntLaunchDialog open={launchOpen} inputIds={hunt.inputs.map(({ entity_id }) => entity_id)} onClose={() => setLaunchOpen(false)} />
      <Drawer open={detailsOpen} onClose={() => setDetailsOpen(false)} title={t_i18n('Hunt details')} size="medium">
        <>
          <Stack spacing={4}>
            {hunt.hunt && <HuntDetails data={hunt.hunt} />}
            <HuntSkippedList skipped={hunt.skipped} count={hunt.skipped_count} />
            {!detailsDeleted && <HuntSources executions={hunt.executions} />}
          </Stack>
        </>
      </Drawer>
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
