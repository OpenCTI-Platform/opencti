import React, { Suspense, useEffect, useState } from 'react';
import { graphql, fetchQuery, PreloadedQuery, usePreloadedQuery, useRelayEnvironment } from 'react-relay';
import { Link as RouterLink, useNavigate, useParams } from 'react-router';
import { Box, Stack } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle, Icon, IconButton, Menu, MenuContent, MenuItem, MenuTrigger, Text } from '@filigran/design-system';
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
import { INVESTIGATION_INUPDATE, KNOWLEDGE_KNUPDATE } from '../../../utils/hooks/capabilities';
import { FIVE_SECONDS } from '../../../utils/Time';
import HuntMatchDrawer, { HuntMatchView } from './HuntMatchDrawer';
import HuntValues from './HuntValues';
import HuntSources from './HuntSources';
import { huntDurationMs, huntDurationParts, huntPeriodLabel, huntPeriodPhrase, huntStatusLabel, huntStatusSeverity } from './huntUtils';
import { HuntQuery } from './__generated__/HuntQuery.graphql';
import { HuntRerunMutation } from './__generated__/HuntRerunMutation.graphql';
import { HuntDeleteMutation } from './__generated__/HuntDeleteMutation.graphql';
import { HuntInvestigationMutation } from './__generated__/HuntInvestigationMutation.graphql';
import { HuntSightingsMutation } from './__generated__/HuntSightingsMutation.graphql';
import { HuntCaseMutation } from './__generated__/HuntCaseMutation.graphql';

const huntQuery = graphql`
  query HuntQuery($id: ID!) {
    hunt(id: $id) {
      id
      name
      created_at
      hunt_status
      hunt_period_days
      hunt_completed_at
      hunt_sighting_ids
      hunt_case_id
      hunt_source_ids
      hunt_observables_count
      hunt_matched_count
      hunt_hosts_count
      inputs {
        entity_id
        entity_type
        name
      }
      coverage {
        requested
        searched
        unsupported
        failed
      }
      executions {
        source_id
        source_name
        status
        error
        searched
        unsupported
        failed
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
      values {
        kind
        value
        entity_id
        entity_type
        entity_name
        outcome
        events_count
        hosts_count
        last_seen
        searches {
          source_id
          source_name
          status
          query
          link
        }
      }
      matches {
        kind
        value
        entity_id
        source_id
        source_name
        events_count
        hosts
        host_events {
          host
          count
        }
        hosts_count
        first_seen
        last_seen
        link
        evidences {
          timestamp
          host
          index
          event_id
          summary
        }
      }
    }
  }
`;

const huntRerunMutation = graphql`
  mutation HuntRerunMutation($id: ID!) {
    huntRerun(id: $id) {
      id
    }
  }
`;

const huntDeleteMutation = graphql`
  mutation HuntDeleteMutation($id: ID!) {
    huntDelete(id: $id)
  }
`;

const huntSightingsMutation = graphql`
  mutation HuntSightingsMutation($id: ID!) {
    huntCreateSightings(id: $id) {
      id
      hunt_sighting_ids
    }
  }
`;

const huntCaseMutation = graphql`
  mutation HuntCaseMutation($id: ID!) {
    huntCreateCase(id: $id) {
      id
      hunt_case_id
    }
  }
`;

const huntInvestigationMutation = graphql`
  mutation HuntInvestigationMutation($input: WorkspaceAddInput!) {
    workspaceAdd(input: $input) {
      id
    }
  }
`;

type HuntData = NonNullable<HuntQuery['response']['hunt']>;

const FACT_TONES = { success: 'text-feedback-success-primary', warning: 'text-feedback-warning-primary', error: 'text-feedback-error-primary' };

// One quiet fact under the verdict. Only what needs attention takes a color.
const Fact = ({ icon, tone, children }: { icon: IconName; tone?: keyof typeof FACT_TONES; children: React.ReactNode }) => (
  <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
    <span className={tone ? FACT_TONES[tone] : 'text-default-secondary'} style={{ display: 'inline-flex' }}><Icon name={icon} size={16} /></span>
    <Text variant="content-compact" className="text-default-secondary">{children}</Text>
  </Stack>
);

// The answer to "was any of this seen here?", in one sentence, then what that answer rests on.
const HuntVerdict = ({ hunt }: { hunt: HuntData }) => {
  const { t_i18n } = useFormatter();
  const running = hunt.hunt_status === 'running';
  const total = hunt.hunt_observables_count;
  const seen = hunt.values.filter((value) => value.outcome === 'seen').length;
  const period = t_i18n(huntPeriodPhrase(hunt.hunt_period_days));
  const { coverage } = hunt;
  const sourcesCount = hunt.hunt_source_ids.length;
  const durationMs = huntDurationMs(hunt.created_at, hunt.hunt_completed_at);
  const duration = durationMs === null ? null : huntDurationParts(durationMs);

  let headline: string;
  let detail: string;
  if (running) {
    headline = t_i18n('Searching {count, plural, one {# value} other {# values}}…', { values: { count: total } });
    detail = t_i18n('{count, plural, one {in # source} other {in # sources}}, {period}.', { values: { count: sourcesCount, period } });
  } else if (hunt.hunt_status === 'failed') {
    headline = t_i18n('The search failed');
    detail = t_i18n('No value could be searched: this is not a negative result.');
  } else if (seen > 0) {
    headline = t_i18n('{seen} of {total, plural, one {# value} other {# values}} seen', { values: { seen, total } });
    detail = t_i18n('{hosts, plural, one {on # host} other {on # hosts}} {period}.', { values: { hosts: hunt.hunt_hosts_count ?? 0, period } });
  } else {
    headline = t_i18n('{total, plural, one {The value was not seen} other {None of the # values was seen}}', { values: { total } });
    detail = `${period}.`;
  }

  const searchedAll = coverage.failed === 0 && coverage.unsupported === 0;
  return (
    <Box sx={{ px: 3, py: 2.5, borderRadius: '4px', border: '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)', background: 'var(--bg-elevation-default-layer-1)' }}>
      <Text variant="title-md" as="p">
        {headline}
        <span className="text-default-secondary">{` ${detail}`}</span>
      </Text>
      <Stack direction="row" spacing={3} useFlexGap sx={{ flexWrap: 'wrap', mt: 1.5 }}>
        {!running && searchedAll && (
          <Fact icon="circle-check" tone="success">
            {t_i18n('All {count, plural, one {# search} other {# searches}} done', { values: { count: coverage.requested } })}
          </Fact>
        )}
        {!running && !searchedAll && (
          <Fact icon="triangle-alert" tone={coverage.failed > 0 ? 'error' : 'warning'}>
            {[
              t_i18n('{searched} of {requested} searches done', { values: { searched: coverage.searched, requested: coverage.requested } }),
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
      {!running && seen === 0 && hunt.hunt_status !== 'failed' && (
        <Text variant="content-caption" as="p" className="text-default-secondary mt-2">
          {t_i18n('Not seen is not proof of absence: only the sources and the period of this hunt were searched.')}
        </Text>
      )}
    </Box>
  );
};

const HuntComponent = ({ queryRef, huntId }: { queryRef: PreloadedQuery<HuntQuery>; huntId: string }) => {
  const { t_i18n, nsdt } = useFormatter();
  const theme = useTheme<Theme>();
  const navigate = useNavigate();
  const environment = useRelayEnvironment();
  const { hunt } = usePreloadedQuery(huntQuery, queryRef);
  const [selectedMatch, setSelectedMatch] = useState<HuntMatchView | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [commitRerun, rerunning] = useApiMutation<HuntRerunMutation>(huntRerunMutation);
  const [commitDelete, deleting] = useApiMutation<HuntDeleteMutation>(huntDeleteMutation);
  const [commitInvestigation, creatingInvestigation] = useApiMutation<HuntInvestigationMutation>(huntInvestigationMutation);
  const [commitSightings, creatingSightings] = useApiMutation<HuntSightingsMutation>(huntSightingsMutation, undefined, {
    successMessage: t_i18n('Sightings recorded'),
  });
  const [commitCase, creatingCase] = useApiMutation<HuntCaseMutation>(huntCaseMutation);

  const running = hunt?.hunt_status === 'running';
  // While the sources are searched, the page follows the hunt on its own.
  useEffect(() => {
    if (!running) return undefined;
    const interval = setInterval(() => {
      fetchQuery(environment, huntQuery, { id: huntId }, { fetchPolicy: 'network-only' }).subscribe({});
    }, FIVE_SECONDS);
    return () => clearInterval(interval);
  }, [running, huntId]);

  if (!hunt) return <ErrorNotFound />;

  const matchedEntityIds = Array.from(new Set(hunt.values.filter((value) => value.outcome === 'seen').map((value) => value.entity_id)));
  const sourceNames = Array.from(new Set(hunt.executions.map((execution) => execution.source_name)));
  const [firstInput, ...otherInputs] = hunt.inputs;
  const selectedQuery = selectedMatch
    ? hunt.values
      .find((value) => value.kind === selectedMatch.kind && value.value === selectedMatch.value)
      ?.searches.find((search) => search.source_name === selectedMatch.source_name)?.query ?? null
    : null;

  const rerun = () => commitRerun({
    variables: { id: hunt.id },
    onCompleted: (response) => {
      if (response.huntRerun?.id) navigate(`/dashboard/hunts/${response.huntRerun.id}`);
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
        name: `${t_i18n('Hunt')}: ${hunt.name}`,
        investigated_entities_ids: matchedEntityIds,
      },
    },
    onCompleted: (response) => {
      if (response.workspaceAdd?.id) navigate(`/dashboard/workspaces/investigations/${response.workspaceAdd.id}`);
    },
  });

  const recordSightings = () => commitSightings({ variables: { id: hunt.id } });

  const openCase = () => {
    if (hunt.hunt_case_id) {
      navigate(`/dashboard/cases/incidents/${hunt.hunt_case_id}`);
      return;
    }
    commitCase({
      variables: { id: hunt.id },
      onCompleted: (response) => {
        if (response.huntCreateCase?.hunt_case_id) navigate(`/dashboard/cases/incidents/${response.huntCreateCase.hunt_case_id}`);
      },
    });
  };

  const sightingsCount = hunt.hunt_sighting_ids.length;

  return (
    <>
      <Breadcrumbs elements={[{ label: t_i18n('Threat hunting'), link: '/dashboard/hunts' }, { label: hunt.name, current: true }]} />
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
          <Button variant="secondary" startIcon={<Icon name="refresh-cw" size={16} />} onClick={rerun} disabled={running || rerunning}>
            {t_i18n('Run again')}
          </Button>
          {matchedEntityIds.length > 0 && (
            <Security needs={[KNOWLEDGE_KNUPDATE]}>
              <>
                {sightingsCount > 0 ? (
                  <Text variant="content-compact" as="span" className="flex items-center gap-1 px-2 text-default-secondary">
                    <Icon name="circle-check" size={16} className="text-feedback-success-primary" />
                    {t_i18n('{count, plural, one {# sighting recorded} other {# sightings recorded}}', { values: { count: sightingsCount } })}
                  </Text>
                ) : (
                  <Button variant="secondary" onClick={recordSightings} disabled={running || creatingSightings}>
                    {t_i18n('Record sightings')}
                  </Button>
                )}
                <Button onClick={openCase} disabled={running || creatingCase} startIcon={hunt.hunt_case_id ? <Icon name="external-link" size={16} /> : undefined}>
                  {hunt.hunt_case_id ? t_i18n('View case') : t_i18n('Open case')}
                </Button>
              </>
            </Security>
          )}
        </Stack>
      </Stack>
      <Stack spacing={3} sx={{ pb: 3 }}>
        <HuntVerdict hunt={hunt} />
        <HuntValues values={hunt.values} matches={hunt.matches} onOpenMatch={setSelectedMatch} />
        <HuntSources executions={hunt.executions} />
      </Stack>
      <HuntMatchDrawer match={selectedMatch} query={selectedQuery} onClose={() => setSelectedMatch(null)} />
      <Dialog open={deleteOpen} onOpenChange={(isOpen) => !isOpen && setDeleteOpen(false)}>
        <DialogContent size="sm">
          <DialogTitle>
            <Text as="span" variant="title-md">{t_i18n('Delete this hunt?')}</Text>
          </DialogTitle>
          <DialogBody>
            <Text variant="content-base">{t_i18n('The hunt and its results are deleted. The intelligence it searched for is kept.')}</Text>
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

const Hunt = () => {
  const { huntId } = useParams() as { huntId: string };
  const queryRef = useQueryLoading<HuntQuery>(huntQuery, { id: huntId });
  return (
    <Suspense fallback={<Loader />}>
      {queryRef && <HuntComponent queryRef={queryRef} huntId={huntId} />}
    </Suspense>
  );
};

export default Hunt;
