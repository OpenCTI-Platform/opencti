import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { v4 as uuid } from 'uuid';
import { USER_CONNECTOR, USER_EDITOR } from '../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUser, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../utils/testQueryHelper';

// A hunt end to end: a source registers, a hunt is launched from a report, the source reports what it saw,
// the platform records the sightings. Everything created here is removed at the end.
// Lives with the tests that run outside the stream tests: the entities created here are events they would count.

const SOURCE_ID = uuid();
const SOURCE_NAME = 'Hunt test source';
const IP = '198.51.100.7';
const DOMAIN = 'hunt-test.example.org';

const REGISTER_QUERY = gql`
  mutation RegisterHuntSource($input: RegisterConnectorInput) {
    registerConnector(input: $input) { id }
  }
`;
const SOURCES_QUERY = gql`
  query HuntSources { huntSources { id name type active supported_kinds query_types } }
`;
const PREVIEW_QUERY = gql`
  query HuntPreview($input_ids: [ID!]!) { huntPreview(input_ids: $input_ids) { observables_count max_observables kinds { kind count } } }
`;
const SUGGESTIONS_QUERY = gql`
  query HuntSuggestions($first: Int) { huntSuggestions(first: $first) { entity_id name values_count reason kinds { kind count } } }
`;
const HUNT_FIELDS = `
  id name hunt_status hunt_trigger hunt_period_days hunt_observables_count hunt_matched_count hunt_hosts_count hunt_completed_at
  hunt_source_ids hunt_input_ids hunt_sighting_ids hunt_case_id
  observables { kind value entity_id }
  coverage { requested searched unsupported failed }
  executions { source_id source_name status searched duration_ms retention_warning fields { kind fields } }
  matches { kind value entity_id source_name events_count hosts host_events { host count } }
  values { kind value outcome events_count hosts_count entity_id searches { source_id status } }
  inputs { entity_id }
`;
const LAUNCH_QUERY = gql`
  mutation HuntLaunch($input: HuntLaunchInput!) { huntLaunch(input: $input) { ${HUNT_FIELDS} } }
`;
const RERUN_QUERY = gql`
  mutation HuntRerun($id: ID!) { huntRerun(id: $id) { ${HUNT_FIELDS} } }
`;
const READ_QUERY = gql`
  query Hunt($id: ID!) { hunt(id: $id) { ${HUNT_FIELDS} } }
`;
const LIST_QUERY = gql`
  query Hunts($first: Int, $search: String) { hunts(first: $first, search: $search) { edges { node { id name } } } }
`;
const LAST_QUERY = gql`
  query HuntLast($entity_id: ID!) { huntLast(entity_id: $entity_id) { id } }
`;
const STATS_QUERY = gql`
  query HuntStats($days: Int) { huntStats(days: $days) { days hunts_count values_count with_matches_count sightings_count cases_count per_day { date seen not_seen failed running } } }
`;
const REPORT_QUERY = gql`
  mutation HuntExecutionReport($id: ID!, $input: HuntExecutionReportInput!) { huntExecutionReport(id: $id, input: $input) }
`;
const SIGHTINGS_QUERY = gql`
  mutation HuntCreateSightings($id: ID!) { huntCreateSightings(id: $id) { id hunt_sighting_ids } }
`;
const CASE_QUERY = gql`
  mutation HuntCreateCase($id: ID!) { huntCreateCase(id: $id) { id hunt_case_id } }
`;
const DELETE_QUERY = gql`
  mutation HuntDelete($id: ID!) { huntDelete(id: $id) }
`;

const INDICATOR_ADD = gql`
  mutation IndicatorAdd($input: IndicatorAddInput!) { indicatorAdd(input: $input) { id } }
`;
const OBSERVABLE_ADD = gql`
  mutation ObservableAdd($type: String!, $DomainName: DomainNameAddInput) { stixCyberObservableAdd(type: $type, DomainName: $DomainName) { id } }
`;
const REPORT_ADD = gql`
  mutation ReportAdd($input: ReportAddInput!) { reportAdd(input: $input) { id } }
`;
const OBSERVABLE_DELETE = gql`
  mutation ObservableDelete($id: ID!) { stixCyberObservableEdit(id: $id) { delete } }
`;
const DOMAIN_OBJECT_DELETE = gql`
  mutation DomainObjectDelete($id: ID!) { stixDomainObjectEdit(id: $id) { delete } }
`;
const SIGHTING_DELETE = gql`
  mutation SightingDelete($id: ID!) { stixSightingRelationshipEdit(id: $id) { delete } }
`;
const CONNECTOR_DELETE = gql`
  mutation ConnectorDelete($id: ID!) { deleteConnector(id: $id) }
`;
const CONNECTOR_PING = gql`
  mutation PingHuntSource($id: ID!) { pingConnector(id: $id) { id } }
`;

const fullReport = (overrides: Record<string, unknown> = {}) => ({
  source_id: SOURCE_ID,
  status: 'completed',
  searched: 2,
  unsupported: 0,
  duration_ms: 42,
  index: 'logs-*',
  retention_days: 30,
  query_language: 'esql',
  requests: 2,
  link: 'http://kibana.test/discover',
  fields: [{ kind: 'ipv4', fields: ['source.ip', 'destination.ip'] }],
  searches: [
    { kind: 'ipv4', value: IP, query: `source.ip: "${IP}"`, link: 'http://kibana.test/ip' },
    { kind: 'domain', value: DOMAIN },
  ],
  matches: [{
    kind: 'ipv4',
    value: IP,
    events_count: 5,
    hosts: ['host-a', 'host-b'],
    hosts_count: 2,
    host_events: [{ host: 'host-a', count: 3 }, { host: 'host-b', count: 2 }],
    first_seen: '2026-12-01T10:00:00.000Z',
    last_seen: '2026-12-02T10:00:00.000Z',
    evidences: [{ timestamp: '2026-12-01T10:00:00.000Z', host: 'host-a', index: 'logs-test', event_id: 'event-1', summary: 'connection to the hunted address' }],
    link: 'http://kibana.test/ip',
  }],
  ...overrides,
});

describe('Threat hunting', () => {
  const created: { indicator?: string; observable?: string; report?: string; emptyReport?: string } = {};
  const huntIds: string[] = [];
  let sightingIds: string[] = [];
  let caseId: string | undefined;
  let launched: any;

  beforeAll(async () => {
    const register = await queryAsUserWithSuccess(USER_CONNECTOR, {
      query: REGISTER_QUERY,
      variables: { input: { id: SOURCE_ID, name: SOURCE_NAME, type: 'INTERNAL_HUNT', scope: 'ipv4,domain,sigma', auto: false, only_contextual: false } },
    });
    expect(register.data?.registerConnector.id).toEqual(SOURCE_ID);
    await queryAsUserWithSuccess(USER_CONNECTOR, { query: CONNECTOR_PING, variables: { id: SOURCE_ID } });
    const indicator = await queryAsAdminWithSuccess({
      query: INDICATOR_ADD,
      variables: { input: { name: 'Hunt test indicator', pattern: `[ipv4-addr:value = '${IP}']`, pattern_type: 'stix', x_opencti_main_observable_type: 'IPv4-Addr' } },
    });
    created.indicator = indicator.data?.indicatorAdd.id;
    const observable = await queryAsAdminWithSuccess({ query: OBSERVABLE_ADD, variables: { type: 'Domain-Name', DomainName: { value: DOMAIN } } });
    created.observable = observable.data?.stixCyberObservableAdd.id;
    const report = await queryAsAdminWithSuccess({
      query: REPORT_ADD,
      variables: { input: { name: 'Hunt test report', published: new Date().toISOString(), objects: [created.indicator, created.observable] } },
    });
    created.report = report.data?.reportAdd.id;
    const empty = await queryAsAdminWithSuccess({ query: REPORT_ADD, variables: { input: { name: 'Hunt test empty report', published: new Date().toISOString() } } });
    created.emptyReport = empty.data?.reportAdd.id;
  });

  afterAll(async () => {
    for (const id of huntIds) await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id } });
    for (const id of sightingIds) await queryAsAdminWithSuccess({ query: SIGHTING_DELETE, variables: { id } });
    if (caseId) await queryAsAdminWithSuccess({ query: DOMAIN_OBJECT_DELETE, variables: { id: caseId } });
    for (const id of [created.report, created.emptyReport, created.indicator]) {
      if (id) await queryAsAdminWithSuccess({ query: DOMAIN_OBJECT_DELETE, variables: { id } });
    }
    if (created.observable) await queryAsAdminWithSuccess({ query: OBSERVABLE_DELETE, variables: { id: created.observable } });
    await queryAsAdminWithSuccess({ query: CONNECTOR_DELETE, variables: { id: SOURCE_ID } });
  });

  it('should list the registered source with what it can search', async () => {
    const result = await queryAsAdminWithSuccess({ query: SOURCES_QUERY });
    const source = result.data?.huntSources.find((candidate: { id: string }) => candidate.id === SOURCE_ID);
    expect(source).toBeDefined();
    expect(source.type).toEqual('INTERNAL_HUNT');
    expect(source.active).toBe(true);
    expect(source.supported_kinds).toEqual(['ipv4', 'domain']);
    expect(source.query_types).toEqual(['atomic']);
  });

  it('should preview what a report would hunt', async () => {
    const result = await queryAsAdminWithSuccess({ query: PREVIEW_QUERY, variables: { input_ids: [created.report] } });
    expect(result.data?.huntPreview.observables_count).toEqual(2);
    expect(result.data?.huntPreview.kinds).toEqual(expect.arrayContaining([{ kind: 'ipv4', count: 1 }, { kind: 'domain', count: 1 }]));
  });

  it('should suggest the recent report that was not hunted yet', async () => {
    const result = await queryAsAdminWithSuccess({ query: SUGGESTIONS_QUERY, variables: { first: 50 } });
    const suggestion = result.data?.huntSuggestions.find((candidate: { entity_id: string }) => candidate.entity_id === created.report);
    expect(suggestion).toBeDefined();
    expect(suggestion.values_count).toEqual(2);
    expect(suggestion.reason).toEqual('recent_report');
    expect(result.data?.huntSuggestions.find((candidate: { entity_id: string }) => candidate.entity_id === created.emptyReport)).toBeUndefined();
  });

  it('should refuse launches that cannot run', async () => {
    const badPeriod = await queryAsUser(USER_EDITOR, { query: LAUNCH_QUERY, variables: { input: { input_ids: [created.report], period_days: 3 } } });
    expect(badPeriod.errors?.[0].message).toContain('Unsupported hunt period');
    const unknownSource = await queryAsUser(USER_EDITOR, { query: LAUNCH_QUERY, variables: { input: { input_ids: [created.report], source_ids: [uuid()] } } });
    expect(unknownSource.errors?.[0].message).toContain('Unknown hunt source');
    const nothing = await queryAsUser(USER_EDITOR, { query: LAUNCH_QUERY, variables: { input: { input_ids: [created.emptyReport] } } });
    expect(nothing.errors?.[0].message).toContain('Nothing to hunt');
  });

  it('should launch a hunt from a report', async () => {
    const result = await queryAsAdminWithSuccess({
      query: LAUNCH_QUERY,
      variables: { input: { input_ids: [created.report], period_days: 7, source_ids: [SOURCE_ID], entry_point: 'picker' } },
    });
    launched = result.data?.huntLaunch;
    huntIds.push(launched.id);
    expect(launched.name).toEqual('Hunt test report');
    expect(launched.hunt_status).toEqual('running');
    expect(launched.hunt_trigger).toEqual('manual');
    expect(launched.hunt_observables_count).toEqual(2);
    expect(launched.hunt_source_ids).toEqual([SOURCE_ID]);
    expect(launched.observables.map((observable: { value: string }) => observable.value).sort()).toEqual([DOMAIN, IP].sort());
    expect(launched.inputs.map((input: { entity_id: string }) => input.entity_id)).toEqual([created.report]);
    expect(launched.values.every((value: { outcome: string }) => value.outcome === 'pending')).toBe(true);
  });

  it('should not let another analyst see the hunt', async () => {
    const result = await queryAsUser(USER_EDITOR, { query: READ_QUERY, variables: { id: launched.id } });
    expect(result.data?.hunt ?? null).toBeNull();
  });

  it('should only take a report from the source it was asked of', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: REPORT_QUERY, variables: { id: launched.id, input: fullReport() } });
    const unknown = await queryAsUser(USER_CONNECTOR, { query: REPORT_QUERY, variables: { id: uuid(), input: fullReport() } });
    expect(unknown.errors?.[0].message).toContain('Hunt cannot be found');
  });

  it('should complete the hunt and record the sightings when the source reports a match', async () => {
    const reported = await queryAsUserWithSuccess(USER_CONNECTOR, { query: REPORT_QUERY, variables: { id: launched.id, input: fullReport() } });
    expect(reported.data?.huntExecutionReport).toBe(true);
    const result = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: launched.id } });
    const hunt = result.data?.hunt;
    expect(hunt.hunt_status).toEqual('completed');
    expect(hunt.hunt_matched_count).toEqual(1);
    expect(hunt.hunt_hosts_count).toEqual(2);
    expect(hunt.hunt_completed_at).toBeDefined();
    expect(hunt.coverage).toEqual({ requested: 2, searched: 2, unsupported: 0, failed: 0 });
    expect(hunt.executions[0].source_name).toEqual(SOURCE_NAME);
    expect(hunt.executions[0].retention_warning).toBe(false);
    expect(hunt.executions[0].fields).toEqual([{ kind: 'ipv4', fields: ['source.ip', 'destination.ip'] }]);
    expect(hunt.matches[0].value).toEqual(IP);
    expect(hunt.matches[0].source_name).toEqual(SOURCE_NAME);
    expect(hunt.matches[0].host_events).toEqual([{ host: 'host-a', count: 3 }, { host: 'host-b', count: 2 }]);
    const seen = hunt.values.find((value: { value: string }) => value.value === IP);
    expect(seen.outcome).toEqual('seen');
    expect(seen.events_count).toEqual(5);
    expect(hunt.values.find((value: { value: string }) => value.value === DOMAIN).outcome).toEqual('not_seen');
    // The sightings are recorded at completion, with no click.
    expect(hunt.hunt_sighting_ids).toHaveLength(1);
    sightingIds = hunt.hunt_sighting_ids;
  });

  it('should keep the recorded sightings when they are asked again', async () => {
    const result = await queryAsAdminWithSuccess({ query: SIGHTINGS_QUERY, variables: { id: launched.id } });
    expect(result.data?.huntCreateSightings.hunt_sighting_ids).toEqual(sightingIds);
  });

  it('should open a case with what was seen, once', async () => {
    const first = await queryAsAdminWithSuccess({ query: CASE_QUERY, variables: { id: launched.id } });
    caseId = first.data?.huntCreateCase.hunt_case_id;
    expect(caseId).toBeDefined();
    const second = await queryAsAdminWithSuccess({ query: CASE_QUERY, variables: { id: launched.id } });
    expect(second.data?.huntCreateCase.hunt_case_id).toEqual(caseId);
  });

  it('should find the hunts of an entity and list them', async () => {
    const last = await queryAsAdminWithSuccess({ query: LAST_QUERY, variables: { entity_id: created.report } });
    expect(last.data?.huntLast.id).toEqual(launched.id);
    const list = await queryAsAdminWithSuccess({ query: LIST_QUERY, variables: { first: 10, search: 'Hunt test report' } });
    expect(list.data?.hunts.edges.map((edge: { node: { id: string } }) => edge.node.id)).toContain(launched.id);
  });

  it('should hunt the suggested report no more once it was hunted', async () => {
    const result = await queryAsAdminWithSuccess({ query: SUGGESTIONS_QUERY, variables: { first: 50 } });
    expect(result.data?.huntSuggestions.find((candidate: { entity_id: string }) => candidate.entity_id === created.report)).toBeUndefined();
  });

  it('should count the hunts of the analyst', async () => {
    const result = await queryAsAdminWithSuccess({ query: STATS_QUERY, variables: { days: 7 } });
    const stats = result.data?.huntStats;
    expect(stats.days).toEqual(7);
    expect(stats.per_day).toHaveLength(7);
    expect(stats.hunts_count).toBeGreaterThanOrEqual(1);
    expect(stats.with_matches_count).toBeGreaterThanOrEqual(1);
    expect(stats.sightings_count).toBeGreaterThanOrEqual(1);
    expect(stats.cases_count).toBeGreaterThanOrEqual(1);
    const refused = await queryAsUser(USER_EDITOR, { query: STATS_QUERY, variables: { days: 5 } });
    expect(refused.errors?.[0].message).toContain('Unsupported hunt statistics period');
  });

  it('should rerun a hunt, and mark it failed when its only source fails', async () => {
    const rerun = await queryAsAdminWithSuccess({ query: RERUN_QUERY, variables: { id: launched.id } });
    const hunt = rerun.data?.huntRerun;
    huntIds.push(hunt.id);
    expect(hunt.hunt_status).toEqual('running');
    expect(hunt.hunt_input_ids).toEqual([created.report]);
    await queryAsUserWithSuccess(USER_CONNECTOR, {
      query: REPORT_QUERY,
      variables: {
        id: hunt.id,
        input: fullReport({ status: 'failed', error: 'search refused', searched: 0, matches: [], failed_values: [`ipv4:${IP}`], retention_days: 1 }),
      },
    });
    const result = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: hunt.id } });
    expect(result.data?.hunt.hunt_status).toEqual('failed');
    expect(result.data?.hunt.hunt_sighting_ids).toEqual([]);
    expect(result.data?.hunt.executions[0].retention_warning).toBe(true);
    // Nothing was seen: no case to open, no sighting to record.
    const noCase = await queryAsAdmin({ query: CASE_QUERY, variables: { id: hunt.id } });
    expect(noCase.errors?.[0].message).toContain('Nothing was seen');
    const noSighting = await queryAsAdmin({ query: SIGHTINGS_QUERY, variables: { id: hunt.id } });
    expect(noSighting.errors?.[0].message).toContain('No sighting could be created');
  });

  it('should delete a hunt', async () => {
    const result = await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: huntIds[huntIds.length - 1] } });
    expect(result.data?.huntDelete).toEqual(huntIds[huntIds.length - 1]);
    huntIds.pop();
  });
});
