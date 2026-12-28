import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { v4 as uuid } from 'uuid';
import conf from '../../src/config/conf';
import { getClientBase, redisGetTelemetry } from '../../src/database/redis';
import { elUpdate } from '../../src/database/engine';
import { fullRelationsList, internalLoadById } from '../../src/database/middleware-loader';
import { isWorkAlive, loadWorkById, updateReceivedTime } from '../../src/domain/work';
import { stixDomainObjectDelete } from '../../src/domain/stixDomainObject';
import { addStixSightingRelationship } from '../../src/domain/stixSightingRelationship';
import type { HuntLaunchInput } from '../../src/generated/graphql';
import { huntManagerHandler } from '../../src/manager/huntManager';
import { restrictHuntSource } from '../../src/modules/hunt/hunt-sources';
import { huntSightingId } from '../../src/modules/hunt/huntRun/huntRun-sightings';
import {
  approveHuntRun,
  cancelHuntRun,
  closeOverdueHuntRuns,
  findById,
  huntPreview,
  launchHunt,
  listHuntSources,
  rerunHuntRun,
  setHuntRunVerdict,
} from '../../src/modules/hunt/huntRun/huntRun-domain';
import { huntDetailsOf, huntItemsOf, huntVerdictsOf } from '../../src/modules/hunt/huntRun/huntRun-outcomes';
import { type BasicStoreEntityHuntRun } from '../../src/modules/hunt/huntRun/huntRun-types';
import { MARKING_TLP_AMBER, MARKING_TLP_GREEN } from '../../src/schema/identifier';
import { STIX_SIGHTING_RELATIONSHIP } from '../../src/schema/stixSightingRelationship';
import type { AuthUser } from '../../src/types/user';
import type { BasicStoreEntity, BasicStoreRelation } from '../../src/types/store';
import { SYSTEM_USER } from '../../src/utils/access';
import { ADMIN_USER, AMBER_GROUP, buildStandardUser, getGroupIdByName, GREEN_GROUP, testContext, USER_CONNECTOR, USER_EDITOR } from '../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUser, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../utils/testQueryHelper';

// Hunts end to end: two platforms register, hunts are launched, the platforms report, the sightings and the verdicts follow.
// Everything created here is removed at the end. Lives with the tests that run outside the stream tests:
// the entities created here are events they would count.

const EDR = uuid(); // searches values and Sigma rules
const SIEM = uuid(); // searches addresses and its own queries
const SOURCE_NAMES = { [EDR]: 'Hunt test EDR', [SIEM]: 'Hunt test SIEM' };
const IP = '198.51.100.7';
const DOMAIN = 'hunt-test.example.org';
const SIGMA = 'title: Hunt test\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image: evil.exe\n  condition: selection\n';
const LOGSCALE = '#event_simpleName=ProcessRollup2 | FileName="evil.exe"';

const SOURCES_QUERY = gql`
  query HuntSources { huntSources { id name type active supported_kinds supported_languages } }
`;
const RUN_FIELDS = `
  id name hunt_id hunt_status hunt_verdict hunt_observables_count hunt_rules_count hunt_matched_count hunt_hosts_count hunt_completed_at
  hunt_source_ids hunt_input_ids hunt_sighting_ids
  hunt { id } objectMarking { definition } launched_by { id } sources { id name }
  items {
    id type kind value content outcome events_count hosts_count last_seen verdict verdict_comment verdict_author { id } sources { entity_id }
    searches { source_id source_name status error query events_count hosts examples { host summary } }
  }
  skipped_count skipped { entity_id reason }
  queries { source_id source_name rule_name language query error }
  executions { source_id source_name status retention_warning fields { kind fields } }
  inputs { entity_id }
`;
const LAUNCH_QUERY = gql`
  mutation HuntLaunch($input: HuntLaunchInput!) { huntLaunch(input: $input) { ${RUN_FIELDS} } }
`;
const READ_QUERY = gql`
  query HuntRun($id: ID!) { huntRun(id: $id) { ${RUN_FIELDS} } }
`;
const REPORT_QUERY = gql`
  mutation HuntExecutionReport($id: ID!, $input: HuntExecutionReportInput!) { huntExecutionReport(id: $id, input: $input) }
`;
const VERDICT_QUERY = gql`
  mutation HuntRunVerdict($id: ID!, $input: HuntVerdictInput!) { huntRunVerdict(id: $id, input: $input) { ${RUN_FIELDS} } }
`;
const GROUPS_QUERY = gql`
  mutation HuntSourceGroups($id: ID!, $group_ids: [ID!]!) { huntSourceGroups(id: $id, group_ids: $group_ids) { id hunt_group_ids } }
`;
const SIGHTINGS_QUERY = gql`
  mutation HuntRunCreateSightings($id: ID!) { huntRunCreateSightings(id: $id) { id hunt_sighting_ids } }
`;
const SIGHTING_READ = gql`
  query HuntSighting($id: String!) {
    stixSightingRelationship(id: $id) {
      id standard_id description attribute_count first_seen last_seen x_opencti_negative x_opencti_hunt_id x_opencti_hunt_run_id toStix objectMarking { definition }
    }
  }
`;
const REGISTER_QUERY = gql`
  mutation RegisterHuntSource($input: RegisterConnectorInput) {
    registerConnector(input: $input) { id }
  }
`;
const LIST_QUERY = gql`
  query HuntRuns($first: Int, $search: String) { huntRuns(first: $first, search: $search) { edges { node { id name } } } }
`;
const LATEST_QUERY = gql`
  query LatestHuntRuns($filters: FilterGroup) { huntRuns(first: 10, filters: $filters) { edges { node { id } } } }
`;
const LAST_QUERY = gql`
  query HuntRunLast($entity_id: ID!) { huntRunLast(entity_id: $entity_id) { id saw(entity_id: $entity_id) } }
`;
const DELETE_QUERY = gql`
  mutation HuntRunDelete($id: ID!) { huntRunDelete(id: $id) }
`;
const HUNT_READ_QUERY = gql`
  query Hunt($id: String!) {
    hunt(id: $id) {
      id standard_id entity_type name hunt_period_days toStix
      objectMarking { definition }
      huntStartsFrom { id standard_id }
      huntScope { name standard_id }
    }
  }
`;
const HUNT_RUNS_QUERY = gql`
  query HuntWithRuns($id: String!) { hunt(id: $id) { runs(first: 10) { edges { node { id } } } } }
`;
const HUNT_ADD = gql`
  mutation HuntAdd($input: HuntAddInput!) { huntAdd(input: $input) { id standard_id } }
`;
const HUNT_DELETE = gql`
  mutation HuntDelete($id: ID!) { huntDelete(id: $id) }
`;
const INDICATOR_ADD = gql`
  mutation IndicatorAdd($input: IndicatorAddInput!) { indicatorAdd(input: $input) { id } }
`;
const OBSERVABLE_ADD = gql`
  mutation ObservableAdd($type: String!, $objectMarking: [String], $DomainName: DomainNameAddInput) { stixCyberObservableAdd(type: $type, objectMarking: $objectMarking, DomainName: $DomainName) { id } }
`;
const TECHNIQUE_ADD = gql`
  mutation TechniqueAdd($input: AttackPatternAddInput!) { attackPatternAdd(input: $input) { id standard_id } }
`;
const LINK_ADD = gql`
  mutation LinkAdd($input: StixCoreRelationshipAddInput!) { stixCoreRelationshipAdd(input: $input) { id } }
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

const SEEN = {
  events_count: 5,
  hosts: ['host-a', 'host-b'],
  hosts_count: 2,
  host_events: [{ host: 'host-a', count: 3 }, { host: 'host-b', count: 2 }],
  first_seen: '2026-12-01T10:00:00.000Z',
  last_seen: '2026-12-02T10:00:00.000Z',
  examples: [{ timestamp: '2026-12-01T10:00:00.000Z', host: 'host-a', index: 'logs', event_id: 'event-1', summary: 'connection to the hunted address' }],
};
const ip = (overrides: Record<string, unknown> = {}) => ({ kind: 'ipv4', value: IP, status: 'searched', ...overrides });
const domain = (overrides: Record<string, unknown> = {}) => ({ kind: 'domain', value: DOMAIN, status: 'searched', ...overrides });

let allowedMarkings: AuthUser['allowed_marking'] = [];
const hunter = (capabilities: string[], groups: string[] = []): AuthUser => ({
  ...buildStandardUser([], [], ['KNOWLEDGE_KNUPDATE', ...capabilities].map((name) => ({ name }))),
  id: uuid(),
  allowed_marking: allowedMarkings,
  groups: groups.map((id) => ({ id, internal_id: id })) as AuthUser['groups'],
});

describe('Threat hunting', () => {
  const created: Record<string, string> = {};
  const sightingIds = new Set<string>();
  const huntIds = new Set<string>();

  const loadAll = (ids: string[]) => Promise.all(ids.map((id) => internalLoadById<BasicStoreEntity>(testContext, SYSTEM_USER, id)));
  const storedRun = async (id: string) => await findById(testContext, SYSTEM_USER, id) as BasicStoreEntityHuntRun;
  const outcomesOf = async (id: string) => {
    const run = await storedRun(id);
    return Object.fromEntries(huntItemsOf(run).map((item) => [item.type === 'rule' ? item.kind : item.value, item.outcome]));
  };
  const workOf = async (id: string, sourceId: string, mode = 'run') => {
    return huntDetailsOf(await storedRun(id)).works.find((work) => work.source_id === sourceId && work.mode === mode);
  };
  const reportInput = async (id: string, sourceId: string, items: unknown[], overrides: Record<string, unknown> = {}) => ({
    source_id: sourceId,
    work_id: (await workOf(id, sourceId, (overrides.mode as string) ?? 'run'))?.work_id ?? 'none',
    mode: 'run',
    status: 'completed',
    duration_ms: 42,
    retention_days: 30,
    items,
    ...overrides,
  });
  const report = async (id: string, sourceId: string, items: unknown[], overrides: Record<string, unknown> = {}) => {
    const input = await reportInput(id, sourceId, items, overrides);
    await queryAsUserWithSuccess(USER_CONNECTOR, { query: REPORT_QUERY, variables: { id, input } });
    (await storedRun(id)).hunt_sighting_ids?.forEach((sightingId) => sightingIds.add(sightingId));
  };
  const launch = async (input: HuntLaunchInput, user: AuthUser = ADMIN_USER) => {
    const run = await launchHunt(testContext, user, input);
    huntIds.add(run.hunt_id);
    return run;
  };
  const lastOf = async (id: string) => (await queryAsAdminWithSuccess({ query: LAST_QUERY, variables: { entity_id: id } })).data?.huntRunLast;
  // The runs the list of hunts shows for a hunt.
  const latestOf = async (huntId: string) => {
    const filters = {
      mode: 'and',
      filters: [{ key: ['hunt_id'], values: [huntId], operator: 'eq', mode: 'or' }, { key: ['hunt_latest'], values: ['true'], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    };
    const { data } = await queryAsAdminWithSuccess({ query: LATEST_QUERY, variables: { filters } });
    return data?.huntRuns.edges.map(({ node }: { node: { id: string } }) => node.id);
  };
  const readSighting = async (id: string) => (await queryAsAdminWithSuccess({ query: SIGHTING_READ, variables: { id } })).data?.stixSightingRelationship;
  // The sighting of the test indicator in the EDR.
  const indicatorSighting = async (run: BasicStoreEntityHuntRun) => {
    const platformId = huntDetailsOf(run).sources.find(({ id }) => id === EDR)?.platform_id as string;
    const all = await fullRelationsList<BasicStoreRelation>(testContext, SYSTEM_USER, STIX_SIGHTING_RELATIONSHIP, { fromId: created.indicator, toId: platformId });
    return all.filter((sighting) => !!sighting.x_opencti_hunt_id);
  };
  const addIndicator = async (key: string, input: Record<string, unknown>) => {
    const result = await queryAsAdminWithSuccess({ query: INDICATOR_ADD, variables: { input: { name: `Hunt test ${key}`, ...input } } });
    created[key] = result.data?.indicatorAdd.id;
  };
  const addReport = async (key: string, name: string, objects: string[], marking = MARKING_TLP_GREEN) => {
    const input = { name, published: new Date().toISOString(), objectMarking: [marking], objects };
    created[key] = (await queryAsAdminWithSuccess({ query: REPORT_ADD, variables: { input } })).data?.reportAdd.id;
  };
  const clearQuotas = async () => {
    const keys = [ADMIN_USER.id, EDR, SIEM].flatMap((id) => [`hunt-launches:user:${id}`, `hunt-launches:platform:${id}`]);
    for (const key of keys) await getClientBase().del(key);
  };

  beforeAll(async () => {
    allowedMarkings = await loadAll([MARKING_TLP_GREEN, MARKING_TLP_AMBER]) as unknown as AuthUser['allowed_marking'];
    for (const [id, scope] of [[EDR, 'ipv4,domain,sigma'], [SIEM, 'ipv4,logscale']]) {
      const input = { id, name: SOURCE_NAMES[id], type: 'INTERNAL_HUNT', scope, auto: false, only_contextual: false };
      await queryAsUserWithSuccess(USER_CONNECTOR, { query: REGISTER_QUERY, variables: { input } });
      await queryAsUserWithSuccess(USER_CONNECTOR, { query: CONNECTOR_PING, variables: { id } });
    }
    const pattern = `[ipv4-addr:value = '${IP}']`;
    await addIndicator('indicator', { pattern, pattern_type: 'stix', objectMarking: [MARKING_TLP_GREEN], x_opencti_main_observable_type: 'IPv4-Addr' });
    await addIndicator('revoked', { pattern: "[ipv4-addr:value = '198.51.100.8']", pattern_type: 'stix', revoked: true, valid_from: '2026-01-01T00:00:00.000Z' });
    await addIndicator('expired', { pattern: "[ipv4-addr:value = '198.51.100.9']", pattern_type: 'stix', valid_from: '2020-01-01T00:00:00.000Z', valid_until: '2020-02-01T00:00:00.000Z' });
    await addIndicator('yara', { pattern: 'rule hunt_test { condition: false }', pattern_type: 'yara' });
    await addIndicator('sigma', { pattern: SIGMA, pattern_type: 'sigma' });
    await addIndicator('logscale', { pattern: LOGSCALE, pattern_type: 'logscale' });
    const observable = await queryAsAdminWithSuccess({ query: OBSERVABLE_ADD, variables: { type: 'Domain-Name', objectMarking: [MARKING_TLP_AMBER], DomainName: { value: DOMAIN } } });
    created.observable = observable.data?.stixCyberObservableAdd.id;
    await addReport('report', 'Hunt test report', [created.indicator, created.observable]);
    await addReport('empty', 'Hunt test empty report', []);
    await addReport('skipped', 'Hunt test skipped report', [created.indicator, created.revoked, created.expired, created.yara]);
    await addReport('rules', 'Hunt test rules report', [created.indicator, created.sigma, created.logscale]);
  });

  beforeEach(clearQuotas);

  afterAll(async () => {
    await clearQuotas();
    for (const id of huntIds) {
      if (await internalLoadById(testContext, SYSTEM_USER, id)) await queryAsAdminWithSuccess({ query: HUNT_DELETE, variables: { id } });
    }
    for (const id of sightingIds) {
      if (await internalLoadById(testContext, SYSTEM_USER, id)) await queryAsAdminWithSuccess({ query: SIGHTING_DELETE, variables: { id } });
    }
    const { observable, ...domainObjects } = created;
    for (const id of Object.values(domainObjects)) await queryAsAdminWithSuccess({ query: DOMAIN_OBJECT_DELETE, variables: { id } });
    if (observable) await queryAsAdminWithSuccess({ query: OBSERVABLE_DELETE, variables: { id: observable } });
    for (const id of [EDR, SIEM]) await queryAsAdminWithSuccess({ query: CONNECTOR_DELETE, variables: { id } });
  });

  describe('before a launch', () => {
    it('should list the platforms with what they can search', async () => {
      const result = await queryAsAdminWithSuccess({ query: SOURCES_QUERY });
      const byId = new Map(result.data?.huntSources.map((source: { id: string }) => [source.id, source]));
      expect(byId.get(EDR)).toMatchObject({ type: 'INTERNAL_HUNT', active: true, supported_kinds: ['ipv4', 'domain'], supported_languages: ['sigma'] });
      expect(byId.get(SIEM)).toMatchObject({ supported_kinds: ['ipv4'], supported_languages: ['logscale'] });
    });

    it('should preview what is searched, and what is skipped with the reason', async () => {
      const preview = await huntPreview(testContext, ADMIN_USER, [created.skipped]);
      expect(preview).toMatchObject({ observables_count: 1, rules_count: 0, max_observables: 1000, max_rules: 20, skipped_count: 3 });
      const reasons = Object.fromEntries(preview.skipped.map(({ entity_id, reason }) => [entity_id, reason]));
      expect(reasons).toEqual({ [created.revoked]: 'revoked', [created.expired]: 'revoked', [created.yara]: 'unsupported' });
      const rules = await huntPreview(testContext, ADMIN_USER, [created.rules]);
      expect(rules.rules.map(({ language }) => language).sort()).toEqual(['logscale', 'sigma']);
    });
  });

  describe('refusals', () => {
    it('should refuse who has no right to hunt', async () => {
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: LAUNCH_QUERY, variables: { input: { input_ids: [created.report] } } });
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: LIST_QUERY, variables: { first: 10 } });
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: GROUPS_QUERY, variables: { id: EDR, group_ids: [] } });
    });

    it('should refuse launches that cannot run', async () => {
      const failing = async (input: Record<string, unknown>) => {
        const result = await queryAsAdmin({ query: LAUNCH_QUERY, variables: { input: { input_ids: [created.report], ...input } } });
        return result.errors?.[0].message;
      };
      expect(await failing({ period_days: 3 })).toContain('Unsupported hunt period');
      expect(await failing({ source_ids: [uuid()] })).toContain('Unknown hunt source');
      expect(await failing({ source_ids: [] })).toContain('at least one source');
      expect(await failing({ input_ids: [created.empty] })).toContain('Nothing to hunt');
      expect(await failing({ input_ids: [created.observable], source_ids: [SIEM] })).toContain('None of the chosen platforms');
    });

    it('should refuse to launch in a draft', async () => {
      await expect(launchHunt({ ...testContext, draft_context: uuid() }, ADMIN_USER, { input_ids: [created.report] })).rejects.toThrow('draft');
    });

    it('should refuse too many values or rules, with the count', async () => {
      conf.set('hunting:max_values', 1);
      await expect(launch({ input_ids: [created.report] })).rejects.toMatchObject({ message: expect.stringContaining('Too many values'), extensions: { data: { count: 2, max: 1 } } });
      conf.clear('hunting:max_values');
      conf.set('hunting:max_rules', 1);
      await expect(launch({ input_ids: [created.rules] })).rejects.toMatchObject({ message: expect.stringContaining('Too many rules'), extensions: { data: { count: 2, max: 1 } } });
      conf.clear('hunting:max_rules');
    });

    it.each([['user', 'max_runs_per_user', 'number of hunts allowed'], ['platform', 'max_runs_per_platform', 'This platform has reached']])('should refuse too many runs per %s, with the time to retry', async (scope, setting, message) => {
      conf.set(`hunting:${setting}`, 1);
      try {
        const run = await launch({ input_ids: [created.report], source_ids: [EDR] });
        // Deleting the run does not give the launch back.
        await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: run.id } });
        const refused = await launch({ input_ids: [created.report], source_ids: [EDR] }).catch((err) => err);
        expect(refused.message).toContain(message);
        expect(refused.extensions.data.scope).toBe(scope);
        const retryInMs = new Date(refused.extensions.data.retry_at).getTime() - Date.now();
        expect(retryInMs).toBeGreaterThan(23 * 3600 * 1000);
        expect(retryInMs).toBeLessThanOrEqual(24 * 3600 * 1000);
      } finally {
        conf.clear(`hunting:${setting}`);
      }
    });

    it('should keep a platform for the chosen groups, at launch, at approval and when run again', async () => {
      const [greenId, amberId] = [await getGroupIdByName(GREEN_GROUP.name), await getGroupIdByName(AMBER_GROUP.name)];
      const allowed = hunter(['KNOWLEDGE_KNHUNT'], [greenId]);
      const other = hunter(['KNOWLEDGE_KNHUNT'], [amberId]);
      const before = await launch({ input_ids: [created.rules], source_ids: [EDR] }, other);
      const sigmaId = huntItemsOf(before).find(({ kind }) => kind === 'sigma')?.id;
      await report(before.id, EDR, [{ rule_id: sigmaId, status: 'searched', query: 'translated' }], { mode: 'prepare' });
      const restricted = await queryAsAdminWithSuccess({ query: GROUPS_QUERY, variables: { id: EDR, group_ids: [greenId] } });
      expect(restricted.data?.huntSourceGroups.hunt_group_ids).toEqual([greenId]);
      try {
        expect((await listHuntSources(testContext, other)).map(({ id }) => id)).not.toContain(EDR);
        expect((await listHuntSources(testContext, allowed)).map(({ id }) => id)).toContain(EDR);
        await expect(launch({ input_ids: [created.report], source_ids: [EDR] }, other)).rejects.toThrow('not allowed to hunt in this platform');
        await expect(approveHuntRun(testContext, other, before.id)).rejects.toThrow('not allowed to hunt in this platform');
        await expect(rerunHuntRun(testContext, other, before.id)).rejects.toThrow('at least one source');
        await expect(restrictHuntSource(testContext, ADMIN_USER, EDR, [uuid()])).rejects.toThrow('Unknown group');
      } finally {
        await restrictHuntSource(testContext, ADMIN_USER, EDR, []);
      }
      expect((await listHuntSources(testContext, other)).map(({ id }) => id)).toContain(EDR);
    });

    it('should refuse what is deleted or restricted, without saying which', async () => {
      const blind = { ...hunter(['KNOWLEDGE_KNHUNT']), allowed_marking: [] };
      await expect(launch({ input_ids: [created.indicator], source_ids: [EDR] }, blind)).rejects.toThrow('Some of the objects to hunt cannot be found');
      await expect(launch({ input_ids: [created.indicator, uuid()], source_ids: [EDR] })).rejects.toThrow('Some of the objects to hunt cannot be found');
      await expect(huntPreview(testContext, blind, [created.report])).rejects.toThrow('Some of the objects to hunt cannot be found');
    });

    it('should keep native queries for who may run them', async () => {
      const user = hunter(['KNOWLEDGE_KNHUNT']);
      expect((await huntPreview(testContext, user, [created.rules])).skipped).toMatchObject([{ entity_id: created.logscale, reason: 'not_allowed' }]);
      await expect(launch({ input_ids: [created.logscale], source_ids: [SIEM] }, user)).rejects.toThrow('Nothing to hunt');
      const native = await launch({ input_ids: [created.logscale], source_ids: [SIEM] }, hunter(['KNOWLEDGE_KNHUNT', 'KNOWLEDGE_KNHUNT_KNNATIVE']));
      await report(native.id, SIEM, [{ rule_id: 'rule-1', status: 'searched' }], { mode: 'prepare' });
      await expect(approveHuntRun(testContext, user, native.id)).rejects.toThrow('not allowed to run native queries');
      await cancelHuntRun(testContext, user, native.id);
    });
  });

  describe('a hunt of values', () => {
    let runId: string;

    it('should start at once', async () => {
      const result = await queryAsAdminWithSuccess({ query: LAUNCH_QUERY, variables: { input: { input_ids: [created.report], period_days: 30, source_ids: [EDR, SIEM], entry_point: 'entity' } } });
      const run = result.data?.huntLaunch;
      runId = run.id;
      huntIds.add(run.hunt_id);
      expect(run).toMatchObject({ name: 'Hunt test report', hunt_status: 'running', hunt_verdict: null, hunt_observables_count: 2, hunt_rules_count: 0, hunt_sighting_ids: [] });
      expect(run.sources.map(({ name }: { name: string }) => name)).toEqual(['Hunt test EDR', 'Hunt test SIEM']);
      expect(run.items.every((item: { outcome: string }) => item.outcome === 'pending')).toBe(true);
      expect(run.inputs).toEqual([{ entity_id: created.report }]);
      // The report is TLP:GREEN, the domain it contains TLP:AMBER.
      expect(run.objectMarking).toEqual([{ definition: 'TLP:AMBER' }]);
    });

    it('should keep the hunt as a shareable STIX object without any result', async () => {
      const run = await storedRun(runId);
      const hunt = (await queryAsUserWithSuccess(USER_EDITOR, { query: HUNT_READ_QUERY, variables: { id: run.hunt_id } })).data?.hunt;
      expect(hunt.objectMarking).toEqual([{ definition: 'TLP:GREEN' }]);
      const stix = JSON.parse(hunt.toStix);
      expect(stix).toMatchObject({ type: 'hunt', hunt_period_days: 30, starts_from_refs: [hunt.huntStartsFrom[0].standard_id] });
      expect(stix.hunt_scope_refs.sort()).toEqual(hunt.huntScope.map(({ standard_id }: { standard_id: string }) => standard_id).sort());
      expect(hunt.toStix).not.toContain(IP);
      expect(hunt.toStix).not.toContain(runId);
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: READ_QUERY, variables: { id: runId } });
      const same = await queryAsAdminWithSuccess({ query: HUNT_ADD, variables: { input: { name: 'Hunt test report', huntStartsFrom: [created.report], hunt_period_days: 30 } } });
      expect(same.data?.huntAdd.id).toEqual(run.hunt_id);
    });

    it('should only take a report from the platform it was asked of, for the request it was sent', async () => {
      const input = await reportInput(runId, EDR, [ip()]);
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: REPORT_QUERY, variables: { id: runId, input } });
      // An administrator is not the connector either.
      expect((await queryAsAdmin({ query: REPORT_QUERY, variables: { id: runId, input } })).errors?.[0].message).toContain('not allowed');
      const refused = async (overrides: Record<string, unknown>, id = runId) => {
        const result = await queryAsUser(USER_CONNECTOR, { query: REPORT_QUERY, variables: { id, input: { ...input, ...overrides } } });
        return result.errors?.[0].message;
      };
      expect(await refused({ work_id: 'work_other' })).toContain('was not asked for this report');
      expect(await refused({ source_id: SIEM })).toContain('was not asked for this report');
      expect(await refused({ mode: 'prepare' })).toContain('was not asked for this report');
      expect(await refused({ retention_days: 0 })).toContain('how many days');
      expect(await refused({}, uuid())).toContain('cannot be found');
      expect((await storedRun(runId)).hunt_status).toBe('running');
    });

    it('should show what one platform saw while the other still searches', async () => {
      await report(runId, EDR, [ip({ ...SEEN, query: 'ip query' }), domain(), { kind: 'ipv4', value: '203.0.113.200', status: 'searched', events_count: 9 }], { fields: [{ kind: 'ipv4', fields: ['RemoteIP'] }] });
      const run = (await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: runId } })).data?.huntRun;
      expect(run.hunt_status).toBe('running');
      expect(run.items).toHaveLength(2); // what was not asked is ignored
      const seen = run.items.find(({ value }: { value: string }) => value === IP);
      expect(seen).toMatchObject({ outcome: 'seen', events_count: 5, hosts_count: 2, verdict: 'to_review' });
      expect(seen.searches.find((search: { source_id: string }) => search.source_id === EDR)).toMatchObject({ status: 'searched', query: 'ip query', hosts: ['host-a', 'host-b'], examples: [{ host: 'host-a', summary: 'connection to the hunted address' }] });
      // The SIEM does not search domains: the EDR alone decides.
      expect(run.items.find(({ value }: { value: string }) => value === DOMAIN)).toMatchObject({ outcome: 'not_seen', verdict: 'inconclusive' });
      const again = await queryAsUser(USER_CONNECTOR, { query: REPORT_QUERY, variables: { id: runId, input: await reportInput(runId, EDR, [ip()]) } });
      expect(again.errors?.[0].message).toContain('already received');
    });

    it('should complete once every platform answered', async () => {
      await report(runId, SIEM, [ip()]);
      const run = (await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: runId } })).data?.huntRun;
      expect(run).toMatchObject({ hunt_status: 'completed', hunt_verdict: 'to_review', hunt_matched_count: 1, hunt_hosts_count: 2 });
      expect(run.hunt_completed_at).toBeTruthy();
      expect(run.executions).toHaveLength(2);
      expect((await lastOf(created.report)).id).toEqual(runId);
    });

    it('should answer for each object the report holds, seen or not', async () => {
      expect(await lastOf(created.indicator)).toEqual({ id: runId, saw: true });
      expect(await lastOf(created.observable)).toEqual({ id: runId, saw: false });
      expect(await lastOf(created.sigma)).toBeNull();
    });

    it('should list a hunt once, by its latest run', async () => {
      const { hunt_id: huntId } = await storedRun(runId);
      const again = await rerunHuntRun(testContext, ADMIN_USER, runId);
      expect(await latestOf(huntId)).toEqual([again.id]);
      // Still searching: it does not answer for the indicator yet.
      expect((await lastOf(created.indicator)).id).toBe(runId);
      await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: again.id } });
      expect(await latestOf(huntId)).toEqual([runId]);
    });

    it('should record one sighting, even of an object the connector cannot read, without host names', async () => {
      const run = await storedRun(runId);
      expect(run.hunt_sighting_ids).toHaveLength(1);
      const sighting = await readSighting(run.hunt_sighting_ids?.[0] as string);
      const [indicator, platform, hunt] = await loadAll([created.indicator, huntDetailsOf(run).sources[0].platform_id, run.hunt_id]);
      expect(sighting.standard_id).toBe(huntSightingId(indicator.standard_id, platform.standard_id));
      expect(sighting).toMatchObject({ attribute_count: 5, first_seen: new Date(SEEN.first_seen), last_seen: new Date(SEEN.last_seen), x_opencti_negative: false, x_opencti_hunt_id: hunt.standard_id, x_opencti_hunt_run_id: runId, objectMarking: [{ definition: 'TLP:AMBER' }] });
      expect(sighting.description).toContain('2 host(s)');
      expect(sighting.toStix).not.toContain('host-a');
      const extension = Object.values(JSON.parse(sighting.toStix).extensions as Record<string, Record<string, unknown>>).find((candidate) => 'negative' in candidate);
      expect(extension).toMatchObject({ hunt_id: hunt.standard_id, hunt_run_id: runId });
      // Asked again, nothing changes.
      const again = await queryAsAdminWithSuccess({ query: SIGHTINGS_QUERY, variables: { id: runId } });
      expect(again.data?.huntRunCreateSightings.hunt_sighting_ids).toEqual(run.hunt_sighting_ids);
    });

    it('should mark a benign sighting as a false positive, and only judge what was seen', async () => {
      const items = huntItemsOf(await storedRun(runId));
      const [seenItem, notSeen] = [items.find(({ value }) => value === IP), items.find(({ value }) => value === DOMAIN)];
      const judged = await queryAsAdminWithSuccess({ query: VERDICT_QUERY, variables: { id: runId, input: { item_id: seenItem?.id, verdict: 'benign', comment: 'Our own scanner' } } });
      expect(judged.data?.huntRunVerdict.hunt_verdict).toBe('benign');
      expect(judged.data?.huntRunVerdict.items.find(({ value }: { value: string }) => value === IP)).toMatchObject({ verdict: 'benign', verdict_comment: 'Our own scanner', verdict_author: { id: ADMIN_USER.id } });
      expect((await indicatorSighting(await storedRun(runId)))[0].x_opencti_negative).toBe(true);
      await expect(setHuntRunVerdict(testContext, ADMIN_USER, runId, { item_id: notSeen?.id as string, verdict: 'benign' as never })).rejects.toThrow('Only what was seen');
      await expect(setHuntRunVerdict(testContext, ADMIN_USER, runId, { item_id: seenItem?.id as string, verdict: 'to_review' as never })).rejects.toThrow('malicious, benign or inconclusive');
    });

    it('should keep the verdict and the sighting when it runs again and finds the same events', async () => {
      const run = await rerunHuntRun(testContext, ADMIN_USER, runId);
      expect(run.hunt_source_ids).toEqual([EDR, SIEM]);
      expect(run.hunt_input_ids).toEqual([created.report]);
      await report(run.id, EDR, [ip({ ...SEEN, events_count: 3 }), domain()]);
      await report(run.id, SIEM, [ip()]);
      const updated = await storedRun(run.id);
      expect(updated.hunt_verdict).toBe('benign');
      expect(huntVerdictsOf(updated)[0]).toMatchObject({ verdict: 'benign', author_id: ADMIN_USER.id, comment: null });
      const sightings = await indicatorSighting(updated);
      expect(sightings).toHaveLength(1);
      expect(sightings[0]).toMatchObject({ x_opencti_negative: true, attribute_count: 5, x_opencti_hunt_run_id: run.id });
    });

    it('should ask for a review again when a later run finds newer events', async () => {
      const run = await rerunHuntRun(testContext, ADMIN_USER, runId);
      await report(run.id, EDR, [ip({ ...SEEN, events_count: 7, first_seen: '2026-11-30T10:00:00.000Z', last_seen: '2026-12-10T10:00:00.000Z' }), domain()]);
      await report(run.id, SIEM, [ip()]);
      const updated = await storedRun(run.id);
      expect(updated.hunt_verdict).toBe('to_review');
      const [sighting, ...others] = await indicatorSighting(updated);
      expect(others).toHaveLength(0);
      const read = await readSighting(sighting.internal_id);
      expect(read).toMatchObject({ x_opencti_negative: false, attribute_count: 7, first_seen: new Date('2026-11-30T10:00:00.000Z'), last_seen: new Date('2026-12-10T10:00:00.000Z') });
      const [indicator, platform] = await loadAll([created.indicator, huntDetailsOf(updated).sources[0].platform_id]);
      expect(read.standard_id).toBe(huntSightingId(indicator.standard_id, platform.standard_id)); // the dates moved, not the ID
      // Judging the older run says nothing of these newer events.
      const item = huntItemsOf(await storedRun(runId)).find(({ value }) => value === IP);
      await setHuntRunVerdict(testContext, ADMIN_USER, runId, { item_id: item?.id as string, verdict: 'benign' as never });
      expect((await indicatorSighting(updated))[0].x_opencti_negative).toBe(false);
    });

    it('should not touch a sighting an analyst recorded', async () => {
      const run = await launch({ input_ids: [created.observable], source_ids: [EDR] });
      const platformId = huntDetailsOf(run).sources[0].platform_id;
      const own = await addStixSightingRelationship(testContext, ADMIN_USER, {
        fromId: created.observable, toId: platformId, first_seen: SEEN.first_seen, last_seen: '2026-12-03T10:00:00.000Z', attribute_count: 2, description: 'By hand',
      });
      sightingIds.add(own.id);
      await report(run.id, EDR, [domain(SEEN)]);
      expect((await storedRun(run.id)).hunt_sighting_ids).toHaveLength(1);
      expect((await storedRun(run.id)).hunt_sighting_ids).not.toContain(own.id);
      expect(await readSighting(own.id)).toMatchObject({ attribute_count: 2, description: 'By hand', x_opencti_hunt_id: null });
    });
  });

  describe('outcomes that are not a clean answer', () => {
    it.each([
      ['incomplete when the platform keeps less than the period', [ip()], { retention_days: 7 }, 'incomplete', 'partial'],
      ['incomplete when the limit is reached without anything found', [ip({ status: 'limit_reached' })], {}, 'incomplete', 'partial'],
      ['incomplete when the platform leaves the value out', [], {}, 'incomplete', 'partial'],
      ['failed when the only search failed', [ip({ status: 'failed', error: 'timeout' })], {}, 'failed', 'failed'],
      ['failed when the platform failed', [], { status: 'failed', error: 'refused' }, 'failed', 'failed'],
      ['seen when something was found before the limit', [ip({ ...SEEN, status: 'limit_reached' })], { retention_days: 1 }, 'seen', 'completed'],
      ['not seen when the whole period was searched', [ip()], {}, 'not_seen', 'completed'],
    ])('should say %s', async (_, items, overrides, outcome, status) => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR] });
      await report(run.id, EDR, items, overrides);
      expect(await outcomesOf(run.id)).toEqual({ [IP]: outcome });
      expect((await storedRun(run.id)).hunt_status).toBe(status);
    });

    it('should stay incomplete when one of the platforms failed', async () => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR, SIEM] });
      await report(run.id, EDR, [ip()]);
      await report(run.id, SIEM, [], { status: 'failed', error: 'refused' });
      expect(await outcomesOf(run.id)).toEqual({ [IP]: 'incomplete' });
      expect((await storedRun(run.id)).hunt_status).toBe('partial');
    });

    it('should say not searched of what no chosen platform supports', async () => {
      const run = await launch({ input_ids: [created.report], source_ids: [SIEM] });
      await report(run.id, SIEM, [ip()]);
      expect(await outcomesOf(run.id)).toEqual({ [IP]: 'not_seen', [DOMAIN]: 'not_searched' });
    });
  });

  describe('a hunt of rules', () => {
    it('should run the approved queries, once every platform prepared them', async () => {
      const run = await launch({ input_ids: [created.rules], source_ids: [EDR, SIEM] });
      expect(run).toMatchObject({ hunt_status: 'preparing', hunt_observables_count: 1, hunt_rules_count: 2 });
      expect(await workOf(run.id, EDR, 'run')).toBeUndefined(); // nothing is searched yet
      await expect(approveHuntRun(testContext, ADMIN_USER, run.id)).rejects.toThrow('not waiting for an approval');
      const rules = Object.fromEntries(huntItemsOf(run).filter(({ type }) => type === 'rule').map(({ kind, id }) => [kind, id]));
      await report(run.id, EDR, [{ rule_id: rules.sigma, status: 'searched', query: 'translated query' }], { mode: 'prepare' });
      expect((await storedRun(run.id)).hunt_status).toBe('preparing');
      await report(run.id, SIEM, [{ rule_id: rules.logscale, status: 'searched', query: 'something else' }], { mode: 'prepare' });
      const prepared = (await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: run.id } })).data?.huntRun;
      expect(prepared.hunt_status).toBe('to_approve');
      // A native query is run as it was written, whatever the connector answers.
      expect(prepared.queries.map(({ language, query }: { language: string; query: string }) => [language, query]).sort()).toEqual([['logscale', LOGSCALE], ['sigma', 'translated query']]);
      const approved = await approveHuntRun(testContext, ADMIN_USER, run.id);
      expect(approved.hunt_status).toBe('running');
      expect(new Date(approved.hunt_period_end).getTime()).toBeGreaterThan(new Date(run.hunt_period_end).getTime());
      await report(run.id, EDR, [ip(), { rule_id: rules.sigma, status: 'searched', ...SEEN }]);
      await report(run.id, SIEM, [ip(), { rule_id: rules.logscale, status: 'searched' }]);
      expect(await outcomesOf(run.id)).toEqual({ [IP]: 'not_seen', sigma: 'seen', logscale: 'not_seen' });
      // The indicator that holds the rule is sighted.
      const [sightingId] = (await storedRun(run.id)).hunt_sighting_ids ?? [];
      expect((await internalLoadById<BasicStoreRelation>(testContext, SYSTEM_USER, sightingId)).fromId).toBe(created.sigma);
    });

    it('should show a rule that cannot be translated, and still search the rest', async () => {
      const run = await launch({ input_ids: [created.rules], source_ids: [EDR] });
      const sigmaId = huntItemsOf(run).find(({ kind }) => kind === 'sigma')?.id;
      await report(run.id, EDR, [{ rule_id: sigmaId, status: 'failed', error: 'unknown field' }], { mode: 'prepare' });
      // Nothing to approve: the values are searched.
      expect((await storedRun(run.id)).hunt_status).toBe('running');
      await report(run.id, EDR, [ip()]);
      const items = huntItemsOf(await storedRun(run.id));
      expect(items.find(({ kind }) => kind === 'sigma')).toMatchObject({ outcome: 'failed', searches: [{ error: 'unknown field' }] });
      expect(items.find(({ kind }) => kind === 'logscale')?.outcome).toBe('not_searched');
      expect((await storedRun(run.id)).hunt_status).toBe('partial');
    });

    it('should fail when it only holds a rule that cannot be translated', async () => {
      const run = await launch({ input_ids: [created.sigma], source_ids: [EDR] });
      await report(run.id, EDR, [], { mode: 'prepare', status: 'failed', error: 'no pipeline' });
      expect((await storedRun(run.id)).hunt_status).toBe('failed');
    });
  });

  describe('a run that stops', () => {
    it('should cancel: the connector sees its work gone, and its report is refused', async () => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR, SIEM] });
      await report(run.id, EDR, [ip()]);
      const input = await reportInput(run.id, SIEM, [ip(SEEN)]);
      expect(await isWorkAlive(testContext, SYSTEM_USER, input.work_id)).toBe(true);
      const cancelled = await cancelHuntRun(testContext, ADMIN_USER, run.id);
      expect(cancelled.hunt_status).toBe('cancelled');
      expect(await isWorkAlive(testContext, SYSTEM_USER, input.work_id)).toBe(false);
      expect(await outcomesOf(run.id)).toEqual({ [IP]: 'incomplete' });
      const late = await queryAsUser(USER_CONNECTOR, { query: REPORT_QUERY, variables: { id: run.id, input } });
      expect(late.errors?.[0].message).toContain('no longer waits');
      await expect(cancelHuntRun(testContext, ADMIN_USER, run.id)).rejects.toThrow('already finished');
    });

    it('should give up on a platform that never picks the hunt up, after a day', async () => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR] });
      await closeOverdueHuntRuns(testContext, Date.now() + 23 * 3600 * 1000);
      expect((await storedRun(run.id)).hunt_status).toBe('running');
      await closeOverdueHuntRuns(testContext, Date.now() + 25 * 3600 * 1000);
      expect((await storedRun(run.id)).hunt_status).toBe('failed');
      expect(await outcomesOf(run.id)).toEqual({ [IP]: 'failed' });
    });

    it('should give up sooner on a platform that started and never answered', async () => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR] });
      const work = await workOf(run.id, EDR);
      await updateReceivedTime(testContext, SYSTEM_USER, work?.work_id, 'received');
      await closeOverdueHuntRuns(testContext, Date.now() + 80 * 60 * 1000);
      expect((await storedRun(run.id)).hunt_status).toBe('running');
      await closeOverdueHuntRuns(testContext, Date.now() + 2 * 3600 * 1000);
      expect((await storedRun(run.id)).hunt_status).toBe('failed');
    });
  });

  describe('the techniques of a hunt', () => {
    const standardIds: Record<string, string> = {};
    const addTechnique = async (key: string, marking = MARKING_TLP_GREEN) => {
      const input = { name: `Hunt test ${key}`, x_mitre_id: `T-hunt-${key}`, objectMarking: [marking] };
      const added = (await queryAsAdminWithSuccess({ query: TECHNIQUE_ADD, variables: { input } })).data?.attackPatternAdd;
      created[key] = added.id;
      standardIds[key] = added.standard_id;
    };
    const link = (from: string, to: string, marking = MARKING_TLP_GREEN) => queryAsAdminWithSuccess({
      query: LINK_ADD, variables: { input: { fromId: created[from], toId: created[to], relationship_type: 'indicates', objectMarking: [marking] } },
    });
    const looksForOf = async (huntId: string) => {
      const hunt = (await queryAsAdminWithSuccess({ query: HUNT_READ_QUERY, variables: { id: huntId } })).data?.hunt;
      return (JSON.parse(hunt.toStix).looks_for_refs ?? []).sort();
    };

    beforeAll(async () => {
      const rule = (name: string) => SIGMA.replace('evil.exe', `${name}.exe`);
      await addIndicator('ruleOpen', { pattern: rule('open'), pattern_type: 'sigma', objectMarking: [MARKING_TLP_GREEN] });
      await addIndicator('ruleRestricted', { pattern: rule('restricted'), pattern_type: 'sigma', objectMarking: [MARKING_TLP_AMBER] });
      for (const key of ['techniqueOpen', 'techniqueLater', 'techniqueOfRestrictedRule', 'techniqueOfRestrictedLink', 'techniqueOfValue']) await addTechnique(key);
      await addTechnique('techniqueRestricted', MARKING_TLP_AMBER);
      await link('ruleOpen', 'techniqueOpen');
      await link('ruleOpen', 'techniqueRestricted');
      await link('ruleOpen', 'techniqueOfRestrictedLink', MARKING_TLP_AMBER);
      await link('ruleRestricted', 'techniqueOfRestrictedRule');
      await link('indicator', 'techniqueOfValue');
      await addReport('techniques', 'Hunt test techniques report', [created.indicator, created.ruleOpen, created.ruleRestricted]);
    });

    it('should be those of its rules, without what is more restricted than the hunt', async () => {
      const run = await launch({ input_ids: [created.techniques], source_ids: [EDR] });
      expect(await looksForOf(run.hunt_id)).toEqual([standardIds.techniqueOpen]);
      await cancelHuntRun(testContext, ADMIN_USER, run.id);
    });

    it('should follow a hunt that is as restricted as its rule', async () => {
      const run = await launch({ input_ids: [created.ruleRestricted], source_ids: [EDR] });
      expect(await looksForOf(run.hunt_id)).toEqual([standardIds.techniqueOfRestrictedRule]);
      await cancelHuntRun(testContext, ADMIN_USER, run.id);
    });

    it('should gain those linked since, and keep the others when run again', async () => {
      await link('ruleOpen', 'techniqueLater');
      const run = await launch({ input_ids: [created.techniques], source_ids: [EDR] });
      expect(await looksForOf(run.hunt_id)).toEqual([standardIds.techniqueOpen, standardIds.techniqueLater].sort());
      await cancelHuntRun(testContext, ADMIN_USER, run.id);
    });

    it('should stay when a launch finds none', async () => {
      const run = await launch({ input_ids: [created.techniques], source_ids: [EDR] }, hunter(['KNOWLEDGE_KNHUNT']));
      const before = await looksForOf(run.hunt_id);
      await cancelHuntRun(testContext, ADMIN_USER, run.id);
      const added = await queryAsAdminWithSuccess({ query: HUNT_ADD, variables: { input: { name: 'Hunt test techniques report', huntStartsFrom: [created.techniques], huntLooksFor: [], hunt_period_days: 30 } } });
      expect(added.data?.huntAdd.id).toBe(run.hunt_id);
      expect(await looksForOf(run.hunt_id)).toEqual(before);
      expect(before).toHaveLength(2);
    });

    it('should be none for a hunt of values', async () => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR] });
      expect(await looksForOf(run.hunt_id)).toEqual([]);
      await cancelHuntRun(testContext, ADMIN_USER, run.id);
    });
  });

  describe('usage telemetry', () => {
    const counts = async () => {
      const gauges = ['huntLaunchCount', 'huntSigmaLaunchCount', 'huntNativeLaunchCount', 'huntVerdictCount'];
      return Promise.all(gauges.map((gauge) => redisGetTelemetry(gauge)));
    };
    const added = async (before: number[]) => (await counts()).map((count, index) => count - before[index]);

    it('should count the hunts with Sigma rules or native queries, and the verdicts', async () => {
      const start = await counts();
      const values = await launch({ input_ids: [created.indicator], source_ids: [EDR] });
      await expect.poll(() => added(start)).toEqual([1, 0, 0, 0]);
      await report(values.id, EDR, [ip(SEEN)]);
      await setHuntRunVerdict(testContext, ADMIN_USER, values.id, { item_id: 'value-1', verdict: 'malicious' as never });
      await expect.poll(() => added(start)).toEqual([1, 0, 0, 1]);
      const rules = await launch({ input_ids: [created.rules], source_ids: [EDR, SIEM] });
      await expect.poll(() => added(start)).toEqual([2, 1, 1, 1]);
      await cancelHuntRun(testContext, ADMIN_USER, rules.id);
    });
  });

  describe('what is deleted', () => {
    it('should delete the details of old runs, and keep their summary and sightings', async () => {
      const run = await launch({ input_ids: [created.indicator], source_ids: [EDR] });
      await report(run.id, EDR, [ip(SEEN)]);
      await setHuntRunVerdict(testContext, ADMIN_USER, run.id, { item_id: 'value-1', verdict: 'malicious' as never });
      const { hunt_sighting_ids: kept } = await storedRun(run.id);
      await huntManagerHandler();
      expect((await storedRun(run.id)).hunt_details).toBeTruthy();
      // The creation date cannot be edited: the document is aged directly.
      await elUpdate(testContext, (await storedRun(run.id))._index, run.id, { doc: { created_at: new Date(Date.now() - 91 * 24 * 3600 * 1000).toISOString() } });
      await huntManagerHandler();
      const old = await storedRun(run.id);
      expect(old.hunt_details).toBeFalsy();
      expect(old.hunt_verdicts).toBeFalsy();
      expect(old.hunt_details_deleted_at).toBeTruthy();
      expect(old).toMatchObject({ hunt_status: 'completed', hunt_verdict: 'malicious', hunt_matched_count: 1, hunt_sighting_ids: kept });
      expect(JSON.stringify(old)).not.toContain('host-a');
      expect((await readSighting(kept?.[0] as string)).id).toBe(kept?.[0]);
    });

    it('should delete the runs of a hunt with it, however it is deleted', async () => {
      const first = await launch({ input_ids: [created.empty, created.indicator], source_ids: [EDR] });
      const work = await workOf(first.id, EDR);
      const listed = await queryAsAdminWithSuccess({ query: HUNT_RUNS_QUERY, variables: { id: first.hunt_id } });
      expect(listed.data?.hunt.runs.edges.map(({ node }: { node: { id: string } }) => node.id)).toEqual([first.id]);
      await queryAsAdminWithSuccess({ query: HUNT_DELETE, variables: { id: first.hunt_id } });
      expect(await storedRun(first.id)).toBeFalsy();
      expect(await loadWorkById(testContext, SYSTEM_USER, work?.work_id)).toBeFalsy();
      const second = await launch({ input_ids: [created.empty, created.indicator], source_ids: [EDR] });
      await stixDomainObjectDelete(testContext, ADMIN_USER, second.hunt_id, 'Hunt');
      expect(await storedRun(second.id)).toBeTruthy();
      await huntManagerHandler();
      expect(await storedRun(second.id)).toBeFalsy();
    });
  });
});
