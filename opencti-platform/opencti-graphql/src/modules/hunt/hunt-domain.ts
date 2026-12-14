import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreEntity } from '../../types/store';
import { fullEntitiesList, pageEntitiesConnection, storeLoadById, storeLoadByIds } from '../../database/middleware-loader';
import { ABSTRACT_STIX_CORE_OBJECT, CONNECTOR_INTERNAL_HUNT } from '../../schema/general';
import { patchAttribute } from '../../database/middleware';
import { createInternalObject, deleteInternalObject } from '../../domain/internalObject';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import { ForbiddenAccess, FunctionalError } from '../../config/errors';
import { logApp, THREAT_HUNTING_FEATURE_FLAG } from '../../config/conf';
import { enforceEnableFeatureFlag, isBypassUser, SYSTEM_USER } from '../../utils/access';
import { isNotEmptyField } from '../../database/utils';
import { createWork } from '../../domain/work';
import { pushToConnector } from '../connector/connector-rabbitmq';
import type { BasicStoreEntityConnector } from '../connector/connector-types';
import { lockResources } from '../../lock/master-lock';
import { getInstanceIds } from '../../schema/identifier';
import { addStixSightingRelationship } from '../../domain/stixSightingRelationship';
import { addSecurityPlatform } from '../securityPlatform/securityPlatform-domain';
import { addCaseIncident } from '../case/case-incident/case-incident-domain';
import {
  addHuntLaunchTelemetry,
  addHuntTelemetryCount,
  TELEMETRY_GAUGE_HUNT_CASE_CREATION,
  TELEMETRY_GAUGE_HUNT_COMPLETED,
  TELEMETRY_GAUGE_HUNT_FAILED,
  TELEMETRY_GAUGE_HUNT_SUGGESTION_SHOWN,
  TELEMETRY_GAUGE_HUNT_SIGHTING_CREATION,
  TELEMETRY_GAUGE_HUNT_WITH_MATCHES,
} from '../../manager/telemetryManager';
import { addFilter } from '../../utils/filtering/filtering-utils';
import { initializeAuthorizedMembers } from '../workspace/workspace-domain';
import {
  HuntEntryPoint,
  type HuntExecutionReportInput,
  type HuntLaunchInput,
  HuntStatus,
  HuntSuggestionReason,
  HuntTrigger,
  OrderingMode,
  type QueryHuntsArgs,
} from '../../generated/graphql';
import { ENTITY_TYPE_CONTAINER_REPORT } from '../../schema/stixDomainObject';
import {
  type BasicStoreEntityHunt,
  ENTITY_TYPE_HUNT,
  type HuntMatch,
  type HuntObservableKind,
  type HuntObservable,
  type HuntResults,
  type HuntSourceExecution,
  HuntValueOutcome,
  type HuntValueSearchStatus,
  type StoreEntityHunt,
} from './hunt-types';
import { extractHuntObservables, HUNT_MAX_OBSERVABLES } from './hunt-extract';
import { getHuntSourceConnector, getHuntSourceConnectors, getHuntSources, huntSourceOf } from './hunt-sources';

export const HUNT_PERIODS_DAYS = [1, 7, 30];
// A hunt launched in one click covers the last week: long enough to catch a recent campaign, short enough to be fast.
export const HUNT_DEFAULT_PERIOD_DAYS = 7;
export const HUNT_STATS_DAYS = [7, 30, 90];
const HUNT_SUGGESTION_RECENT_DAYS = 7;
const HUNT_SUGGESTION_CANDIDATES = 15;
const DAY_MS = 24 * 3600 * 1000;
// A hunt still "running" after this long was interrupted (platform restart): it is shown as failed.
const HUNT_STALE_AFTER_MS = 30 * 60 * 1000;

const parseJson = <T>(value: string | undefined | null, fallback: T): T => {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
};

export const huntObservablesOf = (hunt: BasicStoreEntityHunt) => parseJson<HuntObservable[]>(hunt.hunt_observables, []);
export const huntResultsOf = (hunt: BasicStoreEntityHunt) => parseJson<HuntResults>(hunt.hunt_results, { executions: [], matches: [] });

export const huntTriggerOf = (hunt: BasicStoreEntityHunt): HuntTrigger => hunt.hunt_trigger ?? HuntTrigger.Manual;

// Hunts are restricted to the analyst who launched them: that analyst is the one member of the hunt.
// An administrator can read every hunt, but "your hunts" are only the ones they launched.
const isOwnHunt = (user: AuthUser, hunt: BasicStoreEntityHunt) => (hunt.restricted_members ?? []).some((member) => member.id === user.id);

export const huntStatusOf = (hunt: BasicStoreEntityHunt, now = Date.now()): HuntStatus => {
  if (hunt.hunt_status === HuntStatus.Running && now - new Date(hunt.created_at).getTime() > HUNT_STALE_AFTER_MS) {
    return HuntStatus.Failed;
  }
  return hunt.hunt_status;
};

// Per source: how many observable/source combinations were requested, searched, unsupported and failed.
// A running source has searched nothing yet; a failed one counts every supported value as failed.
export const huntCoverageOf = (hunt: BasicStoreEntityHunt) => {
  const observablesCount = hunt.hunt_observables_count ?? 0;
  const executions = huntResultsOf(hunt).executions;
  const requested = observablesCount * (hunt.hunt_source_ids ?? []).length;
  const searched = executions.reduce((sum, execution) => sum + execution.searched, 0);
  const unsupported = executions.reduce((sum, execution) => sum + execution.unsupported, 0);
  const failed = executions.reduce((sum, execution) => sum + execution.failed, 0);
  return { requested, searched, unsupported, failed };
};

const valueKey = (observable: { kind: string; value: string }) => `${observable.kind}:${observable.value}`;

// How one value was searched in one source, as its connector reported it.
const valueSearchOf = (hunt: BasicStoreEntityHunt, observable: HuntObservable, sourceId: string, execution: HuntSourceExecution | undefined) => {
  const search = execution?.searches?.find((candidate) => valueKey(candidate) === valueKey(observable));
  const fields = execution?.fields?.[observable.kind] ?? [];
  let status: HuntValueSearchStatus = 'searched';
  if (!execution) {
    status = huntStatusOf(hunt) === HuntStatus.Running ? 'pending' : 'failed';
  } else if (execution.failed_values?.includes(valueKey(observable)) || (!execution.failed_values && execution.status === 'failed')) {
    status = 'failed';
  } else if (!search && fields.length === 0) {
    status = 'unsupported';
  }
  return {
    source_id: sourceId,
    source_name: execution?.source_name ?? sourceId,
    status,
    query: search?.query ?? null,
    link: search?.link ?? null,
  };
};

// Every value the hunt searched for, with what came of it: the analyst sees the values that matched nothing too.
export const huntValuesOf = (hunt: BasicStoreEntityHunt) => {
  const { executions, matches } = huntResultsOf(hunt);
  const executionsBySource = new Map(executions.map((execution) => [execution.source_id, execution]));
  return huntObservablesOf(hunt).map((observable) => {
    const valueMatches = matches.filter((match) => valueKey(match) === valueKey(observable));
    const searches = (hunt.hunt_source_ids ?? []).map((sourceId) => valueSearchOf(hunt, observable, sourceId, executionsBySource.get(sourceId)));
    let outcome = HuntValueOutcome.NotSearched;
    if (valueMatches.length > 0) outcome = HuntValueOutcome.Seen;
    else if (searches.some((search) => search.status === 'searched')) outcome = HuntValueOutcome.NotSeen;
    else if (searches.some((search) => search.status === 'pending')) outcome = HuntValueOutcome.Pending;
    else if (searches.some((search) => search.status === 'failed')) outcome = HuntValueOutcome.Failed;
    const lastSeen = valueMatches.map((match) => match.last_seen).filter(Boolean).sort().pop() ?? null;
    return {
      kind: observable.kind,
      value: observable.value,
      entity_id: observable.entity_id,
      entity_type: observable.entity_type ?? null,
      entity_name: observable.entity_name ?? null,
      outcome,
      events_count: valueMatches.reduce((sum, match) => sum + match.events_count, 0),
      hosts_count: new Set(valueMatches.flatMap((match) => match.hosts)).size,
      last_seen: lastSeen,
      searches,
    };
  });
};

// What the hunt was launched from, as far as the analyst can still see it.
export const huntInputsOf = async (context: AuthContext, user: AuthUser, hunt: BasicStoreEntityHunt) => {
  const inputs = await storeLoadByIds<BasicStoreEntity>(context, user, hunt.hunt_input_ids ?? [], ABSTRACT_STIX_CORE_OBJECT);
  return inputs.filter(Boolean).map((input) => ({ entity_id: input.id, entity_type: input.entity_type, name: extractEntityRepresentativeName(input) }));
};

export const findById = async (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return storeLoadById<BasicStoreEntityHunt>(context, user, id, ENTITY_TYPE_HUNT);
};

export const findHuntPaginated = async (context: AuthContext, user: AuthUser, args: QueryHuntsArgs) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return pageEntitiesConnection<BasicStoreEntityHunt>(context, user, [ENTITY_TYPE_HUNT], args);
};

// The last hunt launched directly from an entity, for the "last hunted" line of its page.
export const findLastHuntOf = async (context: AuthContext, user: AuthUser, entityId: string) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const filters = addFilter(undefined, 'hunt_input_ids', [entityId]);
  const { edges } = await pageEntitiesConnection<BasicStoreEntityHunt>(context, user, [ENTITY_TYPE_HUNT], {
    first: 1, filters, orderBy: 'created_at', orderMode: OrderingMode.Desc,
  });
  return edges[0]?.node ?? null;
};

export const listHuntSources = async (context: AuthContext) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return getHuntSources(context);
};

// What a hunt would search, before it is launched: shown in the launch dialog.
export const huntPreview = async (context: AuthContext, user: AuthUser, inputIds: string[]) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const { observables } = await extractHuntObservables(context, user, inputIds);
  const byKind = new Map<string, number>();
  observables.forEach((observable) => byKind.set(observable.kind, (byKind.get(observable.kind) ?? 0) + 1));
  return {
    observables_count: observables.length,
    max_observables: HUNT_MAX_OBSERVABLES,
    kinds: Array.from(byKind.entries()).map(([kind, count]) => ({ kind, count })),
  };
};

const buildHuntName = (inputs: BasicStoreEntity[]) => {
  const first = inputs[0] ? extractEntityRepresentativeName(inputs[0]) : '';
  if (inputs.length <= 1) return first;
  return `${first} and ${inputs.length - 1} other${inputs.length > 2 ? 's' : ''}`;
};

const summarize = (executions: HuntSourceExecution[], matches: HuntMatch[]) => {
  const matchedValues = new Set(matches.map((match) => `${match.kind}:${match.value}`));
  const hosts = new Set(matches.flatMap((match) => match.hosts));
  let status: HuntStatus = HuntStatus.Completed;
  if (executions.length > 0 && executions.every((execution) => execution.status === 'failed')) {
    status = HuntStatus.Failed;
  } else if (executions.some((execution) => execution.status === 'failed' || execution.failed > 0)) {
    status = HuntStatus.Partial;
  }
  return { status, matched: matchedValues.size, hosts: hosts.size };
};

// Sends the hunt to the connector of each source, on its queue. Only the values and the period leave the
// platform: not the entities they come from, their names or the analyst.
const dispatchHunt = async (context: AuthContext, user: AuthUser, hunt: BasicStoreEntityHunt, connectors: BasicStoreEntityConnector[], observables: HuntObservable[]) => {
  for (let index = 0; index < connectors.length; index += 1) {
    const connector = connectors[index];
    const supported = new Set(huntSourceOf(connector).supported_kinds);
    const values = observables.filter((observable) => supported.has(observable.kind)).map(({ kind, value }) => ({ kind, value }));
    const work = await createWork(context, user, connector, `Hunt ${hunt.name}`, hunt.id);
    if (!work) throw FunctionalError('Hunt work cannot be created', { source_id: connector.internal_id });
    const message = {
      internal: { work_id: work.id, applicant_id: null },
      event: {
        event_type: CONNECTOR_INTERNAL_HUNT,
        hunt_id: hunt.id,
        values,
        period: { start: new Date(hunt.hunt_period_start).toISOString(), end: new Date(hunt.hunt_period_end).toISOString(), days: hunt.hunt_period_days },
      },
    };
    await pushToConnector(connector.internal_id, message);
  }
};

// Without a period, a hunt covers the default week; without sources, it searches every running source.
export const launchHunt = async (context: AuthContext, user: AuthUser, input: HuntLaunchInput, trigger: HuntTrigger = HuntTrigger.Manual) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const periodDays = input.period_days ?? HUNT_DEFAULT_PERIOD_DAYS;
  if (!HUNT_PERIODS_DAYS.includes(periodDays)) {
    throw FunctionalError('Unsupported hunt period', { period_days: periodDays });
  }
  const available = await getHuntSourceConnectors(context);
  const sourceIds = input.source_ids ?? available.filter((connector) => huntSourceOf(connector).active).map((connector) => connector.internal_id);
  const connectors = sourceIds.map((id) => {
    const connector = available.find((candidate) => candidate.internal_id === id);
    if (!connector) throw FunctionalError('Unknown hunt source', { source_id: id });
    if (!huntSourceOf(connector).active) throw FunctionalError('This hunt source is not available', { source_id: id });
    return connector;
  });
  if (connectors.length === 0) {
    throw FunctionalError('A hunt needs at least one source');
  }
  const { inputs, observables } = await extractHuntObservables(context, user, input.input_ids);
  if (observables.length === 0) {
    throw FunctionalError('Nothing to hunt: no IP address, domain, URL or hash found');
  }
  if (observables.length > HUNT_MAX_OBSERVABLES) {
    throw FunctionalError('Too many values to hunt at once', { count: observables.length, max: HUNT_MAX_OBSERVABLES });
  }
  const end = new Date();
  const start = new Date(end.getTime() - periodDays * DAY_MS);
  const huntToCreate = {
    name: buildHuntName(inputs),
    hunt_status: HuntStatus.Running,
    hunt_trigger: trigger,
    hunt_period_days: periodDays,
    hunt_period_start: start,
    hunt_period_end: end,
    hunt_input_ids: inputs.map((entity) => entity.id),
    hunt_source_ids: connectors.map((connector) => connector.internal_id),
    hunt_observables: JSON.stringify(observables),
    hunt_observables_count: observables.length,
    // Hunt results expose internal telemetry: a hunt is visible to the analyst who launched it only.
    restricted_members: initializeAuthorizedMembers([], user),
  };
  const hunt = await createInternalObject<StoreEntityHunt>(context, user, huntToCreate, ENTITY_TYPE_HUNT, {
    // The searched values stay out of the audit log.
    auditLogContextSanitizer: (created) => ({
      name: created.name, hunt_trigger: created.hunt_trigger, hunt_period_days: created.hunt_period_days, hunt_source_ids: created.hunt_source_ids,
    }),
  }) as unknown as BasicStoreEntityHunt;
  addHuntLaunchTelemetry(input.entry_point, trigger);
  try {
    await dispatchHunt(context, user, hunt, connectors, observables);
  } catch (err) {
    logApp.error('[HUNT] Hunt cannot be sent to its sources', { hunt_id: hunt.id, cause: err });
    await patchAttribute(context, SYSTEM_USER, hunt.id, ENTITY_TYPE_HUNT, { hunt_status: HuntStatus.Failed, hunt_completed_at: new Date() });
    addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_FAILED);
  }
  return hunt;
};

const toExecution = (input: HuntExecutionReportInput, sourceName: string, hunt: BasicStoreEntityHunt): HuntSourceExecution => ({
  source_id: input.source_id,
  source_name: sourceName,
  status: input.status === 'failed' ? 'failed' : 'completed',
  error: input.error ?? null,
  searched: input.searched,
  unsupported: input.unsupported,
  failed: input.failed_values?.length ?? 0,
  // The source keeps less than the hunted period: a value not seen may have been seen before the retention.
  retention_warning: isNotEmptyField(input.retention_days) && (input.retention_days as number) < hunt.hunt_period_days,
  duration_ms: input.duration_ms,
  index: input.index ?? undefined,
  requests: input.requests ?? undefined,
  failed_values: input.failed_values ?? [],
  link: input.link ?? null,
  retention_days: input.retention_days ?? null,
  query_language: input.query_language ?? null,
  fields: Object.fromEntries((input.fields ?? []).map(({ kind, fields }) => [kind, fields])),
  searches: (input.searches ?? []).map(({ kind, value, query, link }) => ({ kind: kind as HuntObservableKind, value, query: query ?? null, link: link ?? null })),
});

// A hunt connector reports what it searched and found. The hunt is completed once every source has reported.
export const reportHuntExecution = async (context: AuthContext, user: AuthUser, huntId: string, input: HuntExecutionReportInput) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const connector = await getHuntSourceConnector(context, input.source_id);
  // A connector reports for its own source only.
  if (!connector || (connector.connector_user_id !== user.id && !isBypassUser(user))) {
    throw ForbiddenAccess();
  }
  // Hunts are restricted to the analyst who launched them: the connector writes through the platform.
  const target = await storeLoadById<BasicStoreEntityHunt>(context, SYSTEM_USER, huntId, ENTITY_TYPE_HUNT);
  if (!target) throw FunctionalError('Hunt cannot be found', { id: huntId });
  // Sources report concurrently: each report merges into the results of the others, one at a time.
  const lockIds: string[] = getInstanceIds(target);
  let lock;
  let completedWithMatches: boolean | undefined;
  try {
    lock = await lockResources(lockIds);
    const hunt = await storeLoadById<BasicStoreEntityHunt>(context, SYSTEM_USER, huntId, ENTITY_TYPE_HUNT);
    if (!hunt) throw FunctionalError('Hunt cannot be found', { id: huntId });
    if (!(hunt.hunt_source_ids ?? []).includes(input.source_id)) {
      throw FunctionalError('This source was not asked to search this hunt', { id: huntId, source_id: input.source_id });
    }
    const observables = huntObservablesOf(hunt);
    const entityOf = new Map(observables.map((observable) => [valueKey(observable), observable.entity_id]));
    const previous = huntResultsOf(hunt);
    const execution = toExecution(input, huntSourceOf(connector).name, hunt);
    const matches: HuntMatch[] = (input.matches ?? [])
      .filter((match) => entityOf.has(valueKey(match))) // only values the hunt asked for
      .map((match) => ({
        kind: match.kind as HuntObservableKind,
        value: match.value,
        entity_id: entityOf.get(valueKey(match)) as string,
        source_id: input.source_id,
        events_count: match.events_count,
        hosts: match.hosts,
        host_events: match.host_events ?? [],
        hosts_count: match.hosts_count ?? match.hosts.length,
        first_seen: match.first_seen ? new Date(match.first_seen).toISOString() : null,
        last_seen: match.last_seen ? new Date(match.last_seen).toISOString() : null,
        evidences: (match.evidences ?? []).map((evidence) => ({ ...evidence, timestamp: evidence.timestamp ?? null, host: evidence.host ?? null })),
        link: match.link ?? null,
      }));
    const results: HuntResults = {
      executions: [...previous.executions.filter((candidate) => candidate.source_id !== input.source_id), execution],
      matches: [...previous.matches.filter((candidate) => candidate.source_id !== input.source_id), ...matches],
    };
    const patch: Record<string, unknown> = { hunt_results: JSON.stringify(results) };
    const reported = new Set(results.executions.map((candidate) => candidate.source_id));
    const complete = hunt.hunt_source_ids.every((sourceId) => reported.has(sourceId));
    if (complete) {
      const { status, matched, hosts } = summarize(results.executions, results.matches);
      Object.assign(patch, { hunt_status: status, hunt_matched_count: matched, hunt_hosts_count: hosts, hunt_completed_at: new Date() });
      addHuntTelemetryCount(status === HuntStatus.Failed ? TELEMETRY_GAUGE_HUNT_FAILED : TELEMETRY_GAUGE_HUNT_COMPLETED);
      if (matched > 0) addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_WITH_MATCHES);
    }
    await patchAttribute(context, SYSTEM_USER, huntId, ENTITY_TYPE_HUNT, patch, { locks: lockIds });
    completedWithMatches = complete && results.matches.length > 0;
  } finally {
    await lock?.unlock();
  }
  // What was seen becomes knowledge without a click: a sighting is a fact the hunt established, not an opinion.
  // Recorded by the source's user, the one that saw it. A failure leaves "Record sightings" to retry by hand.
  if (completedWithMatches) {
    try {
      const completed = await storeLoadById<BasicStoreEntityHunt>(context, SYSTEM_USER, huntId, ENTITY_TYPE_HUNT);
      if (completed) await recordHuntSightings(context, user, completed);
    } catch (err) {
      logApp.warn('[HUNT] Sightings cannot be recorded at completion', { hunt_id: huntId, cause: err });
    }
  }
  return true;
};

const loadHuntForUpdate = async (context: AuthContext, user: AuthUser, id: string) => {
  const hunt = await findById(context, user, id);
  if (!hunt) throw FunctionalError('Hunt cannot be found', { id });
  return hunt;
};

// The security platform behind a source, as an identity: what the sightings are sighted by.
const securityPlatformOf = async (context: AuthContext, user: AuthUser, sourceName: string) => {
  const platform = await addSecurityPlatform(context, user, { name: sourceName, security_platform_type: 'SIEM' });
  return platform.id as string;
};

// Turns what the hunt saw into knowledge: one sighting of each matched entity, per source that saw it. Done once.
// Returns how many sightings were recorded.
const recordHuntSightings = async (context: AuthContext, user: AuthUser, hunt: BasicStoreEntityHunt) => {
  if ((hunt.hunt_sighting_ids ?? []).length > 0) return hunt.hunt_sighting_ids?.length ?? 0;
  const { executions, matches } = huntResultsOf(hunt);
  const sourceNames = new Map(executions.map((execution) => [execution.source_id, execution.source_name]));
  const platforms = new Map<string, string>();
  const sightingIds: string[] = [];
  // The values of one entity seen by one source make one sighting.
  const groups = new Map<string, HuntMatch[]>();
  matches.forEach((match) => {
    const key = `${match.entity_id}|${match.source_id}`;
    groups.set(key, [...(groups.get(key) ?? []), match]);
  });
  for (const group of groups.values()) {
    const [{ entity_id: entityId, source_id: sourceId }] = group;
    const sourceName = sourceNames.get(sourceId) ?? sourceId;
    if (!platforms.has(sourceId)) platforms.set(sourceId, await securityPlatformOf(context, user, sourceName));
    const firstSeen = group.map((match) => match.first_seen).filter(Boolean).sort()[0];
    const lastSeen = group.map((match) => match.last_seen).filter(Boolean).sort().pop();
    const hosts = Array.from(new Set(group.flatMap((match) => match.hosts)));
    const description = [
      `Seen in ${sourceName} by the hunt "${hunt.name}".`,
      hosts.length > 0 ? `Hosts: ${hosts.slice(0, 20).join(', ')}${hosts.length > 20 ? ', ...' : ''}` : '',
    ].filter(Boolean).join('\n\n');
    try {
      const sighting = await addStixSightingRelationship(context, user, {
        fromId: entityId,
        toId: platforms.get(sourceId),
        first_seen: firstSeen ?? hunt.hunt_period_start,
        last_seen: lastSeen ?? hunt.hunt_period_end,
        attribute_count: group.reduce((sum, match) => sum + match.events_count, 0),
        x_opencti_negative: false,
        description,
      });
      sightingIds.push(sighting.id);
    } catch (err) {
      // An entity the analyst can no longer see or edit is skipped: the others are still recorded.
      logApp.warn('[HUNT] Sighting cannot be created from a hunt match', { hunt_id: hunt.id, cause: err });
    }
  }
  if (sightingIds.length > 0) {
    addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_SIGHTING_CREATION, sightingIds.length);
    await patchAttribute(context, SYSTEM_USER, hunt.id, ENTITY_TYPE_HUNT, { hunt_sighting_ids: sightingIds });
  }
  return sightingIds.length;
};

// By hand: when recording them at completion failed, e.g. the source's user could not write an entity.
export const createHuntSightings = async (context: AuthContext, user: AuthUser, id: string) => {
  const hunt = await loadHuntForUpdate(context, user, id);
  const recorded = await recordHuntSightings(context, user, hunt);
  if (recorded === 0) {
    throw FunctionalError('No sighting could be created from this hunt');
  }
  return loadHuntForUpdate(context, user, id);
};

// Opens an incident response case with what the hunt found: the matched entities, their sightings and what it was launched from.
export const createHuntCase = async (context: AuthContext, user: AuthUser, id: string) => {
  const hunt = await loadHuntForUpdate(context, user, id);
  if (hunt.hunt_case_id) return hunt;
  const values = huntValuesOf(hunt);
  const seen = values.filter((value) => value.outcome === HuntValueOutcome.Seen);
  if (seen.length === 0) {
    throw FunctionalError('Nothing was seen: there is nothing to investigate');
  }
  const sourceNames = Array.from(new Set(huntResultsOf(hunt).executions.map((execution) => execution.source_name)));
  const description = [
    `Opened from the hunt "${hunt.name}", over the ${hunt.hunt_period_days} day(s) before ${new Date(hunt.hunt_period_end).toISOString()}, in ${sourceNames.join(', ')}.`,
    `${seen.length} of ${values.length} values seen, on ${hunt.hunt_hosts_count ?? 0} host(s):`,
    seen.map((value) => `- ${value.value} (${value.kind}): ${value.events_count} event(s) on ${value.hosts_count} host(s)`).join('\n'),
  ].join('\n\n');
  const objects = Array.from(new Set([...seen.map((value) => value.entity_id), ...(hunt.hunt_input_ids ?? []), ...(hunt.hunt_sighting_ids ?? [])]));
  const created = await addCaseIncident(context, user, { name: `Hunt: ${hunt.name}`, description, objects });
  addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_CASE_CREATION);
  await patchAttribute(context, SYSTEM_USER, hunt.id, ENTITY_TYPE_HUNT, { hunt_case_id: created.id });
  return loadHuntForUpdate(context, user, id);
};

// Runs the same hunt again, from the same inputs, over the same period length ending now.
export const rerunHunt = async (context: AuthContext, user: AuthUser, id: string) => {
  const hunt = await findById(context, user, id);
  if (!hunt) throw FunctionalError('Hunt cannot be found', { id });
  const available = await getHuntSources(context);
  const sourceIds = hunt.hunt_source_ids.filter((sourceId) => available.some((source) => source.id === sourceId && source.active));
  return launchHunt(context, user, { input_ids: hunt.hunt_input_ids, period_days: hunt.hunt_period_days, source_ids: sourceIds, entry_point: HuntEntryPoint.Rerun });
};

// Recent reports the analyst has not hunted yet, most values first: what is worth hunting next.
// Reports without a value to search, or with more than a hunt can take, are left out: a suggestion must run in one click.
export const findHuntSuggestions = async (context: AuthContext, user: AuthUser, first = 3) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const since = new Date(Date.now() - HUNT_SUGGESTION_RECENT_DAYS * DAY_MS).toISOString();
  const { edges } = await pageEntitiesConnection<BasicStoreEntity>(context, user, [ENTITY_TYPE_CONTAINER_REPORT], {
    first: HUNT_SUGGESTION_CANDIDATES,
    filters: addFilter(undefined, 'created_at', since, 'gt'),
    orderBy: 'created_at',
    orderMode: OrderingMode.Desc,
  });
  const reports = edges.map((edge) => edge.node);
  if (reports.length === 0) return [];
  const huntedFilters = addFilter(undefined, 'hunt_input_ids', reports.map((report) => report.id));
  const hunts = await fullEntitiesList<BasicStoreEntityHunt>(context, user, [ENTITY_TYPE_HUNT], { filters: huntedFilters });
  const hunted = new Set(hunts.filter((hunt) => isOwnHunt(user, hunt)).flatMap((hunt) => hunt.hunt_input_ids ?? []));
  const candidates = reports.filter((report) => !hunted.has(report.id));
  const suggestions = await Promise.all(candidates.map(async (report) => {
    const { observables } = await extractHuntObservables(context, user, [report.id]);
    const byKind = new Map<string, number>();
    observables.forEach((observable) => byKind.set(observable.kind, (byKind.get(observable.kind) ?? 0) + 1));
    return {
      entity_id: report.id,
      entity_type: report.entity_type,
      name: extractEntityRepresentativeName(report),
      created_at: report.created_at,
      reason: HuntSuggestionReason.RecentReport,
      values_count: observables.length,
      kinds: Array.from(byKind.entries()).map(([kind, count]) => ({ kind, count })),
    };
  }));
  const shown = suggestions
    .filter((suggestion) => suggestion.values_count > 0 && suggestion.values_count <= HUNT_MAX_OBSERVABLES)
    .sort((a, b) => b.values_count - a.values_count)
    .slice(0, first);
  // Suggestions shown against launches with entry_point "suggestion": whether "worth hunting" is.
  if (shown.length > 0) addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_SUGGESTION_SHOWN, shown.length);
  return shown;
};

const utcDayOf = (date: Date | string | number) => new Date(date).toISOString().slice(0, 10);

const statsWindowStart = (days: number, now: number) => {
  const since = new Date(now - (days - 1) * DAY_MS);
  since.setUTCHours(0, 0, 0, 0);
  return since;
};

// Counts the hunts of a window, day by day. A hunt is counted once per day, by what came of it:
// running, seen (any match, even if a source failed), failed, or nothing seen.
export const summarizeHuntStats = (hunts: BasicStoreEntityHunt[], days: number, now = Date.now()) => {
  const since = statsWindowStart(days, now);
  const perDay = new Map<string, { date: string; seen: number; not_seen: number; failed: number; running: number }>();
  for (let index = 0; index < days; index += 1) {
    const date = utcDayOf(since.getTime() + index * DAY_MS);
    perDay.set(date, { date, seen: 0, not_seen: 0, failed: 0, running: 0 });
  }
  const inWindow = hunts.filter((hunt) => perDay.has(utcDayOf(hunt.created_at)));
  inWindow.forEach((hunt) => {
    const day = perDay.get(utcDayOf(hunt.created_at)) as { seen: number; not_seen: number; failed: number; running: number };
    const status = huntStatusOf(hunt, now);
    if (status === HuntStatus.Running) day.running += 1;
    else if ((hunt.hunt_matched_count ?? 0) > 0) day.seen += 1;
    else if (status === HuntStatus.Failed) day.failed += 1;
    else day.not_seen += 1;
  });
  return {
    days,
    hunts_count: inWindow.length,
    values_count: inWindow.reduce((sum, hunt) => sum + (hunt.hunt_observables_count ?? 0), 0),
    with_matches_count: inWindow.filter((hunt) => (hunt.hunt_matched_count ?? 0) > 0).length,
    sightings_count: inWindow.reduce((sum, hunt) => sum + (hunt.hunt_sighting_ids ?? []).length, 0),
    cases_count: inWindow.filter((hunt) => isNotEmptyField(hunt.hunt_case_id)).length,
    per_day: Array.from(perDay.values()),
  };
};

// The analyst's own hunting over the last days: how much they hunted and what it turned into. Counts only:
// no value, query or host leaves the hunts.
export const huntStats = async (context: AuthContext, user: AuthUser, days = 30) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  if (!HUNT_STATS_DAYS.includes(days)) {
    throw FunctionalError('Unsupported hunt statistics period', { days });
  }
  const now = Date.now();
  const filters = addFilter(undefined, 'created_at', statsWindowStart(days, now).toISOString(), 'gte');
  const hunts = await fullEntitiesList<BasicStoreEntityHunt>(context, user, [ENTITY_TYPE_HUNT], { filters });
  return summarizeHuntStats(hunts.filter((hunt) => isOwnHunt(user, hunt)), days, now);
};

export const deleteHunt = async (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  await deleteInternalObject(context, user, id, ENTITY_TYPE_HUNT);
  return id;
};
