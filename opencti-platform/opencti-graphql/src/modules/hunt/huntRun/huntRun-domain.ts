import type { AuthContext, AuthUser } from '../../../types/user';
import type { BasicStoreEntity } from '../../../types/store';
import { fullEntitiesList, internalFindByIds, internalLoadById, pageEntitiesConnection, storeLoadById, storeLoadByIds } from '../../../database/middleware-loader';
import { ABSTRACT_STIX_CORE_OBJECT, CONNECTOR_INTERNAL_HUNT } from '../../../schema/general';
import { patchAttribute } from '../../../database/middleware';
import { getEntitiesMapFromCache } from '../../../database/cache';
import { createInternalObject, deleteInternalObject } from '../../../domain/internalObject';
import { extractEntityRepresentativeName } from '../../../database/entity-representative';
import { ForbiddenAccess, FunctionalError } from '../../../config/errors';
import { logApp, THREAT_HUNTING_FEATURE_FLAG } from '../../../config/conf';
import { enforceEnableFeatureFlag, isUserHasCapability, KNOWLEDGE_KNHUNT_KNNATIVE, SYSTEM_USER } from '../../../utils/access';
import { bypassDraftContext, getDraftContext } from '../../../utils/draftContext';
import { createWork, deleteWorksRaw, loadWorkById } from '../../../domain/work';
import { publishUserAction } from '../../../listener/UserActionListener';
import { pushToConnector } from '../../connector/connector-rabbitmq';
import type { BasicStoreEntityConnector } from '../../connector/connector-types';
import { lockResources } from '../../../lock/master-lock';
import { cleanMarkings } from '../../../utils/markingDefinition-utils';
import { RELATION_GRANTED_TO, RELATION_OBJECT_MARKING } from '../../../schema/stixRefRelationship';
import { ENTITY_TYPE_USER } from '../../../schema/internalObject';
import { findById as findHuntById, openHunt, securityPlatformOf } from '../hunt-domain';
import { stixDomainObjectDelete } from '../../../domain/stixDomainObject';
import { type BasicStoreEntityHunt, ENTITY_TYPE_HUNT, HUNT_DEFAULT_PERIOD_DAYS, HUNT_PERIODS_DAYS } from '../hunt-types';
import { getInstanceIds } from '../../../schema/identifier';
import {
  addHuntLaunchTelemetry,
  addHuntTelemetryCount,
  TELEMETRY_GAUGE_HUNT_COMPLETED,
  TELEMETRY_GAUGE_HUNT_FAILED,
  TELEMETRY_GAUGE_HUNT_SIGHTING_CREATION,
  TELEMETRY_GAUGE_HUNT_VERDICT,
  TELEMETRY_GAUGE_HUNT_WITH_MATCHES,
} from '../../../manager/telemetryManager';
import { addFilter } from '../../../utils/filtering/filtering-utils';
import {
  FilterMode,
  FilterOperator,
  HuntEntryPoint,
  type HuntExecutionReportInput,
  type HuntItemReportInput,
  type HuntLaunchInput,
  type HuntVerdictInput,
  OrderingMode,
  type QueryHuntRunsArgs,
} from '../../../generated/graphql';
import {
  type BasicStoreEntityHuntRun,
  ENTITY_TYPE_HUNT_RUN,
  HUNT_ACTIVE_STATUSES,
  HuntExecutionMode,
  type HuntItem,
  HuntItemOutcome,
  HuntItemReportStatus,
  type HuntItemResult,
  HuntItemType,
  type HuntItemVerdict,
  type HuntRuleQuery,
  type HuntRunDetails,
  type HuntRunSource,
  type HuntSourceExecution,
  HuntStatus,
  HuntTrigger,
  HuntVerdict,
  type StoreEntityHuntRun,
} from './huntRun-types';
import { extractHuntItems, huntItemKey, isNativeLanguage } from '../hunt-extract';
import { canUseHuntSource, getHuntSourceConnectors, getHuntSources, type HuntSource, huntSourceOf } from '../hunt-sources';
import { DAY_MS, huntLimits, reserveHuntLaunch } from '../hunt-limits';
import { huntDetailsOf, huntItemsOf, huntRunEndOf, huntRunVerdictOf, huntVerdictsOf, isHuntRunActive, pendingWorksOf, supportsHuntItem } from './huntRun-outcomes';
import { applyHuntVerdictsToSightings, recordHuntSightings } from './huntRun-sightings';

// A connector that never picked a request up is given up on after this long.
const PICK_UP_TIMEOUT_MS = DAY_MS;
// A connector stops by itself at the time limit of a run, then reports: it is given this much more.
const REPORT_GRACE_MS = 30 * 60 * 1000;
// What a connector reports is bounded: a run is one document.
const MAX_HOSTS = 100;
const MAX_HOST_EVENTS = 20;
const MAX_RULE_QUERY_LENGTH = 100_000;
const MAX_VALUE_QUERY_LENGTH = 10_000;
const MAX_TEXT_LENGTH = 1000;
const MAX_LINK_LENGTH = 4000;
const MAX_SUMMARY_LENGTH = 500;

// region read
export const findById = async (context: AuthContext, user: AuthUser, id: string) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return storeLoadById<BasicStoreEntityHuntRun>(context, user, id, ENTITY_TYPE_HUNT_RUN);
};

const loadRun = async (context: AuthContext, user: AuthUser, id: string) => {
  const run = await findById(context, user, id);
  if (!run) throw FunctionalError('Hunt run cannot be found', { id });
  return run;
};

export const findHuntRunPaginated = async (context: AuthContext, user: AuthUser, args: QueryHuntRunsArgs) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return pageEntitiesConnection<BasicStoreEntityHuntRun>(context, user, [ENTITY_TYPE_HUNT_RUN], args);
};

// The last hunt that answers for an entity: launched from it, in any state, or ended after searching it from elsewhere, such as a report.
export const findLastHuntRunOf = async (context: AuthContext, user: AuthUser, entityId: string) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const filters = {
    mode: FilterMode.Or,
    filters: [{ key: ['hunt_input_ids'], values: [entityId], operator: FilterOperator.Eq, mode: FilterMode.Or }],
    filterGroups: [{
      mode: FilterMode.And,
      filters: [
        { key: ['hunt_searched_ids'], values: [entityId], operator: FilterOperator.Eq, mode: FilterMode.Or },
        { key: ['hunt_status'], values: [HuntStatus.Completed, HuntStatus.Partial], operator: FilterOperator.Eq, mode: FilterMode.Or },
      ],
      filterGroups: [],
    }],
  };
  const { edges } = await pageEntitiesConnection<BasicStoreEntityHuntRun>(context, user, [ENTITY_TYPE_HUNT_RUN], {
    first: 1, filters, orderBy: 'created_at', orderMode: OrderingMode.Desc,
  });
  return edges[0]?.node ?? null;
};

// What the run was launched from, as far as the analyst can still see it.
export const huntInputsOf = async (context: AuthContext, user: AuthUser, run: BasicStoreEntityHuntRun) => {
  const inputs = await storeLoadByIds<BasicStoreEntity>(context, user, run.hunt_input_ids ?? [], ABSTRACT_STIX_CORE_OBJECT);
  return inputs.filter(Boolean).map((input) => ({ entity_id: input.id, entity_type: input.entity_type, name: extractEntityRepresentativeName(input) }));
};

export const huntUserOf = async (context: AuthContext, userId: string | null | undefined) => {
  if (!userId) return null;
  const users = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  return users.get(userId) ?? null;
};

export const huntRunQueriesOf = (run: BasicStoreEntityHuntRun) => {
  const details = huntDetailsOf(run);
  const items = new Map(details.items.map((item) => [item.id, item]));
  const names = new Map(details.sources.map(({ id, name }) => [id, name]));
  return details.queries.map((query) => ({
    ...query,
    source_name: names.get(query.source_id) ?? query.source_id,
    rule_name: items.get(query.item_id)?.value ?? query.item_id,
    language: items.get(query.item_id)?.kind ?? '',
  }));
};

export const listHuntSources = async (context: AuthContext, user: AuthUser) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  return getHuntSources(context, user);
};

const canRunNative = (user: AuthUser) => isUserHasCapability(user, KNOWLEDGE_KNHUNT_KNNATIVE);

const splitItems = (items: HuntItem[]) => ({
  values: items.filter(({ type }) => type === HuntItemType.Value),
  rules: items.filter(({ type }) => type === HuntItemType.Rule),
});

// What a hunt would search, and what it would skip, before it is launched.
export const huntPreview = async (context: AuthContext, user: AuthUser, inputIds: string[]) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const { items, skipped, skippedCount } = await extractHuntItems(context, user, inputIds, { nativeAllowed: canRunNative(user) });
  const { values, rules } = splitItems(items);
  const { maxValues, maxRules } = huntLimits();
  const byKind = new Map<string, number>();
  values.forEach(({ kind }) => byKind.set(kind, (byKind.get(kind) ?? 0) + 1));
  return {
    observables_count: values.length,
    max_observables: maxValues,
    kinds: Array.from(byKind.entries()).map(([kind, count]) => ({ kind, count })),
    rules_count: rules.length,
    max_rules: maxRules,
    rules: rules.map(({ value, kind, sources }) => ({ name: value, language: kind, sources })),
    skipped_count: skippedCount,
    skipped,
  };
};
// endregion

// region state of a run
// Everything that changes a run goes through here, one change at a time: its sources report concurrently.
interface HuntRunState {
  run: BasicStoreEntityHuntRun;
  details: HuntRunDetails;
  verdicts: HuntItemVerdict[];
  save: (patch?: Partial<Record<keyof BasicStoreEntityHuntRun, unknown>>) => Promise<void>;
}

const withRun = async <T>(context: AuthContext, id: string, action: (state: HuntRunState) => Promise<T>): Promise<T> => {
  const target = await storeLoadById<BasicStoreEntityHuntRun>(context, SYSTEM_USER, id, ENTITY_TYPE_HUNT_RUN);
  if (!target) throw FunctionalError('Hunt run cannot be found', { id });
  const locks: string[] = getInstanceIds(target);
  const lock = await lockResources(locks);
  try {
    const run = await storeLoadById<BasicStoreEntityHuntRun>(context, SYSTEM_USER, id, ENTITY_TYPE_HUNT_RUN);
    if (!run) throw FunctionalError('Hunt run cannot be found', { id });
    const state: HuntRunState = {
      run,
      details: huntDetailsOf(run),
      verdicts: huntVerdictsOf(run),
      save: async (patch = {}) => {
        const change = { ...patch, hunt_details: JSON.stringify(state.details), hunt_verdicts: JSON.stringify(state.verdicts) };
        await patchAttribute(context, SYSTEM_USER, run.internal_id, ENTITY_TYPE_HUNT_RUN, change, { locks });
        Object.assign(state.run, change);
      },
    };
    return await action(state);
  } finally {
    await lock.unlock();
  }
};

const failedExecution = (sourceId: string, error: string): HuntSourceExecution => ({
  source_id: sourceId,
  status: 'failed',
  error,
  duration_ms: 0,
  retention_days: null,
  retention_warning: false,
  query_language: null,
  index: null,
  requests: null,
  link: null,
  fields: [],
  items: [],
});

const rulesOf = (details: HuntRunDetails, source: HuntRunSource) => details.items.filter((item) => item.type === HuntItemType.Rule && supportsHuntItem(source, item));

const queryOf = (details: HuntRunDetails, sourceId: string, itemId: string) => {
  return details.queries.find(({ source_id, item_id }) => source_id === sourceId && item_id === itemId);
};

// Closes a request that will get no report.
const closeRequest = (details: HuntRunDetails, sourceId: string, mode: HuntExecutionMode, error: string) => {
  const work = details.works.find((candidate) => candidate.source_id === sourceId && candidate.mode === mode);
  if (work) work.reported_at = new Date().toISOString();
  if (mode === HuntExecutionMode.Run) {
    details.executions.push(failedExecution(sourceId, error));
    return;
  }
  const source = details.sources.find(({ id }) => id === sourceId) as HuntRunSource;
  rulesOf(details, source).forEach((rule) => details.queries.push({ source_id: sourceId, item_id: rule.id, query: null, error }));
};

// What a source is asked: nothing but values, rules, dates and limits. Not the objects they come from,
// their names, the name of the hunt nor the analyst.
export const buildHuntRequest = (run: Pick<BasicStoreEntityHuntRun, 'internal_id' | 'hunt_period_start' | 'hunt_period_end' | 'hunt_period_days'>, details: HuntRunDetails, source: HuntRunSource, mode: HuntExecutionMode) => {
  const limits = huntLimits();
  const values = mode === HuntExecutionMode.Prepare ? [] : details.items.filter((item) => item.type === HuntItemType.Value && supportsHuntItem(source, item));
  const rules = rulesOf(details, source).map((rule) => ({
    id: rule.id,
    language: rule.kind,
    content: rule.content,
    query: queryOf(details, source.id, rule.id)?.query ?? null,
  })).filter(({ query }) => mode === HuntExecutionMode.Prepare || query !== null); // the rules that could not be translated are not run
  return {
    event_type: CONNECTOR_INTERNAL_HUNT,
    mode,
    run_id: run.internal_id,
    values: values.map(({ kind, value }) => ({ kind, value })),
    rules,
    period: { start: new Date(run.hunt_period_start).toISOString(), end: new Date(run.hunt_period_end).toISOString(), days: run.hunt_period_days },
    limits: {
      query_seconds: limits.querySeconds,
      run_seconds: limits.runSeconds,
      events_per_query: limits.eventsPerQuery,
      examples_per_item: limits.examplesPerItem,
    },
  };
};

// Sends a run to its sources. The requests are stored before they are sent: a report may come back at once.
const dispatch = async (context: AuthContext, state: HuntRunState, mode: HuntExecutionMode, patch: Partial<Record<keyof BasicStoreEntityHuntRun, unknown>>) => {
  const { run, details } = state;
  Object.assign(run, patch);
  const connectors = await getHuntSourceConnectors(context);
  const launcher = (await huntUserOf(context, [run.creator_id].flat()[0])) ?? SYSTEM_USER;
  const messages: Array<{ sourceId: string; message: unknown }> = [];
  for (const source of details.sources) {
    const event = buildHuntRequest(run, details, source, mode);
    if (event.values.length + event.rules.length === 0) continue; // nothing this source can search
    const connector = connectors.find((candidate) => candidate.internal_id === source.id);
    if (!connector) {
      closeRequest(details, source.id, mode, 'The connector of this platform was removed');
      continue;
    }
    // Works are listed to whoever manages connectors: they do not name the hunt.
    const work = await createWork(context, launcher, connector, mode === HuntExecutionMode.Prepare ? 'Hunt (query preparation)' : 'Hunt', run.internal_id);
    if (!work) {
      closeRequest(details, source.id, mode, 'The hunt could not be sent to this platform');
      continue;
    }
    details.works.push({ source_id: source.id, mode, work_id: work.id, sent_at: new Date().toISOString(), reported_at: null });
    messages.push({ sourceId: source.id, message: { internal: { work_id: work.id, applicant_id: null }, event } });
  }
  await state.save(patch);
  let closed = false;
  for (const { sourceId, message } of messages) {
    try {
      await pushToConnector(sourceId, message);
    } catch (err) {
      logApp.error('[HUNT] Hunt cannot be sent to a source', { hunt_run_id: run.internal_id, source_id: sourceId, cause: err });
      closeRequest(details, sourceId, mode, 'The hunt could not be sent to this platform');
      closed = true;
    }
  }
  if (closed) await state.save();
};

// The period ends when the search starts: approving a hunt late does not make it search old events only.
const startSearch = async (context: AuthContext, state: HuntRunState) => {
  const end = new Date();
  const start = new Date(end.getTime() - state.run.hunt_period_days * DAY_MS);
  await dispatch(context, state, HuntExecutionMode.Run, { hunt_status: HuntStatus.Running, hunt_period_start: start, hunt_period_end: end });
};

// An item seen again with no newer event keeps the verdict an analyst gave it in an earlier run of the hunt.
// The comment stays where it was written: the earlier run may be more restricted.
const carryVerdicts = async (context: AuthContext, { run, details, verdicts }: HuntRunState) => {
  const seen = huntItemsOf(run, details).filter((item) => item.outcome === HuntItemOutcome.Seen && !verdicts.some(({ item_id }) => item_id === item.id));
  if (seen.length === 0) return;
  const { edges } = await pageEntitiesConnection<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], {
    first: 6, filters: addFilter(undefined, 'hunt_id', [run.hunt_id]), orderBy: 'created_at', orderMode: OrderingMode.Desc,
  });
  // The latest run that saw an item decides: an older verdict was already reset by it.
  const earlier = edges.map(({ node }) => node).filter((node) => node.internal_id !== run.internal_id && !isHuntRunActive(node.hunt_status)).map((node) => ({
    verdicts: huntVerdictsOf(node),
    seen: new Map(huntItemsOf(node).filter((item) => item.outcome === HuntItemOutcome.Seen).map((item) => [huntItemKey(item), item])),
  }));
  const platformsOf = (item: typeof seen[number]) => item.searches.filter(({ events_count }) => events_count > 0).map(({ source_id }) => source_id);
  seen.forEach((item) => {
    const previous = earlier.find((candidate) => candidate.seen.has(huntItemKey(item)));
    const same = previous?.seen.get(huntItemKey(item));
    const verdict = previous?.verdicts.find(({ item_id }) => item_id === same?.id);
    if (!same || !verdict || !item.last_seen || !same.last_seen || item.last_seen > same.last_seen) return;
    if (!platformsOf(item).every((sourceId) => platformsOf(same).includes(sourceId))) return;
    verdicts.push({ ...verdict, item_id: item.id, comment: null });
  });
};

const sourceIdsOf = (items: Array<Pick<HuntItem, 'sources'>>) => {
  return Array.from(new Set(items.flatMap(({ sources }) => sources.map(({ entity_id }) => entity_id))));
};

const seenIdsOf = (items: ReturnType<typeof huntItemsOf>) => sourceIdsOf(items.filter(({ outcome }) => outcome === HuntItemOutcome.Seen));

// Exactly one run answers for a hunt in the list of hunts. Recomputed when a run is added or removed, one change at a time.
const refreshLatestRun = async (context: AuthContext, huntId: string) => {
  const lock = await lockResources([`hunt-latest-run-${huntId}`]);
  try {
    const ofHunt = addFilter(undefined, 'hunt_id', [huntId]);
    const { edges } = await pageEntitiesConnection<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], {
      first: 1, filters: ofHunt, orderBy: 'created_at', orderMode: OrderingMode.Desc,
    });
    const latest = edges[0]?.node;
    if (!latest) return;
    const marked = await fullEntitiesList<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], {
      filters: addFilter(ofHunt, 'hunt_latest', ['true']),
    });
    for (const run of marked.filter(({ internal_id }) => internal_id !== latest.internal_id)) {
      await patchAttribute(context, SYSTEM_USER, run.internal_id, ENTITY_TYPE_HUNT_RUN, { hunt_latest: false });
    }
    if (!latest.hunt_latest) await patchAttribute(context, SYSTEM_USER, latest.internal_id, ENTITY_TYPE_HUNT_RUN, { hunt_latest: true });
  } finally {
    await lock.unlock();
  }
};

const finish = async (context: AuthContext, state: HuntRunState) => {
  await carryVerdicts(context, state);
  const { run, details } = state;
  const ended = { ...run, hunt_status: HuntStatus.Completed, hunt_verdicts: JSON.stringify(state.verdicts) };
  const items = huntItemsOf(ended, details);
  const { status, matched, hosts, verdict } = huntRunEndOf(items);
  await state.save({
    hunt_seen_ids: seenIdsOf(items),
    hunt_status: status,
    hunt_verdict: verdict,
    hunt_matched_count: matched,
    hunt_hosts_count: hosts,
    hunt_completed_at: new Date(),
  });
  addHuntTelemetryCount(status === HuntStatus.Failed ? TELEMETRY_GAUGE_HUNT_FAILED : TELEMETRY_GAUGE_HUNT_COMPLETED);
  if (matched > 0) addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_WITH_MATCHES);
};

// Moves a run to its next step once everything it waited for has answered.
const advance = async (context: AuthContext, state: HuntRunState) => {
  const { run, details } = state;
  if (run.hunt_status === HuntStatus.Preparing && pendingWorksOf(details, HuntExecutionMode.Prepare).length === 0) {
    if (details.queries.some(({ query }) => query !== null)) {
      await state.save({ hunt_status: HuntStatus.ToApprove });
      return;
    }
    // No rule could be translated: there is nothing to approve, the values are searched.
    await startSearch(context, state);
  }
  if (run.hunt_status === HuntStatus.Running && pendingWorksOf(details, HuntExecutionMode.Run).length === 0) {
    await finish(context, state);
  }
};
// endregion

// region launch, approve, cancel
const buildHuntName = (inputs: BasicStoreEntity[]) => {
  const first = inputs[0] ? extractEntityRepresentativeName(inputs[0]) : '';
  if (inputs.length <= 1) return first;
  return `${first} and ${inputs.length - 1} other${inputs.length > 2 ? 's' : ''}`;
};

const chooseSources = (connectors: BasicStoreEntityConnector[], user: AuthUser, sourceIds: string[] | null | undefined): HuntSource[] => {
  const available = connectors.map(huntSourceOf);
  // Without a choice, every running source the user may search.
  const chosen = sourceIds
    ? Array.from(new Set(sourceIds)).map((id) => {
        const source = available.find((candidate) => candidate.id === id);
        if (!source) throw FunctionalError('Unknown hunt source', { source_id: id });
        if (!canUseHuntSource(user, source)) throw ForbiddenAccess('You are not allowed to hunt in this platform', { source_id: id });
        if (!source.active) throw FunctionalError('This hunt source is not available', { source_id: id });
        return source;
      })
    : available.filter((source) => source.active && canUseHuntSource(user, source));
  if (chosen.length === 0) throw FunctionalError('A hunt needs at least one source');
  return chosen;
};

// Without a period, a hunt covers the default period; without sources, it searches every running source.
export const launchHunt = async (context: AuthContext, user: AuthUser, input: HuntLaunchInput, trigger: HuntTrigger = HuntTrigger.Manual) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  if (getDraftContext(context, user)) {
    throw FunctionalError('A hunt cannot be launched in a draft');
  }
  const periodDays = input.period_days ?? HUNT_DEFAULT_PERIOD_DAYS;
  if (!HUNT_PERIODS_DAYS.includes(periodDays)) {
    throw FunctionalError('Unsupported hunt period', { period_days: periodDays });
  }
  const chosen = chooseSources(await getHuntSourceConnectors(context), user, input.source_ids);
  const { inputs, items, markings, skipped, skippedCount } = await extractHuntItems(context, user, input.input_ids, { nativeAllowed: canRunNative(user) });
  if (items.length === 0) {
    throw FunctionalError('Nothing to hunt: no value or rule can be searched', { skipped_count: skippedCount });
  }
  const { values, rules } = splitItems(items);
  const { maxValues, maxRules } = huntLimits();
  if (values.length > maxValues) throw FunctionalError('Too many values to hunt at once', { count: values.length, max: maxValues });
  if (rules.length > maxRules) throw FunctionalError('Too many rules to hunt at once', { count: rules.length, max: maxRules });
  const supported = items.some((item) => chosen.some((source) => supportsHuntItem({ kinds: source.supported_kinds, languages: source.supported_languages }, item)));
  if (!supported) throw FunctionalError('None of the chosen platforms can search this');

  const release = await reserveHuntLaunch(user.id, chosen.map(({ id }) => id));
  let run: BasicStoreEntityHuntRun;
  try {
    const hunt = await openHunt(context, user, { name: buildHuntName(inputs), periodDays, inputs, items, sourceNames: chosen.map(({ name }) => name) });
    const runMarkings = await cleanMarkings(context, [...(hunt[RELATION_OBJECT_MARKING] ?? []), ...markings]);
    const sources: HuntRunSource[] = [];
    for (const { id, name, supported_kinds: kinds, supported_languages: languages } of chosen) {
      sources.push({ id, name, kinds, languages, platform_id: await securityPlatformOf(context, SYSTEM_USER, name) });
    }
    const details: HuntRunDetails = { items, skipped, skipped_count: skippedCount, sources, works: [], queries: [], executions: [] };
    const toPrepare = rules.some((rule) => sources.some((source) => supportsHuntItem(source, rule)));
    const end = new Date();
    run = await createInternalObject<StoreEntityHuntRun>(context, user, {
      name: hunt.name,
      hunt_id: hunt.internal_id,
      objectMarking: runMarkings.map((marking: BasicStoreEntity) => marking.internal_id),
      objectOrganization: hunt[RELATION_GRANTED_TO] ?? [],
      hunt_status: toPrepare ? HuntStatus.Preparing : HuntStatus.Running,
      hunt_trigger: trigger,
      hunt_period_days: periodDays,
      hunt_period_start: new Date(end.getTime() - periodDays * DAY_MS),
      hunt_period_end: end,
      hunt_input_ids: inputs.map((entity) => entity.id),
      hunt_searched_ids: sourceIdsOf(items),
      hunt_latest: true,
      hunt_source_ids: sources.map(({ id }) => id),
      hunt_details: JSON.stringify(details),
      hunt_observables_count: values.length,
      hunt_rules_count: rules.length,
    }, ENTITY_TYPE_HUNT_RUN, {
      // The searched values stay out of the audit log.
      auditLogContextSanitizer: (created) => ({
        name: created.name, hunt_trigger: created.hunt_trigger, hunt_period_days: created.hunt_period_days, hunt_source_ids: created.hunt_source_ids,
      }),
    }) as unknown as BasicStoreEntityHuntRun;
  } catch (err) {
    await release();
    throw err;
  }
  await refreshLatestRun(context, run.hunt_id);
  addHuntLaunchTelemetry(input.entry_point, trigger, { sigma: rules.some(({ kind }) => kind === 'sigma'), native: rules.some(({ kind }) => isNativeLanguage(kind)) });
  await withRun(context, run.internal_id, async (state) => {
    if (state.run.hunt_status === HuntStatus.Preparing) {
      await dispatch(context, state, HuntExecutionMode.Prepare, {});
    } else {
      await startSearch(context, state);
    }
    await advance(context, state);
  });
  return loadRun(context, user, run.internal_id);
};

const auditRun = async (user: AuthUser, run: BasicStoreEntityHuntRun, message: string, input: Record<string, unknown> = {}) => {
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `${message} \`${run.name}\``,
    context_data: { id: run.internal_id, entity_type: ENTITY_TYPE_HUNT_RUN, input },
  });
};

// Runs exactly the queries the analyst was shown: they are stored, and nothing can change them in between.
export const approveHuntRun = async (context: AuthContext, user: AuthUser, id: string) => {
  const target = await loadRun(context, user, id);
  const connectors = await getHuntSourceConnectors(context);
  await withRun(context, target.internal_id, async (state) => {
    const { run, details } = state;
    if (run.hunt_status !== HuntStatus.ToApprove) throw FunctionalError('This hunt is not waiting for an approval', { id, status: run.hunt_status });
    if (details.items.some((item) => isNativeLanguage(item.kind)) && !canRunNative(user)) {
      throw ForbiddenAccess('You are not allowed to run native queries', { id });
    }
    connectors.map(huntSourceOf).filter((source) => run.hunt_source_ids.includes(source.id)).forEach((source) => {
      if (!canUseHuntSource(user, source)) throw ForbiddenAccess('You are not allowed to hunt in this platform', { source_id: source.id });
    });
    await startSearch(context, state);
    await advance(context, state);
  });
  await auditRun(user, target, 'approves the queries of hunt');
  return loadRun(context, user, id);
};

// Connectors check between queries that their work still exists, and stop when it does not.
const deleteRunWorks = async (context: AuthContext, details: HuntRunDetails) => {
  const pending = details.works.filter(({ reported_at }) => !reported_at);
  const works = [];
  for (const { work_id: workId } of pending) {
    const work = await loadWorkById(context, SYSTEM_USER, workId);
    if (work) works.push(work);
  }
  if (works.length > 0) await deleteWorksRaw(context, works);
};

export const cancelHuntRun = async (context: AuthContext, user: AuthUser, id: string) => {
  const target = await loadRun(context, user, id);
  await withRun(context, target.internal_id, async (state) => {
    const { run, details } = state;
    if (!isHuntRunActive(run.hunt_status)) throw FunctionalError('This hunt is already finished', { id, status: run.hunt_status });
    await deleteRunWorks(context, details);
    // What was already reported stays, with its sightings.
    const items = huntItemsOf({ ...run, hunt_status: HuntStatus.Cancelled }, details);
    const { matched, hosts, verdict } = huntRunEndOf(items);
    await state.save({
      hunt_seen_ids: seenIdsOf(items),
      hunt_status: HuntStatus.Cancelled,
      hunt_verdict: verdict,
      hunt_matched_count: matched,
      hunt_hosts_count: hosts,
      hunt_completed_at: new Date(),
    });
  });
  await auditRun(user, target, 'cancels hunt');
  return loadRun(context, user, id);
};

// Runs the same hunt again, from the same objects, over the same period length ending now. The rights are checked again.
export const rerunHuntRun = async (context: AuthContext, user: AuthUser, id: string) => {
  const run = await loadRun(context, user, id);
  const available = await getHuntSources(context, user);
  const sourceIds = run.hunt_source_ids.filter((sourceId) => available.some((source) => source.id === sourceId && source.active));
  return launchHunt(context, user, { input_ids: run.hunt_input_ids, period_days: run.hunt_period_days, source_ids: sourceIds, entry_point: HuntEntryPoint.Rerun });
};

const removeRun = async (context: AuthContext, user: AuthUser, run: BasicStoreEntityHuntRun) => {
  await deleteRunWorks(context, huntDetailsOf(run));
  await deleteInternalObject(context, user, run.internal_id, ENTITY_TYPE_HUNT_RUN, {
    // The hosts, users and queries stay out of the audit log.
    auditLogContextSanitizer: (deleted) => ({ name: (deleted as unknown as BasicStoreEntityHuntRun).name }),
  });
};

export const deleteHuntRun = async (context: AuthContext, user: AuthUser, id: string) => {
  const run = await loadRun(context, user, id);
  await removeRun(context, user, run);
  await refreshLatestRun(context, run.hunt_id);
  return id;
};

// The runs go with their hunt: they hold hosts and users that nothing would lead to any more.
export const deleteHunt = async (context: AuthContext, user: AuthUser, id: string) => {
  const hunt = await findHuntById(context, user, id);
  if (!hunt) throw FunctionalError('Hunt cannot be found', { id });
  await stixDomainObjectDelete(context, user, hunt.internal_id, ENTITY_TYPE_HUNT);
  const runs = await fullEntitiesList<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], { filters: addFilter(undefined, 'hunt_id', [hunt.internal_id]) });
  for (const run of runs) {
    await removeRun(context, SYSTEM_USER, run);
  }
  return hunt.internal_id;
};
// endregion

// region report
const cut = (text: string | null | undefined, max = MAX_TEXT_LENGTH) => (text ? text.slice(0, max) : null);
const isoOf = (date: Date | string | null | undefined) => (date ? new Date(date).toISOString() : null);
const countOf = (count: number | null | undefined) => Math.max(0, count ?? 0);

const toItemResult = (item: HuntItem, reported: HuntItemReportInput): HuntItemResult => {
  const hosts = Array.from(new Set(reported.hosts ?? []));
  return {
    item_id: item.id,
    status: reported.status,
    error: cut(reported.error),
    query: cut(reported.query, MAX_VALUE_QUERY_LENGTH),
    link: cut(reported.link, MAX_LINK_LENGTH),
    events_count: countOf(reported.events_count),
    hosts_count: Math.max(countOf(reported.hosts_count), hosts.length),
    hosts: hosts.slice(0, MAX_HOSTS),
    host_events: (reported.host_events ?? []).slice(0, MAX_HOST_EVENTS),
    first_seen: isoOf(reported.first_seen),
    last_seen: isoOf(reported.last_seen),
    examples: (reported.examples ?? []).slice(0, huntLimits().examplesPerItem).map((example) => ({
      timestamp: example.timestamp ?? null,
      host: example.host ?? null,
      index: cut(example.index) ?? '',
      event_id: cut(example.event_id) ?? '',
      summary: cut(example.summary, MAX_SUMMARY_LENGTH) ?? '',
    })),
  };
};

// The items of a report that this source was asked for. Anything else is ignored.
const reportedItemsOf = (details: HuntRunDetails, source: HuntRunSource, reported: HuntItemReportInput[]) => {
  const asked = new Map(details.items.filter((item) => supportsHuntItem(source, item)).map((item) => [
    item.type === HuntItemType.Rule ? `rule:${item.id}` : `${item.kind}:${item.value}`, item,
  ]));
  return reported.flatMap((report) => {
    const key = report.rule_id ? `rule:${report.rule_id}` : `${report.kind}:${report.value}`;
    const item = asked.get(key);
    asked.delete(key); // reported once
    return item ? [{ item, report }] : [];
  });
};

const toPreparedQueries = (details: HuntRunDetails, source: HuntRunSource, input: HuntExecutionReportInput): HuntRuleQuery[] => {
  const reported = new Map(reportedItemsOf(details, source, input.items).map(({ item, report }) => [item.id, report]));
  return rulesOf(details, source).map((rule) => {
    const report = reported.get(rule.id);
    const refused = (error: string) => ({ source_id: source.id, item_id: rule.id, query: null, error });
    if (input.status === 'failed' || report?.status === HuntItemReportStatus.Failed || report?.error) {
      return refused(cut(report?.error ?? input.error) ?? 'The rule could not be prepared');
    }
    if (!report) return refused('The connector did not answer for this rule');
    // A native query is run as it was written, whatever the connector answers.
    const query = isNativeLanguage(rule.kind) ? rule.content : report.query;
    if (!query?.trim()) return refused('The connector gave no query for this rule');
    // Never cut: the text that is approved is the text that is run.
    if (query.length > MAX_RULE_QUERY_LENGTH) return refused('The query of this rule is too long');
    return { source_id: source.id, item_id: rule.id, query, error: null };
  });
};

const toExecution = (run: BasicStoreEntityHuntRun, details: HuntRunDetails, source: HuntRunSource, input: HuntExecutionReportInput): HuntSourceExecution => {
  // The events leave the platform day after day: a search that started late needs a longer retention.
  const startedAt = Date.now() - countOf(input.duration_ms);
  const lateDays = Math.max(0, Math.floor((startedAt - new Date(run.hunt_period_end).getTime()) / DAY_MS));
  return {
    source_id: source.id,
    status: input.status === 'failed' ? 'failed' : 'completed',
    error: cut(input.error),
    duration_ms: countOf(input.duration_ms),
    retention_days: input.retention_days,
    retention_warning: input.retention_days < run.hunt_period_days + lateDays,
    query_language: cut(input.query_language),
    index: cut(input.index),
    requests: input.requests ?? null,
    link: cut(input.link, MAX_LINK_LENGTH),
    fields: (input.fields ?? []).map(({ kind, fields }) => ({ kind, fields })),
    items: reportedItemsOf(details, source, input.items).map(({ item, report }) => toItemResult(item, report)),
  };
};

// Written after the report is stored: a sighting that fails can be recorded again, see createHuntRunSightings.
const recordSightingsOf = async (context: AuthContext, runId: string, sourceId?: string) => {
  const run = await storeLoadById<BasicStoreEntityHuntRun>(context, SYSTEM_USER, runId, ENTITY_TYPE_HUNT_RUN);
  if (!run) return { recorded: 0, failed: 0 };
  const hunt = await internalLoadById<BasicStoreEntityHunt>(context, SYSTEM_USER, run.hunt_id, { type: ENTITY_TYPE_HUNT });
  if (!hunt) return { recorded: 0, failed: 0 };
  const { sightingIds, failed } = await recordHuntSightings(context, run, hunt.standard_id, sourceId);
  if (sightingIds.length > 0) {
    addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_SIGHTING_CREATION, sightingIds.length);
    const updated = await withRun(context, runId, async (state) => {
      await state.save({ hunt_sighting_ids: Array.from(new Set([...(state.run.hunt_sighting_ids ?? []), ...sightingIds])) });
      return state.run;
    });
    // A verdict may already be known: given while this was written, or kept from an earlier run.
    if (huntVerdictsOf(updated).length > 0) await applyHuntVerdictsToSightings(context, updated);
  }
  return { recorded: sightingIds.length, failed };
};

// A hunt connector reports what it prepared or searched: from its own user, for a request it was sent, once.
export const reportHuntExecution = async (requestContext: AuthContext, user: AuthUser, runId: string, input: HuntExecutionReportInput) => {
  enforceEnableFeatureFlag(THREAT_HUNTING_FEATURE_FLAG);
  const context = bypassDraftContext(requestContext);
  const connectors = await getHuntSourceConnectors(context);
  const connector = connectors.find(({ internal_id }) => internal_id === input.source_id);
  if (!connector || connector.connector_user_id !== user.id) {
    throw ForbiddenAccess();
  }
  if (input.mode === HuntExecutionMode.Run && input.retention_days <= 0) {
    throw FunctionalError('A hunt source must tell how many days of events it keeps', { source_id: input.source_id });
  }
  await withRun(context, runId, async (state) => {
    const { run, details } = state;
    const work = details.works.find(({ source_id, mode, work_id }) => source_id === input.source_id && mode === input.mode && work_id === input.work_id);
    if (!work) throw FunctionalError('This source was not asked for this report', { id: runId, source_id: input.source_id });
    if (work.reported_at) throw FunctionalError('This report was already received', { id: runId, source_id: input.source_id });
    const expected = input.mode === HuntExecutionMode.Prepare ? HuntStatus.Preparing : HuntStatus.Running;
    if (run.hunt_status !== expected) throw FunctionalError('This hunt no longer waits for this report', { id: runId, status: run.hunt_status });
    const source = details.sources.find(({ id }) => id === input.source_id) as HuntRunSource;
    if (input.mode === HuntExecutionMode.Prepare) {
      details.queries.push(...toPreparedQueries(details, source, input));
    } else {
      details.executions.push(toExecution(run, details, source, input));
    }
    work.reported_at = new Date().toISOString();
    await state.save();
    await advance(context, state);
  });
  // What was seen becomes knowledge without a click: a sighting is a fact the hunt established, not an opinion.
  if (input.mode === HuntExecutionMode.Run) {
    try {
      await recordSightingsOf(context, runId, input.source_id);
    } catch (err) {
      logApp.error('[HUNT] Sightings cannot be recorded', { hunt_run_id: runId, cause: err });
    }
  }
  return true;
};

// By hand, when recording them failed. Doing it twice changes nothing.
export const createHuntRunSightings = async (context: AuthContext, user: AuthUser, id: string) => {
  const run = await loadRun(context, user, id);
  const { recorded, failed } = await recordSightingsOf(bypassDraftContext(context), run.internal_id);
  if (failed > 0) throw FunctionalError('Some sightings could not be recorded', { id, recorded, failed });
  if (recorded === 0) throw FunctionalError('This hunt saw nothing to record', { id });
  return loadRun(context, user, id);
};
// endregion

// region verdicts
export const setHuntRunVerdict = async (requestContext: AuthContext, user: AuthUser, id: string, input: HuntVerdictInput) => {
  const context = bypassDraftContext(requestContext);
  const target = await loadRun(requestContext, user, id);
  if (input.verdict === HuntVerdict.ToReview) {
    throw FunctionalError('A verdict is malicious, benign or inconclusive');
  }
  const updated = await withRun(context, target.internal_id, async (state) => {
    const { run, details } = state;
    const item = huntItemsOf(run, details).find((candidate) => candidate.id === input.item_id);
    if (!item) throw FunctionalError('This item cannot be found in the hunt', { id, item_id: input.item_id });
    if (item.outcome !== HuntItemOutcome.Seen) throw FunctionalError('Only what was seen can be judged', { id, item_id: input.item_id });
    const verdict: HuntItemVerdict = {
      item_id: item.id, verdict: input.verdict, author_id: user.id, date: new Date().toISOString(), comment: input.comment?.trim() || null,
    };
    state.verdicts = [...state.verdicts.filter(({ item_id }) => item_id !== item.id), verdict];
    const judged = huntItemsOf({ ...run, hunt_verdicts: JSON.stringify(state.verdicts) }, details);
    // A run that still searches gets its summary when it ends.
    await state.save(isHuntRunActive(run.hunt_status) ? {} : { hunt_verdict: huntRunVerdictOf(judged) });
    return { run: state.run, entityIds: item.sources.map(({ entity_id }) => entity_id) };
  });
  await applyHuntVerdictsToSightings(context, updated.run, updated.entityIds);
  addHuntTelemetryCount(TELEMETRY_GAUGE_HUNT_VERDICT);
  await auditRun(user, target, `judges an item ${input.verdict} in hunt`);
  return loadRun(requestContext, user, id);
};
// endregion

// region maintenance, see the hunt manager
const isOverdue = async (context: AuthContext, work: { work_id: string; sent_at: string }, now: number) => {
  const stored = await loadWorkById(context, SYSTEM_USER, work.work_id) as { received_time?: string | null } | undefined;
  if (stored?.received_time) {
    return now - new Date(stored.received_time).getTime() > huntLimits().runSeconds * 1000 + REPORT_GRACE_MS;
  }
  return now - new Date(work.sent_at).getTime() > PICK_UP_TIMEOUT_MS;
};

// Gives up on the sources that will not answer: their items are failed, never "not seen".
export const closeOverdueHuntRuns = async (context: AuthContext, now = Date.now()) => {
  const runs = await fullEntitiesList<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], {
    filters: addFilter(undefined, 'hunt_status', HUNT_ACTIVE_STATUSES.filter((status) => status !== HuntStatus.ToApprove)),
  });
  for (const { internal_id: id, created_at: createdAt } of runs) {
    try {
      await withRun(context, id, async (state) => {
        const { run, details } = state;
        if (run.hunt_status !== HuntStatus.Preparing && run.hunt_status !== HuntStatus.Running) return;
        const mode = run.hunt_status === HuntStatus.Preparing ? HuntExecutionMode.Prepare : HuntExecutionMode.Run;
        const pending = pendingWorksOf(details, mode);
        let closed = false;
        for (const work of pending) {
          if (await isOverdue(context, work, now)) {
            closeRequest(details, work.source_id, mode, 'The connector did not answer in time');
            closed = true;
          }
        }
        // Interrupted between two steps, by a restart: it waits for nothing.
        const interrupted = pending.length === 0 && now - new Date(createdAt).getTime() > PICK_UP_TIMEOUT_MS;
        if (interrupted && mode === HuntExecutionMode.Run) {
          details.sources.filter((source) => !details.executions.some(({ source_id }) => source_id === source.id))
            .forEach((source) => closeRequest(details, source.id, mode, 'The hunt was interrupted'));
        }
        if (closed || interrupted) {
          await state.save();
          await advance(context, state);
        }
      });
    } catch (err) {
      logApp.error('[HUNT] Overdue hunt run cannot be closed', { hunt_run_id: id, cause: err });
    }
  }
};

// The hosts, users and queries of a run are not kept for ever. Its summary is.
export const deleteOldHuntRunDetails = async (context: AuthContext, now = Date.now()) => {
  const before = new Date(now - huntLimits().detailsRetentionDays * DAY_MS).toISOString();
  const runs = await fullEntitiesList<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], {
    filters: {
      mode: FilterMode.And,
      filters: [
        { key: ['created_at'], values: [before], operator: FilterOperator.Lt },
        { key: ['hunt_details_deleted_at'], values: [], operator: FilterOperator.Nil },
      ],
      filterGroups: [],
    },
  });
  for (const run of runs) {
    try {
      await deleteRunWorks(context, huntDetailsOf(run));
      await patchAttribute(context, SYSTEM_USER, run.internal_id, ENTITY_TYPE_HUNT_RUN, {
        hunt_details: null,
        hunt_verdicts: null,
        hunt_details_deleted_at: new Date(now),
        ...(isHuntRunActive(run.hunt_status) ? { hunt_status: HuntStatus.Cancelled, hunt_completed_at: new Date(now) } : {}),
      });
    } catch (err) {
      logApp.error('[HUNT] Details of a hunt run cannot be deleted', { hunt_run_id: run.internal_id, cause: err });
    }
  }
};

// The runs of a hunt deleted like any other object: nothing would lead to them any more.
export const deleteOrphanHuntRuns = async (context: AuthContext) => {
  const runs = await fullEntitiesList<BasicStoreEntityHuntRun>(context, SYSTEM_USER, [ENTITY_TYPE_HUNT_RUN], { baseData: true, baseFields: ['hunt_id'] });
  if (runs.length === 0) return;
  const huntIds = Array.from(new Set(runs.map(({ hunt_id }) => hunt_id)));
  const hunts = await internalFindByIds<BasicStoreEntityHunt>(context, SYSTEM_USER, huntIds, { type: ENTITY_TYPE_HUNT, baseData: true }) as BasicStoreEntityHunt[];
  const existing = new Set(hunts.map(({ internal_id }) => internal_id));
  for (const run of runs.filter(({ hunt_id }) => !existing.has(hunt_id))) {
    try {
      await deleteHuntRun(context, SYSTEM_USER, run.internal_id);
    } catch (err) {
      logApp.error('[HUNT] Hunt run without its hunt cannot be deleted', { hunt_run_id: run.internal_id, cause: err });
    }
  }
};
// endregion
