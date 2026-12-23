import * as R from 'ramda';
import type { Operation } from 'fast-json-patch';
import * as jsonpatch from 'fast-json-patch';
import { clearIntervalAsync, setIntervalAsync, type SetIntervalAsyncTimer } from 'set-interval-async/fixed';
import { createStreamProcessor } from '../database/stream/stream-handler';
import { redisGetManagerEventState, redisSetManagerEventState } from '../database/redis';
import { lockResources } from '../lock/master-lock';
import conf, { booleanConf, logApp } from '../config/conf';
import { createEntity, patchAttribute, stixLoadById, stixLoadByIds, storeLoadByIdWithRefs } from '../database/middleware';
import {
  EVENT_TYPE_CREATE,
  EVENT_TYPE_DELETE,
  EVENT_TYPE_MERGE,
  EVENT_TYPE_UPDATE,
  isEmptyField,
  isNotEmptyField,
  READ_DATA_INDICES,
  runFunctionAsLongRunning,
} from '../database/utils';
import { ABSTRACT_STIX_RELATIONSHIP, OPENCTI_NAMESPACE, RULE_PREFIX } from '../schema/general';
import { ENTITY_TYPE_RULE_MANAGER } from '../schema/internalObject';
import { ALREADY_DELETED_ERROR, FunctionalError, TYPE_LOCK_ERROR } from '../config/errors';
import { getParentTypes } from '../schema/schemaUtils';
import { isBasicRelationship, isStixRelationship } from '../schema/stixRelationship';
import { isStixSightingRelationship } from '../schema/stixSightingRelationship';
import { internalLoadById, fullRelationsList } from '../database/middleware-loader';
import type { RuleDefinition, RuleRuntime, RuleScope } from '../types/rules';
import type { BasicManagerEntity, BasicStoreBase, BasicStoreCommon, BasicStoreEntity, BasicStoreRelation, StoreObject } from '../types/store';
import type { AuthContext, AuthUser } from '../types/user';
import { type RuleManager } from '../generated/graphql';
import { FilterMode, FilterOperator } from '../generated/graphql';
import type { StixCoreObject } from '../types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../types/stix-2-1-extensions';
import type { StixRelation, StixSighting } from '../types/stix-2-1-sro';
import type { BaseEvent, DataEvent, DeleteEvent, MergeEvent, SseEvent, StreamDataEvent, StreamDataEventType, UpdateEvent } from '../types/event';
import { getActivatedRules, getRule } from '../domain/rules';
import { executionContext, RULE_MANAGER_USER, SYSTEM_USER } from '../utils/access';
import { isModuleActivated } from '../database/cluster-module';
import { elList } from '../database/engine';
import { isStixObject } from '../schema/stixCoreObject';
import { buildCreateEvent, EVENT_CURRENT_VERSION, LIVE_STREAM_NAME, type StreamProcessor } from '../database/stream/stream-utils';
import jsonCanonicalize from 'canonicalize';
import { v5 as uuidv5 } from 'uuid';

import { pushAll } from '../utils/arrayUtil';
import { InterruptibleTimer } from './interruptible-timer';

const MIN_LIVE_STREAM_EVENT_VERSION = 4;

// let activatedRules: Array<RuleRuntime> = [];
const RULE_ENGINE_ID = 'rule_engine_settings';
const RULE_ENGINE_KEY = conf.get('rule_engine:lock_key');
const SCHEDULE_TIME = 10000;
const RULE_MANAGER_NAME = 'rule_manager';

export const getManagerInfo = async (context: AuthContext, user: AuthUser): Promise<RuleManager> => {
  const isRuleEngineActivated = await isModuleActivated('RULE_ENGINE');
  const ruleStatus = await internalLoadById(context, user, RULE_ENGINE_ID) as unknown as BasicManagerEntity;
  const lastEventState = await redisGetManagerEventState(RULE_MANAGER_NAME);
  return { activated: isRuleEngineActivated, ...ruleStatus, lastEventId: lastEventState ?? ruleStatus.lastEventId };
};

export const buildInternalEvent = (type: StreamDataEventType, stix: StixCoreObject): StreamDataEvent => {
  return {
    version: EVENT_CURRENT_VERSION,
    type,
    scope: 'internal',
    message: 'rule internal event',
    origin: RULE_MANAGER_USER,
    data: stix,
  };
};

export const ruleMergeHandler = async (event: MergeEvent): Promise<Array<BaseEvent>> => {
  const { data, context: eventContext } = event;
  const events: Array<BaseEvent> = [];
  // region 01 - Generate events for sources deletion
  // -- sources
  // An entity changed in place is published as a merge of its previous identity into itself: that source isn't deleted (opencti#3571)
  const targetId = data.extensions[STIX_EXT_OCTI].id;
  const deletedSources = (eventContext.sources || []).filter((s) => s.extensions[STIX_EXT_OCTI].id !== targetId);
  const sourceDeleteEvents = deletedSources.map((s) => buildInternalEvent(EVENT_TYPE_DELETE, s));
  pushAll(events, sourceDeleteEvents);
  // endregion
  // region 03 - Generate event for merged entity
  const updateEvent = buildInternalEvent(EVENT_TYPE_UPDATE, data) as UpdateEvent;
  updateEvent.context = { patch: eventContext.patch, reverse_patch: eventContext.reverse_patch, changes: [] };
  events.push(updateEvent);
  // endregion
  return events;
};

const isAttributesImpactDependencies = (rule: RuleDefinition, operations: Operation[]): boolean => {
  const rulesAttributes = (rule.scopes ?? [])
    .map((s) => s.attributes)
    .flat()
    .filter((a) => a.dependency === true)
    .map((a) => a.name);
  const operationAttributes = R.uniq(operations.map((o) => {
    const parts = o.path.substring(1).split('/');

    return parts.filter((p) => isNaN(Number(p))).join('.');
  }));
  return operationAttributes.filter((f) => rulesAttributes.includes(f)).length > 0;
};

const isMatchRuleScope = (scopeFilter: RuleScope, element: StixCoreObject): boolean => {
  const { filters } = scopeFilter;
  const { types = [], fromTypes = [], toTypes = [] } = filters ?? {};
  const instanceType = element.extensions[STIX_EXT_OCTI].type;
  if (types.length > 0) {
    const elementTypes = [instanceType, ...getParentTypes(instanceType)];
    const isCompatibleType = types.some((r) => elementTypes.includes(r));
    if (!isCompatibleType) {
      return false;
    }
  }
  if (isBasicRelationship(instanceType)) {
    const isSighting = isStixSightingRelationship(instanceType);
    let fromType;
    let toType;
    if (isSighting) {
      const sighting = element as StixSighting;
      fromType = sighting.extensions[STIX_EXT_OCTI].sighting_of_type;
      toType = R.head(sighting.extensions[STIX_EXT_OCTI].where_sighted_types);
    } else {
      const relation = element as StixRelation;
      fromType = relation.extensions[STIX_EXT_OCTI].source_type;
      toType = relation.extensions[STIX_EXT_OCTI].target_type;
    }
    if (fromTypes.length > 0) {
      const instanceFromTypes = [fromType, ...getParentTypes(fromType)];
      const isCompatibleType = fromTypes.some((r) => instanceFromTypes.includes(r));
      if (!isCompatibleType) {
        return false;
      }
    }
    if (toTypes.length > 0) {
      const instanceToTypes = [toType, ...getParentTypes(toType)];
      const isCompatibleType = toTypes.some((r) => instanceToTypes.includes(r));
      if (!isCompatibleType) {
        return false;
      }
    }
  }
  return true;
};

const isMatchRuleFilters = (rule: RuleDefinition, element: StixCoreObject): boolean => {
  // Handle types filtering
  const evaluations = [];
  const scopeFilters = rule.scopes ?? [];
  if (scopeFilters.length === 0) {
    return false;
  }
  for (let index = 0; index < scopeFilters.length; index += 1) {
    const scopeFilter = scopeFilters[index];
    evaluations.push(isMatchRuleScope(scopeFilter, element));
  }
  // All filters are valid
  return evaluations.reduce((a, b) => a || b);
};

const handleRuleError = async (event: BaseEvent, error: unknown) => {
  const { type } = event;
  logApp.error('[OPENCTI-MODULE] Rule manager error', { cause: error, event, type });
};

const applyCleanupOnDependencyIds = async (deletionIds: Array<string>, rules: Array<RuleRuntime>) => {
  const context = executionContext(RULE_MANAGER_NAME, RULE_MANAGER_USER);
  const filters = {
    mode: FilterMode.And,
    filters: [{ key: [`${RULE_PREFIX}*.dependencies`], values: deletionIds, operator: FilterOperator.Wildcard }],
    filterGroups: [],
  };
  const callback = async (elements: Array<BasicStoreCommon>) => {
    await rulesCleanHandler(context, RULE_MANAGER_USER, elements, rules, deletionIds);
    return true;
  };
  const opts = { filters, noFiltersChecking: true, callback };
  await elList(context, RULE_MANAGER_USER, READ_DATA_INDICES, opts);
};

export const rulesApplyHandler = async (context: AuthContext, user: AuthUser, events: Array<DataEvent>, forRules: Array<RuleRuntime> = []) => {
  if (isEmptyField(events) || events.length === 0) {
    return;
  }
  const rules = forRules.length > 0 ? forRules : await getActivatedRules(context, user);
  // Execute the events
  for (let index = 0; index < events.length; index += 1) {
    const event = events[index];
    const { type, data } = event;
    try {
      // In case of merge convert the events to basic events and restart the process
      if (type === EVENT_TYPE_MERGE) {
        const mergeEvent = event as MergeEvent;
        const mergeEvents = await ruleMergeHandler(mergeEvent);

        await rulesApplyHandler(context, user, mergeEvents);
      }
      // In case of deletion, call clean on every impacted elements
      if (type === EVENT_TYPE_DELETE) {
        const deleteEvent = event as DeleteEvent;
        const internalId = deleteEvent.data.extensions[STIX_EXT_OCTI].id;
        await applyCleanupOnDependencyIds([internalId], rules);
      }
      // In case of update apply the event on every rules
      if (type === EVENT_TYPE_UPDATE) {
        const updateEvent = event as UpdateEvent;
        const internalId = updateEvent.data.extensions[STIX_EXT_OCTI].id;
        const previousPatch = updateEvent.context.reverse_patch;
        const previousStix = jsonpatch.applyPatch<StixCoreObject>(structuredClone(data), previousPatch).newDocument;
        for (let ruleIndex = 0; ruleIndex < rules.length; ruleIndex += 1) {
          const rule = rules[ruleIndex];
          // TODO Improve filtering definition to rely on attribute values
          const isPreviouslyMatched = isMatchRuleFilters(rule, previousStix);
          const isCurrentMatched = isMatchRuleFilters(rule, data);
          const impactDependencies = isAttributesImpactDependencies(rule, previousPatch);
          // Rule doesn't match anymore, need to clean up
          if (impactDependencies || (isPreviouslyMatched && !isCurrentMatched)) {
            await applyCleanupOnDependencyIds([internalId], [rule]);
          }
          // Rule match, need to apply
          if (isCurrentMatched) {
            await rule.update(data, updateEvent);
          }
        }
      }
      // In case of creation apply the event on every rules
      if (type === EVENT_TYPE_CREATE) {
        for (let ruleIndex = 0; ruleIndex < rules.length; ruleIndex += 1) {
          const rule = rules[ruleIndex];
          const isImpactedElement = isMatchRuleFilters(rule, data);
          if (isImpactedElement) {
            await rule.insert(data);
          }
        }
      }
    } catch (e) {
      await handleRuleError(event, e);
    }
  }
};

// region change of type (opencti#3571)
// A change of type converts relations in place, silently: the rule manager never sees them in the stream.
// The change of type calls these helpers itself, for the relations it touched only.
// Each dependency id is one clause on every i_rule_* field: they are queried by small batches.
const DEPENDENCIES_PER_QUERY = 100;
const RELATIONS_PER_LOAD = 1000;

// Deletes, or rebuilds without them, the inferences that depend on these elements
export const cleanupInferencesOfDependencies = async (dependencyIds: Array<string>, rules: Array<RuleRuntime>) => {
  if (rules.length === 0 || dependencyIds.length === 0) {
    return;
  }
  for (let index = 0; index < dependencyIds.length; index += DEPENDENCIES_PER_QUERY) {
    await applyCleanupOnDependencyIds(dependencyIds.slice(index, index + DEPENDENCIES_PER_QUERY), rules);
  }
};

// Applies the rules on relations as if they were just created. Unlike rulesApplyHandler, a failure is thrown by default:
// the change of type keeps what is left to apply and applies it when resumed. onError can skip a failure instead.
export const applyRulesOnRelations = async (
  relationIds: Array<string>,
  rules: Array<RuleRuntime>,
  onError: (error: unknown, relationId: string, ruleId: string) => void = (error) => {
    throw error;
  },
) => {
  if (rules.length === 0 || relationIds.length === 0) {
    return;
  }
  const context = executionContext(RULE_MANAGER_NAME, RULE_MANAGER_USER);
  for (let index = 0; index < relationIds.length; index += RELATIONS_PER_LOAD) {
    const ids = relationIds.slice(index, index + RELATIONS_PER_LOAD);
    const relations = await stixLoadByIds(context, RULE_MANAGER_USER, ids) as Array<StixCoreObject>;
    for (const relation of relations) {
      for (const rule of rules) {
        if (isMatchRuleFilters(rule, relation)) {
          try {
            await rule.insert(relation);
          } catch (error) {
            onError(error, relation.extensions[STIX_EXT_OCTI].id, rule.id);
          }
        }
      }
    }
  }
};

// Rules that don't treat a relation the same way once one of its ends changed type: some filter on the types of the ends.
// toClean: the relation matched the rule and doesn't anymore. toApply: it didn't and now does.
export const rulesImpactedByEndTypeChange = (
  rules: Array<RuleRuntime>,
  relation: { relationshipType: string; side: 'from' | 'to'; otherType: string },
  previousType: string,
  newType: string,
) => {
  const { relationshipType, side, otherType } = relation;
  const relationWithEnd = (entityType: string) => ({
    extensions: {
      [STIX_EXT_OCTI]: {
        type: relationshipType,
        source_type: side === 'from' ? entityType : otherType,
        target_type: side === 'from' ? otherType : entityType,
      },
    },
  }) as unknown as StixCoreObject;
  const previous = relationWithEnd(previousType);
  const current = relationWithEnd(newType);
  return {
    toClean: rules.filter((rule) => isMatchRuleFilters(rule, previous) && !isMatchRuleFilters(rule, current)),
    toApply: rules.filter((rule) => !isMatchRuleFilters(rule, previous) && isMatchRuleFilters(rule, current)),
  };
};
// endregion

export const rulesCleanHandler = async (
  context: AuthContext,
  user: AuthUser,
  instances: Array<BasicStoreCommon>,
  rules: Array<RuleRuntime>,
  deletedDependencies: Array<string> = [],
) => {
  for (let i = 0; i < instances.length; i += 1) {
    const instance = instances[i];
    for (let ruleIndex = 0; ruleIndex < rules.length; ruleIndex += 1) {
      const rule = rules[ruleIndex];
      try {
        const isElementCleanable = isNotEmptyField(instance[`${RULE_PREFIX}${rule.id}`]);
        if (isElementCleanable) {
          const processingElement: StoreObject = await storeLoadByIdWithRefs(context, user, instance.internal_id) as unknown as StoreObject;
          // In case of "inference of inference", element can be recursively cleanup by the deletion system
          if (processingElement) {
            await rule.clean(processingElement, deletedDependencies);
          }
        }
      } catch (err: any) {
        if (err.extensions?.code !== ALREADY_DELETED_ERROR) {
          logApp.error('[OPENCTI-MODULE] Rule manager clean error', { cause: err, manager: 'RULE_ENGINE', ruleId: rule.id, id: instance.internal_id });
        }
      }
    }
  }
};

const ruleStreamHandler = async (streamEvents: Array<SseEvent<DataEvent>>, lastEventId: string) => {
  const context = executionContext(RULE_MANAGER_NAME, RULE_MANAGER_USER);
  // Create list of events to process
  // Events must be in a compatible version and not inferences events
  // Inferences directly handle recursively by the manager
  const compatibleEvents = streamEvents.filter((event) => {
    const eventVersion = parseInt(event.data?.version ?? '0', 10);
    return eventVersion >= MIN_LIVE_STREAM_EVENT_VERSION;
  });
  if (compatibleEvents.length > 0) {
    const ruleEvents: Array<BaseEvent> = compatibleEvents.map((e) => e.data);
    // Execute the events
    await rulesApplyHandler(context, RULE_MANAGER_USER, ruleEvents);
  }
  // Save the last processed event
  logApp.debug(`[OPENCTI] Rule manager saving state to ${lastEventId}`);
  await redisSetManagerEventState(RULE_MANAGER_NAME, lastEventId);
};

const getInitRuleManager = async (): Promise<BasicStoreEntity> => {
  const context = executionContext(RULE_MANAGER_NAME, RULE_MANAGER_USER);
  const ruleSettingsInput = { internal_id: RULE_ENGINE_ID, errors: [] };
  const created = await createEntity(context, RULE_MANAGER_USER, ruleSettingsInput, ENTITY_TYPE_RULE_MANAGER);
  return created as BasicStoreEntity;
};

const initRuleManager = () => {
  const WAIT_TIME_ACTION = 2000;
  let scheduler: SetIntervalAsyncTimer<[]>;
  let streamProcessor: StreamProcessor;
  let running = false;
  let shutdown = false;
  const waitTimer = new InterruptibleTimer();
  const ruleHandler = async () => {
    let lock;
    try {
      // Lock the manager
      lock = await lockResources([RULE_ENGINE_KEY], { retryCount: 0 });
      running = true;
      const ruleManager = await getInitRuleManager();
      const { lastEventId } = ruleManager;
      // Cleaning previous lastEventId value from stored manager: we now rely on redis state instead of ES state
      if (lastEventId) {
        await redisSetManagerEventState(RULE_MANAGER_NAME, lastEventId);
        const context = executionContext(RULE_MANAGER_NAME, RULE_MANAGER_USER);
        await patchAttribute(context, RULE_MANAGER_USER, RULE_ENGINE_ID, ENTITY_TYPE_RULE_MANAGER, { lastEventId: null });
      }
      const lastEventState = await redisGetManagerEventState(RULE_MANAGER_NAME);
      logApp.info(`[OPENCTI-MODULE] Running rule manager from ${lastEventState ?? 'start'}`);
      // Start the stream listening
      const opts = { withInternal: true, streamName: LIVE_STREAM_NAME };
      streamProcessor = createStreamProcessor('Rule manager', ruleStreamHandler, opts);
      await streamProcessor.start(lastEventState ?? 'live');
      while (!shutdown && streamProcessor.running()) {
        lock.signal.throwIfAborted();
        await waitTimer.start(WAIT_TIME_ACTION);
      }
      logApp.info('[OPENCTI-MODULE] End of rule manager processing');
    } catch (e: any) {
      if (e.name === TYPE_LOCK_ERROR) {
        logApp.debug('[OPENCTI-MODULE] Rule engine already started by another API');
      } else {
        logApp.error('[OPENCTI-MODULE] Rule engine handler error', { cause: e, manager: 'RULE_ENGINE' });
      }
    } finally {
      running = false;
      if (streamProcessor) await streamProcessor.shutdown();
      if (lock) await lock.unlock();
    }
  };
  return {
    start: async () => {
      logApp.info('[OPENCTI-MODULE] Starting rule engine');
      scheduler = setIntervalAsync(async () => {
        await ruleHandler();
      }, SCHEDULE_TIME);
    },
    status: () => {
      return {
        id: 'RULE_ENGINE',
        enable: booleanConf('rule_engine:enabled', false),
        running,
      };
    },
    shutdown: async () => {
      const startTime = Date.now();
      logApp.info('[OPENCTI-MODULE] Stopping rule engine');
      shutdown = true;
      waitTimer.interrupt();
      if (scheduler) {
        return clearIntervalAsync(scheduler);
      }
      logApp.info(`[OPENCTI-MODULE] Rule engine stopped in ${Date.now() - startTime} ms`);
      return true;
    },
  };
};
const ruleEngine = initRuleManager();

export const executeRuleApply = async (context: AuthContext, user: AuthUser, rule: RuleRuntime, id: string) => {
  // Execute rules over one element, act as element creation
  const instance = await storeLoadByIdWithRefs(context, user, id);
  if (!instance) {
    throw FunctionalError('Cant find element to scan', { id });
  }
  const event = buildCreateEvent(user, instance, '-');
  await rulesApplyHandler(context, user, [event], [rule]);
};

export const ruleApply = async (context: AuthContext, user: AuthUser, elementId: string, ruleId: string) => {
  const rule = await getRule(context, user, ruleId) as RuleRuntime;
  if (!rule) {
    throw FunctionalError('Cant find rule to scan', { id: ruleId });
  }
  return executeRuleApply(context, user, rule, elementId);
};

// One application of a rule on an element at a time, whatever the message (execution) that asked for it
export const ruleApplyLockId = (elementId: string, ruleId: string): string => uuidv5(jsonCanonicalize({ elementId, ruleId }) as string, OPENCTI_NAMESPACE);
// One rescan of an element at a time, whatever the message (execution) that asked for it
export const ruleRescanLockId = (elementId: string): string => uuidv5(jsonCanonicalize({ elementId }) as string, OPENCTI_NAMESPACE);

export const ruleApplyAsync = async (context: AuthContext, user: AuthUser, elementId: string, ruleId: string, executionId: string): Promise<boolean> => {
  const rule = await getRule(context, user, ruleId) as RuleRuntime;
  if (!rule) {
    throw FunctionalError('Cant find rule to scan', { id: ruleId });
  }
  const dataCanonicalize = jsonCanonicalize({ elementId, ruleId, executionId }) as string;
  const ruleApplyId = uuidv5(dataCanonicalize, OPENCTI_NAMESPACE);
  const ruleApplyFunction = async () => {
    await executeRuleApply(context, user, rule, elementId);
  };
  return runFunctionAsLongRunning(context, user, ruleApplyFunction, ruleApplyId, ruleApplyLockId(elementId, ruleId));
};

export const ruleClear = async (context: AuthContext, user: AuthUser, elementId: string, ruleId: string) => {
  const rule = await getRule(context, user, ruleId) as RuleRuntime;
  const element = await internalLoadById(context, user, elementId) as BasicStoreCommon;
  if (element) {
    await rulesCleanHandler(context, user, [element], [rule]);
  }
};

export const executeRuleElementRescan = async (context: AuthContext, user: AuthUser, element: BasicStoreBase) => {
  const activatedRules = await getActivatedRules(context, SYSTEM_USER);
  if (activatedRules.length > 0) {
    const ruleRescanTypes = activatedRules.map((r) => r.scan.types).flat();
    if (isStixRelationship(element.entity_type)) {
      const needRescan = ruleRescanTypes.includes(element.entity_type);
      if (needRescan) {
        const data = await stixLoadById(context, user, element.internal_id);
        if (data) {
          const event = buildInternalEvent(EVENT_TYPE_CREATE, data as StixCoreObject);
          await rulesApplyHandler(context, user, [event], activatedRules);
        }
      }
    } else if (isStixObject(element.entity_type)) {
      const listCallback = async (relations: BasicStoreRelation[]) => {
        for (let index = 0; index < relations.length; index += 1) {
          const relation = relations[index];
          const needRescan = ruleRescanTypes.includes(relation.entity_type);
          if (needRescan) {
            const data = await stixLoadById(context, user, relation.internal_id);
            if (data) {
              const event = buildInternalEvent(EVENT_TYPE_CREATE, data as StixCoreObject);
              await rulesApplyHandler(context, user, [event], activatedRules);
            }
          }
        }
      };
      const args = { fromId: element.internal_id, callback: listCallback };
      await fullRelationsList<BasicStoreRelation>(context, user, ABSTRACT_STIX_RELATIONSHIP, args);
    }
  }
};

export const rulesRescan = async (context: AuthContext, user: AuthUser, elementId: string) => {
  const elem = await internalLoadById(context, user, elementId, { baseData: true });
  if (elem) {
    await executeRuleElementRescan(context, user, elem);
    return true;
  }
  return false;
};
export const rulesRescanAsync = async (context: AuthContext, user: AuthUser, elementId: string, executionId: string): Promise<boolean> => {
  const elem = await internalLoadById(context, user, elementId, { baseData: true });
  if (elem) {
    const dataCanonicalize = jsonCanonicalize({ elementId, executionId }) as string;
    const ruleRescanId = uuidv5(dataCanonicalize, OPENCTI_NAMESPACE);
    const ruleRescanFunction = async () => {
      await executeRuleElementRescan(context, user, elem);
    };
    return runFunctionAsLongRunning(context, user, ruleRescanFunction, ruleRescanId, ruleRescanLockId(elementId));
  }
  // If the element is not found, we consider that the rescan is done (nothing to do)
  return true;
};

export const cleanRuleManager = async (context: AuthContext, user: AuthUser, eventId: string) => {
  const isRuleEngineActivated = await isModuleActivated('RULE_ENGINE');
  // Clear the elastic status
  const patch = { lastEventId: eventId, errors: [] };
  const { element } = await patchAttribute(context, user, RULE_ENGINE_ID, ENTITY_TYPE_RULE_MANAGER, patch);
  // Restart the manager
  await ruleEngine.shutdown();
  await ruleEngine.start();
  // Return the updated element
  return { activated: isRuleEngineActivated, ...element };
};

export default ruleEngine;
