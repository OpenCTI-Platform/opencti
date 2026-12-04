import * as R from 'ramda';
import { getBaseUrl, getBusTopicForEntityType, logApp } from '../config/conf';
import { addCacheForEntity, refreshCacheForEntity, removeCacheForEntity, resetCacheForEntity, STORE_ENTITIES_LINKS, writeCacheForEntity } from '../database/cache';
import type { AuthContext, AuthUser } from '../types/user';
import { ENTITY_TYPE_RESOLVED_FILTERS } from '../schema/stixDomainObject';
import { ENTITY_TYPE_ENTITY_SETTING } from '../modules/entitySetting/entitySetting-types';
import { OrderingMode } from '../generated/graphql';
import { extractFilterGroupValuesToResolveForCache } from '../utils/filtering/filtering-resolution';
import { type BasicStoreEntityTrigger, ENTITY_TYPE_TRIGGER } from '../modules/notification/notification-types';
import { stixLoadByIds } from '../database/middleware';
import { type EntityOptions, internalFindByIds, fullEntitiesList, fullRelationsList } from '../database/middleware-loader';
import { CACHE_RESET_TOPIC, pubSubSubscription } from '../database/redis';
import { connectorsForCache } from '../modules/connector/connector-domain';
import { buildCompleteUsers, resolveUserById } from '../modules/user/user-domain';
import { STATIC_NOTIFIERS } from '../modules/notifier/notifier-statics';
import type { BasicStoreEntityNotifier } from '../modules/notifier/notifier-types';
import { ENTITY_TYPE_NOTIFIER } from '../modules/notifier/notifier-types';
import {
  ENTITY_TYPE_CONNECTOR,
  ENTITY_TYPE_RULE,
  ENTITY_TYPE_SETTINGS,
  ENTITY_TYPE_STATUS,
  ENTITY_TYPE_STATUS_TEMPLATE,
  ENTITY_TYPE_STREAM_COLLECTION,
  ENTITY_TYPE_USER,
} from '../schema/internalObject';
import { RELATION_MEMBER_OF, RELATION_PARTICIPATE_TO } from '../schema/internalRelationship';
import { ABSTRACT_INTERNAL_OBJECT } from '../schema/general';
import { ENTITY_TYPE_LABEL, ENTITY_TYPE_MARKING_DEFINITION } from '../schema/stixMetaObject';
import type { BasicStoreSettings } from '../types/settings';
import type { StixObject } from '../types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../types/stix-2-1-extensions';
import type {
  BasicStoreCommon,
  BasicStoreRelation,
  BasicStreamEntity,
  BasicTriggerEntity,
  BasicWorkflowStatusEntity,
  BasicWorkflowTemplateEntity,
  StoreEntity,
  StoreRelation,
} from '../types/store';
import { executionContext, SYSTEM_USER } from '../utils/access';
import { ENTITY_TYPE_MANAGER_CONFIGURATION } from '../modules/managerConfiguration/managerConfiguration-types';
import type { BasicStoreEntityPlaybook, ComponentDefinition } from '../modules/playbook/playbook-types';
import { ENTITY_TYPE_PLAYBOOK } from '../modules/playbook/playbook-types';
import { ENTITY_TYPE_DECAY_RULE, type BasicStoreEntityDecayRule } from '../modules/decayRule/decayRule-types';
import { isNotEmptyField } from '../database/utils';
import { type BasicStoreEntityPublicDashboard, ENTITY_TYPE_PUBLIC_DASHBOARD, type PublicDashboardCached } from '../modules/publicDashboard/publicDashboard-types';
import { getAllowedMarkings } from '../modules/publicDashboard/publicDashboard-domain';
import type { BasicStoreEntityConnector } from '../modules/connector/connector-types';
import { getEnterpriseEditionInfo } from '../modules/settings/licensing';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../modules/draftWorkspace/draftWorkspace-types';
import { booleanTrueFilter, emptyFilterGroup } from '../utils/filtering/filtering-utils';
import { FunctionalError } from '../config/errors';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR } from '../modules/pir/pir-types';
import { fromB64 } from '../utils/base64';
import type { BasicStoreEntityDecayExclusionRule } from '../modules/decayRule/exclusions/decayExclusionRule-types';
import { ENTITY_TYPE_DECAY_EXCLUSION_RULE } from '../modules/decayRule/exclusions/decayExclusionRule-types';
import { ENTITY_TYPE_INGESTION_DEDUPLICATION_RULE } from '../modules/ingestionDeduplication/ingestionDeduplicationRule-types';
import type * as S from '../types/stix-2-1-common';
import { pushAll } from '../utils/arrayUtil';
import { ENTITY_TYPE_CUSTOM_FIELD_DEFINITION } from '../modules/customField/custom-field-types';
import { refreshXtmLicenseProof } from '../modules/xtm/one/xtm-one';

const workflowStatuses = (context: AuthContext) => {
  const reloadStatuses = async () => {
    const templates = await fullEntitiesList<BasicWorkflowTemplateEntity>(context, SYSTEM_USER, [ENTITY_TYPE_STATUS_TEMPLATE]);
    const args: EntityOptions<BasicWorkflowStatusEntity> = { orderBy: ['order'], orderMode: OrderingMode.Asc };
    const statuses = await fullEntitiesList<BasicWorkflowStatusEntity>(context, SYSTEM_USER, [ENTITY_TYPE_STATUS], args);
    return statuses.map((status) => {
      const template = templates.find((t) => t.internal_id === status.template_id);
      return { ...status, name: template?.name ?? 'Error with template association', template };
    });
  };
  return { values: null, fn: reloadStatuses };
};
/**
 * Collect the ids to resolve from the rules of the criteria of a PIR. A criterion stored with the old shape
 * ({ filters, weight }, no rules) and a rule whose filters cannot be parsed are skipped with a warning, so that
 * one PIR cannot break the resolved filters cache of the whole platform.
 *
 * @param pir The PIR, as stored.
 * @returns The ids found in the filters of its rules and of its property scoring rules.
 */
const extractPirRulesIdsToResolve = (pir: BasicStoreEntityPir): string[] => {
  const ids: string[] = [];
  (pir.pir_criteria ?? []).forEach((criterion, criterionIndex) => {
    if (!Array.isArray(criterion.rules)) {
      logApp.warn('[CACHE] Pir criterion without rules (old shape), ignored in the resolved filters', {
        pir_id: pir.internal_id,
        criterion_index: criterionIndex,
      });
      return;
    }
    criterion.rules.forEach((rule, ruleIndex) => {
      try {
        pushAll(ids, extractFilterGroupValuesToResolveForCache(JSON.parse(rule.filters)));
      } catch (err) {
        logApp.warn('[CACHE] Pir rule filters cannot be read, ignored in the resolved filters', {
          cause: err,
          pir_id: pir.internal_id,
          criterion_index: criterionIndex,
          rule_index: ruleIndex,
        });
      }
    });
    // Property scoring rules are matched on stream payloads too (link and path rules read Elasticsearch only).
    (criterion.scoring_rules ?? []).forEach((scoringRule, scoringRuleIndex) => {
      if (scoringRule.condition?.kind !== 'property') {
        return;
      }
      try {
        pushAll(ids, extractFilterGroupValuesToResolveForCache(JSON.parse(scoringRule.condition.filters)));
      } catch (err) {
        logApp.warn('[CACHE] Pir scoring rule filters cannot be read, ignored in the resolved filters', {
          cause: err,
          pir_id: pir.internal_id,
          criterion_index: criterionIndex,
          scoring_rule_index: scoringRuleIndex,
        });
      }
    });
  });

  return ids;
};

// extract the filters of the instance in case of resolved filters cache update
export const extractResolvedFiltersFromInstance = (instance: BasicStoreCommon) => {
  const initialFilterGroup = JSON.stringify(emptyFilterGroup);
  const filteringIds: string[] = []; // will contain the ids that are in the instance filters values
  if (instance.entity_type === ENTITY_TYPE_STREAM_COLLECTION) {
    const streamFilterIds = extractFilterGroupValuesToResolveForCache(
      JSON.parse((instance as BasicStreamEntity).filters ?? initialFilterGroup),
    );
    pushAll(filteringIds, streamFilterIds);
  } else if (instance.entity_type === ENTITY_TYPE_TRIGGER) {
    const triggerFilterIds = extractFilterGroupValuesToResolveForCache(
      JSON.parse((instance as BasicTriggerEntity).filters ?? initialFilterGroup),
    );
    pushAll(filteringIds, triggerFilterIds);
  } else if (instance.entity_type === ENTITY_TYPE_CONNECTOR) {
    const connFilters = (instance as BasicStoreEntityConnector).connector_trigger_filters?.length > 0
      ? (instance as BasicStoreEntityConnector).connector_trigger_filters
      : initialFilterGroup;
    const connFilterIds = extractFilterGroupValuesToResolveForCache(JSON.parse(connFilters));
    pushAll(filteringIds, connFilterIds);
  } else if (instance.entity_type === ENTITY_TYPE_PLAYBOOK) {
    const definition = JSON.parse((instance as BasicStoreEntityPlaybook).playbook_definition) as ComponentDefinition;
    const configurations = definition.nodes.map((n) => JSON.parse(n.configuration));
    // IDs from filters in playbook components.
    const playbookFilterIds = configurations
      .flatMap((config) => [config.filters, config.applyWithFilters])
      .filter((f) => isNotEmptyField(f))
      .flatMap((f) => extractFilterGroupValuesToResolveForCache(JSON.parse(f)));
    // IDs from list of PIRs to listen (only for "Listen PIR events" nodes).
    // inPirFilters is not validated at save time, ignore anything that is not an array of { value }
    // so a single malformed playbook cannot break the whole resolved filters cache.
    const playbookInPirFilterIds: string[] = [];
    for (let index = 0; index < definition.nodes.length; index += 1) {
      const { inPirFilters } = configurations[index];
      if (definition.nodes[index].component_id === 'PLAYBOOK_DATA_STREAM_PIR' && inPirFilters !== null && inPirFilters !== undefined) {
        const inPirFilterIds = (Array.isArray(inPirFilters) ? inPirFilters : [])
          .map((i: unknown) => (
            typeof i === 'object' && i !== null && 'value' in i
              ? i.value
              : undefined
          ))
          .filter((id): id is string => typeof id === 'string' && isNotEmptyField(id));
        if (!Array.isArray(inPirFilters) || inPirFilterIds.length !== inPirFilters.length) {
          logApp.warn('[CACHE] Malformed inPirFilters in playbook configuration, invalid values are ignored', {
            playbook_id: instance.internal_id,
            node_id: definition.nodes[index].id,
          });
        }
        pushAll(playbookInPirFilterIds, inPirFilterIds);
      }
    }
    pushAll(filteringIds, playbookFilterIds);
    pushAll(filteringIds, playbookInPirFilterIds);
  } else if (instance.entity_type === ENTITY_TYPE_PIR) {
    const pirFilterIds = extractFilterGroupValuesToResolveForCache(JSON.parse((instance as BasicStoreEntityPir).pir_filters));
    const pirCriteriaIds = extractPirRulesIdsToResolve(instance as BasicStoreEntityPir);
    pushAll(filteringIds, pirFilterIds);
    pushAll(filteringIds, pirCriteriaIds);
  } else if (instance.entity_type === ENTITY_TYPE_DECAY_RULE) {
    const decayRuleFilters = (instance as BasicStoreEntityDecayRule).decay_filters;
    if (decayRuleFilters) {
      const decayRuleIds = extractFilterGroupValuesToResolveForCache(JSON.parse(decayRuleFilters));
      pushAll(filteringIds, decayRuleIds);
    }
  } else if (instance.entity_type === ENTITY_TYPE_DECAY_EXCLUSION_RULE) {
    const decayExclusionRuleIds = extractFilterGroupValuesToResolveForCache(JSON.parse((instance as BasicStoreEntityDecayExclusionRule).decay_exclusion_filters));
    pushAll(filteringIds, decayExclusionRuleIds);
  } else {
    throw FunctionalError(
      'Resolved filters are only saved in cache for streams, triggers, connectors and playbooks, not for this entity type',
      { entity_type: instance.entity_type },
    );
  }
  return filteringIds;
};
const platformResolvedFilters = (context: AuthContext) => {
  const reloadFilters = async () => {
    // Fetch streams, triggers, connectors (for enrichment connectors), playbooks and Pirs
    const streams = await fullEntitiesList<BasicStreamEntity>(context, SYSTEM_USER, [ENTITY_TYPE_STREAM_COLLECTION]);
    const triggers = await fullEntitiesList<BasicTriggerEntity>(context, SYSTEM_USER, [ENTITY_TYPE_TRIGGER]);
    const connectors = await fullEntitiesList<BasicStoreEntityConnector>(context, SYSTEM_USER, [ENTITY_TYPE_CONNECTOR]);
    const playbooks = await fullEntitiesList<BasicStoreEntityPlaybook>(context, SYSTEM_USER, [ENTITY_TYPE_PLAYBOOK]);
    const pirs = await fullEntitiesList<BasicStoreEntityPir>(context, SYSTEM_USER, [ENTITY_TYPE_PIR]);
    const decayRules = await fullEntitiesList<BasicStoreEntityDecayRule>(context, SYSTEM_USER, [ENTITY_TYPE_DECAY_RULE]);
    const decayExclusionRules = await fullEntitiesList<BasicStoreEntityDecayExclusionRule>(context, SYSTEM_USER, [ENTITY_TYPE_DECAY_EXCLUSION_RULE]);
    // Fetch the filters of those entities
    const allFilteredEntities = [...streams, ...triggers, ...connectors, ...playbooks, ...pirs, ...decayRules, ...decayExclusionRules];
    const filteringIds = allFilteredEntities.map((s) => extractResolvedFiltersFromInstance(s)).flat();
    // Resolve the filters ids
    if (filteringIds.length > 0) {
      const resolvingIds = R.uniq(filteringIds);
      const loadedDependencies = await stixLoadByIds(context, SYSTEM_USER, resolvingIds) as S.StixObject[];
      return new Map(loadedDependencies.map((l: StixObject) => [l.extensions[STIX_EXT_OCTI].id, l]));
    }
    return new Map();
  };
  const refreshFilter = async (values: Map<string, StixObject>, instance: BasicStoreCommon) => {
    // Resolve filters ids that are not already in the cache
    const currentFiltersValues = values; // current cache map
    const idsToSolve: string[] = []; // will contain the ids to resolve that are not already in the cache
    // If a label or marking was updated, we always need to update it in the cache
    if (instance.entity_type === ENTITY_TYPE_LABEL || instance.entity_type === ENTITY_TYPE_MARKING_DEFINITION) {
      idsToSolve.push(instance.internal_id);
    } else {
      const filteringIds = extractResolvedFiltersFromInstance(instance);
      filteringIds.forEach((id) => {
        if (!currentFiltersValues.has(id)) {
          idsToSolve.push(id);
        }
      });
    }
    const loadedDependencies = await stixLoadByIds(context, SYSTEM_USER, R.uniq(idsToSolve)) as S.StixObject[]; // fetch the stix instance of the ids
    // Add resolved stix entities to the cache map
    loadedDependencies.forEach((l: StixObject) => currentFiltersValues.set(l.extensions[STIX_EXT_OCTI].id, l));
    return currentFiltersValues;
  };
  return { values: null, fn: reloadFilters, refresh: refreshFilter };
};
const platformConnectors = (context: AuthContext) => {
  const reloadConnectors = () => {
    return connectorsForCache(context, SYSTEM_USER);
  };
  return { values: null, fn: reloadConnectors };
};
const platformRules = (context: AuthContext) => {
  const reloadRules = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_RULE]);
  };
  return { values: null, fn: reloadRules };
};
const platformDecayRules = (context: AuthContext) => {
  const reloadDecayRules = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_DECAY_RULE]);
  };
  return { values: null, fn: reloadDecayRules };
};
const platformDecayExclusionRules = (context: AuthContext) => {
  const reloadDecayExclusionRules = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_DECAY_EXCLUSION_RULE]);
  };
  return { value: null, fn: reloadDecayExclusionRules };
};
const platformIngestionDeduplicationRules = (context: AuthContext) => {
  const reloadIngestionDeduplicationRules = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_INGESTION_DEDUPLICATION_RULE]);
  };
  return { values: null, fn: reloadIngestionDeduplicationRules };
};
const platformMarkings = (context: AuthContext) => {
  const reloadMarkings = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_MARKING_DEFINITION]);
  };
  return { values: null, fn: reloadMarkings };
};
const platformTriggers = (context: AuthContext) => {
  const reloadTriggers = () => {
    return fullEntitiesList<BasicStoreEntityTrigger>(context, SYSTEM_USER, [ENTITY_TYPE_TRIGGER]);
  };
  return { values: null, fn: reloadTriggers };
};
const platformRunningPlaybooks = (context: AuthContext) => {
  const reloadPlaybooks = () => {
    const opts = { filters: booleanTrueFilter('playbook_running'), noFiltersChecking: true };
    return fullEntitiesList<BasicStoreEntityPlaybook>(context, SYSTEM_USER, [ENTITY_TYPE_PLAYBOOK], opts);
  };
  return { values: null, fn: reloadPlaybooks };
};
const platformUsers = (context: AuthContext) => {
  const loadUsers = async (ids?: string[]): Promise<AuthUser[]> => {
    const users = ids ? await internalFindByIds(context, SYSTEM_USER, ids)
      : await fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_USER]);
    return buildCompleteUsers(context, users);
  };
  const removeUser = async (values: AuthUser[], instance: BasicStoreCommon) => {
    return (values ?? []).filter((user) => user.internal_id !== instance.internal_id);
  };
  const refreshUsers = async (values: AuthUser[], instance: BasicStoreCommon | BasicStoreCommon[]) => {
    const users = Array.isArray(instance) ? instance : [instance];
    const userIds = users.map((u) => u.internal_id);
    const refreshValues = (values ?? []).filter((user) => !userIds.includes(user.internal_id));
    const reloadedUsers = await loadUsers(userIds);
    pushAll(refreshValues, reloadedUsers);
    return refreshValues;
  };
  const addUser = async (values: AuthUser[] | null, instance: BasicStoreCommon) => {
    if (values) { // If values not preloaded yet
      // If user already available (local mode), do not add it
      if (values.find((user) => user.internal_id === instance.internal_id)) {
        return values;
      }
      // If user not available (cluster mode)
      const user = await resolveUserById(context, instance.internal_id);
      // Never change the cached array in place: the entities map built from it is kept as long as the array is the same
      return user ? [...values, user] : values;
    }
    return values;
  };
  return { values: null, fn: loadUsers, remove: removeUser, refresh: refreshUsers, add: addUser };
};
const platformSettings = (context: AuthContext) => {
  const reloadSettings = async () => {
    const memberOfRelations = await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, [RELATION_MEMBER_OF, RELATION_PARTICIPATE_TO]);
    const memberOfGroups = memberOfRelations.filter((m) => m.entity_type === RELATION_MEMBER_OF)
      .map((mr) => ({ group: mr.toId, user: mr.fromId }));
    const membersGroupMap = new Map(Object.entries(R.groupBy((r) => r.group, memberOfGroups)).map(([k, v]) => [k, (v || []).map((t) => t.user)]));
    const memberOfOrgs = memberOfRelations.filter((m) => m.entity_type === RELATION_PARTICIPATE_TO)
      .map((mr) => ({ organization: mr.toId, user: mr.fromId }));
    const membersOrganizationMap = new Map(Object.entries(R.groupBy((r) => r.organization, memberOfOrgs)).map(([k, v]) => [k, (v || []).map((t) => t.user)]));
    // valid_enterprise_edition also follows the XTM license of the last XTM One registration answer.
    await refreshXtmLicenseProof();
    return fullEntitiesList<BasicStoreSettings>(context, SYSTEM_USER, [ENTITY_TYPE_SETTINGS]).then((settings) => {
      return settings.map((s) => {
        const auditListenerIds = s.activity_listeners_ids ?? [];
        const ee_info = getEnterpriseEditionInfo(s);
        const activity_listeners_users = auditListenerIds.map((id: string) => membersGroupMap.get(id) ?? membersOrganizationMap.get(id) ?? [id]).flat();
        const platform_url = getBaseUrl(context.req);
        return { ...s, valid_enterprise_edition: ee_info.license_validated, activity_listeners_users, platform_url };
      });
    });
  };
  return { values: null, fn: reloadSettings };
};
const platformEntitySettings = (context: AuthContext) => {
  const reloadEntitySettings = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_ENTITY_SETTING]);
  };
  return { values: null, fn: reloadEntitySettings };
};
const platformManagerConfigurations = (context: AuthContext) => {
  const reloadManagerConfigurations = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_MANAGER_CONFIGURATION]);
  };
  return { values: null, fn: reloadManagerConfigurations };
};
const platformStreams = (context: AuthContext) => {
  const reloadStreams = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_STREAM_COLLECTION]);
  };
  return { values: null, fn: reloadStreams };
};
const platformNotifiers = (context: AuthContext) => {
  const reloadNotifiers = async () => {
    const notifiers = await fullEntitiesList<BasicStoreEntityNotifier>(context, SYSTEM_USER, [ENTITY_TYPE_NOTIFIER]);
    return [...notifiers, ...STATIC_NOTIFIERS].sort();
  };
  return { values: null, fn: reloadNotifiers };
};
const platformPublicDashboards = (context: AuthContext) => {
  const reloadPublicDashboards = async () => {
    const publicDashboards = await fullEntitiesList<BasicStoreEntityPublicDashboard>(context, SYSTEM_USER, [ENTITY_TYPE_PUBLIC_DASHBOARD]);
    const publicDashboardsForCache: PublicDashboardCached[] = [];
    for (let i = 0; i < publicDashboards.length; i += 1) {
      const dash = publicDashboards[i];
      const markings = await getAllowedMarkings(context, SYSTEM_USER, dash);
      publicDashboardsForCache.push(
        {
          id: dash.id,
          standard_id: dash.standard_id,
          entity_type: dash.entity_type,
          x_opencti_stix_ids: dash.x_opencti_stix_ids,
          enabled: dash.enabled,
          internal_id: dash.internal_id,
          uri_key: dash.uri_key,
          dashboard_id: dash.dashboard_id,
          private_manifest: fromB64(dash.private_manifest ?? ''),
          user_id: dash.user_id,
          allowed_markings_ids: dash.allowed_markings_ids,
          allowed_markings: markings,
        },
      );
    }
    return publicDashboardsForCache;
  };
  return { values: null, fn: reloadPublicDashboards };
};
const platformDraftWorkspaces = (context: AuthContext) => {
  const reloadDraftWorkspaces = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_DRAFT_WORKSPACE]);
  };
  return { values: null, fn: reloadDraftWorkspaces };
};
const platformPirs = (context: AuthContext) => {
  const reloadPirs = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_PIR]);
  };
  const refreshPirs = (values: BasicStoreEntityPir[], instance: BasicStoreEntityPir) => {
    return values.filter((v) => v.id !== instance.id).concat(instance);
  };
  return { values: null, fn: reloadPirs, refresh: refreshPirs };
};
const platformCustomFieldDefinitions = (context: AuthContext) => {
  const reloadCustomFieldDefinitions = () => {
    return fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_CUSTOM_FIELD_DEFINITION]);
  };
  return { values: null, fn: reloadCustomFieldDefinitions };
};

const CACHED_ENTITIES_MAP = {
  [ENTITY_TYPE_SETTINGS]: platformSettings,
  [ENTITY_TYPE_ENTITY_SETTING]: platformEntitySettings,
  [ENTITY_TYPE_MANAGER_CONFIGURATION]: platformManagerConfigurations,
  [ENTITY_TYPE_MARKING_DEFINITION]: platformMarkings,
  [ENTITY_TYPE_USER]: platformUsers,
  [ENTITY_TYPE_STATUS]: workflowStatuses,
  [ENTITY_TYPE_CONNECTOR]: platformConnectors,
  [ENTITY_TYPE_TRIGGER]: platformTriggers,
  [ENTITY_TYPE_PLAYBOOK]: platformRunningPlaybooks,
  [ENTITY_TYPE_RULE]: platformRules,
  [ENTITY_TYPE_DECAY_RULE]: platformDecayRules,
  [ENTITY_TYPE_RESOLVED_FILTERS]: platformResolvedFilters,
  [ENTITY_TYPE_STREAM_COLLECTION]: platformStreams,
  [ENTITY_TYPE_NOTIFIER]: platformNotifiers,
  [ENTITY_TYPE_PUBLIC_DASHBOARD]: platformPublicDashboards,
  [ENTITY_TYPE_DRAFT_WORKSPACE]: platformDraftWorkspaces,
  [ENTITY_TYPE_PIR]: platformPirs,
  [ENTITY_TYPE_DECAY_EXCLUSION_RULE]: platformDecayExclusionRules,
  [ENTITY_TYPE_INGESTION_DEDUPLICATION_RULE]: platformIngestionDeduplicationRules,
  [ENTITY_TYPE_CUSTOM_FIELD_DEFINITION]: platformCustomFieldDefinitions,
};
// ABSTRACT_INTERNAL_OBJECT is always included
// it's the shared bus used by some internal object types that the cache manager needs to listen to
const collectCacheManagerTopics = (key: 'ADDED_TOPIC' | 'EDIT_TOPIC' | 'DELETE_TOPIC'): string[] => {
  const types = [ABSTRACT_INTERNAL_OBJECT, ...Object.keys(CACHED_ENTITIES_MAP), ...Object.keys(STORE_ENTITIES_LINKS)];
  const topics = types.map((type) => getBusTopicForEntityType(type)?.[key]).filter((topic): topic is string => !!topic);
  return [...new Set(topics)];
};
const ADDS_TOPICS = collectCacheManagerTopics('ADDED_TOPIC');
const EDITS_TOPICS = collectCacheManagerTopics('EDIT_TOPIC');
const DELETES_TOPICS = collectCacheManagerTopics('DELETE_TOPIC');

type SubEvent = { instance: StoreEntity | StoreRelation };
type PubSubSubscription = { topic: string; unsubscribe: () => void };

const initCacheManager = () => {
  let subscriptions: PubSubSubscription[] = [];
  const unsubscribeAll = () => {
    for (let i = 0; i < subscriptions.length; i += 1) {
      try {
        subscriptions[i].unsubscribe();
      } catch { /* dont care */ }
    }
    subscriptions = [];
  };
  const subscribeToTopics = async <T>(topics: string[], onMessage: (event: T) => void) => {
    // Wait for every subscription to settle, so that the successful ones are tracked even if another one fails
    const results = await Promise.allSettled(topics.map((topic) => pubSubSubscription<T>(topic, onMessage)));
    for (let i = 0; i < results.length; i += 1) {
      const result = results[i];
      if (result.status === 'fulfilled') {
        subscriptions.push(result.value);
      }
    }
    const failure = results.find((result): result is PromiseRejectedResult => result.status === 'rejected');
    if (failure) {
      throw failure.reason;
    }
  };
  const initCacheContent = () => {
    const context = executionContext('cache_manager');
    for (const [entityType, cacheFn] of Object.entries(CACHED_ENTITIES_MAP)) {
      const cacheData = cacheFn(context);
      writeCacheForEntity(entityType, cacheData);
    }
  };
  return {
    init: () => initCacheContent(), // Use for testing
    start: async () => {
      initCacheContent();
      try {
        await subscribeToTopics<SubEvent>(ADDS_TOPICS, async (event) => {
          await addCacheForEntity(event.instance);
        });
        await subscribeToTopics<SubEvent>(EDITS_TOPICS, async (event) => {
          await refreshCacheForEntity(event.instance);
        });
        await subscribeToTopics<SubEvent>(DELETES_TOPICS, async (event) => {
          await removeCacheForEntity(event.instance);
        });
        await subscribeToTopics<{ entityType: string }>([CACHE_RESET_TOPIC], (event) => {
          resetCacheForEntity(event.entityType);
        });
      } catch (err) {
        // Release the partial subscriptions, a retried start would otherwise listen twice to the same topics
        unsubscribeAll();
        throw err;
      }
      const topicsCount = ADDS_TOPICS.length + EDITS_TOPICS.length + DELETES_TOPICS.length;
      logApp.info('[OPENCTI-MODULE] Cache manager pub sub listener initialized', { topicsCount });
    },
    shutdown: async () => {
      const startTime = Date.now();
      logApp.info('[OPENCTI-MODULE] Stopping cache manager');
      unsubscribeAll();
      logApp.info(`[OPENCTI-MODULE] Cache manager stopped in ${new Date().getTime() - startTime} ms`);
      return true;
    },
  };
};
const cacheManager = initCacheManager();

export default cacheManager;
