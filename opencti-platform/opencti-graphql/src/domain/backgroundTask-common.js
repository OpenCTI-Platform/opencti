import { uniq } from 'ramda';
import { ENTITY_TYPE_WORKSPACE } from '../modules/workspace/workspace-types';
import { ENTITY_TYPE_PUBLIC_DASHBOARD } from '../modules/publicDashboard/publicDashboard-types';
import { generateInternalId, generateStandardId } from '../schema/identifier';
import { ENTITY_TYPE_BACKGROUND_TASK, ENTITY_TYPE_USER } from '../schema/internalObject';
import { now } from '../utils/format';
import {
  AUTOMATION_AUTMANAGE,
  enforceEnableFeatureFlag,
  isBypassUser,
  isOnlyOrgaAdmin,
  isUserHasCapability,
  KNOWLEDGE_KNASKIMPORT,
  KNOWLEDGE_KNUPDATE,
  MEMBER_ACCESS_RIGHT_ADMIN,
  SETTINGS_SET_ACCESSES,
  SETTINGS_SETCUSTOMIZATION,
  SETTINGS_SETLABELS,
  SYSTEM_USER,
} from '../utils/access';
import { isKnowledge, KNOWLEDGE_UPDATE } from '../schema/general';
import { ForbiddenAccess, FunctionalError, UnsupportedError } from '../config/errors';
import { elIndex } from '../database/engine';
import { INDEX_INTERNAL_OBJECTS, isNotEmptyField } from '../database/utils';
import { ENTITY_TYPE_NOTIFICATION } from '../modules/notification/notification-types';
import { publishUserAction } from '../listener/UserActionListener';
import { internalFindByIds, pageEntitiesConnection, storeLoadById } from '../database/middleware-loader';
import { getParentTypes } from '../schema/schemaUtils';
import { ENTITY_TYPE_VOCABULARY } from '../modules/vocabulary/vocabulary-types';
import { ENTITY_TYPE_DELETE_OPERATION } from '../modules/deleteOperation/deleteOperation-types';
import { BackgroundTaskScope, Capabilities, ConnectorType, FilterMode } from '../generated/graphql';
import { extractFilterGroupValues, findFiltersFromKey, isFilterGroupNotEmpty } from '../utils/filtering/filtering-utils';
import { getDraftContext } from '../utils/draftContext';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_PLAYBOOK } from '../modules/playbook/playbook-types';
import { TYPE_FILTER, USER_ID_FILTER } from '../utils/filtering/filtering-constants';
import { createWork } from './work';
import { validateEnrichmentInvestigation } from '../modules/workspace/investigation-enrichment';
import { getBestBackgroundConnectorId } from '../database/rabbitmq';
import { addUserBackgroundTaskCount } from '../manager/telemetryManager';
import { COMMENT_MAX_LENGTH } from '../modules/workflow/types/workflow-types';
import { CROSS_TYPE_MERGE_FEATURE_FLAG, LABEL_MERGE_FEATURE_FLAG } from '../config/conf';

export const TASK_TYPE_QUERY = 'QUERY';
export const TASK_TYPE_RULE = 'RULE';
export const TASK_TYPE_LIST = 'LIST';

export const ACTION_TYPE_ADD = 'ADD';
export const ACTION_TYPE_DELETE = 'DELETE';
export const ACTION_TYPE_REMOVE = 'REMOVE';
export const ACTION_TYPE_REPLACE = 'REPLACE';
export const ACTION_TYPE_RESTORE = 'RESTORE';
export const ACTION_TYPE_MERGE = 'MERGE';
export const ACTION_TYPE_PROMOTE = 'PROMOTE';
export const ACTION_TYPE_ENRICHMENT = 'ENRICHMENT';
export const ACTION_TYPE_COMPLETE_DELETE = 'COMPLETE_DELETE';
export const ACTION_TYPE_SHARE = 'SHARE';
export const ACTION_TYPE_UNSHARE = 'UNSHARE';
export const ACTION_TYPE_SEND_EMAIL = 'SEND_EMAIL';
export const ACTION_TYPE_SHARE_MULTIPLE = 'SHARE_MULTIPLE';
export const ACTION_TYPE_UNSHARE_MULTIPLE = 'UNSHARE_MULTIPLE';
export const ACTION_TYPE_REMOVE_AUTH_MEMBERS = 'REMOVE_AUTH_MEMBERS';
export const ACTION_TYPE_REMOVE_FROM_DRAFT = 'REMOVE_FROM_DRAFT';
export const ACTION_TYPE_ADD_ORGANIZATIONS = 'ADD_ORGANIZATIONS';
export const ACTION_TYPE_REMOVE_ORGANIZATIONS = 'REMOVE_ORGANIZATIONS';
export const ACTION_TYPE_ADD_GROUPS = 'ADD_GROUPS';
export const ACTION_TYPE_REMOVE_GROUPS = 'REMOVE_GROUPS';
export const ACTION_TYPE_RULE_APPLY = 'RULE_APPLY';
export const ACTION_TYPE_RULE_CLEAR = 'RULE_CLEAR';
export const ACTION_TYPE_RULE_ELEMENT_RESCAN = 'RULE_ELEMENT_RESCAN';
export const ACTION_TYPE_ENROLL_PLAYBOOK = 'ENROLL_PLAYBOOK';
export const ACTION_TYPE_REMOVE_CUSTOM_FIELD_VALUES = 'REMOVE_CUSTOM_FIELD_VALUES';
export const ACTION_TYPE_ADD_RELATED_COVERED_ENTITIES = 'ADD_RELATED_COVERED_ENTITIES';
// Change of type of one entity in place (opencti#3571), run by the task manager itself
export const ACTION_TYPE_CHANGE_TYPE = 'CHANGE_TYPE';
// Merge of labels, run by the task manager itself: the task's id is the kept label, its values the merged ones
export const ACTION_TYPE_LABEL_MERGE = 'LABEL_MERGE';
// Internal routing types, never sent by clients: derived from a REPLACE on the workflow status field
export const ACTION_TYPE_WORKFLOW_BYPASS = 'WORKFLOW_BYPASS';
export const ACTION_TYPE_WORKFLOW_TRANSITION = 'WORKFLOW_TRANSITION';

const isWorkflowStatusAction = (action) => {
  return action.type === ACTION_TYPE_REPLACE && action.context?.field === 'x_opencti_workflow_id';
};
// Real transition triggered by its event name, only applied to elements in an eligible state
export const isWorkflowTransitionAction = (action) => {
  return isWorkflowStatusAction(action) && isNotEmptyField(action.context?.options?.eventName);
};
// Forced status change through the workflow engine, with or without the onExit/onEnter actions
export const isWorkflowBypassAction = (action) => {
  return isWorkflowStatusAction(action) && !isWorkflowTransitionAction(action)
    && typeof action.context?.options?.applyTransitionActions === 'boolean';
};

const isDeleteRestrictedAction = ({ type }) => {
  return type === ACTION_TYPE_DELETE || type === ACTION_TYPE_RESTORE || type === ACTION_TYPE_COMPLETE_DELETE;
};
const areParentTypesKnowledge = (parentTypes) => parentTypes && parentTypes.flat().every((type) => isKnowledge(type));

// A direct status change is only refused on types that have a published workflow. A target type covers such a
// type when it is that type or one of its parent (abstract) types. Fails closed when no target type is known.
const allTargetsWithoutWorkflow = async (context, user, targetTypes) => {
  if (targetTypes.length === 0) {
    return false;
  }
  // Dynamic import: workflow-domain imports this module
  const { listTypesWithPublishedWorkflow } = await import('../modules/workflow/domain/workflow-domain');
  const workflowTypes = await listTypesWithPublishedWorkflow(context, user);
  // `entity_type` filter values are matched case-insensitively (`report` reaches Reports)
  const coversWorkflowType = (targetType) => workflowTypes.some((workflowType) => [workflowType, ...getParentTypes(workflowType)]
    .some((type) => type.toLowerCase() === targetType.toLowerCase()));
  return !targetTypes.some(coversWorkflowType);
};

// A type and its parent (abstract) types, lowercased. An unknown type (a lowercase filter value) only matches itself.
const typeAndParents = (type) => {
  let parents = [];
  try {
    parents = getParentTypes(type);
  } catch {
    // Unknown type: no parent to match
  }
  return [type, ...parents].map((name) => name.toLowerCase());
};

// In `and` mode, a type of one bound is reached only when every other bound names it or one of its parents.
// `[Container, Malware]` and `[Malware, Report]` give `[Malware, Report]`, `[Stix-Domain-Object]` and `[Malware]` give `[Malware]`.
const intersectBounds = (bounds) => uniq(bounds.flatMap((bound, index) => bound.filter((type) => {
  const covering = typeAndParents(type);
  return bounds.every((other, otherIndex) => otherIndex === index || other.some((otherType) => covering.includes(otherType.toLowerCase())));
})));

// Entity types a query task can reach, read from its `entity_type eq` filters, nested groups included.
// In `and` mode, the bounds intersect through parent types (see intersectBounds).
// In `or` mode, the group is only bounded when every member is: their bounds add up.
// Any other shape (no type filter, `not_eq`, `or` with other filters) returns no type, so the caller fails closed.
const resolveQueryTargetTypes = (filterGroup) => {
  if (!filterGroup) {
    return [];
  }
  const filters = filterGroup.filters ?? [];
  const typeFilters = findFiltersFromKey(filters, TYPE_FILTER).filter((filter) => (filter.operator ?? 'eq') === 'eq');
  const subGroupBounds = (filterGroup.filterGroups ?? []).map(resolveQueryTargetTypes);
  const bounds = [...typeFilters.map((filter) => filter.values ?? []), ...subGroupBounds].filter((bound) => bound.length > 0);
  if (bounds.length === 0) {
    return [];
  }
  if (filterGroup.mode === FilterMode.And) {
    return intersectBounds(bounds);
  }
  const everyMemberBounded = typeFilters.length === filters.length && typeFilters.every((filter) => (filter.values ?? []).length > 0)
    && subGroupBounds.every((bound) => bound.length > 0);
  return everyMemberBounded ? bounds.flat() : [];
};

const checkWorkflowActionsValidity = async (context, user, actions, resolveTargetTypes) => {
  // An empty event name must not fall back to a plain replace, which would clear the status
  if (actions.some((a) => isWorkflowStatusAction(a) && a.context.options && 'eventName' in a.context.options && !isWorkflowTransitionAction(a))) {
    throw FunctionalError('A workflow transition action requires an event name');
  }
  // With a published workflow, a status only changes through a transition, unless the user can bypass it
  // (drafts have no workflow, and types without a published workflow keep the free status change)
  const hasDirectStatusAction = actions.some((a) => a.context?.field === 'x_opencti_workflow_id' && !isWorkflowTransitionAction(a));
  if (hasDirectStatusAction && !getDraftContext(context, user) && !isBypassUser(user)) {
    const targetTypes = uniq(await resolveTargetTypes());
    if (!(await allTargetsWithoutWorkflow(context, user, targetTypes))) {
      throw ForbiddenAccess();
    }
  }
  const hasBypassAction = actions.some((a) => isWorkflowBypassAction(a));
  const hasTransitionAction = actions.some((a) => isWorkflowTransitionAction(a));
  if (!hasBypassAction && !hasTransitionAction) {
    return;
  }
  if (getDraftContext(context, user)) {
    throw FunctionalError('Cannot change workflow status in draft');
  }
  if (actions.filter((a) => a.context?.field === 'x_opencti_workflow_id').length > 1) {
    throw FunctionalError('A single task cannot perform several actions on the workflow status');
  }
  if (hasBypassAction && !isBypassUser(user)) {
    throw ForbiddenAccess();
  }
  if (actions.some((a) => isWorkflowBypassAction(a) && (a.context.values?.length !== 1 || !isNotEmptyField(a.context.values[0])))) {
    throw FunctionalError('A workflow status action requires exactly one target status');
  }
  if (actions.some((a) => isWorkflowTransitionAction(a) && (a.context.options.comment?.trim().length ?? 0) > COMMENT_MAX_LENGTH)) {
    throw FunctionalError(`Comment exceeds maximum allowed length of ${COMMENT_MAX_LENGTH} characters.`);
  }
};

/**
 * Check a user has the right to create a list or a query background task.
 */
export const checkActionValidity = async (context, user, input, scope, taskType) => {
  const { actions, filters: baseFilterString, ids } = input;
  // check actions validity
  const replaceActionsFields = actions
    .filter((a) => !a.type || a.type === ACTION_TYPE_REPLACE)
    .map((a) => a.field).filter(Boolean);
  const severalReplaceOnSameKey = replaceActionsFields.length !== uniq(replaceActionsFields).length;
  const replaceAndOtherActionOnSameKey = actions.filter((a) => a.type && a.type !== ACTION_TYPE_REPLACE && replaceActionsFields.includes(a.field)).length > 0;
  if (severalReplaceOnSameKey || replaceAndOtherActionOnSameKey) {
    throw FunctionalError('A single task cannot perform several actions on the same field if one action is a replace.', { data: replaceActionsFields });
  }
  const baseFilterObject = baseFilterString ? JSON.parse(baseFilterString) : undefined;
  const resolveTargetTypes = async () => {
    if (taskType === TASK_TYPE_LIST) {
      const objects = await internalFindByIds(context, user, ids, { includeDeletedInDraft: true });
      return objects.map((o) => o?.entity_type).filter(Boolean);
    }
    return resolveQueryTargetTypes(isFilterGroupNotEmpty(baseFilterObject) ? baseFilterObject : undefined);
  };
  await checkWorkflowActionsValidity(context, user, actions, resolveTargetTypes);
  // check rights
  if (taskType === TASK_TYPE_QUERY && !isFilterGroupNotEmpty(baseFilterObject)) {
    throw FunctionalError('A background task of type query should have at least one filter.');
  }
  const filters = isFilterGroupNotEmpty(baseFilterObject)
    ? (baseFilterObject?.filters ?? [])
    : [];
  const entityTypeFilters = findFiltersFromKey(filters, TYPE_FILTER);
  const entityTypeFiltersValues = entityTypeFilters.map((f) => f.values).flat();
  if (scope === BackgroundTaskScope.Settings) { // 01. Background task of scope Settings
    const isAuthorized = isUserHasCapability(user, SETTINGS_SETLABELS);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    // 1.1 A label merge keeps one label, the task's only id, and merges the labels of its only action
    if (actions.some((a) => a.type === ACTION_TYPE_LABEL_MERGE)) {
      enforceEnableFeatureFlag(LABEL_MERGE_FEATURE_FLAG);
      if (taskType !== TASK_TYPE_LIST || ids?.length !== 1 || actions.length !== 1 || (actions[0].context?.values ?? []).length === 0) {
        throw FunctionalError('A label merge keeps one label and merges others, alone in its task');
      }
    }
  } else if (actions.some((a) => a.type === ACTION_TYPE_LABEL_MERGE)) {
    throw FunctionalError('A label merge is a background task of scope Settings');
  } else if (scope === BackgroundTaskScope.Knowledge) { // 02. Background task of scope Knowledge
    // 2.1. The user should have the capability KNOWLEDGE_UPDATE
    const isAuthorized = isUserHasCapability(user, KNOWLEDGE_UPDATE);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    const askForDeletionRelatedAction = actions.filter((a) => isDeleteRestrictedAction(a)).length > 0;
    if (askForDeletionRelatedAction) {
      // 2.2. If deletion related action available, the user should have the capability KNOWLEDGE_DELETE
      const isDeletionRelatedActionAuthorized = isUserHasCapability(user, 'KNOWLEDGE_KNUPDATE_KNDELETE');
      if (!isDeletionRelatedActionAuthorized) {
        throw ForbiddenAccess();
      }
    }
    // 2.3. If merge action, the user should have the capability KNOWLEDGE_MERGE
    const askForMergeAction = actions.filter((a) => a.type === ACTION_TYPE_MERGE || a.type === ACTION_TYPE_CHANGE_TYPE).length > 0;
    if (askForMergeAction) {
      const isMergeActionAuthorized = isUserHasCapability(user, 'KNOWLEDGE_KNUPDATE_KNMERGE');
      if (!isMergeActionAuthorized) {
        throw ForbiddenAccess();
      }
    }
    // 2.3.1 A change of type applies to one entity, alone in its task: its progress counts the relations of that entity
    if (actions.some((a) => a.type === ACTION_TYPE_CHANGE_TYPE)) {
      enforceEnableFeatureFlag(CROSS_TYPE_MERGE_FEATURE_FLAG);
      if (taskType !== TASK_TYPE_LIST || ids?.length !== 1 || actions.length !== 1) {
        throw FunctionalError('A change of type applies to a single entity, alone in its task');
      }
    }
    // 2.4. If enrichment is linked to an investigation, the user must be allowed to enrich and to edit the investigation
    const enrichmentInvestigationIds = uniq(
      actions
        .filter((a) => a.type === ACTION_TYPE_ENRICHMENT && a.context?.options?.investigationId) // Keep only enrichment with investigation ID
        .map((a) => a.context.options.investigationId), // Then keep only the investigation ID
    );
    for (let index = 0; index < enrichmentInvestigationIds.length; index += 1) {
      await validateEnrichmentInvestigation(context, user, enrichmentInvestigationIds[index]);
    }
    // 2.5. Check the targeted entities are of type Knowledge
    if (taskType === TASK_TYPE_QUERY) {
      const acceptedInternalTypes = entityTypeFiltersValues.every((type) => type === ENTITY_TYPE_DELETE_OPERATION || type === ENTITY_TYPE_DRAFT_WORKSPACE);
      const parentTypes = entityTypeFiltersValues.map((n) => getParentTypes(n));
      const isNotKnowledge = (!acceptedInternalTypes && !areParentTypesKnowledge(parentTypes)) || entityTypeFiltersValues.some((type) => type === ENTITY_TYPE_VOCABULARY);
      if (isNotKnowledge) {
        throw ForbiddenAccess('The targeted ids are not knowledge.');
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await internalFindByIds(context, user, ids, { includeDeletedInDraft: true });
      const acceptedInternalTypes = objects.every((o) => o?.entity_type === ENTITY_TYPE_DELETE_OPERATION || o?.entity_type === ENTITY_TYPE_DRAFT_WORKSPACE);
      const isNotKnowledge = objects.includes(undefined)
        || (!acceptedInternalTypes && !areParentTypesKnowledge(objects.map((o) => o.parent_types)))
        || objects.some(({ entity_type }) => entity_type === ENTITY_TYPE_VOCABULARY);
      if (isNotKnowledge) {
        throw ForbiddenAccess('The targeted ids are not knowledge.');
      }
    } else {
      throw UnsupportedError('A background task should be of type query or list.');
    }
  } else if (scope === BackgroundTaskScope.UserNotification) { // 03. Background task of scope UserNotification (i.e. on Notifications)
    // Check the targeted entities are Notifications
    // and the user has the right to modify them (= notifications are the ones of the user OR the user has SET_ACCESS capability)
    if (taskType === TASK_TYPE_QUERY) {
      const isNotifications = entityTypeFilters.length === 1
        && entityTypeFilters[0].values.length === 1
        && entityTypeFilters[0].values[0] === 'Notification';
      if (!isNotifications) {
        throw ForbiddenAccess('The targeted ids are not notifications.');
      }
      const userFilters = findFiltersFromKey(filters, USER_ID_FILTER);
      const isUserData = userFilters.length > 0
        && userFilters[0].values.length === 1
        && userFilters[0].values[0] === user.id;
      const isAuthorized = isUserHasCapability(user, SETTINGS_SET_ACCESSES) || isUserData;
      if (!isAuthorized) {
        throw ForbiddenAccess();
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await Promise.all(ids.map((id) => storeLoadById(context, user, id, ENTITY_TYPE_NOTIFICATION)));
      const isNotNotifications = objects.includes(undefined);
      if (isNotNotifications) {
        throw ForbiddenAccess('The targeted ids are not notifications.');
      }
      const notificationsUsers = uniq(objects.map((o) => o.user_id));
      const isUserData = notificationsUsers.length === 1 && notificationsUsers.includes(user.id);
      const isAuthorized = isUserHasCapability(user, SETTINGS_SET_ACCESSES) || isUserData;
      if (!isAuthorized) {
        throw ForbiddenAccess();
      }
    } else {
      throw UnsupportedError('A background task should be of type query or list.', { taskType });
    }
  } else if (scope === BackgroundTaskScope.User) { // 04. Background task of scope User
    // 2.1. The user should have the capability SETTINGS_SET_ACCESSES
    const isAuthorized = isUserHasCapability(user, SETTINGS_SET_ACCESSES) || isOnlyOrgaAdmin(user);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    // Check the targeted entities are User
    if (taskType === TASK_TYPE_QUERY) {
      const isUsers = entityTypeFilters.length === 1
        && entityTypeFilters[0].values.length === 1
        && entityTypeFilters[0].values[0] === 'User';
      if (!isUsers) {
        throw ForbiddenAccess('The targeted ids are not users.');
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await Promise.all(ids.map((id) => storeLoadById(context, user, id, ENTITY_TYPE_USER)));
      const isNotUsers = objects.includes(undefined);
      if (isNotUsers) {
        throw ForbiddenAccess('The targeted ids are not users.');
      }
    } else {
      throw UnsupportedError('A background task should be of type query or list.', { taskType });
    }
  } else if (scope === BackgroundTaskScope.Import) { // 05. Background task of scope Import (i.e. on files and workbenches in Data/import)
    // The user should have the capability KNOWLEDGE_KNASKIMPORT
    const isAuthorized = isUserHasCapability(user, KNOWLEDGE_KNASKIMPORT);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    // The only operation authorized on these scope is Deletion
    if (!actions.every((a) => a.type === ACTION_TYPE_DELETE)) {
      throw UnsupportedError('Background tasks of scope Import can only be deletions.');
    }
    // Check the targeted entities are files: not needed because the method used only target files
  } else if (scope === BackgroundTaskScope.Dashboard) {
    const isAuthorized = isUserHasCapability(user, Capabilities.ExploreExupdateExdelete);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    if (!actions.every((a) => a.type === ACTION_TYPE_DELETE)) {
      throw UnsupportedError('Background tasks of scope dashboard can only be deletions.');
    }
    if (taskType === TASK_TYPE_QUERY) {
      const isWorkspaces = entityTypeFilters.length === 1
        && entityTypeFilters[0].values.length === 1
        && entityTypeFilters[0].values[0] === ENTITY_TYPE_WORKSPACE;
      const typeValues = extractFilterGroupValues(baseFilterObject, 'type');
      const isDashboards = typeValues.length === 1 && typeValues[0] === 'dashboard';
      if (!isWorkspaces || !isDashboards) {
        throw ForbiddenAccess('The targeted ids are not dashboard.');
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await internalFindByIds(context, user, ids);
      if (objects.some((o) => o.entity_type !== ENTITY_TYPE_WORKSPACE || o.type !== 'dashboard')) {
        throw ForbiddenAccess('The targeted ids are not dashboards.');
      }
    }
  } else if (scope === BackgroundTaskScope.Investigation) {
    const isAuthorized = isUserHasCapability(user, Capabilities.InvestigationInupdateIndelete);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    if (!actions.every((a) => a.type === ACTION_TYPE_DELETE)) {
      throw UnsupportedError('Background tasks of scope investigation can only be deletions.');
    }
    if (taskType === TASK_TYPE_QUERY) {
      const isWorkspaces = entityTypeFilters.length === 1
        && entityTypeFilters[0].values.length === 1
        && entityTypeFilters[0].values[0] === ENTITY_TYPE_WORKSPACE;
      const typeValues = extractFilterGroupValues(baseFilterObject, 'type');
      const isInvestigations = typeValues.length === 1 && typeValues[0] === 'investigation';
      if (!isWorkspaces || !isInvestigations) {
        throw ForbiddenAccess('The targeted ids are not investigations.');
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await internalFindByIds(context, user, ids);
      if (objects.some((o) => o.entity_type !== ENTITY_TYPE_WORKSPACE || o.type !== 'investigation')) {
        throw ForbiddenAccess('The targeted ids are not investigations.');
      }
    }
  } else if (scope === BackgroundTaskScope.PublicDashboard) {
    const isAuthorized = isUserHasCapability(user, Capabilities.ExploreExupdatePublish);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    if (!actions.every((a) => a.type === ACTION_TYPE_DELETE)) {
      throw UnsupportedError('Background tasks of scope Public dashboard can only be deletions.');
    }
    if (taskType === TASK_TYPE_QUERY) {
      const isPublicDashboards = entityTypeFilters.length === 1
        && entityTypeFilters[0].values.length === 1
        && entityTypeFilters[0].values[0] === ENTITY_TYPE_PUBLIC_DASHBOARD;
      if (!isPublicDashboards) {
        throw ForbiddenAccess('The targeted ids are not public dashboards.');
      }
      const dashboards = await pageEntitiesConnection(
        context,
        user,
        [ENTITY_TYPE_WORKSPACE],
        {
          filters: {
            mode: FilterMode.And,
            filters: [{ key: ['type'], values: ['dashboard'] }],
            filterGroups: [],
          },
        },
      );
      // This check is because we base our control on authorized members of the
      // associated custom dashboards and not the public dashboard entity itself.
      // If length === 0, it means the user has access to no custom dashboards and
      // so cannot delete public ones.
      if (dashboards.edges.length === 0) {
        throw ForbiddenAccess('No public dashboards to delete.');
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await internalFindByIds(context, user, ids);
      if (objects.some((o) => o.entity_type !== ENTITY_TYPE_PUBLIC_DASHBOARD)) {
        throw ForbiddenAccess('The targeted ids are not public dashboards.');
      }
    }
  } else if (scope === BackgroundTaskScope.Playbook) {
    // Same capability as the deletion of a single playbook
    const isAuthorized = isUserHasCapability(user, AUTOMATION_AUTMANAGE);
    if (!isAuthorized) {
      throw ForbiddenAccess();
    }
    if (!actions.every((a) => a.type === ACTION_TYPE_DELETE)) {
      throw UnsupportedError('Background tasks of scope Playbook can only be deletions.');
    }
    if (taskType === TASK_TYPE_QUERY) {
      const isPlaybooks = entityTypeFilters.length === 1
        && entityTypeFilters[0].values.length === 1
        && entityTypeFilters[0].values[0] === ENTITY_TYPE_PLAYBOOK;
      if (!isPlaybooks) {
        throw ForbiddenAccess('The targeted ids are not playbooks.');
      }
    } else if (taskType === TASK_TYPE_LIST) {
      const objects = await internalFindByIds(context, user, ids);
      if (objects.some((o) => o.entity_type !== ENTITY_TYPE_PLAYBOOK)) {
        throw ForbiddenAccess('The targeted ids are not playbooks.');
      }
    }
  } else { // Background task with an invalid scope
    throw UnsupportedError('A background task should be of scope: SETTINGS, KNOWLEDGE, USER, IMPORT, DASHBOARD, PUBLIC_DASHBOARD.', { scope });
  }
};

export const createWorkForBackgroundTask = async (context, taskId, connectorId) => {
  const connector = { internal_id: connectorId, connector_type: ConnectorType.ExternalImport };
  const args = { background_task_id: taskId, receivedTime: now() };
  return createWork(context, SYSTEM_USER, connector, `background task @ ${now()}`, connector.internal_id, args);
};

export const createDefaultTask = async (context, user, input, taskType, taskExpectedNumber, scope = undefined) => {
  const taskId = generateInternalId();
  let work_id;
  let connector_id;
  if (taskExpectedNumber > 0) {
    connector_id = await getBestBackgroundConnectorId(context, user);
    const work = await createWorkForBackgroundTask(context, taskId, connector_id);
    work_id = work.id;
  }
  let task = {
    id: taskId,
    internal_id: taskId,
    standard_id: generateStandardId(ENTITY_TYPE_BACKGROUND_TASK, input),
    entity_type: ENTITY_TYPE_BACKGROUND_TASK,
    description: input.description ?? '',
    initiator_id: user.internal_id,
    created_at: now(),
    completed: false,
    // Associated job
    work_id,
    work_completed: false,
    connector_id,
    // Task related
    type: taskType,
    last_execution_date: null,
    task_position: null, // To mark the progress.
    task_processed_number: 0, // Initial number of processed element
    task_expected_number: taskExpectedNumber, // Expected number of element processed
    errors: [], // To stock the errors
    // The initiator and the holders of the scope authority are admin of the task, whatever its scope
    restricted_members: [{ id: user.id, access_right: MEMBER_ACCESS_RIGHT_ADMIN }],
    authorized_authorities: authorizedAuthoritiesForTask(scope, taskType),
  };
  if (scope) { // query tasks and list tasks
    task = { ...task, scope };
  }

  if (scope === BackgroundTaskScope.User) {
    await addUserBackgroundTaskCount();
  }
  return task;
};

// Rule tasks have no scope: they are identified by their type and need the capability that (de)activates a rule
const authorizedAuthoritiesForTask = (scope, taskType) => {
  if (taskType === TASK_TYPE_RULE) {
    return [SETTINGS_SETCUSTOMIZATION];
  }
  switch (scope) {
    case 'SETTINGS':
      return [SETTINGS_SETLABELS];
    case 'KNOWLEDGE':
      return [KNOWLEDGE_KNUPDATE];
    case 'USER':
    case 'USER_NOTIFICATION':
      return [SETTINGS_SET_ACCESSES];
    case 'IMPORT':
      return [KNOWLEDGE_KNASKIMPORT];
    case 'DASHBOARD':
      return [Capabilities.ExploreExupdateExdelete];
    case 'INVESTIGATION':
      return [Capabilities.InvestigationInupdateIndelete];
    case 'PUBLIC_DASHBOARD':
      return [Capabilities.ExploreExupdatePublish];
    case 'PLAYBOOK':
      return [AUTOMATION_AUTMANAGE];
    default:
      return [];
  }
};

// A task can be read and deleted by its initiator, a bypass user, or a user holding the authority of its scope.
// Checked explicitly, not through restricted_members, so that older tasks follow the same rule.
export const isTaskAccessible = (user, task) => {
  if (isBypassUser(user) || task.initiator_id === user.internal_id) {
    return true;
  }
  return authorizedAuthoritiesForTask(task.scope, task.type).some((capability) => isUserHasCapability(user, capability));
};

// A change of type is requested with the changeType mutation, which checks the entity and the new type first: the
// generic task mutations refuse it
export const rejectChangeTypeAction = (input) => {
  if ((input.actions ?? []).some((a) => a.type === ACTION_TYPE_CHANGE_TYPE)) {
    throw FunctionalError('A change of type is requested with the changeType mutation');
  }
};

// A label merge is requested with the labelsMerge mutation, which picks the kept label: the generic task mutations refuse it
export const rejectLabelMergeAction = (input) => {
  if ((input.actions ?? []).some((a) => a.type === ACTION_TYPE_LABEL_MERGE)) {
    throw FunctionalError('A label merge is requested with the labelsMerge mutation');
  }
};

export const createListTask = async (context, user, input) => {
  const { actions, ids, scope, workflow_instance_id, workflow_action_id } = input;
  await checkActionValidity(context, user, input, scope, TASK_TYPE_LIST);
  const task = await createDefaultTask(context, user, input, TASK_TYPE_LIST, ids.length, scope);
  const listTask = {
    ...task,
    actions,
    task_ids: ids,
    draft_context: getDraftContext(context, user),
    // Optional workflow linkage: set when this task is spawned as part of a workflow async action
    ...(workflow_instance_id ? { workflow_instance_id } : {}),
    ...(workflow_action_id ? { workflow_action_id } : {}),
  };
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'extended',
    message: 'creates `background task`',
    context_data: { entity_type: ENTITY_TYPE_BACKGROUND_TASK, input: listTask },
  });
  await elIndex(INDEX_INTERNAL_OBJECTS, listTask);
  return listTask;
};
