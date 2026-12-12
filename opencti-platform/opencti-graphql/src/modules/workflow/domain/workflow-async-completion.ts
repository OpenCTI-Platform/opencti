/**
 * Leaf module for async workflow action completion reporting.
 *
 * Design constraints:
 * - This file imports ONLY generic DB primitives (middleware, middleware-loader) plus the
 *   equally-leaf `workflow-projection.ts` (no import chain back to `middleware.ts`).
 * - It does NOT import from work.js or workflow-domain.ts to avoid circular dependencies.
 * - work.js and workflow-domain.ts can safely import from here.
 */
import { logApp } from '../../../config/conf';
import { FunctionalError } from '../../../config/errors';
import { updateAttribute } from '../../../database/middleware';
import { internalLoadById, storeLoadById } from '../../../database/middleware-loader';
import type { AuthContext, AuthUser } from '../../../types/user';
import { bypassDraftContext } from '../../../utils/draftContext';
import { SYSTEM_USER, WORKFLOW_MANAGER_USER } from '../../../utils/access';
import { lockResources } from '../../../lock/master-lock';
import { ActionRegistry } from '../registry/workflow-actions';
import {
  ENTITY_TYPE_WORKFLOW_INSTANCE,
  type AsyncActionSlot,
  type Context,
  mergeRequestAccessDirectGrants,
  type RequestAccessDirectGrant,
  type WorkflowPendingTransition,
  WORKFLOW_CLEANUP_EVENT,
} from '../types/workflow-types';
import { projectWorkflowState, resolveProjectionScope } from './workflow-projection';

// history is rewritten as a whole on each append, so keep only the latest entries.
const MAX_WORKFLOW_HISTORY_ENTRIES = 200;
// A failed entity write must not lose a closing reason: the history entry keeps it, the instance error points to it.
// A failed clear (null) is reported too: nothing repairs a closing reason left on a reopened entity.
// A value is always worth reporting; a clear only when the entity holds a reason, or could not be read
export const isClosingReasonLost = (closingReason: string | null | undefined, entity: { x_opencti_closing_reason?: string } | null | undefined) => {
  if (closingReason === undefined) return false;
  return closingReason !== null || !entity || !!entity.x_opencti_closing_reason;
};

export const closingReasonNotWrittenError = (closingReason: string | null) => {
  if (closingReason === null) {
    return 'The closing reason could not be cleared on the entity: a user with bypass rights can clear it';
  }
  return `Closing reason "${closingReason}" could not be written on the entity: a user with bypass rights can set it`;
};

export const appendWorkflowHistoryEntry = (history: any[], entry: any): any[] => {
  return [...history, entry].slice(-MAX_WORKFLOW_HISTORY_ENTRIES);
};

// The stored history is a JSON text field: never trust its content. Anything that is not an array
// of objects is dropped, so readers and the next appended entry always get a well-formed array.
// The history content is never logged, only the instance id.
export const parseWorkflowHistory = (instanceEntity: { id?: string; internal_id?: string; history?: string | null }): any[] => {
  const instanceId = instanceEntity.internal_id ?? instanceEntity.id;
  let parsed: unknown;
  try {
    parsed = JSON.parse(instanceEntity.history || '[]');
  } catch {
    logApp.warn('[workflow] Malformed workflow instance history ignored, the audit trail of this instance is lost', { instanceId });
    return [];
  }
  if (!Array.isArray(parsed)) {
    logApp.warn('[workflow] Workflow instance history is not an array, ignored', { instanceId });
    return [];
  }
  const entries = parsed.filter((entry) => entry !== null && typeof entry === 'object' && !Array.isArray(entry));
  if (entries.length !== parsed.length) {
    logApp.warn('[workflow] Invalid entries dropped from workflow instance history', { instanceId, dropped: parsed.length - entries.length });
  }
  return entries;
};

const resolveTriggeringUser = async (context: AuthContext, userId: string): Promise<AuthUser | undefined> => {
  try {
    const { resolveUserById } = await import('../../user/user-domain');
    const user = await resolveUserById(context, userId);
    if (user) return { ...user, draft_context: undefined };
  } catch (error) {
    logApp.warn('[workflow-async-completion] Failed to resolve the triggering user', { userId, cause: error });
  }
  return undefined;
};

/**
 * Revokes the organizations a request access share granted directly on plain entities while its container tasks ran.
 * Runs as the user who decided the request, as the share did, or as the system user when that user cannot be resolved.
 * An entity deleted since is skipped. Returns the grants that could not be revoked.
 * What a container share task already shared before it failed is not undone: only the direct grants are recorded.
 * Known limitation: the revocation does not check whether another approved request still relies on the same grant.
 */
export const revokeRequestAccessDirectGrants = async (
  context: AuthContext,
  grants: RequestAccessDirectGrant[] | undefined,
  deciderId: string,
): Promise<RequestAccessDirectGrant[]> => {
  if (!grants || grants.length === 0) return [];
  const revokingUser = await resolveTriggeringUser(context, deciderId) ?? SYSTEM_USER;
  const revokeContext = { ...context, user: revokingUser };
  const { removeOrganizationRestriction } = await import('../../../domain/stix');
  const remaining: RequestAccessDirectGrant[] = [];
  for (const grant of grants) {
    try {
      const target = await internalLoadById(revokeContext, SYSTEM_USER, grant.entityId);
      if (!target) continue;
      await removeOrganizationRestriction(revokeContext, revokingUser, grant.entityId, grant.organizationIds);
    } catch (error) {
      logApp.error('[workflow-async-completion] Failed to revoke a request access direct grant', { cause: error, entityId: grant.entityId });
      remaining.push(grant);
    }
  }
  return remaining;
};

/**
 * Deletes the background tasks still pending on a pending transition, so a cleared request access share cannot
 * share a container afterwards. A task already deleted is skipped; a task the task manager already picked up
 * keeps what it shared. Returns the slots whose task could not be deleted.
 */
export const cancelPendingContainerTasks = async (
  context: AuthContext,
  slots: AsyncActionSlot[] | undefined,
  deciderId: string,
): Promise<AsyncActionSlot[]> => {
  const pendingSlots = (slots ?? []).filter((slot) => slot.status === 'pending' && !!slot.taskId);
  if (pendingSlots.length === 0) return [];
  const cancelUser = await resolveTriggeringUser(context, deciderId) ?? SYSTEM_USER;
  const { deleteTask } = await import('../../../domain/backgroundTask');
  const remaining: AsyncActionSlot[] = [];
  for (const slot of pendingSlots) {
    try {
      // Already deleted (an earlier clear that failed later on): nothing left to cancel
      if (!await internalLoadById(context, SYSTEM_USER, slot.taskId)) continue;
      await deleteTask({ ...context, user: cancelUser }, cancelUser, slot.taskId);
    } catch (error) {
      logApp.error('[workflow-async-completion] Failed to delete a pending container share task', { cause: error, taskId: slot.taskId });
      remaining.push(slot);
    }
  }
  return remaining;
};

export const runWorkflowBypassActions = async (workflowContext: Context, pendingTransition: WorkflowPendingTransition): Promise<void> => {
  const slots: AsyncActionSlot[] = [];
  // A bypass waits for every background task its actions queue
  workflowContext.pendingAsyncSlots = slots;
  workflowContext.suspendingAsyncSlots = slots;
  workflowContext.__asyncActionSlots = slots;
  while (pendingTransition.syncActions.length > 0) {
    const action = pendingTransition.syncActions[0];
    const actionFn = ActionRegistry[action.type];
    if (!actionFn) throw new Error(`Unknown workflow action type: ${action.type}`);
    await actionFn(workflowContext, typeof action.params === 'string' ? JSON.parse(action.params) : action.params);
    pendingTransition.syncActions.shift();
    if (slots.length > 0) {
      pendingTransition.asyncActions = slots.map(({ id, workId, type, status, taskId }) => ({ id, workId, type, status, ...(taskId ? { taskId } : {}) }));
      if (workflowContext.requestAccessDirectGrants?.length) {
        pendingTransition.requestAccessDirectGrants = mergeRequestAccessDirectGrants(pendingTransition.requestAccessDirectGrants, workflowContext.requestAccessDirectGrants);
      }
      return;
    }
  }
  pendingTransition.asyncActions = [];
};

/**
 * Called when a background task associated with a workflow async action completes.
 * Updates the slot status, and if all slots succeeded, runs syncActions and advances currentState.
 * If a slot failed, sets pendingStatus='error'.
 *
 * This is the single callback point from work.js (via updateWorkTaskToComplete).
 */
const completeWorkflowAsyncActionResult = async (
  context: AuthContext,
  user: AuthUser,
  workflowInstanceId: string,
  workflowActionId: string,
  status: 'success' | 'failed',
  error?: string,
): Promise<void> => {
  const executionContext = bypassDraftContext(context);
  // Use the explicitly-passed `user`, not `context.user`: some callers (e.g. work.js via
  // `executionContext(source)`) build a context with no `.user` and thread the identity separately.
  const executionUser: AuthUser = { ...user, draft_context: undefined };

  const instanceEntity = await storeLoadById<any>(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE);
  if (!instanceEntity) {
    logApp.warn('[workflow-async-completion] WorkflowInstance not found', { workflowInstanceId });
    return;
  }

  let pendingTransition: WorkflowPendingTransition | null;
  try {
    pendingTransition = typeof instanceEntity.pendingTransition === 'string'
      ? JSON.parse(instanceEntity.pendingTransition)
      : instanceEntity.pendingTransition ?? null;
  } catch {
    logApp.error('[workflow-async-completion] Failed to parse pendingTransition', { workflowInstanceId });
    return;
  }

  if (!pendingTransition) {
    logApp.warn('[workflow-async-completion] No pendingTransition found on instance', { workflowInstanceId });
    return;
  }

  if (pendingTransition.event === 'event_bypass' && instanceEntity.pendingStatus !== 'pending') return;

  // Find the matching slot and update its status
  const slotIndex = pendingTransition.asyncActions.findIndex((s) => s.id === workflowActionId);
  if (slotIndex === -1) {
    logApp.warn('[workflow-async-completion] Slot not found in pendingTransition', { workflowInstanceId, workflowActionId });
    return;
  }

  if (pendingTransition.event === 'event_bypass' && pendingTransition.asyncActions[slotIndex].status !== 'pending') return;

  pendingTransition.asyncActions[slotIndex].status = status;

  // A failed-share cleanup record is not a transition: a leftover task reporting back only updates its slot. The
  // instance stays in error, with no state projection, history entry or replayed action, until an admin clears it.
  if (pendingTransition.event === WORKFLOW_CLEANUP_EVENT) {
    await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
      { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
    ]);
    logApp.warn('[workflow-async-completion] A leftover container share task reported back after a failed transition', { workflowInstanceId, workflowActionId, status });
    return;
  }

  const allDone = pendingTransition.asyncActions.every((s) => s.status !== 'pending');
  const anyFailed = pendingTransition.asyncActions.some((s) => s.status === 'failed');

  if (!allDone) {
    // Some tasks still running — persist the updated slot and wait
    await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
      { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
    ]);
    return;
  }

  if (anyFailed) {
    // At least one async task failed — surface the error, keep state unchanged.
    // A request access share revokes the grants it added directly: a retry grants them again.
    let failureError = error ?? 'One or more async workflow actions failed';
    if (pendingTransition.requestAccessDirectGrants?.length) {
      const remainingGrants = await revokeRequestAccessDirectGrants(executionContext, pendingTransition.requestAccessDirectGrants, pendingTransition.triggeredBy);
      pendingTransition.requestAccessDirectGrants = remainingGrants;
      if (remainingGrants.length > 0) {
        failureError = `${failureError} (the organizations shared directly on ${remainingGrants.length} entities could not be revoked: clearing the pending state retries)`;
      }
    }
    await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
      { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
      { key: 'pendingStatus', value: ['error'] },
      { key: 'pendingError', value: [failureError] },
    ]);
    logApp.warn('[workflow-async-completion] Async actions failed', { workflowInstanceId, error });
    return;
  }

  // All async tasks succeeded — run syncActions (phase 2)
  // Load the full target entity so dynamic resolvers (AUTHOR, CREATORS, etc.) have the data they need.
  // Fall back to a minimal stub if the load fails (e.g. entity deleted during the async window or transient DB error).
  const fullEntity = await storeLoadById<any>(executionContext, executionUser, instanceEntity.entity_id, 'Basic-Object')
    .catch((err) => {
      logApp.warn('[workflow-async-completion] Failed to load full entity, falling back to stub', { entityId: instanceEntity.entity_id, error: err });
      return null;
    });
  // An access request is decided with the rights of the user who fired the transition, never the completion
  // caller's (usually a platform admin): without that user, nothing runs.
  let requestAccessDecider: AuthUser | undefined;
  if (pendingTransition.requestAccessOutcome) {
    requestAccessDecider = await resolveTriggeringUser(executionContext, pendingTransition.triggeredBy);
    if (!requestAccessDecider) {
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        { key: 'pendingStatus', value: ['error'] },
        { key: 'pendingError', value: [`The user who decided this access request (${pendingTransition.triggeredBy}) cannot be resolved: the decision is not applied`] },
      ]);
      logApp.warn('[workflow-async-completion] Request access decider not resolved', { workflowInstanceId, userId: pendingTransition.triggeredBy });
      return;
    }
  }
  // Sharing tasks and the decision record are created as the decider, not as the completion caller.
  const actionContext = requestAccessDecider ? { ...executionContext, user: requestAccessDecider } : executionContext;
  // Actions run as the workflow manager, as in phase 1: whoever reports the async result (worker, connector)
  // must not change what they are allowed to do
  const workflowContext: Context = {
    user: WORKFLOW_MANAGER_USER,
    ...(requestAccessDecider ? { triggeringUser: requestAccessDecider } : {}),
    entity: fullEntity ?? { id: instanceEntity.entity_id },
    context: actionContext,
    runtimeParams: pendingTransition.runtimeParams ?? {},
  };

  if (pendingTransition.event === 'event_bypass') {
    try {
      if (!fullEntity) throw new Error('Entity not found during workflow bypass completion');
      const { createListTask } = await import('../../../domain/backgroundTask-common');
      await runWorkflowBypassActions({
        ...workflowContext,
        __createListTask: createListTask,
        __workflowInstanceId: workflowInstanceId,
        __draftEntityIds: pendingTransition.draftEntityIds ?? [],
      }, pendingTransition);
      if (pendingTransition.asyncActions.length > 0) {
        await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
          { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        ]);
        return;
      }
    } catch (bypassError) {
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        { key: 'pendingStatus', value: ['error'] },
        { key: 'pendingError', value: [bypassError instanceof Error ? bypassError.message : String(bypassError)] },
      ]);
      return;
    }
  }

  for (const actionConfig of pendingTransition.syncActions) {
    const actionFn = ActionRegistry[actionConfig.type];
    if (!actionFn) {
      logApp.error('[workflow-async-completion] Unknown syncAction type', { type: actionConfig.type });
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        { key: 'pendingStatus', value: ['error'] },
        { key: 'pendingError', value: [`Unknown syncAction type: ${actionConfig.type}`] },
      ]);
      return;
    }
    try {
      await actionFn(workflowContext, actionConfig.params);
    } catch (syncError) {
      const syncErrorMsg = syncError instanceof Error ? syncError.message : String(syncError);
      logApp.error('[workflow-async-completion] syncAction failed', { type: actionConfig.type, error: syncErrorMsg });
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        { key: 'pendingStatus', value: ['error'] },
        { key: 'pendingError', value: [`syncAction '${actionConfig.type}' failed: ${syncErrorMsg}`] },
      ]);
      return;
    }
  }

  // Run onEnter actions of the target state (phase 2 equivalent of engine's onEnter block).
  // A terminal transition has no target state to enter.
  const onEnterActions = pendingTransition.completesWorkflow ? [] : pendingTransition.onEnterActions ?? [];
  if (onEnterActions.length > 0) {
    // As in the engine, an onEnter action that opts in to wait for its background tasks suspends the transition again.
    workflowContext.suspendingAsyncSlots = [];
    workflowContext.__workflowInstanceId = workflowInstanceId;
  }
  for (const [index, actionConfig] of onEnterActions.entries()) {
    const actionFn = ActionRegistry[actionConfig.type];
    if (!actionFn) {
      logApp.error('[workflow-async-completion] Unknown onEnter action type', { type: actionConfig.type });
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        { key: 'pendingStatus', value: ['error'] },
        { key: 'pendingError', value: [`Unknown onEnter action type: ${actionConfig.type}`] },
      ]);
      return;
    }
    try {
      await actionFn(workflowContext, actionConfig.params);
    } catch (onEnterError) {
      const onEnterErrorMsg = onEnterError instanceof Error ? onEnterError.message : String(onEnterError);
      logApp.error('[workflow-async-completion] onEnter action failed', { type: actionConfig.type, error: onEnterErrorMsg });
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
        { key: 'pendingStatus', value: ['error'] },
        { key: 'pendingError', value: [`onEnter action '${actionConfig.type}' failed: ${onEnterErrorMsg}`] },
      ]);
      return;
    }
    const newSlots = workflowContext.suspendingAsyncSlots ?? [];
    if (newSlots.length > 0) {
      // The transition actions and the onEnter actions up to this one ran: only the remaining ones wait for the new tasks.
      pendingTransition.syncActions = [];
      pendingTransition.onEnterActions = onEnterActions.slice(index + 1);
      pendingTransition.asyncActions = newSlots.map(({ id, workId, type, taskId }) => ({ id, workId, type, status: 'pending' as const, ...(taskId ? { taskId } : {}) }));
      if (workflowContext.requestAccessDirectGrants?.length) {
        pendingTransition.requestAccessDirectGrants = mergeRequestAccessDirectGrants(pendingTransition.requestAccessDirectGrants, workflowContext.requestAccessDirectGrants);
      }
      await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
        { key: 'pendingTransition', value: [JSON.stringify(pendingTransition)] },
      ]);
      return;
    }
  }

  // All phases complete — advance state and clear pending
  const history = appendWorkflowHistoryEntry(parseWorkflowHistory(instanceEntity), {
    state: pendingTransition.toState,
    user_id: pendingTransition.triggeredBy,
    timestamp: new Date().toISOString(),
    event: pendingTransition.event,
    completedAt: new Date().toISOString(),
    ...(pendingTransition.completesWorkflow ? { completed: true } : {}),
    ...(pendingTransition.comment ? { comment: pendingTransition.comment } : {}),
    ...(pendingTransition.closingReason ? { closing_reason: pendingTransition.closingReason } : {}),
  });

  await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
    { key: 'currentState', value: [pendingTransition.toState] },
    { key: 'history', value: [JSON.stringify(history)] },
    { key: 'pendingStatus', value: [null] },
    { key: 'pendingError', value: [null] },
    { key: 'pendingTransition', value: [null] },
    ...(pendingTransition.completesWorkflow ? [{ key: 'completed', value: [true] }] : []),
  ]);

  // Keep the legacy `x_opencti_workflow_id` in sync with the completed state.
  // `projectWorkflowState` never throws (best-effort, logs and skips on failure).
  let projected = false;
  if (fullEntity) {
    const scope = resolveProjectionScope(instanceEntity.scope);
    projected = await projectWorkflowState(executionContext, executionUser, fullEntity, pendingTransition.toState, scope, pendingTransition.closingReason);
  } else {
    logApp.warn('[workflow-async-completion] Skipping status projection: entity could not be loaded', { entityId: instanceEntity.entity_id });
  }
  if (!projected && isClosingReasonLost(pendingTransition.closingReason, fullEntity)) {
    await updateAttribute(executionContext, executionUser, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE, [
      { key: 'pendingError', value: [closingReasonNotWrittenError(pendingTransition.closingReason ?? null)] },
    ]);
  }

  if (pendingTransition.requestAccessOutcome && requestAccessDecider && fullEntity) {
    // Flags the instance when the decision cannot be recorded, as the synchronous path does
    const { recordRequestAccessDecision } = await import('./workflow-request-access');
    await recordRequestAccessDecision(actionContext, requestAccessDecider, fullEntity, pendingTransition.requestAccessOutcome, workflowInstanceId);
  } else if (pendingTransition.requestAccessStatus && fullEntity) {
    const { mirrorRequestAccessStatus } = await import('./workflow-request-access');
    await mirrorRequestAccessStatus(executionContext, executionUser, instanceEntity.entity_id, pendingTransition.requestAccessStatus);
  }

  logApp.info('[workflow-async-completion] Transition completed', {
    workflowInstanceId,
    toState: pendingTransition.toState,
    event: pendingTransition.event,
  });
};

export const reportWorkflowAsyncActionResult = async (
  context: AuthContext,
  user: AuthUser,
  workflowInstanceId: string,
  workflowActionId: string,
  status: 'success' | 'failed',
  error?: string,
): Promise<void> => {
  // Any non-'pending' value would mark the slot as done, so only accept the two terminal statuses.
  if (status !== 'success' && status !== 'failed') {
    throw FunctionalError('Invalid workflow async action status', { status });
  }
  const instance = await storeLoadById<any>(bypassDraftContext(context), { ...user, draft_context: undefined }, workflowInstanceId, ENTITY_TYPE_WORKFLOW_INSTANCE);
  if (!instance) {
    logApp.warn('[workflow-async-completion] WorkflowInstance not found', { workflowInstanceId });
    return;
  }
  // Unbounded retries on purpose: the background task can finish while the initiating mutation still
  // holds this lock (before its async slots are registered). A bounded window would drop the callback
  // and leave the instance pending forever. A dead holder's lock still expires after max_ttl.
  const lock = await lockResources([`workflow-mutation-${instance.entity_id}`], { retryCount: -1 });
  try {
    await completeWorkflowAsyncActionResult(context, user, workflowInstanceId, workflowActionId, status, error);
  } finally {
    await lock.unlock();
  }
};
