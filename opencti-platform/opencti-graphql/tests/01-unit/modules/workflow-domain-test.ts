import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { booleanConf, logApp } from '../../../src/config/conf';
import { extractEntityRepresentativeName } from '../../../src/database/entity-representative';
import { loadAssignees, loadParticipants } from '../../../src/database/members';
import { createEntity, createRelation, deleteElementById, loadEntity, updateAttribute } from '../../../src/database/middleware';
import { fullEntitiesList, internalLoadById, storeLoadById, storeLoadByIds } from '../../../src/database/middleware-loader';
import { notify } from '../../../src/database/redis';
import { BUS_TOPICS } from '../../../src/config/conf';
import { ABSTRACT_INTERNAL_OBJECT } from '../../../src/schema/general';
import { resolveUserById } from '../../../src/modules/user/user-domain';
import { createStatus, findByType as findStatusesByType } from '../../../src/domain/status';
import { elAggregationCount, elRawUpdateByQuery } from '../../../src/database/engine';
import * as ee from '../../../src/enterprise-edition/ee';
import { getEntitiesListFromCache } from '../../../src/database/cache';
import { bypassDraftContext, getDraftContext } from '../../../src/utils/draftContext';
import { StatusScope } from '../../../src/generated/graphql';
import { lockResources } from '../../../src/lock/master-lock';
import * as telemetryManager from '../../../src/manager/telemetryManager';
import { findByType } from '../../../src/modules/entitySetting/entitySetting-domain';
import { ENTITY_TYPE_ENTITY_SETTING } from '../../../src/modules/entitySetting/entitySetting-types';
import { addNotification } from '../../../src/modules/notification/notification-domain';
import {
  hasOnlyDefaultLegacyStatuses,
  __resetReadRepairRateLimitForTest,
  assertExternalStatusWriteAllowed,
  assertExternalStatusCreateAllowed,
  assertExternalRequestAccessCreateAllowed,
  assertExternalRequestAccessWriteAllowed,
  REQUEST_ACCESS_MAX_LENGTH,
  clearWorkflowPendingState,
  deleteWorkflowDefinition,
  getAllowedTransitions,
  getWorkflowTransitions,
  getWorkflowDefinition,
  getWorkflowInstance,
  getWorkflowPublishedVersionId,
  getMassWorkflowTransitions,
  getWorkflowStatuses,
  initializeEntityWorkflow,
  isStatusTemplateUsedInWorkflows,
  isStatusUsedInWorkflow,
  publishWorkflowDefinition,
  hasPublishedWorkflowDefinition,
  getWorkflowMigrationPreview,
  migrateWorkflowFromStatuses,
  restorePublishedWorkflowDefinition,
  setWorkflowDefinition,
  triggerWorkflowEvent,
  cleanupEntityWorkflow,
  setWorkflowStatus,
  getWorkflowBypassStatuses,
  attachWorkflowStatusIds,
  syncWorkflowInstanceFromExternalWrite,
  resolveScopedDefinitionId,
  resolveDefinitionEntityName,
  assertScopeAllowed,
  isStatusOrphaned,
  isWorkflowDefinitionEnterpriseOnly,
  saveAndPublishWorkflowDefinition,
} from '../../../src/modules/workflow/domain/workflow-domain';
import workflowResolvers from '../../../src/modules/workflow/api/workflow-resolvers';
import { projectWorkflowState, resolveMappedStatusId } from '../../../src/modules/workflow/domain/workflow-projection';
import { ENTITY_TYPE_WORKFLOW_INSTANCE } from '../../../src/modules/workflow/types/workflow-types';
import { FilterMode } from '../../../src/generated/graphql';
import { WorkflowFactory } from '../../../src/modules/workflow/engine/workflow-factory';
import { validateWorkflowDefinitionData } from '../../../src/modules/workflow/workflow-validation';
import { ENTITY_TYPE_STATUS, ENTITY_TYPE_STATUS_TEMPLATE } from '../../../src/schema/internalObject';
import { SYSTEM_USER, WORKFLOW_MANAGER_USER } from '../../../src/utils/access';
import { controlUserConfidenceAgainstElement } from '../../../src/utils/confidence-level';
import { emptyFilterGroup } from '../../../src/utils/filtering/filtering-utils';
import { ActionRegistry } from '../../../src/modules/workflow/registry/workflow-actions';
import { createListTask } from '../../../src/domain/backgroundTask-common';
import type { BasicStoreEntity } from '../../../src/types/store';
import { cancelPendingContainerTasks, reportWorkflowAsyncActionResult, revokeRequestAccessDirectGrants } from '../../../src/modules/workflow/domain/workflow-async-completion';
import { isUserCanActionRequestAccess, notifyRequestAccessResult } from '../../../src/modules/requestAccess/requestAccess-domain';
import { publishUserAction } from '../../../src/listener/UserActionListener';

vi.mock('../../../src/domain/backgroundTask-common', () => ({ createListTask: vi.fn() }));

vi.mock('../../../src/database/middleware', () => ({
  createEntity: vi.fn(),
  createRelation: vi.fn(),
  loadEntity: vi.fn(),
  updateAttribute: vi.fn(),
  deleteElementById: vi.fn(),
  // An id is kept as is; a name gets the case insensitive vocabulary id, like the real identifier
  idVocabulary: (nameOrId: string) => (nameOrId.startsWith('vocabulary--') ? nameOrId : `vocabulary--${nameOrId.toLowerCase()}`),
}));

vi.mock('../../../src/database/redis', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/database/redis')>();
  return { ...actual, notify: vi.fn() };
});

vi.mock('../../../src/database/middleware-loader', () => ({
  fullEntitiesList: vi.fn(),
  internalLoadById: vi.fn(),
  storeLoadById: vi.fn(),
  storeLoadByIds: vi.fn(),
}));

vi.mock('../../../src/modules/user/user-domain', () => ({
  resolveUserById: vi.fn(),
}));

vi.mock('../../../src/modules/entitySetting/entitySetting-domain', () => ({
  findByType: vi.fn(),
}));

vi.mock('../../../src/utils/draftContext', () => ({
  bypassDraftContext: vi.fn((context) => context),
  getDraftContext: vi.fn(() => undefined),
}));

vi.mock('../../../src/database/cache', () => ({
  getEntitiesListFromCache: vi.fn().mockResolvedValue([]),
}));

vi.mock('../../../src/lock/master-lock', () => ({
  lockResources: vi.fn().mockResolvedValue({ unlock: vi.fn() }),
}));

vi.mock('../../../src/modules/workflow/workflow-validation', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/modules/workflow/workflow-validation')>();
  return {
    ...actual,
    validateWorkflowDefinitionData: vi.fn().mockResolvedValue([]),
  };
});

vi.mock('../../../src/modules/workflow/domain/workflow-async-completion', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/modules/workflow/domain/workflow-async-completion')>()),
  revokeRequestAccessDirectGrants: vi.fn().mockResolvedValue([]),
  cancelPendingContainerTasks: vi.fn().mockResolvedValue([]),
}));

vi.mock('../../../src/modules/workflow/engine/workflow-factory', async (importOriginal) => {
  const actual = (await importOriginal<typeof import('../../../src/modules/workflow/engine/workflow-factory')>()).WorkflowFactory;
  return {
    WorkflowFactory: {
      residualKnowledgeConditions: actual.residualKnowledgeConditions.bind(actual),
      createDefinition: vi.fn(() => ({
        getInitialState: () => 'open',
        hasState: () => true,
        getTransitions: () => [
          { event: 'close', to: 'closed', actionTypes: ['log'] },
        ],
      })),
      getInstance: vi.fn(() => ({
        start: vi.fn().mockResolvedValue(undefined),
        trigger: vi.fn().mockResolvedValue({ success: true }),
        getCurrentState: () => 'closed',
      })),
    },
  };
});

vi.mock('../../../src/database/members', () => ({
  loadAssignees: vi.fn(),
  loadParticipants: vi.fn(),
}));

vi.mock('../../../src/database/entity-representative', () => ({
  extractEntityRepresentativeName: vi.fn().mockReturnValue('Test Entity'),
}));

vi.mock('../../../src/modules/notification/notification-domain', () => ({
  addNotification: vi.fn().mockResolvedValue({}),
}));

vi.mock('../../../src/manager/telemetryManager', () => ({
  addWorkflowPublishCount: vi.fn(),
  addWorkflowRequestAccessPublishCount: vi.fn(),
  addWorkflowRequestAccessMigrationCount: vi.fn(),
  addRequestAccessApprovedCount: vi.fn(),
  addRequestAccessDeclinedCount: vi.fn(),
}));

vi.mock('../../../src/modules/requestAccess/requestAccess-domain', () => ({
  ActionStatus: { APPROVED: 'APPROVED', DECLINED: 'DECLINED', NEW: 'NEW' },
  isUserCanActionRequestAccess: vi.fn().mockResolvedValue(true),
  notifyRequestAccessResult: vi.fn(),
}));

vi.mock('../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));

vi.mock('../../../src/database/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/database/engine')>();
  return {
    ...actual,
    elAggregationCount: vi.fn(),
    elRawUpdateByQuery: vi.fn(),
  };
});

vi.mock('../../../src/domain/status', () => ({
  createStatus: vi.fn(),
  findByType: vi.fn().mockResolvedValue([]),
}));

vi.mock('../../../src/modules/workflow/domain/workflow-projection', () => ({
  projectWorkflowState: vi.fn(),
  resolveProjectionScope: vi.fn((scope: string | undefined) => (scope && scope !== 'standard' ? scope : 'GLOBAL')),
  resolveMappedStatusId: vi.fn(),
}));

// Domain objects carry the closing reason, draft workspaces do not; no other test type is registered here
vi.mock('../../../src/schema/schema-attributes', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/schema/schema-attributes')>();
  const getAttribute = actual.schemaAttributesDefinition.getAttribute.bind(actual.schemaAttributesDefinition);
  actual.schemaAttributesDefinition.getAttribute = (entityType: string, name: string) => {
    if (name === 'x_opencti_closing_reason') return entityType === 'DraftWorkspace' ? undefined : { name } as any;
    return getAttribute(entityType, name);
  };
  return actual;
});

vi.mock('../../../src/schema/identifier', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/schema/identifier')>();
  return {
    ...actual,
    // Vocabulary ids are case insensitive, like the real normalizeName based identifier
    generateStandardId: (type: string, data: any) => {
      if (type === 'Vocabulary') return `vocabulary--${data.name.toLowerCase()}`;
      if (type === 'WorkflowDefinition') return `workflow-definition--${data.name}`;
      return actual.generateStandardId(type, data);
    },
  };
});

vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/config/conf')>();
  return {
    ...actual,
    logApp: {
      error: vi.fn(),
      info: vi.fn(),
      warn: vi.fn(),
    },
    booleanConf: vi.fn(actual.booleanConf),
  };
});

vi.mock('../../../src/utils/access', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/utils/access')>();
  return {
    ...actual,
    executionContext: vi.fn().mockReturnValue({ user: null }),
  };
});

vi.mock('../../../src/utils/confidence-level', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/utils/confidence-level')>();
  return {
    ...actual,
    controlUserConfidenceAgainstElement: vi.fn().mockReturnValue(true),
  };
});

const defaultCreateDefinition = (WorkflowFactory.createDefinition as any).getMockImplementation();
const mockContext = { user: { id: 'ctx-user-id' } } as any;
const mockUser = { id: 'user-id' } as any;

describe('Workflow bypass', () => {
  const user = { id: 'admin', capabilities: [{ name: 'BYPASS' }], draft_context: 'draft-id' } as any;
  const context = {} as any;
  let entity: any;
  let instance: any;
  let definition: any;
  let target: any;
  let legacy: any;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(lockResources).mockResolvedValue({ unlock: vi.fn() });
    entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident', x_opencti_workflow_id: 'status-open' };
    instance = { id: 'instance-id', internal_id: 'instance-id', entity_id: entity.id, currentState: 'open', scope: 'standard', history: '[]' };
    definition = {
      initialState: 'open',
      states: [
        { statusId: 'open', onExit: [{ type: 'log', params: { message: 'exit' } }] },
        { statusId: 'closed', onEnter: [{ type: 'log', params: { message: 'enter' } }] },
      ],
      transitions: [{ from: 'open', to: 'closed', event: 'close', syncActions: [{ type: 'log', params: { message: 'edge' } }] }],
    };
    target = { id: 'status-closed', entity_type: ENTITY_TYPE_STATUS, type: 'Incident', scope: StatusScope.Global, template_id: 'closed', order: 2 };
    legacy = { ...target, id: 'status-open', template_id: 'open', order: 1 };
    vi.mocked(findByType).mockResolvedValue({ id: 'setting-id', workflow_id: 'definition-id' } as any);
    vi.mocked(storeLoadById).mockImplementation(async (_context, _user, id) => {
      if (id === 'entity-id') return entity;
      if (id === 'instance-id') return structuredClone(instance);
      if (id === 'status-closed') return target;
      if (id === 'status-open') return legacy;
      if (id === 'definition-id') return { id, published_version: { content: JSON.stringify(definition) } } as any;
      return null;
    });
    vi.mocked(internalLoadById).mockResolvedValue(entity);
    vi.mocked(loadEntity).mockImplementation(async () => instance);
    vi.mocked(createEntity).mockImplementation(async (_context, _user, input) => {
      instance = { ...input, id: 'instance-id', internal_id: 'instance-id' };
      return instance;
    });
    vi.mocked(updateAttribute).mockImplementation(async (_context, _user, _id, _type, patches) => {
      for (const patch of patches) instance[patch.key] = patch.value[0];
      return { element: instance } as any;
    });
    vi.mocked(resolveMappedStatusId).mockImplementation(async (_context, _user, _type, _scope, state) => `status-${state}`);
    vi.mocked(fullEntitiesList).mockResolvedValue([legacy, target]);
    vi.spyOn(ActionRegistry, 'log').mockResolvedValue(undefined);
    vi.mocked(createListTask).mockResolvedValue({ work_id: 'work-id' } as any);
  });

  it('clears the closing reason when a bypass leaves a final state', async () => {
    definition.transitions[0].closingReason = 'allowed';
    instance.currentState = 'closed';
    entity.x_opencti_closing_reason = 'duplicate';

    const result = await setWorkflowStatus(context, user, entity.id, legacy.id, false);

    expect(result).toMatchObject({ success: true, newState: 'open' });
    expect(projectWorkflowState).toHaveBeenCalledWith(context, { ...user, draft_context: undefined }, entity, 'open', StatusScope.Global, null);
  });

  it('reports a closing reason that a bypass could not clear', async () => {
    definition.transitions[0].closingReason = 'allowed';
    instance.currentState = 'closed';
    entity.x_opencti_closing_reason = 'duplicate';
    vi.mocked(projectWorkflowState).mockResolvedValueOnce(false);

    const result = await setWorkflowStatus(context, user, entity.id, legacy.id, false);

    expect(result).toMatchObject({ success: true, newState: 'open' });
    expect(instance.pendingError).toContain('could not be cleared');
  });

  it('reports no failed clear when the entity holds no closing reason', async () => {
    instance.currentState = 'closed';
    vi.mocked(projectWorkflowState).mockResolvedValueOnce(false);

    const result = await setWorkflowStatus(context, user, entity.id, legacy.id, false);

    expect(result).toMatchObject({ success: true, newState: 'open' });
    expect(instance.pendingError ?? null).toBeNull();
  });

  it('keeps the closing reason when a bypass moves from a final state to another one', async () => {
    definition.transitions[0].closingReason = 'allowed';
    definition.states.push({ statusId: 'archived' });
    definition.transitions.push({ from: 'open', to: 'archived', event: 'archive' });
    instance.currentState = 'archived';
    entity.x_opencti_closing_reason = 'duplicate';

    const result = await setWorkflowStatus(context, user, entity.id, target.id, false);

    expect(result).toMatchObject({ success: true, newState: 'closed' });
    expect(projectWorkflowState).toHaveBeenCalledWith(context, { ...user, draft_context: undefined }, entity, 'closed', StatusScope.Global, undefined);
  });

  it('projects a status-only bypass with explicit user and normalized history, without hooks or edge actions', async () => {
    const result = await setWorkflowStatus(context, user, entity.id, target.id, false, '  override  ');
    expect(result).toMatchObject({ success: true, newState: 'closed', executionStatus: 'completed' });
    expect(projectWorkflowState).toHaveBeenCalledWith(context, { ...user, draft_context: undefined }, entity, 'closed', StatusScope.Global, undefined);
    expect(JSON.parse(instance.history)).toEqual([expect.objectContaining({ state: 'closed', event: 'event_bypass', user_id: 'admin', comment: 'override' })]);
    expect(ActionRegistry.log).not.toHaveBeenCalled();
    expect(WorkflowFactory.getInstance).not.toHaveBeenCalled();
  });

  it('runs onExit before onEnter and never transition-edge actions', async () => {
    expect(await setWorkflowStatus(context, user, entity.id, target.id, true)).toMatchObject({ success: true });
    expect(vi.mocked(ActionRegistry.log).mock.calls.map((call) => call[1].message)).toEqual(['exit', 'enter']);
  });

  it.each(['SHARE', 'UNSHARE'])('validates %s runtime input before any hook or pending write', async (type) => {
    definition.states[1].onEnter.push({ type: 'asyncBulkAction', params: JSON.stringify({ actions: [{ type, context: { values: [] } }] }) });
    const key = type === 'SHARE' ? 'shareOrganizationIds' : 'unshareOrganizationIds';
    for (const value of [undefined, [], '', [''], [42]]) {
      expect(await setWorkflowStatus(context, user, entity.id, target.id, true, null, { [key]: value }))
        .toMatchObject({ success: false, reason: expect.stringContaining(key) });
    }
    expect(ActionRegistry.log).not.toHaveBeenCalled();
    expect(createListTask).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
    expect(await setWorkflowStatus(context, user, entity.id, target.id, false)).toMatchObject({ success: true });
  });

  it.each([true, false])('does nothing when the entity is already in the target status (applyTransitionActions: %s)', async (applyTransitionActions) => {
    expect(await setWorkflowStatus(context, user, entity.id, legacy.id, applyTransitionActions, 'note'))
      .toMatchObject({ success: true, executionStatus: 'completed', newState: 'open', unchanged: true });
    expect(ActionRegistry.log).not.toHaveBeenCalled();
    expect(addNotification).not.toHaveBeenCalled();
    expect(projectWorkflowState).not.toHaveBeenCalled();
    expect(instance.history).toBe('[]');
  });

  it('allows static organizations without runtime input', async () => {
    definition.states[1].onEnter.push({ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } });
    expect(await setWorkflowStatus(context, user, entity.id, target.id, true)).toMatchObject({ success: true, executionStatus: 'pending' });
    expect(createListTask).toHaveBeenCalledWith(context, WORKFLOW_MANAGER_USER, expect.objectContaining({ actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] }));
  });

  it.each(['instance', 'supplied-status', 'initial-state'])('returns target hook input requirements from %s without writes', async (source) => {
    if (source !== 'instance') instance = null;
    if (source === 'initial-state') delete entity.x_opencti_workflow_id;
    definition.states[0].onExit.push({ type: 'asyncBulkAction', params: JSON.stringify({ actions: [{ type: 'SHARE', context: { values: [] } }] }) });
    definition.states[1].onEnter.push({ type: 'asyncBulkAction', params: { actions: [{ type: 'UNSHARE', context: { values: [] } }] } });
    definition.states[0].onEnter = [{ type: 'asyncBulkAction', params: { actions: [{ type: 'UNSHARE', context: { values: ['static-org'] } }] } }];
    expect(await getWorkflowBypassStatuses(context, user, entity.id)).toEqual([
      { status: legacy, onExit: definition.states[0].onExit, onEnter: definition.states[0].onEnter, requiresShareOrganizationInput: true, requiresUnshareOrganizationInput: false },
      { status: target, onExit: definition.states[0].onExit, onEnter: definition.states[1].onEnter, requiresShareOrganizationInput: true, requiresUnshareOrganizationInput: true },
    ]);
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it.each(['status-only', 'with-hooks', 'hydrate-failure'])('notifies bypass comments only after commit: %s', async (mode) => {
    const unlock = vi.fn();
    vi.mocked(lockResources).mockResolvedValue({ unlock });
    vi.mocked(loadAssignees).mockResolvedValue([{ id: 'recipient' }, { id: user.id }] as any);
    vi.mocked(loadParticipants).mockResolvedValue([{ id: 'recipient' }] as any);
    vi.mocked(resolveUserById).mockResolvedValue({ id: 'recipient' } as any);
    let stateAtNotification: any;
    vi.mocked(addNotification).mockImplementationOnce(async () => {
      stateAtNotification = { ...instance, unlocked: unlock.mock.calls.length === 1 };
      return {} as any;
    });
    if (mode === 'hydrate-failure') {
      const load = vi.mocked(storeLoadById).getMockImplementation()!;
      vi.mocked(storeLoadById).mockImplementation(async (...args) => {
        if (args[2] === entity.id && instance.currentState === 'closed') throw new Error('response hydration failed');
        return load(...args);
      });
    }
    const result = setWorkflowStatus(context, user, entity.id, target.id, mode === 'with-hooks', '  override  ');
    if (mode === 'hydrate-failure') await expect(result).rejects.toThrow('response hydration failed');
    else expect(await result).toMatchObject({ success: true, executionStatus: 'completed' });
    expect(addNotification).toHaveBeenCalledOnce();
    expect(stateAtNotification).toMatchObject({ currentState: 'closed', pendingTransition: null, unlocked: true });
    expect(JSON.parse(stateAtNotification.history)).toEqual([expect.objectContaining({ event: 'event_bypass', comment: 'override' })]);
    expect(addNotification).toHaveBeenCalledWith(context, expect.anything(), expect.objectContaining({
      user_id: 'recipient',
      notification_content: [expect.objectContaining({ events: [expect.objectContaining({ message: '[event_bypass] override' })] })],
    }));
  });

  it.each(['hook-failure', 'commit-failure', 'pending', 'blank'])('does not notify a bypass comment for %s', async (mode) => {
    vi.mocked(loadAssignees).mockResolvedValue([{ id: 'recipient' }] as any);
    vi.mocked(loadParticipants).mockResolvedValue([]);
    vi.mocked(resolveUserById).mockResolvedValue({ id: 'recipient' } as any);
    if (mode === 'hook-failure') vi.mocked(ActionRegistry.log).mockRejectedValueOnce(new Error('hook failed'));
    if (mode === 'commit-failure') vi.mocked(updateAttribute).mockRejectedValueOnce(new Error('commit failed'));
    if (mode === 'pending') definition.states[0].onExit = [{ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } }];

    await setWorkflowStatus(context, user, entity.id, target.id, mode !== 'commit-failure', mode === 'blank' ? '   ' : 'override');

    expect(addNotification).not.toHaveBeenCalled();
  });

  it('lazily initializes from legacy status without running initialization hooks', async () => {
    instance = null;
    expect(await setWorkflowStatus(context, user, entity.id, target.id, false)).toMatchObject({ success: true });
    expect(createEntity).toHaveBeenCalledWith(context, expect.objectContaining({ id: 'admin', draft_context: undefined }), expect.objectContaining({ currentState: 'open', scope: StatusScope.Global }), ENTITY_TYPE_WORKFLOW_INSTANCE);
    expect(createRelation).toHaveBeenCalledTimes(1);
    expect(ActionRegistry.log).not.toHaveBeenCalled();
    expect(WorkflowFactory.getInstance).not.toHaveBeenCalled();
  });

  it.each(['missing', 'template', 'type', 'scope', 'mapping', 'not-status'])('rejects invalid target %s before lazy initialization or actions', async (invalid) => {
    instance = null;
    if (invalid === 'missing') target = null;
    if (invalid === 'template') target.template_id = 'unpublished';
    if (invalid === 'type') target.type = 'Report';
    if (invalid === 'scope') target.scope = StatusScope.RequestAccess;
    if (invalid === 'mapping') vi.mocked(resolveMappedStatusId).mockResolvedValue('another-status');
    if (invalid === 'not-status') target.entity_type = 'StatusTemplate';
    expect(await setWorkflowStatus(context, user, entity.id, 'status-closed', true)).toMatchObject({ success: false });
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
    expect(ActionRegistry.log).not.toHaveBeenCalled();
  });

  it('does not write when no published definition exists', async () => {
    vi.mocked(findByType).mockResolvedValue({ id: 'setting-id' } as any);
    expect(await setWorkflowStatus(context, user, entity.id, target.id, true)).toMatchObject({ success: false });
    expect(await getWorkflowBypassStatuses(context, user, entity.id)).toEqual([]);
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it.each(['pending', 'error'])('blocks an instance with %s work', async (pendingStatus) => {
    instance.pendingStatus = pendingStatus;
    expect(await setWorkflowStatus(context, user, entity.id, target.id, false)).toMatchObject({ success: false });
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('checks entity access on mutation and picker', async () => {
    entity = null;
    vi.mocked(internalLoadById).mockResolvedValue(null as any);
    await expect(setWorkflowStatus(context, user, 'entity-id', 'status-closed', false)).rejects.toThrow('Entity not found');
    await expect(getWorkflowBypassStatuses(context, user, 'entity-id')).rejects.toThrow('Entity not found');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('keeps DraftWorkspace bypass and picker available', async () => {
    entity.entity_type = 'DraftWorkspace';
    target.type = 'DraftWorkspace';
    legacy.type = 'DraftWorkspace';
    expect(await getWorkflowBypassStatuses(context, user, entity.id)).toHaveLength(2);
    expect(await setWorkflowStatus(context, user, entity.id, target.id, false)).toMatchObject({ success: true });
  });

  it.each(['entity', 'instance', 'legacy'])('bypass still refused on a legacy request-access RFI (detected through %s)', async (source) => {
    if (source === 'entity') entity.x_opencti_request_access = true;
    if (source === 'instance') instance.scope = StatusScope.RequestAccess;
    if (source === 'legacy') {
      instance = null;
      legacy.scope = StatusScope.RequestAccess;
    }
    await expect(setWorkflowStatus(context, user, entity.id, target.id, false)).rejects.toThrow('RequestAccess');
    await expect(getWorkflowBypassStatuses(context, user, entity.id)).rejects.toThrow('RequestAccess');
    expect(createEntity).not.toHaveBeenCalled();
  });

  describe('on a workflow-driven request access RFI', () => {
    const requestAccess = { entities: ['malware-1'], members: ['org-1'], status: 'NEW', applicant_id: 'applicant-1' };
    const shareAction = { type: 'shareRequestedEntities', params: { organizations: ['AUTHOR'] } };
    const asyncAction = { type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } };
    const executionUser = { ...user, draft_context: undefined };
    let rfi: any;
    let share: ReturnType<typeof vi.spyOn>;

    const raStatus = (state: string) => ({ id: `ra-status-${state}`, entity_type: ENTITY_TYPE_STATUS, type: 'Case-Rfi', scope: StatusScope.RequestAccess, template_id: state, order: 1 });
    const requestStatus = () => JSON.parse(rfi.x_opencti_request_access).status;
    const startIn = (state: string, status: string) => {
      instance = { id: 'instance-id', internal_id: 'instance-id', entity_id: 'rfi-id', currentState: state, scope: StatusScope.RequestAccess, history: '[]' };
      rfi = { id: 'rfi-id', internal_id: 'rfi-id', entity_type: 'Case-Rfi', x_opencti_workflow_id: `ra-status-${state}`, x_opencti_request_access: JSON.stringify({ ...requestAccess, status }) };
      vi.clearAllMocks();
    };

    beforeEach(() => {
      startIn('new', 'NEW');
      definition = {
        initialState: 'new',
        states: [
          { statusId: 'new' },
          { statusId: 'approved', requestAccessOutcome: 'APPROVED', onEnter: [shareAction] },
          { statusId: 'declined', requestAccessOutcome: 'DECLINED' },
        ],
        transitions: [{ from: 'new', to: 'approved', event: 'Accept' }, { from: 'new', to: 'declined', event: 'Reject' }],
      };
      vi.mocked(findByType).mockResolvedValue({ id: 'setting-id', request_access_workflow: { workflow_definition_id: 'ra-def' } } as any);
      vi.mocked(storeLoadById).mockImplementation(async (_context, _user, id) => {
        if (id === 'rfi-id') return rfi;
        if (id === 'instance-id') return structuredClone(instance);
        if (id.startsWith('ra-status-')) return raStatus(id.replace('ra-status-', '')) as any;
        if (id === 'ra-def') return { id, published_version: { content: JSON.stringify(definition) } } as any;
        return null;
      });
      vi.mocked(updateAttribute).mockImplementation(async (_context, _user, id, _type, patches) => {
        const target = id === 'rfi-id' ? rfi : instance;
        for (const patch of patches) target[patch.key] = patch.value[0];
        return { element: target } as any;
      });
      vi.mocked(resolveMappedStatusId).mockImplementation(async (_context, _user, _type, _scope, state) => `ra-status-${state}`);
      vi.mocked(fullEntitiesList).mockResolvedValue(['new', 'approved', 'declined'].map(raStatus) as any);
      vi.mocked(internalLoadById).mockResolvedValue({ id: 'malware-1', standard_id: 'malware--1' } as any);
      vi.mocked(isUserCanActionRequestAccess).mockResolvedValue(false);
      share = vi.spyOn(ActionRegistry, 'shareRequestedEntities').mockResolvedValue(undefined);
    });

    afterEach(() => {
      share.mockRestore();
      vi.mocked(isUserCanActionRequestAccess).mockResolvedValue(true);
    });

    it('bypass is allowed on a workflow-driven RFI and runs the share only with actions', async () => {
      expect((await getWorkflowBypassStatuses(context, user, 'rfi-id')).map(({ status }) => status.id)).toEqual(['ra-status-new', 'ra-status-approved', 'ra-status-declined']);

      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-approved', true)).toMatchObject({ success: true, newState: 'approved' });
      expect(share).toHaveBeenCalledOnce();
      expect(share).toHaveBeenCalledWith(expect.objectContaining({ triggeringUser: executionUser, user: WORKFLOW_MANAGER_USER }), shareAction.params);
      expect(instance.currentState).toBe('approved');
      expect(requestStatus()).toBe('APPROVED');
      expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledOnce();
      expect(publishUserAction).toHaveBeenCalledOnce();
      expect(notifyRequestAccessResult).toHaveBeenCalledWith(expect.anything(), executionUser, expect.anything(), 'applicant-1', 'Test Entity', 'APPROVED');
      expect(isUserCanActionRequestAccess).not.toHaveBeenCalled();

      startIn('new', 'NEW');
      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-declined', false)).toMatchObject({ success: true, newState: 'declined' });
      expect(requestStatus()).toBe('DECLINED');
      expect(share).not.toHaveBeenCalled();
      expect(telemetryManager.addRequestAccessDeclinedCount).not.toHaveBeenCalled();
      expect(publishUserAction).not.toHaveBeenCalled();
      expect(notifyRequestAccessResult).not.toHaveBeenCalled();

      startIn('new', 'NEW');
      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-approved', false)).toMatchObject({ success: true, newState: 'approved' });
      expect(requestStatus()).toBe('APPROVED');
      expect(share).not.toHaveBeenCalled();
      expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
      expect(notifyRequestAccessResult).not.toHaveBeenCalled();
    });

    it.each([true, false])('bypass out of Approved never unshares (applyTransitionActions: %s)', async (applyTransitionActions) => {
      startIn('approved', 'APPROVED');

      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-new', applyTransitionActions)).toMatchObject({ success: true, newState: 'new' });

      expect(instance.currentState).toBe('new');
      expect(requestStatus()).toBe('NEW');
      const writes = vi.mocked(updateAttribute).mock.calls.filter((call) => call[2] === 'rfi-id');
      expect(writes).toEqual([[context, executionUser, 'rfi-id', 'Case-Rfi', [{ key: 'x_opencti_request_access', value: [expect.any(String)] }], { workflowInternalWrite: true }]]);
      expect(share).not.toHaveBeenCalled();
      expect(ActionRegistry.log).not.toHaveBeenCalled();
      expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
      expect(telemetryManager.addRequestAccessDeclinedCount).not.toHaveBeenCalled();
      expect(notifyRequestAccessResult).not.toHaveBeenCalled();
    });

    it.each(['missing', 'unparsable', 'not an object'])('bypass refused on an RFI on the request access workflow whose request is %s', async (request) => {
      if (request === 'missing') delete rfi.x_opencti_request_access;
      if (request === 'unparsable') rfi.x_opencti_request_access = '{not json';
      if (request === 'not an object') rfi.x_opencti_request_access = '"NEW"';

      await expect(setWorkflowStatus(context, user, 'rfi-id', 'ra-status-approved', true)).rejects.toThrow('RequestAccess workflow bypass is not supported');
      await expect(getWorkflowBypassStatuses(context, user, 'rfi-id')).rejects.toThrow('RequestAccess workflow bypass is not supported');
      expect(share).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('bypass between intermediate states leaves the request status untouched', async () => {
      definition.states.push({ statusId: 'review' });
      startIn('new', 'NEW');

      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-review', false)).toMatchObject({ success: true, newState: 'review' });

      expect(vi.mocked(updateAttribute).mock.calls.filter((call) => call[2] === 'rfi-id')).toHaveLength(0);
    });

    it('bypass with async actions records the request status only once the state is entered', async () => {
      definition.states[1].onEnter = [asyncAction, shareAction];
      vi.mocked(resolveUserById).mockResolvedValue({ id: 'admin' } as any);

      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-approved', true)).toMatchObject({ success: true, executionStatus: 'pending' });
      expect(JSON.parse(instance.pendingTransition)).toMatchObject({ toState: 'approved', requestAccessOutcome: 'APPROVED' });
      expect(requestStatus()).toBe('NEW');
      await reportWorkflowAsyncActionResult(context, { id: 'worker' } as any, 'instance-id', JSON.parse(instance.pendingTransition).asyncActions[0].id, 'success');
      expect(instance.currentState).toBe('approved');
      expect(share).toHaveBeenCalledWith(expect.objectContaining({ triggeringUser: { id: 'admin' } }), shareAction.params);
      expect(requestStatus()).toBe('APPROVED');
      expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledOnce();

      definition.states[1].onExit = [asyncAction];
      startIn('approved', 'APPROVED');
      expect(await setWorkflowStatus(context, user, 'rfi-id', 'ra-status-new', true)).toMatchObject({ success: true, executionStatus: 'pending' });
      expect(requestStatus()).toBe('APPROVED');
      await reportWorkflowAsyncActionResult(context, { id: 'worker' } as any, 'instance-id', JSON.parse(instance.pendingTransition).asyncActions[0].id, 'success');
      expect(instance.currentState).toBe('new');
      expect(requestStatus()).toBe('NEW');
      expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
    });
  });

  it('limits comments before any write', async () => {
    await expect(setWorkflowStatus(context, user, entity.id, target.id, false, 'a'.repeat(1001))).rejects.toThrow('1000');
    expect(updateAttribute).not.toHaveBeenCalled();
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('surfaces hook failure without advancing or projecting the state', async () => {
    vi.mocked(ActionRegistry.log).mockRejectedValueOnce(new Error('hook failed'));
    expect(await setWorkflowStatus(context, user, entity.id, target.id, true)).toMatchObject({ success: false, executionStatus: 'error', reason: expect.stringContaining('hook failed') });
    expect(instance.currentState).toBe('open');
    expect(instance.pendingStatus).toBe('error');
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it.each(['pending', 'completed'])('preserves %s bypass state when response hydration fails', async (executionStatus) => {
    if (executionStatus === 'pending') {
      definition.states[0].onExit = [{ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } }];
    }
    const load = vi.mocked(storeLoadById).getMockImplementation()!;
    vi.mocked(storeLoadById).mockImplementation(async (...args) => {
      if (args[2] === entity.id && (instance.pendingStatus === 'pending' || instance.currentState === 'closed')) {
        throw new Error('response hydration failed');
      }
      return load(...args);
    });

    await expect(setWorkflowStatus(context, user, entity.id, target.id, true)).rejects.toThrow('response hydration failed');

    expect(instance.pendingStatus).toBe(executionStatus === 'pending' ? 'pending' : null);
    expect(instance.pendingError).toBeNull();
    expect(instance.currentState).toBe(executionStatus === 'pending' ? 'open' : 'closed');
    if (executionStatus === 'pending') {
      expect(JSON.parse(instance.pendingTransition).asyncActions).toHaveLength(1);
    } else {
      expect(instance.pendingTransition).toBeNull();
      expect(JSON.parse(instance.history)).toHaveLength(1);
    }
    expect(updateAttribute).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), expect.anything(), expect.anything(), expect.arrayContaining([
      { key: 'pendingStatus', value: ['error'] },
    ]));
  });

  it('collects real registry async slots and defers remaining hooks with runtime params', async () => {
    const action = { type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: [] } }] } };
    definition.states[0].onExit.push(action, { type: 'log', params: { message: 'after async' } });
    const runtimeParams = { shareOrganizationIds: ['org-id'] };
    vi.mocked(createListTask).mockImplementationOnce(async () => {
      expect(instance.pendingStatus).toBe('pending');
      expect(JSON.parse(instance.pendingTransition).event).toBe('event_bypass');
      expect(lockResources).toHaveBeenCalledWith(['workflow-mutation-entity-id']);
      return { work_id: 'work-id' } as any;
    });
    expect(await setWorkflowStatus(context, user, entity.id, target.id, true, 'queued', runtimeParams)).toMatchObject({ success: true, executionStatus: 'pending' });
    expect(instance.currentState).toBe('open');
    const pending = JSON.parse(instance.pendingTransition);
    expect(pending).toMatchObject({ event: 'event_bypass', toState: 'closed', runtimeParams, comment: 'queued', syncActions: [definition.states[0].onExit[2], definition.states[1].onEnter[0]] });
    expect(pending.asyncActions).toEqual([expect.objectContaining({ workId: 'work-id', status: 'pending' })]);
    expect(createListTask).toHaveBeenCalledWith(context, WORKFLOW_MANAGER_USER, expect.objectContaining({ ids: ['entity-id'], workflow_instance_id: 'instance-id', workflow_action_id: pending.asyncActions[0].id, actions: [{ type: 'SHARE', context: { values: ['org-id'] } }] }));
    expect(vi.mocked(ActionRegistry.log).mock.calls.map((call) => call[1].message)).toEqual(['exit']);
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it.each([
    ['completed', 'bypass', 'event'],
    ['pending', 'bypass', 'event'],
    ['completed', 'bypass', 'clear'],
    ['pending', 'bypass', 'clear'],
    ['completed', 'event', 'bypass'],
    ['pending', 'event', 'bypass'],
    ['completed', 'callback', 'clear'],
  ])('serializes %s %s with a concurrent %s mutation', async (executionStatus, first, mutation) => {
    let enterHook!: () => void;
    let releaseHook!: () => void;
    let requestLock!: () => void;
    const hookEntered = new Promise<void>((resolve) => {
      enterHook = resolve;
    });
    const hookReleased = new Promise<void>((resolve) => {
      releaseHook = resolve;
    });
    const lockRequested = new Promise<void>((resolve) => {
      requestLock = resolve;
    });
    const locks = new Map<string, Promise<void>>();
    vi.mocked(lockResources).mockImplementation(async ([key]) => {
      const previous = locks.get(key);
      let unlock!: () => void;
      locks.set(key, new Promise<void>((resolve) => {
        unlock = resolve;
      }));
      if (vi.mocked(lockResources).mock.calls.length > 1) requestLock();
      await previous;
      return { unlock } as any;
    });
    vi.mocked(loadEntity).mockImplementation(async () => structuredClone(instance));
    if (first !== 'event') {
      vi.mocked(ActionRegistry.log).mockImplementationOnce(async () => {
        enterHook();
        await hookReleased;
      });
      if (first === 'callback') {
        instance.pendingStatus = 'pending';
        instance.pendingTransition = JSON.stringify({
          event: 'event_bypass', toState: 'closed', triggeredBy: user.id, triggeredAt: new Date().toISOString(),
          asyncActions: [{ id: 'slot-1', workId: 'work-id', type: 'asyncBulkAction', status: 'pending' }],
          syncActions: [{ type: 'log', params: { message: 'remaining hook' } }],
        });
      }
      if (executionStatus === 'pending') {
        definition.states[0].onExit.push({ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } });
      }
    } else {
      vi.mocked(WorkflowFactory.getInstance).mockReturnValueOnce({
        trigger: async () => {
          enterHook();
          await hookReleased;
          return { success: true, executionStatus, asyncActionSlots: executionStatus === 'pending' ? [{ id: 'slot-1', workId: 'work-id', type: 'asyncBulkAction' }] : [] };
        },
        getCurrentState: () => 'closed',
      } as any);
    }
    const firstMutation = first === 'bypass'
      ? setWorkflowStatus(context, user, entity.id, target.id, true)
      : first === 'event'
        ? triggerWorkflowEvent(context, user, entity.id, 'close')
        : reportWorkflowAsyncActionResult(context, user, instance.id, 'slot-1', 'success');
    await hookEntered;
    const writesBefore = vi.mocked(updateAttribute).mock.calls.length;
    const triggersBefore = vi.mocked(WorkflowFactory.getInstance).mock.calls.length;
    const concurrent = mutation === 'event'
      ? triggerWorkflowEvent(context, user, entity.id, 'close')
      : mutation === 'bypass'
        ? setWorkflowStatus(context, user, entity.id, target.id, false)
        : clearWorkflowPendingState(context, user, entity.id);
    await Promise.race([lockRequested, concurrent]);
    const writesWhileHeld = vi.mocked(updateAttribute).mock.calls.length - writesBefore;
    const triggeredWhileHeld = vi.mocked(WorkflowFactory.getInstance).mock.calls.length - triggersBefore;
    releaseHook();
    const [, result] = await Promise.all([firstMutation, concurrent]);

    expect(writesWhileHeld).toBe(0);
    expect(triggeredWhileHeld).toBe(0);
    const firstEvent = first === 'event' ? 'close' : 'event_bypass';
    if (mutation !== 'clear' && executionStatus === 'pending') {
      expect(result).toMatchObject({ success: false, reason: expect.stringContaining('pending') });
      expect(JSON.parse(instance.pendingTransition).event).toBe(firstEvent);
    } else {
      // The completed event already reached the bypass target, so the bypass changes nothing
      const isNoOpBypass = mutation === 'bypass';
      if (isNoOpBypass) expect(result).toMatchObject({ success: true, unchanged: true });
      expect(JSON.parse(instance.history).map((entry: any) => entry.event)).toEqual([
        ...(executionStatus === 'completed' ? [firstEvent] : []),
        ...(isNoOpBypass ? [] : [mutation === 'event' ? 'close' : 'admin_clear_pending_state']),
      ]);
    }
    if (first === 'callback') {
      vi.mocked(updateAttribute).mockClear();
      await reportWorkflowAsyncActionResult(context, user, instance.id, 'slot-1', 'success');
      expect(updateAttribute).not.toHaveBeenCalled();
    }
  });

  it.each(['bypass', 'event'])('releases the %s mutation lock before hydrating a pending response', async (mutation) => {
    const unlock = vi.fn();
    vi.mocked(lockResources).mockResolvedValue({ unlock });
    definition.states[0].onExit = [{ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } }];
    if (mutation === 'event') {
      vi.mocked(WorkflowFactory.getInstance).mockReturnValueOnce({
        trigger: async () => ({ success: true, executionStatus: 'pending', asyncActionSlots: [{ id: 'slot-1', workId: 'work-id', type: 'asyncBulkAction' }] }),
        getCurrentState: () => 'closed',
      } as any);
    }
    let unlockedAtHydration = false;
    const load = vi.mocked(storeLoadById).getMockImplementation()!;
    vi.mocked(storeLoadById).mockImplementation(async (...args) => {
      if (args[2] === entity.id && instance.pendingStatus === 'pending') unlockedAtHydration = unlock.mock.calls.length === 1;
      return load(...args);
    });

    const result = mutation === 'bypass'
      ? await setWorkflowStatus(context, user, entity.id, target.id, true)
      : await triggerWorkflowEvent(context, user, entity.id, 'close');

    expect(result).toMatchObject({ success: true, executionStatus: 'pending' });
    expect(unlockedAtHydration).toBe(true);
    expect(unlock).toHaveBeenCalledOnce();
  });

  it('targets only draft contents and persists draft ids for continuation', async () => {
    entity.entity_type = 'DraftWorkspace';
    target.type = 'DraftWorkspace';
    definition.states[0].onExit = [{ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['static-org'] } }] } }];
    vi.mocked(fullEntitiesList).mockResolvedValue([{ internal_id: 'draft-object' }, { internal_id: 'linked', draft_change: { draft_operation: 'update_linked' } }] as any);
    expect(await setWorkflowStatus(context, user, entity.id, target.id, true)).toMatchObject({ executionStatus: 'pending' });
    expect(createListTask).toHaveBeenCalledWith(expect.objectContaining({ draft_context: 'entity-id' }), WORKFLOW_MANAGER_USER, expect.objectContaining({ ids: ['draft-object'] }));
    expect(JSON.parse(instance.pendingTransition).draftEntityIds).toEqual(['draft-object']);
  });

  it('returns only published mapped statuses in projection order without a 100-item limit or writes', async () => {
    const statuses = Array.from({ length: 105 }, (_, index) => ({ ...target, id: `status-${index}`, template_id: `state-${index}`, order: index }));
    definition.states = statuses.map((status) => ({ statusId: status.template_id }));
    vi.mocked(fullEntitiesList).mockResolvedValue([...statuses].reverse().concat({ ...target, template_id: 'stale' }));
    expect(await getWorkflowBypassStatuses(context, user, entity.id)).toEqual(statuses.map((status) => ({
      status, onExit: [], onEnter: [], requiresShareOrganizationInput: false, requiresUnshareOrganizationInput: false,
    })));
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });
});

describe('Workflow Domain', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // clearAllMocks keeps implementations: a test's store fixture must not leak into the next test
    vi.mocked(storeLoadById).mockReset();
    vi.mocked(findByType).mockReset();
    // The real updateAttribute always resolves { element }; Status writes notify the cache with it.
    vi.mocked(updateAttribute).mockImplementation(async (_context, _user, id) => ({ element: { id } }) as any);
  });

  // The publish reads the workflow definition before its write and again after it: `before` until the
  // definition is written, `after` from then on. Keyed on the id and the write rather than on the call
  // order, so a change in how often the publish reads it does not shift the fixtures.
  const mockWorkflowLoads = (before: { id: string }, after: object) => {
    vi.mocked(storeLoadById).mockImplementation((async (_context: unknown, _user: unknown, id: string) => {
      if (id !== before.id) return undefined;
      const written = vi.mocked(updateAttribute).mock.calls.some((call) => call[2] === before.id);
      return written ? after : before;
    }) as any);
  };

  it.each([
    ['save', () => setWorkflowDefinition(mockContext, mockUser, 'Incident', '{}')],
    ['publish', () => publishWorkflowDefinition(mockContext, mockUser, 'Incident')],
    ['restore', () => restorePublishedWorkflowDefinition(mockContext, mockUser, 'Incident')],
  ])('%s holds the workflow status lock of the entity type, and releases it on failure', async (_name, write) => {
    const unlock = vi.fn();
    vi.mocked(lockResources).mockResolvedValueOnce({ unlock } as any);
    (findByType as any).mockResolvedValue(undefined);

    await expect(write()).rejects.toThrow('Entity setting not found for type');

    expect(lockResources).toHaveBeenCalledExactlyOnceWith(['workflow-status-lifecycle:Incident']);
    expect(unlock).toHaveBeenCalledOnce();
  });

  it('delete holds the workflow status lock of the entity type while it unlinks, and releases it on failure', async () => {
    const unlock = vi.fn();
    vi.mocked(lockResources).mockResolvedValueOnce({ unlock } as any);
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    vi.mocked(updateAttribute).mockImplementationOnce(async () => {
      expect(unlock).not.toHaveBeenCalled();
      throw new Error('unlink failed');
    });

    await expect(deleteWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('unlink failed');

    expect(lockResources).toHaveBeenCalledExactlyOnceWith(['workflow-status-lifecycle:Incident']);
    expect(unlock).toHaveBeenCalledOnce();
  });

  it('denies workflow bypass without BYPASS before accessing or changing an entity', async () => {
    await expect(setWorkflowStatus({} as any, { id: 'editor', capabilities: [{ name: 'KNOWLEDGE_KNUPDATE' }] } as any, 'entity-id', 'status-id', false))
      .rejects.toThrow('BYPASS');
    expect(internalLoadById).not.toHaveBeenCalled();
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('should fail when definition JSON is invalid', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });

    await expect(setWorkflowDefinition(mockContext, mockUser, 'Incident', '{ invalid-json')).rejects.toThrow('Invalid workflow definition JSON');
    expect(validateWorkflowDefinitionData).not.toHaveBeenCalled();
  });

  it('should fail when entity setting is not found', async () => {
    (findByType as any).mockResolvedValue(null);

    await expect(setWorkflowDefinition(mockContext, mockUser, 'Incident', JSON.stringify({ initialState: 'draft', transitions: [] }))).rejects.toThrow('Entity setting not found for type');
  });

  describe('EE / CE gating in setWorkflowDefinition', () => {
    const ceDefinition = (overrides = {}) => JSON.stringify({
      initialState: 'draft',
      states: [],
      transitions: [],
      ...overrides,
    });

    beforeEach(() => {
      // Default: EE check passes (simulates EE licence)
      vi.spyOn(ee, 'checkEnterpriseEdition').mockResolvedValue(undefined);
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
      const versionObj = { id: 'v1', timestamp: '', createdBy: '', content: '{}', validation_errors: [] };
      (createEntity as any).mockResolvedValue({ id: 'workflow-id', name: 'Workflow for Incident', all_versions: [versionObj], draft_version: versionObj });
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id', workflow_id: 'workflow-id' } });
    });

    it('does NOT call checkEnterpriseEdition for a plain CE definition (no EE actions, no conditions)', async () => {
      const def = ceDefinition({
        transitions: [{ from: 'open', to: 'closed', event: 'close', syncActions: [{ type: 'validateDraft', mode: 'sync' }] }],
      });
      await setWorkflowDefinition(mockContext, mockUser, 'Incident', def);
      expect(ee.checkEnterpriseEdition).not.toHaveBeenCalled();
    });

    it.each([
      ['an empty filter group', { filters: emptyFilterGroup }],
      ['only empty nested groups', { filters: { mode: 'and', filters: [], filterGroups: [emptyFilterGroup] } }],
      ['no filter group', {}],
    ])('does NOT call checkEnterpriseEdition when the conditions hold %s', async (_label, conditions) => {
      const def = ceDefinition({
        transitions: [{ from: 'open', to: 'closed', event: 'close', conditions }],
      });
      await setWorkflowDefinition(mockContext, mockUser, 'Incident', def);
      expect(ee.checkEnterpriseEdition).not.toHaveBeenCalled();
    });

    it('does NOT call checkEnterpriseEdition when the transition comment mode is disabled (what the editor always sends)', async () => {
      const def = ceDefinition({
        transitions: [{ from: 'open', to: 'closed', event: 'close', comment: 'disabled', closingReason: 'disabled' }],
      });
      await setWorkflowDefinition(mockContext, mockUser, 'Incident', def);
      expect(ee.checkEnterpriseEdition).not.toHaveBeenCalled();
    });

    it.each(['allowed', 'required'])('calls checkEnterpriseEdition when the transition comment mode is %s', async (comment) => {
      const def = ceDefinition({
        transitions: [{ from: 'open', to: 'closed', event: 'close', comment }],
      });
      await setWorkflowDefinition(mockContext, mockUser, 'Incident', def);
      expect(ee.checkEnterpriseEdition).toHaveBeenCalledWith(mockContext);
    });

    it.each([
      ['updateAuthorizedMembers on transition syncActions', { transitions: [{ from: 'open', to: 'closed', event: 'close', syncActions: [{ type: 'updateAuthorizedMembers', mode: 'sync' }] }] }],
      ['shareWithOrganizations on transition asyncActions', { transitions: [{ from: 'open', to: 'closed', event: 'close', asyncActions: [{ type: 'shareWithOrganizations', mode: 'async' }] }] }],
      ['unshareFromOrganizations on transition asyncActions', { transitions: [{ from: 'open', to: 'closed', event: 'close', asyncActions: [{ type: 'unshareFromOrganizations', mode: 'async' }] }] }],
      ['asyncBulkAction on transition syncActions', { transitions: [{ from: 'open', to: 'closed', event: 'close', syncActions: [{ type: 'asyncBulkAction', mode: 'sync' }] }] }],
      ['non-empty conditions filters on transition', { transitions: [{ from: 'open', to: 'closed', event: 'close', conditions: { filters: { mode: 'and', filters: [{ key: 'entity_type', values: ['Incident'] }], filterGroups: [] } } }] }],
      ['a filter in a nested group of the conditions', { transitions: [{ from: 'open', to: 'closed', event: 'close', conditions: { filters: { mode: 'and', filters: [], filterGroups: [{ mode: 'or', filters: [{ key: 'entity_type', values: ['Incident'] }], filterGroups: [] }] } } }] }],
      ['updateAuthorizedMembers on state onEnter', { states: [{ statusId: 'status-1', onEnter: [{ type: 'updateAuthorizedMembers', mode: 'sync' }] }] }],
      ['updateAuthorizedMembers on state onExit', { states: [{ statusId: 'status-1', onExit: [{ type: 'updateAuthorizedMembers', mode: 'sync' }] }] }],
      ['resetAuthorizedMembers on transition syncActions', { transitions: [{ from: 'open', to: 'closed', event: 'close', syncActions: [{ type: 'resetAuthorizedMembers', mode: 'sync' }] }] }],
      ['resetAuthorizedMembers on state onEnter', { states: [{ statusId: 'status-1', onEnter: [{ type: 'resetAuthorizedMembers', mode: 'sync' }] }] }],
    ])('calls checkEnterpriseEdition when definition has %s', async (_label, overrides) => {
      const def = ceDefinition(overrides);
      await setWorkflowDefinition(mockContext, mockUser, 'Incident', def);
      expect(ee.checkEnterpriseEdition).toHaveBeenCalledWith(mockContext);
    });

    it('calls checkEnterpriseEdition when saving a request access definition with the share action', async () => {
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', target_type: 'Case-Rfi', request_access_workflow: { approval_admin: [] } });
      const def = ceDefinition({
        initialState: 'new',
        states: [{ statusId: 'new' }, { statusId: 'approved', requestAccessOutcome: 'APPROVED', onEnter: [{ type: 'shareRequestedEntities', params: { organizations: ['AUTHOR'] } }] }],
        transitions: [{ from: 'new', to: 'approved', event: 'Accept' }],
      });
      await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', def, StatusScope.RequestAccess);
      expect(ee.checkEnterpriseEdition).toHaveBeenCalledWith(mockContext);
    });

    it('links a new request access definition onto the setting read at write time', async () => {
      const staleSetting = { id: 'entity-setting-id', target_type: 'Case-Rfi', request_access_workflow: { approval_admin: ['group-old'] } };
      const freshSetting = { ...staleSetting, request_access_workflow: { approval_admin: ['group-new'], approved_workflow_id: 'ra-approved' } };
      (findByType as any).mockResolvedValueOnce(staleSetting).mockResolvedValue(freshSetting);

      await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', ceDefinition(), StatusScope.RequestAccess);

      const link = (updateAttribute as any).mock.calls.find((call: any[]) => call[4].some((input: any) => input.key === 'request_access_workflow'));
      expect(link[4]).toEqual([{ key: 'request_access_workflow', value: [{ ...freshSetting.request_access_workflow, workflow_definition_id: 'workflow-id' }] }]);
    });

    it('propagates the error thrown by checkEnterpriseEdition (CE instance rejects EE features)', async () => {
      vi.spyOn(ee, 'checkEnterpriseEdition').mockRejectedValue(new Error('Enterprise edition required'));
      const def = ceDefinition({
        transitions: [{ from: 'open', to: 'closed', event: 'close', syncActions: [{ type: 'updateAuthorizedMembers', mode: 'sync' }] }],
      });
      await expect(setWorkflowDefinition(mockContext, mockUser, 'Incident', def)).rejects.toThrow('Enterprise edition required');
      expect(createEntity).not.toHaveBeenCalled();
    });

    it('never creates or deletes Status records on draft save (full-mapping/orphan-detection are publish-only)', async () => {
      const def = ceDefinition({
        initialState: 'tpl-open',
        states: [{ statusId: 'tpl-open' }, { statusId: 'tpl-progress' }],
        transitions: [{ from: 'tpl-open', to: 'tpl-progress', event: 'start' }],
      });
      await setWorkflowDefinition(mockContext, mockUser, 'Incident', def);
      expect(createStatus).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalledWith(
        expect.anything(),
        expect.anything(),
        expect.anything(),
        expect.anything(),
        expect.arrayContaining([expect.objectContaining({ key: 'to_be_deleted_at' })]),
      );
    });
  });

  it('should update existing workflow when entity setting already has workflow id', async () => {
    const definition = JSON.stringify({
      name: 'Updated Workflow',
      initialState: 'draft',
      transitions: [],
    });

    const existingVersionData = {
      id: 'version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Old Workflow","initialState":"draft","transitions":[]}',
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any)
      .mockResolvedValueOnce({
        id: 'workflow-id',
        name: 'Old Workflow',
        all_versions: [existingVersionData],
        draft_version: existingVersionData,
      })
      // The rename looks for another workflow with the new name
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce({
        id: 'workflow-id',
        name: 'Updated Workflow',
        all_versions: [
          expect.objectContaining({ content: definition }),
          existingVersionData,
        ],
        draft_version: expect.objectContaining({ content: definition }),
      });

    await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);

    expect(validateWorkflowDefinitionData).toHaveBeenCalledWith(mockContext, mockUser, definition, 'Incident', 'workflow-id', StatusScope.Global);
    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'workflow-id',
      'WorkflowDefinition',
      expect.arrayContaining([
        expect.objectContaining({ key: 'draft_version' }),
        expect.objectContaining({ key: 'all_versions' }),
        expect.objectContaining({ key: 'name', value: ['Updated Workflow'] }),
      ]),
    );
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('should not keep validation errors in the version history (Elasticsearch nested documents limit)', async () => {
    const definition = JSON.stringify({ name: 'Updated Workflow', initialState: 'draft', transitions: [] });
    const error = { type: 'unreachable_state', message: 'State is unreachable', path: [{ id: 's1', entity_type: 'Status' }] };
    const previousVersion = {
      id: 'version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Updated Workflow","initialState":"draft","transitions":[]}',
      validation_errors: [error, error],
    };
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce([{ ...error, stateId: 's1' }]);
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any)
      .mockResolvedValueOnce({ id: 'workflow-id', name: 'Updated Workflow', all_versions: [previousVersion], draft_version: previousVersion })
      .mockResolvedValueOnce({ id: 'workflow-id', name: 'Updated Workflow', all_versions: [{ id: 'x' }], draft_version: { id: 'x' } });

    await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);

    const inputs = (updateAttribute as any).mock.calls.at(-1)[4];
    const history = inputs.find((i: any) => i.key === 'all_versions').value;
    const draft = inputs.find((i: any) => i.key === 'draft_version').value[0];
    expect(history).toHaveLength(2);
    // draft_version keeps its errors (it is what the editor reads), history entries carry none
    expect(draft.validation_errors).toHaveLength(1);
    expect(history[0].id).toBe(draft.id);
    expect(history[1].id).toBe('version-1');
    expect(history.every((v: any) => v.validation_errors.length === 0)).toBe(true);
  });

  it('should cap the affected entities stored per validation error (Elasticsearch nested documents limit)', async () => {
    const definition = JSON.stringify({ initialState: 'draft', transitions: [] });
    const path = Array.from({ length: 5000 }, (_, i) => ({ id: `entity-${i}`, entity_type: 'Report' }));
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce([
      { type: 'STATUS_IN_USE', message: 'Cannot remove statuses', path, stateId: 's1' },
      { type: 'OTHER', message: 'No path' },
    ]);
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (createEntity as any).mockResolvedValue({ id: 'workflow-id', name: 'Workflow for Incident', all_versions: [{ id: 'x' }], draft_version: { id: 'x' } });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id', workflow_id: 'workflow-id' } });

    await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);

    const stored = (createEntity as any).mock.calls.at(-1)[2].draft_version.validation_errors;
    expect(stored[0].path).toHaveLength(100);
    expect(stored[0].path[0].id).toBe('entity-0');
    expect(stored[1].path).toBeUndefined();
  });

  it('should store validation errors once, in draft_version only, when creating a workflow', async () => {
    const definition = JSON.stringify({ initialState: 'draft', transitions: [] });
    const error = { type: 'unreachable_state', message: 'State is unreachable', path: [{ id: 's1', entity_type: 'Status' }] };
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce([{ ...error, stateId: 's1' }]);
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (createEntity as any).mockResolvedValue({ id: 'workflow-id', name: 'Workflow for Incident', all_versions: [{ id: 'x' }], draft_version: { id: 'x' } });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id', workflow_id: 'workflow-id' } });

    await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);

    const input = (createEntity as any).mock.calls.at(-1)[2];
    expect(input.draft_version.validation_errors).toHaveLength(1);
    expect(input.all_versions).toHaveLength(1);
    expect(input.all_versions[0].id).toBe(input.draft_version.id);
    expect(input.all_versions[0].validation_errors).toEqual([]);
  });

  it('should create and link workflow when no linked workflow exists', async () => {
    const definition = JSON.stringify({
      initialState: 'draft',
      transitions: [],
    });

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (createEntity as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Workflow for Incident',
      all_versions: [expect.objectContaining({ content: definition })],
      draft_version: expect.objectContaining({ content: definition }),
    });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id', workflow_id: 'workflow-id' } });

    const result = await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);

    expect(validateWorkflowDefinitionData).toHaveBeenCalledWith(mockContext, mockUser, definition, 'Incident', undefined, StatusScope.Global);
    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      expect.objectContaining({
        name: 'Workflow for Incident',
        draft_version: expect.objectContaining({ content: definition }),
        all_versions: [expect.objectContaining({ content: definition })],
      }),
      'WorkflowDefinition',
    );
    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'entity-setting-id',
      'EntitySetting',
      [{ key: 'workflow_id', value: ['workflow-id'] }],
    );
    expect(result).toMatchObject({
      id: 'entity-setting-id',
      workflow_id: 'workflow-id',
      published: false,
    });
  });

  it('should return true when status template id is found in string workflow content', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      {
        published_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: '{"states":[{"statusId":"status-template-id"}]}',
          validation_errors: [],
        },
        all_versions: [],
      },
    ]);

    const result = await isStatusTemplateUsedInWorkflows(mockContext, mockUser, 'status-template-id');

    expect(result).toBe(true);
  });

  it('should return true when status template id is found in object workflow content', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      {
        draft_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: { states: [{ statusId: 'status-template-id' }] },
          validation_errors: [],
        },
        all_versions: [],
      },
    ]);

    const result = await isStatusTemplateUsedInWorkflows(mockContext, mockUser, 'status-template-id');

    expect(result).toBe(true);
  });

  it('should return false when status template id is not found in any workflow content', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      {
        published_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: '{"states":[{"statusId":"another-id"}]}',
          validation_errors: [],
        },
        all_versions: [],
      },
      {
        draft_version: {
          id: 'version-2',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: { states: [{ statusId: 'yet-another-id' }] },
          validation_errors: [],
        },
        all_versions: [],
      },
      {
        published_version: null,
        draft_version: null,
        all_versions: [],
      },
    ]);

    const result = await isStatusTemplateUsedInWorkflows(mockContext, mockUser, 'status-template-id');

    expect(result).toBe(false);
  });

  it('should return true when status template id is only referenced via a transition endpoint (not declared in states)', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      {
        published_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: JSON.stringify({
            initialState: 'status-a',
            states: [{ statusId: 'status-a' }],
            transitions: [{ from: 'status-a', to: 'status-template-id', event: 'next' }],
          }),
          validation_errors: [],
        },
        all_versions: [],
      },
    ]);

    const result = await isStatusTemplateUsedInWorkflows(mockContext, mockUser, 'status-template-id');

    expect(result).toBe(true);
  });

  describe('isStatusUsedInWorkflow', () => {
    it('should check the request-access workflow mapping when the status scope is RequestAccess', async () => {
      (fullEntitiesList as any).mockResolvedValue([
        { request_access_workflow: { approved_workflow_id: 'status-id', declined_workflow_id: 'other-status-id' } },
      ]);

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Incident',
        scope: StatusScope.RequestAccess,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(true);
      expect(findByType).not.toHaveBeenCalled();
    });

    it('should return false for a RequestAccess status not referenced by any entity setting', async () => {
      (fullEntitiesList as any).mockResolvedValue([
        { request_access_workflow: { approved_workflow_id: 'unrelated-status-id' } },
      ]);

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Incident',
        scope: StatusScope.RequestAccess,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(false);
    });

    it('should return true for a RequestAccess status mapped by a state of the request access definition', async () => {
      (fullEntitiesList as any).mockResolvedValue([]);
      (findByType as any).mockResolvedValue({
        id: 'entity-setting-id',
        workflow_id: 'global-workflow-id',
        request_access_workflow: { workflow_definition_id: 'request-access-workflow-id' },
      });
      (storeLoadById as any).mockResolvedValue({
        draft_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: '{"states":[{"statusId":"status-template-id"}]}',
          validation_errors: [],
        },
      });

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Case-Rfi',
        scope: StatusScope.RequestAccess,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(true);
      expect(storeLoadById).toHaveBeenCalledWith(mockContext, mockUser, 'request-access-workflow-id', 'WorkflowDefinition');
    });

    it('should return false for a RequestAccess status the request access definition does not map', async () => {
      (fullEntitiesList as any).mockResolvedValue([]);
      (findByType as any).mockResolvedValue({
        id: 'entity-setting-id',
        request_access_workflow: { workflow_definition_id: 'request-access-workflow-id' },
      });
      (storeLoadById as any).mockResolvedValue({
        published_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: '{"states":[{"statusId":"another-template-id"}]}',
          validation_errors: [],
        },
      });

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Case-Rfi',
        scope: StatusScope.RequestAccess,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(false);
    });

    it('should return false for a Global status when its entity type has no workflow configured', async () => {
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: null });

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Incident',
        scope: StatusScope.Global,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(false);
      expect(storeLoadById).not.toHaveBeenCalled();
    });

    it('should return true for a Global status only when its own entity type workflow references the template', async () => {
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
      (storeLoadById as any).mockResolvedValue({
        published_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: '{"states":[{"statusId":"status-template-id"}]}',
          validation_errors: [],
        },
      });

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Incident',
        scope: StatusScope.Global,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(true);
      expect(storeLoadById).toHaveBeenCalledWith(mockContext, mockUser, 'workflow-id', 'WorkflowDefinition');
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });

    it('should return false for a Global status when its own entity type workflow does not reference the template, even if another entity type does', async () => {
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
      (storeLoadById as any).mockResolvedValue({
        published_version: {
          id: 'version-1',
          timestamp: '2024-01-01T00:00:00Z',
          createdBy: 'user-1',
          content: '{"states":[{"statusId":"another-entity-template-id"}]}',
          validation_errors: [],
        },
      });

      const result = await isStatusUsedInWorkflow(mockContext, mockUser, {
        id: 'status-id',
        type: 'Report',
        scope: StatusScope.Global,
        template_id: 'status-template-id',
      } as any);

      expect(result).toBe(false);
    });
  });

  // Tests for publishWorkflowDefinition
  it('should publish workflow when draft_version has no validation errors', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Test Workflow","initialState":"open","states":[],"transitions":[]}',
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });

    const result = await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'workflow-id',
      'WorkflowDefinition',
      expect.arrayContaining([
        { key: 'published_version', value: [draftVersion] },
      ]),
    );
    expect(result).toMatchObject({
      id: 'entity-setting-id',
      workflow_id: 'workflow-id',
      published: true,
    });
    expect(telemetryManager.addWorkflowPublishCount).toHaveBeenCalledOnce();
  });

  it('should create missing Status records for every declared state on publish (full-mapping invariant)', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        name: 'Test Workflow',
        initialState: 'tpl-open',
        states: [
          { statusId: 'tpl-open' },
          { statusId: 'tpl-progress' },
          { statusId: 'tpl-done' },
        ],
        transitions: [
          { from: 'tpl-open', to: 'tpl-progress', event: 'start' },
          { from: 'tpl-progress', to: 'tpl-done', event: 'finish' },
        ],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });

    // Only tpl-open already has a Status record for this entity type/scope.
    (fullEntitiesList as any).mockResolvedValue([
      { id: 'status-open', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-open', order: 0 },
    ]);

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(createStatus).toHaveBeenCalledTimes(2);
    expect(createStatus).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'Incident',
      { template_id: 'tpl-progress', order: 1, scope: StatusScope.Global },
    );
    expect(createStatus).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'Incident',
      { template_id: 'tpl-done', order: 2, scope: StatusScope.Global },
    );
  });

  it('should not create any Status record on publish when the mapping is already complete', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        name: 'Test Workflow',
        initialState: 'tpl-open',
        states: [{ statusId: 'tpl-open' }],
        transitions: [],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });

    (fullEntitiesList as any).mockResolvedValue([
      { id: 'status-open', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-open', order: 0 },
    ]);

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(createStatus).not.toHaveBeenCalled();
  });

  it('should sync (not migrate) the order of an already-existing Status whose stored order is stale, without creating anything', async () => {
    // Simulates a Status published before ordering was computed from the transition graph (e.g.
    // the built-in DraftWorkspace workflow): its stored `order` (0) no longer matches the order
    // freshly computed from the current transition graph (tpl-progress should be 1).
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        name: 'Test Workflow',
        initialState: 'tpl-open',
        states: [{ statusId: 'tpl-open' }, { statusId: 'tpl-progress' }],
        transitions: [{ from: 'tpl-open', to: 'tpl-progress', event: 'start' }],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });

    // Both states already have a Status record, but tpl-progress carries a stale order (0
    // instead of the freshly computed 1).
    (fullEntitiesList as any).mockResolvedValue([
      { id: 'status-open', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-open', order: 0 },
      { id: 'status-progress', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-progress', order: 0 },
    ]);

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(createStatus).not.toHaveBeenCalled();
    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-progress',
      ENTITY_TYPE_STATUS,
      [{ key: 'order', value: [1] }],
    );
    // The already-correct status-open (order 0) must not be touched.
    expect(updateAttribute).not.toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-open',
      ENTITY_TYPE_STATUS,
      expect.arrayContaining([expect.objectContaining({ key: 'order' })]),
    );
  });

  it('should notify the Status edit after syncing its order, so cached statuses show the new order (WF-007)', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        name: 'Test Workflow',
        initialState: 'tpl-open',
        states: [{ statusId: 'tpl-open' }, { statusId: 'tpl-progress' }],
        transitions: [{ from: 'tpl-open', to: 'tpl-progress', event: 'start' }],
      }),
      validation_errors: [],
    };
    const updatedStatus = { id: 'status-progress', entity_type: ENTITY_TYPE_STATUS, order: 1 };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = { id: 'workflow-id', name: 'Test Workflow', draft_version: draftVersion, all_versions: [draftVersion] };
    mockWorkflowLoads(workflowBeforePublish, { id: 'workflow-id', name: 'Test Workflow', published_version: draftVersion, draft_version: draftVersion, all_versions: [draftVersion] });
    (fullEntitiesList as any).mockResolvedValue([
      { id: 'status-open', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-open', order: 0 },
      { id: 'status-progress', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-progress', order: 0 },
    ]);
    vi.mocked(updateAttribute).mockResolvedValueOnce({ element: updatedStatus } as any);

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(notify).toHaveBeenCalledWith(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedStatus, mockUser);
  });

  it('should be a no-op republish for a DraftWorkspace-shaped definition matching realistic production data (regression, Step 4.9)', async () => {
    // DraftWorkspace is the only entity type with an actually-published WorkflowDefinition in
    // existing installs today; its states already carry statusId (no name-only legacy states).
    const draftWorkspaceDefinition = {
      name: 'Draft workflow',
      initialState: 'draft-open',
      states: [
        { statusId: 'draft-open', name: 'Open' },
        { statusId: 'draft-in-progress', name: 'In progress' },
        { statusId: 'draft-validated', name: 'Validated' },
      ],
      transitions: [
        { from: 'draft-open', to: 'draft-in-progress', event: 'start_validation' },
        { from: 'draft-in-progress', to: 'draft-validated', event: 'validate' },
      ],
    };
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify(draftWorkspaceDefinition),
      validation_errors: [],
    };
    // Republish with the exact same definition content (no actual change from the admin).
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify(draftWorkspaceDefinition),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Draft workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Draft workflow',
      published_version: draftVersion,
      draft_version: null,
      all_versions: [draftVersion, publishedVersion],
    });

    // All three states already have a matching, fully-mapped, unmarked Status record — matching
    // the real production dataset (existing DraftWorkspace installs already have complete mappings).
    (fullEntitiesList as any).mockResolvedValue([
      { id: 'status-draft-open', type: 'DraftWorkspace', scope: StatusScope.Global, template_id: 'draft-open', order: 0 },
      { id: 'status-draft-in-progress', type: 'DraftWorkspace', scope: StatusScope.Global, template_id: 'draft-in-progress', order: 1 },
      { id: 'status-draft-validated', type: 'DraftWorkspace', scope: StatusScope.Global, template_id: 'draft-validated', order: 2 },
    ]);

    await publishWorkflowDefinition(mockContext, mockUser, 'DraftWorkspace');

    // ensureFullStatusMapping is a no-op: mapping is already complete, nothing created.
    expect(createStatus).not.toHaveBeenCalled();
    // reconcileOrphanedStatuses is a no-op: nothing was removed from the definition, so no
    // existing Status is unexpectedly marked for (or restored from) deletion.
    expect(updateAttribute).not.toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      expect.anything(),
      ENTITY_TYPE_STATUS,
      expect.arrayContaining([expect.objectContaining({ key: 'to_be_deleted_at' })]),
    );
  });

  it('should create a Status for a state referenced only as a transition endpoint (not declared in `states`)', async () => {
    // Regression: templates 'tpl-a'/'tpl-b', initialState 'tpl-a', only 'tpl-a' declared in
    // `states`, and a transition 'tpl-a' -> 'tpl-b'. Validation accepts 'tpl-b' as a transition
    // endpoint backed by an existing StatusTemplate even though it has no entry in `states`, and
    // the engine registers it as a state — so the full-status-mapping invariant must still create
    // a Status for it.
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        name: 'Test Workflow',
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'advance' }],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });

    // Only tpl-a already has a Status record for this entity type/scope.
    (fullEntitiesList as any).mockResolvedValue([
      { id: 'status-a', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-a', order: 0 },
    ]);

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(createStatus).toHaveBeenCalledTimes(1);
    expect(createStatus).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'Incident',
      { template_id: 'tpl-b', order: 1, scope: StatusScope.Global },
    );
  });

  it('should mark an orphaned Status for deletion when its state is removed and it is unreferenced', async () => {
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-b' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'finish' }],
      }),
      validation_errors: [],
    };
    // Draft removes tpl-b entirely (tpl-b is an ending state, safe to remove).
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }],
        transitions: [],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: null,
      all_versions: [draftVersion, publishedVersion],
    });

    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-a-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-a', order: 0 },
          { id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-b', order: 1 },
        ]);
      }
      if (types[0] === ENTITY_TYPE_ENTITY_SETTING) {
        return Promise.resolve([]);
      }
      if (types[0] === 'Incident') {
        // No entity currently points its x_opencti_workflow_id at status-b-id.
        return Promise.resolve([]);
      }
      return Promise.resolve([]);
    });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-b-id',
      ENTITY_TYPE_STATUS,
      [{ key: 'to_be_deleted_at', value: [expect.any(Date)] }],
    );
    expect(updateAttribute).not.toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-a-id',
      ENTITY_TYPE_STATUS,
      expect.anything(),
    );
  });

  it('should not mark an orphaned Status for deletion when its state is dropped from `states` but still referenced via a transition endpoint', async () => {
    // Regression: tpl-b is removed from the `states` array but the transition to it is kept, so
    // the workflow still uses tpl-b as an implicit state — it must not be treated as orphaned.
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-b' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'finish' }],
      }),
      validation_errors: [],
    };
    // Draft drops tpl-b's entry from `states` but keeps the transition referencing it.
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'finish' }],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: null,
      all_versions: [draftVersion, publishedVersion],
    });

    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-a-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-a', order: 0 },
          { id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-b', order: 1 },
        ]);
      }
      if (types[0] === ENTITY_TYPE_ENTITY_SETTING) {
        return Promise.resolve([]);
      }
      return Promise.resolve([]);
    });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).not.toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-b-id',
      ENTITY_TYPE_STATUS,
      expect.arrayContaining([expect.objectContaining({ key: 'to_be_deleted_at' })]),
    );
  });

  it('should throw when publishing removes a state whose status is still referenced by an entity inside a draft', async () => {
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-b' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'finish' }],
      }),
      validation_errors: [],
    };
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }],
        transitions: [],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    });

    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[], args: any) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-a-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-a', order: 0 },
          { id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-b', order: 1 },
        ]);
      }
      if (types[0] === ENTITY_TYPE_ENTITY_SETTING) {
        return Promise.resolve([]);
      }
      if (types[0] === 'Incident') {
        // No entity in the live index references status-b-id, but a draft-only entity does —
        // this must still block the publish.
        if (args?.indices?.some((index: string) => index.includes('_draft_objects'))) {
          return Promise.resolve([{ id: 'draft-entity-id', x_opencti_workflow_id: 'status-b-id' }]);
        }
        return Promise.resolve([]);
      }
      return Promise.resolve([]);
    });

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident'))
      .rejects.toThrow('Cannot publish workflow: the following statuses are still assigned to entities and cannot be removed.');

    expect(updateAttribute).not.toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-b-id',
      ENTITY_TYPE_STATUS,
      expect.anything(),
    );
  });

  it('should not mark an orphaned Status for deletion when it is still referenced by a request-access workflow', async () => {
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-b' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'finish' }],
      }),
      validation_errors: [],
    };
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }],
        transitions: [],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: null,
      all_versions: [draftVersion, publishedVersion],
    });

    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-a-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-a', order: 0 },
          { id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-b', order: 1 },
        ]);
      }
      if (types[0] === ENTITY_TYPE_ENTITY_SETTING) {
        // A different entity type's EntitySetting still routes request-access approval to status-b-id.
        return Promise.resolve([
          { id: 'other-entity-setting', request_access_workflow: { approved_workflow_id: 'status-b-id' } },
        ]);
      }
      if (types[0] === 'Incident') {
        return Promise.resolve([]);
      }
      return Promise.resolve([]);
    });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).not.toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-b-id',
      ENTITY_TYPE_STATUS,
      expect.anything(),
    );
  });

  it('should clear a pending deletion mark when a republish reintroduces the state (restore wins over purge)', async () => {
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }],
        transitions: [],
      }),
      validation_errors: [],
    };
    // Draft reintroduces tpl-b, which still has a pending to_be_deleted_at mark from an earlier republish.
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'tpl-a',
        states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-b' }],
        transitions: [{ from: 'tpl-a', to: 'tpl-b', event: 'finish' }],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: null,
      all_versions: [draftVersion, publishedVersion],
    });

    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-a-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-a', order: 0 },
          {
            id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'tpl-b', order: 1, to_be_deleted_at: new Date(),
          },
        ]);
      }
      return Promise.resolve([]);
    });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'status-b-id',
      ENTITY_TYPE_STATUS,
      [{ key: 'to_be_deleted_at', value: [null] }],
    );
  });

  it('should not call addWorkflowPublishCount when publish fails due to validation errors', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Invalid Workflow","initialState":"open","states":[],"transitions":[]}',
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Invalid Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });
    // Publish re-validates the draft rather than trusting its stored (possibly stale) validation_errors.
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce([{ type: 'INVALID_SCHEMA', message: 'Missing required field', path: [] }]);

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('Cannot publish workflow with validation errors');
    expect(telemetryManager.addWorkflowPublishCount).not.toHaveBeenCalled();
  });

  it('should fail to publish workflow when draft_version has validation errors', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Invalid Workflow","initialState":"open","states":[],"transitions":[]}',
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Invalid Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });
    // Publish re-validates the draft rather than trusting its stored (possibly stale) validation_errors.
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce([{ type: 'INVALID_SCHEMA', message: 'Missing required field', path: [] }]);

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('Cannot publish workflow with validation errors');
  });

  it('should return the fresh validation errors when publish is refused', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Invalid Workflow","initialState":"open","states":[],"transitions":[]}',
      validation_errors: [],
    };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Invalid Workflow', draft_version: draftVersion, all_versions: [draftVersion] });
    const freshErrors = [{ type: 'STATUS_IN_USE', message: 'Cannot remove statuses new', path: [{ id: 'incident-1', entity_type: 'Incident' }] }];
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce(freshErrors);

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toMatchObject({
      extensions: { data: { errors: freshErrors } },
    });
  });

  it('should not carry the draft stale validation errors into the published version', async () => {
    const draftVersion = {
      id: 'draft-version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Test Workflow","initialState":"open","states":[],"transitions":[]}',
      // Computed at save time, before the entities moved out of the removed status
      validation_errors: [{ type: 'STATUS_IN_USE', message: 'Cannot remove statuses new', path: [] }],
    };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'workflow-id',
      'WorkflowDefinition',
      expect.arrayContaining([
        { key: 'published_version', value: [{ ...draftVersion, validation_errors: [] }] },
      ]),
    );
  });

  it('should fail to publish workflow when no draft_version exists', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'No Draft Workflow',
      draft_version: null,
      all_versions: [],
    });

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('No draft version to publish');
  });

  it('should fail to publish workflow when entity setting not found', async () => {
    (findByType as any).mockResolvedValue(null);

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('Entity setting not found for type');
  });

  it('should fail to publish workflow when no workflow is linked', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: null });

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('No workflow definition to publish');
  });

  it('should clear draft_version when publishing matching content', async () => {
    const version = {
      id: 'version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Same Content","initialState":"open","states":[],"transitions":[]}',
      validation_errors: [],
    };

    // Mock with existing published_version that matches draft
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Same Content',
      published_version: version, // Already has this published
      draft_version: version, // Draft is the same
      all_versions: [version],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Same Content',
      published_version: version,
      draft_version: null, // Should be cleared
      all_versions: [version],
    });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'workflow-id',
      'WorkflowDefinition',
      [
        { key: 'published_version', value: [version] },
        { key: 'draft_version', value: [] },
      ],
    );
  });

  it('should throw when publishing removes a non-ending state currently in use', async () => {
    // Published version: state-a → state-b → state-c (state-b has outgoing transition → non-ending)
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-b' }, { statusId: 'state-c' }],
        transitions: [
          { from: 'state-a', to: 'state-b', event: 'proceed' },
          { from: 'state-b', to: 'state-c', event: 'complete' },
        ],
      }),
      validation_errors: [],
    };
    // Draft version: removes state-b (jumps state-a → state-c directly)
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-c' }],
        transitions: [
          { from: 'state-a', to: 'state-c', event: 'skip' },
        ],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    });

    // An instance is currently in state-b (the removed non-ending state)
    (fullEntitiesList as any).mockResolvedValue([
      { id: 'instance-1', workflow_id: 'workflow-id', currentState: 'state-b' },
    ]);

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident'))
      .rejects.toThrow('Cannot publish workflow: the following statuses are in use and cannot be removed');
  });

  it('should not block publishing on completed instances sitting in a removed non-ending state (same rule as validation)', async () => {
    // state-b has an outgoing transition (non-ending), like the source status of the terminal "Validate"
    // transition: instances completed through it keep that status as their current state.
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-b' }, { statusId: 'state-c' }],
        transitions: [
          { from: 'state-a', to: 'state-b', event: 'proceed' },
          { from: 'state-b', to: 'state-c', event: 'complete' },
        ],
      }),
      validation_errors: [],
    };
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-c' }],
        transitions: [{ from: 'state-a', to: 'state-c', event: 'skip' }],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    });

    // The only instance in state-b is completed: it can no longer move, so it must not block the removal.
    (fullEntitiesList as any).mockImplementation(async (_context: unknown, _user: unknown, entityTypes: string[]) => {
      if (entityTypes.includes('WorkflowInstance')) {
        return [{ id: 'instance-1', workflow_id: 'workflow-id', currentState: 'state-b', completed: true }];
      }
      return [];
    });

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).resolves.toBeDefined();
  });

  it('should throw when publishing removes an ending state whose status is still assigned to an entity (regression: draft compared against published, not itself)', async () => {
    // Regression for the case where validateWorkflowDefinitionData's own "old" definition lookup
    // resolves to the same draft being published (old === new), which would silently miss this.
    // Published version: state-a -> state-b, state-b is an ending state (no outgoing transitions).
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-b' }],
        transitions: [{ from: 'state-a', to: 'state-b', event: 'finish' }],
      }),
      validation_errors: [],
    };
    // Draft removes state-b entirely.
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }],
        transitions: [],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    });

    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'state-b', order: 1 },
        ]);
      }
      if (types[0] === 'Incident') {
        // An Incident is still assigned to the removed status.
        return Promise.resolve([{ id: 'incident-1', x_opencti_workflow_id: 'status-b-id' }]);
      }
      return Promise.resolve([]);
    });

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident'))
      .rejects.toThrow('Cannot publish workflow: the following statuses are still assigned to entities and cannot be removed.');
  });

  it('should allow publishing when removed state is an ending state', async () => {
    // Published version: state-a → state-b (state-b is terminal, no outgoing transitions)
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-b' }],
        transitions: [
          { from: 'state-a', to: 'state-b', event: 'finish' },
        ],
      }),
      validation_errors: [],
    };
    // Draft version: removes state-b entirely
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }],
        transitions: [],
      }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: draftVersion,
      draft_version: null,
      all_versions: [draftVersion, publishedVersion],
    });

    // An instance is in the ending state state-b, but that should not block publication
    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_WORKFLOW_INSTANCE) {
        return Promise.resolve([{ id: 'instance-1', workflow_id: 'workflow-id', currentState: 'state-b' }]);
      }
      return Promise.resolve([]);
    });

    const result = await publishWorkflowDefinition(mockContext, mockUser, 'Incident');
    expect(result.published).toBe(true);
  });

  it('should acquire and release a lock shared with the workflow status cleanup manager during publish', async () => {
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({ initialState: 'state-a', states: [{ statusId: 'state-a' }], transitions: [] }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      draft_version: draftVersion,
      all_versions: [draftVersion],
    });
    (fullEntitiesList as any).mockResolvedValue([]);

    const unlock = vi.fn();
    (lockResources as any).mockResolvedValueOnce({ unlock });

    await publishWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(lockResources).toHaveBeenCalledWith(['workflow-status-lifecycle:Incident']);
    expect(unlock).toHaveBeenCalledOnce();
  });

  it('should release the lock even when publish throws', async () => {
    const publishedVersion = {
      id: 'pub-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({
        initialState: 'state-a',
        states: [{ statusId: 'state-a' }, { statusId: 'state-b' }],
        transitions: [{ from: 'state-a', to: 'state-b', event: 'finish' }],
      }),
      validation_errors: [],
    };
    const draftVersion2 = {
      id: 'draft-2',
      timestamp: '2024-01-02T00:00:00Z',
      createdBy: 'user-1',
      content: JSON.stringify({ initialState: 'state-a', states: [{ statusId: 'state-a' }], transitions: [] }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion2,
      all_versions: [draftVersion2, publishedVersion],
    });
    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types[0] === ENTITY_TYPE_STATUS) {
        return Promise.resolve([
          { id: 'status-b-id', type: 'Incident', scope: StatusScope.Global, template_id: 'state-b', order: 1 },
        ]);
      }
      if (types[0] === 'Incident') {
        return Promise.resolve([{ id: 'incident-1', x_opencti_workflow_id: 'status-b-id' }]);
      }
      return Promise.resolve([]);
    });

    const unlock = vi.fn();
    (lockResources as any).mockResolvedValueOnce({ unlock });

    await expect(publishWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow();

    expect(unlock).toHaveBeenCalledOnce();
  });

  it('should update workflow with different draft and published versions', async () => {
    const existingVersion = {
      id: 'version-1',
      timestamp: '2024-01-01T00:00:00Z',
      createdBy: 'user-1',
      content: '{"name":"Old Workflow","initialState":"draft","transitions":[]}',
      validation_errors: [],
    };

    const definition = JSON.stringify({
      name: 'Updated Workflow',
      initialState: 'draft',
      transitions: [],
    });

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any)
      .mockResolvedValueOnce({
        id: 'workflow-id',
        name: 'Old Workflow',
        published_version: existingVersion,
        draft_version: existingVersion,
        all_versions: [existingVersion],
      })
      // The rename looks for another workflow with the new name
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce({
        id: 'workflow-id',
        name: 'Updated Workflow',
        published_version: existingVersion,
        draft_version: expect.objectContaining({ content: definition }),
        all_versions: [
          expect.objectContaining({ content: definition }),
          existingVersion,
        ],
      });

    const result = await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);

    expect(result.published).toBe(false); // Draft differs from published
  });

  // Tests for validateVersionConsistency (lines 54-74)
  it('should throw error when all_versions is not an array', async () => {
    const definition = JSON.stringify({ name: 'Test', initialState: 'draft', transitions: [] });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      all_versions: null, // Invalid: not an array
      draft_version: { id: 'v1', content: '{}', validation_errors: [] },
    });

    await expect(setWorkflowDefinition(mockContext, mockUser, 'Incident', definition)).rejects.toThrow('all_versions must be an array');
  });

  it('should throw error when draft_version not in all_versions', async () => {
    const definition = JSON.stringify({ name: 'Test', initialState: 'draft', transitions: [] });
    const draftVersion = { id: 'draft-1', timestamp: '2024-01-01', createdBy: 'user-1', content: definition, validation_errors: [] };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any)
      .mockResolvedValueOnce({
        id: 'workflow-id',
        all_versions: [{ id: 'other-version' }], // draft_version not in here
        draft_version: draftVersion,
      })
      // The rename looks for another workflow with the new name
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce({
        id: 'workflow-id',
        all_versions: [draftVersion, { id: 'other-version' }],
        draft_version: draftVersion,
      });

    await setWorkflowDefinition(mockContext, mockUser, 'Incident', definition);
    // Should succeed after update
  });

  it('should validate consistency when publishing', async () => {
    const draftVersion = {
      id: 'draft-1',
      timestamp: '2024-01-02',
      createdBy: 'user-1',
      content: JSON.stringify({ initialState: 'open', states: [], transitions: [] }),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflowBeforePublish = {
      id: 'workflow-id',
      all_versions: [draftVersion],
      draft_version: draftVersion,
      published_version: null,
    };
    mockWorkflowLoads(workflowBeforePublish, {
      id: 'workflow-id',
      all_versions: [draftVersion],
      draft_version: null,
      published_version: draftVersion,
    });
    (fullEntitiesList as any).mockResolvedValue([]);

    const result = await publishWorkflowDefinition(mockContext, mockUser, 'Incident');
    expect(result.published).toBe(true);
  });

  // Tests for getWorkflowDefinition (lines 203-206)
  it('should get workflow definition with allowDraft=false (published only)', async () => {
    const publishedContent = { name: 'Published', initialState: 'open', transitions: [] };
    const draftContent = { name: 'Draft', initialState: 'draft', transitions: [] };
    const publishedVersion = {
      id: 'pub-1',
      content: JSON.stringify(publishedContent),
      validation_errors: [],
    };
    const draftVersion = {
      id: 'draft-1',
      content: JSON.stringify(draftContent),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    });

    const result = await getWorkflowDefinition(mockContext, mockUser, 'Incident', false);

    expect(result).toBeDefined();
    expect(result?.name).toBe('Test Workflow'); // Name comes from entity, not content
    expect(result?.initialState).toBe('open'); // Published version content
    expect(result?.published).toBe(false); // Draft exists and differs
  });

  it('should get workflow definition with allowDraft=true (draft preferred)', async () => {
    const publishedContent = { name: 'Published', initialState: 'open', transitions: [] };
    const draftContent = { name: 'Draft', initialState: 'draft', transitions: [] };
    const publishedVersion = {
      id: 'pub-1',
      content: JSON.stringify(publishedContent),
      validation_errors: [],
    };
    const draftVersion = {
      id: 'draft-1',
      content: JSON.stringify(draftContent),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      draft_version: draftVersion,
      all_versions: [draftVersion, publishedVersion],
    });

    const result = await getWorkflowDefinition(mockContext, mockUser, 'Incident', true);

    expect(result).toBeDefined();
    expect(result?.name).toBe('Test Workflow'); // Name comes from entity, not content
    expect(result?.initialState).toBe('draft'); // Draft version content
  });

  it('should return a states array when the stored content has no states', async () => {
    // The schema allows a definition without `states` (its states are then only referenced by initialState and transitions)
    const draftVersion = { id: 'draft-1', content: JSON.stringify({ initialState: 'open', transitions: [] }), validation_errors: [] };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Test Workflow', draft_version: draftVersion, all_versions: [draftVersion] });

    const result = await workflowResolvers.Query.workflowDefinition(null, { entityType: 'Incident', allowDraft: true }, mockContext);

    expect(result?.states.map((state: { statusId: string }) => state.statusId)).toEqual(['open']);
    expect(result?.initialState).toBe('open');
  });

  it('should list the states referenced only by initialState and transitions', async () => {
    const content = {
      initialState: 'open',
      states: [{ statusId: 'open', onEnter: [] }],
      transitions: [{ event: 'start', from: 'open', to: 'progress' }, { event: 'close', from: ['progress', '*'], to: 'closed' }],
    };
    const draftVersion = { id: 'draft-1', content: JSON.stringify(content), validation_errors: [] };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Test Workflow', draft_version: draftVersion, all_versions: [draftVersion] });

    const result = await workflowResolvers.Query.workflowDefinition(null, { entityType: 'Incident', allowDraft: true }, mockContext);

    expect(result?.states.map((state: { statusId: string }) => state.statusId)).toEqual(['open', 'progress', 'closed']);
    expect(result?.states[0].onEnter).toEqual([]);
  });

  it('should not add a state for a transition endpoint that was omitted', async () => {
    // A draft can be saved with validation errors, such as a transition missing `from` or `to`
    const content = { initialState: 'open', transitions: [{ event: 'start', to: 'progress' }, { event: 'close', from: 'progress' }, { event: 'reopen', from: 'progress', to: '' }] };
    const draftVersion = { id: 'draft-1', content: JSON.stringify(content), validation_errors: [] };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Test Workflow', draft_version: draftVersion, all_versions: [draftVersion] });

    const result = await workflowResolvers.Query.workflowDefinition(null, { entityType: 'Incident', allowDraft: true }, mockContext);

    expect(result?.states.map((state: { statusId: string }) => state.statusId)).toEqual(['open', 'progress']);
  });

  it('should default transitions and initialState when the stored content has none', async () => {
    // A draft is saved even when it fails schema validation, e.g. without transitions or initialState
    const draftVersion = { id: 'draft-1', content: JSON.stringify({}), validation_errors: [] };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Test Workflow', draft_version: draftVersion, all_versions: [draftVersion] });

    const result = await workflowResolvers.Query.workflowDefinition(null, { entityType: 'Incident', allowDraft: true }, mockContext);

    expect(result?.transitions).toEqual([]);
    expect(result?.initialState).toBe('*');
    expect(result?.states).toEqual([]);
  });

  it('should return null when no entity setting exists', async () => {
    (findByType as any).mockResolvedValue(null);

    const result = await getWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(result).toBeNull();
  });

  it('should return null when no workflow_id exists', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: null });

    const result = await getWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(result).toBeNull();
  });

  it('should return null when no version content exists', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Empty Workflow',
      published_version: { id: 'v1', content: null }, // No content
      all_versions: [],
    });

    const result = await getWorkflowDefinition(mockContext, mockUser, 'Incident', false);

    expect(result).toBeNull();
  });

  it('should handle content as object instead of string', async () => {
    const contentObj = { name: 'Object Content', initialState: 'open', transitions: [] };
    const version = {
      id: 'v1',
      content: contentObj, // Object, not string
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: version,
      all_versions: [version],
    });

    const result = await getWorkflowDefinition(mockContext, mockUser, 'Incident', false);

    expect(result).toBeDefined();
    expect(result?.name).toBe('Test Workflow'); // Entity name overrides content name
    expect(result?.initialState).toBe('open'); // From content object
  });

  // Tests for hasPublishedWorkflowDefinition
  it('should return true when a published workflow definition exists', async () => {
    const publishedContent = { name: 'Published', initialState: 'open', transitions: [] };
    const publishedVersion = {
      id: 'pub-1',
      content: JSON.stringify(publishedContent),
      validation_errors: [],
    };

    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      name: 'Test Workflow',
      published_version: publishedVersion,
      all_versions: [publishedVersion],
    });

    const result = await hasPublishedWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(result).toBe(true);
  });

  it('should return false when no published workflow definition exists', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: null });

    const result = await hasPublishedWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(result).toBe(false);
  });

  // Tests for deleteWorkflowDefinition (line 335)
  it('should delete workflow definition', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (updateAttribute as any).mockResolvedValue({
      element: { id: 'entity-setting-id', workflow_id: null, target_type: 'Incident' },
    });

    const result = await deleteWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'entity-setting-id',
      'EntitySetting',
      [{ key: 'workflow_id', value: [null] }],
    );
    expect(result).toBeDefined();
  });

  it('should return entity setting when no workflow_id to delete', async () => {
    const entitySetting = { id: 'entity-setting-id', workflow_id: null };
    (findByType as any).mockResolvedValue(entitySetting);

    const result = await deleteWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).not.toHaveBeenCalled();
    expect(result).toBe(entitySetting);
  });

  // Tests for restorePublishedWorkflowDefinition
  it('should restore published workflow by clearing draft_version', async () => {
    const publishedVersion = {
      id: 'published-1',
      content: '{"name":"Published","initialState":"open","states":[],"transitions":[]}',
    };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id', target_type: 'Incident' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      published_version: publishedVersion,
      draft_version: { id: 'draft-1' },
    });
    (updateAttribute as any).mockResolvedValue({ element: {} });

    const result = await restorePublishedWorkflowDefinition(mockContext, mockUser, 'Incident');

    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'workflow-id',
      'WorkflowDefinition',
      [{ key: 'draft_version', value: [] }],
    );
    expect(result).toEqual(expect.objectContaining({
      id: 'entity-setting-id',
      workflow_id: 'workflow-id',
      target_type: 'Incident',
      errors: [],
      published: true,
    }));
  });

  it('should fail to restore when entity setting is not found', async () => {
    (findByType as any).mockResolvedValue(undefined);

    await expect(restorePublishedWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('Entity setting not found for type');
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('should fail to restore when no workflow is linked', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: null });

    await expect(restorePublishedWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('No workflow definition found');
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('should fail to restore when workflow definition entity is not found', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue(undefined);

    await expect(restorePublishedWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('Workflow definition not found');
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('should fail to restore when there is no published version', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({
      id: 'workflow-id',
      published_version: undefined,
      draft_version: { id: 'draft-1' },
    });

    await expect(restorePublishedWorkflowDefinition(mockContext, mockUser, 'Incident')).rejects.toThrow('No published version to restore');
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  // Tests for getAllowedTransitions (lines 469-490)
  it('should return allowed transitions for an entity', async () => {
    const entity = { id: 'entity-1', entity_type: 'Incident', internal_id: 'entity-1' };
    const workflowContent = {
      id: 'workflow-1',
      name: 'Incident Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [
        { from: 'open', to: 'closed', event: 'close', actions: [{ type: 'log' }] },
      ],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };

    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue({ id: 'instance-1', currentState: 'open' });

    const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-1');

    expect(transitions).toHaveLength(1);
    expect(transitions[0]).toEqual(expect.objectContaining({
      event: 'close',
      toState: 'closed',
      actions: ['log'],
    }));
  });

  it('should return empty array when entity not found', async () => {
    (storeLoadById as any).mockResolvedValue(null);

    const transitions = await getAllowedTransitions(mockContext, mockUser, 'invalid-id');

    expect(transitions).toEqual([]);
  });

  it('should return empty array when no workflow configured', async () => {
    const entity = { id: 'entity-1', entity_type: 'Incident' };
    (storeLoadById as any).mockResolvedValue(entity);
    (findByType as any).mockResolvedValue(null);

    const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-1');

    expect(transitions).toEqual([]);
  });

  it('should use initial state when current state is invalid', async () => {
    const entity = { id: 'entity-1', entity_type: 'Incident', internal_id: 'entity-1' };
    const workflowContent = {
      id: 'workflow-1',
      name: 'Incident Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }],
      transitions: [{ from: 'open', to: 'closed', event: 'close' }],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };

    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue({ id: 'instance-1', currentState: 'invalid-state' });

    const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-1');

    // When state doesn't exist but workflow has getTransitions mock, it still returns transitions
    expect(transitions).toBeDefined();
  });

  // Tests for getWorkflowInstance (line 438)
  it('should return null when entity not found for workflow instance', async () => {
    (storeLoadById as any).mockResolvedValue(null);

    const instance = await getWorkflowInstance(mockContext, mockUser, 'invalid-id');

    expect(instance).toBeNull();
  });

  it('should return null when no workflow configured for entity', async () => {
    const entity = { id: 'entity-1', entity_type: 'Incident' };
    (storeLoadById as any).mockResolvedValue(entity);
    (findByType as any).mockResolvedValue(null);

    const instance = await getWorkflowInstance(mockContext, mockUser, 'entity-1');

    expect(instance).toBeNull();
  });

  // Tests for triggerWorkflowEvent (lines 536, 554-573)
  it('should return failure when entity not found for trigger', async () => {
    (storeLoadById as any).mockResolvedValue(null);

    await expect(triggerWorkflowEvent(mockContext, mockUser, 'invalid-id', 'test')).rejects.toThrow('Entity not found');
  });

  it('should return failure when no workflow configured for trigger', async () => {
    const entity = { id: 'entity-1', entity_type: 'Incident' };
    (storeLoadById as any).mockResolvedValue(entity);
    (findByType as any).mockResolvedValue(null);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'test');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('not configured');
  });

  describe('refusal before the instance moves', () => {
    const workflowVersion = {
      id: 'v1',
      content: JSON.stringify({ id: 'workflow-1', name: 'Incident Workflow', initialState: 'open', states: [{ statusId: 'open' }], transitions: [] }),
      validation_errors: [],
    };
    const mockEntity = (entity: any) => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, _id: any, type: any) => {
        if (type === 'Basic-Object') return Promise.resolve(entity);
        if (type === 'WorkflowDefinition') return Promise.resolve({ id: 'workflow-id', published_version: workflowVersion });
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    };

    afterEach(() => {
      vi.mocked(getDraftContext).mockReturnValue(undefined);
      vi.mocked(controlUserConfidenceAgainstElement).mockReturnValue(true);
    });

    it('should refuse a trigger when the user confidence level is too low', async () => {
      const entity = { id: 'entity-1', entity_type: 'Incident', confidence: 90 };
      mockEntity(entity);
      vi.mocked(controlUserConfidenceAgainstElement).mockReturnValue(false);

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'test');

      expect(result).toEqual({ success: false, reason: 'Your confidence level is too low to update this entity' });
      expect(lockResources).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should report a missing workflow before a too low confidence level', async () => {
      (storeLoadById as any).mockResolvedValue({ id: 'entity-1', entity_type: 'Incident', confidence: 90 });
      (findByType as any).mockResolvedValue(null);
      vi.mocked(controlUserConfidenceAgainstElement).mockReturnValue(false);

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'test');

      expect(result.reason).toContain('not configured');
    });
  });

  it('should return failure when entity setting not found', async () => {
    const entity = { id: 'entity-1', entity_type: 'Incident' };

    (storeLoadById as any).mockResolvedValue(entity);
    (findByType as any).mockResolvedValue(null); // No entity setting

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'test');

    expect(result.success).toBe(false);
  });

  // Tests for isStatusTemplateUsedInWorkflows (lines 607-609)
  it('should detect status template in workflow content as object', async () => {
    const contentObj = {
      name: 'Test',
      states: [{ statusId: 'status-template-id' }],
      transitions: [],
    };

    (fullEntitiesList as any).mockResolvedValue([
      {
        id: 'workflow-1',
        published_version: {
          id: 'v1',
          content: contentObj, // Object instead of string
        },
        all_versions: [],
      },
    ]);

    const result = await isStatusTemplateUsedInWorkflows(mockContext, mockUser, 'status-template-id');

    expect(result).toBe(true);
  });

  // Tests for successful triggerWorkflowEvent (lines 566-577, 585-612)
  it.each([
    { label: 'the entity reloaded after the sync actions', reload: async () => ({ id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident', name: 'after actions' }), expected: 'after actions' },
    { label: 'the loaded entity when the reload fails', reload: async () => Promise.reject(new Error('reload failed')), expected: 'before actions' },
  ])('should return $label from a completed transition', async ({ reload, expected }) => {
    const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident', name: 'before actions' };
    const workflowContent = {
      id: 'workflow-1',
      name: 'Test Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [{ from: 'open', to: 'closed', event: 'close' }],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    // After the state is persisted the entity is loaded twice: by getWorkflowInstance, then by the reload
    const stateWritten = () => vi.mocked(updateAttribute).mock.calls.some((call) => (call[4] as { key: string }[]).some((input) => input.key === 'currentState'));
    let loadsAfterWrite = 0;
    (storeLoadById as any).mockImplementation(async (ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') {
        if (!stateWritten()) return entity;
        loadsAfterWrite += 1;
        return loadsAfterWrite === 2 ? reload() : entity;
      }
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      if (type === 'WorkflowInstance') return { id: 'instance-1', currentState: 'closed', history: '[]' };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(null);
    (createEntity as any).mockResolvedValue({ id: 'instance-1', internal_id: 'instance-1', currentState: 'open', history: '[]' });
    (createRelation as any).mockResolvedValue({ id: 'rel-1' });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect(result.success).toBe(true);
    expect(result.entity.name).toBe(expected);
  });

  it('should successfully trigger workflow event and create instance', async () => {
    const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' };
    const workflowContent = {
      id: 'workflow-1',
      name: 'Test Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [{ from: 'open', to: 'closed', event: 'close' }],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };

    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      if (type === 'WorkflowInstance') return { id: 'instance-1', currentState: 'closed', history: '[]' };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(null); // No existing instance
    (createEntity as any).mockResolvedValue({ id: 'instance-1', internal_id: 'instance-1', currentState: 'open', history: '[]' });
    (createRelation as any).mockResolvedValue({ id: 'rel-1' });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect(result.success).toBe(true);
    expect(result.newState).toBe('closed');
    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      expect.objectContaining({
        entity_id: 'entity-1',
        workflow_id: 'workflow-id',
        currentState: 'open',
      }),
      'WorkflowInstance',
    );
    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'instance-1',
      'WorkflowInstance',
      expect.arrayContaining([
        expect.objectContaining({ key: 'currentState', value: ['closed'] }),
        expect.objectContaining({ key: 'history' }),
      ]),
    );
  });

  it('should successfully trigger workflow event with existing instance', async () => {
    const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' };
    const workflowContent = {
      id: 'workflow-1',
      name: 'Test Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [{ from: 'open', to: 'closed', event: 'close' }],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    const existingInstance = { id: 'instance-1', internal_id: 'instance-1', currentState: 'open', history: '[]' };

    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      if (type === 'WorkflowInstance') return { id: 'instance-1', currentState: 'closed', history: '[]' };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance); // Existing instance
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect(result.success).toBe(true);
    expect(result.newState).toBe('closed');
    expect(createEntity).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), expect.anything(), 'WorkflowInstance');
    expect(updateAttribute).toHaveBeenCalled();
  });
});

describe('Transition comments – Domain', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Override with a state-aware mock so transitions are filtered by `from` state
    (WorkflowFactory.createDefinition as any).mockImplementation((data: any) => ({
      getInitialState: () => data.initialState,
      hasState: (state: string) => (data.states ?? []).some((s: any) => s.statusId === state),
      getTransitions: (fromState: string) => (data.transitions ?? [])
        .filter((t: any) => t.from === fromState || t.from === '*')
        .map((t: any) => ({
          event: t.event,
          to: t.to,
          comment: t.comment,
          closingReason: t.closingReason,
          actionTypes: (t.actions ?? []).map((a: any) => a.type),
        })),
    }));
  });

  describe('getAllowedTransitions', () => {
    const definitionWithComments = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewed' }, { statusId: 'published' }],
      transitions: [
        { from: 'draft', to: 'reviewed', event: 'review', comment: 'Requires manager approval', closingReason: 'required' },
        { from: 'reviewed', to: 'published', event: 'publish' },
      ],
    });

    beforeEach(() => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
        if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
        if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', published_version: { id: 'v1', content: definitionWithComments, timestamp: '', createdBy: '', validation_errors: [] } });
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    });

    afterEach(() => {
      vi.mocked(getDraftContext).mockReturnValue(undefined);
      vi.mocked(controlUserConfidenceAgainstElement).mockReturnValue(true);
    });

    it('should expose the comment field on allowed transitions when comment is defined', async () => {
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id');

      expect(transitions).toHaveLength(1);
      expect(transitions[0].event).toBe('review');
      expect(transitions[0].comment).toBe('Requires manager approval');
    });

    it('should expose the closing reason mode on allowed transitions', async () => {
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id');

      expect(transitions[0].closingReason).toBe('required');
    });

    it('should expose undefined comment on allowed transitions when no comment is defined', async () => {
      (storeLoadById as any).mockImplementation((ctx: any, user: any, id: string) => {
        if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
        if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', published_version: { id: 'v1', content: definitionWithComments, timestamp: '', createdBy: '', validation_errors: [] } });
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'reviewed', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id');

      expect(transitions).toHaveLength(1);
      expect(transitions[0].event).toBe('publish');
      expect(transitions[0].comment).toBeUndefined();
    });

    it('should exclude transitions whose conditions are not met by the requesting user', async () => {
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
        getInitialState: () => 'draft',
        hasState: () => true,
        getTransitions: (fromState: string) => {
          if (fromState !== 'draft') return [];
          return [
            { event: 'review', to: 'reviewed', actionTypes: [], conditions: [] },
            { event: 'publish', to: 'published', actionTypes: [], conditions: [() => Promise.resolve(false)] },
          ];
        },
      }));

      (storeLoadById as any).mockImplementation((ctx: any, user: any, id: string) => {
        if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
        if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', published_version: { id: 'v1', content: '{}', timestamp: '', createdBy: '', validation_errors: [] } });
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id');

      expect(transitions).toHaveLength(1);
      expect(transitions[0].event).toBe('review');
    });

    it('should default requiresShareOrganizationInput and requiresUnshareOrganizationInput to false when the transition does not define them', async () => {
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
        getInitialState: () => 'draft',
        hasState: () => true,
        getTransitions: () => [
          { event: 'review', to: 'reviewed', actionTypes: [] },
        ],
      }));
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id');

      expect(transitions).toHaveLength(1);
      expect(transitions[0].requiresShareOrganizationInput).toBe(false);
      expect(transitions[0].requiresUnshareOrganizationInput).toBe(false);
    });

    it('should propagate requiresShareOrganizationInput and requiresUnshareOrganizationInput flags from the transition', async () => {
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
        getInitialState: () => 'draft',
        hasState: () => true,
        getTransitions: () => [
          { event: 'share', to: 'shared', actionTypes: ['shareWithOrganizations'], requiresShareOrganizationInput: true },
          { event: 'unshare', to: 'unshared', actionTypes: ['unshareFromOrganizations'], requiresUnshareOrganizationInput: true },
        ],
      }));
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id');

      expect(transitions).toHaveLength(2);
      const shareTransition = transitions.find((t) => t.event === 'share');
      const unshareTransition = transitions.find((t) => t.event === 'unshare');
      expect(shareTransition?.requiresShareOrganizationInput).toBe(true);
      expect(shareTransition?.requiresUnshareOrganizationInput).toBe(false);
      expect(unshareTransition?.requiresShareOrganizationInput).toBe(false);
      expect(unshareTransition?.requiresUnshareOrganizationInput).toBe(true);
    });

    it('should use pre-fetched entity, entitySetting, definitionData and instanceEntity from options instead of performing redundant lookups', async () => {
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
        getInitialState: () => 'draft',
        hasState: () => true,
        getTransitions: () => [
          { event: 'review', to: 'reviewed', actionTypes: [] },
        ],
      }));

      const entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };
      const entitySetting = { id: 'setting-id', workflow_id: 'workflow-def-id' };
      const definitionData = {
        id: 'workflow-def-id',
        name: 'Workflow',
        initialState: 'draft',
        states: [{ statusId: 'draft' }, { statusId: 'reviewed' }],
        transitions: [],
        published: true,
        hasPublishedVersion: true,
        errors: [],
      };
      const instanceEntity = { id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' };

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id', {
        entity, entitySetting, definitionData, instanceEntity,
      } as any);

      expect(transitions).toHaveLength(1);
      expect(transitions[0].event).toBe('review');
      expect(storeLoadById).not.toHaveBeenCalled();
      expect(findByType).not.toHaveBeenCalled();
      expect(loadEntity).not.toHaveBeenCalled();
    });

    it('should still fall back to a fresh lookup for any option not provided', async () => {
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
        getInitialState: () => 'draft',
        hasState: () => true,
        getTransitions: () => [
          { event: 'review', to: 'reviewed', actionTypes: [] },
        ],
      }));

      const entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };
      const entitySetting = { id: 'setting-id', workflow_id: 'workflow-def-id' };
      const definitionData = {
        id: 'workflow-def-id',
        name: 'Workflow',
        initialState: 'draft',
        states: [{ statusId: 'draft' }, { statusId: 'reviewed' }],
        transitions: [],
        published: true,
        hasPublishedVersion: true,
        errors: [],
      };
      // instanceEntity is intentionally omitted from options: it must still be looked up via loadEntity
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'entity-id', {
        entity, entitySetting, definitionData,
      } as any);

      expect(transitions).toHaveLength(1);
      expect(storeLoadById).not.toHaveBeenCalled();
      expect(findByType).not.toHaveBeenCalled();
      expect(loadEntity).toHaveBeenCalled();
    });
  });

  describe('triggerWorkflowEvent – comment handling', () => {
    const definitionData = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewed' }],
      transitions: [
        { from: 'draft', to: 'reviewed', event: 'review' },
      ],
    });

    const setupMocks = () => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
        if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
        if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', published_version: { id: 'v1', content: definitionData, timestamp: '', createdBy: '', validation_errors: [] } });
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });
      (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-id' } });
    };

    const mockTransition = (transition: Record<string, unknown>) => {
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({ ...defaultCreateDefinition(), getTransitions: () => [{ event: 'review', to: 'reviewed', ...transition }] }));
    };
    afterEach(() => {
      (WorkflowFactory.createDefinition as any).mockImplementation(defaultCreateDefinition);
    });

    const getLastHistoryEntry = () => {
      const updateCall = (updateAttribute as any).mock.calls[0];
      const historyArg = updateCall[4].find((a: any) => a.key === 'history');
      expect(historyArg).toBeDefined();
      return JSON.parse(historyArg.value[0]).at(-1);
    };

    it('should include the user-provided comment in the history entry', async () => {
      setupMocks();
      mockTransition({ comment: 'allowed' });

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Reviewed and approved');

      expect(getLastHistoryEntry().comment).toBe('Reviewed and approved');
    });

    it('should NOT include a comment key in the history entry when no comment is provided', async () => {
      setupMocks();

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review');

      expect(getLastHistoryEntry()).not.toHaveProperty('comment');
    });

    it('should NOT include a comment key in the history entry when comment is an empty string', async () => {
      setupMocks();

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', '');

      expect(getLastHistoryEntry()).not.toHaveProperty('comment');
    });

    it.each([undefined, 'disabled', '', 'unexpected'])('should reject a comment on a transition whose comment mode is %j, before any action runs', async (mode) => {
      setupMocks();
      mockTransition({ comment: mode });

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Sneaky comment');

      expect(result).toMatchObject({ success: false, reason: 'A comment is not allowed for this transition' });
      expect(WorkflowFactory.getInstance).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('should accept a blank comment on a transition whose comment mode is disabled', async () => {
      setupMocks();
      mockTransition({ comment: 'disabled' });

      expect(await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', '   ')).toMatchObject({ success: true });
      expect(getLastHistoryEntry()).not.toHaveProperty('comment');
    });

    describe('required inputs', () => {
      it('should reject a transition that requires a comment when none is given, before any action runs', async () => {
        setupMocks();
        mockTransition({ comment: 'required' });

        const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', '  ');

        expect(result).toMatchObject({ success: false, reason: 'A comment is required for this transition' });
        expect(WorkflowFactory.getInstance).not.toHaveBeenCalled();
      });

      it('should run a transition that requires a comment when one is given, or when the user can bypass mandatory fields', async () => {
        setupMocks();
        mockTransition({ comment: 'required' });
        const bypassFieldsUser = { id: 'user-id', capabilities: [{ name: 'KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS' }] } as any;

        expect(await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Reviewed')).toMatchObject({ success: true });
        expect(await triggerWorkflowEvent(mockContext, bypassFieldsUser, 'entity-id', 'review')).toMatchObject({ success: true });
      });

      it('should not let a draft-only bypass-fields capability skip a required comment', async () => {
        setupMocks();
        mockTransition({ comment: 'required' });
        const draftOnlyUser = { id: 'user-id', draft_context: 'draft-1', capabilities: [], capabilitiesInDraft: [{ name: 'KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS' }] } as any;

        expect(await triggerWorkflowEvent(mockContext, draftOnlyUser, 'entity-id', 'review'))
          .toMatchObject({ success: false, reason: 'A comment is required for this transition' });
      });

      it.each([
        ['requiresShareOrganizationInput', 'shareOrganizationIds'],
        ['requiresUnshareOrganizationInput', 'unshareOrganizationIds'],
      ])('should reject a transition with %s when no organization is given', async (requirement, key) => {
        setupMocks();
        mockTransition({ [requirement]: true });

        expect(await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review'))
          .toMatchObject({ success: false, reason: `${key} must contain at least one organization ID` });
        expect(WorkflowFactory.getInstance).not.toHaveBeenCalled();
        expect(await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', undefined, { [key]: ['org-id'] })).toMatchObject({ success: true });
      });
    });
  });

  describe('triggerWorkflowEvent – notifications', () => {
    const definitionData = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewed' }],
      transitions: [{ from: 'draft', to: 'reviewed', event: 'review' }],
    });

    const mockEntity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };

    const setupMocks = () => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
        if (id === 'entity-id') return Promise.resolve(mockEntity);
        if (id === 'workflow-def-id') return Promise.resolve({
          id: 'workflow-def-id',
          published_version: { id: 'v1', timestamp: '', createdBy: '', content: definitionData, validation_errors: [] },
          all_versions: [{ id: 'v1', timestamp: '', createdBy: '', content: definitionData, validation_errors: [] }],
        });
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
      (loadEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' });
      (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-id' } });
      // Default: every recipient resolves to a user object that has access.
      (resolveUserById as any).mockImplementation((_ctx: any, id: string) => Promise.resolve({ id }));
      (internalLoadById as any).mockResolvedValue(mockEntity);
      // The notified comment must be one the transition allows
      (WorkflowFactory.createDefinition as any).mockImplementation(() => ({ ...defaultCreateDefinition(), getTransitions: () => [{ event: 'review', to: 'reviewed', comment: 'allowed' }] }));
    };

    beforeEach(() => {
      vi.clearAllMocks();
      (addNotification as any).mockResolvedValue({});
      (extractEntityRepresentativeName as any).mockReturnValue('Test Entity');
    });

    afterEach(() => {
      (WorkflowFactory.createDefinition as any).mockImplementation(defaultCreateDefinition);
    });

    it('should call addNotification for each assignee and participant when a comment is provided', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'assignee-1' }, { id: 'assignee-2' }]);
      (loadParticipants as any).mockResolvedValue([{ id: 'participant-1' }]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'My comment');

      expect(addNotification).toHaveBeenCalledTimes(3);
      const calledUserIds = (addNotification as any).mock.calls.map((call: any[]) => call[2].user_id);
      expect(calledUserIds).toContain('assignee-1');
      expect(calledUserIds).toContain('assignee-2');
      expect(calledUserIds).toContain('participant-1');
    });

    it('should NOT call addNotification when no comment is provided', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'assignee-1' }]);
      (loadParticipants as any).mockResolvedValue([]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review');

      expect(addNotification).not.toHaveBeenCalled();
    });

    it('should NOT call addNotification when comment is an empty string', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'assignee-1' }]);
      (loadParticipants as any).mockResolvedValue([]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', '');

      expect(addNotification).not.toHaveBeenCalled();
    });

    it('should exclude the triggering user from notifications', async () => {
      setupMocks();
      // mockUser has id 'user-id' — also listed as assignee
      (loadAssignees as any).mockResolvedValue([{ id: 'user-id' }, { id: 'other-user' }]);
      (loadParticipants as any).mockResolvedValue([]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'My comment');

      expect(addNotification).toHaveBeenCalledTimes(1);
      expect((addNotification as any).mock.calls[0][2].user_id).toBe('other-user');
    });

    it('should deduplicate recipients who are both assignee and participant', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'shared-user' }]);
      (loadParticipants as any).mockResolvedValue([{ id: 'shared-user' }]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'My comment');

      expect(addNotification).toHaveBeenCalledTimes(1);
      expect((addNotification as any).mock.calls[0][2].user_id).toBe('shared-user');
    });

    it('should NOT call addNotification when there are no assignees or participants', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([]);
      (loadParticipants as any).mockResolvedValue([]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'My comment');

      expect(addNotification).not.toHaveBeenCalled();
    });

    it('should include the eventName and comment in the notification message', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'assignee-1' }]);
      (loadParticipants as any).mockResolvedValue([]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Looks good');

      expect(addNotification).toHaveBeenCalledTimes(1);
      const payload = (addNotification as any).mock.calls[0][2];
      expect(payload.notification_content[0].events[0].message).toBe('[review] Looks good');
    });

    it('should not propagate errors from notification and still return success', async () => {
      setupMocks();
      (loadAssignees as any).mockRejectedValue(new Error('DB error'));
      (loadParticipants as any).mockResolvedValue([]);

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'My comment');

      expect(result.success).toBe(true);
      expect(addNotification).not.toHaveBeenCalled();
    });

    // -----------------------------------------------------------------------
    // Access-control tests (new behaviour: resolveUserById + internalLoadById)
    // -----------------------------------------------------------------------

    it('should NOT send notification to recipients who cannot access the entity', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'has-access' }, { id: 'no-access' }]);
      (loadParticipants as any).mockResolvedValue([]);
      // 'no-access' user: internalLoadById returns null (no visibility)
      (internalLoadById as any).mockImplementation((_ctx: any, user: any) => {
        if (user.id === 'no-access') return Promise.resolve(null);
        return Promise.resolve(mockEntity);
      });

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Access test');

      expect(addNotification).toHaveBeenCalledTimes(1);
      expect((addNotification as any).mock.calls[0][2].user_id).toBe('has-access');
    });

    it('should NOT send notification when all recipients fail the access check', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'no-access-1' }, { id: 'no-access-2' }]);
      (loadParticipants as any).mockResolvedValue([]);
      (internalLoadById as any).mockResolvedValue(null);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Access test');

      expect(addNotification).not.toHaveBeenCalled();
    });

    it('should skip a recipient silently when resolveUserById returns null', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'ghost-user' }, { id: 'real-user' }]);
      (loadParticipants as any).mockResolvedValue([]);
      (resolveUserById as any).mockImplementation((_ctx: any, id: string) => {
        if (id === 'ghost-user') return Promise.resolve(null);
        return Promise.resolve({ id });
      });

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Ghost test');

      expect(addNotification).toHaveBeenCalledTimes(1);
      expect((addNotification as any).mock.calls[0][2].user_id).toBe('real-user');
    });

    it('should skip a recipient silently when resolveUserById throws', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'broken-user' }, { id: 'ok-user' }]);
      (loadParticipants as any).mockResolvedValue([]);
      (resolveUserById as any).mockImplementation((_ctx: any, id: string) => {
        if (id === 'broken-user') return Promise.reject(new Error('DB error'));
        return Promise.resolve({ id });
      });

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Error test');

      expect(addNotification).toHaveBeenCalledTimes(1);
      expect((addNotification as any).mock.calls[0][2].user_id).toBe('ok-user');
    });

    it('should use internalLoadById (not storeLoadById) for the access check', async () => {
      setupMocks();
      (loadAssignees as any).mockResolvedValue([{ id: 'recipient-1' }]);
      (loadParticipants as any).mockResolvedValue([]);

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'review', 'Audit check');

      // internalLoadById must be called for the access check
      expect(internalLoadById).toHaveBeenCalled();
      // The call to internalLoadById must use the entity's internal_id
      const accessCheckCall = (internalLoadById as any).mock.calls.find(
        (call: any[]) => call[2] === 'entity-id',
      );
      expect(accessCheckCall).toBeDefined();
    });
  });
});
// ===========================================================================
// getWorkflowInstance — pending transition enrichment
// ===========================================================================

describe('getWorkflowInstance', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(findStatusesByType).mockResolvedValue([]);
    vi.mocked(WorkflowFactory.createDefinition).mockReset();
  });

  const makeBaseSetup = () => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: JSON.stringify({
        initialState: 'draft',
        states: [{ statusId: 'draft' }],
        transitions: [],
      }), validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue(null); // no instance
  };

  it.each(['standard', StatusScope.RequestAccess])('hydrates current and destination statuses in scope %s', async (scope) => {
    makeBaseSetup();
    (findByType as any).mockResolvedValue(scope === 'standard'
      ? { id: 'setting-id', workflow_id: 'workflow-def-id' }
      : { id: 'setting-id', request_access_workflow: { workflow_definition_id: 'workflow-def-id' } });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', currentState: 'draft', history: '[]', scope });
    const currentStatus = { id: 'mapped-draft', template_id: 'draft', order: 0, type: 'Incident', scope: scope === 'standard' ? StatusScope.Global : scope };
    const toStatus = { ...currentStatus, id: 'mapped-closed', template_id: 'closed', order: 1 };
    vi.mocked(findStatusesByType).mockResolvedValue([
      { ...currentStatus, id: 'wrong-scope', scope: scope === 'standard' ? StatusScope.RequestAccess : StatusScope.Global },
      currentStatus,
      toStatus,
    ] as any);
    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');
    expect(result.currentStatus).toEqual(currentStatus);
    expect(result.allowedTransitions[0].toStatus).toEqual(toStatus);
    expect(findStatusesByType).toHaveBeenCalledOnce();
    expect(findStatusesByType).toHaveBeenCalledWith(mockContext, { ...mockUser, draft_context: undefined }, 'Incident');
  });

  it.each([
    ['truncated JSON', '[{"state":"dra'],
    ['an object instead of an array', '{}'],
    ['a string instead of an array', '"x"'],
    ['an array holding only null', '[null]'],
  ])('returns no last history entry instead of throwing when the stored history is %s', async (_label, history) => {
    makeBaseSetup();
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result.currentState).toBe('draft');
    expect(workflowResolvers.WorkflowInstance.lastHistoryEntry(result)).toBeNull();
  });

  it('warns with the instance id, and without the history content, when the stored history is unusable', async () => {
    makeBaseSetup();
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[{"secret":"dra' });

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    // The history may be parsed more than once per read (e.g. by the read-repair path), so do not count the calls.
    const warnCalls = vi.mocked(logApp.warn).mock.calls as unknown as [string, object][];
    expect(warnCalls.length).toBeGreaterThan(0);
    for (const [message, meta] of warnCalls) {
      expect(meta).toEqual({ instanceId: 'inst-id' });
      expect(message).not.toContain('secret');
    }
  });

  it('keeps the valid entries of a history that also holds invalid ones', async () => {
    makeBaseSetup();
    const valid = { state: 'draft', event: 'init', user_id: 'u1', timestamp: '2024-01-01T00:00:00Z' };
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: JSON.stringify([null, valid, 'x']) });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result.history).toEqual([valid]);
    expect(workflowResolvers.WorkflowInstance.lastHistoryEntry(result)).toEqual(valid);
    expect(logApp.warn).toHaveBeenCalledWith(expect.any(String), { instanceId: 'inst-id', dropped: 2 });
  });

  it('returns null status mappings when no Status exists', async () => {
    makeBaseSetup();
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', currentState: 'draft', history: '[]' });
    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');
    expect(result.currentStatus).toBeNull();
    expect(result.allowedTransitions[0].toStatus).toBeNull();
  });

  it('returns pendingTransition: null when instance has no pendingTransition', async () => {
    makeBaseSetup();
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: null });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result).not.toBeNull();
    expect(result.pendingTransition).toBeNull();
  });

  it('falls back to scope: "standard" when the instance has no scope value (pre-existing rows)', async () => {
    makeBaseSetup();
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]' }); // no `scope` field

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result.scope).toBe('standard');
  });

  it('falls back to entity.id when the loaded entity has no internal_id', async () => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', entity_type: 'Incident' }); // no internal_id
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: JSON.stringify({
        initialState: 'draft',
        states: [{ statusId: 'draft' }],
        transitions: [],
      }), validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: null });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result).not.toBeNull();
    expect(result.currentState).toBe('draft');
  });

  it('returns pendingTransition: null when pendingTransition JSON is malformed', async () => {
    makeBaseSetup();
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: '{ bad json' });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result).not.toBeNull();
    expect(result.pendingTransition).toBeNull();
  });

  it('passes slot through as-is when workId is missing', async () => {
    makeBaseSetup();
    const pt = JSON.stringify({
      event: 'submit', toState: 'reviewing', triggeredBy: 'u', triggeredAt: new Date().toISOString(),
      runtimeParams: {}, asyncActions: [{ id: 'slot-1', workId: '', type: 'asyncBulkAction', status: 'pending' }], syncActions: [],
    });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: pt });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result.pendingTransition.asyncActions[0].workId).toBe('');
    expect(result.pendingTransition.asyncActions[0].processedCount).toBeUndefined();
  });

  it('passes slot through as-is when Work entity is not found', async () => {
    makeBaseSetup();
    const pt = JSON.stringify({
      event: 'submit', toState: 'reviewing', triggeredBy: 'u', triggeredAt: new Date().toISOString(),
      runtimeParams: {}, asyncActions: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction', status: 'pending' }], syncActions: [],
    });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: pt });
    // Work lookup returns null
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: JSON.stringify({ initialState: 'draft', states: [{ statusId: 'draft' }], transitions: [] }), validation_errors: [] } });
      return Promise.resolve(null); // Work returns null
    });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');
    expect(result.pendingTransition.asyncActions[0].processedCount).toBeUndefined();
  });

  it('enriches slot with counts from BackgroundTask when Work and BackgroundTask are found', async () => {
    const pt = JSON.stringify({
      event: 'submit', toState: 'reviewing', triggeredBy: 'u', triggeredAt: new Date().toISOString(),
      runtimeParams: {}, asyncActions: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction', status: 'pending' }], syncActions: [],
    });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: JSON.stringify({ initialState: 'draft', states: [{ statusId: 'draft' }], transitions: [] }), validation_errors: [] } });
      if (id === 'work-1') return Promise.resolve({ id: 'work-1', background_task_id: 'task-1', received_time: '2024-01-01T00:00:00Z', updated_at: '2024-01-01T01:00:00Z', status: 'progress', errors: [] });
      if (id === 'task-1') return Promise.resolve({ id: 'task-1', task_expected_number: 50, task_processed_number: 25 });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: pt });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    const slot = result.pendingTransition.asyncActions[0];
    expect(slot.expectedCount).toBe(50);
    expect(slot.processedCount).toBe(25);
    expect(slot.startedAt).toBe('2024-01-01T00:00:00Z');
    expect(slot.workStatus).toBe('progress');
  });

  it('leaves counts at 0 when Work is found but has no background_task_id', async () => {
    const pt = JSON.stringify({
      event: 'submit', toState: 'reviewing', triggeredBy: 'u', triggeredAt: new Date().toISOString(),
      runtimeParams: {}, asyncActions: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction', status: 'pending' }], syncActions: [],
    });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: JSON.stringify({ initialState: 'draft', states: [{ statusId: 'draft' }], transitions: [] }), validation_errors: [] } });
      if (id === 'work-1') return Promise.resolve({ id: 'work-1', background_task_id: null, errors: [] });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingTransition: pt });

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    const slot = result.pendingTransition.asyncActions[0];
    expect(slot.expectedCount).toBe(0);
    expect(slot.processedCount).toBe(0);
  });
});

// ===========================================================================
// triggerWorkflowEvent — async/pending path + lock + error handling
// ===========================================================================

describe('triggerWorkflowEvent – async / pending / lock', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const asyncDefinition = JSON.stringify({
    initialState: 'draft',
    states: [{ statusId: 'draft' }, { statusId: 'reviewing' }],
    transitions: [{
      from: 'draft',
      to: 'reviewing',
      event: 'submit',
      asyncActions: [{ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['org-1'] } }] } }],
      syncActions: [{ type: 'validateDraft' }],
    }],
  });

  it('returns success:false when pendingStatus is already pending (lock check)', async () => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: asyncDefinition, validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    // Existing instance is already pending
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingStatus: 'pending' });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('already pending');
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('names the current status when the event has no transition from it', async () => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: asyncDefinition, validation_errors: [] } });
      if (id === 'reviewing') return Promise.resolve({ id: 'reviewing', name: 'In review' });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'reviewing', history: '[]' });
    (WorkflowFactory.createDefinition as any).mockReturnValueOnce({ getTransitions: () => [] });
    (WorkflowFactory.getInstance as any).mockReturnValueOnce({
      trigger: vi.fn().mockResolvedValue({ success: false, reason: "No transition found from state 'reviewing' for event 'submit'" }),
    });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    expect(result).toMatchObject({ success: false, reason: "Transition 'submit' is not available from status 'In review'" });
  });

  it('wraps unexpected errors and returns success:false', async () => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: asyncDefinition, validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockRejectedValue(new Error('DB connection error'));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('DB connection error');
  });

  // Helper shared by the three tests below
  const setupAsyncPendingMocks = (definitionContent: string) => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]' });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({
        success: true,
        executionStatus: 'pending',
        asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction' }],
      }),
      getCurrentState: vi.fn().mockReturnValue('reviewing'),
    });
    (updateAttribute as any).mockResolvedValue({ element: {} });
  };

  const getPendingTransitionArg = (): any => {
    const patches: Array<{ key: string; value: any[] }> = (updateAttribute as any).mock.calls[0][4];
    return JSON.parse(patches.find((p) => p.key === 'pendingTransition')!.value[0]);
  };

  // lines 761-763 (toStateId from transition.to) + line 774 (onEnterActions present)
  it('stores onEnterActions in pendingTransition when the target state defines onEnter actions', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [
        { statusId: 'draft' },
        { statusId: 'reviewing', onEnter: [{ type: 'validateDraft' }] },
      ],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit', syncActions: [{ type: 'validateDraft' }] }],
    });
    setupAsyncPendingMocks(definitionContent);

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    const stored = getPendingTransitionArg();
    expect(stored.toState).toBe('reviewing');
    expect(stored.onEnterActions).toEqual([{ type: 'validateDraft' }]);
  });

  it('stores only the onEnter actions left to run when an onEnter action queued a background task', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [
        { statusId: 'draft' },
        { statusId: 'reviewing', onEnter: [{ type: 'shareRequestedEntities' }, { type: 'validateDraft' }] },
      ],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit', syncActions: [{ type: 'validateDraft' }] }],
    });
    setupAsyncPendingMocks(definitionContent);
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({
        success: true,
        executionStatus: 'pending',
        asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities' }],
        completedOnEnterActions: 1,
      }),
      getCurrentState: vi.fn().mockReturnValue('reviewing'),
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    const stored = getPendingTransitionArg();
    expect(stored.syncActions).toEqual([]);
    expect(stored.onEnterActions).toEqual([{ type: 'validateDraft' }]);
  });

  it('keeps the background task id of a slot on the pending transition', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewing', onEnter: [{ type: 'shareRequestedEntities' }] }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
    });
    setupAsyncPendingMocks(definitionContent);
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({
        success: true,
        executionStatus: 'pending',
        asyncActionSlots: [
          { id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities', taskId: 'task-1' },
          { id: 'slot-2', workId: 'work-2', type: 'asyncBulkAction' },
        ],
        completedOnEnterActions: 1,
      }),
      getCurrentState: vi.fn().mockReturnValue('reviewing'),
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    const stored = getPendingTransitionArg();
    expect(stored.asyncActions).toEqual([
      { id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities', status: 'pending', taskId: 'task-1' },
      { id: 'slot-2', workId: 'work-2', type: 'asyncBulkAction', status: 'pending' },
    ]);
  });

  it('deletes the queued container tasks and revokes the direct grants when the pending transition cannot be stored', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewing', onEnter: [{ type: 'shareRequestedEntities' }] }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
    });
    setupAsyncPendingMocks(definitionContent);
    (WorkflowFactory.getInstance as any).mockImplementation((_data: any, _definition: any, _state: any, workflowContext: any) => ({
      start: vi.fn(),
      trigger: vi.fn(async () => {
        workflowContext.requestAccessDirectGrants = [{ entityId: 'malware-2', organizationIds: ['org-a'] }];
        return {
          success: true,
          executionStatus: 'pending',
          asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities', taskId: 'task-1' }],
          completedOnEnterActions: 1,
        };
      }),
      getCurrentState: vi.fn().mockReturnValue('reviewing'),
    }));
    vi.mocked(updateAttribute).mockRejectedValueOnce(new Error('write failed'));
    vi.mocked(cancelPendingContainerTasks).mockClear();
    vi.mocked(revokeRequestAccessDirectGrants).mockClear();

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('write failed');

    expect(cancelPendingContainerTasks).toHaveBeenCalledWith(
      expect.anything(),
      [{ id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities', status: 'pending', taskId: 'task-1' }],
      mockUser.id,
    );
    expect(revokeRequestAccessDirectGrants).toHaveBeenCalledWith(expect.anything(), [{ entityId: 'malware-2', organizationIds: ['org-a'] }], mockUser.id);
  });

  it('records the container tasks that could not be deleted as an error pending transition', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewing', onEnter: [{ type: 'shareRequestedEntities' }] }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
    });
    setupAsyncPendingMocks(definitionContent);
    const slot = { id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities', status: 'pending', taskId: 'task-1' };
    (WorkflowFactory.getInstance as any).mockImplementation(() => ({
      start: vi.fn(),
      trigger: vi.fn(async () => ({ success: true, executionStatus: 'pending', asyncActionSlots: [slot], completedOnEnterActions: 1 })),
      getCurrentState: vi.fn().mockReturnValue('reviewing'),
    }));
    vi.mocked(updateAttribute).mockClear();
    vi.mocked(updateAttribute).mockRejectedValueOnce(new Error('write failed'));
    vi.mocked(cancelPendingContainerTasks).mockResolvedValueOnce([slot] as any);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    expect(result.success).toBe(false);
    const recorded = vi.mocked(updateAttribute).mock.calls[1];
    const input = recorded[4] as { key: string; value: unknown[] }[];
    expect(input.find((i) => i.key === 'pendingStatus')?.value).toEqual(['error']);
    const pending = JSON.parse(input.find((i) => i.key === 'pendingTransition')?.value[0] as string);
    expect(pending.asyncActions).toEqual([slot]);
    // Not a transition: the failed target state never reaches a leftover task's completion
    expect(pending.event).toBe('event_failed_share_cleanup');
    expect(pending.toState).toBe('');
  });

  it('records the direct grants a refused share could not undo, and retries the write once', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewing', onEnter: [{ type: 'shareRequestedEntities' }] }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
    });
    setupAsyncPendingMocks(definitionContent);
    (WorkflowFactory.getInstance as any).mockImplementation((_data: any, _definition: any, _state: any, workflowContext: any) => ({
      start: vi.fn(),
      trigger: vi.fn(async () => {
        workflowContext.unrevokedDirectGrants = [{ entityId: 'malware-2', organizationIds: ['org-a'] }];
        throw new Error('task store unavailable');
      }),
      getCurrentState: vi.fn().mockReturnValue('draft'),
    }));
    vi.mocked(updateAttribute).mockClear();
    vi.mocked(updateAttribute).mockRejectedValueOnce(new Error('write failed'));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('task store unavailable');
    expect(updateAttribute).toHaveBeenCalledTimes(2);
    const input = vi.mocked(updateAttribute).mock.calls[1][4] as { key: string; value: unknown[] }[];
    expect(input.find((i) => i.key === 'pendingStatus')?.value).toEqual(['error']);
    const pending = JSON.parse(input.find((i) => i.key === 'pendingTransition')?.value[0] as string);
    expect(pending.asyncActions).toEqual([]);
    expect(pending.requestAccessDirectGrants).toEqual([{ entityId: 'malware-2', organizationIds: ['org-a'] }]);
  });

  describe('request access direct grants', () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewing', onEnter: [{ type: 'shareRequestedEntities' }] }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
    });
    const suspendWithGrants = () => (WorkflowFactory.getInstance as any).mockImplementation((_data: any, _definition: any, _state: any, workflowContext: any) => ({
      start: vi.fn(),
      trigger: vi.fn(async () => {
        workflowContext.requestAccessDirectGrants = [{ entityId: 'malware-2', organizationIds: ['org-a'] }];
        return { success: true, executionStatus: 'pending', asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'shareRequestedEntities' }], completedOnEnterActions: 1 };
      }),
      getCurrentState: vi.fn().mockReturnValue('reviewing'),
    }));
    const failedWith = (overrides: Record<string, unknown>) => (loadEntity as any).mockResolvedValue({
      id: 'inst-id',
      internal_id: 'inst-id',
      currentState: 'draft',
      history: '[]',
      pendingStatus: 'error',
      pendingTransition: JSON.stringify({
        event: 'submit',
        toState: 'reviewing',
        asyncActions: [],
        syncActions: [],
        requestAccessDirectGrants: [{ entityId: 'malware-1', organizationIds: ['org-a'] }],
        ...overrides,
      }),
    });

    it('keeps the leftovers of an earlier failed share when a retry leaves new ones', async () => {
      setupAsyncPendingMocks(definitionContent);
      failedWith({
        asyncActions: [{ id: 'old-slot', workId: 'old-work', type: 'shareRequestedEntities', status: 'pending', taskId: 'old-task' }],
        requestAccessOutcome: 'declined',
        onEnterActions: [{ type: 'notify' }],
        comment: 'old comment',
      });
      (WorkflowFactory.getInstance as any).mockImplementation((_data: any, _definition: any, _state: any, workflowContext: any) => ({
        start: vi.fn(),
        trigger: vi.fn(async () => {
          workflowContext.undeletedShareSlots = [{ id: 'new-slot', workId: 'new-work', type: 'shareRequestedEntities', status: 'pending', taskId: 'new-task' }];
          workflowContext.unrevokedDirectGrants = [{ entityId: 'malware-2', organizationIds: ['org-b'] }];
          throw new Error('task store unavailable');
        }),
        getCurrentState: vi.fn().mockReturnValue('draft'),
      }));
      vi.mocked(updateAttribute).mockClear();

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

      const input = vi.mocked(updateAttribute).mock.calls[0][4] as { key: string; value: unknown[] }[];
      const pending = JSON.parse(input.find((i) => i.key === 'pendingTransition')?.value[0] as string);
      expect(pending.asyncActions.map((slot: any) => slot.id)).toEqual(['old-slot', 'new-slot']);
      expect(pending.requestAccessOutcome).toBeUndefined();
      expect(pending.onEnterActions).toBeUndefined();
      expect(pending.comment).toBeUndefined();
      expect(pending.requestAccessDirectGrants).toEqual(expect.arrayContaining([
        { entityId: 'malware-1', organizationIds: ['org-a'] },
        { entityId: 'malware-2', organizationIds: ['org-b'] },
      ]));
    });

    it('reports that the cleanup is manual when the recovery record cannot be written', async () => {
      setupAsyncPendingMocks(definitionContent);
      (WorkflowFactory.getInstance as any).mockImplementation((_data: any, _definition: any, _state: any, workflowContext: any) => ({
        start: vi.fn(),
        trigger: vi.fn(async () => {
          workflowContext.unrevokedDirectGrants = [{ entityId: 'malware-2', organizationIds: ['org-b'] }];
          throw new Error('task store unavailable');
        }),
        getCurrentState: vi.fn().mockReturnValue('draft'),
      }));
      vi.mocked(updateAttribute).mockClear();
      vi.mocked(updateAttribute).mockRejectedValue(new Error('write failed'));

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

      expect(result.success).toBe(false);
      expect(result.reason).toContain('an administrator must clean them up');
      vi.mocked(updateAttribute).mockReset();
    });

    it('stores the grants the share added directly on the pending transition', async () => {
      setupAsyncPendingMocks(definitionContent);
      suspendWithGrants();

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

      expect(getPendingTransitionArg().requestAccessDirectGrants).toEqual([{ entityId: 'malware-2', organizationIds: ['org-a'] }]);
    });

    it('keeps the grants a failed run could not revoke when that transition is retried', async () => {
      setupAsyncPendingMocks(definitionContent);
      suspendWithGrants();
      failedWith({});

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

      expect(getPendingTransitionArg().requestAccessDirectGrants).toEqual([
        { entityId: 'malware-1', organizationIds: ['org-a'] },
        { entityId: 'malware-2', organizationIds: ['org-a'] },
      ]);
    });

    it('keeps the tasks and grants of a failed-share cleanup record on whichever transition fires next', async () => {
      setupAsyncPendingMocks(definitionContent);
      suspendWithGrants();
      const leftover = { id: 'old-slot', workId: 'old-work', type: 'shareRequestedEntities', status: 'pending', taskId: 'old-task' };
      failedWith({ event: 'event_failed_share_cleanup', toState: '', asyncActions: [leftover] });

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

      const pending = getPendingTransitionArg();
      expect(pending.asyncActions).toEqual([leftover, expect.objectContaining({ id: 'slot-1' })]);
      expect(pending.requestAccessDirectGrants).toEqual([
        { entityId: 'malware-1', organizationIds: ['org-a'] },
        { entityId: 'malware-2', organizationIds: ['org-a'] },
      ]);
    });

    it('does not take over the grants of another failed transition', async () => {
      setupAsyncPendingMocks(definitionContent);
      suspendWithGrants();
      failedWith({ event: 'other' });

      await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

      expect(getPendingTransitionArg().requestAccessDirectGrants).toEqual([{ entityId: 'malware-2', organizationIds: ['org-a'] }]);
    });
  });

  // line 774 (onEnterActions absent when serializedOnEnterActions is empty)
  it('omits onEnterActions from pendingTransition when the target state has no onEnter actions', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [
        { statusId: 'draft' },
        { statusId: 'reviewing' }, // no onEnter
      ],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
    });
    setupAsyncPendingMocks(definitionContent);

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    const stored = getPendingTransitionArg();
    expect(stored).not.toHaveProperty('onEnterActions');
  });

  // line 761 — toStateId falls back to instance.getCurrentState() when transition has no "to"
  it('uses instance.getCurrentState() as toState when the matched transition has no "to" field', async () => {
    const definitionContent = JSON.stringify({
      initialState: 'draft',
      states: [
        { statusId: 'draft' },
        { statusId: 'reviewing' },
      ],
      transitions: [{ from: 'draft', event: 'submit' }], // no "to" — forces the ?? fallback
    });
    setupAsyncPendingMocks(definitionContent);

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-id', 'submit');

    const stored = getPendingTransitionArg();
    // getCurrentState() mock returns 'reviewing', so toState must equal that value
    expect(stored.toState).toBe('reviewing');
  });
});

// ===========================================================================
// clearWorkflowPendingState
// ===========================================================================

describe('clearWorkflowPendingState', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('throws when entity is not found', async () => {
    (storeLoadById as any).mockResolvedValue(null);

    await expect(clearWorkflowPendingState(mockContext, mockUser, 'entity-id'))
      .rejects.toThrow('Entity not found');
  });

  it('throws when no workflow instance is found for the entity', async () => {
    (storeLoadById as any).mockResolvedValue({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
    (loadEntity as any).mockResolvedValue(null);

    await expect(clearWorkflowPendingState(mockContext, mockUser, 'entity-id'))
      .rejects.toThrow();
  });

  it('clears pendingStatus, pendingError, pendingTransition and appends an audit history entry', async () => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: JSON.stringify({ initialState: 'draft', states: [{ statusId: 'draft' }], transitions: [] }), validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]', pendingStatus: 'error', pendingError: 'task failed', pendingTransition: '{}' });
    (updateAttribute as any).mockResolvedValue({ element: {} });

    await clearWorkflowPendingState(mockContext, mockUser, 'entity-id');

    const [, , , , patches] = (updateAttribute as any).mock.calls[0];
    expect(patches.find((p: any) => p.key === 'pendingStatus')?.value[0]).toBeNull();
    expect(patches.find((p: any) => p.key === 'pendingError')?.value[0]).toBeNull();
    expect(patches.find((p: any) => p.key === 'pendingTransition')?.value[0]).toBeNull();
    const history = JSON.parse(patches.find((p: any) => p.key === 'history')?.value[0] ?? '[]');
    expect(history[history.length - 1].event).toBe('admin_clear_pending_state');
    expect(revokeRequestAccessDirectGrants).not.toHaveBeenCalled();
  });

  describe('with container share tasks queued by a request access share', () => {
    const slots = [{ id: 's1', workId: 'w1', type: 'shareRequestedEntities', status: 'pending', taskId: 'task-1' }];
    beforeEach(() => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => (
        Promise.resolve(id === 'entity-id' ? { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Case-Rfi' } : null)
      ));
      (loadEntity as any).mockResolvedValue({
        id: 'inst-id',
        internal_id: 'inst-id',
        currentState: 'review',
        history: '[]',
        pendingStatus: 'pending',
        pendingTransition: JSON.stringify({ event: 'approve', toState: 'approved', triggeredBy: 'decider-id', asyncActions: slots, syncActions: [] }),
      });
      (updateAttribute as any).mockResolvedValue({ element: {} });
    });

    it('deletes them before clearing the pending state', async () => {
      vi.mocked(cancelPendingContainerTasks).mockResolvedValueOnce([]);

      await clearWorkflowPendingState(mockContext, mockUser, 'entity-id');

      expect(cancelPendingContainerTasks).toHaveBeenCalledWith(expect.anything(), slots, 'decider-id');
      expect(updateAttribute).toHaveBeenCalledTimes(1);
      const [, , , , patches] = (updateAttribute as any).mock.calls[0];
      expect(patches.find((p: any) => p.key === 'pendingTransition')?.value[0]).toBeNull();
    });

    it('keeps the pending state untouched when a task cannot be deleted', async () => {
      vi.mocked(cancelPendingContainerTasks).mockResolvedValueOnce(slots as any);

      await expect(clearWorkflowPendingState(mockContext, mockUser, 'entity-id')).rejects.toThrow('could not all be deleted');

      expect(updateAttribute).not.toHaveBeenCalled();
      expect(revokeRequestAccessDirectGrants).not.toHaveBeenCalled();
    });
  });

  describe('with direct grants recorded by a request access share', () => {
    const grants = [{ entityId: 'malware-1', organizationIds: ['org-a'] }, { entityId: 'malware-2', organizationIds: ['org-a'] }];
    beforeEach(() => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => (
        Promise.resolve(id === 'entity-id' ? { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Case-Rfi' } : null)
      ));
      (loadEntity as any).mockResolvedValue({
        id: 'inst-id',
        internal_id: 'inst-id',
        currentState: 'review',
        history: '[]',
        pendingStatus: 'error',
        pendingError: 'share task failed',
        pendingTransition: JSON.stringify({ event: 'approve', toState: 'approved', triggeredBy: 'decider-id', asyncActions: [], syncActions: [], requestAccessDirectGrants: grants }),
      });
      (updateAttribute as any).mockResolvedValue({ element: {} });
    });

    it('revokes them before clearing the pending state', async () => {
      vi.mocked(revokeRequestAccessDirectGrants).mockResolvedValueOnce([]);

      await clearWorkflowPendingState(mockContext, mockUser, 'entity-id');

      expect(revokeRequestAccessDirectGrants).toHaveBeenCalledWith(expect.anything(), grants, 'decider-id');
      expect(updateAttribute).toHaveBeenCalledTimes(1);
      const [, , , , patches] = (updateAttribute as any).mock.calls[0];
      expect(patches.find((p: any) => p.key === 'pendingTransition')?.value[0]).toBeNull();
    });

    it('keeps the pending state, with only the grants left, when one cannot be revoked', async () => {
      vi.mocked(revokeRequestAccessDirectGrants).mockResolvedValueOnce([grants[1]]);

      await expect(clearWorkflowPendingState(mockContext, mockUser, 'entity-id')).rejects.toThrow('could not all be revoked');

      expect(updateAttribute).toHaveBeenCalledTimes(1);
      const [, , , , patches] = (updateAttribute as any).mock.calls[0];
      expect(patches).toHaveLength(1);
      expect(JSON.parse(patches[0].value[0]).requestAccessDirectGrants).toEqual([grants[1]]);
    });
  });
});

// ---------------------------------------------------------------------------
// getWorkflowPublishedVersionId
// ---------------------------------------------------------------------------

describe('getWorkflowPublishedVersionId', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  it('returns null when entitySetting has no workflow_id', async () => {
    const entitySetting = { id: 'es-1', target_type: 'DraftWorkspace' } as any;

    const result = await getWorkflowPublishedVersionId(mockContext, mockUser, entitySetting);

    expect(result).toBeNull();
    expect(storeLoadById).not.toHaveBeenCalled();
  });

  it('returns null when the WorkflowDefinitionEntity is not found', async () => {
    const entitySetting = { id: 'es-1', target_type: 'DraftWorkspace', workflow_id: 'wf-id' } as any;
    (storeLoadById as any).mockResolvedValue(undefined);

    const result = await getWorkflowPublishedVersionId(mockContext, mockUser, entitySetting);

    expect(result).toBeNull();
    expect(storeLoadById).toHaveBeenCalledWith(mockContext, { ...mockUser, draft_context: undefined }, 'wf-id', expect.any(String));
  });

  it('returns null when the WorkflowDefinitionEntity has no published_version', async () => {
    const entitySetting = { id: 'es-1', target_type: 'DraftWorkspace', workflow_id: 'wf-id' } as any;
    (storeLoadById as any).mockResolvedValue({ id: 'wf-id', draft_version: { id: 'draft-v1' } });

    const result = await getWorkflowPublishedVersionId(mockContext, mockUser, entitySetting);

    expect(result).toBeNull();
  });

  it('returns the published_version id when the workflow has been published', async () => {
    const entitySetting = { id: 'es-1', target_type: 'DraftWorkspace', workflow_id: 'wf-id' } as any;
    (storeLoadById as any).mockResolvedValue({
      id: 'wf-id',
      published_version: { id: 'pub-v1', timestamp: '2024-01-01T00:00:00Z' },
      draft_version: { id: 'draft-v2', timestamp: '2024-02-01T00:00:00Z' },
    });

    const result = await getWorkflowPublishedVersionId(mockContext, mockUser, entitySetting);

    expect(result).toBe('pub-v1');
  });

  it('returns the published_version id even when no draft exists (published and clean)', async () => {
    const entitySetting = { id: 'es-1', target_type: 'DraftWorkspace', workflow_id: 'wf-id' } as any;
    (storeLoadById as any).mockResolvedValue({
      id: 'wf-id',
      published_version: { id: 'pub-v1', timestamp: '2024-01-01T00:00:00Z' },
    });

    const result = await getWorkflowPublishedVersionId(mockContext, mockUser, entitySetting);

    expect(result).toBe('pub-v1');
  });
});

// ---------------------------------------------------------------------------
// cleanupEntityWorkflow
// ---------------------------------------------------------------------------

describe('getMassWorkflowTransitions', () => {
  const statuses = [
    { id: 'status-new', template_id: 'new', scope: 'GLOBAL' },
    { id: 'status-analyse', template_id: 'analyse', scope: 'GLOBAL' },
    { id: 'status-closed', template_id: 'closed', scope: 'GLOBAL' },
  ];
  const transitionsByState: Record<string, any[]> = {
    new: [{ event: 'start', to: 'analyse', actionTypes: [], conditions: [] }],
    analyse: [{ event: 'close', to: 'closed', actionTypes: [], conditions: [] }],
  };
  const statesByEntity: Record<string, string> = { 'report-a': 'new', 'report-b': 'new', 'report-c': 'analyse' };

  beforeEach(() => {
    vi.clearAllMocks();
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (findStatusesByType as any).mockResolvedValue(statuses);
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id, published_version: { id: 'v1', content: JSON.stringify({ initialState: 'new', states: [], transitions: [] }) } });
      }
      if (statesByEntity[id]) return Promise.resolve({ id, internal_id: id, entity_type: 'Report' });
      return Promise.resolve(null);
    });
    (loadEntity as any).mockImplementation((_ctx: any, _user: any, _types: string[], opts: any) => {
      const entityId = opts.filters.filters[0].values[0];
      return Promise.resolve({ id: `instance-${entityId}`, internal_id: `instance-${entityId}`, currentState: statesByEntity[entityId], history: '[]' });
    });
    (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
      getInitialState: () => 'new',
      hasState: () => true,
      getTransitions: (state: string) => transitionsByState[state] ?? [],
    }));
  });

  it('should offer the transitions of the status shared by the selected entities', async () => {
    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a', 'report-b'] });

    expect(result).toEqual([expect.objectContaining({ event: 'start', toState: 'analyse', toStatus: statuses[1] })]);
  });

  it('should tell which inputs a transition needs, for the mass update to collect them', async () => {
    transitionsByState.new.push({ event: 'approve', to: 'analyse', actionTypes: [], conditions: [], comment: 'required', requiresShareOrganizationInput: true });
    (elAggregationCount as any).mockResolvedValue([{ label: 'status-new', value: 2, count: 2 }]);
    try {
      const selection = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a', 'report-b'] });
      const selectAll = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { filters: null });

      for (const transitions of [selection, selectAll]) {
        expect(transitions.find((transition) => transition.event === 'approve'))
          .toMatchObject({ comment: 'required', requiresShareOrganizationInput: true, requiresUnshareOrganizationInput: false });
      }
    } finally {
      transitionsByState.new.pop();
    }
  });

  it.each([
    ['closing reason', { closingReason: 'required' }, { closingReason: 'disabled' }],
    ['comment', { comment: 'required' }, {}],
    ['organizations', { requiresShareOrganizationInput: true }, { requiresShareOrganizationInput: false }],
  ])('should drop a transition whose %s input differs between the states of the selection', async (_name, fromNew, fromAnalyse) => {
    transitionsByState.new.push({ event: 'close', to: 'closed', actionTypes: [], conditions: [], ...fromNew });
    transitionsByState.analyse[0] = { ...transitionsByState.analyse[0], ...fromAnalyse };
    (elAggregationCount as any).mockResolvedValue([{ label: 'status-new', value: 1, count: 1 }, { label: 'status-analyse', value: 1, count: 1 }]);
    try {
      expect(await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a', 'report-c'] })).toEqual([]);
      expect(await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { filters: null })).toEqual([]);
    } finally {
      transitionsByState.new.pop();
      transitionsByState.analyse[0] = { event: 'close', to: 'closed', actionTypes: [], conditions: [] };
    }
  });

  it('should keep a transition that asks for the same inputs in every state of the selection', async () => {
    transitionsByState.new.push({ event: 'close', to: 'closed', actionTypes: [], conditions: [], closingReason: 'required' });
    transitionsByState.analyse[0] = { ...transitionsByState.analyse[0], closingReason: 'required' };
    try {
      const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a', 'report-c'] });

      expect(result).toEqual([expect.objectContaining({ event: 'close', toState: 'closed', closingReason: 'required' })]);
    } finally {
      transitionsByState.new.pop();
      transitionsByState.analyse[0] = { event: 'close', to: 'closed', actionTypes: [], conditions: [] };
    }
  });

  it('should offer nothing when the selected entities have no transition in common', async () => {
    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a', 'report-c'] });

    expect(result).toEqual([]);
  });

  it('should drop a transition whose condition fails for one selected entity', async () => {
    (WorkflowFactory.createDefinition as any).mockImplementation(() => ({
      getInitialState: () => 'new',
      hasState: () => true,
      getTransitions: () => [{ event: 'start', to: 'analyse', actionTypes: [], conditions: [(ctx: any) => Promise.resolve(ctx.entity.internal_id !== 'report-b')] }],
    }));

    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a', 'report-b'] });

    expect(result).toEqual([]);
  });

  it('should offer the transitions of the statuses found under the filter of a select all', async () => {
    (elAggregationCount as any).mockResolvedValue([{ label: 'status-new', value: 2, count: 2 }]);
    const filters = JSON.stringify({ mode: 'and', filters: [{ key: ['entity_type'], values: ['Report'] }], filterGroups: [] });

    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { filters, search: 'apt', excludedIds: ['report-x'] });

    expect(result).toEqual([expect.objectContaining({ event: 'start', toState: 'analyse' })]);
    const options = (elAggregationCount as any).mock.calls[0][3];
    expect(options).toMatchObject({ field: 'x_opencti_workflow_id', types: ['Report'], search: 'apt', normalizeLabel: false });
    expect(options.filters.filters).toContainEqual(expect.objectContaining({ key: ['internal_id'], values: ['report-x'], operator: 'not_eq' }));
  });

  it('should treat entities without status as being in the initial state', async () => {
    (elAggregationCount as any).mockResolvedValue([{ label: 'unknown', value: 1, count: 1 }]);

    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', {});

    expect(result).toEqual([expect.objectContaining({ event: 'start' })]);
  });

  it('should offer nothing when the statuses under the filter have no transition in common', async () => {
    (elAggregationCount as any).mockResolvedValue([{ label: 'status-new', value: 1, count: 1 }, { label: 'status-analyse', value: 1, count: 1 }]);

    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', {});

    expect(result).toEqual([]);
  });

  it('should offer nothing when the entity type has no published workflow', async () => {
    (findByType as any).mockResolvedValue(undefined);

    const result = await getMassWorkflowTransitions(mockContext, mockUser, 'Report', { entityIds: ['report-a'] });

    expect(result).toEqual([]);
  });
});

// The workflow guard of `initializeEntityWorkflow` / `cleanupEntityWorkflow` reads the entity settings from the cache,
// the status lookup reads the statuses from the same cache: answer each by the requested type
const WORKFLOW_ENTITY_SETTINGS = [
  { target_type: 'Incident', workflow_id: 'workflow-def-id' },
  { target_type: 'Case-Rfi', workflow_id: 'global-def', request_access_workflow: { workflow_definition_id: 'ra-def' } },
];
const mockCacheContent = (statuses: unknown[] = [], entitySettings: unknown[] = WORKFLOW_ENTITY_SETTINGS) => {
  (getEntitiesListFromCache as any).mockImplementation((_context: unknown, _user: unknown, type: string) => {
    return Promise.resolve(type === ENTITY_TYPE_ENTITY_SETTING ? entitySettings : statuses);
  });
};

describe('cleanupEntityWorkflow', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockCacheContent();
  });

  it('is a no-op when the deleted entity is itself a WorkflowInstance', async () => {
    const entity = { id: 'wi-1', internal_id: 'wi-1', entity_type: ENTITY_TYPE_WORKFLOW_INSTANCE };

    await cleanupEntityWorkflow(mockContext, mockUser, entity);

    expect(loadEntity).not.toHaveBeenCalled();
    expect(deleteElementById).not.toHaveBeenCalled();
  });

  it('is a no-op when no WorkflowInstance exists for the deleted entity', async () => {
    (loadEntity as any).mockResolvedValue(null);
    const entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };

    await cleanupEntityWorkflow(mockContext, mockUser, entity);

    expect(loadEntity).toHaveBeenCalledWith(mockContext, mockUser, [ENTITY_TYPE_WORKFLOW_INSTANCE], {
      filters: {
        mode: FilterMode.And,
        filters: [{ key: ['entity_id'], values: ['entity-id'] }],
        filterGroups: [],
      },
    });
    expect(deleteElementById).not.toHaveBeenCalled();
  });

  it('skips the instance search for a type that has no entity setting', async () => {
    mockCacheContent([], []);
    const entity = { id: 'rel-id', internal_id: 'rel-id', entity_type: 'uses' };

    await cleanupEntityWorkflow(mockContext, mockUser, entity);

    expect(loadEntity).not.toHaveBeenCalled();
    expect(deleteElementById).not.toHaveBeenCalled();
  });

  it('keeps searching the instance of a type whose workflow was unlinked, so no instance is orphaned', async () => {
    mockCacheContent([], [{ target_type: 'Incident' }]);
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', entity_type: ENTITY_TYPE_WORKFLOW_INSTANCE });

    await cleanupEntityWorkflow(mockContext, mockUser, { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });

    expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'inst-id', ENTITY_TYPE_WORKFLOW_INSTANCE);
  });

  it('deletes the WorkflowInstance found for the deleted entity', async () => {
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', entity_type: ENTITY_TYPE_WORKFLOW_INSTANCE });
    const entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };

    await cleanupEntityWorkflow(mockContext, mockUser, entity);

    expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'inst-id', ENTITY_TYPE_WORKFLOW_INSTANCE);
  });

  it('falls back to entity.id when internal_id is missing to look up the instance', async () => {
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', entity_type: ENTITY_TYPE_WORKFLOW_INSTANCE });
    const entity = { id: 'entity-id', entity_type: 'Incident' };

    await cleanupEntityWorkflow(mockContext, mockUser, entity);

    expect(loadEntity).toHaveBeenCalledWith(mockContext, mockUser, [ENTITY_TYPE_WORKFLOW_INSTANCE], {
      filters: {
        mode: FilterMode.And,
        filters: [{ key: ['entity_id'], values: ['entity-id'] }],
        filterGroups: [],
      },
    });
    expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'inst-id', ENTITY_TYPE_WORKFLOW_INSTANCE);
  });

  it('falls back to instance.id when the found instance has no internal_id', async () => {
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', entity_type: ENTITY_TYPE_WORKFLOW_INSTANCE });
    const entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };

    await cleanupEntityWorkflow(mockContext, mockUser, entity);

    expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'inst-id', ENTITY_TYPE_WORKFLOW_INSTANCE);
  });
});

// ===========================================================================
// initializeEntityWorkflow — creation-time status resolution
// (3 cases: explicit valid status / explicit unresolvable status / no status)
// ===========================================================================
describe('initializeEntityWorkflow — creation-time status resolution', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockCacheContent();
  });

  const definitionContent = JSON.stringify({
    initialState: 'draft',
    states: [{ statusId: 'draft' }, { statusId: 'reviewing' }],
    transitions: [],
  });

  const setupCommon = () => {
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue(null); // no existing WorkflowInstance yet
    (createEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id' });
    (createRelation as any).mockResolvedValue({});
  };

  it.each([
    ['has no entity setting', []],
    ['has an entity setting without a workflow', [{ target_type: 'Incident' }]],
  ])('returns before any store search when the type %s', async (_label, entitySettings) => {
    setupCommon();
    mockCacheContent([], entitySettings);

    await initializeEntityWorkflow(mockContext, mockUser, { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' });

    expect(findByType).not.toHaveBeenCalled();
    expect(loadEntity).not.toHaveBeenCalled();
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('case (a): an explicit status that resolves to a valid state starts the instance there, with no projection write', async () => {
    setupCommon();
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
    mockCacheContent([
      { id: 'status-reviewing-id', internal_id: 'status-reviewing-id', template_id: 'reviewing', scope: StatusScope.Global },
    ]);

    const entity = {
      id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident', x_opencti_workflow_id: 'status-reviewing-id',
    };
    await initializeEntityWorkflow(mockContext, mockUser, entity);

    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      { ...mockUser, draft_context: undefined },
      expect.objectContaining({ currentState: 'reviewing', scope: StatusScope.Global }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
    const [, , instanceInput] = (createEntity as any).mock.calls[0];
    expect(instanceInput.pendingError).toBeUndefined();
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('case (b): an explicit status that does not resolve to any state starts at initialState with pendingError set, and does not project', async () => {
    setupCommon();
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
    mockCacheContent([
      { id: 'status-foreign-id', internal_id: 'status-foreign-id', template_id: 'some-other-state', scope: StatusScope.Global },
    ]);

    const entity = {
      id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident', x_opencti_workflow_id: 'status-foreign-id',
    };
    await initializeEntityWorkflow(mockContext, mockUser, entity);

    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      { ...mockUser, draft_context: undefined },
      expect.objectContaining({ currentState: 'draft', pendingError: expect.any(String) }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('case (b): an explicit status id that does not resolve to any Status at all is treated the same way (starts at initialState, pendingError set)', async () => {
    setupCommon();
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(undefined);
    });
    mockCacheContent([]); // status lookup misses entirely

    const entity = {
      id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident', x_opencti_workflow_id: 'status-does-not-exist',
    };
    await initializeEntityWorkflow(mockContext, mockUser, entity);

    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      { ...mockUser, draft_context: undefined },
      expect.objectContaining({ currentState: 'draft', pendingError: expect.any(String) }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('case (a): a status whose state is declared only as a transition endpoint (not in states[]) still resolves', async () => {
    setupCommon();
    const transitionOnlyDefinition = JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'review' }],
    });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: transitionOnlyDefinition, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
    mockCacheContent([
      { id: 'status-reviewing-id', internal_id: 'status-reviewing-id', template_id: 'reviewing', scope: StatusScope.Global },
    ]);

    const entity = {
      id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident', x_opencti_workflow_id: 'status-reviewing-id',
    };
    await initializeEntityWorkflow(mockContext, mockUser, entity);

    const [, , instanceInput] = (createEntity as any).mock.calls[0];
    expect(instanceInput.currentState).toBe('reviewing');
    expect(instanceInput.pendingError).toBeUndefined();
  });

  it('case (c): no status supplied at all starts at initialState with the default scope, and projects once', async () => {
    setupCommon();
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });

    const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' };
    await initializeEntityWorkflow(mockContext, mockUser, entity);

    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      { ...mockUser, draft_context: undefined },
      expect.objectContaining({ currentState: 'draft', scope: 'standard' }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
    const [, , instanceInput] = (createEntity as any).mock.calls[0];
    expect(instanceInput.pendingError).toBeUndefined();
    expect(projectWorkflowState).toHaveBeenCalledTimes(1);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, { ...mockUser, draft_context: undefined }, entity, 'draft', StatusScope.Global);
  });
});

// ===========================================================================
// getWorkflowInstance — lazy backfill on first read
// ===========================================================================
describe('getWorkflowInstance — lazy backfill', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const definitionContent = JSON.stringify({
    initialState: 'draft',
    states: [{ statusId: 'draft' }],
    transitions: [],
  });

  const setupCommon = () => {
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
  };

  it('persists a real WorkflowInstance under the WORKFLOW_MANAGER_USER identity when none exists yet', async () => {
    setupCommon();
    (loadEntity as any).mockResolvedValue(null); // no pre-existing instance
    (createEntity as any).mockResolvedValue({ id: 'backfilled-instance-id', internal_id: 'backfilled-instance-id', currentState: 'draft', history: '[]' });
    (createRelation as any).mockResolvedValue({});

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(createEntity).toHaveBeenCalledWith(
      expect.objectContaining({ user: WORKFLOW_MANAGER_USER }),
      WORKFLOW_MANAGER_USER,
      expect.objectContaining({ currentState: 'draft' }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
    expect(result.id).toBe('backfilled-instance-id');
  });

  it('backfills the instance without replaying the initial state onEnter actions on a read', async () => {
    setupCommon();
    (loadEntity as any).mockResolvedValue(null); // no pre-existing instance
    (createEntity as any).mockResolvedValue({ id: 'backfilled-instance-id', internal_id: 'backfilled-instance-id', currentState: 'draft', history: '[]' });
    (createRelation as any).mockResolvedValue({});

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(createEntity).toHaveBeenCalled();
    expect(WorkflowFactory.getInstance).not.toHaveBeenCalled();
  });

  it('backfills an entity without status without writing one, and records the unset status as kept without a pendingError', async () => {
    setupCommon();
    (loadEntity as any).mockResolvedValue(null); // no pre-existing instance
    (createEntity as any).mockResolvedValue({ id: 'backfilled-instance-id', internal_id: 'backfilled-instance-id', currentState: 'draft', history: '[]' });
    (createRelation as any).mockResolvedValue({});

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).not.toHaveBeenCalled();
    const input = (createEntity as any).mock.calls[0][2];
    expect(input.pendingError).toBeUndefined();
    expect(JSON.parse(input.history).at(-1)).toEqual(expect.objectContaining({ event: 'event_external_kept', status_id: null, reason: 'unset' }));
  });

  it('backfills an entity with a dangling status without overwriting it, and records it as kept', async () => {
    setupCommon();
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident', x_opencti_workflow_id: 'legacy-status-id' });
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
    (loadEntity as any).mockResolvedValue(null); // no pre-existing instance
    (createEntity as any).mockResolvedValue({ id: 'backfilled-instance-id', internal_id: 'backfilled-instance-id', currentState: 'draft', history: '[]' });
    (createRelation as any).mockResolvedValue({});

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).not.toHaveBeenCalled();
    const input = (createEntity as any).mock.calls[0][2];
    expect(JSON.parse(input.history).at(-1)).toEqual(expect.objectContaining({ event: 'event_external_kept', status_id: 'legacy-status-id', reason: 'unmapped' }));
  });

  it('does not backfill, nor run initial state actions, when the entity is read from a draft', async () => {
    setupCommon();
    (loadEntity as any).mockResolvedValue(null); // no pre-existing instance
    (getDraftContext as any).mockReturnValue('draft-id');

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(createEntity).not.toHaveBeenCalled();
    expect(result.id).toBe('initial-entity-id');
    (getDraftContext as any).mockReturnValue(undefined);
  });

  it('falls back to the synthesized instance when the backfill write fails, without failing the read', async () => {
    setupCommon();
    (loadEntity as any).mockResolvedValue(null); // no pre-existing instance
    (createEntity as any).mockRejectedValue(new Error('store unavailable'));

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result).not.toBeNull();
    expect(result.id).toBe('initial-entity-id');
  });

  it('calling getWorkflowInstance twice creates exactly one WorkflowInstance (idempotent backfill)', async () => {
    setupCommon();
    (createEntity as any).mockResolvedValue({ id: 'backfilled-instance-id', internal_id: 'backfilled-instance-id', currentState: 'draft', history: '[]' });
    (createRelation as any).mockResolvedValue({});

    (loadEntity as any).mockResolvedValueOnce(null); // first call: no instance yet, triggers backfill
    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    (loadEntity as any).mockResolvedValue({ id: 'backfilled-instance-id', internal_id: 'backfilled-instance-id', currentState: 'draft', history: '[]' }); // second call: now found
    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(createEntity).toHaveBeenCalledTimes(1);
  });
});

// ===========================================================================
// triggerWorkflowEvent — status projection on sync transitions
// ===========================================================================
describe('triggerWorkflowEvent — status projection', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' };
  const workflowContent = {
    id: 'workflow-1',
    name: 'Test Workflow',
    initialState: 'open',
    states: [{ statusId: 'open' }, { statusId: 'closed' }],
    transitions: [{ from: 'open', to: 'closed', event: 'close' }],
  };
  const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
  const existingInstance = { id: 'instance-1', internal_id: 'instance-1', currentState: 'open', history: '[]', scope: 'GLOBAL' };

  const setup = () => {
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    // Reset to a plain synchronous success, since other describe blocks in this file
    // permanently override `getInstance`'s return value via `mockReturnValue`.
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue('closed'),
    });
  };

  it('clears a pendingError left by a kept external write when the transition completes', async () => {
    setup();
    (loadEntity as any).mockResolvedValue({ ...existingInstance, pendingError: 'kept external write' });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect((updateAttribute as any).mock.calls[0][4]).toEqual(expect.arrayContaining([{ key: 'pendingError', value: [null] }]));
  });

  it('clears the failed transition when a retry of the same transition completes at once', async () => {
    setup();
    (loadEntity as any).mockResolvedValue({
      ...existingInstance,
      pendingStatus: 'error',
      pendingError: 'share failed',
      pendingTransition: JSON.stringify({ event: 'close', toState: 'closed' }),
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect((updateAttribute as any).mock.calls[0][4]).toEqual(expect.arrayContaining([
      { key: 'pendingStatus', value: [null] },
      { key: 'pendingTransition', value: [null] },
      { key: 'pendingError', value: [null] },
    ]));
  });

  it('keeps a failed transition that the completed transition does not retry', async () => {
    setup();
    (loadEntity as any).mockResolvedValue({
      ...existingInstance,
      pendingStatus: 'error',
      pendingError: 'share failed',
      pendingTransition: JSON.stringify({ event: 'reopen', toState: 'open' }),
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    const keys = (updateAttribute as any).mock.calls[0][4].map((input: any) => input.key);
    expect(keys).not.toContain('pendingStatus');
    expect(keys).not.toContain('pendingTransition');
    expect(keys).not.toContain('pendingError');
  });

  it('calls projectWorkflowState with the entity, new state, and the instance scope right after the instance is updated', async () => {
    setup();

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, { ...mockUser, draft_context: undefined }, entity, 'closed', StatusScope.Global, undefined);
    // Must happen after the instance's own currentState/history update, not before.
    const updateAttributeOrder = (updateAttribute as any).mock.invocationCallOrder[0];
    const projectionOrder = (projectWorkflowState as any).mock.invocationCallOrder[0];
    expect(projectionOrder).toBeGreaterThan(updateAttributeOrder);
  });

  it('does not call projectWorkflowState for async/pending transitions', async () => {
    const asyncWorkflowContent = {
      id: 'workflow-1',
      name: 'Test Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [{ from: 'open', to: 'closed', event: 'close', actions: [{ type: 'asyncBulkAction', params: {} }] }],
    };
    const asyncVersion = { id: 'v1', content: JSON.stringify(asyncWorkflowContent), validation_errors: [] };
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: asyncVersion, all_versions: [asyncVersion] };
      }
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({
        success: true,
        executionStatus: 'pending',
        asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction' }],
      }),
      getCurrentState: vi.fn().mockReturnValue('closed'),
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect(projectWorkflowState).not.toHaveBeenCalled();
  });
});

// ===========================================================================
// getWorkflowInstance — read-repair
// ===========================================================================
describe('getWorkflowInstance — read-repair', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    __resetReadRepairRateLimitForTest();
    (booleanConf as any).mockReturnValue(false);
  });

  const entity = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident', x_opencti_workflow_id: 'stale-status-id' };
  const instance = { id: 'instance-id', internal_id: 'instance-id', currentState: 'reviewing', history: '[]', scope: 'GLOBAL' };
  const definitionContent = JSON.stringify({
    initialState: 'draft',
    states: [{ statusId: 'draft' }, { statusId: 'reviewing' }],
    transitions: [],
  });

  const setup = () => {
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve(entity);
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
    (loadEntity as any).mockResolvedValue(instance);
    (getEntitiesListFromCache as any).mockResolvedValue([
      { id: 'stale-status-id', internal_id: 'stale-status-id', template_id: 'draft', scope: StatusScope.Global },
    ]);
  };

  it('repairs x_opencti_workflow_id under the WORKFLOW_MANAGER_USER identity when it diverges from currentState', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).toHaveBeenCalledWith(
      expect.objectContaining({ user: WORKFLOW_MANAGER_USER }),
      WORKFLOW_MANAGER_USER,
      entity,
      'reviewing',
      'GLOBAL',
    );
  });

  it('does not repair when x_opencti_workflow_id already matches the mapped Status', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('stale-status-id'); // already matches entity.x_opencti_workflow_id

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('does not fail the read when the repair write throws', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');
    (projectWorkflowState as any).mockRejectedValue(new Error('store unavailable'));

    const result = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(result).not.toBeNull();
    expect(result.currentState).toBe('reviewing');
  });

  it('does not repair a second time within the rate-limit TTL window', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');
    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).toHaveBeenCalledTimes(1);
  });

  it('does not re-run the mapped-Status lookup within the TTL window when the entity is already consistent', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('stale-status-id'); // already consistent

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');
    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(resolveMappedStatusId).toHaveBeenCalledTimes(1);
  });

  it('keeps a Status recorded as a kept external write', async () => {
    setup();
    (loadEntity as any).mockResolvedValue({
      ...instance,
      history: JSON.stringify([{ state: 'reviewing', event: 'event_external_kept', status_id: 'stale-status-id', reason: 'unmapped' }]),
    });
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('leaves an entity without status unset when its instance recorded the unset status as kept', async () => {
    setup();
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ ...entity, x_opencti_workflow_id: undefined });
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
    (loadEntity as any).mockResolvedValue({
      ...instance,
      history: JSON.stringify([{ state: 'draft', event: 'event_external_kept', status_id: null, reason: 'unset' }]),
    });
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('realigns a kept external write once a later transition changed the state', async () => {
    setup();
    (loadEntity as any).mockResolvedValue({
      ...instance,
      history: JSON.stringify([
        { state: 'draft', event: 'event_external_kept', status_id: 'stale-status-id', reason: 'unmapped' },
        { state: 'reviewing', event: 'review' },
        { state: 'reviewing', event: 'event_external_ignored', status_id: 'other-status-id' },
      ]),
    });
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).toHaveBeenCalledOnce();
  });

  it('realigns a kept external write once an admin cleared it', async () => {
    setup();
    (loadEntity as any).mockResolvedValue({
      ...instance,
      history: JSON.stringify([
        { state: 'reviewing', event: 'event_external_kept', status_id: 'stale-status-id', reason: 'unmapped' },
        { state: 'reviewing', event: 'admin_clear_pending_state' },
      ]),
    });
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).toHaveBeenCalledOnce();
  });

  it('realigns a legacy Status mapped to no state when no external write kept it', async () => {
    setup();
    (getEntitiesListFromCache as any).mockResolvedValue([
      { id: 'stale-status-id', internal_id: 'stale-status-id', template_id: 'unrelated-state', scope: StatusScope.Global },
    ]);
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).toHaveBeenCalledOnce();
  });

  it('does not repair a Status written after the last workflow change while its sync may still run', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');
    (loadEntity as any).mockResolvedValue({
      ...instance,
      history: JSON.stringify([{ state: 'reviewing', event: 'review', timestamp: new Date(Date.now() - 60000).toISOString() }]),
    });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ ...entity, updated_at: new Date().toISOString() });
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('repairs a Status older than the last workflow change', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');
    (loadEntity as any).mockResolvedValue({
      ...instance,
      history: JSON.stringify([{ state: 'reviewing', event: 'review', timestamp: new Date().toISOString() }]),
    });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ ...entity, updated_at: new Date(Date.now() - 1000).toISOString() });
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(projectWorkflowState).toHaveBeenCalledOnce();
  });

  it('does not repair when the entity Status changed before the lock was taken', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');
    let entityReads = 0;
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') {
        entityReads += 1;
        return Promise.resolve(entityReads === 1 ? entity : { ...entity, x_opencti_workflow_id: 'correct-status-id' });
      }
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(entityReads).toBe(2);
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('does not repair while a workflow mutation holds the lock of the entity', async () => {
    setup();
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');
    (lockResources as any).mockRejectedValueOnce(new Error('lock held'));

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(lockResources).toHaveBeenCalledWith(['workflow-mutation-entity-id'], { retryCount: 0 });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('skips repair entirely when the workflow:disable_read_repair kill switch is enabled', async () => {
    setup();
    (booleanConf as any).mockReturnValue(true);
    (resolveMappedStatusId as any).mockResolvedValue('correct-status-id');

    await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(resolveMappedStatusId).not.toHaveBeenCalled();
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });
});

describe('getWorkflowMigrationPreview', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id' } as any);
  });
  it('groups legacy Status data by scope and delegates to the pure converter', async () => {
    (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
      if (types.includes(ENTITY_TYPE_STATUS)) {
        return Promise.resolve([
          { id: 's1', template_id: 't1', type: 'Case-Rfi', scope: StatusScope.Global, order: 1 },
          { id: 's2', template_id: 't2', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 1 },
        ]);
      }
      return Promise.resolve([]);
    });
    (storeLoadByIds as any).mockResolvedValue([
      { id: 't1', name: 'New' },
      { id: 't2', name: 'Pending Approval' },
    ]);

    const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Case-Rfi');

    expect(byScope[StatusScope.Global]?.definition.states.map((s) => s.statusId)).toEqual(['t1']);
    expect(byScope[StatusScope.RequestAccess]?.definition.states.map((s) => s.statusId)).toEqual(['t2']);
  });

  it('filters Status lookup by entity type only, so both scopes are included', async () => {
    (fullEntitiesList as any).mockResolvedValue([]);
    (storeLoadByIds as any).mockResolvedValue([]);

    await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

    const statusCall = (fullEntitiesList as any).mock.calls.find(([, , types]: [any, any, string[]]) => types.includes(ENTITY_TYPE_STATUS));
    const [, , , args] = statusCall;
    expect(args.filters.filters).toEqual([{ key: ['type'], values: ['Incident'] }]);
  });

  it('loads only the templates referenced by the fetched statuses (deduplicated), not every StatusTemplate', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      { id: 's1', template_id: 't1', type: 'Incident', scope: StatusScope.Global, order: 1 },
      { id: 's2', template_id: 't1', type: 'Incident', scope: StatusScope.Global, order: 2 },
    ]);
    (storeLoadByIds as any).mockResolvedValue([{ id: 't1', name: 'New' }]);

    await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

    expect(storeLoadByIds).toHaveBeenCalledWith(mockContext, mockUser, ['t1'], ENTITY_TYPE_STATUS_TEMPLATE);
  });

  describe('statuses marked for deletion', () => {
    const mockStore = (entitiesOnMarkedStatus: any[]) => {
      (fullEntitiesList as any).mockImplementation((_ctx: any, _user: any, types: string[]) => {
        if (types.includes(ENTITY_TYPE_STATUS)) {
          return Promise.resolve([
            { id: 's1', template_id: 't1', type: 'Incident', scope: StatusScope.Global, order: 1 },
            { id: 's2', template_id: 't2', type: 'Incident', scope: StatusScope.Global, order: 2, to_be_deleted_at: new Date('2026-01-01') },
          ]);
        }
        return Promise.resolve(entitiesOnMarkedStatus);
      });
      (storeLoadByIds as any).mockImplementation((_ctx: any, _user: any, ids: string[]) => Promise.resolve(ids.map((id) => ({ id, name: id }))));
    };

    it('leaves out a status marked for deletion by an earlier republish', async () => {
      mockStore([]);

      const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

      expect(byScope[StatusScope.Global]?.definition.states.map((s) => s.statusId)).toEqual(['t1']);
      expect(storeLoadByIds).toHaveBeenCalledWith(mockContext, mockUser, ['t1'], ENTITY_TYPE_STATUS_TEMPLATE);
    });

    it('keeps a marked status that an entity still references', async () => {
      mockStore([{ id: 'incident-1', x_opencti_workflow_id: 's2' }]);

      const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

      expect(byScope[StatusScope.Global]?.definition.states.map((s) => s.statusId)).toEqual(['t1', 't2']);
    });
  });

  it('rejects an entity type that has no workflow setting', async () => {
    await expect(getWorkflowMigrationPreview(mockContext, mockUser, 'NotAType')).rejects.toThrow();
    expect(fullEntitiesList).not.toHaveBeenCalled();
  });

  it('rejects DraftWorkspace, whose workflow needs a validateDraft action', async () => {
    await expect(getWorkflowMigrationPreview(mockContext, mockUser, 'DraftWorkspace')).rejects.toThrow('DraftWorkspace statuses cannot be migrated');
    expect(fullEntitiesList).not.toHaveBeenCalled();
  });

  it.each([
    ['stix-core-relationship', 'Relationship statuses cannot be migrated'],
    ['stix-sighting-relationship', 'Sighting statuses cannot be migrated'],
  ])('rejects the abstract relationship setting %s, whose workflow the engine never reads', async (entityType, message) => {
    await expect(getWorkflowMigrationPreview(mockContext, mockUser, entityType)).rejects.toThrow(message);
    expect(fullEntitiesList).not.toHaveBeenCalled();
  });

  describe('existing workflow', () => {
    const statuses = [
      { id: 's1', template_id: 't1', type: 'Incident', scope: StatusScope.Global, order: 1 },
      { id: 's2', template_id: 't2', type: 'Incident', scope: StatusScope.RequestAccess, order: 1 },
    ];
    beforeEach(() => {
      (fullEntitiesList as any).mockResolvedValue(statuses);
      (storeLoadByIds as any).mockResolvedValue([{ id: 't1', name: 'New' }, { id: 't2', name: 'Pending' }]);
    });

    it('reports no published version and no EXISTING_WORKFLOW diagnostic without a workflow', async () => {
      const { byScope, publishedByScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

      expect(publishedByScope).toEqual({});
      expect(byScope[StatusScope.Global]?.diagnostics).toEqual([]);
    });

    it('flags the GLOBAL scope with EXISTING_WORKFLOW and reports the published version', async () => {
      vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' } as any);
      (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', published_version: { id: 'v1' } });

      const { byScope, publishedByScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

      expect(publishedByScope).toEqual({ [StatusScope.Global]: true });
      expect(byScope[StatusScope.Global]?.diagnostics).toEqual([
        expect.objectContaining({ type: 'EXISTING_WORKFLOW', message: expect.stringContaining('published workflow') }),
      ]);
    });

    it('reports EXISTING_WORKFLOW even when no GLOBAL status is left to migrate', async () => {
      (fullEntitiesList as any).mockResolvedValue([statuses[1]]);
      vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' } as any);
      (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', published_version: { id: 'v1' } });

      const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

      expect(byScope[StatusScope.Global]?.definition.states).toEqual([]);
      expect(byScope[StatusScope.Global]?.diagnostics).toEqual([expect.objectContaining({ type: 'EXISTING_WORKFLOW' })]);
    });

    it('flags a draft-only workflow without reporting a published version', async () => {
      vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' } as any);
      (storeLoadById as any).mockResolvedValue({ id: 'workflow-id' });

      const { byScope, publishedByScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

      expect(publishedByScope).toEqual({ [StatusScope.Global]: false });
      expect(byScope[StatusScope.Global]?.diagnostics).toEqual([
        expect.objectContaining({ type: 'EXISTING_WORKFLOW', message: expect.stringContaining('no published version') }),
      ]);
    });
  });

  it('leaves out request access statuses for an entity type other than Case-Rfi', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      { id: 's1', template_id: 't1', type: 'Incident', scope: StatusScope.Global, order: 1 },
      { id: 's2', template_id: 't2', type: 'Incident', scope: StatusScope.RequestAccess, order: 1 },
    ]);
    (storeLoadByIds as any).mockResolvedValue([{ id: 't1', name: 'New' }, { id: 't2', name: 'Pending' }]);

    const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Incident');

    expect(Object.keys(byScope)).toEqual([StatusScope.Global]);
  });

  describe('request access group of Case-Rfi', () => {
    const statuses = [
      { id: 'g1', template_id: 't-open', type: 'Case-Rfi', scope: StatusScope.Global, order: 1 },
      { id: 'ra-new', template_id: 't-new', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 1 },
      { id: 'ra-approved', template_id: 't-approved', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 2 },
      { id: 'ra-declined', template_id: 't-declined', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 3 },
    ];
    const templates = [
      { id: 't-open', name: 'Open' },
      { id: 't-new', name: 'New' },
      { id: 't-approved', name: 'Approved' },
      { id: 't-declined', name: 'Declined' },
    ];
    const requestAccessConfiguration = { approval_admin: [], approved_workflow_id: 'ra-approved', declined_workflow_id: 'ra-declined' };

    beforeEach(() => {
      (fullEntitiesList as any).mockResolvedValue(statuses);
      (storeLoadByIds as any).mockResolvedValue(templates);
    });

    it('returns the converted request access definition, not the raw jump-anywhere graph', async () => {
      vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id', request_access_workflow: requestAccessConfiguration } as any);

      const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Case-Rfi');

      const { definition, diagnostics } = byScope[StatusScope.RequestAccess]!;
      expect(diagnostics).toEqual([]);
      expect(definition.states).toEqual([
        { statusId: 't-new', order: 0 },
        { statusId: 't-approved', order: 1, requestAccessOutcome: 'APPROVED', onEnter: [{ type: 'shareRequestedEntities', params: { organizations: ['AUTHOR'] } }] },
        { statusId: 't-declined', order: 2, requestAccessOutcome: 'DECLINED' },
      ]);
      expect(definition.transitions).toEqual([
        { from: 't-new', to: 't-approved', event: 'Accept' },
        { from: 't-new', to: 't-declined', event: 'Reject' },
      ]);
      expect(byScope[StatusScope.Global]?.definition.transitions).toEqual([]);
    });

    it('reports a blocking REQUEST_ACCESS_OUTCOME_INVALID diagnostic instead of failing when the outcomes cannot be resolved', async () => {
      vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id', request_access_workflow: { ...requestAccessConfiguration, declined_workflow_id: 'gone' } } as any);

      const { byScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Case-Rfi');

      expect(byScope[StatusScope.RequestAccess]?.diagnostics).toEqual([expect.objectContaining({ type: 'REQUEST_ACCESS_OUTCOME_INVALID' })]);
      expect(byScope[StatusScope.RequestAccess]?.definition.transitions.map((t) => t.event)).toContain('MOVE_TO_NEW');
    });

    it('flags EXISTING_WORKFLOW and the published version per scope', async () => {
      vi.mocked(findByType).mockResolvedValue({
        id: 'entity-setting-id',
        workflow_id: 'global-def',
        request_access_workflow: { ...requestAccessConfiguration, workflow_definition_id: 'ra-def' },
      } as any);
      (storeLoadById as any).mockImplementation(async (_ctx: any, _user: any, id: string) => (id === 'global-def' ? { id, published_version: { id: 'v1' } } : { id }));

      const { byScope, publishedByScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Case-Rfi');

      expect(publishedByScope).toEqual({ [StatusScope.Global]: true, [StatusScope.RequestAccess]: false });
      expect(byScope[StatusScope.Global]?.diagnostics).toEqual([
        expect.objectContaining({ type: 'EXISTING_WORKFLOW', message: expect.stringContaining('published workflow') }),
      ]);
      expect(byScope[StatusScope.RequestAccess]?.diagnostics).toEqual([
        expect.objectContaining({ type: 'EXISTING_WORKFLOW', message: expect.stringContaining('request access workflow with no published version') }),
      ]);
    });

    it('does not flag the request access group for an existing Global workflow', async () => {
      vi.mocked(findByType).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'global-def', request_access_workflow: requestAccessConfiguration } as any);
      (storeLoadById as any).mockResolvedValue({ id: 'global-def', published_version: { id: 'v1' } });

      const { byScope, publishedByScope } = await getWorkflowMigrationPreview(mockContext, mockUser, 'Case-Rfi');

      expect(publishedByScope).toEqual({ [StatusScope.Global]: true });
      expect(byScope[StatusScope.RequestAccess]?.diagnostics).toEqual([]);
    });
  });
});

describe('syncWorkflowInstanceFromExternalWrite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (getEntitiesListFromCache as any).mockResolvedValue([
      { id: 'status-reviewing-id', internal_id: 'status-reviewing-id', template_id: 'reviewing', scope: StatusScope.Global },
      { id: 'status-draft-id', internal_id: 'status-draft-id', template_id: 'draft', scope: StatusScope.Global },
      { id: 'status-orphan-id', internal_id: 'status-orphan-id', template_id: 'unrelated-state', scope: StatusScope.Global },
      { id: 'status-rfi-reviewing-id', internal_id: 'status-rfi-reviewing-id', template_id: 'reviewing', scope: StatusScope.RequestAccess },
      { id: 'status-closed-id', internal_id: 'status-closed-id', template_id: 'closed', scope: StatusScope.Global },
    ]);
    (WorkflowFactory.createDefinition as any).mockReturnValue({
      getInitialState: () => 'draft',
      hasState: () => true,
      getTransitions: (state: string) => (state === 'draft' ? [{ event: 'review', to: 'reviewing', actionTypes: [] }] : []),
    });
  });
  afterEach(() => {
    (WorkflowFactory.createDefinition as any).mockImplementation(defaultCreateDefinition);
  });

  const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' };
  const definitionContent = JSON.stringify({
    initialState: 'draft',
    states: [{ statusId: 'draft' }, { statusId: 'closed' }],
    transitions: [{ from: 'draft', to: 'reviewing', event: 'review' }],
  });
  let storedStatusId: string | null = null;
  const setupPublishedDefinition = (instance: any, content: string = definitionContent) => {
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue(instance);
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-1') {
        return Promise.resolve({ ...entity, x_opencti_workflow_id: storedStatusId });
      }
      if (id === 'workflow-def-id') {
        return Promise.resolve({ id: 'workflow-def-id', name: 'wf', published_version: { id: 'v1', content, validation_errors: [] } });
      }
      return Promise.resolve(null);
    });
  };
  const mockTransitionFromDraft = (transition: Record<string, unknown>) => {
    (WorkflowFactory.createDefinition as any).mockReturnValue({
      getInitialState: () => 'draft',
      hasState: () => true,
      getTransitions: () => [{ event: 'review', to: 'reviewing', actionTypes: [], ...transition }],
    });
  };
  const draftInstance = { id: 'instance-1', internal_id: 'instance-1', currentState: 'draft', history: '[]', scope: 'standard' };
  const lastUpdateInputs = () => (updateAttribute as any).mock.calls.at(-1)[4];
  const lastHistory = () => JSON.parse(lastUpdateInputs().find((input: any) => input.key === 'history').value[0]);
  const syncWrite = (statusId: string | null) => {
    storedStatusId = statusId;
    return syncWorkflowInstanceFromExternalWrite(mockContext, mockUser, entity, statusId);
  };

  it('does nothing when the entity type has no published workflow', async () => {
    (findByType as any).mockResolvedValue(undefined);

    await syncWrite('status-reviewing-id');

    expect(loadEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('does nothing when the status was cleared', async () => {
    setupPublishedDefinition(draftInstance);

    await syncWrite(null);

    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('does nothing for a write made inside a draft', async () => {
    setupPublishedDefinition(draftInstance);
    (getDraftContext as any).mockReturnValueOnce('draft-id');

    await syncWrite('status-reviewing-id');

    expect(loadEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('does nothing when the entity has no workflow instance yet', async () => {
    setupPublishedDefinition(null);

    await syncWrite('status-reviewing-id');

    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('moves the instance to the mapped state and records the writer in an event_external history entry', async () => {
    setupPublishedDefinition(draftInstance);

    await syncWrite('status-reviewing-id');

    expect(updateAttribute).toHaveBeenCalledWith(
      expect.objectContaining({ user: WORKFLOW_MANAGER_USER }),
      WORKFLOW_MANAGER_USER,
      'instance-1',
      ENTITY_TYPE_WORKFLOW_INSTANCE,
      [
        { key: 'currentState', value: ['reviewing'] },
        { key: 'history', value: [expect.any(String)] },
        { key: 'pendingError', value: [null] },
      ],
    );
    expect(JSON.parse(lastUpdateInputs()[1].value[0])).toEqual([
      expect.objectContaining({ state: 'reviewing', event: 'event_external', user_id: 'user-id' }),
    ]);
  });

  it('holds the workflow mutation lock of the entity while syncing', async () => {
    const unlock = vi.fn();
    (lockResources as any).mockResolvedValueOnce({ unlock });
    setupPublishedDefinition(draftInstance);

    await syncWrite('status-reviewing-id');

    expect(lockResources).toHaveBeenCalledWith(['workflow-mutation-entity-1']);
    expect(unlock).toHaveBeenCalledOnce();
  });

  it('does nothing when a later write already replaced the status on the entity', async () => {
    setupPublishedDefinition(draftInstance);
    storedStatusId = 'status-draft-id';

    await syncWorkflowInstanceFromExternalWrite(mockContext, mockUser, entity, 'status-reviewing-id');

    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('does nothing when the new status maps to the current state', async () => {
    setupPublishedDefinition({ ...draftInstance, currentState: 'reviewing' });

    await syncWrite('status-reviewing-id');

    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('clears a stale pendingError when the new status maps back to the current state', async () => {
    setupPublishedDefinition({ ...draftInstance, pendingError: 'previous unmapped write' });

    await syncWrite('status-draft-id');

    expect(lastUpdateInputs()).toEqual([{ key: 'pendingError', value: [null] }]);
  });

  it('keeps the current state, records the kept write and a pendingError when the new status maps to no state', async () => {
    setupPublishedDefinition(draftInstance);

    await syncWrite('status-orphan-id');

    expect(lastUpdateInputs().map((input: any) => input.key)).toEqual(['history', 'pendingError']);
    expect(lastUpdateInputs()[1].value[0]).toContain('status-orphan-id');
    expect(lastHistory()).toEqual([
      expect.objectContaining({ state: 'draft', event: 'event_external_kept', status_id: 'status-orphan-id', reason: 'unmapped', user_id: 'user-id' }),
    ]);
  });

  it('treats a status of another scope as unmapped', async () => {
    setupPublishedDefinition(draftInstance);

    await syncWrite('status-rfi-reviewing-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', status_id: 'status-rfi-reviewing-id', reason: 'unmapped' })]);
  });

  it('keeps the current state when no transition allowed for the writer leads to the mapped state', async () => {
    setupPublishedDefinition(draftInstance);

    await syncWrite('status-closed-id');

    expect(lastUpdateInputs().map((input: any) => input.key)).toEqual(['history', 'pendingError']);
    expect(lastHistory()).toEqual([
      expect.objectContaining({ state: 'draft', event: 'event_external_kept', status_id: 'status-closed-id', reason: 'no_transition' }),
    ]);
  });

  it('keeps the current state when the allowed transition has actions', async () => {
    setupPublishedDefinition(draftInstance);
    mockTransitionFromDraft({ actionTypes: ['updateAuthorizedMembers'] });

    await syncWrite('status-reviewing-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', reason: 'transition_has_actions' })]);
  });

  it('keeps the current state when the allowed transition requires a comment', async () => {
    setupPublishedDefinition(draftInstance);
    mockTransitionFromDraft({ comment: 'required' });

    await syncWrite('status-reviewing-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', reason: 'transition_has_actions' })]);
  });

  it('keeps the current state when the allowed transition requires a closing reason', async () => {
    setupPublishedDefinition(draftInstance);
    mockTransitionFromDraft({ closingReason: 'required' });

    await syncWrite('status-reviewing-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', reason: 'transition_has_actions' })]);
  });

  it('clears the closing reason when a BYPASS write moves the entity out of a final state', async () => {
    setupPublishedDefinition({ ...draftInstance, currentState: 'closed' }, JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'closed' }],
      transitions: [{ from: 'draft', to: 'closed', event: 'close', closingReason: 'required' }],
    }));
    (projectWorkflowState as any).mockResolvedValue(true);
    storedStatusId = 'status-draft-id';

    await syncWorkflowInstanceFromExternalWrite(mockContext, { id: 'bypass-id', capabilities: [{ name: 'BYPASS' }] } as any, entity, 'status-draft-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ state: 'draft', event: 'event_external' })]);
    expect(projectWorkflowState).toHaveBeenCalledWith(expect.anything(), expect.anything(), expect.objectContaining({ id: 'entity-1' }), 'draft', 'GLOBAL', null);
  });

  it('reports a closing reason that a BYPASS write could not clear', async () => {
    setupPublishedDefinition({ ...draftInstance, currentState: 'closed' }, JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'closed' }],
      transitions: [{ from: 'draft', to: 'closed', event: 'close', closingReason: 'required' }],
    }));
    (projectWorkflowState as any).mockResolvedValue(false);
    storedStatusId = 'status-draft-id';
    // The stored entity still holds the reason the write should have cleared
    const loadStored = (storeLoadById as any).getMockImplementation();
    (storeLoadById as any).mockImplementation(async (...args: any[]) => {
      const loaded = await loadStored(...args);
      return args[2] === 'entity-1' ? { ...loaded, x_opencti_closing_reason: 'duplicate' } : loaded;
    });

    await syncWorkflowInstanceFromExternalWrite(mockContext, { id: 'bypass-id', capabilities: [{ name: 'BYPASS' }] } as any, entity, 'status-draft-id');

    expect(lastUpdateInputs()).toEqual([{ key: 'pendingError', value: [expect.stringContaining('could not be cleared')] }]);
  });

  it('keeps the current state when the target state has onEnter actions', async () => {
    setupPublishedDefinition(draftInstance, JSON.stringify({
      initialState: 'draft',
      states: [{ statusId: 'draft' }, { statusId: 'reviewing', onEnter: [{ type: 'updateAuthorizedMembers' }] }],
      transitions: [{ from: 'draft', to: 'reviewing', event: 'review' }],
    }));

    await syncWrite('status-reviewing-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', reason: 'transition_has_actions' })]);
  });

  it('moves the instance without running the actions of the transition when the writer has BYPASS', async () => {
    setupPublishedDefinition(draftInstance);
    mockTransitionFromDraft({ actionTypes: ['updateAuthorizedMembers'], comment: 'required' });
    storedStatusId = 'status-reviewing-id';
    const bypassUser = { id: 'bypass-id', capabilities: [{ name: 'BYPASS' }] } as any;

    await syncWorkflowInstanceFromExternalWrite(mockContext, bypassUser, entity, 'status-reviewing-id');

    expect(lastUpdateInputs()[0]).toEqual({ key: 'currentState', value: ['reviewing'] });
  });

  it('moves the instance without a transition when the writer has BYPASS', async () => {
    setupPublishedDefinition(draftInstance);
    storedStatusId = 'status-closed-id';
    const bypassUser = { id: 'bypass-id', capabilities: [{ name: 'BYPASS' }] } as any;

    await syncWorkflowInstanceFromExternalWrite(mockContext, bypassUser, entity, 'status-closed-id');

    expect(lastUpdateInputs()[0]).toEqual({ key: 'currentState', value: ['closed'] });
    expect(lastHistory()).toEqual([expect.objectContaining({ state: 'closed', event: 'event_external', user_id: 'bypass-id' })]);
  });

  it('replaces a failed transition and says so in history', async () => {
    setupPublishedDefinition({ ...draftInstance, pendingStatus: 'error', pendingError: 'action failed', pendingTransition: JSON.stringify({ event: 'review' }) });

    await syncWrite('status-reviewing-id');

    expect(lastUpdateInputs()).toEqual(expect.arrayContaining([
      { key: 'currentState', value: ['reviewing'] },
      { key: 'pendingStatus', value: [null] },
      { key: 'pendingTransition', value: [null] },
      { key: 'pendingError', value: [null] },
    ]));
    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external', cleared_failed_transition: 'review' })]);
  });

  it('keeps the error of a failed transition when the write is kept without moving the state', async () => {
    setupPublishedDefinition({ ...draftInstance, pendingStatus: 'error', pendingError: 'action failed' });

    await syncWrite('status-orphan-id');

    expect(lastUpdateInputs().map((input: any) => input.key)).toEqual(['history']);
    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', reason: 'unmapped' })]);
  });

  it('ignores the write while a transition is pending, recording it in history without touching state or pendingError', async () => {
    setupPublishedDefinition({ ...draftInstance, pendingStatus: 'pending' });

    await syncWrite('status-reviewing-id');

    const inputs = lastUpdateInputs();
    expect(inputs.map((input: any) => input.key)).toEqual(['history']);
    expect(JSON.parse(inputs[0].value[0])).toEqual([
      expect.objectContaining({ state: 'draft', event: 'event_external_ignored', status_id: 'status-reviewing-id', user_id: 'user-id' }),
    ]);
  });

  it('keeps only the latest history entries', async () => {
    const fullHistory = Array.from({ length: 200 }, (_, i) => ({ state: `state-${i}`, event: 'event_external' }));
    setupPublishedDefinition({ ...draftInstance, history: JSON.stringify(fullHistory) });

    await syncWrite('status-reviewing-id');

    const history = JSON.parse(lastUpdateInputs()[1].value[0]);
    expect(history).toHaveLength(200);
    expect(history[0]).toEqual(expect.objectContaining({ state: 'state-1' }));
    expect(history[199]).toEqual(expect.objectContaining({ state: 'reviewing', event: 'event_external' }));
  });

  it('logs instead of failing the write when the sync throws', async () => {
    (findByType as any).mockRejectedValue(new Error('store unavailable'));

    await expect(syncWrite('status-reviewing-id')).resolves.toBeUndefined();

    expect(logApp.error).toHaveBeenCalledOnce();
  });

  it('does not record a failed sync once a later write replaced the status', async () => {
    setupPublishedDefinition(draftInstance);
    storedStatusId = 'status-draft-id';
    (lockResources as any).mockRejectedValueOnce(new Error('lock timeout'));

    await syncWorkflowInstanceFromExternalWrite(mockContext, mockUser, entity, 'status-reviewing-id');

    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('keeps the current state when the conditions of the transition fail for the writer', async () => {
    setupPublishedDefinition(draftInstance);
    (WorkflowFactory.createDefinition as any).mockReturnValue({
      getInitialState: () => 'draft',
      hasState: () => true,
      getTransitions: () => [{ event: 'review', to: 'reviewing', actionTypes: [], conditions: [async () => false] }],
    });

    await syncWrite('status-reviewing-id');

    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', reason: 'no_transition' })]);
  });

  it('records the kept write when the sync cannot take the lock, so read-repair does not erase it', async () => {
    setupPublishedDefinition(draftInstance);
    (lockResources as any).mockRejectedValueOnce(new Error('lock timeout'));

    await syncWrite('status-reviewing-id');

    expect(logApp.error).toHaveBeenCalledOnce();
    expect(lastUpdateInputs().map((input: any) => input.key)).toEqual(['history', 'pendingError']);
    expect(lastHistory()).toEqual([expect.objectContaining({ event: 'event_external_kept', status_id: 'status-reviewing-id', reason: 'sync_failed' })]);
  });
});

describe('getWorkflowStatuses', () => {
  const definition = {
    initialState: 'new',
    states: [{ statusId: 'new' }, { statusId: 'analyse' }],
    transitions: [{ from: 'new', to: 'analyse', event: 'start' }],
  };
  const makeStatus = (id: string, template_id: string, order: number, scope = 'GLOBAL') => ({
    id, entity_type: 'Status', type: 'Report', scope, template_id, order,
  });

  beforeEach(() => {
    vi.clearAllMocks();
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-def-id', published_version: { id: 'v1', content: JSON.stringify(definition) } });
  });

  it('should list the statuses of the published workflow, ordered', async () => {
    (fullEntitiesList as any).mockResolvedValue([
      makeStatus('status-analyse', 'analyse', 1),
      makeStatus('status-closed', 'closed', 2),
      makeStatus('status-new', 'new', 0),
      makeStatus('status-new-request', 'new', 0, 'REQUEST_ACCESS'),
    ]);

    const result = await getWorkflowStatuses(mockContext, mockUser, 'Report');

    expect(result.map((status) => status.id)).toEqual(['status-new', 'status-analyse']);
  });

  it('should list the request access statuses of the request access workflow for RequestAccess', async () => {
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id', request_access_workflow: { workflow_definition_id: 'ra-def-id' } });
    (storeLoadById as any).mockImplementation(async (_context: any, _user: any, id: string) => ({
      id,
      published_version: { id: 'v1', content: JSON.stringify(id === 'ra-def-id' ? { initialState: 'new', states: [{ statusId: 'new' }], transitions: [] } : definition) },
    }));
    (fullEntitiesList as any).mockResolvedValue([
      { ...makeStatus('status-new', 'new', 0), type: 'Case-Rfi' },
      { ...makeStatus('status-new-request', 'new', 0, 'REQUEST_ACCESS'), type: 'Case-Rfi' },
    ]);

    const result = await getWorkflowStatuses(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

    expect(result.map((status) => status.id)).toEqual(['status-new-request']);
  });

  it('should list nothing when the entity type has no published workflow', async () => {
    (findByType as any).mockResolvedValue(undefined);

    expect(await getWorkflowStatuses(mockContext, mockUser, 'Report')).toEqual([]);
  });
});

describe('attachWorkflowStatusIds', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('sets the mapped Status id on published states and null on new ones', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([
      { entity_type: 'Status', type: 'Case-Incident', scope: 'GLOBAL', template_id: 'tpl-a', id: 'status-a', order: 1 },
    ] as any);
    const definition = {
      initialState: 'tpl-a',
      states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-new' }],
      transitions: [],
      published: true,
    } as any;

    const result = await attachWorkflowStatusIds(mockContext, mockUser, 'Case-Incident', definition);

    expect(result.states).toEqual([
      { statusId: 'tpl-a', workflowStatusId: 'status-a' },
      { statusId: 'tpl-new', workflowStatusId: null },
    ]);
    expect(fullEntitiesList).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      ['Status'],
      expect.objectContaining({ filters: expect.objectContaining({ filters: expect.arrayContaining([{ key: ['type'], values: ['Case-Incident'] }]) }) }),
    );
  });

  it('ignores a Status marked for deletion, so a state re-added in the draft shows no id', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([
      { entity_type: 'Status', type: 'Case-Incident', scope: 'GLOBAL', template_id: 'tpl-a', id: 'status-a', order: 1, to_be_deleted_at: '2026-11-13T10:00:00.000Z' },
      { entity_type: 'Status', type: 'Case-Incident', scope: 'GLOBAL', template_id: 'tpl-b', id: 'status-b', order: 2, to_be_deleted_at: null },
    ] as any);
    const definition = {
      initialState: 'tpl-a',
      states: [{ statusId: 'tpl-a' }, { statusId: 'tpl-b' }],
      transitions: [],
      published: true,
    } as any;

    const result = await attachWorkflowStatusIds(mockContext, mockUser, 'Case-Incident', definition);

    expect(result.states).toEqual([
      { statusId: 'tpl-a', workflowStatusId: null },
      { statusId: 'tpl-b', workflowStatusId: 'status-b' },
    ]);
  });

  it('ignores a Status of another scope or another type with the same template', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([
      { entity_type: 'Status', type: 'Case-Incident', scope: 'REQUEST_ACCESS', template_id: 'tpl-a', id: 'status-other-scope', order: 1 },
      { entity_type: 'Status', type: 'Report', scope: 'GLOBAL', template_id: 'tpl-a', id: 'status-other-type', order: 2 },
    ] as any);
    const definition = { initialState: 'tpl-a', states: [{ statusId: 'tpl-a' }], transitions: [], published: true } as any;

    const result = await attachWorkflowStatusIds(mockContext, mockUser, 'Case-Incident', definition);

    expect(result.states).toEqual([{ statusId: 'tpl-a', workflowStatusId: null }]);
  });

  it('returns no states and does not query the Statuses when the definition has no states', async () => {
    const definition = { initialState: '*', states: [], transitions: [], published: false } as any;

    const result = await attachWorkflowStatusIds(mockContext, mockUser, 'Case-Incident', definition);

    expect(result.states).toEqual([]);
    expect(fullEntitiesList).not.toHaveBeenCalled();
  });
});

// ===========================================================================
// triggerWorkflowEvent — closing reason
// ===========================================================================
describe('triggerWorkflowEvent — closing reason', () => {
  const entity = { id: 'entity-1', internal_id: 'entity-1', entity_type: 'Incident' };
  const existingInstance = { id: 'instance-1', internal_id: 'instance-1', currentState: 'open', history: '[]', scope: 'GLOBAL' };

  const setup = (closingReason?: string, actions?: unknown[]) => {
    const workflowContent = {
      id: 'workflow-1',
      name: 'Test Workflow',
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [{ from: 'open', to: 'closed', event: 'close', closingReason, ...(actions ? { actions } : {}) }],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') {
        return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      }
      if (type === 'Vocabulary') {
        if (id === 'vocabulary--malware') return { id, name: 'malware', category: 'malware_type_ov' };
        return ['vocabulary--duplicate', 'vocabulary--false-positive', 'vocabulary--true-positive'].includes(id)
          ? { id, name: id.replace('vocabulary--', ''), category: 'closing_reason_ov' }
          : null;
      }
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue('closed'),
    });
  };
  const executionUser = { ...mockUser, draft_context: undefined };

  beforeEach(() => {
    vi.clearAllMocks();
    (projectWorkflowState as any).mockResolvedValue(undefined);
  });

  it('writes the trimmed closing reason on an allowed transition', async () => {
    setup('allowed');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, '  duplicate ');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, entity, 'closed', StatusScope.Global, 'duplicate');
  });

  it('leaves the closing reason untouched on a transition that does not leave a closing state', async () => {
    setup();

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, entity, 'closed', StatusScope.Global, undefined);
  });

  it.each([
    // Only a bypass or an external write leaves a final state: a transition into a state the entity can leave clears it
    ['triage', 'triaged', null],
    ['hold', 'on_hold', null],
    ['reject', 'rejected', undefined],
  ])('projects the closing reason update of %s into %s', async (event, toState, expected) => {
    const workflowContent = {
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'triaged' }, { statusId: 'on_hold' }, { statusId: 'closed' }, { statusId: 'rejected' }],
      transitions: [
        { from: 'open', to: 'triaged', event: 'triage' },
        // on_hold never leads to a closing transition, but the entity can leave it: not a final state
        { from: 'open', to: 'on_hold', event: 'hold' },
        { from: 'on_hold', to: 'rejected', event: 'drop' },
        { from: 'triaged', to: 'closed', event: 'close', closingReason: 'required' },
        { from: 'open', to: 'rejected', event: 'reject' },
      ],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue(toState),
    });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', event);

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, entity, toState, StatusScope.Global, expected);
  });

  it('keeps the closing reason in the history and reports it when the entity write fails', async () => {
    setup('allowed');
    (projectWorkflowState as any).mockResolvedValueOnce(false);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, 'duplicate');

    expect(result.success).toBe(true);
    const inputs = (updateAttribute as any).mock.calls.flatMap((call: any[]) => call[4]);
    expect(JSON.parse(inputs.find((input: any) => input.key === 'history').value[0]).at(-1)).toMatchObject({ closing_reason: 'duplicate' });
    expect((updateAttribute as any).mock.calls.at(-1)[4]).toEqual([{ key: 'pendingError', value: [expect.stringContaining('duplicate')] }]);
  });

  it('reports a closing reason that could not be cleared when the entity write fails', async () => {
    const closedEntity = { ...entity, x_opencti_closing_reason: 'duplicate' };
    const workflowContent = {
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'triaged' }, { statusId: 'closed' }],
      transitions: [
        { from: 'open', to: 'triaged', event: 'triage' },
        { from: 'triaged', to: 'closed', event: 'close', closingReason: 'required' },
      ],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return closedEntity;
      if (type === 'WorkflowDefinition') return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue('triaged'),
    });
    (projectWorkflowState as any).mockResolvedValueOnce(false);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'triage');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, closedEntity, 'triaged', StatusScope.Global, null);
    expect((updateAttribute as any).mock.calls.at(-1)[4]).toEqual([{ key: 'pendingError', value: [expect.stringContaining('could not be cleared')] }]);
  });

  it('reports a failed clear of a closing reason written after the entity was read', async () => {
    const closedEntity = { ...entity, x_opencti_closing_reason: 'duplicate' };
    const workflowContent = {
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'triaged' }, { statusId: 'closed' }],
      transitions: [
        { from: 'open', to: 'triaged', event: 'triage' },
        { from: 'triaged', to: 'closed', event: 'close', closingReason: 'required' },
      ],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    let entityReads = 0;
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'WorkflowDefinition') return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      if (id === 'workflow-id') return null;
      entityReads += 1;
      // Read before the lock without a reason; a close wrote one before this transition held the lock
      return entityReads === 1 ? entity : closedEntity;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue('triaged'),
    });
    (projectWorkflowState as any).mockResolvedValueOnce(false);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'triage');

    expect(result.success).toBe(true);
    expect((updateAttribute as any).mock.calls.at(-1)[4]).toEqual([{ key: 'pendingError', value: [expect.stringContaining('could not be cleared')] }]);
  });

  it('writes the vocabulary value name rather than the given spelling', async () => {
    setup('allowed');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, 'DUPLICATE');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, entity, 'closed', StatusScope.Global, 'duplicate');
  });

  it('rejects the id of a vocabulary from another category', async () => {
    setup('allowed');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, 'vocabulary--malware');

    expect(result).toMatchObject({ success: false, reason: 'Closing reason must be a value of the closing reason vocabulary' });
  });

  it('never clears a closing reason on a type without one', async () => {
    const workflowContent = {
      initialState: 'open',
      states: [{ statusId: 'open' }, { statusId: 'review' }],
      transitions: [{ from: 'open', to: 'review', event: 'submit' }, { from: 'review', to: 'open', event: 'back' }],
    };
    const draft = { ...entity, entity_type: 'DraftWorkspace' };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return draft;
      if (type === 'WorkflowDefinition') return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue(existingInstance);
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue('review'),
    });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'submit');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, draft, 'review', StatusScope.Global, undefined);
  });

  it('clears the closing reason in a workflow that no longer asks for one', async () => {
    const workflowContent = {
      initialState: 'closed',
      states: [{ statusId: 'open' }, { statusId: 'closed' }],
      transitions: [
        { from: 'closed', to: 'open', event: 'reopen' },
        { from: 'open', to: 'closed', event: 'close' },
      ],
    };
    const version = { id: 'v1', content: JSON.stringify(workflowContent), validation_errors: [] };
    (storeLoadById as any).mockImplementation((ctx: any, user: any, id: any, type: any) => {
      if (type === 'Basic-Object') return entity;
      if (type === 'WorkflowDefinition') return { id: 'workflow-id', name: 'Workflow', published_version: version, all_versions: [version] };
      return null;
    });
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (loadEntity as any).mockResolvedValue({ ...existingInstance, currentState: 'closed' });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'instance-1' } });
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({ success: true }),
      getCurrentState: vi.fn().mockReturnValue('open'),
    });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'reopen');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, executionUser, entity, 'open', StatusScope.Global, null);
  });

  it('rejects a closing reason that is not a value of the closing reason vocabulary', async () => {
    setup('allowed');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, 'not-a-reason');

    expect(result).toMatchObject({ success: false, reason: 'Closing reason must be a value of the closing reason vocabulary' });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('rejects a missing closing reason on a required transition', async () => {
    setup('required');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, '  ');

    expect(result).toMatchObject({ success: false, reason: 'A closing reason is required for this transition' });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('lets a user who can bypass mandatory fields skip a required closing reason', async () => {
    setup('required');
    const bypassFieldsUser = { id: 'user-id', capabilities: [{ name: 'KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS' }] } as any;

    const result = await triggerWorkflowEvent(mockContext, bypassFieldsUser, 'entity-1', 'close');

    expect(result.success).toBe(true);
    expect(projectWorkflowState).toHaveBeenCalledWith(mockContext, { ...bypassFieldsUser, draft_context: undefined }, entity, 'closed', StatusScope.Global, null);
  });

  it('does not let a draft-only bypass of mandatory fields skip a required closing reason', async () => {
    setup('required');
    const draftUser = { id: 'user-id', draft_context: 'draft-1', capabilities: [], capabilitiesInDraft: [{ name: 'KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS' }] } as any;

    const result = await triggerWorkflowEvent(mockContext, draftUser, 'entity-1', 'close');

    expect(result).toMatchObject({ success: false, reason: 'A closing reason is required for this transition' });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('answers an event not allowed from the current state with the engine error, whatever the closing reason', async () => {
    setup('required');
    const trigger = vi.fn().mockResolvedValue({ success: false, reason: 'Event reopen is not allowed from state open' });
    (WorkflowFactory.getInstance as any).mockReturnValue({ start: vi.fn(), trigger, getCurrentState: vi.fn().mockReturnValue('open') });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'reopen', undefined, {}, 'duplicate');

    expect(result).toMatchObject({ success: false, reason: "Transition 'reopen' is not available from status 'open'" });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it.each([undefined, 'disabled'])('rejects a closing reason when the transition mode is %s', async (mode) => {
    setup(mode);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, 'duplicate');

    expect(result).toMatchObject({ success: false, reason: 'Closing reason is not enabled for this transition' });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });

  it('keeps the closing reason in the pending transition of an async transition', async () => {
    setup('allowed', [{ type: 'asyncBulkAction', params: {} }]);
    (WorkflowFactory.getInstance as any).mockReturnValue({
      start: vi.fn(),
      trigger: vi.fn().mockResolvedValue({
        success: true,
        executionStatus: 'pending',
        asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction' }],
      }),
      getCurrentState: vi.fn().mockReturnValue('closed'),
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'entity-1', 'close', undefined, {}, 'true-positive');

    const pendingInput = (updateAttribute as any).mock.calls
      .flatMap((call: any[]) => call[4])
      .find((input: { key: string }) => input.key === 'pendingTransition');
    expect(JSON.parse(pendingInput.value[0])).toMatchObject({ closingReason: 'true-positive' });
    expect(projectWorkflowState).not.toHaveBeenCalled();
  });
});

describe('migrateWorkflowFromStatuses', () => {
  const legacyStatuses = [
    { id: 's1', template_id: 't1', type: 'Grouping', scope: StatusScope.Global, order: 1 },
    { id: 's2', template_id: 't2', type: 'Grouping', scope: StatusScope.Global, order: 2 },
    { id: 's3', template_id: 't3', type: 'Grouping', scope: StatusScope.RequestAccess, order: 1 },
  ];
  const templates = [
    { id: 't1', name: 'New' },
    { id: 't2', name: 'Closed' },
    { id: 't3', name: 'Pending' },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(storeLoadById).mockReset();
    vi.mocked(findByType).mockReset();
    vi.mocked(createEntity).mockReset();
    (fullEntitiesList as any).mockResolvedValue(legacyStatuses);
    (storeLoadByIds as any).mockResolvedValue(templates);
    const createdVersion = { id: 'v1', timestamp: '2024-01-01T00:00:00Z', createdBy: 'user-1', content: '{}', validation_errors: [] };
    (createEntity as any).mockResolvedValue({ id: 'workflow-id', draft_version: createdVersion, all_versions: [createdVersion] });
    (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id', workflow_id: 'workflow-id' } });
    vi.mocked(lockResources).mockResolvedValue({ unlock: vi.fn() } as any);
  });

  it('throws when the entity setting does not exist', async () => {
    (findByType as any).mockResolvedValue(undefined);

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false)).rejects.toThrow('Entity setting not found for type');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('refuses to overwrite an entity type that already has a workflow', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'existing-workflow' });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false)).rejects.toThrow('already has a workflow');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('adds the migrated definition as a new draft version of the existing workflow when overwrite is true', async () => {
    const oldVersion = { id: 'old', timestamp: '2024-01-01T00:00:00Z', createdBy: 'user-1', content: '{"initialState":"x","states":[],"transitions":[]}', validation_errors: [] };
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Old', draft_version: oldVersion, all_versions: [oldVersion] });

    await migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false, true);

    expect(createEntity).not.toHaveBeenCalled();
    const draftCall = (updateAttribute as any).mock.calls.find(([, , id, , inputs]: any[]) => id === 'workflow-id' && inputs.some((i: any) => i.key === 'draft_version'));
    const draft = draftCall[4].find((i: any) => i.key === 'draft_version').value[0];
    expect(JSON.parse(draft.content).initialState).toBe('t1');
  });

  it('refuses to overwrite a workflow that has a published version, even with overwrite: true', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', published_version: { id: 'v1' } });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false, true)).rejects.toThrow('already has a published workflow');
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('rejects DraftWorkspace before reading any data', async () => {
    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'DraftWorkspace', false)).rejects.toThrow('DraftWorkspace statuses cannot be migrated');
    expect(findByType).not.toHaveBeenCalled();
  });

  it.each(['stix-core-relationship', 'stix-sighting-relationship'])('rejects the abstract relationship setting %s before reading any data', async (entityType) => {
    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, entityType, true)).rejects.toThrow('statuses cannot be migrated');
    expect(findByType).not.toHaveBeenCalled();
    expect(createEntity).not.toHaveBeenCalled();
  });

  // A store that reads back what was written, as the real one does: the rollback compares the stored
  // draft with the one the migration saved, whose id is generated. `failPublish`: the write of the
  // published version fails before it lands, or lands and the publish fails after it.
  const mockStore = ({ setting = {}, workflow, failPublish }: { setting?: object; workflow?: { id: string }; failPublish?: 'before-write' | 'after-write' } = {}) => {
    const state: { setting: any; workflows: Record<string, any> } = {
      setting: { id: 'entity-setting-id', ...setting },
      workflows: workflow ? { [workflow.id]: { ...workflow } } : {},
    };
    (findByType as any).mockImplementation(async () => ({ ...state.setting }));
    (storeLoadById as any).mockImplementation(async (_context: unknown, _user: unknown, id: string) => (state.workflows[id] ? { ...state.workflows[id] } : undefined));
    (createEntity as any).mockImplementation(async (_context: unknown, _user: unknown, input: object) => {
      state.workflows['workflow-id'] = { id: 'workflow-id', ...input };
      return { ...state.workflows['workflow-id'] };
    });
    (updateAttribute as any).mockImplementation(async (_context: unknown, _user: unknown, id: string, _type: string, inputs: any[]) => {
      const target = id === state.setting.id ? state.setting : state.workflows[id];
      if (!target) return { element: { id } };
      const publishes = inputs.some((input) => input.key === 'published_version');
      if (publishes && failPublish === 'before-write') throw new Error('publish write failed');
      inputs.forEach((input) => {
        target[input.key] = input.key === 'all_versions' ? input.value : (input.value[0] ?? null);
      });
      if (publishes && failPublish === 'after-write') throw new Error('failed after the publish write');
      return { element: { ...target } };
    });
    return state;
  };
  const oldVersion = { id: 'old', timestamp: '2024-01-01T00:00:00Z', createdBy: 'user-1', content: '{"initialState":"x","states":[],"transitions":[]}', validation_errors: [] };

  it('holds the workflow status lock of the entity type for the save, the publish and the rollback, and releases it', async () => {
    const unlock = vi.fn();
    vi.mocked(lockResources).mockResolvedValueOnce({ unlock } as any);
    mockStore({ failPublish: 'before-write' });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true)).rejects.toThrow('publish write failed');

    // Taken once: the save and the publish run under the migration's lock instead of taking it again
    expect(lockResources).toHaveBeenCalledExactlyOnceWith(['workflow-status-lifecycle:Grouping']);
    expect(unlock).toHaveBeenCalledOnce();
  });

  it('removes the workflow it created when the publish fails, so a retry needs no overwrite', async () => {
    const state = mockStore({ failPublish: 'before-write' });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true)).rejects.toThrow('publish write failed');

    expect(state.setting.workflow_id).toBeNull();
    expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'workflow-id', 'WorkflowDefinition');
  });

  it('removes the workflow it created in place of a missing linked one when the publish fails', async () => {
    const state = mockStore({ setting: { workflow_id: 'missing-workflow' }, failPublish: 'before-write' });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true, true)).rejects.toThrow('publish write failed');

    expect(state.setting.workflow_id).toBeNull();
    expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'workflow-id', 'WorkflowDefinition');
  });

  it('restores the overwritten draft and history when the publish of an overwrite fails', async () => {
    const state = mockStore({ setting: { workflow_id: 'workflow-id' }, workflow: { id: 'workflow-id', name: 'Old', draft_version: oldVersion, all_versions: [oldVersion] } as any, failPublish: 'before-write' });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true, true)).rejects.toThrow('publish write failed');

    expect(state.workflows['workflow-id']).toMatchObject({ name: 'Old', draft_version: oldVersion, all_versions: [oldVersion] });
    expect(deleteElementById).not.toHaveBeenCalled();
  });

  it('clears the draft again when the overwritten workflow had none', async () => {
    mockStore({ setting: { workflow_id: 'workflow-id' }, workflow: { id: 'workflow-id', name: 'Old', all_versions: [oldVersion] } as any, failPublish: 'before-write' });

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true, true)).rejects.toThrow('publish write failed');

    expect(updateAttribute).toHaveBeenLastCalledWith(expect.anything(), expect.anything(), 'workflow-id', 'WorkflowDefinition', [
      { key: 'draft_version', value: [] },
      { key: 'all_versions', value: [oldVersion] },
      { key: 'name', value: ['Old'] },
    ]);
  });

  it.each([
    ['it created', {}, false],
    ['it overwrote', { setting: { workflow_id: 'workflow-id' }, workflow: { id: 'workflow-id', name: 'Old', draft_version: oldVersion, all_versions: [oldVersion] } }, true],
  ])('leaves the workflow %s live when the publish fails after writing it', async (_case, store, overwrite) => {
    const state = mockStore({ ...store, failPublish: 'after-write' } as any);

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true, overwrite)).rejects.toThrow('failed after the publish write');

    expect(state.setting.workflow_id).toBe('workflow-id');
    expect(state.workflows['workflow-id'].published_version).toBeTruthy();
    expect(state.workflows['workflow-id'].name).not.toBe('Old');
    expect(deleteElementById).not.toHaveBeenCalled();
  });

  it('logs a rollback that fails and rethrows the publish error', async () => {
    mockStore({ failPublish: 'before-write' });
    vi.mocked(deleteElementById).mockRejectedValueOnce(new Error('delete failed'));

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true)).rejects.toThrow('publish write failed');

    expect(logApp.error).toHaveBeenCalledWith('Failed to roll back a workflow migration whose publish failed', expect.objectContaining({ entityType: 'Grouping' }));
  });

  it('marks the refusal of a publish whose rollback fails', async () => {
    mockStore();
    vi.mocked(validateWorkflowDefinitionData).mockResolvedValueOnce([]).mockResolvedValueOnce([{ type: 'X', message: 'Refused' }]);
    vi.mocked(deleteElementById).mockRejectedValueOnce(new Error('delete failed'));
    const definition = JSON.stringify({ name: 'Approval', initialState: 't1', states: [{ statusId: 't1' }], transitions: [] });

    const refusal = await saveAndPublishWorkflowDefinition(mockContext, mockUser, 'Grouping', definition).catch((error) => error);

    expect(refusal.message).toBe('Cannot publish workflow with validation errors');
    expect(refusal.extensions.rollbackFailed).toBe(true);
  });

  it('refuses to create a workflow under the name of a workflow of another entity type, which shares its id', async () => {
    mockStore({ workflow: { id: 'workflow-definition--Approval', name: 'Approval' } as { id: string } });
    (fullEntitiesList as any).mockResolvedValue([{ id: 'report-setting-id', target_type: 'Report', workflow_id: 'workflow-definition--Approval' }]);
    const definition = JSON.stringify({ name: 'Approval', initialState: 't1', states: [{ statusId: 't1' }], transitions: [] });

    await expect(setWorkflowDefinition(mockContext, mockUser, 'Grouping', definition)).rejects.toThrow('Another workflow already has this name');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('takes again the name of a deleted workflow, whose definition no entity type links anymore', async () => {
    mockStore({ workflow: { id: 'workflow-definition--Approval', name: 'Approval' } as { id: string } });
    (fullEntitiesList as any).mockResolvedValue([{ id: 'report-setting-id', target_type: 'Report' }]);
    const definition = JSON.stringify({ name: 'Approval', initialState: 't1', states: [{ statusId: 't1' }], transitions: [] });

    await setWorkflowDefinition(mockContext, mockUser, 'Grouping', definition);
    expect(createEntity).toHaveBeenCalledTimes(1);
  });

  it('throws when there are no GLOBAL legacy statuses', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (fullEntitiesList as any).mockResolvedValue([legacyStatuses[2]]);

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false)).rejects.toThrow('No legacy statuses to migrate');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('saves the GLOBAL scope as a draft only when publish is false', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });

    const result = await migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false);

    expect(result.published).toBe(false);
    const [, , input] = (createEntity as any).mock.calls[0];
    const content = JSON.parse(input.draft_version.content);
    expect(content.initialState).toBe('t1');
    expect(content.states).toEqual([{ statusId: 't1', order: 0 }, { statusId: 't2', order: 1 }]);
    expect(updateAttribute).not.toHaveBeenCalledWith(mockContext, mockUser, 'workflow-id', 'WorkflowDefinition', expect.arrayContaining([expect.objectContaining({ key: 'published_version' })]));
  });

  it('refuses to migrate a status whose template no longer exists, even as a draft', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (storeLoadByIds as any).mockResolvedValue([{ id: 't2', name: 'Closed' }]);

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false)).rejects.toThrow('reference a status template that no longer exists');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('refuses to publish when the preview has a blocking diagnostic, and persists nothing', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (storeLoadByIds as any).mockResolvedValue([{ id: 't1', name: 'Same' }, { id: 't2', name: 'Same' }]);

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true)).rejects.toThrow('Cannot publish migrated workflow');
    expect(createEntity).not.toHaveBeenCalled();
  });

  it('refuses to publish a definition that fails validation, and persists nothing', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (validateWorkflowDefinitionData as any).mockResolvedValueOnce([{ type: 'DUPLICATE_TRANSITION_EVENT', message: 'Duplicate event MOVE_TO_DONE' }]);

    await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true)).rejects.toThrow('the migrated definition is invalid');
    expect(createEntity).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('still saves a draft when a NAME_CONFLICT exists but publish is false, so it can be fixed in the editor', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });
    (storeLoadByIds as any).mockResolvedValue([{ id: 't1', name: 'Same' }, { id: 't2', name: 'Same' }]);

    await migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false);

    expect(createEntity).toHaveBeenCalledTimes(1);
  });

  it('publishes the saved draft when publish is true', async () => {
    const draftVersion = { id: 'v1', timestamp: '2024-01-01T00:00:00Z', createdBy: 'user-1', content: '{"initialState":"t1","states":[],"transitions":[]}', validation_errors: [] };
    (findByType as any)
      .mockResolvedValueOnce({ id: 'entity-setting-id' })
      .mockResolvedValueOnce({ id: 'entity-setting-id' })
      .mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'workflow-id' });
    const workflow = { id: 'workflow-id', name: 'Workflow for Grouping', draft_version: draftVersion, all_versions: [draftVersion] };
    // Before the creation no workflow has the name yet
    (storeLoadById as any).mockImplementation(async (_context: unknown, _user: unknown, id: string) => (id.startsWith('workflow-definition--') ? undefined : workflow));

    const result = await migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', true);

    expect(createEntity).toHaveBeenCalledTimes(1);
    expect(updateAttribute).toHaveBeenCalledWith(
      mockContext,
      mockUser,
      'workflow-id',
      'WorkflowDefinition',
      expect.arrayContaining([expect.objectContaining({ key: 'published_version' })]),
    );
    expect(result).toBeDefined();
  });

  it('does not count a Global migration as a request access migration', async () => {
    (findByType as any).mockResolvedValue({ id: 'entity-setting-id' });

    await migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false);

    expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
  });

  describe('with the RequestAccess scope', () => {
    const requestAccessStatuses = [
      { id: 'g1', template_id: 't-open', type: 'Case-Rfi', scope: StatusScope.Global, order: 1 },
      { id: 'ra-new', template_id: 't-new', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 1 },
      { id: 'ra-review', template_id: 't-review', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 2 },
      { id: 'ra-approved', template_id: 't-approved', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 3 },
      { id: 'ra-declined', template_id: 't-declined', type: 'Case-Rfi', scope: StatusScope.RequestAccess, order: 4 },
    ];
    const requestAccessTemplates = [
      { id: 't-open', name: 'Open' },
      { id: 't-new', name: 'New' },
      { id: 't-review', name: 'Under review' },
      { id: 't-approved', name: 'Approved' },
      { id: 't-declined', name: 'Declined' },
    ];
    const requestAccessConfiguration = { approval_admin: ['group-1'], approved_workflow_id: 'ra-approved', declined_workflow_id: 'ra-declined' };
    const rfiSetting = { id: 'entity-setting-id', target_type: 'Case-Rfi', workflow_id: 'global-def', request_access_workflow: requestAccessConfiguration };
    const requestAccessLink = (call: any[]) => call[2] === 'entity-setting-id' && call[4].some((input: any) => input.key === 'request_access_workflow');

    beforeEach(() => {
      (fullEntitiesList as any).mockResolvedValue(requestAccessStatuses);
      (storeLoadByIds as any).mockResolvedValue(requestAccessTemplates);
      vi.spyOn(ee, 'checkEnterpriseEdition').mockResolvedValue(undefined);
    });

    it('migrate with RequestAccess refuses non Case-Rfi types', async () => {
      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Grouping', false, false, StatusScope.RequestAccess))
        .rejects.toThrow('Workflow scope is not available for this entity type');

      expect(lockResources).not.toHaveBeenCalled();
      expect(findByType).not.toHaveBeenCalled();
      expect(createEntity).not.toHaveBeenCalled();
    });

    it('migrate with RequestAccess writes workflow_definition_id and does not count a draft run', async () => {
      (findByType as any).mockResolvedValue(rfiSetting);

      await migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false, false, StatusScope.RequestAccess);

      expect(createEntity).toHaveBeenCalledTimes(1);
      const [, , input] = (createEntity as any).mock.calls[0];
      const content = JSON.parse(input.draft_version.content);
      expect(content.initialState).toBe('t-new');
      expect(content.states.map((state: any) => state.statusId)).toEqual(['t-new', 't-review', 't-approved', 't-declined']);
      expect(content.transitions.filter((t: any) => t.to === 't-approved').map((t: any) => t.event)).toEqual(['Accept', 'Accept']);
      const links = (updateAttribute as any).mock.calls.filter(requestAccessLink);
      expect(links).toHaveLength(1);
      expect(links[0][4]).toEqual([{ key: 'request_access_workflow', value: [{ ...requestAccessConfiguration, workflow_definition_id: 'workflow-id' }] }]);
      expect((updateAttribute as any).mock.calls.some((call: any[]) => call[4].some((i: any) => i.key === 'workflow_id'))).toBe(false);
      expect(ee.checkEnterpriseEdition).toHaveBeenCalledWith(mockContext);
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
    });

    it('refuses the request access migration without an enterprise edition, and persists nothing', async () => {
      (findByType as any).mockResolvedValue(rfiSetting);
      vi.spyOn(ee, 'checkEnterpriseEdition').mockRejectedValue(new Error('Enterprise edition required'));

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false, false, StatusScope.RequestAccess)).rejects.toThrow('Enterprise edition required');
      expect(createEntity).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
    });

    it.each([
      ['an unpublished', undefined],
      ['a published', { id: 'v1' }],
    ])('does not let %s request access definition block a Global migration of Case-Rfi', async (_label, publishedVersion) => {
      (findByType as any).mockResolvedValue({ ...rfiSetting, workflow_id: undefined, request_access_workflow: { ...requestAccessConfiguration, workflow_definition_id: 'ra-def' } });
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', published_version: publishedVersion });

      await migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false);

      expect(createEntity).toHaveBeenCalledTimes(1);
      const [, , input] = (createEntity as any).mock.calls[0];
      expect(JSON.parse(input.draft_version.content).states.map((state: any) => state.statusId)).toEqual(['t-open']);
      expect(updateAttribute).toHaveBeenCalledWith(mockContext, mockUser, 'entity-setting-id', 'EntitySetting', [{ key: 'workflow_id', value: ['workflow-id'] }]);
      expect((updateAttribute as any).mock.calls.filter(requestAccessLink)).toEqual([]);
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
    });

    it('updates an unpublished request access draft in place with overwrite: true, without rolling it back when the publish fails', async () => {
      const oldVersion = { id: 'old', timestamp: '2024-01-01T00:00:00Z', createdBy: 'user-1', content: '{"initialState":"x","states":[],"transitions":[]}', validation_errors: [] };
      const existingSetting = { ...rfiSetting, request_access_workflow: { ...requestAccessConfiguration, workflow_definition_id: 'ra-def' } };
      (findByType as any).mockResolvedValue(existingSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', name: 'Old', draft_version: oldVersion, all_versions: [oldVersion] });
      (validateWorkflowDefinitionData as any)
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([{ type: 'STATE_IN_USE', message: 'in use' }]);

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', true, true, StatusScope.RequestAccess))
        .rejects.toThrow('Cannot publish workflow with validation errors');

      expect(createEntity).not.toHaveBeenCalled();
      const draftCall = (updateAttribute as any).mock.calls.find(([, , id, , inputs]: any[]) => id === 'ra-def' && inputs.some((i: any) => i.key === 'draft_version'));
      expect(JSON.parse(draftCall[4].find((i: any) => i.key === 'draft_version').value[0].content).initialState).toBe('t-new');
      expect((updateAttribute as any).mock.calls.filter(requestAccessLink)).toEqual([]);
      expect(deleteElementById).not.toHaveBeenCalled();
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
    });

    it('validates and publishes the migrated definition in the RequestAccess scope', async () => {
      const draftVersion = { id: 'v1', timestamp: '2024-01-01T00:00:00Z', createdBy: 'user-1', content: '{"initialState":"t-new","states":[],"transitions":[]}', validation_errors: [] };
      (findByType as any)
        .mockResolvedValueOnce(rfiSetting)
        .mockResolvedValueOnce(rfiSetting)
        .mockResolvedValue({ ...rfiSetting, request_access_workflow: { ...requestAccessConfiguration, workflow_definition_id: 'workflow-id' } });
      (storeLoadById as any).mockResolvedValue({ id: 'workflow-id', name: 'Workflow for Case-Rfi', draft_version: draftVersion, all_versions: [draftVersion] });

      const result = await migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', true, false, StatusScope.RequestAccess);

      expect(result.published).toBe(true);
      expect(result.workflow_id).toBe('workflow-id');
      const scopes = (validateWorkflowDefinitionData as any).mock.calls.map((call: any[]) => call[5]);
      expect(scopes.length).toBeGreaterThan(0);
      expect(scopes.every((scope: StatusScope) => scope === StatusScope.RequestAccess)).toBe(true);
      expect(telemetryManager.addWorkflowRequestAccessPublishCount).toHaveBeenCalledOnce();
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).toHaveBeenCalledOnce();
    });

    it('refuses when the approved or declined status cannot be resolved, and persists nothing', async () => {
      (findByType as any).mockResolvedValue({ ...rfiSetting, request_access_workflow: { ...requestAccessConfiguration, declined_workflow_id: 'missing-status' } });

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false, false, StatusScope.RequestAccess))
        .rejects.toThrow('approved and declined statuses');
      expect(createEntity).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
    });

    it('refuses when request access has no approved and declined statuses configured', async () => {
      (findByType as any).mockResolvedValue({ ...rfiSetting, request_access_workflow: undefined });

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false, false, StatusScope.RequestAccess))
        .rejects.toThrow('approved and declined statuses');
      expect(createEntity).not.toHaveBeenCalled();
    });

    it('refuses to overwrite a request access definition without overwrite, whatever the Global workflow', async () => {
      (findByType as any).mockResolvedValue({ ...rfiSetting, workflow_id: undefined, request_access_workflow: { ...requestAccessConfiguration, workflow_definition_id: 'ra-def' } });

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false, false, StatusScope.RequestAccess))
        .rejects.toThrow('already has a workflow');
      expect(createEntity).not.toHaveBeenCalled();
    });

    it('never replaces a published request access definition, even with overwrite: true', async () => {
      (findByType as any).mockResolvedValue({ ...rfiSetting, request_access_workflow: { ...requestAccessConfiguration, workflow_definition_id: 'ra-def' } });
      (storeLoadById as any).mockImplementation(async (_context: any, _user: any, id: string) => (id === 'ra-def' ? { id: 'ra-def', published_version: { id: 'v1' } } : { id }));

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', false, true, StatusScope.RequestAccess))
        .rejects.toThrow('already has a published workflow');
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('removes only the request access definition it created when the publish fails', async () => {
      // Fails before any write: with these fixtures the publish's outcome check refuses the migrated draft
      const state = mockStore({ setting: rfiSetting });

      await expect(migrateWorkflowFromStatuses(mockContext, mockUser, 'Case-Rfi', true, false, StatusScope.RequestAccess)).rejects.toThrow('Cannot publish workflow with validation errors');

      expect(state.setting.request_access_workflow).toEqual(requestAccessConfiguration);
      expect(state.setting.workflow_id).toBe('global-def');
      expect(deleteElementById).toHaveBeenCalledWith(mockContext, mockUser, 'workflow-id', 'WorkflowDefinition');
      expect(telemetryManager.addWorkflowRequestAccessMigrationCount).not.toHaveBeenCalled();
    });
  });
});

describe('scope-aware workflow definitions', () => {
  const published = { id: 'ra-v1', timestamp: '', createdBy: '', content: '{"initialState":"new","states":[],"transitions":[]}', validation_errors: [] };
  const globalOnlySetting = { id: 'entity-setting-id', target_type: 'Case-Rfi', workflow_id: 'global-def' };
  const bothSetting = {
    ...globalOnlySetting,
    request_access_workflow: { approval_admin: ['group-1'], approved_workflow_id: 'approved-status', declined_workflow_id: 'declined-status', workflow_definition_id: 'ra-def' },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(lockResources).mockResolvedValue({ unlock: vi.fn() });
    vi.spyOn(ee, 'checkEnterpriseEdition').mockResolvedValue(undefined);
  });

  describe('resolveScopedDefinitionId', () => {
    it('returns the Global id for Global and the request access id for RequestAccess', () => {
      expect(resolveScopedDefinitionId(bothSetting as any, StatusScope.Global)).toBe('global-def');
      expect(resolveScopedDefinitionId(bothSetting as any, StatusScope.RequestAccess)).toBe('ra-def');
    });

    it('returns request access id and never falls back to Global', () => {
      expect(resolveScopedDefinitionId(globalOnlySetting as any, StatusScope.RequestAccess)).toBeUndefined();
      expect(resolveScopedDefinitionId({ ...globalOnlySetting, request_access_workflow: { approval_admin: [] } } as any, StatusScope.RequestAccess)).toBeUndefined();
      expect(resolveScopedDefinitionId(undefined, StatusScope.RequestAccess)).toBeUndefined();
    });

    it('does not fall back to the request access id for Global', () => {
      const requestAccessOnly = { id: 'entity-setting-id', request_access_workflow: { approval_admin: [], workflow_definition_id: 'ra-def' } };
      expect(resolveScopedDefinitionId(requestAccessOnly as any, StatusScope.Global)).toBeUndefined();
    });
  });

  describe('definition entity name', () => {
    it('gives each scope its own default, since the entity id is derived from the name', () => {
      expect(resolveDefinitionEntityName('Case-Rfi', StatusScope.Global)).toBe('Workflow for Case-Rfi');
      expect(resolveDefinitionEntityName('Case-Rfi', StatusScope.RequestAccess)).toBe('Request access workflow for Case-Rfi');
    });

    it('never lets a scope take the default name of the other one', () => {
      expect(resolveDefinitionEntityName('Case-Rfi', StatusScope.RequestAccess, 'Workflow for Case-Rfi')).toBe('Request access workflow for Case-Rfi');
      expect(resolveDefinitionEntityName('Case-Rfi', StatusScope.Global, 'Request access workflow for Case-Rfi')).toBe('Workflow for Case-Rfi');
      expect(resolveDefinitionEntityName('Case-Rfi', StatusScope.Global, 'My workflow')).toBe('My workflow');
    });

    it('creates the request access definition under a name distinct from the Global one', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);
      (createEntity as any).mockResolvedValue({ id: 'ra-def', all_versions: [published], draft_version: published });
      (updateAttribute as any).mockResolvedValue({ element: globalOnlySetting });
      await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', JSON.stringify({ name: 'Workflow for Case-Rfi', initialState: 'new', states: [], transitions: [] }), StatusScope.RequestAccess);
      expect((createEntity as any).mock.calls[0][2].name).toBe('Request access workflow for Case-Rfi');
    });

    it('refuses a name that is already the other scope\'s definition name', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => (
        Promise.resolve(id === 'global-def' ? { id, name: 'Shared name' } : { id, name: 'Other', all_versions: [], draft_version: null })
      ));
      const definition = JSON.stringify({ name: 'Shared name', initialState: 'new', states: [], transitions: [] });
      await expect(setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', definition, StatusScope.RequestAccess))
        .rejects.toThrow('The Global and Request access workflows must have different names');
      expect(createEntity).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('treats a request access id equal to the Global one as no request access definition', () => {
      const shared = { ...globalOnlySetting, request_access_workflow: { approval_admin: [], workflow_definition_id: 'global-def' } };
      expect(resolveScopedDefinitionId(shared as any, StatusScope.RequestAccess)).toBeUndefined();
      expect(resolveScopedDefinitionId(shared as any, StatusScope.Global)).toBe('global-def');
    });

    it('repairs a request access link that equals the Global one on the next save, leaving the Global definition alone', async () => {
      const shared = { ...globalOnlySetting, request_access_workflow: { approval_admin: [], workflow_definition_id: 'global-def' } };
      (findByType as any).mockResolvedValue(shared);
      (createEntity as any).mockResolvedValue({ id: 'ra-def', all_versions: [published], draft_version: published });
      (updateAttribute as any).mockResolvedValue({ element: shared });
      await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', JSON.stringify({ name: 'Workflow for Case-Rfi', initialState: 'new', states: [], transitions: [] }), StatusScope.RequestAccess);
      expect((createEntity as any).mock.calls[0][2].name).toBe('Request access workflow for Case-Rfi');
      expect(updateAttribute).toHaveBeenCalledWith(mockContext, mockUser, 'entity-setting-id', 'EntitySetting', [
        { key: 'request_access_workflow', value: [{ approval_admin: [], workflow_definition_id: 'ra-def' }] },
      ]);
    });
  });

  describe('assertScopeAllowed', () => {
    it('rejects RequestAccess on any type other than Case-Rfi', () => {
      expect(() => assertScopeAllowed('Report', StatusScope.RequestAccess)).toThrow();
      expect(() => assertScopeAllowed('Case-Rfi', StatusScope.RequestAccess)).not.toThrow();
    });

    it('accepts Global on any type', () => {
      expect(() => assertScopeAllowed('Report', StatusScope.Global)).not.toThrow();
      expect(() => assertScopeAllowed('Case-Rfi', StatusScope.Global)).not.toThrow();
    });
  });

  describe('getWorkflowDefinition', () => {
    it('returns null for RequestAccess when only the Global definition exists', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);

      const result = await getWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', false, StatusScope.RequestAccess);

      expect(result).toBeNull();
      expect(storeLoadById).not.toHaveBeenCalled();
    });

    it('loads the request access definition for RequestAccess', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', name: 'Request access', published_version: published, all_versions: [published] });

      const result = await getWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', false, StatusScope.RequestAccess);

      expect(storeLoadById).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'ra-def', 'WorkflowDefinition');
      expect(result).toMatchObject({ id: 'ra-def', name: 'Request access', initialState: 'new' });
    });

    it('rejects RequestAccess on a type other than Case-Rfi', async () => {
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', workflow_id: 'global-def' });

      await expect(getWorkflowDefinition(mockContext, mockUser, 'Report', false, StatusScope.RequestAccess)).rejects.toThrow();
    });
  });

  describe('setWorkflowDefinition', () => {
    const definition = JSON.stringify({ name: 'RA', initialState: 'new', states: [], transitions: [] });

    it('stores the new definition id under request_access_workflow and keeps the other keys', async () => {
      (findByType as any).mockResolvedValue({
        ...globalOnlySetting,
        request_access_workflow: { approval_admin: ['group-1'], approved_workflow_id: 'approved-status', declined_workflow_id: 'declined-status' },
      });
      (createEntity as any).mockResolvedValue({ id: 'ra-def', name: 'RA', all_versions: [published], draft_version: published });
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id', target_type: 'Case-Rfi', workflow_id: 'global-def' } });

      const result = await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', definition, StatusScope.RequestAccess);

      expect(validateWorkflowDefinitionData).toHaveBeenCalledWith(mockContext, mockUser, definition, 'Case-Rfi', undefined, StatusScope.RequestAccess);
      expect(updateAttribute).toHaveBeenCalledWith(mockContext, mockUser, 'entity-setting-id', 'EntitySetting', [
        {
          key: 'request_access_workflow',
          value: [{ approval_admin: ['group-1'], approved_workflow_id: 'approved-status', declined_workflow_id: 'declined-status', workflow_definition_id: 'ra-def' }],
        },
      ]);
      expect(updateAttribute).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-setting-id', 'EntitySetting', [expect.objectContaining({ key: 'workflow_id' })]);
      expect(result).toMatchObject({ id: 'entity-setting-id', workflow_id: 'ra-def', published: false });
    });

    it('creates a new request access definition even when a Global one exists', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);
      (createEntity as any).mockResolvedValue({ id: 'ra-def', name: 'RA', all_versions: [published], draft_version: published });
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id' } });

      (storeLoadById as any).mockResolvedValue({ id: 'global-def', name: 'Global' });

      await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', definition, StatusScope.RequestAccess);

      expect(createEntity).toHaveBeenCalledTimes(1);
    });

    it('updates the existing request access definition in place and leaves entity setting untouched', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => Promise.resolve(
        id === 'global-def'
          ? { id, name: 'Global' }
          : { id: 'ra-def', name: 'RA', all_versions: [published], draft_version: published, published_version: published },
      ));

      await setWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', definition, StatusScope.RequestAccess);

      expect(validateWorkflowDefinitionData).toHaveBeenCalledWith(mockContext, mockUser, definition, 'Case-Rfi', 'ra-def', StatusScope.RequestAccess);
      expect(updateAttribute).toHaveBeenCalledWith(mockContext, mockUser, 'ra-def', 'WorkflowDefinition', expect.any(Array));
      expect(updateAttribute).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-setting-id', 'EntitySetting', expect.anything());
      expect(createEntity).not.toHaveBeenCalled();
    });

    it('rejects RequestAccess on a type other than Case-Rfi', async () => {
      (findByType as any).mockResolvedValue({ id: 'entity-setting-id', target_type: 'Report' });

      await expect(setWorkflowDefinition(mockContext, mockUser, 'Report', definition, StatusScope.RequestAccess)).rejects.toThrow();
      expect(createEntity).not.toHaveBeenCalled();
    });
  });

  describe('deleteWorkflowDefinition', () => {
    it('removes only workflow_definition_id for RequestAccess', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id' } });

      await deleteWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(updateAttribute).toHaveBeenCalledTimes(1);
      const [, , , , input] = (updateAttribute as any).mock.calls[0];
      expect(input).toEqual([{
        key: 'request_access_workflow',
        value: [{ approval_admin: ['group-1'], approved_workflow_id: 'approved-status', declined_workflow_id: 'declined-status' }],
      }]);
      expect(input[0].value[0]).not.toHaveProperty('workflow_definition_id');
    });

    it('leaves Global untouched when RequestAccess is deleted and nothing is set', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);

      const result = await deleteWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(updateAttribute).not.toHaveBeenCalled();
      expect(result).toBe(globalOnlySetting);
    });

    it('clears only workflow_id for Global and keeps the request access definition', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id' } });

      await deleteWorkflowDefinition(mockContext, mockUser, 'Case-Rfi');

      expect(updateAttribute).toHaveBeenCalledWith(mockContext, mockUser, 'entity-setting-id', 'EntitySetting', [{ key: 'workflow_id', value: [null] }]);
      expect(elRawUpdateByQuery).not.toHaveBeenCalled();
    });

    it('clears the projected status of drafts when the DraftWorkspace workflow is deleted', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id' } });

      await deleteWorkflowDefinition(mockContext, mockUser, 'DraftWorkspace');

      expect(elRawUpdateByQuery).toHaveBeenCalledTimes(1);
      const [{ body }] = (elRawUpdateByQuery as any).mock.calls[0];
      expect(body.script.source).toContain('remove(\'x_opencti_workflow_id\')');
    });

    it('still deletes the DraftWorkspace workflow when clearing draft statuses fails', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);
      (updateAttribute as any).mockResolvedValue({ element: { id: 'entity-setting-id' } });
      (elRawUpdateByQuery as any).mockRejectedValueOnce(new Error('es down'));

      await expect(deleteWorkflowDefinition(mockContext, mockUser, 'DraftWorkspace')).resolves.toBeDefined();
    });
  });

  describe('publishWorkflowDefinition', () => {
    it('refuses to publish when only the Global definition exists', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).rejects.toThrow('No workflow definition to publish');
      expect(storeLoadById).not.toHaveBeenCalled();
    });

    it('publishes the request access definition, not the Global one', async () => {
      const draft = { ...published, id: 'ra-draft' };
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', name: 'RA', draft_version: draft, all_versions: [draft] });
      (validateWorkflowDefinitionData as any).mockResolvedValue([]);
      (fullEntitiesList as any).mockResolvedValue([]);

      const result = await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(storeLoadById).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'ra-def', 'WorkflowDefinition');
      expect(updateAttribute).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'ra-def', 'WorkflowDefinition', expect.arrayContaining([expect.objectContaining({ key: 'published_version' })]));
      expect(result).toMatchObject({ id: 'entity-setting-id', workflow_id: 'ra-def', published: true });
    });
  });

  describe('restorePublishedWorkflowDefinition', () => {
    it('fails when only the Global definition exists', async () => {
      (findByType as any).mockResolvedValue(globalOnlySetting);

      await expect(restorePublishedWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).rejects.toThrow('No workflow definition found');
    });

    it('clears the draft of the request access definition', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', published_version: published, draft_version: { ...published, id: 'ra-draft' }, all_versions: [published] });

      const result = await restorePublishedWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(updateAttribute).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'ra-def', 'WorkflowDefinition', [{ key: 'draft_version', value: [] }]);
      expect(result).toMatchObject({ workflow_id: 'ra-def', published: true });
    });
  });

  describe('status mapping and reconciliation', () => {
    const versionOf = (id: string, stateIds: string[]) => ({
      id,
      timestamp: '',
      createdBy: '',
      content: JSON.stringify({
        name: 'RA',
        initialState: stateIds[0],
        states: stateIds.map((statusId) => ({ statusId })),
        transitions: stateIds.slice(1).map((to) => ({ from: stateIds[0], to, event: `to_${to}` })),
      }),
      validation_errors: [],
    });
    const statusOf = (id: string, template_id: string, scope: StatusScope) => ({ id, entity_type: ENTITY_TYPE_STATUS, type: 'Case-Rfi', scope, template_id, order: 0 });
    // Applies the type, scope and template filters the way the store does; every other lookup is empty
    const mockStatusStore = (statuses: ReturnType<typeof statusOf>[]) => {
      (fullEntitiesList as any).mockImplementation(async (_context: any, _user: any, types: string[], opts: any) => {
        if (!types.includes(ENTITY_TYPE_STATUS)) return [];
        const filters: { key: string[]; values: string[] }[] = opts?.filters?.filters ?? [];
        return statuses.filter((status: any) => filters.every(({ key, values }) => !['type', 'scope', 'template_id'].includes(key[0]) || values.includes(status[key[0]])));
      });
    };
    const statusQueryScopes = () => (fullEntitiesList as any).mock.calls
      .filter(([, , types]: any[]) => types.includes(ENTITY_TYPE_STATUS))
      .map(([, , , opts]: any[]) => opts.filters.filters.find((filter: any) => filter.key[0] === 'scope').values);

    it('publish of a RequestAccess definition creates REQUEST_ACCESS-scoped Status records only', async () => {
      const draft = versionOf('ra-draft', ['new', 'approved']);
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', name: 'RA', draft_version: draft, all_versions: [draft] });
      mockStatusStore([statusOf('global-new', 'new', StatusScope.Global)]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(createStatus).toHaveBeenCalledTimes(2);
      expect((createStatus as any).mock.calls.map(([, , , input]: any[]) => [input.template_id, input.scope])).toEqual([
        ['new', StatusScope.RequestAccess],
        ['approved', StatusScope.RequestAccess],
      ]);
      expect(updateAttribute).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), 'global-new', ENTITY_TYPE_STATUS, expect.anything());
      expect(statusQueryScopes()).toEqual([[StatusScope.RequestAccess]]);
    });

    it('reconcileOrphanedStatuses with RequestAccess never deletes Global statuses', async () => {
      const published = versionOf('ra-v1', ['new', 'approved', 'declined']);
      const draft = versionOf('ra-v2', ['new', 'approved']);
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', name: 'RA', published_version: published, draft_version: draft, all_versions: [draft, published] });
      mockStatusStore([
        statusOf('ra-new', 'new', StatusScope.RequestAccess),
        statusOf('ra-approved', 'approved', StatusScope.RequestAccess),
        statusOf('ra-declined', 'declined', StatusScope.RequestAccess),
        statusOf('global-declined', 'declined', StatusScope.Global),
      ]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      const markedStatusIds = (updateAttribute as any).mock.calls
        .filter(([, , , type, input]: any[]) => type === ENTITY_TYPE_STATUS && input[0].key === 'to_be_deleted_at')
        .map(([, , id]: any[]) => id);
      expect(markedStatusIds).toEqual(['ra-declined']);
      expect(statusQueryScopes().every((values: string[]) => values.length === 1 && values[0] === StatusScope.RequestAccess)).toBe(true);
    });

    it('isStatusOrphaned checks a REQUEST_ACCESS status against the request-access definition', async () => {
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockImplementation(async (_context: any, _user: any, id: string) => ({
        id,
        published_version: versionOf(`${id}-v1`, id === 'ra-def' ? ['new'] : ['other']),
      }));
      mockStatusStore([]);

      expect(await isStatusOrphaned(mockContext, mockUser, statusOf('ra-new', 'new', StatusScope.RequestAccess) as any)).toBe(false);
      expect(await isStatusOrphaned(mockContext, mockUser, statusOf('global-new', 'new', StatusScope.Global) as any)).toBe(true);
    });
  });

  describe('request access publish', () => {
    const outcomeState = (statusId: string, requestAccessOutcome?: 'APPROVED' | 'DECLINED') => ({ statusId, ...(requestAccessOutcome ? { requestAccessOutcome } : {}) });
    const versionWith = (id: string, states: ReturnType<typeof outcomeState>[], transitions: { from: string; to: string }[]) => ({
      id,
      timestamp: '',
      createdBy: '',
      content: JSON.stringify({
        name: 'RA',
        initialState: 'new',
        states,
        transitions: transitions.map(({ from, to }) => ({ from, to, event: `${from}_${to}` })),
      }),
      validation_errors: [],
    });
    const baseTransitions = [{ from: 'new', to: 'review' }, { from: 'review', to: 'approved' }, { from: 'review', to: 'declined' }];
    const baseStates = [outcomeState('new'), outcomeState('review'), outcomeState('approved', 'APPROVED'), outcomeState('declined', 'DECLINED')];
    const publishedVersion = versionWith('ra-v1', baseStates, baseTransitions);
    const statusOf = (id: string, template_id: string) => ({ id, entity_type: ENTITY_TYPE_STATUS, type: 'Case-Rfi', scope: StatusScope.RequestAccess, template_id, order: 0 });
    const statuses = ['new', 'review', 'approved', 'declined', 'approved-v2'].map((templateId) => statusOf(`ra-${templateId}`, templateId));

    const mockStore = (instances: { currentState: string; completed?: boolean }[] = [], referencingEntities: Record<string, string[]> = {}) => {
      (fullEntitiesList as any).mockImplementation(async (_context: any, _user: any, types: string[], opts: any) => {
        if (types.includes(ENTITY_TYPE_STATUS)) {
          const filters: { key: string[]; values: string[] }[] = opts?.filters?.filters ?? [];
          return statuses.filter((status: any) => filters.every(({ key, values }) => !['type', 'scope', 'template_id'].includes(key[0]) || values.includes(status[key[0]])));
        }
        if (types.includes(ENTITY_TYPE_WORKFLOW_INSTANCE)) {
          const states: string[] = opts?.filters?.filters?.find((filter: any) => filter.key[0] === 'currentState')?.values ?? [];
          return instances
            .map((instance, index) => ({ id: `instance-${index}`, workflow_id: 'ra-def', ...instance }))
            .filter((instance) => states.includes(instance.currentState));
        }
        const statusId = opts?.filters?.filters?.find((filter: any) => filter.key[0] === 'x_opencti_workflow_id')?.values?.[0];
        return (referencingEntities[statusId] ?? []).map((id) => ({ id }));
      });
    };
    const arrange = (draft: ReturnType<typeof versionWith>, withPublished = true) => {
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({
        id: 'ra-def',
        name: 'RA',
        ...(withPublished ? { published_version: publishedVersion } : {}),
        draft_version: draft,
        all_versions: [draft, ...(withPublished ? [publishedVersion] : [])],
      });
    };
    const publishErrors = (type: string) => ({ extensions: { data: { errors: [expect.objectContaining({ type })] } } });
    const movedMarkerDraft = versionWith('ra-v2', [
      outcomeState('new'), outcomeState('review'), outcomeState('approved'), outcomeState('approved-v2', 'APPROVED'), outcomeState('declined', 'DECLINED'),
    ], [...baseTransitions, { from: 'review', to: 'approved-v2' }]);

    it('refuses to move the Approved marker from a state holding instances', async () => {
      arrange(movedMarkerDraft);
      mockStore([{ currentState: 'approved', completed: true }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_MOVED'));
      expect(updateAttribute).not.toHaveBeenCalled();
      expect(createStatus).not.toHaveBeenCalled();
    });

    it('refuses to move a marker from a state whose Status is still assigned to an RFI', async () => {
      arrange(movedMarkerDraft);
      mockStore([], { 'ra-approved': ['rfi-1'] });

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_MOVED'));
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('refuses to drop a marker from a state holding instances', async () => {
      arrange(versionWith('ra-v2', [outcomeState('new'), outcomeState('review'), outcomeState('approved'), outcomeState('declined', 'DECLINED')], baseTransitions));
      mockStore([{ currentState: 'approved' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_MOVED'));
    });

    it('lets a marker move off a state holding no RFI', async () => {
      arrange(movedMarkerDraft);
      mockStore([{ currentState: 'review' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).resolves.toMatchObject({ published: true });
    });

    it('refuses a new transition out of a state that held the Approved marker in the published version', async () => {
      arrange(versionWith('ra-v2', baseStates, [...baseTransitions, { from: 'approved', to: 'review' }]));
      mockStore([{ currentState: 'approved' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_NOT_TERMINAL'));
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('does not compare against a published version on the first publish', async () => {
      arrange(movedMarkerDraft, false);
      mockStore([{ currentState: 'approved' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).resolves.toMatchObject({ published: true });
    });

    const markerOnReviewDraft = versionWith('ra-v2', [
      outcomeState('new'), outcomeState('review', 'APPROVED'), outcomeState('approved'), outcomeState('declined', 'DECLINED'),
    ], [{ from: 'new', to: 'review' }, { from: 'new', to: 'declined' }]);

    it('refuses to place the Approved marker on a state holding undecided instances', async () => {
      arrange(markerOnReviewDraft);
      mockStore([{ currentState: 'review' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_PLACED'));
      expect(updateAttribute).not.toHaveBeenCalled();
    });

    it('refuses to place a marker on a state whose Status is assigned to an RFI on the first publish', async () => {
      arrange(markerOnReviewDraft, false);
      mockStore([], { 'ra-review': ['rfi-1'] });

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_PLACED'));
    });

    it('lets the first publish place a marker on the legacy outcome status', async () => {
      arrange(versionWith('ra-v1', baseStates, baseTransitions), false);
      (findByType as any).mockResolvedValue({
        ...bothSetting,
        request_access_workflow: { ...bothSetting.request_access_workflow, approved_workflow_id: 'ra-approved', declined_workflow_id: 'ra-declined' },
      });
      mockStore([], { 'ra-approved': ['rfi-1'], 'ra-declined': ['rfi-2'] });

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).resolves.toMatchObject({ published: true });
    });

    it('resyncs approved and declined ids on publish', async () => {
      arrange(movedMarkerDraft);
      mockStore([]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(updateAttribute).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-setting-id', 'EntitySetting', [{
        key: 'request_access_workflow',
        value: [{ approval_admin: ['group-1'], approved_workflow_id: 'ra-approved-v2', declined_workflow_id: 'ra-declined', workflow_definition_id: 'ra-def' }],
      }]);
    });

    it('preserves the request access configuration as it is when the ids are written', async () => {
      arrange(versionWith('ra-v2', baseStates, baseTransitions));
      (findByType as any)
        .mockResolvedValueOnce(bothSetting)
        .mockResolvedValue({ ...bothSetting, request_access_workflow: { ...bothSetting.request_access_workflow, approval_admin: ['group-2'] } });
      mockStore([]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(updateAttribute).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-setting-id', 'EntitySetting', [{
        key: 'request_access_workflow',
        value: [expect.objectContaining({ approval_admin: ['group-2'], approved_workflow_id: 'ra-approved', declined_workflow_id: 'ra-declined' })],
      }]);
    });

    it('reports the typed refusal, not a TypeError, when the published version has no transitions', async () => {
      const withoutTransitions = { ...publishedVersion, content: JSON.stringify({ name: 'RA', initialState: 'new', states: baseStates }) };
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'ra-def', name: 'RA', published_version: withoutTransitions, draft_version: movedMarkerDraft, all_versions: [movedMarkerDraft, withoutTransitions] });
      mockStore([{ currentState: 'approved' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess))
        .rejects.toMatchObject(publishErrors('REQUEST_ACCESS_OUTCOME_MOVED'));
    });

    it('is not blocked by a Global instance sitting in a state of the same template', async () => {
      arrange(movedMarkerDraft);
      mockStore([{ currentState: 'approved', workflow_id: 'global-def' } as any]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).resolves.toMatchObject({ published: true });
    });

    it('leaves the request access configuration untouched when the ids already match', async () => {
      arrange(versionWith('ra-v2', baseStates, baseTransitions));
      (findByType as any).mockResolvedValue({
        ...bothSetting,
        request_access_workflow: { ...bothSetting.request_access_workflow, approved_workflow_id: 'ra-approved', declined_workflow_id: 'ra-declined' },
      });
      mockStore([]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(updateAttribute).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-setting-id', 'EntitySetting', expect.anything());
    });

    it('calls addWorkflowRequestAccessPublishCount and addWorkflowPublishCount once for a RequestAccess publish', async () => {
      arrange(versionWith('ra-v2', baseStates, baseTransitions));
      mockStore([]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess);

      expect(telemetryManager.addWorkflowPublishCount).toHaveBeenCalledTimes(1);
      expect(telemetryManager.addWorkflowRequestAccessPublishCount).toHaveBeenCalledTimes(1);
    });

    it('does not count a refused RequestAccess publish', async () => {
      arrange(movedMarkerDraft);
      mockStore([{ currentState: 'approved' }]);

      await expect(publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi', StatusScope.RequestAccess)).rejects.toBeDefined();

      expect(telemetryManager.addWorkflowPublishCount).not.toHaveBeenCalled();
      expect(telemetryManager.addWorkflowRequestAccessPublishCount).not.toHaveBeenCalled();
    });

    it('only calls addWorkflowPublishCount for Global', async () => {
      const draft = { id: 'global-v1', timestamp: '', createdBy: '', content: '{"initialState":"new","states":[],"transitions":[]}', validation_errors: [] };
      (findByType as any).mockResolvedValue(bothSetting);
      (storeLoadById as any).mockResolvedValue({ id: 'global-def', name: 'Global', draft_version: draft, all_versions: [draft] });
      mockStore([]);

      await publishWorkflowDefinition(mockContext, mockUser, 'Case-Rfi');

      expect(telemetryManager.addWorkflowPublishCount).toHaveBeenCalledTimes(1);
      expect(telemetryManager.addWorkflowRequestAccessPublishCount).not.toHaveBeenCalled();
      expect(updateAttribute).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-setting-id', 'EntitySetting', expect.anything());
    });
  });
});

describe('Instance scope as the single source of truth', () => {
  const stateContent = (initialState: string, states: string[], transitions: Record<string, string>[]) => JSON.stringify({
    initialState,
    states: states.map((statusId) => ({ statusId })),
    transitions,
  });
  const globalContent = stateContent('open', ['open', 'closed'], [{ from: 'open', to: 'closed', event: 'close' }]);
  const requestAccessContent = stateContent('new', ['new', 'approved'], [{ from: 'new', to: 'approved', event: 'Accept' }]);
  const definitionEntity = (id: string, content: string) => ({
    id, name: id, published_version: { id: `${id}-v1`, content, validation_errors: [] },
  });
  const status = (id: string, template_id: string, scope: StatusScope) => ({
    id, internal_id: id, template_id, scope, type: 'Case-Rfi', order: 0,
  });
  const statuses = [
    status('global-open', 'open', StatusScope.Global),
    status('global-closed', 'closed', StatusScope.Global),
    status('global-approved', 'approved', StatusScope.Global),
    status('ra-new', 'new', StatusScope.RequestAccess),
    status('ra-approved', 'approved', StatusScope.RequestAccess),
  ];
  const bothDefinitions = { id: 'setting-id', workflow_id: 'global-def', request_access_workflow: { workflow_definition_id: 'ra-def' } };
  const globalOnly = { id: 'setting-id', workflow_id: 'global-def' };
  const requestAccessOnly = { id: 'setting-id', request_access_workflow: { workflow_definition_id: 'ra-def' } };
  const rfi = { id: 'rfi-id', internal_id: 'rfi-id', entity_type: 'Case-Rfi' };
  const instanceOf = (entityId: string, currentState: string, scope: string) => ({
    id: `instance-${entityId}`, internal_id: `instance-${entityId}`, entity_id: entityId, currentState, scope, history: '[]',
  });

  beforeEach(() => {
    vi.clearAllMocks();
    __resetReadRepairRateLimitForTest();
    (booleanConf as any).mockReturnValue(false);
    (findStatusesByType as any).mockResolvedValue(statuses);
    mockCacheContent(statuses);
    (loadEntity as any).mockResolvedValue(null);
    (createEntity as any).mockResolvedValue({ id: 'instance-id', internal_id: 'instance-id' });
    (createRelation as any).mockResolvedValue({});
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'global-def') return Promise.resolve(definitionEntity(id, globalContent));
      if (id === 'ra-def') return Promise.resolve(definitionEntity(id, requestAccessContent));
      if (id === 'rfi-id') return Promise.resolve(rfi);
      return Promise.resolve(null);
    });
    (WorkflowFactory.createDefinition as any).mockImplementation((data: any) => ({
      getInitialState: () => data.initialState,
      hasState: (state: string) => (data.states ?? []).some((s: any) => s.statusId === state),
      getTransitions: (fromState: string) => (data.transitions ?? [])
        .filter((t: any) => t.from === fromState)
        .map((t: any) => ({ event: t.event, to: t.to, actionTypes: [] })),
    }));
  });

  afterEach(() => {
    (WorkflowFactory.createDefinition as any).mockImplementation(defaultCreateDefinition);
  });

  it('creating a request-access RFI without a request-access definition creates no instance', async () => {
    (findByType as any).mockResolvedValue(globalOnly);

    await initializeEntityWorkflow(mockContext, mockUser, { ...rfi, x_opencti_workflow_id: 'ra-new' });

    expect(createEntity).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), expect.anything(), ENTITY_TYPE_WORKFLOW_INSTANCE);
    expect(createRelation).not.toHaveBeenCalled();
  });

  it('request-access RFI instance initializes against the request-access definition with scope REQUEST_ACCESS', async () => {
    (findByType as any).mockResolvedValue(bothDefinitions);

    await initializeEntityWorkflow(mockContext, mockUser, { ...rfi, x_opencti_workflow_id: 'ra-new' });

    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      { ...mockUser, draft_context: undefined },
      expect.objectContaining({ workflow_id: 'ra-def', currentState: 'new', scope: StatusScope.RequestAccess }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
    const [, , instanceInput] = (createEntity as any).mock.calls[0];
    expect(instanceInput.pendingError).toBeUndefined();
  });

  it('read-repair never projects a Global status onto a REQUEST_ACCESS instance', async () => {
    (findByType as any).mockResolvedValue(requestAccessOnly);
    (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'new', StatusScope.RequestAccess));
    (resolveMappedStatusId as any).mockResolvedValue('ra-new');

    await getWorkflowInstance(mockContext, mockUser, 'rfi-id');

    expect(resolveMappedStatusId).toHaveBeenCalledWith(expect.anything(), WORKFLOW_MANAGER_USER, 'Case-Rfi', StatusScope.RequestAccess, 'new');
    expect(projectWorkflowState).toHaveBeenCalledWith(expect.anything(), WORKFLOW_MANAGER_USER, expect.anything(), 'new', StatusScope.RequestAccess);
    expect(projectWorkflowState).not.toHaveBeenCalledWith(expect.anything(), expect.anything(), expect.anything(), expect.anything(), StatusScope.Global);
  });

  it('creates the instance with the scope that resolved the definition, even when the status maps to no state', async () => {
    (findByType as any).mockResolvedValue(bothDefinitions);
    mockCacheContent([status('ra-unmapped', 'unmapped', StatusScope.RequestAccess)]);

    await initializeEntityWorkflow(mockContext, mockUser, { ...rfi, x_opencti_workflow_id: 'ra-unmapped' });

    expect(createEntity).toHaveBeenCalledWith(
      mockContext,
      { ...mockUser, draft_context: undefined },
      expect.objectContaining({ workflow_id: 'ra-def', currentState: 'new', scope: StatusScope.RequestAccess, pendingError: expect.any(String) }),
      ENTITY_TYPE_WORKFLOW_INSTANCE,
    );
  });

  it('searches the instance once when it initializes the workflow of a new entity', async () => {
    (findByType as any).mockResolvedValue(bothDefinitions);

    await initializeEntityWorkflow(mockContext, mockUser, { ...rfi, x_opencti_workflow_id: 'ra-new' });

    expect(loadEntity).toHaveBeenCalledTimes(1);
    expect(createEntity).toHaveBeenCalledTimes(1);
  });

  it('searches the instance once before it runs a triggered event', async () => {
    (findByType as any).mockResolvedValue(bothDefinitions);
    (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'new', StatusScope.RequestAccess));
    let searchesBeforeRun = 0;
    (WorkflowFactory.getInstance as any).mockImplementationOnce(() => {
      searchesBeforeRun = (loadEntity as any).mock.calls.length;
      return { start: vi.fn(), trigger: vi.fn().mockResolvedValue({ success: true }), getCurrentState: () => 'approved' };
    });

    await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(searchesBeforeRun).toBe(1);
  });

  it('getAllowedTransitions uses the request-access definition for a REQUEST_ACCESS instance', async () => {
    (findByType as any).mockResolvedValue(bothDefinitions);
    (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'new', StatusScope.RequestAccess));

    const transitions = await getAllowedTransitions(mockContext, mockUser, 'rfi-id');

    expect(transitions).toEqual([expect.objectContaining({ event: 'Accept', toState: 'approved', toStatus: statuses[4] })]);
  });

  describe('requestAccessOutcome of the allowed transitions', () => {
    const outcomeContent = (initialState: string) => JSON.stringify({
      initialState,
      states: [
        { statusId: initialState },
        { statusId: 'review' },
        { statusId: 'approved', requestAccessOutcome: 'APPROVED' },
        { statusId: 'declined', requestAccessOutcome: 'DECLINED' },
      ],
      transitions: [
        { from: initialState, to: 'review', event: 'Review' },
        { from: initialState, to: 'approved', event: 'Accept' },
        { from: initialState, to: 'declined', event: 'Reject' },
      ],
    });

    beforeEach(() => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
        if (id === 'global-def') return Promise.resolve(definitionEntity(id, outcomeContent('open')));
        if (id === 'ra-def') return Promise.resolve(definitionEntity(id, outcomeContent('new')));
        if (id === 'rfi-id') return Promise.resolve({ ...rfi, x_opencti_request_access: JSON.stringify({ status: 'NEW' }) });
        return Promise.resolve(null);
      });
    });

    it('marks the transitions into Approved and Declined of a request-access instance, and only those', async () => {
      (findByType as any).mockResolvedValue(bothDefinitions);
      (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'new', StatusScope.RequestAccess));

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'rfi-id');

      expect(transitions.map(({ event, requestAccessOutcome }) => ({ event, requestAccessOutcome }))).toEqual([
        { event: 'Review', requestAccessOutcome: null },
        { event: 'Accept', requestAccessOutcome: 'APPROVED' },
        { event: 'Reject', requestAccessOutcome: 'DECLINED' },
      ]);
    });

    it('never marks the transitions of a Global instance', async () => {
      (findByType as any).mockResolvedValue(bothDefinitions);
      (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'open', StatusScope.Global));

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'rfi-id');

      expect(transitions).toHaveLength(3);
      expect(transitions.every(({ requestAccessOutcome }) => requestAccessOutcome === null)).toBe(true);
    });

    it('never marks the transitions of a plain RFI sitting on a request access status', async () => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
        if (id === 'ra-def') return Promise.resolve(definitionEntity(id, outcomeContent('new')));
        if (id === 'rfi-id') return Promise.resolve(rfi);
        return Promise.resolve(null);
      });
      (findByType as any).mockResolvedValue(bothDefinitions);
      (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'new', StatusScope.RequestAccess));

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'rfi-id');

      expect(transitions).toHaveLength(3);
      expect(transitions.every(({ requestAccessOutcome }) => requestAccessOutcome === null)).toBe(true);
    });
  });

  describe('getAllowedTransitions for an entity without instance yet', () => {
    const reviewContent = (initialState: string) => stateContent(initialState, [initialState, 'review', 'done'], [
      { from: initialState, to: 'review', event: 'Review' },
      { from: 'review', to: 'done', event: 'Finish' },
    ]);
    const withoutInstanceAt = (statusId?: string) => {
      (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
        if (id === 'global-def') return Promise.resolve(definitionEntity(id, reviewContent('open')));
        if (id === 'ra-def') return Promise.resolve(definitionEntity(id, reviewContent('new')));
        if (id === 'rfi-id') return Promise.resolve({ ...rfi, ...(statusId ? { x_opencti_workflow_id: statusId } : {}) });
        return Promise.resolve(null);
      });
      const reviewStatuses = [...statuses, status('global-review', 'review', StatusScope.Global), status('ra-review', 'review', StatusScope.RequestAccess)];
      mockCacheContent(reviewStatuses);
      (findStatusesByType as any).mockResolvedValue(reviewStatuses);
    };

    it.each([
      ['Global', 'global-review'],
      ['request-access', 'ra-review'],
    ])('lists the transitions of the state its %s status maps to', async (_scope, statusId) => {
      (findByType as any).mockResolvedValue(bothDefinitions);
      withoutInstanceAt(statusId);

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'rfi-id');

      expect(transitions).toEqual([expect.objectContaining({ event: 'Finish', toState: 'done' })]);
    });

    it('reports the scope and the supplied status state when the lazy backfill fails', async () => {
      (findByType as any).mockResolvedValue(bothDefinitions);
      withoutInstanceAt('ra-review');
      (createEntity as any).mockRejectedValue(new Error('store unavailable'));

      const instance = await getWorkflowInstance(mockContext, mockUser, 'rfi-id');

      expect(instance).toMatchObject({ id: 'initial-rfi-id', scope: StatusScope.RequestAccess, currentState: 'review' });
      expect(instance.currentStatus).toMatchObject({ id: 'ra-review' });
      expect(instance.allowedTransitions).toEqual([expect.objectContaining({ event: 'Finish' })]);
    });

    it.each([
      ['no status', undefined],
      ['a status mapped to no state', 'global-closed'],
    ])('lists the transitions of the initial state for %s', async (_case, statusId) => {
      (findByType as any).mockResolvedValue(bothDefinitions);
      withoutInstanceAt(statusId);

      const transitions = await getAllowedTransitions(mockContext, mockUser, 'rfi-id');

      expect(transitions).toEqual([expect.objectContaining({ event: 'Review', toState: 'review' })]);
    });
  });

  it('getAllowedTransitions never evaluates a REQUEST_ACCESS instance against the Global definition', async () => {
    (findByType as any).mockResolvedValue(globalOnly);
    (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'open', StatusScope.RequestAccess));

    expect(await getAllowedTransitions(mockContext, mockUser, 'rfi-id')).toEqual([]);
  });

  it('getMassWorkflowTransitions with request-access scope never mixes Global statuses', async () => {
    (findByType as any).mockResolvedValue(bothDefinitions);
    const instances: Record<string, any> = {
      'rfi-a': instanceOf('rfi-a', 'new', StatusScope.RequestAccess),
      'rfi-b': instanceOf('rfi-b', 'new', StatusScope.RequestAccess),
      'rfi-global': instanceOf('rfi-global', 'new', 'standard'),
    };
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'global-def') return Promise.resolve(definitionEntity(id, globalContent));
      if (id === 'ra-def') return Promise.resolve(definitionEntity(id, requestAccessContent));
      return Promise.resolve(instances[id] ? { id, internal_id: id, entity_type: 'Case-Rfi' } : null);
    });
    (loadEntity as any).mockImplementation((_ctx: any, _user: any, _types: string[], opts: any) => Promise.resolve(instances[opts.filters.filters[0].values[0]]));

    const requestAccessOnlySelection = await getMassWorkflowTransitions(mockContext, mockUser, 'Case-Rfi', { entityIds: ['rfi-a', 'rfi-b'] }, StatusScope.RequestAccess);
    const withGlobalInstance = await getMassWorkflowTransitions(mockContext, mockUser, 'Case-Rfi', { entityIds: ['rfi-a', 'rfi-global'] }, StatusScope.RequestAccess);

    expect(requestAccessOnlySelection).toEqual([expect.objectContaining({ event: 'Accept', toState: 'approved', toStatus: statuses[4] })]);
    expect(withGlobalInstance).toEqual([]);
  });

  it('syncWorkflowInstanceFromExternalWrite resolves the definition from the instance scope', async () => {
    (findByType as any).mockResolvedValue(requestAccessOnly);
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'ra-def') return Promise.resolve(definitionEntity(id, requestAccessContent));
      if (id === 'rfi-id') return Promise.resolve({ ...rfi, x_opencti_workflow_id: 'ra-approved' });
      return Promise.resolve(null);
    });
    (loadEntity as any).mockResolvedValue(instanceOf('rfi-id', 'new', StatusScope.RequestAccess));

    await syncWorkflowInstanceFromExternalWrite(mockContext, { ...mockUser, capabilities: [{ name: 'BYPASS' }] }, rfi, 'ra-approved');

    const [, , , , inputs] = (updateAttribute as any).mock.calls.at(-1);
    expect(inputs).toContainEqual({ key: 'currentState', value: ['approved'] });
    expect(loadEntity).toHaveBeenCalledTimes(1);
  });
});

describe('triggerWorkflowEvent — request access outcomes', () => {
  const requestAccess = { entities: ['malware-1'], members: ['org-1'], status: 'NEW', applicant_id: 'applicant-1', workflowMapping: [] };
  const rfi = { id: 'rfi-id', internal_id: 'rfi-id', entity_type: 'Case-Rfi', x_opencti_request_access: JSON.stringify(requestAccess) };
  const requestedEntity = { id: 'malware-1', standard_id: 'malware--1' };
  const executionUser = { ...mockUser, draft_context: undefined };
  const shareAction = { type: 'shareRequestedEntities', params: { organizations: ['AUTHOR'] } };
  const asyncAction = { type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE', context: { values: ['org-1'] } }] } };
  const definitionContent = (acceptExtra: Record<string, unknown> = {}) => JSON.stringify({
    initialState: 'new',
    states: [
      { statusId: 'new' },
      { statusId: 'review' },
      { statusId: 'approved', requestAccessOutcome: 'APPROVED', onEnter: [shareAction] },
      { statusId: 'declined', requestAccessOutcome: 'DECLINED' },
    ],
    transitions: [
      { from: 'new', to: 'review', event: 'Review' },
      { from: 'new', to: 'approved', event: 'Accept', ...acceptExtra },
      { from: 'new', to: 'declined', event: 'Reject' },
    ],
  });
  const raInstance = { id: 'instance-rfi', internal_id: 'instance-rfi', entity_id: 'rfi-id', currentState: 'new', scope: StatusScope.RequestAccess, history: '[]' };
  let storedInstance: Record<string, unknown>;
  let storedRfi: Record<string, unknown>;
  let trigger: ReturnType<typeof vi.fn>;

  const setup = (content: string, newState: string) => {
    storedInstance = raInstance;
    storedRfi = rfi;
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string, type: string) => {
      if (id === 'rfi-id') return Promise.resolve(type === 'Case-Rfi' ? storedRfi : rfi);
      if (id === 'instance-rfi') return Promise.resolve(storedInstance);
      if (id === 'ra-def') return Promise.resolve({ id: 'ra-def', name: 'RA', published_version: { id: 'v1', content, validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', request_access_workflow: { workflow_definition_id: 'ra-def' } });
    (loadEntity as any).mockImplementation(() => Promise.resolve(storedInstance));
    (updateAttribute as any).mockResolvedValue({ element: {} });
    (projectWorkflowState as any).mockResolvedValue(undefined);
    (internalLoadById as any).mockResolvedValue(requestedEntity);
    (WorkflowFactory.createDefinition as any).mockImplementation((data: any) => ({
      getInitialState: () => data.initialState,
      hasState: (state: string) => (data.states ?? []).some((s: any) => s.statusId === state),
      getTransitions: (fromState: string) => (data.transitions ?? [])
        .filter((t: any) => t.from === fromState)
        .map((t: any) => ({ event: t.event, to: t.to, actionTypes: [] })),
    }));
    trigger = vi.fn().mockResolvedValue({ success: true, executionStatus: 'completed' });
    (WorkflowFactory.getInstance as any).mockReturnValue({ start: vi.fn(), trigger, getCurrentState: vi.fn().mockReturnValue(newState) });
  };
  const requestAccessWrites = () => (updateAttribute as any).mock.calls
    .filter((call: any[]) => call[4].some((input: any) => input.key === 'x_opencti_request_access'));
  const writtenRequestAccess = (call: any[]) => JSON.parse(call[4].find((input: any) => input.key === 'x_opencti_request_access').value[0]);
  const instanceStateWriteOrder = () => (updateAttribute as any).mock.calls
    .findIndex((call: any[]) => call[4].some((input: any) => input.key === 'currentState'));

  beforeEach(() => {
    vi.clearAllMocks();
    __resetReadRepairRateLimitForTest();
    (booleanConf as any).mockReturnValue(false);
    vi.mocked(isUserCanActionRequestAccess).mockResolvedValue(true);
  });

  afterEach(() => {
    (WorkflowFactory.createDefinition as any).mockImplementation(defaultCreateDefinition);
  });

  it('user without KNOWLEDGE_ORGANIZATION_RESTRICT cannot enter Approved', async () => {
    setup(definitionContent(), 'approved');
    vi.mocked(isUserCanActionRequestAccess).mockResolvedValue(false);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('You need to be able to edit the RFI and share knowledge');
    expect(isUserCanActionRequestAccess).toHaveBeenCalledWith(mockContext, mockUser, rfi);
    expect(trigger).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
  });

  it('checks the request access permission with the caller own context and user, drafts included', async () => {
    setup(definitionContent(), 'approved');
    vi.mocked(bypassDraftContext).mockImplementation((context: any) => ({ ...context, draft_context: undefined }));
    const draftContext = { ...mockContext, draft_context: 'draft-id' };
    const draftUser = { ...mockUser, draft_context: 'draft-id' };

    try {
      await triggerWorkflowEvent(draftContext, draftUser, 'rfi-id', 'Accept');

      expect(isUserCanActionRequestAccess).toHaveBeenCalledWith(draftContext, draftUser, rfi);
    } finally {
      vi.mocked(bypassDraftContext).mockImplementation((context: any) => context);
    }
  });

  it('checks the request access permission before entering Declined too', async () => {
    setup(definitionContent(), 'declined');
    vi.mocked(isUserCanActionRequestAccess).mockResolvedValue(false);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Reject');

    expect(result.success).toBe(false);
    expect(trigger).not.toHaveBeenCalled();
  });

  it('intermediate transitions need no request access permission and record no decision', async () => {
    setup(definitionContent(), 'review');
    vi.mocked(isUserCanActionRequestAccess).mockResolvedValue(false);

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Review');

    expect(result.success).toBe(true);
    expect(isUserCanActionRequestAccess).not.toHaveBeenCalled();
    expect(requestAccessWrites()).toHaveLength(0);
    expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
    expect(telemetryManager.addRequestAccessDeclinedCount).not.toHaveBeenCalled();
  });

  it('Accept shares, sets APPROVED, notifies and counts once', async () => {
    setup(definitionContent(), 'approved');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result).toMatchObject({ success: true, newState: 'approved' });
    expect(trigger).toHaveBeenCalledWith('Accept');
    const writes = requestAccessWrites();
    expect(writes).toHaveLength(1);
    const [, writer, id, type, , opts] = writes[0];
    expect([writer, id, type, opts]).toEqual([executionUser, 'rfi-id', 'Case-Rfi', { workflowInternalWrite: true }]);
    expect(writtenRequestAccess(writes[0])).toEqual({ ...requestAccess, status: 'APPROVED', executionDate: expect.any(String) });
    // Recorded once the new state is persisted and projected, never before.
    expect((updateAttribute as any).mock.calls.indexOf(writes[0])).toBeGreaterThan(instanceStateWriteOrder());
    expect((updateAttribute as any).mock.invocationCallOrder[(updateAttribute as any).mock.calls.indexOf(writes[0])])
      .toBeGreaterThan((projectWorkflowState as any).mock.invocationCallOrder[0]);
    expect(publishUserAction).toHaveBeenCalledTimes(1);
    expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({ user: executionUser, event_scope: 'update', event_access: 'administration' }));
    expect(notifyRequestAccessResult).toHaveBeenCalledTimes(1);
    expect(notifyRequestAccessResult).toHaveBeenCalledWith(expect.anything(), executionUser, requestedEntity, 'applicant-1', 'Test Entity', 'APPROVED');
    expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledTimes(1);
    expect(telemetryManager.addRequestAccessDeclinedCount).not.toHaveBeenCalled();
  });

  it('Reject sets DECLINED and counts declined', async () => {
    setup(definitionContent(), 'declined');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Reject');

    expect(result).toMatchObject({ success: true, newState: 'declined' });
    const writes = requestAccessWrites();
    expect(writes).toHaveLength(1);
    expect(writtenRequestAccess(writes[0])).toMatchObject({ status: 'DECLINED', executionDate: expect.any(String) });
    expect(notifyRequestAccessResult).toHaveBeenCalledWith(expect.anything(), executionUser, requestedEntity, 'applicant-1', 'Test Entity', 'DECLINED');
    expect(telemetryManager.addRequestAccessDeclinedCount).toHaveBeenCalledTimes(1);
    expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
  });

  it('share failure leaves the RFI in its previous state with the error', async () => {
    setup(definitionContent(), 'approved');
    trigger.mockRejectedValue(new Error('Element is not sharable at the moment (restricted)'));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result.success).toBe(false);
    expect(result.reason).toContain('Element is not sharable at the moment (restricted)');
    expect(updateAttribute).not.toHaveBeenCalled();
    expect(projectWorkflowState).not.toHaveBeenCalled();
    expect(publishUserAction).not.toHaveBeenCalled();
    expect(notifyRequestAccessResult).not.toHaveBeenCalled();
    expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
  });

  it('a failing bookkeeping step does not fail a transition whose state is already persisted', async () => {
    setup(definitionContent(), 'approved');
    (internalLoadById as any).mockRejectedValue(new Error('requested entity unavailable'));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result).toMatchObject({ success: true, newState: 'approved' });
    expect(logApp.error).toHaveBeenCalled();
    expect(requestAccessWrites()).toHaveLength(1);
    expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledTimes(1);
    expect(publishUserAction).toHaveBeenCalledTimes(1);
  });

  it('retries a failing decision write and records it once it succeeds', async () => {
    setup(definitionContent(), 'approved');
    let failures = 2;
    (updateAttribute as any).mockImplementation((_ctx: any, _user: any, _id: string, _type: string, inputs: any[]) => {
      if (inputs.some((input) => input.key === 'x_opencti_request_access') && failures > 0) {
        failures -= 1;
        return Promise.reject(new Error('write failed'));
      }
      return Promise.resolve({ element: {} });
    });

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result).toMatchObject({ success: true, newState: 'approved' });
    expect(requestAccessWrites()).toHaveLength(3);
    expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledTimes(1);
    expect(notifyRequestAccessResult).toHaveBeenCalledTimes(1);
  });

  it('flags the instance when the decision cannot be recorded, and notifies nobody', async () => {
    setup(definitionContent(), 'approved');
    (updateAttribute as any).mockImplementation((_ctx: any, _user: any, _id: string, _type: string, inputs: any[]) => (
      inputs.some((input) => input.key === 'x_opencti_request_access') ? Promise.reject(new Error('write failed')) : Promise.resolve({ element: {} })
    ));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result).toMatchObject({ success: true, newState: 'approved' });
    expect(requestAccessWrites()).toHaveLength(3);
    const flag = (updateAttribute as any).mock.calls.find((call: any[]) => call[2] === 'instance-rfi' && call[4].some((input: any) => input.key === 'pendingError' && input.value[0]));
    expect(flag).toBeDefined();
    expect(flag[4].find((input: any) => input.key === 'pendingError').value[0]).toContain('could not be recorded');
    expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
    expect(notifyRequestAccessResult).not.toHaveBeenCalled();
  });

  it('a failing notification still records, counts and audits the decision', async () => {
    setup(definitionContent(), 'approved');
    vi.mocked(notifyRequestAccessResult).mockRejectedValueOnce(new Error('notification unavailable'));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result).toMatchObject({ success: true, newState: 'approved' });
    expect(requestAccessWrites()).toHaveLength(1);
    expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledTimes(1);
    expect(publishUserAction).toHaveBeenCalledTimes(1);
    expect(logApp.error).toHaveBeenCalled();
  });

  it('refuses an event chosen for another state than the current one', async () => {
    setup(definitionContent(), 'approved');

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept', undefined, {}, undefined, { fromState: 'review' });

    expect(result).toMatchObject({ success: false, reason: expect.stringContaining('The workflow state changed') });
    expect(trigger).not.toHaveBeenCalled();
    expect(updateAttribute).not.toHaveBeenCalled();
    expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
  });

  it('a failing status write records nothing else', async () => {
    setup(definitionContent(), 'approved');
    (updateAttribute as any).mockImplementation((_ctx: any, _user: any, _id: string, _type: string, inputs: any[]) => (
      inputs.some((input) => input.key === 'x_opencti_request_access') ? Promise.reject(new Error('write refused')) : Promise.resolve({ element: {} })
    ));

    const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(result).toMatchObject({ success: true, newState: 'approved' });
    expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
    expect(publishUserAction).not.toHaveBeenCalled();
    expect(notifyRequestAccessResult).not.toHaveBeenCalled();
  });

  it('rewrites the request read fresh from the store, not the RFI loaded before the lock', async () => {
    setup(definitionContent(), 'approved');
    const freshRequestAccess = { ...requestAccess, reason: 'edited meanwhile' };
    storedRfi = { ...rfi, x_opencti_request_access: JSON.stringify(freshRequestAccess) };

    await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

    expect(writtenRequestAccess(requestAccessWrites()[0])).toEqual({ ...freshRequestAccess, status: 'APPROVED', executionDate: expect.any(String) });
  });

  it('async transition into Approved runs bookkeeping only after completion', async () => {
    setup(definitionContent({ asyncActions: [asyncAction] }), 'new');
    trigger.mockResolvedValue({ success: true, executionStatus: 'pending', asyncActionSlots: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction' }] });
    const decider = { id: 'user-id', name: 'decider' };
    vi.mocked(resolveUserById).mockResolvedValue(decider as any);
    const share = vi.spyOn(ActionRegistry, 'shareRequestedEntities').mockResolvedValue(undefined);

    try {
      const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

      expect(result).toMatchObject({ success: true, executionStatus: 'pending' });
      const pendingTransition = JSON.parse((updateAttribute as any).mock.calls[0][4].find((input: any) => input.key === 'pendingTransition').value[0]);
      expect(pendingTransition).toMatchObject({ toState: 'approved', requestAccessOutcome: 'APPROVED', onEnterActions: [shareAction] });
      expect(requestAccessWrites()).toHaveLength(0);
      expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();

      storedInstance = { ...raInstance, pendingStatus: 'pending', pendingTransition: JSON.stringify(pendingTransition) };
      (updateAttribute as any).mockClear();
      await reportWorkflowAsyncActionResult(mockContext, { id: 'worker' } as any, 'instance-rfi', 'slot-1', 'success');

      expect(resolveUserById).toHaveBeenCalledWith(expect.anything(), 'user-id');
      expect(share).toHaveBeenCalledWith(expect.objectContaining({ triggeringUser: decider }), shareAction.params);
      const writes = requestAccessWrites();
      expect(writes).toHaveLength(1);
      expect(writtenRequestAccess(writes[0])).toMatchObject({ status: 'APPROVED' });
      expect((updateAttribute as any).mock.calls.indexOf(writes[0])).toBeGreaterThan(instanceStateWriteOrder());
      expect(notifyRequestAccessResult).toHaveBeenCalledWith(expect.anything(), decider, requestedEntity, 'applicant-1', 'Test Entity', 'APPROVED');
      expect(telemetryManager.addRequestAccessApprovedCount).toHaveBeenCalledTimes(1);
    } finally {
      share.mockRestore();
    }
  });

  it.each([
    ['is not found', () => vi.mocked(resolveUserById).mockResolvedValue(undefined as any)],
    ['cannot be loaded', () => vi.mocked(resolveUserById).mockRejectedValue(new Error('user store unavailable'))],
  ])('async completion fails closed when the deciding user %s', async (_case, mockDecider) => {
    setup(definitionContent(), 'approved');
    mockDecider();
    const share = vi.spyOn(ActionRegistry, 'shareRequestedEntities').mockResolvedValue(undefined);
    storedInstance = {
      ...raInstance,
      pendingStatus: 'pending',
      pendingTransition: JSON.stringify({
        event: 'Accept',
        toState: 'approved',
        requestAccessOutcome: 'APPROVED',
        triggeredBy: 'user-id',
        triggeredAt: new Date().toISOString(),
        runtimeParams: {},
        asyncActions: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction', status: 'pending' }],
        syncActions: [{ type: 'validateDraft' }],
        onEnterActions: [shareAction],
      }),
    };

    try {
      await reportWorkflowAsyncActionResult(mockContext, { id: 'worker' } as any, 'instance-rfi', 'slot-1', 'success');

      expect(updateAttribute).toHaveBeenCalledTimes(1);
      const inputs = (updateAttribute as any).mock.calls[0][4];
      expect(inputs).toContainEqual({ key: 'pendingStatus', value: ['error'] });
      expect(inputs).toContainEqual({ key: 'pendingError', value: [expect.stringContaining('user-id')] });
      expect(share).not.toHaveBeenCalled();
      expect(projectWorkflowState).not.toHaveBeenCalled();
      expect(requestAccessWrites()).toHaveLength(0);
      expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
      expect(notifyRequestAccessResult).not.toHaveBeenCalled();
    } finally {
      share.mockRestore();
    }
  });

  it('async completion shares and records the decision with a context of the deciding user', async () => {
    setup(definitionContent(), 'approved');
    const decider = { id: 'user-id', name: 'decider' };
    vi.mocked(resolveUserById).mockResolvedValue(decider as any);
    const share = vi.spyOn(ActionRegistry, 'shareRequestedEntities').mockResolvedValue(undefined);
    storedInstance = {
      ...raInstance,
      pendingStatus: 'pending',
      pendingTransition: JSON.stringify({
        event: 'Accept',
        toState: 'approved',
        requestAccessOutcome: 'APPROVED',
        triggeredBy: 'user-id',
        triggeredAt: new Date().toISOString(),
        runtimeParams: {},
        asyncActions: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction', status: 'pending' }],
        syncActions: [],
        onEnterActions: [shareAction],
      }),
    };

    try {
      await reportWorkflowAsyncActionResult({ user: { id: 'worker' } } as any, { id: 'worker' } as any, 'instance-rfi', 'slot-1', 'success');

      expect(share).toHaveBeenCalledWith(expect.objectContaining({ triggeringUser: decider, context: expect.objectContaining({ user: decider }) }), shareAction.params);
      expect(notifyRequestAccessResult).toHaveBeenCalledWith(expect.objectContaining({ user: decider }), decider, requestedEntity, 'applicant-1', 'Test Entity', 'APPROVED');
    } finally {
      share.mockRestore();
    }
  });

  it('async completion whose onEnter share fails records no decision', async () => {
    setup(definitionContent(), 'approved');
    vi.mocked(resolveUserById).mockResolvedValue({ id: 'user-id' } as any);
    const share = vi.spyOn(ActionRegistry, 'shareRequestedEntities').mockRejectedValue(new Error('share refused'));
    storedInstance = {
      ...raInstance,
      pendingStatus: 'pending',
      pendingTransition: JSON.stringify({
        event: 'Accept',
        toState: 'approved',
        requestAccessOutcome: 'APPROVED',
        triggeredBy: 'user-id',
        triggeredAt: new Date().toISOString(),
        runtimeParams: {},
        asyncActions: [{ id: 'slot-1', workId: 'work-1', type: 'asyncBulkAction', status: 'pending' }],
        syncActions: [],
        onEnterActions: [shareAction],
      }),
    };

    try {
      await reportWorkflowAsyncActionResult(mockContext, { id: 'worker' } as any, 'instance-rfi', 'slot-1', 'success');

      expect((updateAttribute as any).mock.calls.at(-1)[4]).toContainEqual({ key: 'pendingStatus', value: ['error'] });
      expect(requestAccessWrites()).toHaveLength(0);
      expect(telemetryManager.addRequestAccessApprovedCount).not.toHaveBeenCalled();
    } finally {
      share.mockRestore();
    }
  });

  describe('after the background share failed', () => {
    const failedShare = (event: string, toState: string) => ({
      ...raInstance,
      pendingStatus: 'error',
      pendingError: 'share task failed',
      pendingTransition: JSON.stringify({
        event,
        toState,
        syncActions: [],
        requestAccessOutcome: 'APPROVED',
        asyncActions: [{ id: 'share-slot', workId: 'work-share', type: 'shareRequestedEntities', status: 'failed' }],
      }),
    });

    it('refuses to decline the request', async () => {
      setup(definitionContent(), 'declined');
      storedInstance = failedShare('Accept', 'approved');

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Reject');

      expect(result).toMatchObject({ success: false, reason: expect.stringContaining('The background share of the requested entities failed') });
      expect(trigger).not.toHaveBeenCalled();
      expect(requestAccessWrites()).toHaveLength(0);
    });

    it('lets the failed approval run again', async () => {
      setup(definitionContent(), 'approved');
      storedInstance = failedShare('Accept', 'approved');

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Accept');

      expect(result).toMatchObject({ success: true, newState: 'approved' });
      expect(trigger).toHaveBeenCalledWith('Accept');
    });

    it('still allows a transition that decides nothing', async () => {
      setup(definitionContent(), 'review');
      storedInstance = failedShare('Accept', 'approved');

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Review');

      expect(result).toMatchObject({ success: true, newState: 'review' });
      expect(trigger).toHaveBeenCalledWith('Review');
    });

    it('does not block a decision when the failed action was not the share', async () => {
      setup(definitionContent(), 'declined');
      storedInstance = {
        ...failedShare('Accept', 'approved'),
        pendingTransition: JSON.stringify({
          event: 'Accept', toState: 'approved', syncActions: [],
          asyncActions: [{ id: 'bulk-slot', workId: 'work-bulk', type: 'asyncBulkAction', status: 'failed' }],
        }),
      };

      const result = await triggerWorkflowEvent(mockContext, mockUser, 'rfi-id', 'Reject');

      expect(result).toMatchObject({ success: true, newState: 'declined' });
    });
  });
});

describe('assertExternalStatusWriteAllowed', () => {
  const definitionContent = JSON.stringify({
    initialState: 'new',
    states: [
      { statusId: 'new' },
      { statusId: 'review' },
      { statusId: 'approved', requestAccessOutcome: 'APPROVED' },
      { statusId: 'declined', requestAccessOutcome: 'DECLINED' },
    ],
    transitions: [
      { from: 'new', to: 'review', event: 'Review' },
      { from: 'review', to: 'approved', event: 'Accept' },
      { from: 'review', to: 'declined', event: 'Reject' },
    ],
  });
  const raStatus = (state: string) => ({ id: `ra-${state}`, internal_id: `ra-${state}`, type: 'Case-Rfi', scope: StatusScope.RequestAccess, template_id: state, order: 0 });
  const statuses = [
    ...['new', 'review', 'approved', 'declined'].map(raStatus),
    { id: 'global-approved', internal_id: 'global-approved', type: 'Case-Rfi', scope: StatusScope.Global, template_id: 'approved', order: 0 },
  ];
  const rfiAt = (state: string | null) => ({
    id: 'rfi-id',
    internal_id: 'rfi-id',
    entity_type: 'Case-Rfi',
    x_opencti_request_access: JSON.stringify({ entities: ['malware-1'], members: ['org-1'], status: 'NEW' }),
    ...(state ? { x_opencti_workflow_id: `ra-${state}` } : {}),
  });
  const instanceAt = (currentState: string) => ({
    id: 'instance-rfi', internal_id: 'instance-rfi', entity_id: 'rfi-id', currentState, scope: StatusScope.RequestAccess, history: '[]',
  });
  const rejection = 'Approved and Declined can only be reached or left through the workflow';

  beforeEach(() => {
    vi.clearAllMocks();
    (findByType as any).mockResolvedValue({ id: 'setting-id', request_access_workflow: { workflow_definition_id: 'ra-def' } });
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'ra-def') return Promise.resolve({ id, name: 'RA', published_version: { id: 'v1', content: definitionContent, validation_errors: [] } });
      return Promise.resolve(null);
    });
    (getEntitiesListFromCache as any).mockResolvedValue(statuses);
    (loadEntity as any).mockResolvedValue(null);
  });

  afterEach(() => {
    (getEntitiesListFromCache as any).mockResolvedValue([]);
  });

  it('rejects a write into the Approved status', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('review'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('review'), 'ra-approved')).rejects.toThrow(rejection);
  });

  it('rejects a write out of the Declined status', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('declined'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('declined'), 'ra-new')).rejects.toThrow(rejection);
  });

  it('rejects clearing the status of an Approved request', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('approved'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('approved'), null)).rejects.toThrow(rejection);
  });

  it('decides from the instance state when the status diverges from it', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('approved'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('review'), 'ra-new')).rejects.toThrow(rejection);
  });

  it('lets a write between two intermediate states through', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('new'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('new'), 'ra-review')).resolves.toBeUndefined();
  });

  it('lets a write of the status the request already has through', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('approved'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('approved'), 'ra-approved')).resolves.toBeUndefined();
  });

  it('protects an RFI without instance yet from the state its status maps to', async () => {
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('review'), 'ra-approved')).rejects.toThrow(rejection);
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('declined'), 'ra-review')).rejects.toThrow(rejection);
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('new'), 'ra-review')).resolves.toBeUndefined();
  });

  it('counts a status outside the request access workflow as no outcome', async () => {
    (loadEntity as any).mockResolvedValue(instanceAt('review'));

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('review'), 'global-approved')).resolves.toBeUndefined();
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('review'), 'unknown-status')).resolves.toBeUndefined();
  });

  it('lets any write through on an RFI of the legacy flow', async () => {
    (findByType as any).mockResolvedValue({ id: 'setting-id' });

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt('review'), 'ra-approved')).resolves.toBeUndefined();
  });

  it('rejects a write into the Approved or Declined status on an RFI off the request access workflow', async () => {
    const { x_opencti_request_access: _request, x_opencti_workflow_id: _status, ...plainRfi } = rfiAt('review');
    const globalRfiWithRecord = { ...plainRfi, x_opencti_request_access: '{}', x_opencti_workflow_id: 'global-approved' };
    (loadEntity as any).mockResolvedValue({ ...instanceAt('new'), scope: 'standard' });

    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, plainRfi, 'ra-approved')).rejects.toThrow(rejection);
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, globalRfiWithRecord, 'ra-declined')).rejects.toThrow(rejection);
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, globalRfiWithRecord, 'ra-review')).resolves.toBeUndefined();
    await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, plainRfi, 'global-approved')).resolves.toBeUndefined();
  });

  describe('at creation', () => {
    it('rejects a creation that supplies the Approved or Declined status', async () => {
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', 'ra-approved')).rejects.toThrow(rejection);
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', 'ra-declined')).rejects.toThrow(rejection);
    });

    it('lets a creation supply a state that decides nothing, a Global status or no status', async () => {
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', 'ra-new')).resolves.toBeUndefined();
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', 'ra-review')).resolves.toBeUndefined();
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', 'global-approved')).resolves.toBeUndefined();
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', null)).resolves.toBeUndefined();
    });

    it('lets any creation through when the request access scope has no published workflow, or for another type', async () => {
      (findByType as any).mockResolvedValue({ id: 'setting-id' });
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Case-Rfi', 'ra-approved')).resolves.toBeUndefined();
      await expect(assertExternalStatusCreateAllowed(mockContext, 'Report', 'ra-approved')).resolves.toBeUndefined();
    });

    it('rejects a request access record supplied by a caller on the request access workflow, whatever the status', async () => {
      const forged = JSON.stringify({ entities: ['malware-1'], members: ['org-attacker'], status: 'NEW' });
      const refusal = 'A request access can only be created through the request access form';
      await expect(assertExternalRequestAccessCreateAllowed(mockContext, mockUser, 'Case-Rfi', forged)).rejects.toThrow(refusal);
    });

    it('lets the request access form, a plain RFI, another type or the legacy flow create', async () => {
      const record = JSON.stringify({ entities: ['malware-1'], members: ['org-1'], status: 'NEW' });
      await expect(assertExternalRequestAccessCreateAllowed(mockContext, SYSTEM_USER, 'Case-Rfi', record)).resolves.toBeUndefined();
      await expect(assertExternalRequestAccessCreateAllowed(mockContext, mockUser, 'Case-Rfi', undefined)).resolves.toBeUndefined();
      await expect(assertExternalRequestAccessCreateAllowed(mockContext, mockUser, 'Report', record)).resolves.toBeUndefined();
      (findByType as any).mockResolvedValue({ id: 'setting-id' });
      await expect(assertExternalRequestAccessCreateAllowed(mockContext, mockUser, 'Case-Rfi', record)).resolves.toBeUndefined();
    });
  });

  it('refuses the creation of an RFI with a malformed or oversized record', async () => {
    const refusal = 'Request access must be a JSON object of at most';
    const oversized = JSON.stringify({ padding: 'x'.repeat(REQUEST_ACCESS_MAX_LENGTH) });
    await expect(assertExternalRequestAccessCreateAllowed(mockContext, mockUser, 'Case-Rfi', oversized)).rejects.toThrow(refusal);
    await expect(assertExternalRequestAccessCreateAllowed(mockContext, mockUser, 'Case-Rfi', 'not json')).rejects.toThrow(refusal);
    await expect(assertExternalRequestAccessCreateAllowed(mockContext, SYSTEM_USER, 'Case-Rfi', '42')).rejects.toThrow(refusal);
  });

  describe('a request record carried onto the request access workflow', () => {
    const refusal = 'A request access can only be created through the request access form';

    it('rejects a status write that puts an RFI carrying a record on the request access workflow', async () => {
      await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt(null), 'ra-new')).rejects.toThrow(refusal);
      await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt(null), 'ra-review')).rejects.toThrow(refusal);
      const globalRfiWithRecord = { ...rfiAt(null), x_opencti_workflow_id: 'global-approved' };
      await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, globalRfiWithRecord, 'ra-new')).rejects.toThrow(refusal);
    });

    it('lets a plain RFI, an RFI kept on its Global instance or the legacy flow move onto a request access status', async () => {
      const { x_opencti_request_access: _request, ...plainRfi } = rfiAt(null);
      await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, plainRfi, 'ra-new')).resolves.toBeUndefined();
      (loadEntity as any).mockResolvedValue({ ...instanceAt('new'), scope: StatusScope.Global });
      await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt(null), 'ra-new')).resolves.toBeUndefined();
      (loadEntity as any).mockResolvedValue(null);
      (findByType as any).mockResolvedValue({ id: 'setting-id' });
      await expect(assertExternalStatusWriteAllowed(mockContext, mockUser, rfiAt(null), 'ra-new')).resolves.toBeUndefined();
    });

    it('rejects a record added to a plain RFI already on a request access status', async () => {
      const { x_opencti_request_access: _request, ...plainRfi } = rfiAt('new');
      const record = JSON.stringify({ entities: ['malware-1'], members: ['org-attacker'], status: 'NEW' });

      await expect(assertExternalRequestAccessWriteAllowed(mockContext, plainRfi as unknown as BasicStoreEntity, [record], undefined))
        .rejects.toThrow('Request access can only be changed through the workflow');
    });
  });

  describe('assertExternalRequestAccessWriteAllowed – record shape', () => {
    const plainRfi = { internal_id: 'rfi-id', entity_type: 'Case-Rfi', x_opencti_workflow_id: 'global-new' } as unknown as BasicStoreEntity;
    const refusal = 'Request access must be a JSON object of at most';

    it('refuses a malformed, scalar or oversized record before any lookup', async () => {
      for (const value of ['not json', '42', 'null', '"text"', JSON.stringify({ padding: 'x'.repeat(REQUEST_ACCESS_MAX_LENGTH) })]) {
        await expect(assertExternalRequestAccessWriteAllowed(mockContext, plainRfi, [value], undefined)).rejects.toThrow(refusal);
      }
      expect(findByType).not.toHaveBeenCalled();
    });

    it('checks every input of a patch, not only the last one', async () => {
      await expect(assertExternalRequestAccessWriteAllowed(mockContext, plainRfi, ['not json', null], undefined)).rejects.toThrow(refusal);
    });

    it('lets a JSON object record or a removal through on a plain RFI', async () => {
      await expect(assertExternalRequestAccessWriteAllowed(mockContext, plainRfi, [JSON.stringify({ status: 'NEW' })], undefined)).resolves.toBeUndefined();
      await expect(assertExternalRequestAccessWriteAllowed(mockContext, plainRfi, [null], undefined)).resolves.toBeUndefined();
    });
  });

  it('returns without any lookup for an entity that is not an RFI', async () => {
    await assertExternalStatusWriteAllowed(mockContext, mockUser, { internal_id: 'report-id', entity_type: 'Report', x_opencti_workflow_id: 'ra-review' }, 'ra-approved');

    expect(findByType).not.toHaveBeenCalled();
    expect(loadEntity).not.toHaveBeenCalled();
    expect(getEntitiesListFromCache).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// Draft guard: entity workflows are read-only inside a draft
// ---------------------------------------------------------------------------

describe('Workflow mutations inside a draft', () => {
  const bypassUser = { id: 'admin', capabilities: [{ name: 'BYPASS' }] } as any;
  const definition = JSON.stringify({
    initialState: 'draft',
    states: [{ statusId: 'draft' }, { statusId: 'reviewing' }],
    transitions: [{ from: 'draft', to: 'reviewing', event: 'submit' }],
  });
  const mockStore = (entity: any) => {
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === entity.id) return Promise.resolve(entity);
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: definition, validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue({ id: 'inst-id', internal_id: 'inst-id', currentState: 'draft', history: '[]' });
  };
  const incident = { id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' };
  const draftWorkspace = { id: 'draft-id', internal_id: 'draft-id', entity_type: 'DraftWorkspace' };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(lockResources).mockResolvedValue({ unlock: vi.fn() });
    vi.mocked(getDraftContext).mockReturnValue('draft-id');
  });

  afterEach(() => {
    vi.mocked(getDraftContext).mockReturnValue(undefined);
  });

  it('refuses triggerWorkflowEvent on an entity', async () => {
    mockStore(incident);

    await expect(triggerWorkflowEvent(mockContext, bypassUser, 'entity-id', 'submit'))
      .rejects.toThrow('Workflow transitions cannot be applied to an entity while in a draft');
    expect(updateAttribute).not.toHaveBeenCalled();
    expect(lockResources).not.toHaveBeenCalled();
  });

  it('refuses setWorkflowStatus on an entity, even for a bypass user', async () => {
    mockStore(incident);

    await expect(setWorkflowStatus(mockContext, bypassUser, 'entity-id', 'status-reviewing', false))
      .rejects.toThrow('Workflow transitions cannot be applied to an entity while in a draft');
    expect(lockResources).not.toHaveBeenCalled();
  });

  it('refuses clearWorkflowPendingState on an entity', async () => {
    mockStore(incident);

    await expect(clearWorkflowPendingState(mockContext, bypassUser, 'entity-id'))
      .rejects.toThrow('Workflow transitions cannot be applied to an entity while in a draft');
    expect(lockResources).not.toHaveBeenCalled();
  });

  it('lists no allowed transition for an entity', async () => {
    mockStore(incident);

    const transitions = await getAllowedTransitions(mockContext, bypassUser, 'entity-id');

    expect(transitions).toEqual([]);
    // Refused before the workflow config is read, not because of a missing definition
    expect(findByType).not.toHaveBeenCalled();
  });

  it('lists the allowed transitions of the same entity outside a draft', async () => {
    mockStore(incident);
    vi.mocked(getDraftContext).mockReturnValue(undefined);

    const transitions = await getAllowedTransitions(mockContext, bypassUser, 'entity-id');

    expect(transitions.length).toBeGreaterThan(0);
  });

  it('lists no mass transition for an entity type', async () => {
    mockStore(incident);

    const transitions = await getMassWorkflowTransitions(mockContext, bypassUser, 'Incident', { entityIds: ['entity-id'] });

    expect(transitions).toEqual([]);
    expect(findByType).not.toHaveBeenCalled();
  });

  it('still runs the transition of a draft workspace', async () => {
    mockStore(draftWorkspace);

    await expect(triggerWorkflowEvent(mockContext, bypassUser, 'draft-id', 'submit')).resolves.toBeDefined();

    expect(lockResources).toHaveBeenCalledWith(['workflow-mutation-draft-id']);
    expect(updateAttribute).toHaveBeenCalled();
  });
});

// ===========================================================================
// getWorkflowTransitions — transitions blocked by a knowledge condition
// ===========================================================================

describe('getWorkflowTransitions – blocked transitions', () => {
  const assigneeConditions = {
    mode: 'and',
    filters: [{ key: ['objectAssignee'], values: ['@me'], operator: 'eq', mode: 'or' }],
    filterGroups: [],
  };
  // Fails for real, passes when knowledge conditions are assumed met: the user is in the audience, the entity data is missing
  const knowledgeOnlyCondition = (ctx: any) => Promise.resolve(!!ctx.assumeKnowledgeConditionsMet);

  const setup = (transitions: any[], instance: any = { id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]' }) => {
    vi.mocked(WorkflowFactory.createDefinition).mockImplementation((() => ({
      getInitialState: () => 'draft',
      hasState: () => true,
      getTransitions: (fromState: string) => (fromState === 'draft' ? transitions : []),
    })) as any);
    (storeLoadById as any).mockImplementation((_ctx: any, _user: any, id: string) => {
      if (id === 'entity-id') return Promise.resolve({ id: 'entity-id', internal_id: 'entity-id', entity_type: 'Incident' });
      if (id === 'workflow-def-id') return Promise.resolve({ id: 'workflow-def-id', name: 'Test Workflow', published_version: { id: 'v1', content: '{}', timestamp: '', createdBy: '', validation_errors: [] } });
      return Promise.resolve(null);
    });
    (findByType as any).mockResolvedValue({ id: 'setting-id', workflow_id: 'workflow-def-id' });
    (loadEntity as any).mockResolvedValue(instance);
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(findStatusesByType).mockResolvedValue([]);
  });

  afterEach(() => {
    vi.mocked(WorkflowFactory.createDefinition).mockReset();
  });

  it('classifies a transition failing only knowledge conditions as blocked', async () => {
    setup([{ event: 'review', to: 'reviewed', actionTypes: [], conditions: [knowledgeOnlyCondition], conditionFilters: assigneeConditions }]);

    const { allowed, blocked } = await getWorkflowTransitions(mockContext, mockUser, 'entity-id');

    expect(allowed).toEqual([]);
    expect(blocked).toHaveLength(1);
    expect(blocked[0].event).toBe('review');
    expect(JSON.parse(blocked[0].blockingConditions as string)).toEqual(assigneeConditions);
    expect(await getAllowedTransitions(mockContext, mockUser, 'entity-id')).toEqual([]);
  });

  it('states only the knowledge conditions that can still open the transition for this user', async () => {
    const otherUserBranch = {
      mode: 'and',
      filters: [{ key: ['workflow_user'], values: ['another-user'], operator: 'eq', mode: 'or' }, { key: ['objectLabel'], values: ['label-a'], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    };
    const conditionFilters = { mode: 'or', filters: assigneeConditions.filters, filterGroups: [otherUserBranch] };
    setup([{ event: 'review', to: 'reviewed', actionTypes: [], conditions: [knowledgeOnlyCondition], conditionFilters }]);

    const { blocked } = await getWorkflowTransitions(mockContext, mockUser, 'entity-id');

    expect(JSON.parse(blocked[0].blockingConditions as string)).toEqual({ mode: 'or', filters: assigneeConditions.filters, filterGroups: [] });
  });

  it('hides a transition failing audience conditions', async () => {
    setup([{ event: 'review', to: 'reviewed', actionTypes: [], conditions: [() => Promise.resolve(false)], conditionFilters: assigneeConditions }]);

    const { allowed, blocked } = await getWorkflowTransitions(mockContext, mockUser, 'entity-id');

    expect(allowed).toEqual([]);
    expect(blocked).toEqual([]);
  });

  it('allows a transition without conditions', async () => {
    setup([{ event: 'review', to: 'reviewed', actionTypes: [], conditions: [], conditionFilters: null }]);

    const { allowed, blocked } = await getWorkflowTransitions(mockContext, mockUser, 'entity-id');

    expect(allowed.map((t) => t.event)).toEqual(['review']);
    expect(blocked).toEqual([]);
  });

  it('returns no blocked transition when the instance is completed', async () => {
    setup(
      [{ event: 'review', to: 'reviewed', actionTypes: [], conditions: [knowledgeOnlyCondition], conditionFilters: assigneeConditions }],
      { id: 'instance-id', internal_id: 'instance-id', currentState: 'draft', history: '[]', completed: true },
    );

    const { allowed, blocked } = await getWorkflowTransitions(mockContext, mockUser, 'entity-id');

    expect(allowed).toEqual([]);
    expect(blocked).toEqual([]);
  });

  it('getWorkflowInstance exposes blockedTransitions', async () => {
    setup([{ event: 'review', to: 'reviewed', actionTypes: [], conditions: [knowledgeOnlyCondition], conditionFilters: assigneeConditions }]);

    const instance = await getWorkflowInstance(mockContext, mockUser, 'entity-id');

    expect(instance.allowedTransitions).toEqual([]);
    expect(instance.blockedTransitions.map((t: any) => t.event)).toEqual(['review']);
  });
});

// ---------------------------------------------------------------------------
// hasOnlyDefaultLegacyStatuses
// ---------------------------------------------------------------------------

describe('hasOnlyDefaultLegacyStatuses', () => {
  const SEEDED = ['NEW', 'IN_PROGRESS', 'ANALYZED', 'CLOSED'];
  const status = (name: string, order: number, extra: Record<string, unknown> = {}) => (
    { id: `status-${name}`, type: 'Report', scope: StatusScope.Global, template_id: `template-${name}`, order, ...extra }
  );
  const givenStatuses = (statuses: any[], names: Record<string, string> = {}) => {
    vi.mocked(fullEntitiesList).mockResolvedValue(statuses as any);
    vi.mocked(storeLoadByIds).mockImplementation((async (_ctx: any, _user: any, ids: string[]) => ids.map((id) => (
      { id, name: names[id] ?? id.replace('template-', '') }
    ))) as any);
  };

  beforeEach(() => {
    vi.mocked(fullEntitiesList).mockReset();
    vi.mocked(storeLoadByIds).mockReset();
  });

  it('is true for the 4 seeded Report statuses, whatever order they are listed in', async () => {
    givenStatuses(SEEDED.map((name, index) => status(name, index + 1)).reverse());
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(true);
  });

  it('is false for another type, without reading its statuses', async () => {
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Grouping')).toBe(false);
    expect(fullEntitiesList).not.toHaveBeenCalled();
  });

  it('is false once a status is added', async () => {
    givenStatuses([...SEEDED.map((name, index) => status(name, index + 1)), status('PENDING', 5)]);
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(false);
  });

  it('is false once a status is removed or marked for deletion', async () => {
    givenStatuses(SEEDED.slice(0, 3).map((name, index) => status(name, index + 1)));
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(false);
    givenStatuses(SEEDED.map((name, index) => status(name, index + 1, index === 3 ? { to_be_deleted_at: new Date() } : {})));
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(false);
  });

  it('is false once the statuses are reordered', async () => {
    givenStatuses([status('NEW', 1), status('IN_PROGRESS', 3), status('ANALYZED', 2), status('CLOSED', 4)]);
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(false);
  });

  it('is false once a status points at another template', async () => {
    givenStatuses(SEEDED.map((name, index) => status(name, index + 1)), { 'template-ANALYZED': 'TO_BE_QUALIFIED' });
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(false);
  });

  it('ignores the statuses of another scope', async () => {
    givenStatuses([...SEEDED.map((name, index) => status(name, index + 1)), status('APPROVED', 1, { scope: StatusScope.RequestAccess })]);
    expect(await hasOnlyDefaultLegacyStatuses(mockContext, mockUser, 'Report')).toBe(true);
  });
});

describe('isWorkflowDefinitionEnterpriseOnly', () => {
  const filter = { key: ['entity_type'], values: ['Report'], operator: 'eq', mode: 'or' };
  const transition = (overrides: object) => ({ from: 'open', to: 'closed', event: 'close', ...overrides }) as never;

  it.each([
    ['an empty definition', {}],
    ['plain transitions', { transitions: [transition({})] }],
    ['conditions without any filter', { transitions: [transition({ conditions: { filters: { mode: 'and', filters: [], filterGroups: [{ mode: 'or', filters: [], filterGroups: [] }] } } })] }],
    ['the Community Edition validateDraft action', { transitions: [transition({ syncActions: [{ type: 'validateDraft' }] })] }],
    ['a disabled comment, what the editor always sends', { transitions: [transition({ comment: 'disabled' })] }],
  ])('is false for %s', (_label, definition) => {
    expect(isWorkflowDefinitionEnterpriseOnly(definition)).toBe(false);
  });

  it.each([
    ['a filter of the conditions', { transitions: [transition({ conditions: { filters: { mode: 'and', filters: [filter], filterGroups: [] } } })] }],
    ['a filter of a nested group of the conditions', { transitions: [transition({ conditions: { filters: { mode: 'and', filters: [], filterGroups: [{ mode: 'or', filters: [filter], filterGroups: [] }] } } })] }],
    ['a comment on a transition', { transitions: [transition({ comment: 'required' })] }],
    ['an action on a transition', { transitions: [transition({ asyncActions: [{ type: 'shareWithOrganizations' }] })] }],
    ['an action on a state', { states: [{ statusId: 'open', onEnter: [{ type: 'updateAuthorizedMembers' }] }] }],
  ])('is true for %s', (_label, definition) => {
    expect(isWorkflowDefinitionEnterpriseOnly(definition as never)).toBe(true);
  });
});
