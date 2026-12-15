import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ACTION_TYPE_ADD,
  ACTION_TYPE_REMOVE,
  ACTION_TYPE_REPLACE,
  ACTION_TYPE_DELETE,
  checkActionValidity,
  TASK_TYPE_QUERY,
  ACTION_TYPE_MERGE,
  isTaskAccessible,
  TASK_TYPE_LIST,
  TASK_TYPE_RULE,
} from '../../../src/domain/backgroundTask-common';
import { ADMIN_USER, buildStandardUser, testContext } from '../../utils/testQuery';
import { ENTITY_TYPE_VOCABULARY } from '../../../src/modules/vocabulary/vocabulary-types';
import { ENTITY_TYPE_WORKSPACE } from '../../../src/modules/workspace/workspace-types';
import { ENTITY_TYPE_NOTIFICATION } from '../../../src/modules/notification/notification-types';
import { TYPE_FILTER, USER_ID_FILTER } from '../../../src/utils/filtering/filtering-constants';
import { BackgroundTaskScope } from '../../../src/generated/graphql';
import { ENTITY_TYPE_CONTAINER_REPORT } from '../../../src/schema/stixDomainObject';
import { emptyFilterGroup } from '../../../src/utils/filtering/filtering-utils';

const workflowMocks = vi.hoisted(() => ({
  listTypesWithPublishedWorkflow: vi.fn(),
}));
vi.mock('../../../src/modules/workflow/domain/workflow-domain', () => workflowMocks);

const filterEntityType = (entityType: string) => {
  return JSON.stringify({
    mode: 'and',
    filters: [
      {
        key: [TYPE_FILTER],
        values: [entityType],
        operator: 'eq',
        mode: 'or',
      },
    ],
    filterGroups: [],
  });
};

const filterWorkspaceType = (type: 'dashboard' | 'investigation') => {
  return JSON.stringify({
    mode: 'and',
    filters: [
      {
        key: [TYPE_FILTER],
        values: [ENTITY_TYPE_WORKSPACE],
        operator: 'eq',
        mode: 'or',
      },
      {
        key: ['type'],
        values: [type],
        operator: 'eq',
        mode: 'or',
      },
    ],
    filterGroups: [],
  });
};

describe('Background task validity check (checkActionValidity)', () => {
  const userParticipate = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNPARTICIPATE' }]);
  const userUpdate = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE' }]);
  const userDelete = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE_KNDELETE' }]);
  const userMerge = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNUPDATE_KNMERGE' }]);

  const userEditor = buildStandardUser([], [], [
    { name: 'KNOWLEDGE_KNUPDATE_KNDELETE' },
    { name: 'KNOWLEDGE_KNUPDATE_KNMERGE' },
    { name: 'KNOWLEDGE_KNASKIMPORT' },
    { name: 'EXPLORE_EXUPDATE_EXDELETE' },
    { name: 'EXPLORE_EXUPDATE_PUBLISH' },
    { name: 'INVESTIGATION_INUPDATE_INDELETE' },
  ]);

  describe('Check actions validity', () => {
    const user = userEditor;
    const type = TASK_TYPE_QUERY;

    it('should not throw an error if there are several actions on the same field and none of these actions is a replace', async () => {
      const input = {
        actions: [
          { type: ACTION_TYPE_ADD, field: 'object-label', value: ['label1'] },
          { type: ACTION_TYPE_ADD, field: 'object-label', value: ['label2'] },
          { type: ACTION_TYPE_REPLACE, field: 'object-marking', value: ['markingA'] },
        ],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      expect(async () => {
        await checkActionValidity(testContext, user, input, BackgroundTaskScope.Knowledge, type);
      }).not.toThrowError();
    });

    it('should throw an error if there are several actions on the same field and one action is a replace', async () => {
      const input = {
        actions: [
          { type: ACTION_TYPE_ADD, field: 'object-label', value: ['label1'] },
          { type: ACTION_TYPE_REPLACE, field: 'object-label', value: ['label2'] },
        ],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, BackgroundTaskScope.Knowledge, type);
      }).rejects.toThrowError('A single task cannot perform several actions on the same field if one action is a replace.');
    });

    it('should throw an error if there are several replace actions on the same field', async () => {
      const input = {
        actions: [
          { type: ACTION_TYPE_REPLACE, field: 'object-label', value: ['label1'] },
          { type: ACTION_TYPE_REPLACE, field: 'object-label', value: ['label2'] },
        ],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, BackgroundTaskScope.Knowledge, type);
      }).rejects.toThrowError('A single task cannot perform several actions on the same field if one action is a replace.');
    });
  });

  describe('Workflow status actions', () => {
    const type = TASK_TYPE_QUERY;
    const scope = BackgroundTaskScope.Knowledge;
    const bypassAction = {
      type: ACTION_TYPE_REPLACE,
      context: { field: 'x_opencti_workflow_id', values: ['status-id'], options: { applyTransitionActions: true } },
    };
    const buildInput = (actions: object[]) => ({ actions, filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT) });

    beforeEach(() => {
      // Default: the targeted Report type has a published workflow
      workflowMocks.listTypesWithPublishedWorkflow.mockReset().mockResolvedValue([ENTITY_TYPE_CONTAINER_REPORT]);
    });

    it('should accept a workflow bypass action for a bypass user', async () => {
      await expect(checkActionValidity(testContext, ADMIN_USER, buildInput([bypassAction]), scope, type)).resolves.toEqual(undefined);
    });

    it('should throw an error if the task is created in a draft', async () => {
      const draftContext = { ...testContext, draft_context: 'draft-id' };
      await expect(checkActionValidity(draftContext, ADMIN_USER, buildInput([bypassAction]), scope, type))
        .rejects.toThrowError('Cannot change workflow status in draft');
    });

    it('should throw an error if another action targets the workflow status', async () => {
      const statusAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: ['other-status-id'] } };
      await expect(checkActionValidity(testContext, ADMIN_USER, buildInput([bypassAction, statusAction]), scope, type))
        .rejects.toThrowError('A single task cannot perform several actions on the workflow status');
    });

    it('should throw an error if an add or remove action also targets the workflow status', async () => {
      const addStatusAction = { type: ACTION_TYPE_ADD, context: { field: 'x_opencti_workflow_id', values: ['other-status-id'] } };
      await expect(checkActionValidity(testContext, ADMIN_USER, buildInput([bypassAction, addStatusAction]), scope, type))
        .rejects.toThrowError('A single task cannot perform several actions on the workflow status');
    });

    it.each([true, false])('should throw an error if the user has no BYPASS capability (applyTransitionActions: %s)', async (applyTransitionActions) => {
      const action = { ...bypassAction, context: { ...bypassAction.context, options: { applyTransitionActions } } };
      await expect(checkActionValidity(testContext, userUpdate, buildInput([action]), scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should throw an error if a workflow bypass action has no target status', async () => {
      const emptyBypassAction = { ...bypassAction, context: { ...bypassAction.context, values: [] } };
      await expect(checkActionValidity(testContext, ADMIN_USER, buildInput([emptyBypassAction]), scope, type))
        .rejects.toThrowError('A workflow status action requires exactly one target status');
    });

    it('should throw an error if a workflow bypass action has an empty target status', async () => {
      const nullBypassAction = { ...bypassAction, context: { ...bypassAction.context, values: [null] } };
      await expect(checkActionValidity(testContext, ADMIN_USER, buildInput([nullBypassAction]), scope, type))
        .rejects.toThrowError('A workflow status action requires exactly one target status');
    });

    it('should throw an error if the comment of a workflow transition action is too long', async () => {
      const longCommentAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: [], options: { eventName: 'approve', comment: 'a'.repeat(1001) } } };
      await expect(checkActionValidity(testContext, userUpdate, buildInput([longCommentAction]), scope, type))
        .rejects.toThrowError('Comment exceeds maximum allowed length of 1000 characters.');
    });

    it('should throw an error if a workflow transition action has an empty event name', async () => {
      const emptyTransitionAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: [], options: { eventName: null } } };
      await expect(checkActionValidity(testContext, userUpdate, buildInput([emptyTransitionAction]), scope, type))
        .rejects.toThrowError('A workflow transition action requires an event name');
    });

    it('should accept a workflow transition action for a user without BYPASS capability', async () => {
      const transitionAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: [], options: { eventName: 'approve' } } };
      await expect(checkActionValidity(testContext, userUpdate, buildInput([transitionAction]), scope, type)).resolves.toEqual(undefined);
    });

    it.each([ACTION_TYPE_REPLACE, ACTION_TYPE_ADD, ACTION_TYPE_REMOVE])('should refuse a direct status %s to a user without BYPASS capability', async (actionType) => {
      const statusAction = { type: actionType, context: { field: 'x_opencti_workflow_id', values: ['status-id'] } };
      await expect(checkActionValidity(testContext, userUpdate, buildInput([statusAction]), scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    const directStatusAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: ['status-id'] } };
    const queryInput = (filterGroup: object) => ({ actions: [directStatusAction], filters: JSON.stringify(filterGroup) });
    const typeFilter = (values: string[], operator = 'eq') => ({ key: [TYPE_FILTER], values, operator, mode: 'or' });
    const labelFilter = { key: ['objectLabel'], values: ['label-id'], operator: 'eq', mode: 'or' };

    it('should accept a direct status replace on a type without a published workflow', async () => {
      workflowMocks.listTypesWithPublishedWorkflow.mockResolvedValue([]);
      await expect(checkActionValidity(testContext, userUpdate, buildInput([directStatusAction]), scope, type)).resolves.toEqual(undefined);
    });

    it('should refuse a direct status replace when the query has no type filter', async () => {
      workflowMocks.listTypesWithPublishedWorkflow.mockResolvedValue([]);
      const input = queryInput({ mode: 'and', filters: [labelFilter], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should refuse a direct status replace when the type filter excludes types (not_eq)', async () => {
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Malware'], 'not_eq')], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should refuse a direct status replace when the type filter is combined with another filter in or mode', async () => {
      const input = queryInput({ mode: 'or', filters: [typeFilter(['Malware']), labelFilter], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should accept a direct status replace when an and-mode query narrows a type without a published workflow', async () => {
      const notEqReport = typeFilter([ENTITY_TYPE_CONTAINER_REPORT], 'not_eq');
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Malware']), notEqReport, labelFilter], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should refuse a direct status replace on an abstract type that has a subtype with a published workflow', async () => {
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Stix-Domain-Object'])], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should accept a direct status replace on relationships, which never have a workflow', async () => {
      const input = queryInput({ mode: 'and', filters: [typeFilter(['uses', 'stix-core-relationship'])], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should refuse a direct status replace if one of several target types has a published workflow', async () => {
      workflowMocks.listTypesWithPublishedWorkflow.mockResolvedValue(['Malware']);
      const input = queryInput({ mode: 'and', filters: [typeFilter([ENTITY_TYPE_CONTAINER_REPORT, 'Malware'])], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should refuse a direct status replace when the type filter value is lowercase', async () => {
      const input = queryInput({ mode: 'and', filters: [typeFilter(['report'])], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should refuse a direct status replace when a nested and-group targets a type with a published workflow', async () => {
      const nested = { mode: 'and', filters: [typeFilter([ENTITY_TYPE_CONTAINER_REPORT])], filterGroups: [] };
      const input = queryInput({ mode: 'and', filters: [labelFilter], filterGroups: [nested] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should accept a direct status replace when every and-mode bound only targets types without a published workflow', async () => {
      const nested = { mode: 'or', filters: [typeFilter(['Malware'])], filterGroups: [] };
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Malware', 'Indicator'])], filterGroups: [nested] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should refuse a direct status replace when an abstract type in one and-mode bound covers a type with a published workflow in another', async () => {
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Container', 'Malware']), typeFilter(['Malware', ENTITY_TYPE_CONTAINER_REPORT])], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should accept a direct status replace when another and-mode bound excludes the type with a published workflow', async () => {
      const nested = { mode: 'or', filters: [typeFilter(['Malware'])], filterGroups: [] };
      const input = queryInput({ mode: 'and', filters: [typeFilter([ENTITY_TYPE_CONTAINER_REPORT, 'Malware'])], filterGroups: [nested] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should accept a direct status replace when an abstract top-level type is narrowed by a nested type without a published workflow', async () => {
      const nested = { mode: 'and', filters: [typeFilter(['Malware'])], filterGroups: [] };
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Stix-Domain-Object'])], filterGroups: [nested] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should refuse a direct status replace when an abstract top-level type is narrowed by a nested type with a published workflow', async () => {
      const nested = { mode: 'and', filters: [typeFilter([ENTITY_TYPE_CONTAINER_REPORT])], filterGroups: [] };
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Stix-Domain-Object'])], filterGroups: [nested] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should refuse a direct status replace when and-mode bounds share no type', async () => {
      workflowMocks.listTypesWithPublishedWorkflow.mockResolvedValue([]);
      const input = queryInput({ mode: 'and', filters: [typeFilter(['Malware']), typeFilter(['Indicator'])], filterGroups: [] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should refuse a direct status replace when an or-group mixes a bounded and an unbounded sub-group', async () => {
      workflowMocks.listTypesWithPublishedWorkflow.mockResolvedValue([]);
      const bounded = { mode: 'and', filters: [typeFilter(['Malware'])], filterGroups: [] };
      const unbounded = { mode: 'and', filters: [labelFilter], filterGroups: [] };
      const input = queryInput({ mode: 'or', filters: [], filterGroups: [bounded, unbounded] });
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type))
        .rejects.toThrowError('You are not allowed to do this.');
    });

    it('should accept a direct status replace from a user with BYPASS capability', async () => {
      const statusAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: ['status-id'] } };
      await expect(checkActionValidity(testContext, ADMIN_USER, buildInput([statusAction]), scope, type)).resolves.toEqual(undefined);
    });

    it('should accept a direct status replace in a draft, where the workflow does not apply', async () => {
      const draftContext = { ...testContext, draft_context: 'draft-id' };
      const statusAction = { type: ACTION_TYPE_REPLACE, context: { field: 'x_opencti_workflow_id', values: ['status-id'] } };
      await expect(checkActionValidity(draftContext, userUpdate, buildInput([statusAction]), scope, type)).resolves.toEqual(undefined);
    });
  });

  describe('Scope SETTINGS', () => {
    const scope = BackgroundTaskScope.Settings;

    it('should throw an error if the user has no capa SETTINGS_SETLABELS', async () => {
      const user = userParticipate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
    });
  });

  describe('Scope KNOWLEDGE', () => {
    const scope = BackgroundTaskScope.Knowledge;

    it('should throw an error if the user has no capa KNOWLEDGE_UPDATE', async () => {
      const user = userParticipate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
      await expect(checkActionValidity(testContext, userUpdate, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should throw an error if deletion actions and no capa KNOWLEDGE_DELETE', async () => {
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, userUpdate, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
      await expect(checkActionValidity(testContext, userDelete, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should throw an error if merge actions and no capa KNOWLEDGE_MERGE', async () => {
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_MERGE }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, userUpdate, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
      await expect(checkActionValidity(testContext, userMerge, input, scope, type)).resolves.toEqual(undefined);
    });

    it('should throw an error if task QUERY and targeting vocabularies', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_VOCABULARY),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not knowledge.');
    });

    it('should throw an error if task QUERY and targets are not knowledge', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_WORKSPACE),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not knowledge.');
    });

    it.skip('should throw an error if task LIST and targets are not knowledge', () => {
      // TODO
    });
  });

  describe('Scope USER_NOTIFICATION', () => {
    const scope = BackgroundTaskScope.UserNotification;

    it('should throw an error if task QUERY and filter is not Notifications', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not notifications.');
    });

    it('should throw an error if task QUERY and user has no capa SETTINGS_SET_ACCESSES and not own data', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_NOTIFICATION),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
      const input2 = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: JSON.stringify({
          mode: 'and',
          filters: [
            { key: TYPE_FILTER, values: [ENTITY_TYPE_NOTIFICATION] },
            { key: USER_ID_FILTER, values: ['fake_user_id'] },
          ],
          filterGroups: [],
        }),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input2, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
    });

    it('should NOT throw an error if task QUERY and filter is Notification of the user', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: JSON.stringify({
          mode: 'and',
          filters: [
            { key: TYPE_FILTER, values: [ENTITY_TYPE_NOTIFICATION] },
            { key: USER_ID_FILTER, values: [user.id] },
          ],
          filterGroups: [],
        }),
      };
      await checkActionValidity(testContext, user, input, scope, type);
    });

    it.skip('should throw an error if task LIST and targets are not Notifications', () => {
      // TODO
    });

    it.skip('should throw an error if task LIST and user has no capa SETTINGS_SET_ACCESSES and not own data', () => {
      // TODO
    });

    it('should throw an error if a query task does not have any filters', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('A background task of type query should have at least one filter.');
    });

    it('should throw an error if a query task has an empty filter', async () => {
      const user = userUpdate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: JSON.stringify(emptyFilterGroup),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('A background task of type query should have at least one filter.');
    });
  });

  describe('Scope IMPORT', () => {
    const scope = BackgroundTaskScope.Import;

    it('should throw an error if the user has no capa KNOWLEDGE_KNASKIMPORT', async () => {
      const user = userParticipate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
    });

    it('should throw an error if some actions are not deletions', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }, { type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toMatchObject({
        message: 'Background tasks of scope Import can only be deletions.',
        extensions: { code: 'BAD_USER_INPUT_ERROR', data: { http_status: 400 } },
      });
    });
  });

  describe('Scope DASHBOARD', () => {
    const scope = BackgroundTaskScope.Dashboard;

    it('should throw an error if the user has no capa EXPLORE_EXUPDATE_EXDELETE', async () => {
      const user = userParticipate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
    });

    it('should throw an error if some actions are not deletions', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }, { type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('Background tasks of scope dashboard can only be deletions.');
    });

    it('should throw an error if task QUERY and filter is not Workspace', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterEntityType(ENTITY_TYPE_NOTIFICATION),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not dashboard.');
    });

    it('should throw an error if task QUERY and filter type is not dashboard', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterWorkspaceType('investigation'),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not dashboard.');
    });

    it.skip('should throw an error if task LIST and targets are not dashboards', () => {
      // TODO
    });
  });

  describe('Scope INVESTIGATION', () => {
    const scope = BackgroundTaskScope.Investigation;

    it('should throw an error if the user has no capa KNOWLEDGE_KNGETEXPORT_KNASKEXPORT', async () => {
      const user = userParticipate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
    });

    it('should throw an error if some actions are not deletions', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }, { type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('Background tasks of scope investigation can only be deletions.');
    });

    it('should throw an error if task QUERY and filter is not Workspace', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterEntityType(ENTITY_TYPE_NOTIFICATION),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not investigations.');
    });

    it('should throw an error if task QUERY and filter type is not investigation', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterWorkspaceType('dashboard'),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not investigations.');
    });

    it.skip('should throw an error if task LIST and targets are not investigations', () => {
      // TODO
    });
  });

  describe('Scope PUBLIC_DASHBOARD', () => {
    const scope = BackgroundTaskScope.PublicDashboard;

    it('should throw an error if the user has no capa EXPLORE_EXUPDATE_PUBLISH', async () => {
      const user = userParticipate;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('You are not allowed to do this.');
    });

    it('should throw an error if some actions are not deletions', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }, { type: ACTION_TYPE_ADD }],
        filters: filterEntityType(ENTITY_TYPE_CONTAINER_REPORT),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('Background tasks of scope Public dashboard can only be deletions.');
    });

    it('should throw an error if task QUERY and filter is not PublicDashboard', async () => {
      const user = userEditor;
      const type = TASK_TYPE_QUERY;
      const input = {
        actions: [{ type: ACTION_TYPE_DELETE }],
        filters: filterEntityType(ENTITY_TYPE_NOTIFICATION),
      };
      await expect(async () => {
        await checkActionValidity(testContext, user, input, scope, type);
      }).rejects.toThrowError('The targeted ids are not public dashboards.');
    });

    it.skip('should throw an error if task QUERY and user has access to 0 public dashboard', () => {
      // TODO
    });

    it.skip('should throw an error if task LIST and targets are not public dashboards', () => {
      // TODO
    });
  });
});

describe('Background task access (isTaskAccessible)', () => {
  const user = buildStandardUser([], [], [{ name: 'KNOWLEDGE' }]);
  const otherUserId = '11ec0c6a-13ce-5e39-b486-354fe4a7084f';
  const userTask = (scope: string) => ({ type: TASK_TYPE_LIST, scope, initiator_id: otherUserId });
  const ruleTask = { type: TASK_TYPE_RULE, initiator_id: otherUserId };

  it('should give access to the initiator of the task', () => {
    const task = { ...userTask(BackgroundTaskScope.Playbook), initiator_id: user.internal_id };
    expect(isTaskAccessible(user, task)).toBe(true);
  });

  it('should give access to a bypass user', () => {
    expect(isTaskAccessible(ADMIN_USER, userTask(BackgroundTaskScope.Playbook))).toBe(true);
    expect(isTaskAccessible(ADMIN_USER, ruleTask)).toBe(true);
  });

  it('should give access to a user holding the capability of the task scope', () => {
    const automationUser = buildStandardUser([], [], [{ name: 'AUTOMATION_AUTMANAGE' }]);
    expect(isTaskAccessible(automationUser, userTask(BackgroundTaskScope.Playbook))).toBe(true);
    const importUser = buildStandardUser([], [], [{ name: 'KNOWLEDGE_KNASKIMPORT' }]);
    expect(isTaskAccessible(importUser, userTask(BackgroundTaskScope.Import))).toBe(true);
    const accessesUser = buildStandardUser([], [], [{ name: 'SETTINGS_SETACCESSES' }]);
    expect(isTaskAccessible(accessesUser, userTask(BackgroundTaskScope.UserNotification))).toBe(true);
  });

  it('should give access to a rule task to a user holding the customization capability', () => {
    const customizationUser = buildStandardUser([], [], [{ name: 'SETTINGS_SETCUSTOMIZATION' }]);
    expect(isTaskAccessible(customizationUser, ruleTask)).toBe(true);
  });

  it('should not give access to another user without the capability of the task scope', () => {
    expect(isTaskAccessible(user, userTask(BackgroundTaskScope.Playbook))).toBe(false);
    expect(isTaskAccessible(user, userTask(BackgroundTaskScope.Import))).toBe(false);
    expect(isTaskAccessible(user, userTask(BackgroundTaskScope.UserNotification))).toBe(false);
    expect(isTaskAccessible(user, ruleTask)).toBe(false);
  });
});
