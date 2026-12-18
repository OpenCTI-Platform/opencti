import gql from 'graphql-tag';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import * as ee from '../../../src/enterprise-edition/ee';
import { ADMIN_USER, getOrganizationIdByName, getUserIdByEmail, TEST_ORGANIZATION, testContext, USER_EDITOR, USER_PARTICIPATE, USER_SECURITY } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAuthUser } from '../../utils/testQueryHelper';
import { resolveUserById } from '../../../src/domain/user';
import type { AuthUser } from '../../../src/types/user';
import { worksForConnector } from '../../../src/domain/work';
import { DRAFT_VALIDATION_CONNECTOR_ID } from '../../../src/modules/draftWorkspace/draftWorkspace-connector';
import { DRAFT_STATUS_OPEN, DRAFT_STATUS_VALIDATED } from '../../../src/modules/draftWorkspace/draftStatuses';
import { MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_VIEW } from '../../../src/utils/access';
import { reportWorkflowAsyncActionResult } from '../../../src/modules/workflow/domain/workflow-async-completion';

const CREATE_DRAFT = gql`
  mutation DraftWorkspaceAdd($input: DraftWorkspaceAddInput!) {
    draftWorkspaceAdd(input: $input) { id }
  }
`;

const READ_DRAFT = gql`
  query DraftWorkspace($id: String!) {
    draftWorkspace(id: $id) { id draft_status validationWork { id } }
  }
`;

const VALIDATE_DRAFT = gql`
  mutation DraftWorkspaceValidate($id: ID!) {
    draftWorkspaceValidate(id: $id) { id }
  }
`;

const DELETE_DRAFT = gql`
  mutation DraftWorkspaceDelete($id: ID!) {
    draftWorkspaceDelete(id: $id)
  }
`;

const PATCH_DRAFT = gql`
  mutation DraftWorkspaceFieldPatch($id: ID!, $input: [EditInput!]!) {
    draftWorkspaceFieldPatch(id: $id, input: $input) { id }
  }
`;

const WORKFLOW_DEFINITION_SET = gql`
  mutation WorkflowDefinitionSet($entityType: String!, $definition: String!) {
    workflowDefinitionSet(entityType: $entityType, definition: $definition) { id }
  }
`;

const WORKFLOW_DEFINITION_PUBLISH = gql`
  mutation WorkflowDefinitionPublish($entityType: String!) {
    workflowDefinitionPublish(entityType: $entityType) { id published }
  }
`;

const WORKFLOW_DEFINITION_DELETE = gql`
  mutation WorkflowDefinitionDelete($entityType: String!) {
    workflowDefinitionDelete(entityType: $entityType) { id }
  }
`;

const TRIGGER_WORKFLOW_EVENT_WITH_PARAMS = gql`
  mutation TriggerWorkflowEventWithParams($entityId: String!, $eventName: String!, $runtimeParams: JSON) {
    triggerWorkflowEvent(entityId: $entityId, eventName: $eventName, runtimeParams: $runtimeParams) {
      success
      reason
      instance { id }
      pendingTransition { asyncActions { id } }
    }
  }
`;

const READ_WORKFLOW_INSTANCE = gql`
  query WorkflowInstance($entityId: String!) {
    workflowInstance(entityId: $entityId) { pendingStatus pendingError }
  }
`;

const TRIGGER_WORKFLOW_EVENT = gql`
  mutation TriggerWorkflowEvent($entityId: String!, $eventName: String!) {
    triggerWorkflowEvent(entityId: $entityId, eventName: $eventName) { success newState reason }
  }
`;

const APPROVE_WORKFLOW = JSON.stringify({
  id: 'draft-validate-guard-workflow',
  name: 'Draft validate guard workflow',
  initialState: 'open',
  states: [{ statusId: 'open' }, { statusId: 'approved' }],
  transitions: [
    { from: 'open', to: 'approved', event: 'approve_event', syncActions: [{ type: 'validateDraft' }] },
  ],
});

// An organization sharing runs first, as a background task, then validateDraft once its result is reported
const ASYNC_APPROVE_WORKFLOW = JSON.stringify({
  id: 'draft-validate-guard-async-workflow',
  name: 'Draft validate guard async workflow',
  initialState: 'open',
  states: [{ statusId: 'open' }, { statusId: 'approved' }],
  transitions: [
    {
      from: 'open',
      to: 'approved',
      event: 'share_and_approve_event',
      asyncActions: [{ type: 'asyncBulkAction', params: { scope: 'KNOWLEDGE', actions: [{ type: 'SHARE' }] } }],
      syncActions: [{ type: 'validateDraft' }],
      requiresOrganizationInput: true,
    },
  ],
});

const createDraft = async (name: string, authorizedMembers?: { id: string; access_right: string }[]) => {
  const input = authorizedMembers ? { name, authorized_members: authorizedMembers } : { name };
  const result = await queryAsAdmin({ query: CREATE_DRAFT, variables: { input } });
  expect(result.errors).toBeUndefined();
  return result.data?.draftWorkspaceAdd.id as string;
};

const readDraft = async (id: string) => {
  const result = await queryAsAdmin({ query: READ_DRAFT, variables: { id } });
  return result.data?.draftWorkspace;
};

const validationWorksOf = async (draftId: string) => {
  const works = await worksForConnector(testContext, ADMIN_USER, DRAFT_VALIDATION_CONNECTOR_ID) as unknown as { name: string }[];
  return works.filter((work) => work.name.includes(draftId));
};

const asUser = async (email: string): Promise<AuthUser> => {
  const user = await resolveUserById(testContext, await getUserIdByEmail(email));
  return { ...user, origin: { referer: 'test', user_id: user.internal_id } } as AuthUser;
};

// A refused validation leaves the draft open, with no validation Work
const expectRefusedAndUntouched = async (draftId: string, errors: readonly { extensions?: { code?: unknown } }[] | undefined, code: string) => {
  expect(errors?.[0].extensions?.code).toBe(code);
  const draft = await readDraft(draftId);
  expect(draft.draft_status).toBe(DRAFT_STATUS_OPEN);
  expect(draft.validationWork).toBeNull();
  expect(await validationWorksOf(draftId)).toHaveLength(0);
};

describe('draftWorkspaceValidate guard', () => {
  const draftIds: string[] = [];
  let userEditorId = '';

  // Admin manages the draft, USER_EDITOR (who holds KNUPDATE_KNDELETE) gets editorAccess on it
  const membersWithEditor = (editorAccess: string) => [
    { id: ADMIN_USER.id, access_right: MEMBER_ACCESS_RIGHT_ADMIN },
    { id: userEditorId, access_right: editorAccess },
  ];

  const createTestDraft = async (name: string, authorizedMembers?: { id: string; access_right: string }[]) => {
    const draftId = await createDraft(name, authorizedMembers);
    draftIds.push(draftId);
    return draftId;
  };

  const validateAs = async (email: string, draftId: string) => {
    return queryAsAuthUser(await asUser(email), { query: VALIDATE_DRAFT, variables: { id: draftId } });
  };

  beforeAll(async () => {
    vi.spyOn(ee, 'checkEnterpriseEdition').mockResolvedValue();
    userEditorId = await getUserIdByEmail(USER_EDITOR.email);
  });

  afterAll(async () => {
    await queryAsAdmin({ query: WORKFLOW_DEFINITION_DELETE, variables: { entityType: 'DraftWorkspace' } });
    for (const id of draftIds) {
      await queryAsAdmin({ query: DELETE_DRAFT, variables: { id } });
    }
    vi.restoreAllMocks();
  });

  describe('without a published draft workflow', () => {
    it('should publish for a member with edit access', async () => {
      const draftId = await createTestDraft('validateGuardEditor', membersWithEditor(MEMBER_ACCESS_RIGHT_EDIT));
      const result = await validateAs(USER_EDITOR.email, draftId);
      expect(result.errors).toBeUndefined();
      expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
      expect(await validationWorksOf(draftId)).toHaveLength(1);
    });

    it('should publish a draft without authorized members for a user with only the delete capability', async () => {
      const draftId = await createTestDraft('validateGuardUnrestricted');
      const result = await validateAs(USER_EDITOR.email, draftId);
      expect(result.errors).toBeUndefined();
      expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
      expect(await validationWorksOf(draftId)).toHaveLength(1);
    });

    it('should refuse a member with view access', async () => {
      const draftId = await createTestDraft('validateGuardViewer', membersWithEditor(MEMBER_ACCESS_RIGHT_VIEW));
      const result = await validateAs(USER_EDITOR.email, draftId);
      await expectRefusedAndUntouched(draftId, result.errors, 'FORBIDDEN_ACCESS');
    });

    it('should refuse a user who is not a member of a restricted draft', async () => {
      const draftId = await createTestDraft('validateGuardNonMember', membersWithEditor(MEMBER_ACCESS_RIGHT_EDIT));
      const result = await validateAs(USER_SECURITY.email, draftId);
      // A restricted draft is invisible to non-members: refused at the draft lookup
      await expectRefusedAndUntouched(draftId, result.errors, 'FUNCTIONAL_ERROR');
    });

    it('should refuse a user without the delete capability', async () => {
      const draftId = await createTestDraft('validateGuardNoCapability');
      const result = await validateAs(USER_PARTICIPATE.email, draftId);
      await expectRefusedAndUntouched(draftId, result.errors, 'FORBIDDEN_ACCESS');
    });
  });

  describe('draft status edition', () => {
    it.each([
      ['draft_status', DRAFT_STATUS_VALIDATED],
      ['validation_work_id', DRAFT_VALIDATION_CONNECTOR_ID],
    ])('should refuse to set %s through a field patch', async (key, value) => {
      const draftId = await createTestDraft(`validateGuardPatch_${key}`);
      const result = await queryAsAuthUser(await asUser(USER_EDITOR.email), {
        query: PATCH_DRAFT,
        variables: { id: draftId, input: [{ key, value: [value] }] },
      });
      await expectRefusedAndUntouched(draftId, result.errors, 'FORBIDDEN_ACCESS');
    });
  });

  describe('with a published draft workflow', () => {
    let draftId = '';

    beforeAll(async () => {
      const set = await queryAsAdmin({ query: WORKFLOW_DEFINITION_SET, variables: { entityType: 'DraftWorkspace', definition: APPROVE_WORKFLOW } });
      expect(set.errors).toBeUndefined();
      const published = await queryAsAdmin({ query: WORKFLOW_DEFINITION_PUBLISH, variables: { entityType: 'DraftWorkspace' } });
      expect(published.errors).toBeUndefined();
      draftId = await createTestDraft('validateGuardWorkflow', membersWithEditor(MEMBER_ACCESS_RIGHT_EDIT));
    });

    it('should refuse a maker with edit access and the delete capability', async () => {
      const result = await validateAs(USER_EDITOR.email, draftId);
      await expectRefusedAndUntouched(draftId, result.errors, 'FUNCTIONAL_ERROR');
      expect(result.errors?.[0].message).toBe('This draft must be approved through the draft workflow');
    });

    it('should refuse a BYPASS user', async () => {
      const result = await queryAsAdmin({ query: VALIDATE_DRAFT, variables: { id: draftId } });
      await expectRefusedAndUntouched(draftId, result.errors, 'FUNCTIONAL_ERROR');
    });

    it('should publish through the transition carrying validateDraft', async () => {
      const result = await queryAsAdmin({ query: TRIGGER_WORKFLOW_EVENT, variables: { entityId: draftId, eventName: 'approve_event' } });
      expect(result.data?.triggerWorkflowEvent.success, result.data?.triggerWorkflowEvent.reason).toBe(true);
      expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
      expect(await validationWorksOf(draftId)).toHaveLength(1);
    });

    it('should restore the direct publish once the workflow is removed', async () => {
      await queryAsAdmin({ query: WORKFLOW_DEFINITION_DELETE, variables: { entityType: 'DraftWorkspace' } });
      const otherDraftId = await createTestDraft('validateGuardAfterWorkflow');
      const result = await queryAsAdmin({ query: VALIDATE_DRAFT, variables: { id: otherDraftId } });
      expect(result.errors).toBeUndefined();
      expect((await readDraft(otherDraftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
    });
  });

  describe('with an async action before validateDraft', () => {
    let draftId = '';

    beforeAll(async () => {
      const set = await queryAsAdmin({ query: WORKFLOW_DEFINITION_SET, variables: { entityType: 'DraftWorkspace', definition: ASYNC_APPROVE_WORKFLOW } });
      expect(set.errors).toBeUndefined();
      const published = await queryAsAdmin({ query: WORKFLOW_DEFINITION_PUBLISH, variables: { entityType: 'DraftWorkspace' } });
      expect(published.errors).toBeUndefined();
      // The user reporting the async result has neither BYPASS nor edit access on the draft
      draftId = await createTestDraft('validateGuardAsyncWorkflow', membersWithEditor(MEMBER_ACCESS_RIGHT_VIEW));
    });

    it('should publish once the async result is reported, whoever reports it', async () => {
      const organizationId = await getOrganizationIdByName(TEST_ORGANIZATION.name);
      const triggered = await queryAsAdmin({
        query: TRIGGER_WORKFLOW_EVENT_WITH_PARAMS,
        variables: { entityId: draftId, eventName: 'share_and_approve_event', runtimeParams: { shareOrganizationIds: [organizationId] } },
      });
      const result = triggered.data?.triggerWorkflowEvent;
      expect(result?.success, result?.reason).toBe(true);
      expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_OPEN);

      const reporter = await asUser(USER_EDITOR.email);
      await reportWorkflowAsyncActionResult({ ...testContext, user: reporter }, reporter, result.instance.id, result.pendingTransition.asyncActions[0].id, 'success');

      const instance = await queryAsAdmin({ query: READ_WORKFLOW_INSTANCE, variables: { entityId: draftId } });
      expect(instance.data?.workflowInstance.pendingError).toBeNull();
      expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
      expect(await validationWorksOf(draftId)).toHaveLength(1);
    });
  });
});
