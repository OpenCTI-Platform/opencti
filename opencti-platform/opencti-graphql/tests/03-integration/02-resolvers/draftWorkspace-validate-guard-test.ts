import gql from 'graphql-tag';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import * as ee from '../../../src/enterprise-edition/ee';
import { ADMIN_USER, getUserIdByEmail, testContext, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAuthUser } from '../../utils/testQueryHelper';
import { resolveUserById } from '../../../src/modules/user/user-domain';
import type { AuthUser } from '../../../src/types/user';
import { worksForConnector } from '../../../src/domain/work';
import { DRAFT_VALIDATION_CONNECTOR_ID } from '../../../src/modules/draftWorkspace/draftWorkspace-connector';
import { DRAFT_STATUS_OPEN, DRAFT_STATUS_VALIDATED } from '../../../src/modules/draftWorkspace/draftStatuses';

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
  const works = await worksForConnector(testContext, ADMIN_USER, DRAFT_VALIDATION_CONNECTOR_ID) as { name: string }[];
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
      const draftId = await createDraft('validateGuardEditor', [
        { id: ADMIN_USER.id, access_right: 'admin' },
        { id: userEditorId, access_right: 'edit' },
      ]);
      draftIds.push(draftId);
      const result = await queryAsAuthUser(await asUser(USER_EDITOR.email), { query: VALIDATE_DRAFT, variables: { id: draftId } });
      expect(result.errors).toBeUndefined();
      expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
      expect(await validationWorksOf(draftId)).toHaveLength(1);
    });
  });

  describe('with a published draft workflow', () => {
    let draftId = '';

    it('should publish the draft workflow', async () => {
      await queryAsAdmin({ query: WORKFLOW_DEFINITION_SET, variables: { entityType: 'DraftWorkspace', definition: APPROVE_WORKFLOW } });
      const published = await queryAsAdmin({ query: WORKFLOW_DEFINITION_PUBLISH, variables: { entityType: 'DraftWorkspace' } });
      expect(published.errors).toBeUndefined();
      draftId = await createDraft('validateGuardWorkflow', [
        { id: ADMIN_USER.id, access_right: 'admin' },
        { id: userEditorId, access_right: 'edit' },
      ]);
      draftIds.push(draftId);
    });

    it('should refuse a maker with edit access and the delete capability', async () => {
      const result = await queryAsAuthUser(await asUser(USER_EDITOR.email), { query: VALIDATE_DRAFT, variables: { id: draftId } });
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
      const otherDraftId = await createDraft('validateGuardAfterWorkflow');
      draftIds.push(otherDraftId);
      const result = await queryAsAdmin({ query: VALIDATE_DRAFT, variables: { id: otherDraftId } });
      expect(result.errors).toBeUndefined();
      expect((await readDraft(otherDraftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
    });
  });
});
