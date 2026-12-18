import gql from 'graphql-tag';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, getUserIdByEmail, queryAsAdmin, testContext, USER_EDITOR, USER_PARTICIPATE, USER_SECURITY, userQuery } from '../../utils/testQuery';
import { worksForConnector } from '../../../src/domain/work';
import { DRAFT_VALIDATION_CONNECTOR_ID } from '../../../src/modules/draftWorkspace/draftWorkspace-connector';
import { DRAFT_STATUS_OPEN, DRAFT_STATUS_VALIDATED } from '../../../src/modules/draftWorkspace/draftStatuses';
import { MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_VIEW } from '../../../src/utils/access';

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

  const validateAs = (client: typeof USER_EDITOR.client, draftId: string) => {
    return userQuery(client, { query: VALIDATE_DRAFT, variables: { id: draftId } });
  };

  beforeAll(async () => {
    userEditorId = await getUserIdByEmail(USER_EDITOR.email);
  });

  afterAll(async () => {
    for (const id of draftIds) {
      await queryAsAdmin({ query: DELETE_DRAFT, variables: { id } });
    }
  });

  it('should publish for a member with edit access', async () => {
    const draftId = await createTestDraft('validateGuardEditor', membersWithEditor(MEMBER_ACCESS_RIGHT_EDIT));
    const result = await validateAs(USER_EDITOR.client, draftId);
    expect(result.errors).toBeUndefined();
    expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
    expect(await validationWorksOf(draftId)).toHaveLength(1);
  });

  it('should publish a draft without authorized members for a user with only the delete capability', async () => {
    const draftId = await createTestDraft('validateGuardUnrestricted');
    const result = await validateAs(USER_EDITOR.client, draftId);
    expect(result.errors).toBeUndefined();
    expect((await readDraft(draftId)).draft_status).toBe(DRAFT_STATUS_VALIDATED);
    expect(await validationWorksOf(draftId)).toHaveLength(1);
  });

  it('should refuse a member with view access', async () => {
    const draftId = await createTestDraft('validateGuardViewer', membersWithEditor(MEMBER_ACCESS_RIGHT_VIEW));
    const result = await validateAs(USER_EDITOR.client, draftId);
    await expectRefusedAndUntouched(draftId, result.errors, 'FORBIDDEN_ACCESS');
  });

  it('should refuse a user who is not a member of a restricted draft', async () => {
    const draftId = await createTestDraft('validateGuardNonMember', membersWithEditor(MEMBER_ACCESS_RIGHT_EDIT));
    const result = await validateAs(USER_SECURITY.client, draftId);
    // A restricted draft is invisible to non-members: refused at the draft lookup
    await expectRefusedAndUntouched(draftId, result.errors, 'FUNCTIONAL_ERROR');
  });

  it('should refuse a user without the delete capability', async () => {
    const draftId = await createTestDraft('validateGuardNoCapability');
    const result = await validateAs(USER_PARTICIPATE.client, draftId);
    await expectRefusedAndUntouched(draftId, result.errors, 'FORBIDDEN_ACCESS');
  });
});
