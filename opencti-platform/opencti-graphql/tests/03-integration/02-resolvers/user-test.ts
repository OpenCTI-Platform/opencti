import gql from 'graphql-tag';
import bcrypt from 'bcryptjs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { elLoadById, elRawUpdateByQuery } from '../../../src/database/engine';
import { patchAttribute } from '../../../src/database/middleware';
import { organizationAdminRemoveDeletedUser } from '../../../src/modules/organization/organization-domain';
import { READ_INDEX_INTERNAL_OBJECTS } from '../../../src/database/utils';
import { generateStandardId } from '../../../src/schema/identifier';
import { ENTITY_TYPE_CAPABILITY, ENTITY_TYPE_GROUP, ENTITY_TYPE_USER } from '../../../src/schema/internalObject';
import {
  ADMIN_USER,
  AMBER_GROUP,
  getGroupIdByName,
  getOrganizationIdByName,
  getUserIdByEmail,
  GREEN_GROUP,
  queryInitPlatformAsAdmin,
  PLATFORM_ORGANIZATION,
  PLATFORM_ADMIN_GROUP,
  TEST_ORGANIZATION,
  testContext,
  TESTING_USERS,
  USER_CONNECTOR,
  USER_EDITOR,
  USER_PARTICIPATE,
  USER_SECURITY,
} from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { FORBIDDEN_ACCESS } from '../../../src/config/errors';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { SYSTEM_USER, VIRTUAL_ORGANIZATION_ADMIN } from '../../../src/utils/access';
import {
  queryAsAdminWithError,
  queryAsAdminWithSuccess,
  queryAsUser,
  queryAsUserIsExpectedError,
  queryAsUserIsExpectedForbidden,
  queryAsUserWithSuccess,
  setOrganization,
  unSetOrganization,
} from '../../utils/testQueryHelper';

import type { Capability, Member, UserAddInput } from '../../../src/generated/graphql';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { entitiesCounter } from '../../02-dataInjection/01-dataCount/entityCountHelper';
import {
  clearAllUsersPasswordValidUntil,
  adjustAllUsersPasswordValidUntil,
  isPasswordExpired,
  computePasswordValidUntilFromPolicy,
  findById as findUserById,
  meEditField,
} from '../../../src/modules/user/user-domain';
import type { AuthContext } from '../../../src/types/user';
import { getSettingsFromDatabase } from '../../../src/domain/settings';
import { updateLocalAuth } from '../../../src/domain/setting-auth';
import type { BasicStoreSettings } from '../../../src/types/settings';
import { DateTime } from 'luxon';

const LIST_QUERY = gql`
  query users(
    $first: Int
    $after: ID
    $orderBy: UsersOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $search: String
  ) {
    users(
      first: $first
      after: $after
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      search: $search
    ) {
      edges {
        node {
          id
          name
          description
          user_email
        }
      }
    }
  }
`;

const LOGIN_QUERY = gql`
  mutation Token($input: UserLoginInput) {
    token(input: $input)
  }
`;

const READ_QUERY = gql`
  query user($id: String!) {
    user(id: $id) {
      id
      standard_id
      name
      user_email
      firstname
      lastname
      language
      theme
      user_service_account
      external
      creator {
        name
      }
      user_confidence_level {
        max_confidence
        overrides {
          entity_type
          max_confidence
        }
      }
      effective_confidence_level {
        max_confidence
        source {
          type
          object {
            ... on User { entity_type id name }
            ... on Group { entity_type id name }
          }
        }
      }
      groups {
        edges {
          node {
            id
            standard_id
            name
            description
            group_confidence_level {
              max_confidence
              overrides {
                entity_type
                max_confidence
              }
            }
          }
        }
      }
      roles {
        id
        standard_id
        name
        description
      }
      capabilities {
        id
        standard_id
        name
        description
      }
    }
  }
`;

const LIST_MEMBERS_QUERY = gql`
  query members(
    $first: Int
    $search: String
  ) {
    members(
      first: $first
      search: $search
    ) {
      edges {
        node {
          id
          name
          entity_type
        }
      }
    }
  }
`;

const CREATE_QUERY = gql`
  mutation UserAdd($input: UserAddInput!) {
    userAdd(input: $input) {
      id
      standard_id
      name
      user_email
      firstname
      lastname
      user_service_account
      user_confidence_level {
        max_confidence
        overrides {
          entity_type
          max_confidence
        }
      }
      objectOrganization {
        edges {
          node {
            id
            name
          }
        }
      }
      groups {
        edges {
          node {
            id
            name
          }
        }
      }
      effective_confidence_level {
        max_confidence
        source {
          type
          object {
            ... on User { entity_type id name }
            ... on Group { entity_type id name }
          }
        }
      }
    }
  }
`;

const UPDATE_QUERY = gql`
  mutation UserEdit(
    $id: ID!
    $input: [EditInput]!
  ) {
    userEdit(id: $id) {
      fieldPatch(input: $input) {
        id
        name
        description
        language
        user_email
        user_service_account
        account_status
        user_confidence_level {
          max_confidence
        }
        effective_confidence_level {
          max_confidence
          source {
            type
            object {
              ... on User { entity_type id name }
              ... on Group { entity_type id name }
            }
          }
        }
        
      }
    }
  }
`;

const GROUP_ADD_QUERY = gql`
  mutation GroupAdd($input: GroupAddInput!) {
    groupAdd(input: $input) {
      id
      name
      description
      group_confidence_level {
        max_confidence
      }
    }
  }
`;

const DELETE_QUERY = gql`
  mutation userDelete($id: ID!) {
    userEdit(id: $id) {
      delete
    }
  }
`;

const DELETE_GROUP_QUERY = gql`
  mutation groupDelete($id: ID!) {
    groupEdit(id: $id) {
      delete
    }
  }
`;

describe('User resolver standard behavior', () => {
  let userInternalId: string;
  let groupInternalId: string;
  let userStandardId: string;
  let roleInternalId: string;
  let capabilityId;
  const userToDeleteIds: string[] = [];
  it('should user created', async () => {
    // Create the user
    const USER_TO_CREATE = {
      input: {
        name: 'User',
        description: 'User description',
        password: 'user',
        user_email: 'user@mail.com',
        firstname: 'User',
        lastname: 'OpenCTI',
      },
    };
    const user = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: USER_TO_CREATE,
    });
    expect(user).not.toBeNull();
    expect(user.data?.userAdd).not.toBeNull();
    userInternalId = user.data?.userAdd.id;
    userStandardId = user.data?.userAdd.standard_id;
    userToDeleteIds.push(userInternalId);

    expect(user.data?.userAdd.name).toEqual('User');
    expect(user.data?.userAdd.user_confidence_level).toBeNull();
    // user created with default group, so effective confidence level shall be set
    expect(user.data?.userAdd.effective_confidence_level.max_confidence).toEqual(100);
    expect(user.data?.userAdd.effective_confidence_level.source.type).toEqual('Group');
    expect(user.data?.userAdd.effective_confidence_level.source.object).toBeDefined();

    const USER_TO_CREATE_WITH_CONFIDENCE = {
      input: {
        name: 'User Confidence',
        password: 'user',
        user_email: 'user_confidence@mail.com',
        user_confidence_level: {
          max_confidence: 50,
          overrides: [{ entity_type: 'Report', max_confidence: 80 }],
        },
      },
    };
    const user2 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: USER_TO_CREATE_WITH_CONFIDENCE,
    });
    expect(user2.data?.userAdd.user_confidence_level).toEqual({
      max_confidence: 50,
      overrides: [{ entity_type: 'Report', max_confidence: 80 }],
    });
    expect(user2.data?.userAdd.effective_confidence_level.max_confidence).toEqual(50);
    expect(user2.data?.userAdd.effective_confidence_level.source.type).toEqual('User');
    expect(user2.data?.userAdd.effective_confidence_level.source.object.id).toEqual(user2.data?.userAdd.id);
    userToDeleteIds.push(user2.data?.userAdd.id);
  });
  it('should user loaded by standard id', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userStandardId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.user).not.toBeNull();
    expect(queryResult.data?.user.id).toEqual(userInternalId);
    expect(queryResult.data?.user.creator.name).toEqual(ADMIN_USER.name);
  });
  it('should resolve the creator of a service account', async () => {
    const user = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: { input: { name: 'Service account creator test', user_service_account: true } },
    });
    const userId = user.data?.userAdd.id;
    userToDeleteIds.push(userId);

    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userId } });
    expect(queryResult.data?.user.creator.name).toEqual(ADMIN_USER.name);
  });
  it('should user login', async () => {
    const res = await queryAsAdmin({
      query: LOGIN_QUERY,
      variables: {
        input: {
          email: 'user@mail.com',
          password: 'user',
        },
      },
    });
    expect(res).not.toBeNull();
    expect(res.data).not.toBeNull();
    expect(res.data?.token).toBeDefined();
  });
  it('should list users', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 100 } });
    const userList = queryResult.data?.users.edges;

    // Verify that some users are in the list
    // Users in testQuery
    expect(userList.filter((userNode: any) => userNode.node.user_email === 'participate@opencti.io').length).toBe(1);
    expect(userList.filter((userNode: any) => userNode.node.user_email === 'editor@opencti.io').length).toBe(1);
    expect(userList.filter((userNode: any) => userNode.node.user_email === 'security@opencti.io').length).toBe(1);

    // Users from this describe block
    expect(userList.filter((userNode: any) => userNode.node.user_email === 'user_confidence@mail.com').length).toBe(1);
    expect(userList.filter((userNode: any) => userNode.node.user_email === 'user@mail.com').length).toBe(1);
  });
  it('should update user', async () => {
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: { key: 'name', value: ['User - test'] } },
    });
    expect(queryResult.data?.userEdit.fieldPatch.name).toEqual('User - test');
  });
  it('should not update api_tokens field', async () => {
    await queryAsAdminWithError({
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: { key: 'api_tokens', value: [] } },
    }, undefined, FORBIDDEN_ACCESS);
  });
  it('should update language only if the value is valid', async () => {
    const validQueryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: { key: 'language', value: ['en-us'] } },
    });
    expect(validQueryResult.data?.userEdit.fieldPatch.language).toEqual('en-us');
    const invalidQueryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: { key: 'language', value: ['invalid-value'] } },
    });
    expect(invalidQueryResult.errors?.[0].message).toEqual('The language you have provided is not valid');
  });
  it('should not update Name field for internal user', async () => {
    const result = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: ADMIN_USER.id, input: { key: 'name', value: ['new name'] } },
    });
    expect(result.errors).toBeDefined();
    expect(result.errors?.length).toBe(1);
    if (result.errors) {
      expect(result.errors[0].message).toBe('Name cannot be updated for external user');
    }
  });
  it('should not update Email field for internal user', async () => {
    const result = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: ADMIN_USER.id, input: { key: 'user_email', value: ['mail@mail.com'] } },
    });
    expect(result.errors).toBeDefined();
    expect(result.errors?.length).toBe(1);
    if (result.errors) {
      expect(result.errors[0].message).toBe('Email cannot be updated for external user');
    }
  });

  it('should update user confidence level', async () => {
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: { key: 'user_confidence_level', value: { max_confidence: 33, overrides: [] } },
      },
    });
    expect(queryResult.data?.userEdit.fieldPatch.user_confidence_level.max_confidence).toEqual(33);
    expect(queryResult.data?.userEdit.fieldPatch.effective_confidence_level.max_confidence).toEqual(33);
    expect(queryResult.data?.userEdit.fieldPatch.effective_confidence_level.source.object.id).toEqual(userInternalId);
  });
  it('should context patch user', async () => {
    const CONTEXT_PATCH_QUERY = gql`
      mutation UserEdit($id: ID!, $input: EditContext) {
        userEdit(id: $id) {
          contextPatch(input: $input) {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: userInternalId, input: { focusOn: 'description' } },
    });
    expect(queryResult.data?.userEdit.contextPatch.id).toEqual(userInternalId);
  });
  it('should context clean user', async () => {
    const CONTEXT_PATCH_QUERY = gql`
      mutation UserEdit($id: ID!) {
        userEdit(id: $id) {
          contextClean {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: userInternalId },
    });
    expect(queryResult.data?.userEdit.contextClean.id).toEqual(userInternalId);
  });
  it('should add user in group', async () => {
    // Create the group
    const GROUP_TO_CREATE = {
      input: {
        name: 'Group of user',
        description: 'Group of user description',
        group_confidence_level: {
          max_confidence: 60,
          overrides: [],
        },
      },
    };
    const group = await queryAsAdmin({
      query: GROUP_ADD_QUERY,
      variables: GROUP_TO_CREATE,
    });
    expect(group).not.toBeNull();
    expect(group.data?.groupAdd).not.toBeNull();
    expect(group.data?.groupAdd.name).toEqual('Group of user');
    expect(group.data?.groupAdd.group_confidence_level.max_confidence).toEqual(60);
    groupInternalId = group.data?.groupAdd.id;
    const RELATION_ADD_QUERY = gql`
      mutation GroupEdit($id: ID!, $input: InternalRelationshipAddInput!) {
        groupEdit(id: $id) {
          relationAdd(input: $input) {
            id
            to {
              ... on Group {
                members {
                  edges {
                    node {
                      id
                    }
                  }
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_ADD_QUERY,
      variables: {
        id: groupInternalId,
        input: {
          fromId: userInternalId,
          relationship_type: 'member-of',
        },
      },
    });
    expect(queryResult.data?.groupEdit.relationAdd.to.members.edges.length).toEqual(1);
  });
  it('should user groups to be accurate', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.user).not.toBeNull();
    expect(queryResult.data?.user.groups.edges.length).toEqual(2); // the 2 groups are: 'Group of user' and 'Default'
  });
  it('should user confidence level be unchanged', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.user).not.toBeNull();
    expect(queryResult.data?.user.user_confidence_level.max_confidence).toEqual(33);
    expect(queryResult.data?.user.effective_confidence_level.max_confidence).toEqual(33);
    expect(queryResult.data?.user.effective_confidence_level.source.object.id).toEqual(userInternalId);
  });
  it('should remove user confidence level, effective level should be accurate', async () => {
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: { key: 'user_confidence_level', value: [null] },
      },
    });
    expect(queryResult.data?.userEdit.fieldPatch.user_confidence_level).toBeNull();
    // now effective level is the highest values among the 2 groups (default: 100)
    expect(queryResult.data?.userEdit.fieldPatch.effective_confidence_level.max_confidence).toEqual(100);
  });
  it('should add role in group', async () => {
    const ROLE_ADD_QUERY = gql`
      mutation RoleAdd($input: RoleAddInput!) {
        roleAdd(input: $input) {
          id
          name
          description
        }
      }
    `;
    // Create the role
    const ROLE_TO_CREATE = {
      input: {
        name: 'Role in group',
        description: 'Role in group description',
      },
    };
    const role = await queryAsAdmin({
      query: ROLE_ADD_QUERY,
      variables: ROLE_TO_CREATE,
    });
    expect(role).not.toBeNull();
    expect(role.data?.roleAdd).not.toBeNull();
    expect(role.data?.roleAdd.name).toEqual('Role in group');
    roleInternalId = role.data?.roleAdd.id;
    const RELATION_ADD_QUERY = gql`
      mutation GroupEdit($id: ID!, $input: InternalRelationshipAddInput!) {
        groupEdit(id: $id) {
          relationAdd(input: $input) {
            id
            from {
              ... on Group {
                roles {
                  edges {
                    node {
                      id
                      name
                    }
                  }
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_ADD_QUERY,
      variables: {
        id: groupInternalId,
        input: {
          toId: roleInternalId,
          relationship_type: 'has-role',
        },
      },
    });
    expect(queryResult.data?.groupEdit.relationAdd.from.roles.edges.length).toEqual(1);
  });
  it('should user roles to be accurate', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.user).not.toBeNull();
    expect(queryResult.data?.user.roles.filter((role: any) => role.name === 'Role in group').length).toBe(1);
    expect(queryResult.data?.user.roles.filter((role: any) => role.name === 'Default').length).toBe(1);
    expect(queryResult.data?.user.roles.length).toEqual(2); // the 2 roles are: 'Role in group' and 'Default'
  });
  it('should add capability in role', async () => {
    const capabilityStandardId = generateStandardId(ENTITY_TYPE_CAPABILITY, { name: 'KNOWLEDGE' });
    const capability = await elLoadById(testContext, ADMIN_USER, capabilityStandardId) as unknown as Capability;
    capabilityId = capability.id;
    const RELATION_ADD_QUERY = gql`
      mutation RoleEdit($id: ID!, $input: InternalRelationshipAddInput!) {
        roleEdit(id: $id) {
          relationAdd(input: $input) {
            id
            from {
              ... on Role {
                capabilities {
                  id
                  standard_id
                  name
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_ADD_QUERY,
      variables: {
        id: roleInternalId,
        input: {
          toId: capabilityId,
          relationship_type: 'has-capability',
        },
      },
    });
    expect(queryResult.data?.roleEdit.relationAdd.from.capabilities.length).toEqual(1);
    expect(queryResult.data?.roleEdit.relationAdd.from.capabilities[0].name).toEqual('KNOWLEDGE');
  });
  it('should user capabilities to be accurate', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.user).not.toBeNull();
    expect(queryResult.data?.user.capabilities.length).toEqual(1);
    expect(queryResult.data?.user.capabilities[0].name).toEqual('KNOWLEDGE');
  });
  it('Created user should not be assigned to default groups if prevent_default_groups = true', async () => {
    const USER_TO_CREATE = {
      input: {
        name: 'UserWithGroupsSpecified',
        password: 'UserWithGroupsSpecified',
        user_email: 'UserWithGroupsSpecified@mail.com',
        groups: [GREEN_GROUP.id],
        prevent_default_groups: true,
      },
    };
    const userAddResult = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: USER_TO_CREATE,
    });
    expect(userAddResult.data?.userAdd.groups.edges.length).toEqual(1);
    expect(userAddResult.data?.userAdd.groups.edges[0].node.name).toEqual(GREEN_GROUP.name);
    userToDeleteIds.push(userAddResult.data?.userAdd.id);
  });
  it('Created user should be assigned to default group by default', async () => {
    const USER_TO_CREATE = {
      input: {
        name: 'UserWithNoGroupsSpecified',
        password: 'UserWithNoGroupsSpecified',
        user_email: 'UserWithNoGroupsSpecified@mail.com',
        groups: [],
      },
    };
    const userAddResult = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: USER_TO_CREATE,
    });
    expect(userAddResult.data?.userAdd.groups.edges.length).toEqual(1);
    expect(userAddResult.data?.userAdd.groups.edges[0].node.name).toEqual('Default');
    userToDeleteIds.push(userAddResult.data?.userAdd.id);
  });
  it('should delete relation in user', async () => {
    const RELATION_DELETE_QUERY = gql`
      mutation UserEdit($id: ID!, $toId: StixRef!, $relationship_type: String!) {
        userEdit(id: $id) {
          relationDelete(toId: $toId, relationship_type: $relationship_type) {
            id
            groups {
              edges {
                node {
                  id
                  name
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_DELETE_QUERY,
      variables: {
        id: userInternalId,
        toId: groupInternalId,
        relationship_type: 'member-of',
      },
    });
    expect(queryResult.data?.userEdit.relationDelete.groups.edges.length).toEqual(1);
    expect(queryResult.data?.userEdit.relationDelete.groups.edges[0].node.name).toEqual('Default');
    // Delete the group
    await queryAsAdmin({
      query: DELETE_GROUP_QUERY,
      variables: { id: groupInternalId },
    });
  });
  it('should user deleted', async () => {
    // Delete the users
    for (let i = 0; i < userToDeleteIds.length; i += 1) {
      const userId = userToDeleteIds[i];
      await queryAsAdmin({
        query: DELETE_QUERY,
        variables: { id: userId },
      });
      // Verify is no longer found
      const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userId } });
      expect(queryResult).not.toBeNull();
      expect(queryResult.data?.user).toBeNull();
    }
  });
});

describe('User list members query behavior', () => {
  it('Should user lists all members', async () => {
    const queryResult = await queryAsUser(USER_EDITOR, { query: LIST_MEMBERS_QUERY, variables: {} });
    const usersEdges = queryResult.data?.members.edges as { node: Member }[];
    expect(usersEdges.length).toEqual(25);
    // +1 = Plus admin user minus 2 users in PLATFORM_ORGANIZATION
    expect(usersEdges.filter(({ node: { entity_type } }) => entity_type === ENTITY_TYPE_USER).length).toEqual(TESTING_USERS.length + 1 - 2);
    expect(usersEdges.filter(({ node: { entity_type } }) => entity_type === ENTITY_TYPE_GROUP).length).toEqual(entitiesCounter.Group);
    expect(usersEdges.filter(({ node: { entity_type } }) => entity_type === ENTITY_TYPE_IDENTITY_ORGANIZATION).length).toEqual(entitiesCounter.Organization + 1);
  });
});

describe('User creator completion', () => {
  let creatorId: string | undefined;
  let createdUserId: string | undefined;

  it('should return null when the creator has been deleted', async () => {
    const email = `deleted-creator-${uuidv4()}@opencti.io`;
    const creator = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: {
        input: {
          name: 'Temporary platform admin',
          user_email: email,
          password: 'temporary-admin',
          groups: [PLATFORM_ADMIN_GROUP.id],
        },
      },
    });
    expect(creator.data?.userAdd).toBeDefined();
    creatorId = creator.data!.userAdd.id;

    const creatorTestUser = {
      id: creator.data!.userAdd.standard_id,
      email,
      password: 'temporary-admin',
      groups: [PLATFORM_ADMIN_GROUP],
    };
    const createdUser = await queryAsUserWithSuccess(creatorTestUser, {
      query: CREATE_QUERY,
      variables: {
        input: {
          name: 'Created by deleted admin',
          user_email: `created-${uuidv4()}@opencti.io`,
          password: 'created-user-password',
        },
      },
    });
    createdUserId = createdUser.data.userAdd.id;

    await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: creatorId } });
    creatorId = undefined;

    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: createdUserId } });
    expect(queryResult.data?.user.creator).toBeNull();
  });

  afterAll(async () => {
    if (createdUserId) {
      await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: createdUserId } });
    }
    if (creatorId) {
      await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: creatorId } });
    }
  });

  it('Should sector upsert accumulate creator_id', async () => {
    const SECTOR_CREATE_QUERY = gql`
      mutation SectorAdd($input: SectorAddInput!) {
        sectorAdd(input: $input) {
          id
          name
          description
          creators {
            id
          }
        }
      }
    `;
    const SECTOR_TO_CREATE = {
      input: {
        name: 'Consulting',
      },
    };
    const queryResult = await queryAsUser(USER_EDITOR, { query: SECTOR_CREATE_QUERY, variables: SECTOR_TO_CREATE });
    expect(queryResult.data?.sectorAdd.creators.length).toEqual(2);
  });
});

describe('User has no capability query behavior', () => {
  const GROUP_UPDATE_QUERY = gql`
    mutation GroupEdit($id: ID!, $input: [EditInput]!) {
      groupEdit(id: $id) {
        fieldPatch(input: $input) {
          id
        }
      }
    }
  `;
  let userWithoutRoleInternalId: string;
  beforeAll(async () => {
    // Modify the default group to prevent default_assignation
    await queryAsAdmin({
      query: GROUP_UPDATE_QUERY,
      variables: {
        id: 'group--a7991a4f-6192-59a4-87d3-d006d2c41cc8',
        input: { key: 'default_assignation', value: [false] },
      },
    });
    // Create the user
    const USER_TO_CREATE = {
      input: {
        name: 'UserWithoutRole',
        password: 'UserWithoutRole',
        user_email: 'UserWithoutRole@mail.com',
        groups: [],
      },
    };
    const userAddResult = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: USER_TO_CREATE,
    });
    userWithoutRoleInternalId = userAddResult.data?.userAdd.id;
  });

  it('should has no capability if no role', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userWithoutRoleInternalId } });
    expect(queryResult.data?.user.capabilities.length).toEqual(0);
  });

  afterAll(async () => {
    await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: userWithoutRoleInternalId },
    });
    await queryAsAdmin({
      query: GROUP_UPDATE_QUERY,
      variables: {
        id: 'group--a7991a4f-6192-59a4-87d3-d006d2c41cc8',
        input: { key: 'default_assignation', value: [true] },
      },
    });
  });
});

describe('User has no settings capability and is organization admin query behavior', async () => {
  let userInternalId: string;
  let testOrganizationId: string;
  let amberGroupId: string;
  let platformOrganizationId: string;
  const organizationsIds: string[] = [];

  const userEditorId = await getUserIdByEmail(USER_EDITOR.email);
  const userParticipateId = await getUserIdByEmail(USER_PARTICIPATE.email);

  const ORGA_ADMIN_ADD_QUERY = gql`
      mutation OrganizationAdminAdd($id: ID!, $memberId: String!) {
          organizationAdminAdd(id: $id, memberId: $memberId) {
              id
              standard_id
          }
      }
    `;

  const ORGANIZATION_ADD_QUERY = gql`
        mutation UserOrganizationAddMutation(
            $id: ID!
            $organizationId: ID!
        ) {
            userEdit(id: $id) {
                organizationAdd(organizationId: $organizationId) {
                    id
                }
            }
        }
    `;

  const UPDATE_ORGANIZATION_QUERY = gql`
    mutation OrganizationEdit($id: ID!, $input: [EditInput!]!) {
      organizationFieldPatch(id: $id, input: $input) {
        id
        name
        grantable_groups {
          id
        }
      }
    }
  `;

  const GROUPS_QUERY = gql`
    query OrganizationAdminGroups {
      groups {
        edges {
          node {
            id
          }
        }
      }
    }
  `;

  const ORGANIZATION_DELETE_QUERY = gql`
        mutation UserOrganizationDeleteMutation(
            $id: ID!
            $organizationId: ID!
        ) {
            userEdit(id: $id) {
                organizationDelete(organizationId: $organizationId) {
                    id
                }
            }
        }
    `;
  const USER_RELATION_ADD_PARTICIPATE_TO_QUERY = gql`
    mutation UserRelationAddParticipateTo($id: ID!, $toId: ID!) {
      userEdit(id: $id) {
        relationAdd(input: { toId: $toId, relationship_type: "participate-to" }) {
          id
          entity_type
        }
      }
    }
  `;
  const USER_RELATION_DELETE_PARTICIPATE_TO_QUERY = gql`
    mutation UserRelationDeleteParticipateTo($id: ID!, $toId: StixRef!) {
      userEdit(id: $id) {
        relationDelete(toId: $toId, relationship_type: "participate-to") {
          id
        }
      }
    }
  `;
  const USER_RELATION_ADD_MEMBER_OF_QUERY = gql`
    mutation UserRelationAddMemberOf($id: ID!, $toId: ID!) {
      userEdit(id: $id) {
        relationAdd(input: { toId: $toId, relationship_type: "member-of" }) {
          id
        }
      }
    }
  `;
  const USER_RELATION_DELETE_MEMBER_OF_QUERY = gql`
    mutation UserRelationDeleteMemberOf($id: ID!, $toId: StixRef!) {
      userEdit(id: $id) {
        relationDelete(toId: $toId, relationship_type: "member-of") {
          id
        }
      }
    }
  `;

  afterAll(async () => {
    // remove the capability to administrate the Organization
    const ORGA_ADMIN_DELETE_QUERY = gql`
            mutation OrganizationAdminRemove($id: ID!, $memberId: String!) {
                organizationAdminRemove(id: $id, memberId: $memberId) {
                    id
                }
            }
        `;

    // Delete admin to ORGANIZATION
    await queryAsAdmin({
      query: ORGA_ADMIN_DELETE_QUERY, // +1 update organization
      variables: {
        id: testOrganizationId,
        memberId: userEditorId,
      },
    });
    for (let i = 0; i < organizationsIds.length; i += 1) {
      // remove granted_groups to ORGANIZATION
      await queryAsAdmin({
        query: UPDATE_ORGANIZATION_QUERY, // +1 update organization for each (+2 total)
        variables: { id: organizationsIds[i], input: { key: 'grantable_groups', value: [] } },
      });
    }
  });
  it('should has the capability to administrate the Organization', async () => {
    // set USER_EDITOR has organization administrator of TEST_ORGANIZATION
    // USER_EDITOR is perfect because he has no settings capabilities and is part of TEST_ORGANIZATION
    const organizationAdminAddQueryResult = await queryAsAdminWithSuccess({
      query: ORGA_ADMIN_ADD_QUERY, // +1 update event of organization
      variables: {
        id: TEST_ORGANIZATION.id,
        memberId: userEditorId,
      },
    });
    expect(organizationAdminAddQueryResult.data?.organizationAdminAdd).not.toBeNull();
    expect(organizationAdminAddQueryResult.data?.organizationAdminAdd.standard_id).toEqual(TEST_ORGANIZATION.id);

    // Check that USER_EDITOR is Organization administrator
    const editorUserQueryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: userEditorId } });
    expect(editorUserQueryResult).not.toBeNull();
    expect(editorUserQueryResult.data?.user).not.toBeNull();
    expect(editorUserQueryResult.data?.user.capabilities.length).toEqual(11);
    const capabilities = editorUserQueryResult.data?.user.capabilities ?? [];
    expect(capabilities.some((capa: Capability) => capa.name === VIRTUAL_ORGANIZATION_ADMIN)).toEqual(true);
  });
  it('should list no group when its administrated organizations have no grantable group', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, { query: GROUPS_QUERY, variables: {} });
    expect(queryResult.data?.groups.edges).toEqual([]);
  });
  it('should user created', async () => {
    testOrganizationId = await getOrganizationIdByName(TEST_ORGANIZATION.name);
    organizationsIds.push(testOrganizationId);
    amberGroupId = await getGroupIdByName(AMBER_GROUP.name);

    const USER_TO_CREATE = {
      input: {
        name: 'User',
        description: 'User description',
        password: 'user',
        user_email: 'user@mail.com',
        firstname: 'User',
        lastname: 'OpenCTI',
        objectOrganization: [testOrganizationId],
        groups: [amberGroupId],
      },
    };

    // Need to add granted_groups to TEST_ORGANIZATION because of line 533 in modules/user/user-domain.ts
    const queryResult = await queryAsAdmin({
      query: UPDATE_ORGANIZATION_QUERY,
      variables: { id: testOrganizationId, input: { key: 'grantable_groups', value: [amberGroupId] } },
    });
    expect(queryResult.data?.organizationFieldPatch.grantable_groups.length).toEqual(1);
    expect(queryResult.data?.organizationFieldPatch.grantable_groups[0]).toEqual({ id: amberGroupId });

    // Create User
    const user = await queryAsUser(USER_EDITOR, {
      query: CREATE_QUERY,
      variables: USER_TO_CREATE,
    });
    expect(user).not.toBeNull();
    expect(user.data?.userAdd).not.toBeNull();
    expect(user.data?.userAdd.name).toEqual('User');
    userInternalId = user.data?.userAdd.id;
  });
  it('should list only the grantable groups of its administrated organizations', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, { query: GROUPS_QUERY, variables: {} });
    const groupsIds = queryResult.data?.groups.edges.map((e: { node: { id: string } }) => e.node.id);
    expect(groupsIds).toEqual([amberGroupId]);
  });
  it('should not create user in an organization the org admin does not administrate', async () => {
    const notAdministratedOrganizationId = await getOrganizationIdByName(PLATFORM_ORGANIZATION.name);
    const USER_TO_CREATE_WRONG_ORG = {
      input: {
        name: 'User wrong org',
        password: 'user',
        user_email: 'user.wrongorg@mail.com',
        objectOrganization: [notAdministratedOrganizationId],
        groups: [amberGroupId],
      },
    };
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: CREATE_QUERY,
      variables: USER_TO_CREATE_WRONG_ORG,
    });
  });
  it('should not create user with a group not grantable by the administrated organization', async () => {
    const notGrantableGroupId = await getGroupIdByName(GREEN_GROUP.name);
    const USER_TO_CREATE_WRONG_GROUP = {
      input: {
        name: 'User wrong group',
        password: 'user',
        user_email: 'user.wronggroup@mail.com',
        objectOrganization: [testOrganizationId],
        groups: [notGrantableGroupId],
      },
    };
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: CREATE_QUERY,
      variables: USER_TO_CREATE_WRONG_GROUP,
    });
  });
  it('should not create service account', async () => {
    const SERVICE_ACCOUNT_TO_CREATE = {
      input: {
        name: 'Service account',
        user_service_account: true,
        objectOrganization: [testOrganizationId],
        groups: [amberGroupId],
      },
    };
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: CREATE_QUERY,
      variables: SERVICE_ACCOUNT_TO_CREATE,
    });
  });
  it('should list users from its own organization', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: LIST_QUERY,
      variables: {},
    });
    expect(queryResult.data?.users.edges.length).toEqual(3);
    expect([userInternalId, userEditorId, userParticipateId].every((userId) => queryResult.data?.users.edges.map((n: any) => n.node.id).includes(userId)))
      .toBeTruthy();
  });
  it('Org admins should NOT update password for other users', async () => {
    const variables = {
      id: userInternalId,
      input: [
        { key: 'password', value: 'new_password' },
      ],
    };
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables,
    });
  });
  it('should update user from its own organization', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: { key: 'account_status', value: ['Inactive'] } },
    });
    expect(queryResult.data?.userEdit.fieldPatch.account_status).toEqual('Inactive');
  });
  it('Org admins should NOT update user_service_account without SETTINGS_SETACCESSES capability', async () => {
    // USER_EDITOR is an organization admin (VIRTUAL_ORGANIZATION_ADMIN) but has no SETTINGS_SETACCESSES capability.
    // Even for a user of its own administrated organization, editing user_service_account must be forbidden.
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: [{ key: 'user_service_account', value: [true] }] },
    });
  });
  it('should not update user with no organization', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables: { id: ADMIN_USER.id, input: { key: 'account_status', value: ['Inactive'] } },
    });
  });
  it('Org admins should NOT update user_email without SETTINGS_SETACCESSES capability', async () => {
    // USER_EDITOR is an organization admin (VIRTUAL_ORGANIZATION_ADMIN) but has no SETTINGS_SETACCESSES capability.
    // Even for a user of its own administrated organization, editing user_email must be forbidden.
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables: { id: userInternalId, input: [{ key: 'user_email', value: ['test_email@org.com'] }] },
    });
  });
  it('should not update user from an other organization', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables: { id: USER_SECURITY.id, input: { key: 'account_status', value: ['Inactive'] } },
    });
  });
  it('should not add organization to user if not admin', async () => {
    platformOrganizationId = await getOrganizationIdByName(PLATFORM_ORGANIZATION.name);
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: ORGANIZATION_ADD_QUERY,
      variables: {
        id: userInternalId,
        organizationId: platformOrganizationId,
      },
    });
  });
  it('should not add organization to user if user is not in its own organization', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: ORGANIZATION_ADD_QUERY,
      variables: {
        id: ADMIN_USER.id,
        organizationId: testOrganizationId,
      },
    });
  });
  it('should not add participate-to relation if target organization is not administrated', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: USER_RELATION_ADD_PARTICIPATE_TO_QUERY,
      variables: {
        id: userInternalId,
        toId: platformOrganizationId,
      },
    });
  });
  it('should not delete participate-to relation if target organization is not administrated', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: USER_RELATION_DELETE_PARTICIPATE_TO_QUERY,
      variables: {
        id: userInternalId,
        toId: platformOrganizationId,
      },
    });
  });
  it('should administrate more than 1 organization', async () => {
    // Need to add granted_groups to PLATFORM_ORGANIZATION because of line 533 in modules/user/user-domain.ts
    const grantableGroupQueryResult = await queryAsAdmin({
      query: UPDATE_ORGANIZATION_QUERY,
      variables: { id: platformOrganizationId, input: { key: 'grantable_groups', value: [amberGroupId] } },
    });
    expect(grantableGroupQueryResult.data?.organizationFieldPatch.grantable_groups.length).toEqual(1);
    expect(grantableGroupQueryResult.data?.organizationFieldPatch.grantable_groups[0]).toEqual({ id: amberGroupId });
    organizationsIds.push(platformOrganizationId);

    // Add Editor to PLATFORM_ORGANIZATION
    const addEditorToOrgaQuery = await queryAsAdminWithSuccess({
      query: ORGANIZATION_ADD_QUERY, // +1 create of relation between orga & user
      variables: {
        id: userEditorId,
        organizationId: platformOrganizationId,
      },
    });
    expect(addEditorToOrgaQuery.data.userEdit.organizationAdd.id).toEqual(userEditorId);

    // Editor administrate PLATFORM_ORGANIZATION
    const queryResult = await queryAsAdminWithSuccess({
      query: ORGA_ADMIN_ADD_QUERY, // +1 update event of organization
      variables: {
        id: PLATFORM_ORGANIZATION.id,
        memberId: userEditorId,
      },
    });
    expect(queryResult.data.organizationAdminAdd).not.toBeNull();
    expect(queryResult.data.organizationAdminAdd.standard_id).toEqual(PLATFORM_ORGANIZATION.id);
  });
  it('should add 2nd organization to user if admin', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ORGANIZATION_ADD_QUERY, // +1 create of relation between orga & user
      variables: {
        id: userInternalId,
        organizationId: platformOrganizationId,
      },
    });
    expect(queryResult.data.userEdit.organizationAdd.id).toEqual(userInternalId);
  });
  it('should delete 2nd organization to user if admin', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ORGANIZATION_DELETE_QUERY, // +1 delete of relation between orga & user
      variables: {
        id: userInternalId,
        organizationId: platformOrganizationId,
      },
    });
    expect(queryResult.data.userEdit.organizationDelete.id).toEqual(userInternalId);
  });
  it('should add participate-to relation if target organization is administrated', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: USER_RELATION_ADD_PARTICIPATE_TO_QUERY,
      variables: {
        id: userInternalId,
        toId: platformOrganizationId,
      },
    });
    expect(queryResult.data.userEdit.relationAdd.entity_type).toEqual('participate-to');
  });
  it('should delete participate-to relation if target organization is administrated', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: USER_RELATION_DELETE_PARTICIPATE_TO_QUERY,
      variables: {
        id: userInternalId,
        toId: platformOrganizationId,
      },
    });
    expect(queryResult.data.userEdit.relationDelete.id).toEqual(userInternalId);
  });
  it('should remove Editor from PLATFORM_ORGANIZATION', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: ORGANIZATION_DELETE_QUERY, // +1 delete event (delete relation) +1 update event
      variables: {
        id: userEditorId,
        organizationId: platformOrganizationId,
      },
    });
    expect(queryResult.data.userEdit.organizationDelete.id).toEqual(userEditorId);
  });
  it('should not remove user from a group not grantable by the administrated organization', async () => {
    const notGrantableGroupId = await getGroupIdByName(GREEN_GROUP.name);
    await queryAsAdminWithSuccess({
      query: USER_RELATION_ADD_MEMBER_OF_QUERY,
      variables: { id: userInternalId, toId: notGrantableGroupId },
    });

    await queryAsUserIsExpectedForbidden(USER_EDITOR, {
      query: USER_RELATION_DELETE_MEMBER_OF_QUERY,
      variables: { id: userInternalId, toId: notGrantableGroupId },
    });

    // the membership must still be there
    const userQueryResult = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: userInternalId } });
    const groupsIds = userQueryResult.data?.user.groups.edges.map((e: { node: { id: string } }) => e.node.id);
    expect(groupsIds).toContain(notGrantableGroupId);

    // clean up
    await queryAsAdminWithSuccess({
      query: USER_RELATION_DELETE_MEMBER_OF_QUERY,
      variables: { id: userInternalId, toId: notGrantableGroupId },
    });
  });
  it('should remove user from a group grantable by the administrated organization', async () => {
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: USER_RELATION_DELETE_MEMBER_OF_QUERY,
      variables: { id: userInternalId, toId: amberGroupId },
    });
    expect(queryResult.data.userEdit.relationDelete.id).toEqual(userInternalId);
  });
  it('should user deleted', async () => {
    // Make the user an administrator of the organization, next to USER_EDITOR
    await queryAsAdminWithSuccess({
      query: ORGA_ADMIN_ADD_QUERY, // +1 update event of organization
      variables: { id: testOrganizationId, memberId: userInternalId },
    });
    // Delete user, as an organization administrator that cannot edit authorized_authorities
    await queryAsUserWithSuccess(USER_EDITOR, {
      query: DELETE_QUERY, // +1 update event of organization (administrator removed)
      variables: { id: userInternalId },
    });
    // Verify is no longer found
    const queryResult = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: userInternalId } });
    expect(queryResult.data.user).toBeNull();
    // Verify the deleted user is no longer an administrator of the organization, and the other one still is
    const organization = await elLoadById(testContext, SYSTEM_USER, testOrganizationId) as unknown as { authorized_authorities?: string[] };
    expect(organization.authorized_authorities).not.toContain(userInternalId);
    expect(organization.authorized_authorities).toContain(userEditorId);
  });
  it('should not restore an administrator when two deleted administrators are removed at the same time', async () => {
    type OrganizationAuthorities = { authorized_authorities?: string[] };
    const before = await elLoadById(testContext, SYSTEM_USER, testOrganizationId) as unknown as OrganizationAuthorities;
    const authorities = before.authorized_authorities ?? [];
    const deletedAdministratorIds = [uuidv4(), uuidv4()];
    await patchAttribute(testContext, SYSTEM_USER, testOrganizationId, ENTITY_TYPE_IDENTITY_ORGANIZATION, {
      authorized_authorities: [...authorities, ...deletedAdministratorIds], // +1 update event of organization
    });
    // +2 update events of organization, one per removed administrator
    await Promise.all(deletedAdministratorIds.map((id) => organizationAdminRemoveDeletedUser(testContext, id)));
    const after = await elLoadById(testContext, SYSTEM_USER, testOrganizationId) as unknown as OrganizationAuthorities;
    expect(after.authorized_authorities).toEqual(authorities);
  });
});

describe('meUser specific resolvers', async () => {
  const ME_EDIT = gql`
    mutation meEdit($input: [EditInput]!, $password: String) {
      meEdit(input: $input, password: $password) {
        id
        name
        user_email
        external
        firstname
        lastname
        language
        theme
        otp_activated
        description
      }
    }
  `;

  it('User should update authorized attribute', async () => {
    const variables = {
      password: USER_EDITOR.password,
      input: [
        { key: 'language', value: 'fr-fr' },
      ],
    };
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ME_EDIT,
      variables,
    });
    expect(queryResult.data?.meEdit.language).toEqual('fr-fr');
  });

  it('User should update multiple authorized attributes', async () => {
    const variables = {
      password: USER_EDITOR.password,
      input: [
        { key: 'language', value: 'en-us' },
        { key: 'theme', value: 'dark' },
      ],
    };
    const queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ME_EDIT,
      variables,
    });
    expect(queryResult.data?.meEdit.language).toEqual('en-us');
  });

  it('User should update the date and time display', async () => {
    const ME_EDIT_DATE_DISPLAY = gql`
      mutation meEdit($input: [EditInput]!, $password: String) {
        meEdit(input: $input, password: $password) {
          id
          date_format
          time_format
        }
      }
    `;
    let queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ME_EDIT_DATE_DISPLAY,
      variables: { input: [{ key: 'date_format', value: 'iso' }, { key: 'time_format', value: 'seconds' }] },
    });
    expect(queryResult.data?.meEdit.date_format).toEqual('iso');
    expect(queryResult.data?.meEdit.time_format).toEqual('seconds');
    // Day-first and month-first dates, 12-hour times
    queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ME_EDIT_DATE_DISPLAY,
      variables: { input: [{ key: 'date_format', value: 'dmy_dot' }, { key: 'time_format', value: 'seconds_12h' }] },
    });
    expect(queryResult.data?.meEdit.date_format).toEqual('dmy_dot');
    expect(queryResult.data?.meEdit.time_format).toEqual('seconds_12h');
    // "none" (date only) is no longer offered, and still accepted on save
    queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ME_EDIT_DATE_DISPLAY,
      variables: { input: [{ key: 'time_format', value: 'none' }] },
    });
    expect(queryResult.data?.meEdit.time_format).toEqual('none');
    // Back to the platform display
    queryResult = await queryAsUserWithSuccess(USER_EDITOR, {
      query: ME_EDIT_DATE_DISPLAY,
      variables: { input: [{ key: 'date_format', value: 'auto' }, { key: 'time_format', value: 'auto' }] },
    });
    expect(queryResult.data?.meEdit.date_format).toEqual('auto');
    expect(queryResult.data?.meEdit.time_format).toEqual('auto');
  });

  it('User should NOT update the time display with an unsupported value', async () => {
    await queryAsUserIsExpectedError(USER_EDITOR, {
      query: ME_EDIT,
      variables: { input: [{ key: 'time_format', value: 'hours' }] },
    }, 'Unsupported time format');
  });

  it('User should NOT update password without providing proper current password', async () => {
    const variables = {
      password: 'incorrect_current_password',
      input: [
        { key: 'password', value: 'new_password' },
      ],
    };
    await queryAsUserIsExpectedError(USER_EDITOR, {
      query: ME_EDIT,
      variables,
    });
  });

  it('User changes its password without the current one on a session flagged for a forced change', async () => {
    const editorId = await getUserIdByEmail(USER_EDITOR.email);
    // A session flagged for a forced change renews the password without confirming the current one
    const flagged = { ...testContext, req: { session: { id: 'forced-change-session' } }, password_change_required: true } as unknown as AuthContext;
    const editorUser = { ...(await findUserById(testContext, SYSTEM_USER, editorId)) };
    const updated = await meEditField(flagged, editorUser, editorId, [{ key: 'password', value: [USER_EDITOR.password] }]);
    expect(updated.id).toEqual(editorId);
  });

  it('User should NOT change password without current password when password is NOT expired', async () => {
    // Ensure password_valid_until is null (not expired)
    const editorId = await getUserIdByEmail(USER_EDITOR.email);
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [null] } },
    });

    // Try to change password without providing current password
    const variables = {
      input: [{ key: 'password', value: ['new_password_attempt'] }],
    };
    await queryAsUserIsExpectedError(USER_EDITOR, {
      query: ME_EDIT,
      variables,
    }, 'The current password you have provided is not valid');
  });
});

describe('Password expiration - userEdit', async () => {
  it('Admin should NOT set password_valid_until on external user', async () => {
    // Create an external user
    const CREATE_EXTERNAL_USER = gql`
      mutation UserAdd($input: UserAddInput!) {
        userAdd(input: $input) { id }
      }
    `;
    const createResult = await queryAsAdminWithSuccess({
      query: CREATE_EXTERNAL_USER,
      variables: {
        input: {
          name: 'External Test User',
          user_email: 'external-test-pwd@opencti.io',
          password: 'external123',
        },
      },
    });
    const externalUserId = createResult.data?.userAdd.id;

    // Mark the user as external
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: externalUserId, input: { key: 'external', value: [true] } },
    });

    // Try to set password_valid_until
    const result = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: externalUserId, input: { key: 'password_valid_until', value: [new Date().toISOString()] } },
    });
    expect(result.errors).toBeDefined();
    expect(result.errors?.[0].message).toContain('Cannot force password change for external user');

    // Cleanup
    const DELETE_USER = gql`mutation { userEdit(id: "${externalUserId}") { delete } }`;
    await queryAsAdmin({ query: DELETE_USER, variables: {} });
  });

  it('Admin should set password_valid_until on internal user', async () => {
    const editorId = await getUserIdByEmail(USER_EDITOR.email);
    const futureDate = new Date(Date.now() + 30 * 86400000).toISOString();
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [futureDate] } },
    });
    expect(queryResult.errors).toBeUndefined();

    // Cleanup
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [null] } },
    });
  });
});

describe('User is impersonated', async () => {
  it('Applicant user without any organization is rejected when a platform organization is set', async () => {
    await setOrganization(TEST_ORGANIZATION);

    const CREATE_REPORT_QUERY = gql`
      mutation ReportAdd($input: ReportAddInput!) {
        reportAdd(input: $input) {
          id
          standard_id
          name
          description
          published
        }
      }
    `;
    // Report to create: creation should fail
    const REPORT_TO_CREATE = {
      input: {
        name: 'ReportCreationFail',
      },
    };
    // Calls main execution context server
    // as requires passing the extra header
    // to check logic happening in middleware.
    // Won't participate in test coverage.
    const reportQuery = await queryInitPlatformAsAdmin(
      CREATE_REPORT_QUERY,
      REPORT_TO_CREATE,
      { applicantId: USER_CONNECTOR.id },
    );
    expect(reportQuery.errors).toBeDefined();

    // revert platform orga
    await unSetOrganization();
  });
});

describe('Service account User coverage', async () => {
  let userInternalId: string;
  const userToDeleteIds: string[] = [];
  it('should service account user created', async () => {
    // Create the user
    const USER_TO_CREATE: UserAddInput = {
      name: 'Service account',
      user_service_account: true,
      groups: [],
      objectOrganization: [],
    };
    const user = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: { input: USER_TO_CREATE },
    });
    expect(user.data.userAdd).not.toBeNull();
    userInternalId = user.data.userAdd.id;
    userToDeleteIds.push(userInternalId);

    expect(user.data.userAdd.name).toEqual('Service account');
    expect(user.data.userAdd.user_email).toBeDefined();
    expect(user.data.userAdd.user_email.startsWith('automatic+')).toBeTruthy();
    expect(user.data.userAdd.user_service_account).toEqual(true);
  });
  it('should service account user read', async () => {
    const QUERY_SERVICE_ACCOUNT_USER = gql`
      query user($id: String!) {
        user(id: $id) {
          id
          standard_id
          name
          user_email
          description
          groups {
            edges {
              node {
                id
                name
              }
            }
          }
          capabilities {
            id
            standard_id
            name
            description
          }

        }
      }
    `;

    const queryResult = await queryAsAdminWithSuccess({ query: QUERY_SERVICE_ACCOUNT_USER, variables: { id: userInternalId } });
    expect(queryResult.data?.user).not.toBeNull();
    expect(queryResult.data?.user.id).toEqual(userInternalId);
  });
  it('should turn service account into user', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: { key: 'user_service_account', value: [false] },
      },
    });
    const { userEdit } = queryResult.data;
    expect(userEdit.fieldPatch.user_service_account).toEqual(false);
    // check password has been created
    const userCreated: any = await storeLoadById(testContext, ADMIN_USER, userInternalId, ENTITY_TYPE_USER);
    expect(userCreated.password).toBeDefined();
  });
  it('should turn user into service account', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: [{ key: 'user_service_account', value: [true] }, { key: 'password', value: ['toto'] }],
      },
    });
    const { userEdit } = queryResult.data;
    expect(userEdit.fieldPatch.user_service_account).toEqual(true);
    // check password has been removed
    const userCreated: any = await storeLoadById(testContext, ADMIN_USER, userInternalId, ENTITY_TYPE_USER);
    expect(userCreated.password).toBeUndefined();
  });
  it('should not update password for service account', async () => {
    await queryAsAdminWithError({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: [{ key: 'password', value: ['toto'] }],
      },
    }, 'Cannot update password for Service account');
  });
  it('should turn service account into user when the password comes first', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: [{ key: 'password', value: ['toto'] }, { key: 'user_service_account', value: [false] }],
      },
    });
    const { userEdit } = queryResult.data;
    expect(userEdit.fieldPatch.user_service_account).toEqual(false);
    // the generated password is kept, the one sent alongside is dropped
    const userUpdated: any = await storeLoadById(testContext, ADMIN_USER, userInternalId, ENTITY_TYPE_USER);
    expect(userUpdated.password).toBeDefined();
    expect(bcrypt.compareSync('toto', userUpdated.password)).toBe(false);
  });
  it('should turn user into service account when the password comes first', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: {
        id: userInternalId,
        input: [{ key: 'password', value: ['toto'] }, { key: 'user_service_account', value: [true] }],
      },
    });
    const { userEdit } = queryResult.data;
    expect(userEdit.fieldPatch.user_service_account).toEqual(true);
    const userUpdated: any = await storeLoadById(testContext, ADMIN_USER, userInternalId, ENTITY_TYPE_USER);
    expect(userUpdated.password).toBeUndefined();
  });
  it('should change the password of a user without user_service_account when false is sent with it', async () => {
    // Users created before service accounts existed have no user_service_account: false is not a switch for them
    const created = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: { input: { name: 'Legacy user', password: 'legacy-pass-1', user_email: 'legacy_user@mail.com' } },
    });
    const legacyUserId = created.data.userAdd.id;
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      wait_for_completion: true,
      body: {
        script: { source: "ctx._source.remove('user_service_account')" },
        query: { term: { 'internal_id.keyword': { value: legacyUserId } } },
      },
    });
    const legacyUser: any = await storeLoadById(testContext, ADMIN_USER, legacyUserId, ENTITY_TYPE_USER);
    expect(legacyUser.user_service_account).toBeUndefined();
    await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: {
        id: legacyUserId,
        input: [{ key: 'password', value: ['legacy-pass-2'] }, { key: 'user_service_account', value: [false] }],
      },
    });
    const updated: any = await storeLoadById(testContext, ADMIN_USER, legacyUserId, ENTITY_TYPE_USER);
    expect(bcrypt.compareSync('legacy-pass-2', updated.password)).toBe(true);
    await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: legacyUserId } });
  });
  it('should service account user deleted', async () => {
    // Delete the users
    for (let i = 0; i < userToDeleteIds.length; i += 1) {
      const userId = userToDeleteIds[i];
      await queryAsAdminWithSuccess({
        query: DELETE_QUERY,
        variables: { id: userId },
      });
      // Verify is no longer found
      const queryResult = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: userId } });
      expect(queryResult.data.user).toBeNull();
    }
  });
});

describe('Service account conversion with password policy', () => {
  let settings: BasicStoreSettings;
  let serviceAccountId: string;
  const resetPolicy = {
    enabled: true,
    password_policy_max_length: 0,
    password_policy_min_length: 0,
    password_policy_min_lowercase: 0,
    password_policy_min_numbers: 0,
    password_policy_min_symbols: 0,
    password_policy_min_uppercase: 0,
    password_policy_min_words: 0,
    password_policy_validity_days: 0,
  };

  beforeAll(async () => {
    settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    const serviceAccount = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: { input: { name: 'Service account with policy', user_service_account: true, groups: [], objectOrganization: [] } },
    });
    serviceAccountId = serviceAccount.data.userAdd.id;
    // Password policy set after the service account creation
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      ...resetPolicy,
      password_policy_min_length: 12,
      password_policy_min_uppercase: 4,
      password_policy_min_symbols: 2,
      password_policy_min_words: 3,
      password_policy_validity_days: 20,
    });
  });

  afterAll(async () => {
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, resetPolicy);
    await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: serviceAccountId } });
  });

  it('should turn service account into user with a password matching the policy', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_QUERY,
      variables: { id: serviceAccountId, input: { key: 'user_service_account', value: [false] } },
    });
    expect(queryResult.data.userEdit.fieldPatch.user_service_account).toEqual(false);
    const convertedUser: any = await storeLoadById(testContext, ADMIN_USER, serviceAccountId, ENTITY_TYPE_USER);
    expect(convertedUser.password).toBeDefined();
    // Password validity policy must apply to the generated password
    expect(convertedUser.password_valid_until).toBeTruthy();
    expect(new Date(convertedUser.password_valid_until).getTime()).toBeGreaterThan(DateTime.now().plus({ days: 19 }).toMillis());
  });
});

describe('User API Token Mutation', () => {
  const USER_TOKEN_ADD_MUTATION = gql`
    mutation UserTokenAdd($input: UserTokenAddInput!) {
      userTokenAdd(input: $input) {
        token_id
        plaintext_token
        expires_at
      }
    }
  `;

  // Use the admin user ID for testing

  it('should admin generate a token for themselves', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: USER_TOKEN_ADD_MUTATION,
      variables: {
        input: {
          name: 'Integration Test Token',
          duration: 'UNLIMITED',
        },
      },
    });

    const tokenData = queryResult.data?.userTokenAdd;
    expect(tokenData).toBeDefined();
    expect(tokenData.token_id).toBeDefined();
    expect(tokenData.plaintext_token).toBeDefined();
    expect(tokenData.plaintext_token.startsWith('flgrn_octi_tkn_')).toBe(true);
    expect(tokenData.expires_at).toBeNull();
  });

  it('should admin generate a token for another user (via context)', async () => {
    // Note: Implicitly testing context handling if we were to switch users,
    // but userTokenAdd currently uses the logged-in user (context.user).
    // The current mutation definition doesn't accept a userId to generate FOR someone else directly unless impersonating.
    // For this test, we verify basic functionality first.

    const queryResult = await queryAsAdminWithSuccess({
      query: USER_TOKEN_ADD_MUTATION,
      variables: {
        input: {
          name: 'Short Lived Token',
          duration: 'DAYS_30',
        },
      },
    });

    expect(queryResult.data?.userTokenAdd.expires_at).toBeDefined();
  });
});

describe('Password expiration - isPasswordExpired', () => {
  it('returns false when password_valid_until is null', () => {
    expect(isPasswordExpired({ password_valid_until: null } as any)).toBe(false);
  });

  it('returns false when password_valid_until is undefined', () => {
    expect(isPasswordExpired({} as any)).toBe(false);
  });

  it('returns false when password_valid_until is in the future', () => {
    const future = DateTime.now().plus({ days: 6 }).toUTC().toString();
    expect(isPasswordExpired({ password_valid_until: future } as any)).toBe(false);
  });

  it('returns true when password_valid_until is in the past', () => {
    const past = DateTime.now().minus({ days: 1 }).toUTC().toString();
    expect(isPasswordExpired({ password_valid_until: past } as any)).toBe(true);
  });

  it('returns true when password_valid_until is exactly now (inclusive boundary)', () => {
    const now = DateTime.now().minus({ milliseconds: 1 }).toUTC().toString();
    expect(isPasswordExpired({ password_valid_until: now } as any)).toBe(true);
  });
});

describe('Password expiration - computePasswordValidUntilFromPolicy', () => {
  let settings: BasicStoreSettings;
  let originalValidityDays: number;

  beforeAll(async () => {
    settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    originalValidityDays = (settings as any).password_policy_validity_days ?? 0;
  });

  afterAll(async () => {
    // Restore original policy
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: originalValidityDays,
    });
  });

  it('returns null when policy validity days is 0', async () => {
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 0,
    });
    const result = await computePasswordValidUntilFromPolicy(testContext);
    expect(result).toBeNull();
  });

  it('returns a date approximately now + N days when policy is set', async () => {
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 20,
    });
    const before = DateTime.utc().plus({ days: 20 });
    const result = await computePasswordValidUntilFromPolicy(testContext);
    const after = DateTime.utc().plus({ days: 20 });

    expect(result).not.toBeNull();
    const resultDate = DateTime.fromISO(result!);
    expect(resultDate >= before.minus({ seconds: 1 })).toBe(true);
    expect(resultDate <= after.plus({ seconds: 1 })).toBe(true);
  });
});

describe('Password expiration - force change flow', () => {
  let editorId: string;
  let settings: BasicStoreSettings;

  beforeAll(async () => {
    editorId = await getUserIdByEmail(USER_EDITOR.email);
    settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    // Set policy to 0 (no expiry)
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 0,
    });
  });

  afterAll(async () => {
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [null] } },
    });
  });

  it('user is not expired when password_valid_until is null (no policy)', async () => {
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [null] } },
    });
    const user: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    expect(isPasswordExpired(user)).toBe(false);
  });

  it('user becomes expired when admin forces password_valid_until to a past date', async () => {
    const pastDate = DateTime.now().minus({ hours: 1 }).toISO();
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [pastDate] } },
    });
    const user: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    expect(isPasswordExpired(user)).toBe(true);
  });

  it('on a session flagged for a forced change, the password renews without the current one and validity resets to null (policy=0)', async () => {
    // Expire the user
    const pastDate = DateTime.now().minus({ hours: 1 }).toISO();
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [pastDate] } },
    });

    // A session flagged for a forced change renews the password without confirming the current one
    const flagged = { ...testContext, req: { session: { id: 'forced-change-session' } }, password_change_required: true } as unknown as AuthContext;
    const editorUser = { ...(await findUserById(testContext, SYSTEM_USER, editorId)) };
    await meEditField(flagged, editorUser, editorId, [{ key: 'password', value: [USER_EDITOR.password] }]);

    // With policy = 0, the validity is cleared, so the user is no longer expired
    const reloaded: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    expect(reloaded.password_valid_until ?? null).toBeNull();
    expect(isPasswordExpired(reloaded)).toBe(false);
  });
});

describe('Password policy propagation to all users', () => {
  let editorId: string;
  let participateId: string;

  beforeAll(async () => {
    editorId = await getUserIdByEmail(USER_EDITOR.email);
    participateId = await getUserIdByEmail(USER_PARTICIPATE.email);
    // Ensure users start with no password_valid_until
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [null] } },
    });
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: participateId, input: { key: 'password_valid_until', value: [null] } },
    });
  });

  afterAll(async () => {
    // Cleanup: clear password_valid_until and reset policy to 0
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [null] } },
    });
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: participateId, input: { key: 'password_valid_until', value: [null] } },
    });
    const settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 0,
    });
  });

  it('adjustAllUsersPasswordValidUntil should shift existing dates and set dates for users without one', async () => {
    // Setup: Set a date on editor, leave participate without one
    const existingDate = new Date(Date.now() + 6 * 86400000).toISOString(); // +6 days
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [existingDate] } },
    });

    // Act: simulate policy change from 10 to 600 (diff = +590 days)
    await adjustAllUsersPasswordValidUntil(testContext, 10, 600);

    // Assert: editor date should be shifted by +590 days
    const editorAfter: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    const editorNewDate = new Date(editorAfter.password_valid_until).getTime();
    const expectedEditorDate = new Date(existingDate).getTime() + 590 * 86400000;
    expect(Math.abs(editorNewDate - expectedEditorDate)).toBeLessThan(60000); // within 1 minute

    // Assert: participate (had no date) should now have now + 600 days
    const participateAfter: any = await storeLoadById(testContext, ADMIN_USER, participateId, ENTITY_TYPE_USER);
    expect(participateAfter.password_valid_until).not.toBeNull();
    const participateNewDate = new Date(participateAfter.password_valid_until).getTime();
    const expectedParticipateDate = Date.now() + 600 * 86400000;
    expect(Math.abs(participateNewDate - expectedParticipateDate)).toBeLessThan(60000);
  });

  it('clearAllUsersPasswordValidUntil should clear dates on all internal users', async () => {
    // Setup: ensure both users have a date
    const futureDate = new Date(Date.now() + 100 * 86400000).toISOString();
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [futureDate] } },
    });
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: participateId, input: { key: 'password_valid_until', value: [futureDate] } },
    });

    // Act
    await clearAllUsersPasswordValidUntil(testContext);

    // Assert: both should now have no expiry (undefined after ES clear)
    const editorAfter: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    const participateAfter: any = await storeLoadById(testContext, ADMIN_USER, participateId, ENTITY_TYPE_USER);
    expect(editorAfter.password_valid_until == null).toBe(true);
    expect(participateAfter.password_valid_until == null).toBe(true);
  });

  it('updateLocalAuth with validity 0 should clear all users dates (600 → 0)', async () => {
    // Setup: set dates on users
    const futureDate = new Date(Date.now() + 200 * 86400000).toISOString();
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [futureDate] } },
    });
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: participateId, input: { key: 'password_valid_until', value: [futureDate] } },
    });

    // Set current policy to 600 days first
    const settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 600,
    });

    // Act: set policy to 0 (disable)
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 0,
    });

    // Assert: all users should have password_valid_until cleared (undefined after ES clear)
    const editorAfter: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    const participateAfter: any = await storeLoadById(testContext, ADMIN_USER, participateId, ENTITY_TYPE_USER);
    expect(editorAfter.password_valid_until == null).toBe(true);
    expect(participateAfter.password_valid_until == null).toBe(true);
  });

  it('updateLocalAuth with changed validity should shift dates (10 → 600)', async () => {
    // Setup: set policy to 10, then set a date on editor (simulating password changed 4 days ago)
    const settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 10,
    });
    // Editor: password changed 4 days ago → expiry in 6 days
    const editorExpiry = new Date(Date.now() + 6 * 86400000).toISOString();
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [editorExpiry] } },
    });
    // Participate: no date set (clear it)
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: participateId, input: { key: 'password_valid_until', value: [null] } },
    });

    // Act: change policy from 10 to 600
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 600,
    });

    // Assert: editor expiry shifted by +590 days
    const editorAfter: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    const editorNewDate = new Date(editorAfter.password_valid_until).getTime();
    const expectedEditorDate = new Date(editorExpiry).getTime() + 590 * 86400000;
    expect(Math.abs(editorNewDate - expectedEditorDate)).toBeLessThan(60000);

    // Assert: participate (no date) should now have now + 600 days
    const participateAfter: any = await storeLoadById(testContext, ADMIN_USER, participateId, ENTITY_TYPE_USER);
    expect(participateAfter.password_valid_until).not.toBeNull();
    const participateNewDate = new Date(participateAfter.password_valid_until).getTime();
    const expectedParticipateDate = Date.now() + 600 * 86400000;
    expect(Math.abs(participateNewDate - expectedParticipateDate)).toBeLessThan(60000);
  });

  it('updateLocalAuth 500→0→1 should give now+1', async () => {
    // Setup: set policy to 500, set dates on users
    const settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 500,
    });
    // Set a date in the future (simulating password changed recently with 500 day policy)
    const oldDate = new Date(Date.now() + 490 * 86400000).toISOString();
    await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: editorId, input: { key: 'password_valid_until', value: [oldDate] } },
    });

    // Step 1: set policy to 0 (should clear dates)
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 0,
    });

    // Verify dates are cleared
    const editorMid: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    expect(editorMid.password_valid_until == null).toBe(true);

    // Step 2: set policy to 1 (should give now+1 day)
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 1,
    });

    // Assert: editor should have now+1 day
    const editorAfter: any = await storeLoadById(testContext, ADMIN_USER, editorId, ENTITY_TYPE_USER);
    expect(editorAfter.password_valid_until).not.toBeNull();
    const editorNewDate = new Date(editorAfter.password_valid_until).getTime();
    const expectedDate = Date.now() + 1 * 86400000; // now + 1 day
    // Should be within 1 minute of now+1day
    expect(Math.abs(editorNewDate - expectedDate)).toBeLessThan(60000);
    // Should NOT be close to old_date+1
    const oldDatePlus1 = new Date(oldDate).getTime() + 1 * 86400000;
    expect(Math.abs(editorNewDate - oldDatePlus1)).toBeGreaterThan(86400000); // at least 1 day away from old_date+1
  });
});

describe('Bookmarks API', () => {
  const BOOKMARKS_QUERY = gql`
    query Bookmarks($first: Int, $after: ID, $types: [String], $orderBy: StixDomainObjectsOrdering, $orderMode: OrderingMode, $filters: FilterGroup) {
      bookmarks(first: $first, after: $after, types: $types, orderBy: $orderBy, orderMode: $orderMode, filters: $filters) {
        edges {
          node {
            id
            entity_type
            ... on Malware {
              name
              created
            }
            ... on Report {
              name
              published
            }
          }
        }
        pageInfo {
          startCursor
          endCursor
          hasNextPage
          hasPreviousPage
          globalCount
        }
      }
    }
  `;

  const BOOKMARK_ADD_MUTATION = gql`
    mutation BookmarkAdd($id: ID!, $type: String!) {
      bookmarkAdd(id: $id, type: $type) {
        id
        entity_type
      }
    }
  `;

  const BOOKMARK_DELETE_MUTATION = gql`
    mutation BookmarkDelete($id: ID!) {
      bookmarkDelete(id: $id)
    }
  `;

  const MALWARE_ADD_MUTATION = gql`
    mutation MalwareAdd($input: MalwareAddInput!) {
      malwareAdd(input: $input) {
        id
        name
        entity_type
      }
    }
  `;

  const MALWARE_DELETE_MUTATION = gql`
    mutation MalwareDelete($id: ID!) {
      malwareEdit(id: $id) {
        delete
      }
    }
  `;

  const REPORT_ADD_MUTATION = gql`
    mutation ReportAdd($input: ReportAddInput!) {
      reportAdd(input: $input) {
        id
        name
        entity_type
      }
    }
  `;

  const REPORT_DELETE_MUTATION = gql`
    mutation ReportDelete($id: ID!) {
      reportEdit(id: $id) {
        delete
      }
    }
  `;

  let malware1Id: string;
  let malware2Id: string;
  let reportId: string;

  beforeAll(async () => {
    // Create test malware entities
    const malware1 = await queryAsAdminWithSuccess({
      query: MALWARE_ADD_MUTATION,
      variables: { input: { name: 'Bookmark Malware 1', malware_types: ['ransomware'] } },
    });
    malware1Id = malware1.data?.malwareAdd.id;

    const malware2 = await queryAsAdminWithSuccess({
      query: MALWARE_ADD_MUTATION,
      variables: { input: { name: 'Bookmark Malware 2', malware_types: ['trojan'] } },
    });
    malware2Id = malware2.data?.malwareAdd.id;

    // Create a test report
    const report = await queryAsAdminWithSuccess({
      query: REPORT_ADD_MUTATION,
      variables: { input: { name: 'Bookmark Report', published: '2024-01-01T00:00:00.000Z' } },
    });
    reportId = report.data?.reportAdd.id;

    // Add all three as bookmarks
    await queryAsAdminWithSuccess({
      query: BOOKMARK_ADD_MUTATION,
      variables: { id: malware1Id, type: 'Malware' },
    });
    await queryAsAdminWithSuccess({
      query: BOOKMARK_ADD_MUTATION,
      variables: { id: malware2Id, type: 'Malware' },
    });
    await queryAsAdminWithSuccess({
      query: BOOKMARK_ADD_MUTATION,
      variables: { id: reportId, type: 'Report' },
    });
  });

  afterAll(async () => {
    // Clean up bookmarks
    await queryAsAdmin({ query: BOOKMARK_DELETE_MUTATION, variables: { id: malware1Id } });
    await queryAsAdmin({ query: BOOKMARK_DELETE_MUTATION, variables: { id: malware2Id } });
    await queryAsAdmin({ query: BOOKMARK_DELETE_MUTATION, variables: { id: reportId } });
    // Delete test entities
    await queryAsAdmin({ query: MALWARE_DELETE_MUTATION, variables: { id: malware1Id } });
    await queryAsAdmin({ query: MALWARE_DELETE_MUTATION, variables: { id: malware2Id } });
    await queryAsAdmin({ query: REPORT_DELETE_MUTATION, variables: { id: reportId } });
  });

  it('should list all bookmarks regardless of type', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: {},
    });
    const edges = queryResult.data?.bookmarks.edges;
    expect(edges.length).toEqual(3);
    const ids = edges.map((e: any) => e.node.id);
    expect(ids).toContain(malware1Id);
    expect(ids).toContain(malware2Id);
    expect(ids).toContain(reportId);
  });

  it('should list only Malware bookmarks when filtered by type', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Malware'] },
    });
    const edges = queryResult.data?.bookmarks.edges;
    expect(edges.length).toEqual(2);
    const ids = edges.map((e: any) => e.node.id);
    expect(ids).toContain(malware1Id);
    expect(ids).toContain(malware2Id);
    expect(ids).not.toContain(reportId);
    edges.forEach((e: any) => {
      expect(e.node.entity_type).toBe('Malware');
    });
  });

  it('should list only Report bookmarks when filtered by type', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Report'] },
    });
    const edges = queryResult.data?.bookmarks.edges;
    expect(edges.length).toEqual(1);
    expect(edges[0].node.id).toEqual(reportId);
    expect(edges[0].node.entity_type).toBe('Report');
  });

  it('should filter bookmarks by entity type using filters parameter', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: {
        filters: {
          mode: 'and',
          filters: [{ key: ['entity_type'], values: ['Malware'], operator: 'eq' }],
          filterGroups: [],
        },
      },
    });
    const edges = queryResult.data?.bookmarks.edges;
    expect(edges.length).toEqual(2);
    edges.forEach((e: any) => {
      expect(e.node.entity_type).toBe('Malware');
    });
  });

  it('should order bookmarks by name ascending', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Malware'], orderBy: 'name', orderMode: 'asc' },
    });
    const edges = queryResult.data?.bookmarks.edges;
    const names = edges.map((e: any) => e.node.name);
    expect(names[0]).toBe('Bookmark Malware 1');
    expect(names[1]).toBe('Bookmark Malware 2');
  });

  it('should order bookmarks by name descending', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Malware'], orderBy: 'name', orderMode: 'desc' },
    });
    const edges = queryResult.data?.bookmarks.edges;
    const names = edges.map((e: any) => e.node.name);
    expect(names[0]).toBe('Bookmark Malware 2');
    expect(names[1]).toBe('Bookmark Malware 1');
  });

  it('should paginate bookmarks with first parameter', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { first: 2, orderBy: 'name', orderMode: 'asc' },
    });
    const edges = queryResult.data?.bookmarks.edges;
    expect(edges.length).toEqual(2);
    const pageInfo = queryResult.data?.bookmarks.pageInfo;
    expect(pageInfo.hasNextPage).toBe(true);
  });

  it('should reject filters with unsupported keys', async () => {
    await queryAsAdminWithError({
      query: BOOKMARKS_QUERY,
      variables: {
        filters: {
          mode: 'and',
          filters: [{ key: ['objectLabel'], values: ['some-label-id'], operator: 'eq' }],
          filterGroups: [],
        },
      },
    }, 'Bookmarks widgets only support filter with key=entity_type.');
  });

  it('should return empty connection when no bookmarks match type', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Campaign'] },
    });
    const edges = queryResult.data?.bookmarks.edges;
    expect(edges.length).toBe(0);
  });

  it('should clean up bookmarks that reference deleted entities', async () => {
    // Create a temporary malware entity
    const tempMalware = await queryAsAdminWithSuccess({
      query: MALWARE_ADD_MUTATION,
      variables: { input: { name: 'Bookmark Malware Temp', malware_types: ['backdoor'] } },
    });
    const tempMalwareId = tempMalware.data?.malwareAdd.id;

    // Bookmark it
    await queryAsAdminWithSuccess({
      query: BOOKMARK_ADD_MUTATION,
      variables: { id: tempMalwareId, type: 'Malware' },
    });

    // Verify it appears in bookmarks
    const beforeDelete = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Malware'] },
    });
    const idsBefore = beforeDelete.data?.bookmarks.edges.map((e: any) => e.node.id);
    expect(idsBefore).toContain(tempMalwareId);

    // Delete the entity directly without removing the bookmark
    await queryAsAdmin({ query: MALWARE_DELETE_MUTATION, variables: { id: tempMalwareId } });

    // Query bookmarks with first = 1
    await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Malware'], first: 1 },
    });

    // Query bookmarks again - the stale bookmark should be automatically cleaned up
    const afterDelete = await queryAsAdminWithSuccess({
      query: BOOKMARKS_QUERY,
      variables: { types: ['Malware'] },
    });
    const idsAfter = afterDelete.data?.bookmarks.edges.map((e: any) => e.node.id);
    expect(idsAfter).not.toContain(tempMalwareId);

    // Verify the other bookmarks are still intact
    expect(idsAfter).toContain(malware1Id);
    expect(idsAfter).toContain(malware2Id);
  });
});

describe('Password history', () => {
  const PASSWORD_REUSED_MESSAGE = 'This password has already been used recently. Please choose a different one.';
  const PASSWORD_THROTTLED_MESSAGE = 'Too many password change attempts. Please try again in a few minutes.';
  let settings: BasicStoreSettings;
  const createdUserIds: string[] = [];

  const setHistoryCount = async (count: number) => {
    await updateLocalAuth(testContext, ADMIN_USER, settings.id, {
      enabled: true,
      password_policy_max_length: 0,
      password_policy_min_length: 0,
      password_policy_min_lowercase: 0,
      password_policy_min_numbers: 0,
      password_policy_min_symbols: 0,
      password_policy_min_uppercase: 0,
      password_policy_min_words: 0,
      password_policy_validity_days: 0,
      password_policy_history_count: count,
    });
  };

  const createUser = async (suffix: string, password: string) => {
    const result = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: { input: { name: `Password history ${suffix}`, password, user_email: `password_history_${suffix}@mail.com` } },
    });
    const id = result.data.userAdd.id;
    createdUserIds.push(id);
    return id;
  };

  const setPassword = (id: string, password: string) => queryAsAdmin({
    query: UPDATE_QUERY,
    variables: { id, input: [{ key: 'password', value: [password] }] },
  });

  beforeAll(async () => {
    settings = await getSettingsFromDatabase(testContext) as unknown as BasicStoreSettings;
  });

  afterAll(async () => {
    await setHistoryCount(0);
    for (let i = 0; i < createdUserIds.length; i += 1) {
      await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: createdUserIds[i] } });
    }
  });

  it('refuses the current password and the ones still in the window, then throttles the account', async () => {
    const id = await createUser('window', 'History-Pass-1!');
    await setHistoryCount(2);
    // The current password is one of the N
    const current = await setPassword(id, 'History-Pass-1!');
    expect(current.errors?.[0].message).toBe(PASSWORD_REUSED_MESSAGE);
    expect(current.errors?.[0].extensions?.code).toBe('PASSWORD_REUSED');
    expect((await setPassword(id, 'History-Pass-2!')).errors).toBeUndefined();
    // Window: Pass-2 (current) and Pass-1
    expect((await setPassword(id, 'History-Pass-1!')).errors?.[0].extensions?.code).toBe('PASSWORD_REUSED');
    expect((await setPassword(id, 'History-Pass-3!')).errors).toBeUndefined();
    // Window: Pass-3 and Pass-2, so Pass-1 is allowed again
    expect((await setPassword(id, 'History-Pass-1!')).errors).toBeUndefined();
    // Five counted submissions in the window: the sixth is refused before any check, and before any hash
    const hashSpy = vi.spyOn(bcrypt, 'hashSync');
    try {
      const throttled = await setPassword(id, 'History-Pass-6!');
      expect(throttled.errors?.[0].message).toBe(PASSWORD_THROTTLED_MESSAGE);
      expect(throttled.errors?.[0].extensions?.code).toBe('PASSWORD_CHANGE_THROTTLED');
      expect(hashSpy).not.toHaveBeenCalled();
    } finally {
      hashSpy.mockRestore();
    }
    // The administrator used up their own attempts only: the user can still change their password
    const self = await findUserById(testContext, SYSTEM_USER, id);
    await expect(meEditField(testContext, self, id, [{ key: 'password', value: ['History-Pass-7!'] }], 'History-Pass-1!')).resolves.toBeDefined();
  });

  // Without the lock, both changes would check and rebuild the same old history: with N = 2, A -> B and
  // A -> C would both save a history holding only A, and once C won, B could be reused at once.
  it('keeps both passwords of two changes made at the same moment', async () => {
    const id = await createUser('concurrent', 'Concurrent-Pass-A!');
    await setHistoryCount(2);
    const results = await Promise.all([setPassword(id, 'Concurrent-Pass-B!'), setPassword(id, 'Concurrent-Pass-C!')]);
    results.forEach((result) => expect(result.errors).toBeUndefined());
    // Whichever was saved last is the current password, and the other one is in the history
    expect((await setPassword(id, 'Concurrent-Pass-B!')).errors?.[0].extensions?.code).toBe('PASSWORD_REUSED');
    expect((await setPassword(id, 'Concurrent-Pass-C!')).errors?.[0].extensions?.code).toBe('PASSWORD_REUSED');
  });

  it('stores only bcrypt hashes, N - 1 at most, and trims them when N is lowered', async () => {
    const id = await createUser('trim', 'Trim-Pass-1!');
    await setHistoryCount(4);
    await setPassword(id, 'Trim-Pass-2!');
    await setPassword(id, 'Trim-Pass-3!');
    await setPassword(id, 'Trim-Pass-4!');
    const before: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    expect(before.password_history).toHaveLength(3);
    before.password_history.forEach((hash: string) => expect(hash).toMatch(/^\$2[abxy]?\$\d{2}\$/));
    expect(JSON.stringify(before.password_history)).not.toContain('Trim-Pass');
    await setHistoryCount(2);
    const after: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    expect(after.password_history).toHaveLength(1);
    expect(after.password_history[0]).toEqual(before.password_history[0]);
  });

  it('deletes every history when N is set back to 0, and then allows reuse', async () => {
    const id = await createUser('reset', 'Reset-Pass-1!');
    await setHistoryCount(3);
    await setPassword(id, 'Reset-Pass-2!');
    await setHistoryCount(0);
    const stored: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    expect(stored.password_history ?? []).toHaveLength(0);
    expect((await setPassword(id, 'Reset-Pass-2!')).errors).toBeUndefined();
    expect((await setPassword(id, 'Reset-Pass-1!')).errors).toBeUndefined();
  });

  it('refuses a password sent with another field while the history applies, and saves nothing', async () => {
    const id = await createUser('mixed', 'Mixed-Pass-1!');
    await setHistoryCount(1);
    const before: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    await queryAsAdminWithError({
      query: UPDATE_QUERY,
      variables: { id, input: [{ key: 'password', value: ['Mixed-Pass-2!'] }, { key: 'language', value: ['xx'] }] },
    }, 'The password must be changed on its own');
    const after: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    expect(after.password).toEqual(before.password);
    await setHistoryCount(0);
  });

  // Without a history there is nothing to learn from a refusal, so existing API calls keep working
  it('accepts a password sent with another field while the history does not apply', async () => {
    const id = await createUser('mixed-off', 'Mixed-Off-Pass-1!');
    await setHistoryCount(0);
    const before: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    const result = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id, input: [{ key: 'password', value: ['Mixed-Off-Pass-2!'] }, { key: 'language', value: ['fr-fr'] }] },
    });
    expect(result.errors).toBeUndefined();
    const after: any = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_USER);
    expect(after.password).not.toEqual(before.password);
    expect(after.language).toEqual('fr-fr');
  });

  it('refuses any direct write of the history and never exposes it', async () => {
    const id = await createUser('direct', 'Direct-Pass-1!');
    await queryAsAdminWithError({
      query: UPDATE_QUERY,
      variables: { id, input: [{ key: 'password_history', value: [] }] },
    }, undefined, FORBIDDEN_ACCESS);
    const exposed = await queryAsAdmin({ query: gql`query user($id: String!) { user(id: $id) { id password_history } }`, variables: { id } });
    expect(exposed.errors?.length).toBeGreaterThan(0);
  });

  it('refuses a reused password on a profile change', async () => {
    await setHistoryCount(1);
    const ME_EDIT_HISTORY = gql`
      mutation meEdit($input: [EditInput]!, $password: String) {
        meEdit(input: $input, password: $password) { id }
      }
    `;
    await queryAsUserIsExpectedError(USER_EDITOR, {
      query: ME_EDIT_HISTORY,
      variables: { input: [{ key: 'password', value: [USER_EDITOR.password] }], password: USER_EDITOR.password },
    }, PASSWORD_REUSED_MESSAGE, 'PASSWORD_REUSED');
    await setHistoryCount(0);
  });

  it('refuses to save the count through the generic settings mutation', async () => {
    const SETTINGS_EDIT = gql`
      mutation settingsEdit($id: ID!, $input: [EditInput]!) {
        settingsEdit(id: $id) { fieldPatch(input: $input) { id } }
      }
    `;
    await queryAsAdminWithError({
      query: SETTINGS_EDIT,
      variables: { id: settings.id, input: [{ key: 'password_policy_history_count', value: [100] }] },
    }, 'The password history count can only be changed with the local authentication settings');
  });

  it('refuses an out-of-range count in the local authentication settings', async () => {
    await expect(setHistoryCount(25)).rejects.toThrow('between 0 and 24');
  });

  it('gives the count to the settings screens and to the login page', async () => {
    await setHistoryCount(3);
    const result = await queryAsAdminWithSuccess({
      query: gql`query { settings { password_policy_history_count } publicSettings { password_policy_history_count } }`,
    });
    expect(result.data?.settings.password_policy_history_count).toBe(3);
    expect(result.data?.publicSettings.password_policy_history_count).toBe(3);
    await setHistoryCount(0);
  });
});
