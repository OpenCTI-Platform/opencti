import { afterAll, describe, it, expect } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, testContext, USER_EDITOR, USER_PARTICIPATE } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { elLoadById } from '../../../src/database/engine';
import { MEMBER_ACCESS_ALL } from '../../../src/utils/access';
import { ENTITY_TYPE_USER } from '../../../src/schema/internalObject';
import { emptyFilterGroup } from '../../../src/utils/filtering/filtering-utils';

const GET_SAVED_FILTERS_QUERY = gql`
  query savedFilters(
    $first: Int
    $after: ID
    $orderBy: SavedFilterOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $search: String
  ) {
    savedFilters(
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
          filters
          scope
          creator_id
          currentUserAccessRight
          authorizedMembers {
            id
            name
            entity_type
            access_right
          }
          representative {
            main
          }
        }
      }
    }
  }
`;

const CREATE_SAVED_FILTER_MUTATION = gql`
  mutation savedFilterAdd($input: SavedFilterAddInput!) {
    savedFilterAdd(input: $input) {
      id
      name
      authorizedMembers {
        id
        member_id
        name
        entity_type
        access_right
      }
    }
  }
`;

const DELETE_SAVED_FILTER_MUTATION = gql`
  mutation savedFilterDelete($id: ID!) {
    savedFilterDelete(id: $id) 
  }
`;

const EDIT_SAVED_FILTER_MUTATION = gql`
  mutation savedFilterEdit($id: ID!, $input: [EditInput!]!) {
    savedFilterFieldPatch(id: $id, input: $input) {
      id
      name
      filters
      scope
    }
  }
`;

const EDIT_AUTHORIZED_MEMBERS_MUTATION = gql`
  mutation savedFilterEditAuthorizedMembers($id: ID!, $input: [MemberAccessInput!]!) {
    savedFilterEditAuthorizedMembers(id: $id, input: $input) {
      id
      name
      authorizedMembers {
        id
        name
        entity_type
        access_right
      }
    }
  }
`;

describe('Saved Filter Resolver', () => {
  let createdFilterId: string = '';
  const newFilter = emptyFilterGroup;

  describe('savedFilterAdd', () => {
    it('should create a filter with the creator as admin in authorized members', async () => {
      const input = {
        name: 'my new filter',
        filters: JSON.stringify(newFilter),
        scope: 'Incident',
      };

      const result = await queryAsAdminWithSuccess({
        query: CREATE_SAVED_FILTER_MUTATION,
        variables: {
          input: { ...input },
        },
      });

      expect(result?.data?.savedFilterAdd).toBeDefined();
      expect(result?.data?.savedFilterAdd.name).toEqual('my new filter');
      createdFilterId = result?.data?.savedFilterAdd.id as string;

      const { authorizedMembers } = result.data.savedFilterAdd;
      expect(authorizedMembers).toBeDefined();
      expect(authorizedMembers.length).toEqual(1);
      expect(authorizedMembers[0].access_right).toEqual('admin');
    });

    it('should create a filter with creator as admin in authorized members even without KNOWLEDGE_KNSHAREFILTERS capability', async () => {
      const input = {
        name: 'filter without share capability',
        filters: JSON.stringify(newFilter),
        scope: 'Incident',
      };

      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: CREATE_SAVED_FILTER_MUTATION,
        variables: {
          input: { ...input },
        },
      });

      expect(result?.data?.savedFilterAdd).toBeDefined();
      expect(result?.data?.savedFilterAdd.name).toEqual('filter without share capability');

      const { authorizedMembers } = result.data.savedFilterAdd;
      expect(authorizedMembers.length).toEqual(1);
      expect(authorizedMembers[0].name).toEqual(USER_PARTICIPATE.email);
      expect(authorizedMembers[0].access_right).toEqual('admin');

      // Cleanup: delete the filter as the creator
      await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: DELETE_SAVED_FILTER_MUTATION,
        variables: { id: result.data.savedFilterAdd.id },
      });
    });
  });

  describe('sharing without the "share filters" capability', () => {
    const shareWithAll = { id: MEMBER_ACCESS_ALL, access_right: 'view' };
    let ownFilterId: string = '';
    let patchedFilterId: string = '';

    afterAll(async () => {
      if (ownFilterId) await queryAsAdmin({ query: DELETE_SAVED_FILTER_MUTATION, variables: { id: ownFilterId } });
      if (patchedFilterId) await queryAsAdmin({ query: DELETE_SAVED_FILTER_MUTATION, variables: { id: patchedFilterId } });
    });

    it('should ignore authorized members given on creation', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: CREATE_SAVED_FILTER_MUTATION,
        variables: {
          input: { name: 'shared on creation', filters: JSON.stringify(newFilter), scope: 'Incident', authorized_members: [{ ...shareWithAll, access_right: 'admin' }] },
        },
      });
      ownFilterId = result.data.savedFilterAdd.id;
      const { authorizedMembers } = result.data.savedFilterAdd;
      expect(authorizedMembers.length).toEqual(1);
      expect(authorizedMembers[0].name).toEqual(USER_PARTICIPATE.email);
    });

    it('should not allow the creator to share the filter by patching restricted_members', async () => {
      const created = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: CREATE_SAVED_FILTER_MUTATION,
        variables: { input: { name: 'patched members', filters: JSON.stringify(newFilter), scope: 'Incident' } },
      });
      patchedFilterId = created.data.savedFilterAdd.id;
      const selfId = created.data.savedFilterAdd.authorizedMembers[0].member_id;

      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: EDIT_SAVED_FILTER_MUTATION,
        variables: {
          id: patchedFilterId,
          input: [{ key: 'restricted_members', value: [{ id: selfId, access_right: 'admin' }, shareWithAll] }],
        },
      });

      const creatorList = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: GET_SAVED_FILTERS_QUERY, variables: {} });
      const filter = creatorList.data.savedFilters.edges.find((e: any) => e.node.id === patchedFilterId);
      expect(filter.node.authorizedMembers.length).toEqual(1);
      expect(filter.node.authorizedMembers[0].name).toEqual(USER_PARTICIPATE.email);
      expect(filter.node.authorizedMembers[0].access_right).toEqual('admin');

      const otherList = await queryAsUserWithSuccess(USER_EDITOR, { query: GET_SAVED_FILTERS_QUERY, variables: {} });
      expect(otherList.data.savedFilters.edges.some((e: any) => e.node.id === patchedFilterId)).toBeFalsy();
    });

    it.each(['authorized_members', 'creator_id'])('should not allow the creator to patch %s', async (key) => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: EDIT_SAVED_FILTER_MUTATION,
        variables: { id: ownFilterId, input: [{ key, value: [shareWithAll] }] },
      });
    });

    it('should not allow patching restricted_members even with all rights', async () => {
      await queryAsAdminWithError(
        { query: EDIT_SAVED_FILTER_MUTATION, variables: { id: ownFilterId, input: [{ key: 'restricted_members', value: [shareWithAll] }] } },
        'These saved filter attributes cannot be updated',
        'FORBIDDEN_ACCESS',
      );
    });

    it('should still allow the creator to rename the filter', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: EDIT_SAVED_FILTER_MUTATION,
        variables: { id: ownFilterId, input: [{ key: 'name', value: ['renamed by creator'] }] },
      });
      expect(result.data.savedFilterFieldPatch.name).toEqual('renamed by creator');
    });
  });

  describe('savedFilters', () => {
    it('gives the list of saved filters', async () => {
      const result = await queryAsAdminWithSuccess({
        query: GET_SAVED_FILTERS_QUERY,
        variables: {},
      });
      const savedFilters = result.data?.savedFilters.edges;
      expect(savedFilters).toBeDefined();
      expect(savedFilters.length).toEqual(1);
      const myFilter = savedFilters[0].node;
      expect(myFilter.creator_id).toEqual(ADMIN_USER.id);
      expect(myFilter.name).toEqual('my new filter');
      expect(myFilter.representative.main).toEqual('my new filter');
      expect(myFilter.currentUserAccessRight).toEqual('admin');
      expect(myFilter.authorizedMembers.length).toEqual(1);
      expect(myFilter.authorizedMembers[0].name).toEqual(ADMIN_USER.name);
      expect(myFilter.authorizedMembers[0].entity_type).toEqual(ENTITY_TYPE_USER);
      expect(myFilter.authorizedMembers[0].access_right).toEqual('admin');
    });
  });

  describe('savedFilterEdit', () => {
    const editedFilters = {
      ...newFilter,
      filters: [{ key: 'entity_type', operator: 'eq', mode: 'or', values: ['Task'] }],
    };
    const input = {
      key: 'filters',
      value: [JSON.stringify(editedFilters)],
    };

    it('should have a filter different than the initial value', async () => {
      const result = await queryAsAdminWithSuccess({
        query: EDIT_SAVED_FILTER_MUTATION,
        variables: {
          id: createdFilterId,
          input,
        },
      });
      expect(result?.data?.savedFilterFieldPatch?.filters).not.equal(JSON.stringify(newFilter));
    });
  });

  describe('savedFilterEditAuthorizedMembers (sharing)', () => {
    it('should not be visible to another user before sharing', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: GET_SAVED_FILTERS_QUERY,
        variables: {},
      });
      const savedFilters = result.data?.savedFilters.edges;
      expect(savedFilters.length).toEqual(0);
    });

    it('should share the saved filter with ALL members (view access)', async () => {
      const input = [
        { id: ADMIN_USER.id, access_right: 'admin' },
        { id: MEMBER_ACCESS_ALL, access_right: 'view' },
      ];
      const result = await queryAsAdminWithSuccess({
        query: EDIT_AUTHORIZED_MEMBERS_MUTATION,
        variables: { id: createdFilterId, input },
      });
      const authorizedMembers = result.data?.savedFilterEditAuthorizedMembers?.authorizedMembers;
      expect(authorizedMembers).toBeDefined();
      expect(authorizedMembers.length).toEqual(2);
      expect(authorizedMembers.some((m: any) => m.access_right === 'admin')).toBeTruthy();
      expect(authorizedMembers.some((m: any) => m.access_right === 'view')).toBeTruthy();
    });

    it('should be visible to another user after sharing with ALL', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: GET_SAVED_FILTERS_QUERY,
        variables: {},
      });
      const savedFilters = result.data?.savedFilters.edges;
      expect(savedFilters.length).toEqual(1);
      expect(savedFilters[0].node.id).toEqual(createdFilterId);
    });

    it('should expose currentUserAccessRight for the shared filter', async () => {
      const result = await queryAsAdminWithSuccess({
        query: GET_SAVED_FILTERS_QUERY,
        variables: { first: 10 },
      });
      const savedFilters = result.data?.savedFilters.edges;
      const filter = savedFilters.find((e: any) => e.node.id === createdFilterId);
      expect(filter).toBeDefined();
      expect(filter.node.currentUserAccessRight).toEqual('admin');
    });

    it('should not allow editing authorized members without valid admin', async () => {
      const input = [
        { id: 'non_existing_id', access_right: 'admin' },
      ];
      await queryAsAdminWithError({
        query: EDIT_AUTHORIZED_MEMBERS_MUTATION,
        variables: { id: createdFilterId, input },
      }, 'It should have at least one valid member with admin access', 'FUNCTIONAL_ERROR');
    });

    it('should not allow removing all admins from authorized members', async () => {
      const input = [
        { id: ADMIN_USER.id, access_right: 'view' },
        { id: MEMBER_ACCESS_ALL, access_right: 'view' },
      ];
      await queryAsAdminWithError({
        query: EDIT_AUTHORIZED_MEMBERS_MUTATION,
        variables: { id: createdFilterId, input },
      }, 'It should have at least one valid member with admin access', 'FUNCTIONAL_ERROR');
    });

    it('should not allow editing authorized members without "share filters" capability', async () => {
      const input = [
        { id: ADMIN_USER.id, access_right: 'admin' },
      ];
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: EDIT_AUTHORIZED_MEMBERS_MUTATION,
        variables: { id: createdFilterId, input },
      });
    });

    it('should revoke sharing (restrict back to creator only)', async () => {
      const input = [
        { id: ADMIN_USER.id, access_right: 'admin' },
      ];
      const result = await queryAsAdminWithSuccess({
        query: EDIT_AUTHORIZED_MEMBERS_MUTATION,
        variables: { id: createdFilterId, input },
      });
      const authorizedMembers = result.data?.savedFilterEditAuthorizedMembers?.authorizedMembers;
      expect(authorizedMembers.length).toEqual(1);
    });

    it('should no longer be visible to another user after revoking sharing', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: GET_SAVED_FILTERS_QUERY,
        variables: {},
      });
      const savedFilters = result.data?.savedFilters.edges;
      expect(savedFilters.length).toEqual(0);
    });
  });

  describe('savedFilterDelete', () => {
    it('should not allow a non-creator user without share filter capability to delete a filter they can manage', async () => {
      // Share the filter with admin rights with ALL members so USER_PARTICIPATE can manage it
      const shareInput = [
        { id: ADMIN_USER.id, access_right: 'admin' },
        { id: MEMBER_ACCESS_ALL, access_right: 'admin' },
      ];
      await queryAsAdminWithSuccess({
        query: EDIT_AUTHORIZED_MEMBERS_MUTATION,
        variables: { id: createdFilterId, input: shareInput },
      });

      // Verify USER_PARTICIPATE can see the filter
      const listResult = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: GET_SAVED_FILTERS_QUERY,
        variables: {},
      });
      expect(listResult.data?.savedFilters.edges.length).toEqual(1);

      // USER_PARTICIPATE can manage the filter but lacks KNOWLEDGE_KNSHAREFILTERS capability
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: DELETE_SAVED_FILTER_MUTATION,
        variables: { id: createdFilterId },
      });
    });

    it('should delete a saved filter', async () => {
      await queryAsAdminWithSuccess({
        query: DELETE_SAVED_FILTER_MUTATION,
        variables: {
          id: createdFilterId,
        },
      });
      const savedFilter = await elLoadById(testContext, ADMIN_USER, createdFilterId);
      expect(savedFilter).toBeUndefined();
    });
  });
});

describe('Saved filters and dashboard variables', () => {
  const TOKEN_FILTERS = JSON.stringify({ mode: 'and', filters: [{ key: ['createdBy'], values: ['$var:11111111-1111-4111-8111-111111111111'], operator: 'eq', mode: 'or' }], filterGroups: [] });
  const PLAIN_FILTERS = JSON.stringify({ mode: 'and', filters: [{ key: ['entity_type'], values: ['Report'], operator: 'eq', mode: 'or' }], filterGroups: [] });
  let savedFilterId: string;

  afterAll(async () => {
    if (savedFilterId) await queryAsAdmin({ query: DELETE_SAVED_FILTER_MUTATION, variables: { id: savedFilterId } });
  });

  it('should reject a dashboard variable token on creation', async () => {
    await queryAsAdminWithError(
      { query: CREATE_SAVED_FILTER_MUTATION, variables: { input: { name: 'with variable', filters: TOKEN_FILTERS, scope: 'Report' } } },
      'Dashboard variables cannot be used in a saved filter',
      'FUNCTIONAL_ERROR',
    );
  });

  // A JSON escape hides the token from a check on the raw string, JSON.parse restores it
  const ESCAPED_TOKEN_FILTERS = '{"mode":"and","filters":[{"key":["createdBy"],"values":["\\u0024var:11111111-1111-4111-8111-111111111111"],"operator":"eq","mode":"or"}],"filterGroups":[]}';

  it('should reject a dashboard variable token hidden behind a JSON escape', async () => {
    const escapedTokenFilters = ESCAPED_TOKEN_FILTERS;
    expect(JSON.parse(escapedTokenFilters).filters[0].values[0]).toEqual('$var:11111111-1111-4111-8111-111111111111');
    await queryAsAdminWithError(
      { query: CREATE_SAVED_FILTER_MUTATION, variables: { input: { name: 'with escaped variable', filters: escapedTokenFilters, scope: 'Report' } } },
      'Dashboard variables cannot be used in a saved filter',
      'FUNCTIONAL_ERROR',
    );
  });

  it('should reject a dashboard variable token on edition', async () => {
    const { data } = await queryAsAdminWithSuccess({ query: CREATE_SAVED_FILTER_MUTATION, variables: { input: { name: 'plain', filters: PLAIN_FILTERS, scope: 'Report' } } });
    savedFilterId = data.savedFilterAdd.id;
    await queryAsAdminWithError(
      { query: EDIT_SAVED_FILTER_MUTATION, variables: { id: savedFilterId, input: [{ key: 'filters', value: [TOKEN_FILTERS] }] } },
      'Dashboard variables cannot be used in a saved filter',
      'FUNCTIONAL_ERROR',
    );
  });

  it('should reject a dashboard variable token hidden behind a JSON escape on edition', async () => {
    await queryAsAdminWithError(
      { query: EDIT_SAVED_FILTER_MUTATION, variables: { id: savedFilterId, input: [{ key: 'filters', value: [ESCAPED_TOKEN_FILTERS] }] } },
      'Dashboard variables cannot be used in a saved filter',
      'FUNCTIONAL_ERROR',
    );
  });
});
