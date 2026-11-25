import { describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, USER_PARTICIPATE } from '../../../utils/testQuery';
import { queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../../utils/testQueryHelper';
import { MEMBER_ACCESS_ALL } from '../../../../src/utils/access';

const VIEW_FIELDS = `
  id
  name
  scope
  columns
  order_by
  order_mode
  creator_id
  currentUserAccessRight
  authorizedMembers {
    id
    name
    access_right
  }
`;

const LIST_QUERY = gql`
  query dataTableViews($filters: FilterGroup) {
    dataTableViews(filters: $filters) {
      edges {
        node { ${VIEW_FIELDS} }
      }
    }
  }
`;
const ADD_MUTATION = gql`
  mutation dataTableViewAdd($input: DataTableViewAddInput!) {
    dataTableViewAdd(input: $input) { ${VIEW_FIELDS} }
  }
`;
const PATCH_MUTATION = gql`
  mutation dataTableViewFieldPatch($id: ID!, $input: [EditInput!]) {
    dataTableViewFieldPatch(id: $id, input: $input) { ${VIEW_FIELDS} }
  }
`;
const DELETE_MUTATION = gql`
  mutation dataTableViewDelete($id: ID!) {
    dataTableViewDelete(id: $id)
  }
`;
const EDIT_MEMBERS_MUTATION = gql`
  mutation dataTableViewEditAuthorizedMembers($id: ID!, $input: [MemberAccessInput!]!) {
    dataTableViewEditAuthorizedMembers(id: $id, input: $input) { ${VIEW_FIELDS} }
  }
`;

const columns = (...ids: string[]) => JSON.stringify(ids.map((id) => ({ id, visible: true, percentWidth: 20 })));
const scopeFilter = (scope: string) => ({ mode: 'and', filters: [{ key: ['scope'], values: [scope], operator: 'eq', mode: 'or' }], filterGroups: [] });

describe('DataTableView resolvers', () => {
  let adminViewId = '';
  let participantViewId = '';

  describe('dataTableViewAdd', () => {
    it('should create a view of a list, the creator being its admin', async () => {
      const result = await queryAsAdminWithSuccess({
        query: ADD_MUTATION,
        variables: { input: { name: 'Admin view', scope: 'view-reports', columns: columns('name', 'x_opencti_cf_score'), order_by: 'created_at', order_mode: 'desc' } },
      });
      const view = result.data?.dataTableViewAdd;
      expect(view.name).toEqual('Admin view');
      expect(view.scope).toEqual('view-reports');
      expect(JSON.parse(view.columns).map((c: { id: string }) => c.id)).toEqual(['name', 'x_opencti_cf_score']);
      expect(view.order_by).toEqual('created_at');
      expect(view.order_mode).toEqual('desc');
      expect(view.authorizedMembers).toHaveLength(1);
      expect(view.authorizedMembers[0].access_right).toEqual('admin');
      adminViewId = view.id;
    });

    it('should create a private view for a user without the capability to share', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: ADD_MUTATION,
        variables: { input: { name: 'Participant view', scope: 'view-reports', columns: columns('name') } },
      });
      const view = result.data?.dataTableViewAdd;
      expect(view.authorizedMembers).toHaveLength(1);
      expect(view.authorizedMembers[0].name).toEqual(USER_PARTICIPATE.email);
      participantViewId = view.id;
    });

    it('should ignore the members chosen by a user without the capability to share', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: ADD_MUTATION,
        variables: { input: { name: 'Not shared view', scope: 'view-reports', columns: columns('name'), authorized_members: [{ id: MEMBER_ACCESS_ALL, access_right: 'admin' }] } },
      });
      const view = result.data?.dataTableViewAdd;
      expect(view.authorizedMembers).toHaveLength(1);
      expect(view.authorizedMembers[0].name).toEqual(USER_PARTICIPATE.email);
      // not visible to the admin: it is not shared
      const adminList = await queryAsAdminWithSuccess({ query: LIST_QUERY, variables: { filters: scopeFilter('view-reports') } });
      const adminIds = adminList.data?.dataTableViews.edges.map((e: { node: { id: string } }) => e.node.id);
      expect(adminIds).not.toContain(view.id);
      await queryAsUserWithSuccess(USER_PARTICIPATE, { query: DELETE_MUTATION, variables: { id: view.id } });
    });

    it('should refuse invalid columns, sort or name', async () => {
      const base = { name: 'Invalid view', scope: 'view-reports', columns: columns('name') };
      await queryAsAdminWithError({ query: ADD_MUTATION, variables: { input: { ...base, columns: '{}' } } }, 'The table view is not valid: the columns of a list must be an array', 'VALIDATION_ERROR');
      await queryAsAdminWithError({ query: ADD_MUTATION, variables: { input: { ...base, order_mode: 'up' } } }, 'The table view is not valid: the sort direction must be asc or desc', 'VALIDATION_ERROR');
      await queryAsAdminWithError({ query: ADD_MUTATION, variables: { input: { ...base, scope: '' } } }, 'The table view is not valid: a list key has an invalid length', 'VALIDATION_ERROR');
    });
  });

  describe('dataTableViews', () => {
    it('should list the views of a list, only the ones the user can see', async () => {
      const result = await queryAsAdminWithSuccess({ query: LIST_QUERY, variables: { filters: scopeFilter('view-reports') } });
      const ids = result.data?.dataTableViews.edges.map((e: { node: { id: string } }) => e.node.id);
      expect(ids).toContain(adminViewId);
      expect(ids).not.toContain(participantViewId);
    });

    it('should only list the views of the requested list', async () => {
      const result = await queryAsAdminWithSuccess({ query: LIST_QUERY, variables: { filters: scopeFilter('another-list') } });
      expect(result.data?.dataTableViews.edges).toHaveLength(0);
    });
  });

  describe('dataTableViewFieldPatch', () => {
    it('should let the creator change the columns and the sort', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: PATCH_MUTATION,
        variables: { id: participantViewId, input: [{ key: 'columns', value: [columns('name', 'objectAssignee')] }, { key: 'order_by', value: ['name'] }, { key: 'order_mode', value: ['asc'] }] },
      });
      const view = result.data?.dataTableViewFieldPatch;
      expect(JSON.parse(view.columns).map((c: { id: string }) => c.id)).toEqual(['name', 'objectAssignee']);
      expect(view.order_by).toEqual('name');
    });

    it('should refuse to change the list or the members of a view', async () => {
      await queryAsAdminWithError({ query: PATCH_MUTATION, variables: { id: adminViewId, input: [{ key: 'scope', value: ['another-list'] }] } }, 'This attribute of a table view cannot be updated', 'FUNCTIONAL_ERROR');
      await queryAsAdminWithError({ query: PATCH_MUTATION, variables: { id: adminViewId, input: [{ key: 'restricted_members', value: ['[]'] }] } }, 'This attribute of a table view cannot be updated', 'FUNCTIONAL_ERROR');
    });

    it('should refuse invalid columns', async () => {
      await queryAsAdminWithError({ query: PATCH_MUTATION, variables: { id: adminViewId, input: [{ key: 'columns', value: ['not json'] }] } }, 'The table view is not valid: it is not a JSON', 'VALIDATION_ERROR');
    });
  });

  describe('dataTableViewEditAuthorizedMembers', () => {
    it('should not let a user without the capability to share change the members', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: EDIT_MEMBERS_MUTATION,
        variables: { id: participantViewId, input: [{ id: USER_PARTICIPATE.id, access_right: 'admin' }, { id: ADMIN_USER.id, access_right: 'view' }] },
      });
    });

    it('should share a view with everybody, who then sees it with its access right', async () => {
      const result = await queryAsAdminWithSuccess({
        query: EDIT_MEMBERS_MUTATION,
        variables: { id: adminViewId, input: [{ id: ADMIN_USER.id, access_right: 'admin' }, { id: MEMBER_ACCESS_ALL, access_right: 'view' }] },
      });
      expect(result.data?.dataTableViewEditAuthorizedMembers.authorizedMembers).toHaveLength(2);
      const list = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: LIST_QUERY, variables: { filters: scopeFilter('view-reports') } });
      const shared = list.data?.dataTableViews.edges.map((e: { node: { id: string } }) => e.node).find((v: { id: string }) => v.id === adminViewId);
      expect(shared).toBeDefined();
      expect(shared.currentUserAccessRight).toEqual('view');
    });

    it('should not let a member without the capability to share change or delete the view', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: PATCH_MUTATION,
        variables: { id: adminViewId, input: [{ key: 'name', value: ['Renamed by a member'] }] },
      });
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, { query: DELETE_MUTATION, variables: { id: adminViewId } });
    });

    it('should not see the view any more once it is restricted back to its creator', async () => {
      await queryAsAdminWithSuccess({
        query: EDIT_MEMBERS_MUTATION,
        variables: { id: adminViewId, input: [{ id: ADMIN_USER.id, access_right: 'admin' }] },
      });
      const list = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: LIST_QUERY, variables: { filters: scopeFilter('view-reports') } });
      const ids = list.data?.dataTableViews.edges.map((e: { node: { id: string } }) => e.node.id);
      expect(ids).not.toContain(adminViewId);
    });
  });

  describe('dataTableViewDelete', () => {
    it('should let the creator delete a view', async () => {
      await queryAsUserWithSuccess(USER_PARTICIPATE, { query: DELETE_MUTATION, variables: { id: participantViewId } });
      const list = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: LIST_QUERY, variables: { filters: scopeFilter('view-reports') } });
      expect(list.data?.dataTableViews.edges).toHaveLength(0);
    });

    it('should let an administrator delete a view', async () => {
      await queryAsAdminWithSuccess({ query: DELETE_MUTATION, variables: { id: adminViewId } });
      const list = await queryAsAdminWithSuccess({ query: LIST_QUERY, variables: { filters: scopeFilter('view-reports') } });
      expect(list.data?.dataTableViews.edges).toHaveLength(0);
    });
  });
});
