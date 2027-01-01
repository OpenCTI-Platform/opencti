import { describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { USER_EDITOR, USER_PARTICIPATE } from '../../../utils/testQuery';
import { queryAsAdminWithError, queryAsUser, queryAsUserIsExpectedError, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../../utils/testQueryHelper';

const VIEW_FIELDS = 'id name scope columns order_by order_mode creator_id';

const READ_QUERY = gql`
  query dataTableView($id: ID!) {
    dataTableView(id: $id) { ${VIEW_FIELDS} }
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

const columns = (...ids: string[]) => JSON.stringify(ids.map((id) => ({ id, visible: true, percentWidth: 20 })));

describe('DataTableView resolvers', () => {
  let viewId = '';

  describe('dataTableViewAdd', () => {
    it('should create the private view of a list', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: ADD_MUTATION,
        variables: { input: { name: 'My reports view', scope: 'view-reports', columns: columns('name', 'x_opencti_cf_score'), order_by: 'created_at', order_mode: 'desc' } },
      });
      const view = result.data?.dataTableViewAdd;
      expect(view.name).toEqual('My reports view');
      expect(view.scope).toEqual('view-reports');
      expect(JSON.parse(view.columns).map((c: { id: string }) => c.id)).toEqual(['name', 'x_opencti_cf_score']);
      expect(view.order_by).toEqual('created_at');
      expect(view.order_mode).toEqual('desc');
      viewId = view.id;
    });

    it('should not take members, nor filters or rows per page: a view is private and holds columns and sort only', async () => {
      const base = { name: 'Other view', scope: 'view-reports', columns: columns('name') };
      const withMembers = await queryAsUser(USER_PARTICIPATE, { query: ADD_MUTATION, variables: { input: { ...base, authorized_members: [{ id: 'all', access_right: 'admin' }] } } });
      expect(withMembers.errors).toBeDefined();
      const withFilters = await queryAsUser(USER_PARTICIPATE, { query: ADD_MUTATION, variables: { input: { ...base, filters: '{}' } } });
      expect(withFilters.errors).toBeDefined();
    });

    it('should refuse invalid columns, sort, list or name', async () => {
      const base = { name: 'Invalid view', scope: 'view-reports', columns: columns('name') };
      await queryAsAdminWithError({ query: ADD_MUTATION, variables: { input: { ...base, columns: '{}' } } }, 'The table view is not valid: the columns of a list must be an array', 'VALIDATION_ERROR');
      await queryAsAdminWithError({ query: ADD_MUTATION, variables: { input: { ...base, order_mode: 'up' } } }, 'The table view is not valid: the sort direction must be asc or desc', 'VALIDATION_ERROR');
      await queryAsAdminWithError({ query: ADD_MUTATION, variables: { input: { ...base, scope: '' } } }, 'The table view is not valid: a list key has an invalid length', 'VALIDATION_ERROR');
    });
  });

  describe('dataTableView', () => {
    it('should be read by its creator', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: READ_QUERY, variables: { id: viewId } });
      expect(result.data?.dataTableView.id).toEqual(viewId);
    });

    it('should not be visible to another user: the view is private', async () => {
      const result = await queryAsUserWithSuccess(USER_EDITOR, { query: READ_QUERY, variables: { id: viewId } });
      expect(result.data?.dataTableView).toBeNull();
    });
  });

  describe('dataTableViewFieldPatch', () => {
    it('should let the creator change the columns and the sort', async () => {
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
        query: PATCH_MUTATION,
        variables: { id: viewId, input: [{ key: 'columns', value: [columns('name', 'objectAssignee')] }, { key: 'order_by', value: ['name'] }, { key: 'order_mode', value: ['asc'] }] },
      });
      const view = result.data?.dataTableViewFieldPatch;
      expect(JSON.parse(view.columns).map((c: { id: string }) => c.id)).toEqual(['name', 'objectAssignee']);
      expect(view.order_by).toEqual('name');
      expect(view.order_mode).toEqual('asc');
    });

    it('should refuse to change the list or the members of a view', async () => {
      await queryAsAdminWithError({ query: PATCH_MUTATION, variables: { id: viewId, input: [{ key: 'scope', value: ['another-list'] }] } }, 'This attribute of a table view cannot be updated', 'FUNCTIONAL_ERROR');
      await queryAsAdminWithError({ query: PATCH_MUTATION, variables: { id: viewId, input: [{ key: 'restricted_members', value: ['[]'] }] } }, 'This attribute of a table view cannot be updated', 'FUNCTIONAL_ERROR');
    });

    it('should refuse invalid columns', async () => {
      await queryAsAdminWithError({ query: PATCH_MUTATION, variables: { id: viewId, input: [{ key: 'columns', value: ['not json'] }] } }, 'The table view is not valid: it is not a JSON', 'VALIDATION_ERROR');
    });

    it('should not let another user change the view: for them, it does not exist', async () => {
      await queryAsUserIsExpectedError(USER_EDITOR, {
        query: PATCH_MUTATION,
        variables: { id: viewId, input: [{ key: 'name', value: ['Renamed by another user'] }] },
      }, 'Table view cannot be found', 'FUNCTIONAL_ERROR');
    });
  });

  describe('dataTableViewDelete', () => {
    it('should not let another user delete the view', async () => {
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: DELETE_MUTATION, variables: { id: viewId } });
    });

    it('should let the creator delete the view', async () => {
      await queryAsUserWithSuccess(USER_PARTICIPATE, { query: DELETE_MUTATION, variables: { id: viewId } });
      const result = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: READ_QUERY, variables: { id: viewId } });
      expect(result.data?.dataTableView).toBeNull();
    });
  });
});
