import { afterAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { USER_PARTICIPATE } from '../../../utils/testQuery';
import { queryAsUserIsExpectedError, queryAsUserWithSuccess } from '../../../utils/testQueryHelper';

const ME_QUERY = gql`
  query me {
    me { id datatable_view_preferences }
  }
`;
const ME_EDIT_MUTATION = gql`
  mutation meEdit($input: [EditInput]!) {
    meEdit(input: $input) { id datatable_view_preferences }
  }
`;

const edit = (value: string) => queryAsUserWithSuccess(USER_PARTICIPATE, { query: ME_EDIT_MUTATION, variables: { input: [{ key: 'datatable_view_preferences', value: [value] }] } });

// The view opened by default and the views pinned as tabs in each list belong to the user, not to a view.
describe('Table view preferences of a user', () => {
  afterAll(async () => {
    await edit('{}');
  });

  it('should keep the default view and the pinned views of the lists of the user', async () => {
    const preferences = JSON.stringify({ 'view-reports': { default: 'b0d4f6f0-a1ce-4a4c-8a7d-1d2c0ac1a7a1', pinned: ['b0d4f6f0-a1ce-4a4c-8a7d-1d2c0ac1a7a1', 'f3e2c1d0-aaaa-bbbb-cccc-ddddeeeeffff'] } });
    const edited = await edit(preferences);
    expect(edited.data?.meEdit.datatable_view_preferences).toEqual(preferences);
    const me = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: ME_QUERY });
    expect(me.data?.me.datatable_view_preferences).toEqual(preferences);
  });

  it('should refuse preferences that are not well formed', async () => {
    await queryAsUserIsExpectedError(USER_PARTICIPATE, {
      query: ME_EDIT_MUTATION,
      variables: { input: [{ key: 'datatable_view_preferences', value: ['{"view-reports":{"pinned":"id"}}'] }] },
    }, 'The view preferences are not valid: the pinned views of a list must be an array', 'VALIDATION_ERROR');
  });
});
