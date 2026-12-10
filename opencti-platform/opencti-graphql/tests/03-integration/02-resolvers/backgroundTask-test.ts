import { expect, describe, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdminWithSuccess, queryAsUserWithSuccess, queryUnauthenticatedIsExpectedForbidden } from '../../utils/testQueryHelper';
import { deleteWork } from '../../../src/domain/work';
import { ADMIN_USER, internalAdminQuery, testContext, USER_EDITOR } from '../../utils/testQuery';
import { getBestBackgroundConnectorId } from '../../../src/database/rabbitmq';
import { createWorkForBackgroundTask } from '../../../src/domain/backgroundTask-common';
import type { ListTask } from '../../../src/generated/graphql';

const DELETE_QUERY = gql`
  mutation deleteBackgroundTask($id: ID!) {
    deleteBackgroundTask(id: $id)
  }
`;

const LIST_TASK_ADD_MUTATION = gql`
  mutation listTaskAdd($input: ListTaskAddInput!) {
    listTaskAdd(input: $input) {
      id
    }
  }
`;

const BACKGROUND_TASK_QUERY = gql`
  query backgroundTask($id: String!) {
    backgroundTask(id: $id) {
      id
      ... on ListTask {
        description
      }
    }
  }
`;

describe('Background task graphQL API permission checks', () => {
  it('should Anonymous not be allowed to delete a BackgroundTask.', async () => {
    await queryUnauthenticatedIsExpectedForbidden({
      query: DELETE_QUERY,
      variables: { id: 'whatever-id' },
    });
  });
});
describe('Verify deleted works', () => {
  it('should request on deleted work be rejected with reason WORK_NOT_ALIVE.', async () => {
    const backgroundTaskConnectorId = await getBestBackgroundConnectorId(testContext, ADMIN_USER);
    const work = await createWorkForBackgroundTask(testContext, 'fake_id', backgroundTaskConnectorId);
    await deleteWork(testContext, ADMIN_USER, work?.id);

    let error: any;
    try {
      await internalAdminQuery(DELETE_QUERY, { id: 'whatever-id' }, { workId: work?.id });
    } catch (err) {
      error = err;
    }
    expect(error?.response.data.errors[0].name).toEqual('WORK_NOT_ALIVE');
  });
});
describe('Background task read and delete', () => {
  const createTask = async (description: string) => {
    const result = await queryAsUserWithSuccess(USER_EDITOR.client, {
      query: LIST_TASK_ADD_MUTATION,
      variables: { input: { description, ids: [], actions: [{ type: 'DELETE' }], scope: 'KNOWLEDGE' } },
    });
    return (result.data?.listTaskAdd as ListTask).id;
  };
  const readTaskAsAdmin = async (id: string) => {
    const result = await queryAsAdminWithSuccess({ query: BACKGROUND_TASK_QUERY, variables: { id } });
    return result.data?.backgroundTask;
  };

  it('should a user read and delete its own task', async () => {
    const taskId = await createTask('Task created by editor');
    const result = await queryAsUserWithSuccess(USER_EDITOR.client, { query: BACKGROUND_TASK_QUERY, variables: { id: taskId } });
    expect(result.data?.backgroundTask.id).toEqual(taskId);
    expect(result.data?.backgroundTask.description).toEqual('Task created by editor');
    await queryAsUserWithSuccess(USER_EDITOR.client, { query: DELETE_QUERY, variables: { id: taskId } });
    expect(await readTaskAsAdmin(taskId)).toBeNull();
  });

  it('should ADMIN read and delete a task of another user', async () => {
    const taskId = await createTask('Task deleted by admin');
    expect((await readTaskAsAdmin(taskId)).id).toEqual(taskId);
    await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: taskId } });
    expect(await readTaskAsAdmin(taskId)).toBeNull();
  });
});
