import { APIRequestContext } from '@playwright/test';
import { graphqlRequest } from './graphql.data';

const BASE_PATH = process.env.APP__BASE_PATH ?? '';

/** Every view created by the end-to-end tests starts with it, so the cleanup never touches another one. */
export const E2E_VIEW_PREFIX = 'e2e-datatable-view';
/** Storage key of the list of the reports: the scope of its views and its key in the columns of the profile. */
export const REPORTS_LIST_KEY = 'reports';

interface ViewsData {
  dataTableViews: { edges: Array<{ node: { id: string; name: string } }> };
}

/**
 * The context of a browser session (e.g. the one of a second user) as an API context that reaches the
 * GraphQL endpoint under the base path of the platform, like the one of `withApiRequest`.
 */
export const withBasePath = (context: APIRequestContext): APIRequestContext => ({
  post: (url: string, options?: Parameters<APIRequestContext['post']>[1]) => context.post(`${BASE_PATH}${url}`, options),
}) as APIRequestContext;

/**
 * Deletes the views of the list that the tests created: a run that failed halfway leaves them behind,
 * and they would be listed in the next one. Called as admin, who sees the views of everybody.
 */
export const deleteDataTableViews = async (request: APIRequestContext, listKey = REPORTS_LIST_KEY) => {
  const data = await graphqlRequest<ViewsData>(request, `
    query {
      dataTableViews(first: 100, filters: { mode: and, filters: [{ key: "scope", values: ["${listKey}"] }], filterGroups: [] }) {
        edges { node { id name } }
      }
    }
  `, 'List the table views');
  const leftovers = data.dataTableViews.edges.map(({ node }) => node).filter(({ name }) => name.startsWith(E2E_VIEW_PREFIX));
  for (const { id } of leftovers) {
    await graphqlRequest(request, `mutation { dataTableViewDelete(id: "${id}") }`, `Delete the table view ${id}`);
  }
};

/**
 * Puts the columns of a list back to the default ones for the user of the request: the columns chosen
 * in the panel are saved in the profile, so they would stay for every other test (and the next run).
 * The columns of the other lists are kept.
 */
export const resetListColumns = async (request: APIRequestContext, listKey = REPORTS_LIST_KEY) => {
  const data = await graphqlRequest<{ me: { list_columns?: string | null } }>(request, 'query { me { list_columns } }', 'Read the list columns');
  const configs: Record<string, unknown> = data.me.list_columns ? JSON.parse(data.me.list_columns) : {};
  if (!(listKey in configs)) return;
  delete configs[listKey];
  // The configuration is a JSON string: a JSON string literal is also a valid GraphQL string literal.
  const value = JSON.stringify(JSON.stringify(configs));
  await graphqlRequest(request, `mutation { meEdit(input: [{ key: "list_columns", value: [${value}] }]) { id } }`, 'Reset the list columns');
};
