import { APIRequestContext } from '@playwright/test';
import { graphqlRequest } from './graphql.data';

const BASE_PATH = process.env.APP__BASE_PATH ?? '';

/** Every view created by the end-to-end tests starts with it, so the cleanup never touches another one. */
export const E2E_VIEW_PREFIX = 'e2e-datatable-view';
/** Storage key of the list of the reports: the scope of its views and its key in the view preferences of the profile. */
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
 * Forgets what the user keeps of the views of a list (the tabs, the view that opens first): they are saved in the profile,
 * so they would stay for every other test (and the next run). The ones of the other lists are kept.
 */
export const resetViewPreferences = async (request: APIRequestContext, listKey = REPORTS_LIST_KEY) => {
  const data = await graphqlRequest<{ me: { datatable_view_preferences?: string | null } }>(
    request,
    'query { me { datatable_view_preferences } }',
    'Read the view preferences',
  );
  const preferences: Record<string, unknown> = data.me.datatable_view_preferences ? JSON.parse(data.me.datatable_view_preferences) : {};
  if (!(listKey in preferences)) return;
  delete preferences[listKey];
  // The preferences are a JSON string: a JSON string literal is also a valid GraphQL string literal.
  const value = JSON.stringify(JSON.stringify(preferences));
  await graphqlRequest(request, `mutation { meEdit(input: [{ key: "datatable_view_preferences", value: [${value}] }]) { id } }`, 'Reset the view preferences');
};
